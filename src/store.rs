//! Local profile store (`~/.agyctl/profiles/`), active pointer, switch history, and offline swaps.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::auth::AntigravityKeyringEnvelope;
use crate::auth::identity::{AccountIdentity, IdentityComparison, verify_replacement};
use crate::auth::keyring::KeyringBackend;
use crate::config::{
    AppPaths, FileLockGuard, atomic_write_private, ensure_private_dir, validate_alias,
};
use crate::error::{IdentityError, StoreError};

/// Plan / subscription tier observed for an Antigravity account.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum PlanTier {
    #[default]
    Unknown,
    Free,
    Plus,
    ProTrial,
    Pro,
    Ultra,
    EnterpriseStandard,
    EnterprisePlus,
    EnterprisePayg,
    GcpPayg,
    GeminiApiKey,
}

impl PlanTier {
    pub fn from_raw(raw: &str) -> Self {
        let lower = raw.trim().to_ascii_lowercase();
        if lower.contains("ultra") {
            Self::Ultra
        } else if lower.contains("pro") && lower.contains("trial") {
            Self::ProTrial
        } else if lower.contains("pro") {
            Self::Pro
        } else if lower.contains("enterprise") && lower.contains("plus") {
            Self::EnterprisePlus
        } else if lower.contains("enterprise") && lower.contains("payg") {
            Self::EnterprisePayg
        } else if lower.contains("enterprise") {
            Self::EnterpriseStandard
        } else if lower.contains("payg") || lower.contains("pay as you go") {
            Self::GcpPayg
        } else if lower.contains("api") {
            Self::GeminiApiKey
        } else if lower.contains("plus") {
            Self::Plus
        } else if lower.contains("free") || lower.contains("starter") {
            Self::Free
        } else {
            Self::Unknown
        }
    }

    pub fn display_name(&self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Free => "free",
            Self::Plus => "plus",
            Self::ProTrial => "pro-trial",
            Self::Pro => "pro",
            Self::Ultra => "ultra",
            Self::EnterpriseStandard => "ent-std",
            Self::EnterprisePlus => "ent-plus",
            Self::EnterprisePayg => "ent-payg",
            Self::GcpPayg => "gcp-payg",
            Self::GeminiApiKey => "api-key",
        }
    }

    /// True if third-party partner models (Claude Opus/Sonnet 5.5) are eligible on this tier.
    pub fn supports_third_party_models(&self) -> bool {
        !matches!(self, Self::Free | Self::Plus | Self::ProTrial)
    }

    /// True if usage bills per-token rather than drawing from an included quota bucket.
    pub fn is_usage_based(&self) -> bool {
        matches!(
            self,
            Self::GcpPayg | Self::EnterprisePayg | Self::GeminiApiKey
        )
    }
}

/// On-disk record for one saved local profile (`~/.agyctl/profiles/<alias>.json`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SavedProfile {
    pub alias: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    pub identity: AccountIdentity,
    #[serde(default)]
    pub plan_tier: PlanTier,
    pub envelope: AntigravityKeyringEnvelope,
    pub saved_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Active pointer file (`~/.agyctl/active.json`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActivePointer {
    pub alias: String,
    pub source: ActiveSource,
    pub switched_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ActiveSource {
    Local,
    Server,
}

/// Append-only history record in `~/.agyctl/switch-history.jsonl`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SwitchHistoryEntry {
    pub timestamp: DateTime<Utc>,
    pub from_alias: Option<String>,
    pub to_alias: String,
    pub source: ActiveSource,
    pub reason: String,
}

/// Options for saving/replacing a profile.
#[derive(Debug, Clone, Copy)]
pub struct SaveOptions {
    pub allow_adopt: bool,
    /// When true (used by `login`), if the arriving account already lives under a different alias,
    /// land on that existing alias rather than failing with `DuplicateAccount`.
    pub redirect_existing: bool,
}

/// Deep module owning `~/.agyctl` profile storage, locking, identity enforcement, and offline switching.
#[derive(Debug, Clone)]
pub struct ProfileStore {
    paths: AppPaths,
}

impl ProfileStore {
    pub fn new(paths: AppPaths) -> Self {
        Self { paths }
    }

    pub fn paths(&self) -> &AppPaths {
        &self.paths
    }

    fn profile_path(&self, alias: &str) -> PathBuf {
        self.paths.profiles_dir().join(format!("{alias}.json"))
    }

    fn lock(&self) -> Result<FileLockGuard, StoreError> {
        Ok(FileLockGuard::acquire(&self.paths.store_lock_file())?)
    }

    /// List all saved local profiles sorted by alias.
    pub fn list(&self) -> Result<Vec<SavedProfile>, StoreError> {
        let dir = self.paths.profiles_dir();
        if !dir.exists() {
            return Ok(Vec::new());
        }
        let mut profiles = Vec::new();
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            let bytes = fs::read(&path)?;
            if let Ok(profile) = serde_json::from_slice::<SavedProfile>(&bytes) {
                profiles.push(profile);
            }
        }
        profiles.sort_by(|a, b| a.alias.cmp(&b.alias));
        Ok(profiles)
    }

    /// Load one saved profile by alias.
    pub fn get(&self, alias: &str) -> Result<SavedProfile, StoreError> {
        validate_alias(alias)?;
        let path = self.profile_path(alias);
        if !path.exists() {
            return Err(StoreError::NotFound(alias.to_string()));
        }
        let bytes = fs::read(&path)?;
        Ok(serde_json::from_slice(&bytes)?)
    }

    /// Save or update a profile enforcing composite identity, one-account-one-profile,
    /// and monotonic token freshness. Returns the final alias written.
    pub fn save_profile(
        &self,
        requested_alias: &str,
        label: Option<String>,
        identity: AccountIdentity,
        plan_tier: PlanTier,
        envelope: AntigravityKeyringEnvelope,
        opts: SaveOptions,
    ) -> Result<SavedProfile, StoreError> {
        validate_alias(requested_alias)?;
        let _guard = self.lock()?;
        ensure_private_dir(&self.paths.profiles_dir())?;

        let all = self.list()?;
        // Check if another alias already owns this exact account identity.
        let mut target_alias = requested_alias.to_string();
        for other in &all {
            if other.alias == requested_alias {
                continue;
            }
            if other.identity.compare(&identity) == IdentityComparison::ConfirmedMatch {
                if opts.redirect_existing {
                    target_alias = other.alias.clone();
                    break;
                }
                return Err(StoreError::Identity(IdentityError::DuplicateAccount {
                    existing_alias: other.alias.clone(),
                }));
            }
        }

        let now = Utc::now();
        let existing = all.into_iter().find(|p| p.alias == target_alias);
        let merged = if let Some(prev) = existing {
            verify_replacement(&target_alias, &prev.identity, &identity, opts.allow_adopt)?;
            if prev.envelope.token.is_newer_than(&envelope.token) {
                return Err(StoreError::StaleToken {
                    stored: prev
                        .envelope
                        .token
                        .expiry
                        .map(|t| t.to_rfc3339())
                        .unwrap_or_default(),
                    incoming: envelope
                        .token
                        .expiry
                        .map(|t| t.to_rfc3339())
                        .unwrap_or_default(),
                });
            }
            let merged_identity = prev.identity.merge_proven(&identity);
            let merged_tier = if plan_tier == PlanTier::Unknown {
                prev.plan_tier
            } else {
                plan_tier
            };
            SavedProfile {
                alias: target_alias.clone(),
                label: label.or(prev.label),
                identity: merged_identity,
                plan_tier: merged_tier,
                envelope,
                saved_at: prev.saved_at,
                updated_at: now,
            }
        } else {
            SavedProfile {
                alias: target_alias.clone(),
                label,
                identity,
                plan_tier,
                envelope,
                saved_at: now,
                updated_at: now,
            }
        };

        let bytes = serde_json::to_vec_pretty(&merged)?;
        atomic_write_private(&self.profile_path(&target_alias), &bytes)?;
        Ok(merged)
    }

    /// Capture a rotated token back to the profile that owns it (by alias first, then identity).
    /// Silently ignores stale copies so a fresher saved token is never overwritten.
    pub fn capture_rotated_token(
        &self,
        expected_alias: &str,
        envelope: AntigravityKeyringEnvelope,
    ) -> Result<Option<String>, StoreError> {
        let _guard = self.lock()?;
        let incoming_id = AccountIdentity::new(
            None,
            Some(envelope.id_token_email.clone()),
            None,
            envelope.parsed_auth_method(),
            None,
            None,
        );

        let all = self.list()?;
        let owner = all
            .iter()
            .find(|p| {
                p.alias == expected_alias
                    && p.identity.compare(&incoming_id) == IdentityComparison::ConfirmedMatch
            })
            .or_else(|| {
                let matches: Vec<&SavedProfile> = all
                    .iter()
                    .filter(|p| {
                        p.identity.compare(&incoming_id) == IdentityComparison::ConfirmedMatch
                    })
                    .collect();
                if matches.len() == 1 {
                    Some(matches[0])
                } else {
                    None
                }
            });

        let Some(owner) = owner else {
            return Ok(None);
        };

        if owner.envelope.token.is_newer_than(&envelope.token) {
            return Ok(Some(owner.alias.clone()));
        }

        let mut updated = owner.clone();
        updated.envelope = envelope;
        updated.updated_at = Utc::now();
        let bytes = serde_json::to_vec_pretty(&updated)?;
        atomic_write_private(&self.profile_path(&updated.alias), &bytes)?;
        Ok(Some(updated.alias))
    }

    /// Offline switch: writes the saved profile's envelope into the active OS keyring
    /// and updates `active.json` + switch history. Zero network calls.
    pub fn switch_active_offline(
        &self,
        alias: &str,
        keyring: &dyn KeyringBackend,
        reason: &str,
    ) -> Result<SavedProfile, anyhow::Error> {
        let _guard = self.lock()?;
        let profile = self.get(alias)?;
        let prev = self.read_active_pointer().ok().flatten().map(|p| p.alias);

        // Write keyring first, then active marker.
        keyring.write_active(&profile.envelope)?;
        self.write_active_pointer_unlocked(alias, ActiveSource::Local, prev, reason)?;
        Ok(profile)
    }

    /// Update the active pointer (used by server mode switches as well).
    pub fn set_active_pointer(
        &self,
        alias: &str,
        source: ActiveSource,
        reason: &str,
    ) -> Result<(), StoreError> {
        let _guard = self.lock()?;
        let prev = self.read_active_pointer().ok().flatten().map(|p| p.alias);
        self.write_active_pointer_unlocked(alias, source, prev, reason)
    }

    fn write_active_pointer_unlocked(
        &self,
        alias: &str,
        source: ActiveSource,
        from_alias: Option<String>,
        reason: &str,
    ) -> Result<(), StoreError> {
        let now = Utc::now();
        let ptr = ActivePointer {
            alias: alias.to_string(),
            source,
            switched_at: now,
        };
        atomic_write_private(&self.paths.active_file(), &serde_json::to_vec_pretty(&ptr)?)?;

        let entry = SwitchHistoryEntry {
            timestamp: now,
            from_alias,
            to_alias: alias.to_string(),
            source,
            reason: reason.to_string(),
        };
        let mut line = serde_json::to_string(&entry)?;
        line.push('\n');
        ensure_private_dir(&self.paths.agyctl_dir)?;
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.paths.history_file())?;
        f.write_all(line.as_bytes())?;
        Ok(())
    }

    pub fn read_active_pointer(&self) -> Result<Option<ActivePointer>, StoreError> {
        let path = self.paths.active_file();
        if !path.exists() {
            return Ok(None);
        }
        let bytes = fs::read(&path)?;
        Ok(Some(serde_json::from_slice(&bytes)?))
    }

    pub fn read_history(&self, limit: usize) -> Result<Vec<SwitchHistoryEntry>, StoreError> {
        let path = self.paths.history_file();
        if !path.exists() {
            return Ok(Vec::new());
        }
        let content = fs::read_to_string(&path)?;
        let mut entries: Vec<SwitchHistoryEntry> = content
            .lines()
            .filter_map(|line| serde_json::from_str(line).ok())
            .collect();
        if entries.len() > limit {
            entries = entries.split_off(entries.len() - limit);
        }
        Ok(entries)
    }

    pub fn set_label(
        &self,
        alias: &str,
        label: Option<String>,
    ) -> Result<SavedProfile, StoreError> {
        let _guard = self.lock()?;
        let mut profile = self.get(alias)?;
        profile.label = label.filter(|s| !s.trim().is_empty());
        profile.updated_at = Utc::now();
        atomic_write_private(
            &self.profile_path(alias),
            &serde_json::to_vec_pretty(&profile)?,
        )?;
        Ok(profile)
    }

    /// Persist a known `plan_tier` onto a saved profile (e.g. inherited from `agyctl-central`).
    pub fn set_plan_tier(
        &self,
        alias: &str,
        plan_tier: PlanTier,
    ) -> Result<SavedProfile, StoreError> {
        let _guard = self.lock()?;
        let mut profile = self.get(alias)?;
        if profile.plan_tier == plan_tier {
            return Ok(profile);
        }
        profile.plan_tier = plan_tier;
        profile.updated_at = Utc::now();
        atomic_write_private(
            &self.profile_path(alias),
            &serde_json::to_vec_pretty(&profile)?,
        )?;
        Ok(profile)
    }
}

/// Infer a short, human-friendly default alias from an email address for `agyctl save`:
/// 1. Reuse the existing local alias if this Google account is already saved locally.
/// 2. Prefer the email local-part (`amirjak@gmail.com` -> `amirjak`).
/// 3. Disambiguate collisions with `<local>-<domain_label>` (`amir@sawmills.ai` -> `amir-sawmills`).
/// 4. Fall back to the full email address if needed.
pub fn infer_alias_from_email(
    email: &str,
    identity: &AccountIdentity,
    existing: &[SavedProfile],
) -> Option<String> {
    if let Some(matched) = existing
        .iter()
        .find(|p| p.identity.compare(identity) == IdentityComparison::ConfirmedMatch)
    {
        return Some(matched.alias.clone());
    }

    let trimmed = email.trim().to_ascii_lowercase();
    let (raw_local, raw_domain) = match trimmed.split_once('@') {
        Some((l, d)) => (l, Some(d)),
        None => (trimmed.as_str(), None),
    };

    let sanitize = |s: &str| -> String {
        let cleaned: String = s
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+' | '@'))
            .collect();
        cleaned
            .trim_start_matches(['.', '-'])
            .chars()
            .take(64)
            .collect()
    };

    let taken = |cand: &str| existing.iter().any(|p| p.alias == cand);

    let local = sanitize(raw_local);
    if validate_alias(&local).is_ok() && !taken(&local) {
        return Some(local);
    }

    if let Some(domain) = raw_domain {
        let domain_label = sanitize(domain.split('.').next().unwrap_or(domain));
        if !local.is_empty() && !domain_label.is_empty() {
            let scoped = sanitize(&format!("{local}-{domain_label}"));
            if validate_alias(&scoped).is_ok() && !taken(&scoped) {
                return Some(scoped);
            }
        }
    }

    let full = sanitize(&trimmed);
    validate_alias(&full).ok().map(|()| full)
}

impl ProfileStore {
    pub fn rename(&self, old_alias: &str, new_alias: &str) -> Result<SavedProfile, StoreError> {
        validate_alias(old_alias)?;
        validate_alias(new_alias)?;
        let _guard = self.lock()?;
        if self.profile_path(new_alias).exists() {
            return Err(StoreError::Identity(IdentityError::DuplicateAccount {
                existing_alias: new_alias.to_string(),
            }));
        }
        let mut profile = self.get(old_alias)?;
        profile.alias = new_alias.to_string();
        profile.updated_at = Utc::now();
        atomic_write_private(
            &self.profile_path(new_alias),
            &serde_json::to_vec_pretty(&profile)?,
        )?;
        fs::remove_file(self.profile_path(old_alias))?;

        if let Ok(Some(mut ptr)) = self.read_active_pointer()
            && ptr.alias == old_alias
            && ptr.source == ActiveSource::Local
        {
            ptr.alias = new_alias.to_string();
            atomic_write_private(&self.paths.active_file(), &serde_json::to_vec_pretty(&ptr)?)?;
        }
        Ok(profile)
    }

    pub fn remove(&self, alias: &str) -> Result<(), StoreError> {
        validate_alias(alias)?;
        let _guard = self.lock()?;
        let path = self.profile_path(alias);
        if !path.exists() {
            return Err(StoreError::NotFound(alias.to_string()));
        }
        fs::remove_file(path)?;
        Ok(())
    }

    /// Resolve which local alias owns a live keyring envelope (exact access token first,
    /// then unique confirmed identity match).
    pub fn find_owner_for_envelope(
        &self,
        envelope: &AntigravityKeyringEnvelope,
    ) -> Result<Option<String>, StoreError> {
        let all = self.list()?;
        let exact: Vec<&SavedProfile> = all
            .iter()
            .filter(|p| {
                !envelope.token.access_token.is_empty()
                    && p.envelope.token.access_token == envelope.token.access_token
            })
            .collect();
        if exact.len() == 1 {
            return Ok(Some(exact[0].alias.clone()));
        }
        let probe_id = AccountIdentity::new(
            None,
            Some(envelope.id_token_email.clone()),
            None,
            envelope.parsed_auth_method(),
            None,
            None,
        );
        let matched: Vec<&SavedProfile> = all
            .iter()
            .filter(|p| p.identity.compare(&probe_id) == IdentityComparison::ConfirmedMatch)
            .collect();
        if matched.len() == 1 {
            Ok(Some(matched[0].alias.clone()))
        } else {
            Ok(None)
        }
    }
}
