//! CLI command implementations for `agyctl`.

pub mod agy;
#[cfg(feature = "central")]
pub mod central;
pub mod exec;
pub mod ops;
pub mod profiles;
pub mod quickstart;
pub mod resets;
pub mod status;

use anyhow::Result;

use crate::auth::keyring::{KeyringBackend, SystemKeyring};
use crate::config::AppPaths;
use crate::quota::AccountCandidate;
use crate::quota::fetch::{fetch_active_via_agy_cli, fetch_quota_direct};
use crate::store::{ActiveSource, ProfileStore};

/// Collect all available account candidates (server + borrowed + local profiles) with live or
/// cached dual-group quota snapshots.
pub async fn load_all_candidates(
    paths: &AppPaths,
    refresh_local_quotas: bool,
) -> Result<Vec<AccountCandidate>> {
    let mut candidates = Vec::new();
    #[allow(unused_mut)]
    let mut seen_aliases: std::collections::HashSet<String> = std::collections::HashSet::new();

    // 1. Account server accounts (if connected).
    #[cfg(feature = "central")]
    if let Ok(Some(conn)) = crate::central::client::ServerConnection::load(paths) {
        let client = crate::central::client::CentralClient::from_connection(&conn);
        if let Ok(accounts) = client.list_accounts().await {
            for acc in accounts {
                seen_aliases.insert(acc.alias.clone());
                candidates.push(AccountCandidate {
                    alias: acc.alias,
                    label: acc.label,
                    email: acc.identity.email.clone(),
                    source: if acc.borrowed {
                        ActiveSource::Borrowed
                    } else {
                        ActiveSource::Server
                    },
                    auth_method: acc.identity.auth_method,
                    plan_tier: acc.plan_tier,
                    snapshot: acc.quota,
                    active_leases: acc.active_leases,
                    is_borrowed: acc.borrowed,
                });
            }
        }
    }

    // 2. Local profiles (`~/.agyctl/profiles/`).
    let store = ProfileStore::new(paths.clone());
    let local_profiles = store.list()?;
    let http = reqwest::Client::new();
    let keyring = SystemKeyring::new(&paths.gemini_dir);
    let active_owner = keyring
        .read_active()
        .ok()
        .and_then(|env| store.find_owner_for_envelope(&env).ok().flatten());

    for prof in local_profiles {
        if seen_aliases.contains(&prof.alias) {
            continue;
        }
        let snapshot = if refresh_local_quotas {
            if !prof.envelope.token.access_token.is_empty() {
                match fetch_quota_direct(&http, &prof.envelope.token.access_token, None).await {
                    Ok(mut s) => {
                        if s.plan_tier == crate::store::PlanTier::Unknown {
                            s.plan_tier = prof.plan_tier.clone();
                        }
                        s
                    }
                    Err(err) => {
                        if active_owner.as_deref() == Some(prof.alias.as_str()) {
                            fetch_active_via_agy_cli().unwrap_or_else(|_| {
                                crate::quota::QuotaSnapshot {
                                    plan_tier: prof.plan_tier.clone(),
                                    error: Some(err.to_string()),
                                    ..Default::default()
                                }
                            })
                        } else {
                            crate::quota::QuotaSnapshot {
                                plan_tier: prof.plan_tier.clone(),
                                error: Some(err.to_string()),
                                ..Default::default()
                            }
                        }
                    }
                }
            } else {
                crate::quota::QuotaSnapshot {
                    plan_tier: prof.plan_tier.clone(),
                    error: Some("missing access token (re-login required)".to_string()),
                    ..Default::default()
                }
            }
        } else {
            crate::quota::QuotaSnapshot {
                plan_tier: prof.plan_tier.clone(),
                ..Default::default()
            }
        };

        candidates.push(AccountCandidate {
            alias: prof.alias,
            label: prof.label,
            email: prof.identity.email,
            source: ActiveSource::Local,
            auth_method: prof.identity.auth_method,
            plan_tier: snapshot.plan_tier.clone(),
            snapshot,
            active_leases: 0,
            is_borrowed: false,
        });
    }

    Ok(candidates)
}

/// Read the user's default configured `model` from `~/.gemini/antigravity-cli/settings.json`.
pub fn read_default_agy_model(paths: &AppPaths) -> Option<String> {
    let raw = std::fs::read_to_string(paths.agy_cli_settings_file()).ok()?;
    let val: serde_json::Value = serde_json::from_str(&raw).ok()?;
    val.get("model")
        .and_then(|v| v.as_str())
        .filter(|s| !s.trim().is_empty())
        .map(str::to_string)
}
