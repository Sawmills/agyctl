//! Zero-knowledge client-side end-to-end encryption (E2EE) for syncing `SavedProfile` records
//! across a single user's own enrolled machines via `agyctl-central`.
//!
//! Security properties:
//! - Random 256-bit key (`agykey_v1_<base64url>`) stored only on the user's machines (`0600` at
//!   `~/.agyctl/sync.key` or `AGYCTL_SYNC_KEY`). The server never receives or stores the key.
//! - Cipher: `AES-256-GCM` with a fresh 96-bit random nonce per encryption.
//! - Associated Authenticated Data (AAD) binds every ciphertext to `owner_user`, preventing
//!   cross-user blob substitution while allowing same-user alias renames to remain decryptable.
//! - Wire format: `e2ee:v1:<base64url(nonce_12 || ciphertext || gcm_tag_16)>`.
//! - A non-secret 12-hex-char key fingerprint (`e2ee_key_id`) accompanies each blob so machines
//!   configured with a mismatched sync key fail fast with a clear diagnostic.

use std::fmt;
use std::fs;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use anyhow::{Context, Result, bail};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Utc};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::auth::AntigravityKeyringEnvelope;
use crate::auth::identity::AccountIdentity;
use crate::config::{AppPaths, atomic_write_private};
use crate::error::CentralError;
use crate::store::{PlanTier, SavedProfile};

/// Prefix for encoded 256-bit client sync keys (`agykey_v1_<43-char base64url>`).
pub const SYNC_KEY_PREFIX: &str = "agykey_v1_";

/// Optional environment variable overriding `~/.agyctl/sync.key`.
pub const SYNC_KEY_ENV: &str = "AGYCTL_SYNC_KEY";

/// Prefix for version-1 client-encrypted profile blobs stored opaquely on `agyctl-central`.
pub const E2EE_BLOB_PREFIX: &str = "e2ee:v1:";

/// Maximum encoded byte length accepted by `agyctl-central` for an opaque E2EE blob.
pub const MAX_E2EE_BLOB_LEN: usize = 32 * 1024;

/// Current plaintext payload schema version sealed inside `e2ee:v1:` blobs.
pub const E2EE_PAYLOAD_SCHEMA_VERSION: u32 = 1;

const NONCE_LEN: usize = 12;
const GCM_TAG_LEN: usize = 16;

/// Plaintext payload sealed inside an `e2ee:v1:` blob (never visible to `agyctl-central`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct E2eeProfilePayload {
    pub schema_version: u32,
    pub identity: AccountIdentity,
    pub plan_tier: PlanTier,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    pub envelope: AntigravityKeyringEnvelope,
    pub updated_at: DateTime<Utc>,
}

impl E2eeProfilePayload {
    pub fn from_profile(profile: &SavedProfile) -> Self {
        Self {
            schema_version: E2EE_PAYLOAD_SCHEMA_VERSION,
            identity: profile.identity.clone(),
            plan_tier: profile.plan_tier.clone(),
            label: profile.label.clone(),
            envelope: profile.envelope.clone(),
            updated_at: profile.updated_at,
        }
    }
}

/// 256-bit symmetric key owned solely by the user's client machines.
#[derive(Clone, PartialEq, Eq)]
pub struct E2eeSyncKey {
    key: [u8; 32],
}

impl fmt::Debug for E2eeSyncKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("E2eeSyncKey")
            .field("key_id", &self.key_id())
            .field("key", &"<redacted>")
            .finish()
    }
}

impl E2eeSyncKey {
    /// Generate a fresh cryptographically random 256-bit sync key.
    pub fn generate() -> Self {
        let mut key = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut key);
        Self { key }
    }

    /// Parse a key string in `agykey_v1_<base64url>` or 64-character hex format.
    pub fn parse(raw: &str) -> Result<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            bail!("sync key is empty");
        }
        let decoded = if let Some(b64) = trimmed.strip_prefix(SYNC_KEY_PREFIX) {
            URL_SAFE_NO_PAD
                .decode(b64.trim())
                .context("invalid base64url in sync key")?
        } else if trimmed.len() == 64 && trimmed.chars().all(|c| c.is_ascii_hexdigit()) {
            hex::decode(trimmed).context("invalid hex in sync key")?
        } else {
            bail!(
                "invalid sync key format (expected `{SYNC_KEY_PREFIX}<base64url>` from `agyctl sync-key init`)"
            );
        };
        if decoded.len() != 32 {
            bail!(
                "invalid sync key length: expected 32 bytes (256-bit), got {}",
                decoded.len()
            );
        }
        let mut key = [0u8; 32];
        key.copy_from_slice(&decoded);
        Ok(Self { key })
    }

    /// Format this key in canonical `agykey_v1_<base64url>` notation.
    pub fn to_encoded_string(&self) -> String {
        format!("{SYNC_KEY_PREFIX}{}", URL_SAFE_NO_PAD.encode(self.key))
    }

    /// Non-secret 12-hex-character key fingerprint for mismatch diagnostics.
    pub fn key_id(&self) -> String {
        let mut hasher = Sha256::new();
        hasher.update(b"agyctl-e2ee-key-id:v1:");
        hasher.update(self.key);
        let digest = hasher.finalize();
        hex::encode(&digest[..6])
    }

    /// Load the local sync key from `AGYCTL_SYNC_KEY` (if set) or `~/.agyctl/sync.key`.
    pub fn load(paths: &AppPaths) -> Result<Option<Self>> {
        if let Ok(env_val) = std::env::var(SYNC_KEY_ENV) {
            let trimmed = env_val.trim();
            if !trimmed.is_empty() {
                return Self::parse(trimmed)
                    .with_context(|| format!("parse `{SYNC_KEY_ENV}` environment variable"))
                    .map(Some);
            }
        }
        let path = paths.sync_key_file();
        if !path.exists() {
            return Ok(None);
        }
        let raw = fs::read_to_string(&path)
            .with_context(|| format!("read sync key {}", path.display()))?;
        Self::parse(&raw)
            .with_context(|| format!("parse sync key {}", path.display()))
            .map(Some)
    }

    /// Atomically persist this key to `~/.agyctl/sync.key` with `0600` permissions.
    pub fn save(&self, paths: &AppPaths) -> Result<()> {
        let content = format!("{}\n", self.to_encoded_string());
        atomic_write_private(&paths.sync_key_file(), content.as_bytes())
            .with_context(|| format!("write sync key {}", paths.sync_key_file().display()))?;
        Ok(())
    }

    /// Remove `~/.agyctl/sync.key` if present. Returns true if a file was removed.
    pub fn remove(paths: &AppPaths) -> Result<bool> {
        let path = paths.sync_key_file();
        if !path.exists() {
            return Ok(false);
        }
        fs::remove_file(&path).with_context(|| format!("remove sync key {}", path.display()))?;
        Ok(true)
    }

    /// Encrypt a `SavedProfile` client-side with AES-256-GCM bound to `owner_user`.
    pub fn seal_profile(&self, owner_user: &str, profile: &SavedProfile) -> Result<String> {
        let payload = E2eeProfilePayload::from_profile(profile);
        let plaintext = serde_json::to_vec(&payload).context("serialize E2EE profile payload")?;
        let aad = build_aad(owner_user);
        let cipher = Aes256Gcm::new_from_slice(&self.key)
            .map_err(|e| anyhow::anyhow!("init AES-256-GCM cipher: {e}"))?;
        let mut nonce_bytes = [0u8; NONCE_LEN];
        rand::thread_rng().fill_bytes(&mut nonce_bytes);
        let ciphertext = cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: plaintext.as_slice(),
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|e| anyhow::anyhow!("encrypt E2EE profile blob: {e}"))?;
        let mut combined = Vec::with_capacity(NONCE_LEN + ciphertext.len());
        combined.extend_from_slice(&nonce_bytes);
        combined.extend_from_slice(&ciphertext);
        Ok(format!(
            "{E2EE_BLOB_PREFIX}{}",
            URL_SAFE_NO_PAD.encode(combined)
        ))
    }

    /// Decrypt an `e2ee:v1:` blob using this key and verify its `owner_user` AAD binding.
    pub fn unseal_profile(&self, owner_user: &str, blob: &str) -> Result<E2eeProfilePayload> {
        let encoded = blob
            .trim()
            .strip_prefix(E2EE_BLOB_PREFIX)
            .context("unsupported E2EE blob format (missing `e2ee:v1:` prefix)")?;
        let combined = URL_SAFE_NO_PAD
            .decode(encoded)
            .context("invalid base64url in E2EE blob")?;
        if combined.len() <= NONCE_LEN + GCM_TAG_LEN {
            bail!("truncated E2EE profile blob");
        }
        let (nonce_bytes, ct) = combined.split_at(NONCE_LEN);
        let aad = build_aad(owner_user);
        let cipher = Aes256Gcm::new_from_slice(&self.key)
            .map_err(|e| anyhow::anyhow!("init AES-256-GCM cipher: {e}"))?;
        let plaintext = cipher
            .decrypt(
                Nonce::from_slice(nonce_bytes),
                Payload {
                    msg: ct,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| {
                anyhow::anyhow!(
                    "failed to decrypt E2EE profile blob with local sync key `{}` (wrong key or owner mismatch)",
                    self.key_id()
                )
            })?;
        let decoded: E2eeProfilePayload =
            serde_json::from_slice(&plaintext).context("decode decrypted E2EE profile JSON")?;
        if decoded.schema_version != E2EE_PAYLOAD_SCHEMA_VERSION {
            bail!(
                "unsupported E2EE profile payload schema_version {} (expected {E2EE_PAYLOAD_SCHEMA_VERSION})",
                decoded.schema_version
            );
        }
        Ok(decoded)
    }
}

fn build_aad(owner_user: &str) -> String {
    format!("agyctl-e2ee-profile:v1\0{}", owner_user.trim())
}

/// Server-side zero-knowledge structural check for uploaded opaque E2EE blobs.
/// Ensures plaintext credentials are never accepted and bounds blob size.
pub fn validate_opaque_e2ee_blob(blob: &str) -> Result<(), CentralError> {
    if blob.len() > MAX_E2EE_BLOB_LEN {
        return Err(CentralError::Conflict(format!(
            "e2ee_blob exceeds maximum allowed size ({MAX_E2EE_BLOB_LEN} bytes)"
        )));
    }
    let Some(encoded) = blob.strip_prefix(E2EE_BLOB_PREFIX) else {
        return Err(CentralError::Conflict(
            "e2ee_blob must be client-encrypted with `e2ee:v1:` prefix".to_string(),
        ));
    };
    let raw = URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|_| CentralError::Conflict("e2ee_blob contains invalid base64url".to_string()))?;
    if raw.len() <= NONCE_LEN + GCM_TAG_LEN {
        return Err(CentralError::Conflict(
            "e2ee_blob is too short to be valid AES-256-GCM ciphertext".to_string(),
        ));
    }
    Ok(())
}

/// Server-side validation for the non-secret 12-hex-char E2EE key fingerprint.
pub fn validate_e2ee_key_id(key_id: &str) -> Result<(), CentralError> {
    let valid =
        !key_id.is_empty() && key_id.len() <= 32 && key_id.chars().all(|c| c.is_ascii_hexdigit());
    if !valid {
        return Err(CentralError::Conflict(
            "e2ee_key_id must be 1..=32 ASCII hex characters".to_string(),
        ));
    }
    Ok(())
}
