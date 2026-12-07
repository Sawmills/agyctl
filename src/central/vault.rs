//! AES-256-GCM envelope vault keeping Google OAuth refresh credentials encrypted at rest.

use std::fs;
use std::path::Path;

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use rand::RngCore;
use sha2::{Digest, Sha256};

use crate::auth::AntigravityKeyringEnvelope;
use crate::config::atomic_write_private;
use crate::error::CentralError;

/// Symmetric AES-256-GCM vault cipher.
#[derive(Clone)]
pub struct VaultCipher {
    key: [u8; 32],
}

impl VaultCipher {
    /// Derive a 32-byte key from raw bytes (accepts exact 32 bytes, 64-char hex, or SHA-256 of passphrase).
    pub fn from_raw_bytes(raw: &[u8]) -> Result<Self, CentralError> {
        let trimmed = raw.trim_ascii();
        if trimmed.is_empty() {
            return Err(CentralError::Vault("vault key is empty".to_string()));
        }
        let key: [u8; 32] = if trimmed.len() == 32 {
            let mut arr = [0u8; 32];
            arr.copy_from_slice(trimmed);
            arr
        } else if trimmed.len() == 64
            && let Ok(decoded) = hex::decode(trimmed)
            && decoded.len() == 32
        {
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&decoded);
            arr
        } else {
            let digest = Sha256::digest(trimmed);
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&digest);
            arr
        };
        Ok(Self { key })
    }

    /// Load a vault key from disk.
    pub fn from_key_file(path: &Path) -> Result<Self, CentralError> {
        let bytes = fs::read(path)
            .map_err(|e| CentralError::Vault(format!("read key file {}: {e}", path.display())))?;
        Self::from_raw_bytes(&bytes)
    }

    /// Generate a fresh random 256-bit hex key file with `0600` permissions.
    pub fn generate_key_file(path: &Path) -> Result<Self, CentralError> {
        let mut raw = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut raw);
        let hex_key = hex::encode(raw);
        atomic_write_private(path, hex_key.as_bytes())
            .map_err(|e| CentralError::Vault(format!("write key file {}: {e}", path.display())))?;
        Ok(Self { key: raw })
    }

    /// Encrypt an `AntigravityKeyringEnvelope` as `v1:<b64(nonce || ciphertext)>`.
    pub fn encrypt_envelope(
        &self,
        envelope: &AntigravityKeyringEnvelope,
    ) -> Result<String, CentralError> {
        let plaintext = serde_json::to_vec(envelope)
            .map_err(|e| CentralError::Vault(format!("serialize envelope: {e}")))?;
        let cipher =
            Aes256Gcm::new_from_slice(&self.key).map_err(|e| CentralError::Vault(e.to_string()))?;
        let mut nonce_bytes = [0u8; 12];
        rand::thread_rng().fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from_slice(&nonce_bytes);
        let ciphertext = cipher
            .encrypt(nonce, plaintext.as_ref())
            .map_err(|e| CentralError::Vault(format!("encrypt failed: {e}")))?;

        let mut combined = Vec::with_capacity(12 + ciphertext.len());
        combined.extend_from_slice(&nonce_bytes);
        combined.extend_from_slice(&ciphertext);
        Ok(format!("v1:{}", BASE64_STD.encode(combined)))
    }

    /// Decrypt an encrypted envelope string (`v1:<b64>` or legacy unprefixed URL-safe sealed JSON).
    pub fn decrypt_envelope(
        &self,
        encoded: &str,
    ) -> Result<AntigravityKeyringEnvelope, CentralError> {
        let Some(b64) = encoded.strip_prefix("v1:") else {
            // Backward-compatible fallback for accounts saved before `v1:` prefixing on web OAuth.
            return self
                .unseal_json::<AntigravityKeyringEnvelope>(encoded)
                .map_err(|_| CentralError::Vault("unsupported ciphertext version".to_string()));
        };
        let combined = BASE64_STD
            .decode(b64)
            .map_err(|e| CentralError::Vault(format!("invalid ciphertext base64: {e}")))?;
        if combined.len() <= 12 {
            return Err(CentralError::Vault("truncated ciphertext".to_string()));
        }
        let (nonce_bytes, ct) = combined.split_at(12);
        let cipher =
            Aes256Gcm::new_from_slice(&self.key).map_err(|e| CentralError::Vault(e.to_string()))?;
        let plaintext = cipher
            .decrypt(Nonce::from_slice(nonce_bytes), ct)
            .map_err(|_| {
                CentralError::Vault("decryption failed (bad key or tampered data)".to_string())
            })?;
        serde_json::from_slice(&plaintext)
            .map_err(|e| CentralError::Vault(format!("decode decrypted envelope: {e}")))
    }

    /// Seal any JSON-serializable payload with AES-256-GCM using URL-safe base64 (cookie-safe).
    pub fn seal_json<T: serde::Serialize>(&self, value: &T) -> Result<String, CentralError> {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let plaintext = serde_json::to_vec(value)
            .map_err(|e| CentralError::Vault(format!("serialize payload: {e}")))?;
        let cipher =
            Aes256Gcm::new_from_slice(&self.key).map_err(|e| CentralError::Vault(e.to_string()))?;
        let mut nonce_bytes = [0u8; 12];
        rand::thread_rng().fill_bytes(&mut nonce_bytes);
        let ciphertext = cipher
            .encrypt(Nonce::from_slice(&nonce_bytes), plaintext.as_ref())
            .map_err(|e| CentralError::Vault(format!("seal failed: {e}")))?;
        let mut combined = Vec::with_capacity(12 + ciphertext.len());
        combined.extend_from_slice(&nonce_bytes);
        combined.extend_from_slice(&ciphertext);
        Ok(URL_SAFE_NO_PAD.encode(combined))
    }

    /// Unseal a URL-safe base64 AES-256-GCM payload back to `T`.
    pub fn unseal_json<T: serde::de::DeserializeOwned>(
        &self,
        encoded: &str,
    ) -> Result<T, CentralError> {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let combined = URL_SAFE_NO_PAD
            .decode(encoded)
            .map_err(|e| CentralError::Vault(format!("invalid sealed base64: {e}")))?;
        if combined.len() <= 12 {
            return Err(CentralError::Vault("truncated sealed payload".to_string()));
        }
        let (nonce_bytes, ct) = combined.split_at(12);
        let cipher =
            Aes256Gcm::new_from_slice(&self.key).map_err(|e| CentralError::Vault(e.to_string()))?;
        let plaintext = cipher
            .decrypt(Nonce::from_slice(nonce_bytes), ct)
            .map_err(|_| CentralError::Vault("unseal failed".to_string()))?;
        serde_json::from_slice(&plaintext)
            .map_err(|e| CentralError::Vault(format!("decode unsealed JSON: {e}")))
    }
}

/// Hash a machine bearer token with SHA-256 for safe database storage.
pub fn hash_machine_token(raw_token: &str) -> String {
    hex::encode(Sha256::digest(raw_token.as_bytes()))
}

/// Generate a cryptographically random URL-safe bearer token.
pub fn generate_secret_token(prefix: &str) -> String {
    let mut bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut bytes);
    format!("{prefix}_{}", hex::encode(bytes))
}
