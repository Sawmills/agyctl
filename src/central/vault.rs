//! AES-256-GCM symmetric cipher for stateless SSO session cookies and SHA-256 machine token hashing.
//!
//! `agyctl-central` never stores or encrypts Google Antigravity OAuth tokens.

use std::fs;
use std::path::Path;

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rand::RngCore;
use sha2::{Digest, Sha256};

use crate::config::atomic_write_private;
use crate::error::CentralError;

/// Symmetric AES-256-GCM cipher used for sealing stateless SSO cookies and OIDC login state.
#[derive(Clone)]
pub struct VaultCipher {
    key: [u8; 32],
}

impl VaultCipher {
    /// Derive a 32-byte key from raw bytes (accepts exact 32 bytes, 64-char hex, or SHA-256 of passphrase).
    pub fn from_raw_bytes(raw: &[u8]) -> Result<Self, CentralError> {
        let trimmed = raw.trim_ascii();
        if trimmed.is_empty() {
            return Err(CentralError::Vault("session key is empty".to_string()));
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

    /// Load a session key from disk.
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

    /// Seal any JSON-serializable payload with AES-256-GCM using URL-safe base64 (cookie-safe).
    pub fn seal_json<T: serde::Serialize>(&self, value: &T) -> Result<String, CentralError> {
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

/// Generate a cryptographically random URL-safe secret token (used for machine bearer tokens and enrollment codes).
pub fn generate_secret_token(prefix: &str) -> String {
    let mut buf = [0u8; 24];
    rand::thread_rng().fill_bytes(&mut buf);
    format!("{prefix}{}", URL_SAFE_NO_PAD.encode(buf))
}
