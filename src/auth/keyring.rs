//! Cross-platform OS keyring and SSH file-store adapter for Antigravity credentials.
//!
//! Reads and writes the exact `service="gemini"`, `account="antigravity"` slot with
//! `zalando/go-keyring`'s `go-keyring-base64:` encoding so `agy` CLI, Antigravity 2.0 App,
//! and IDE extensions stay seamlessly in sync.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;

use crate::auth::{AGY_KEYRING_ACCOUNT, AGY_KEYRING_SERVICE, AntigravityKeyringEnvelope};
use crate::config::{atomic_write_private, lock_unpoisoned};
use crate::error::KeyringError;

/// Abstraction over the live Antigravity credential store (real OS keyring or in-memory test double).
pub trait KeyringBackend: Send + Sync {
    /// Read the currently active Antigravity envelope.
    fn read_active(&self) -> Result<AntigravityKeyringEnvelope, KeyringError>;

    /// Atomically replace the active Antigravity envelope (offline, zero network calls).
    fn write_active(&self, envelope: &AntigravityKeyringEnvelope) -> Result<(), KeyringError>;

    /// Delete the active Antigravity envelope, if present.
    fn delete_active(&self) -> Result<(), KeyringError>;

    /// Short description of which backing store is active (for `agyctl doctor`).
    fn backend_label(&self) -> &'static str;
}

/// Real OS keyring adapter (macOS Keychain, Linux Secret Service, plus SSH file fallback).
#[derive(Debug, Clone)]
pub struct SystemKeyring {
    file_fallback_path: PathBuf,
    prefer_file_fallback: bool,
    file_only: bool,
}

fn is_force_file_token_storage_env() -> bool {
    std::env::var(crate::isolated_home::AGY_FORCE_FILE_TOKEN_STORAGE_ENV)
        .ok()
        .is_some_and(|v| {
            let trimmed = v.trim();
            trimmed == "1" || trimmed.eq_ignore_ascii_case("true")
        })
}

impl SystemKeyring {
    /// Create a system keyring adapter anchored at `gemini_dir` (for SSH/headless file fallback).
    pub fn new(gemini_dir: &Path) -> Self {
        let file_only = std::env::var_os("AGYCTL_USE_FILE_KEYRING").is_some()
            || is_force_file_token_storage_env();
        let prefer_file_fallback = file_only || std::env::var_os("SSH_CONNECTION").is_some();
        Self {
            file_fallback_path: gemini_dir
                .join("antigravity-cli")
                .join(crate::isolated_home::AGY_OAUTH_TOKEN_FILE),
            prefer_file_fallback,
            file_only,
        }
    }

    /// Create a file-only keyring adapter targeting a specific directory (used for isolated login homes).
    pub fn file_only(token_file: PathBuf) -> Self {
        Self {
            file_fallback_path: token_file,
            prefer_file_fallback: true,
            file_only: true,
        }
    }

    fn read_file_fallback(&self) -> Result<AntigravityKeyringEnvelope, KeyringError> {
        let path = if self.file_fallback_path.exists() {
            self.file_fallback_path.clone()
        } else {
            let legacy = self
                .file_fallback_path
                .parent()
                .map(|p| p.join("oauth_token.json"));
            match legacy {
                Some(p) if p.exists() => p,
                _ => return Err(KeyringError::NotFound),
            }
        };
        let raw = std::fs::read_to_string(&path)?;
        AntigravityKeyringEnvelope::decode_keyring_raw(&raw)
    }

    fn write_file_fallback(
        &self,
        envelope: &AntigravityKeyringEnvelope,
    ) -> Result<(), KeyringError> {
        let mut normalized = envelope.clone();
        normalized.auth_method = envelope.parsed_auth_method().as_envelope_str().to_string();
        let encoded = serde_json::to_vec_pretty(&normalized)
            .map_err(|e| KeyringError::MalformedEnvelope(e.to_string()))?;
        atomic_write_private(&self.file_fallback_path, &encoded)?;
        Ok(())
    }

    fn delete_file_fallback(&self) -> Result<(), KeyringError> {
        match std::fs::remove_file(&self.file_fallback_path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(KeyringError::Io(e)),
        }
    }

    #[cfg(target_os = "macos")]
    fn read_os_keyring(&self) -> Result<AntigravityKeyringEnvelope, KeyringError> {
        let out = Command::new("security")
            .args([
                "find-generic-password",
                "-s",
                AGY_KEYRING_SERVICE,
                "-a",
                AGY_KEYRING_ACCOUNT,
                "-w",
            ])
            .output()?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            if stderr.contains("could not be found") || stderr.contains("SecKeychainSearchCopyNext")
            {
                return Err(KeyringError::NotFound);
            }
            return Err(KeyringError::Unavailable(stderr.trim().to_string()));
        }
        let raw = String::from_utf8_lossy(&out.stdout);
        AntigravityKeyringEnvelope::decode_keyring_raw(&raw)
    }

    #[cfg(target_os = "macos")]
    fn write_os_keyring(&self, envelope: &AntigravityKeyringEnvelope) -> Result<(), KeyringError> {
        let encoded = envelope.encode_keyring_raw()?;
        // `-U` atomically updates an existing item or adds a new one.
        let out = Command::new("security")
            .args([
                "add-generic-password",
                "-U",
                "-s",
                AGY_KEYRING_SERVICE,
                "-a",
                AGY_KEYRING_ACCOUNT,
                "-w",
                &encoded,
            ])
            .output()?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            return Err(KeyringError::Unavailable(stderr.trim().to_string()));
        }
        Ok(())
    }

    #[cfg(target_os = "macos")]
    fn delete_os_keyring(&self) -> Result<(), KeyringError> {
        let out = Command::new("security")
            .args([
                "delete-generic-password",
                "-s",
                AGY_KEYRING_SERVICE,
                "-a",
                AGY_KEYRING_ACCOUNT,
            ])
            .output()?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            if stderr.contains("could not be found") {
                return Ok(());
            }
            return Err(KeyringError::Unavailable(stderr.trim().to_string()));
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn read_os_keyring(&self) -> Result<AntigravityKeyringEnvelope, KeyringError> {
        let out = Command::new("secret-tool")
            .args([
                "lookup",
                "service",
                AGY_KEYRING_SERVICE,
                "username",
                AGY_KEYRING_ACCOUNT,
            ])
            .output();
        match out {
            Ok(out) if out.status.success() => {
                let raw = String::from_utf8_lossy(&out.stdout);
                if raw.trim().is_empty() {
                    return Err(KeyringError::NotFound);
                }
                AntigravityKeyringEnvelope::decode_keyring_raw(&raw)
            }
            Ok(out) => {
                let stderr = String::from_utf8_lossy(&out.stderr);
                if stderr.trim().is_empty() {
                    Err(KeyringError::NotFound)
                } else {
                    Err(KeyringError::Unavailable(stderr.trim().to_string()))
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(KeyringError::Unavailable(
                "secret-tool not installed".to_string(),
            )),
            Err(e) => Err(KeyringError::Io(e)),
        }
    }

    #[cfg(target_os = "linux")]
    fn write_os_keyring(&self, envelope: &AntigravityKeyringEnvelope) -> Result<(), KeyringError> {
        use std::io::Write;
        use std::process::Stdio;
        let encoded = envelope.encode_keyring_raw()?;
        let mut child = Command::new("secret-tool")
            .args([
                "store",
                "--label=Antigravity CLI",
                "service",
                AGY_KEYRING_SERVICE,
                "username",
                AGY_KEYRING_ACCOUNT,
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| KeyringError::Unavailable(format!("secret-tool spawn failed: {e}")))?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(encoded.as_bytes())?;
        }
        let out = child.wait_with_output()?;
        if !out.status.success() {
            return Err(KeyringError::Unavailable(
                String::from_utf8_lossy(&out.stderr).trim().to_string(),
            ));
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn delete_os_keyring(&self) -> Result<(), KeyringError> {
        let out = Command::new("secret-tool")
            .args([
                "clear",
                "service",
                AGY_KEYRING_SERVICE,
                "username",
                AGY_KEYRING_ACCOUNT,
            ])
            .output();
        match out {
            Ok(o) if o.status.success() => Ok(()),
            Ok(o) => Err(KeyringError::Unavailable(
                String::from_utf8_lossy(&o.stderr).trim().to_string(),
            )),
            Err(e) => Err(KeyringError::Unavailable(e.to_string())),
        }
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    fn read_os_keyring(&self) -> Result<AntigravityKeyringEnvelope, KeyringError> {
        Err(KeyringError::Unavailable(
            "OS keyring not supported on this platform".to_string(),
        ))
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    fn write_os_keyring(&self, _envelope: &AntigravityKeyringEnvelope) -> Result<(), KeyringError> {
        Err(KeyringError::Unavailable(
            "OS keyring not supported on this platform".to_string(),
        ))
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    fn delete_os_keyring(&self) -> Result<(), KeyringError> {
        Ok(())
    }
}

impl KeyringBackend for SystemKeyring {
    fn read_active(&self) -> Result<AntigravityKeyringEnvelope, KeyringError> {
        if self.file_only {
            return self.read_file_fallback();
        }
        if self.prefer_file_fallback {
            if let Ok(env) = self.read_file_fallback() {
                return Ok(env);
            }
            return self.read_os_keyring();
        }
        match self.read_os_keyring() {
            Ok(env) => Ok(env),
            Err(KeyringError::Unavailable(_)) | Err(KeyringError::NotFound) => {
                self.read_file_fallback()
            }
            Err(e) => Err(e),
        }
    }

    fn write_active(&self, envelope: &AntigravityKeyringEnvelope) -> Result<(), KeyringError> {
        if self.file_only {
            return self.write_file_fallback(envelope);
        }
        if self.prefer_file_fallback {
            self.write_file_fallback(envelope)?;
            // Best-effort mirror to OS keyring if available so local GUI surfaces stay in sync.
            let _ = self.write_os_keyring(envelope);
            return Ok(());
        }
        match self.write_os_keyring(envelope) {
            Ok(()) => {
                // Keep SSH file fallback in sync if it already exists.
                if self.file_fallback_path.exists() {
                    let _ = self.write_file_fallback(envelope);
                }
                Ok(())
            }
            Err(KeyringError::Unavailable(_)) => self.write_file_fallback(envelope),
            Err(e) => Err(e),
        }
    }

    fn delete_active(&self) -> Result<(), KeyringError> {
        let _ = self.delete_file_fallback();
        if self.file_only {
            return Ok(());
        }
        match self.delete_os_keyring() {
            Ok(()) | Err(KeyringError::NotFound) | Err(KeyringError::Unavailable(_)) => Ok(()),
            Err(e) => Err(e),
        }
    }

    fn backend_label(&self) -> &'static str {
        if self.prefer_file_fallback {
            "file-token-store (SSH/headless)"
        } else if cfg!(target_os = "macos") {
            "macOS Keychain (service=gemini, account=antigravity)"
        } else if cfg!(target_os = "linux") {
            "Linux Secret Service (service=gemini, username=antigravity)"
        } else {
            "file-token-store"
        }
    }
}

/// Thread-safe in-memory keyring backend for unit and integration tests.
#[derive(Default)]
pub struct MemoryKeyring {
    slot: Mutex<Option<AntigravityKeyringEnvelope>>,
}

impl MemoryKeyring {
    pub fn empty() -> Self {
        Self::default()
    }

    pub fn with_envelope(envelope: AntigravityKeyringEnvelope) -> Self {
        Self {
            slot: Mutex::new(Some(envelope)),
        }
    }
}

impl KeyringBackend for MemoryKeyring {
    fn read_active(&self) -> Result<AntigravityKeyringEnvelope, KeyringError> {
        lock_unpoisoned(&self.slot)
            .clone()
            .ok_or(KeyringError::NotFound)
    }

    fn write_active(&self, envelope: &AntigravityKeyringEnvelope) -> Result<(), KeyringError> {
        *lock_unpoisoned(&self.slot) = Some(envelope.clone());
        Ok(())
    }

    fn delete_active(&self) -> Result<(), KeyringError> {
        *lock_unpoisoned(&self.slot) = None;
        Ok(())
    }

    fn backend_label(&self) -> &'static str {
        "in-memory (test)"
    }
}
