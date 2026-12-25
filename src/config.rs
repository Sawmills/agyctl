//! Path discovery, environment overrides, atomic file I/O, and unpoisoned lock helpers.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, RwLock, RwLockReadGuard, RwLockWriteGuard};

use anyhow::{Context, Result};
use rand::Rng;

/// Environment variable overriding `~/.agyctl` (for tests and isolated deployments).
pub const AGYCTL_HOME_ENV: &str = "AGYCTL_HOME";

/// Environment variable overriding `~/.gemini` (for tests).
pub const GEMINI_HOME_ENV: &str = "AGYCTL_GEMINI_HOME";

/// Environment variable exported to pinned child processes so recovery excludes that alias.
pub const PINNED_ALIAS_ENV: &str = "AGYCTL_PINNED_ALIAS";

/// Opt-in environment variable (`1`/`true`) enabling `--dangerously-skip-permissions` on
/// `agyctl agy` session launches when the caller does not pass an explicit safety flag.
pub const DANGEROUSLY_SKIP_PERMISSIONS_ENV: &str = "AGYCTL_DANGEROUSLY_SKIP_PERMISSIONS";

/// Host-level opt-in launch configuration loaded from `~/.agyctl/config.json`.
#[derive(Debug, Clone, Default, serde::Deserialize)]
pub struct LaunchConfig {
    #[serde(default)]
    pub dangerously_skip_permissions: bool,
}

/// Resolved `agyctl` and Antigravity directory layout.
#[derive(Debug, Clone)]
pub struct AppPaths {
    pub home_dir: PathBuf,
    pub agyctl_dir: PathBuf,
    pub gemini_dir: PathBuf,
}

impl AppPaths {
    /// Discover paths from the current environment.
    pub fn discover() -> Result<Self> {
        let home_dir = dirs::home_dir().context("could not determine user home directory")?;
        let agyctl_dir = match std::env::var_os(AGYCTL_HOME_ENV) {
            Some(v) if !v.is_empty() => PathBuf::from(v),
            _ => home_dir.join(".agyctl"),
        };
        let gemini_dir = match std::env::var_os(GEMINI_HOME_ENV) {
            Some(v) if !v.is_empty() => PathBuf::from(v),
            _ => home_dir.join(".gemini"),
        };
        Ok(Self {
            home_dir,
            agyctl_dir,
            gemini_dir,
        })
    }

    /// Construct explicit paths (used in tests with temporary directories).
    pub fn from_roots(home_dir: PathBuf, agyctl_dir: PathBuf, gemini_dir: PathBuf) -> Self {
        Self {
            home_dir,
            agyctl_dir,
            gemini_dir,
        }
    }

    pub fn profiles_dir(&self) -> PathBuf {
        self.agyctl_dir.join("profiles")
    }

    pub fn login_homes_dir(&self) -> PathBuf {
        self.agyctl_dir.join("login-homes")
    }

    pub fn exec_homes_dir(&self) -> PathBuf {
        self.agyctl_dir.join("exec-homes")
    }

    pub fn active_file(&self) -> PathBuf {
        self.agyctl_dir.join("active.json")
    }

    pub fn history_file(&self) -> PathBuf {
        self.agyctl_dir.join("switch-history.jsonl")
    }

    pub fn statusline_cache_file(&self) -> PathBuf {
        self.agyctl_dir.join("statusline.json")
    }

    pub fn connection_file(&self) -> PathBuf {
        self.agyctl_dir.join("connection.json")
    }

    pub fn sync_key_file(&self) -> PathBuf {
        self.agyctl_dir.join("sync.key")
    }

    pub fn store_lock_file(&self) -> PathBuf {
        self.agyctl_dir.join("store.lock")
    }

    pub fn launch_config_file(&self) -> PathBuf {
        self.agyctl_dir.join("config.json")
    }

    /// Resolve whether this host has explicitly opted into `--dangerously-skip-permissions`
    /// via `~/.agyctl/config.json` or `AGYCTL_DANGEROUSLY_SKIP_PERMISSIONS`.
    /// Defaults to `false` (safe upstream behavior) when unset or unreadable.
    pub fn host_skip_permissions_enabled(&self) -> bool {
        if let Ok(raw) = std::env::var(DANGEROUSLY_SKIP_PERMISSIONS_ENV) {
            let trimmed = raw.trim();
            if trimmed.eq_ignore_ascii_case("1") || trimmed.eq_ignore_ascii_case("true") {
                return true;
            }
            if trimmed.eq_ignore_ascii_case("0") || trimmed.eq_ignore_ascii_case("false") {
                return false;
            }
        }
        let Ok(raw) = fs::read_to_string(self.launch_config_file()) else {
            return false;
        };
        serde_json::from_str::<LaunchConfig>(&raw)
            .map(|cfg| cfg.dangerously_skip_permissions)
            .unwrap_or(false)
    }

    pub fn agy_cli_dir(&self) -> PathBuf {
        self.gemini_dir.join("antigravity-cli")
    }

    pub fn agy_app_dir(&self) -> PathBuf {
        self.gemini_dir.join("antigravity")
    }

    pub fn agy_config_dir(&self) -> PathBuf {
        self.gemini_dir.join("config")
    }

    pub fn agy_cli_settings_file(&self) -> PathBuf {
        self.agy_cli_dir().join("settings.json")
    }

    pub fn agy_cli_logs_dir(&self) -> PathBuf {
        self.agy_cli_dir().join("log")
    }
}

/// Ensure a directory exists with private (`0700` on Unix) permissions.
pub fn ensure_private_dir(path: &Path) -> std::io::Result<()> {
    fs::create_dir_all(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// Atomically write a private file (`0600` on Unix) via a same-directory temporary file,
/// `sync_all`, and `rename`.
pub fn atomic_write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| std::io::Error::other("path has no parent directory"))?;
    ensure_private_dir(parent)?;

    let suffix: u64 = rand::thread_rng().r#gen();
    let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("tmp");
    let tmp_path = parent.join(format!(".{file_name}.{suffix:016x}.tmp"));

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }

    let write_res = (|| -> std::io::Result<()> {
        let mut f = opts.open(&tmp_path)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    #[cfg(unix)]
    if let Ok(dir) = fs::File::open(parent) {
        let _ = dir.sync_all();
    }

    Ok(())
}

/// Acquire a `Mutex` without panicking on poison.
pub fn lock_unpoisoned<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Acquire a `RwLock` for reading without panicking on poison.
pub fn read_unpoisoned<T>(lock: &RwLock<T>) -> RwLockReadGuard<'_, T> {
    lock.read().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Acquire a `RwLock` for writing without panicking on poison.
pub fn write_unpoisoned<T>(lock: &RwLock<T>) -> RwLockWriteGuard<'_, T> {
    lock.write()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Cross-process advisory lock guard on a lock file.
pub struct FileLockGuard {
    _file: fs::File,
}

impl FileLockGuard {
    /// Acquire an exclusive advisory lock on `path`.
    pub fn acquire(path: &Path) -> std::io::Result<Self> {
        if let Some(parent) = path.parent() {
            ensure_private_dir(parent)?;
        }
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(path)?;

        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
            if rc != 0 {
                return Err(std::io::Error::last_os_error());
            }
        }

        Ok(Self { _file: file })
    }
}

/// Return the shared rustls CryptoProvider (`ring` for zero-CMake cross-platform builds).
#[allow(deprecated)]
pub fn default_crypto_provider() -> std::sync::Arc<rustls::crypto::CryptoProvider> {
    std::sync::Arc::new(rustls::crypto::ring::default_provider())
}

/// Validate a profile or server account alias.
pub fn validate_alias(alias: &str) -> Result<(), crate::error::StoreError> {
    let valid = !alias.is_empty()
        && alias.len() <= 64
        && !alias.starts_with('.')
        && !alias.starts_with('-')
        && alias
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '@' | '+'));
    if valid {
        Ok(())
    } else {
        Err(crate::error::StoreError::InvalidAlias(alias.to_string()))
    }
}
