//! Isolated per-account `$HOME` provisioning for running the **unmodified `agy` CLI**
//! concurrently across multiple accounts with zero TLS interception and zero host keyring mutation.
//!
//! Layout for `~/.agyctl/exec-homes/<alias>/` (and `login-homes/<alias>/`):
//! - Symlinks every top-level entry of the user's real `$HOME` except `.gemini`
//! - Symlinks every entry of `~/.gemini` except `antigravity-cli` and `jetski-standalone-oauth-token`
//! - Symlinks every entry of `~/.gemini/antigravity-cli` except `antigravity-oauth-token`,
//!   `oauth_token.json`, and `daemon`
//! - Seeds `.gemini/antigravity-cli/antigravity-oauth-token` as a real `0600` file
//! - Never replaces an entry that already exists in the isolated home
//!
//! Launching unmodified `agy` with `HOME=<isolated_home>` and `AGY_CLI_FORCE_FILE_TOKEN_STORAGE=1`
//! directs `agy`'s built-in `compositeTokenStorage` to read and refresh only that account's
//! `antigravity-oauth-token` file over standard TLS directly with Google while sharing conversations,
//! skills, rules, MCP servers, `.gitconfig`, and `.ssh` seamlessly via symlinks — without touching
//! the host OS keyring (even when macOS Keychain is unlocked) and without spoofing `SSH_CONNECTION`.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result};

use crate::auth::AntigravityKeyringEnvelope;
use crate::config::{AppPaths, atomic_write_private, ensure_private_dir, validate_alias};
use crate::store::ProfileStore;

/// Official filename read by unmodified `agy` CLI when using legacy file-based token storage.
pub const AGY_OAUTH_TOKEN_FILE: &str = "antigravity-oauth-token";

/// Official filename read/written by unmodified `agy` v1.5.32+ for unified file-based token storage.
pub const AGY_OAUTH_TOKEN_FILE_UNIFIED: &str = "antigravity-oauth-token-unified";

/// Session marker written beside `antigravity-oauth-token-unified` by `agy` v1.5.32+.
pub const AGY_OAUTH_TOKEN_UNIFIED_SESSION_FILE: &str = "antigravity-oauth-token-unified-session";

/// Unified session marker stored under `~/.gemini/` by `agy` v1.5.32+.
pub const AGY_GEMINI_UNIFIED_SESSION_FILE: &str = "antigravity-unified-session";

/// Official `agy` CLI environment variable (`codeassistclient.forceFileFromEnv`) that forces
/// `compositeTokenStorage` to use `$HOME/.gemini/antigravity-cli/antigravity-oauth-token`
/// instead of reading or mutating the host OS keyring (macOS Keychain / Linux Secret Service).
///
/// Starting in `agy` 1.5.16, setting `SSH_CONNECTION` alone no longer bypasses an unlocked macOS
/// login Keychain and also triggers SSH-specific terminal/browser fallbacks.
pub const AGY_FORCE_FILE_TOKEN_STORAGE_ENV: &str = "AGY_CLI_FORCE_FILE_TOKEN_STORAGE";

/// Prepared isolated home directory for running unmodified `agy` against a single profile.
#[derive(Debug, Clone)]
pub struct IsolatedHome {
    pub home_dir: PathBuf,
    pub gemini_dir: PathBuf,
    pub token_file: PathBuf,
}

impl IsolatedHome {
    /// Apply environment variables so unmodified `agy` runs isolated inside this home.
    pub fn apply_env(&self, cmd: &mut Command) {
        cmd.env("HOME", &self.home_dir)
            .env(AGY_FORCE_FILE_TOKEN_STORAGE_ENV, "1");
    }

    /// Path to the `agy` v1.5.32+ unified token file inside this isolated home.
    pub fn unified_token_file(&self) -> PathBuf {
        self.gemini_dir
            .join("antigravity-cli")
            .join(AGY_OAUTH_TOKEN_FILE_UNIFIED)
    }

    /// Read the freshest token file (`antigravity-oauth-token-unified`, `antigravity-oauth-token`,
    /// or legacy `oauth_token.json`) from this isolated home, if present.
    pub fn read_token(&self) -> Result<Option<AntigravityKeyringEnvelope>> {
        let unified_path = self.unified_token_file();
        let candidates = [
            &unified_path,
            &self.token_file,
            &self
                .gemini_dir
                .join("antigravity-cli")
                .join("oauth_token.json"),
        ];
        let mut best: Option<AntigravityKeyringEnvelope> = None;
        let mut last_err = None;
        for path in candidates {
            if !path.exists() {
                continue;
            }
            match fs::read_to_string(path)
                .with_context(|| format!("read {}", path.display()))
                .and_then(|raw| {
                    AntigravityKeyringEnvelope::decode_keyring_raw(&raw)
                        .with_context(|| format!("parse {}", path.display()))
                }) {
                Ok(env) => {
                    best = Some(match best {
                        // Earlier candidates (unified) win on equal/unknown expiry.
                        Some(current) if !env.token.is_newer_than(&current.token) => current,
                        _ => env,
                    });
                }
                Err(err) => last_err = Some(err),
            }
        }
        if best.is_some() {
            Ok(best)
        } else if let Some(err) = last_err {
            Err(err)
        } else {
            Ok(None)
        }
    }
}

/// Provision `~/.agyctl/exec-homes/<alias>/` seeded with `envelope`'s token file.
pub fn provision_exec_home(
    paths: &AppPaths,
    alias: &str,
    envelope: &AntigravityKeyringEnvelope,
) -> Result<IsolatedHome> {
    validate_alias(alias)?;
    let root = paths.exec_homes_dir().join(alias);
    let home = setup_symlink_tree(paths, &root)?;

    let mut normalized = envelope.clone();
    normalized.auth_method = envelope.parsed_auth_method().as_envelope_str().to_string();
    let bytes = serde_json::to_vec_pretty(&normalized).context("serialize token envelope")?;

    let unified_path = home.unified_token_file();
    // Always seed `antigravity-oauth-token` so pre-1.5.32 `agy` binaries (e.g., 1.5.31 on Linux
    // devboxes) can read unified profiles pulled via E2EE. When the envelope is unified, also seed
    // `antigravity-oauth-token-unified` for `agy` 1.5.32+; otherwise clear any stale unified file
    // so `agy` 1.5.32+ does not stay shadowed by a previous unified session.
    atomic_write_private(&home.token_file, &bytes)
        .with_context(|| format!("seed {}", home.token_file.display()))?;
    if envelope.is_unified() {
        atomic_write_private(&unified_path, &bytes)
            .with_context(|| format!("seed {}", unified_path.display()))?;
    } else {
        remove_if_present(&unified_path);
        remove_if_present(
            &home
                .gemini_dir
                .join("antigravity-cli")
                .join(AGY_OAUTH_TOKEN_UNIFIED_SESSION_FILE),
        );
    }

    Ok(home)
}

/// Provision `~/.agyctl/login-homes/<alias>/` with an empty token slot for interactive `agy` sign-in.
pub fn provision_login_home(paths: &AppPaths, alias: &str) -> Result<IsolatedHome> {
    validate_alias(alias)?;
    let root = paths.login_homes_dir().join(alias);
    let home = setup_symlink_tree(paths, &root)?;
    let cli_dir = home.gemini_dir.join("antigravity-cli");
    for path in [
        home.token_file.clone(),
        home.unified_token_file(),
        cli_dir.join(AGY_OAUTH_TOKEN_UNIFIED_SESSION_FILE),
        cli_dir.join("oauth_token.json"),
        home.gemini_dir.join(AGY_GEMINI_UNIFIED_SESSION_FILE),
    ] {
        remove_if_present(&path);
    }
    Ok(home)
}

fn remove_if_present(path: &Path) {
    if path.exists() || path.symlink_metadata().is_ok() {
        let _ = fs::remove_file(path);
    }
}

/// Capture any token refreshed/rotated by unmodified `agy` back into `~/.agyctl/profiles/<alias>.json`.
/// Never overwrites a saved profile with an older token.
pub fn capture_rotated_token(paths: &AppPaths, alias: &str, home: &IsolatedHome) {
    let Ok(Some(captured)) = home.read_token() else {
        return;
    };
    let store = ProfileStore::new(paths.clone());
    let _ = store.capture_rotated_token(alias, captured);
}

fn setup_symlink_tree(paths: &AppPaths, root: &Path) -> Result<IsolatedHome> {
    ensure_private_dir(root).with_context(|| format!("create {}", root.display()))?;

    // 1. Symlink top-level `$HOME` entries except `.gemini` (and `.agyctl` to avoid self-recursion).
    symlink_dir_entries(&paths.home_dir, root, &[".gemini", ".agyctl"])?;

    // 2. Symlink `~/.gemini` entries except `antigravity-cli` and standalone/unified token markers.
    let iso_gemini = root.join(".gemini");
    ensure_private_dir(&iso_gemini).with_context(|| format!("create {}", iso_gemini.display()))?;
    remove_if_symlink(&iso_gemini.join(AGY_GEMINI_UNIFIED_SESSION_FILE));
    symlink_dir_entries(
        &paths.gemini_dir,
        &iso_gemini,
        &[
            "antigravity-cli",
            "jetski-standalone-oauth-token",
            AGY_GEMINI_UNIFIED_SESSION_FILE,
        ],
    )?;

    // 3. Symlink `~/.gemini/antigravity-cli` entries except token files and shared daemon dir.
    let iso_cli = iso_gemini.join("antigravity-cli");
    ensure_private_dir(&iso_cli).with_context(|| format!("create {}", iso_cli.display()))?;
    for name in [
        AGY_OAUTH_TOKEN_FILE,
        AGY_OAUTH_TOKEN_FILE_UNIFIED,
        AGY_OAUTH_TOKEN_UNIFIED_SESSION_FILE,
        "oauth_token.json",
    ] {
        remove_if_symlink(&iso_cli.join(name));
    }
    let real_cli = paths.agy_cli_dir();
    symlink_dir_entries(
        &real_cli,
        &iso_cli,
        &[
            AGY_OAUTH_TOKEN_FILE,
            AGY_OAUTH_TOKEN_FILE_UNIFIED,
            AGY_OAUTH_TOKEN_UNIFIED_SESSION_FILE,
            "oauth_token.json",
            "daemon",
        ],
    )?;

    Ok(IsolatedHome {
        home_dir: root.to_path_buf(),
        gemini_dir: iso_gemini,
        token_file: iso_cli.join(AGY_OAUTH_TOKEN_FILE),
    })
}

fn remove_if_symlink(path: &Path) {
    if path
        .symlink_metadata()
        .is_ok_and(|meta| meta.file_type().is_symlink())
    {
        let _ = fs::remove_file(path);
    }
}

fn symlink_dir_entries(src_dir: &Path, dst_dir: &Path, skip_names: &[&str]) -> Result<()> {
    let Ok(entries) = fs::read_dir(src_dir) else {
        return Ok(());
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if skip_names.contains(&name_str) {
            continue;
        }
        let target = entry.path();
        let link_path = dst_dir.join(&name);
        // Never replace an entry that already exists in the isolated home.
        if link_path.symlink_metadata().is_ok() {
            continue;
        }
        #[cfg(unix)]
        {
            let _ = std::os::unix::fs::symlink(&target, &link_path);
        }
        #[cfg(windows)]
        {
            if target.is_dir() {
                let _ = std::os::windows::fs::symlink_dir(&target, &link_path);
            } else {
                let _ = std::os::windows::fs::symlink_file(&target, &link_path);
            }
        }
    }
    Ok(())
}
