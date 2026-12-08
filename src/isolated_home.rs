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

/// Official filename read by unmodified `agy` CLI when using file-based token storage.
pub const AGY_OAUTH_TOKEN_FILE: &str = "antigravity-oauth-token";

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

    /// Read the current `antigravity-oauth-token` file from this isolated home, if present.
    pub fn read_token(&self) -> Result<Option<AntigravityKeyringEnvelope>> {
        if !self.token_file.exists() {
            return Ok(None);
        }
        let raw = fs::read_to_string(&self.token_file)
            .with_context(|| format!("read {}", self.token_file.display()))?;
        let env = AntigravityKeyringEnvelope::decode_keyring_raw(&raw)
            .with_context(|| format!("parse {}", self.token_file.display()))?;
        Ok(Some(env))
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
    atomic_write_private(&home.token_file, &bytes)
        .with_context(|| format!("seed {}", home.token_file.display()))?;

    Ok(home)
}

/// Provision `~/.agyctl/login-homes/<alias>/` with an empty token slot for interactive `agy` sign-in.
pub fn provision_login_home(paths: &AppPaths, alias: &str) -> Result<IsolatedHome> {
    validate_alias(alias)?;
    let root = paths.login_homes_dir().join(alias);
    let home = setup_symlink_tree(paths, &root)?;
    if home.token_file.exists() || home.token_file.symlink_metadata().is_ok() {
        let _ = fs::remove_file(&home.token_file);
    }
    Ok(home)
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

    // 2. Symlink `~/.gemini` entries except `antigravity-cli` and standalone token files.
    let iso_gemini = root.join(".gemini");
    ensure_private_dir(&iso_gemini).with_context(|| format!("create {}", iso_gemini.display()))?;
    symlink_dir_entries(
        &paths.gemini_dir,
        &iso_gemini,
        &["antigravity-cli", "jetski-standalone-oauth-token"],
    )?;

    // 3. Symlink `~/.gemini/antigravity-cli` entries except token files and shared daemon dir.
    let iso_cli = iso_gemini.join("antigravity-cli");
    ensure_private_dir(&iso_cli).with_context(|| format!("create {}", iso_cli.display()))?;
    let real_cli = paths.agy_cli_dir();
    symlink_dir_entries(
        &real_cli,
        &iso_cli,
        &[AGY_OAUTH_TOKEN_FILE, "oauth_token.json", "daemon"],
    )?;

    Ok(IsolatedHome {
        home_dir: root.to_path_buf(),
        gemini_dir: iso_gemini,
        token_file: iso_cli.join(AGY_OAUTH_TOKEN_FILE),
    })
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
