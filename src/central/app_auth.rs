//! `app-auth`: Keeps Antigravity 2.0 App and IDE Extensions (VS Code, JetBrains, Zed, Xcode)
//! authenticated using short-lived access tokens from `agyctl-central` without storing refresh
//! tokens in the developer machine's OS keyring.

#[cfg(target_os = "macos")]
use std::path::PathBuf;
use std::process::Command;

use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::auth::keyring::{KeyringBackend, SystemKeyring};
use crate::central::client::{CentralClient, ServerConnection};
use crate::config::{AppPaths, atomic_write_private};

pub const LAUNCHD_LABEL: &str = "com.sawmills.agyctl.app-auth";

/// Persisted configuration for `agyctl app-auth` (`~/.agyctl/app-auth.json`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppAuthConfig {
    pub account_alias: String,
    pub enabled_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_refreshed_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_expiry: Option<DateTime<Utc>>,
    pub refresh_interval_secs: u64,
}

impl AppAuthConfig {
    pub fn load(paths: &AppPaths) -> Result<Option<Self>> {
        let p = paths.app_auth_file();
        if !p.exists() {
            return Ok(None);
        }
        Ok(Some(serde_json::from_slice(&std::fs::read(p)?)?))
    }

    pub fn save(&self, paths: &AppPaths) -> Result<()> {
        atomic_write_private(&paths.app_auth_file(), &serde_json::to_vec_pretty(self)?)?;
        Ok(())
    }

    pub fn remove(paths: &AppPaths) -> Result<()> {
        let p = paths.app_auth_file();
        if p.exists() {
            std::fs::remove_file(p)?;
        }
        Ok(())
    }
}

/// Perform one refresh cycle: lease an access-only token from `agyctl-central` and write it into
/// the shared OS keyring slot (`service="gemini"`, `account="antigravity"`).
pub async fn refresh_once(paths: &AppPaths, keyring: &dyn KeyringBackend) -> Result<AppAuthConfig> {
    let mut cfg = AppAuthConfig::load(paths)?
        .context("app-auth is not enabled (run `agyctl app-auth enable --account <alias>`)")?;
    let conn = ServerConnection::load(paths)?
        .context("not connected to an account server (run `agyctl connect --server <URL>`)")?;
    let client = CentralClient::from_connection(&conn);
    let access_only = client.lease_token(&cfg.account_alias).await?.access_only();

    keyring.write_active(&access_only)?;
    cfg.last_refreshed_at = Some(Utc::now());
    cfg.token_expiry = access_only.token.expiry;
    cfg.save(paths)?;
    Ok(cfg)
}

/// Enable `app-auth` for `alias`, immediately seed a short-lived access token into the keyring,
/// and install the background refresh timer (`launchd` on macOS, `systemd --user` on Linux).
pub async fn enable(paths: &AppPaths, alias: &str, interval_secs: u64) -> Result<AppAuthConfig> {
    let conn = ServerConnection::load(paths)?
        .context("not connected to an account server (run `agyctl connect --server <URL>`)")?;
    let client = CentralClient::from_connection(&conn);
    let access_only = client.lease_token(alias).await?.access_only();

    let keyring = SystemKeyring::new(&paths.gemini_dir);
    keyring.write_active(&access_only)?;

    let cfg = AppAuthConfig {
        account_alias: alias.to_string(),
        enabled_at: Utc::now(),
        last_refreshed_at: Some(Utc::now()),
        token_expiry: access_only.token.expiry,
        refresh_interval_secs: interval_secs.clamp(60, 2700),
    };
    cfg.save(paths)?;

    install_background_refresher(paths, cfg.refresh_interval_secs)?;
    Ok(cfg)
}

/// Disable `app-auth`, unload the background refresher, and remove the local config.
pub fn disable(paths: &AppPaths) -> Result<()> {
    uninstall_background_refresher(paths)?;
    AppAuthConfig::remove(paths)?;
    Ok(())
}

/// Render a macOS `launchd` plist that runs `agyctl app-auth refresh` periodically.
pub fn render_launchd_plist(binary_path: &str, interval_secs: u64) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>{LAUNCHD_LABEL}</string>
  <key>ProgramArguments</key>
  <array>
    <string>{binary_path}</string>
    <string>app-auth</string>
    <string>refresh</string>
  </array>
  <key>StartInterval</key>
  <integer>{interval_secs}</integer>
  <key>RunAtLoad</key>
  <true/>
</dict>
</plist>
"#
    )
}

/// Render Linux `systemd --user` service + timer units for `agyctl app-auth refresh`.
pub fn render_systemd_units(binary_path: &str, interval_secs: u64) -> (String, String) {
    let service = format!(
        "[Unit]\nDescription=agyctl app-auth short-lived keyring refresher\n\n[Service]\nType=oneshot\nExecStart={binary_path} app-auth refresh\n"
    );
    let timer = format!(
        "[Unit]\nDescription=Periodic agyctl app-auth refresh\n\n[Timer]\nOnBootSec=30s\nOnUnitActiveSec={interval_secs}s\n\n[Install]\nWantedBy=timers.target\n"
    );
    (service, timer)
}

#[cfg(target_os = "macos")]
fn launchd_plist_path(paths: &AppPaths) -> PathBuf {
    paths
        .home_dir
        .join("Library")
        .join("LaunchAgents")
        .join(format!("{LAUNCHD_LABEL}.plist"))
}

fn install_background_refresher(paths: &AppPaths, interval_secs: u64) -> Result<()> {
    let exe = std::env::current_exe()
        .ok()
        .and_then(|p| p.to_str().map(str::to_string))
        .unwrap_or_else(|| "agyctl".to_string());

    #[cfg(target_os = "macos")]
    {
        let plist_path = launchd_plist_path(paths);
        let content = render_launchd_plist(&exe, interval_secs);
        atomic_write_private(&plist_path, content.as_bytes())?;
        let _ = Command::new("launchctl")
            .args(["unload", &plist_path.to_string_lossy()])
            .output();
        let out = Command::new("launchctl")
            .args(["load", "-w", &plist_path.to_string_lossy()])
            .output();
        if let Ok(o) = out
            && !o.status.success()
        {
            let err = String::from_utf8_lossy(&o.stderr);
            if !err.trim().is_empty() {
                eprintln!("note: launchctl load warning: {}", err.trim());
            }
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    {
        let dir = paths.home_dir.join(".config").join("systemd").join("user");
        let (svc, tmr) = render_systemd_units(&exe, interval_secs);
        atomic_write_private(&dir.join("agyctl-app-auth.service"), svc.as_bytes())?;
        atomic_write_private(&dir.join("agyctl-app-auth.timer"), tmr.as_bytes())?;
        let _ = Command::new("systemctl")
            .args(["--user", "daemon-reload"])
            .output();
        let _ = Command::new("systemctl")
            .args(["--user", "enable", "--now", "agyctl-app-auth.timer"])
            .output();
        Ok(())
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = (paths, interval_secs, exe);
        bail!("background app-auth refresher is supported on macOS and Linux");
    }
}

fn uninstall_background_refresher(paths: &AppPaths) -> Result<()> {
    #[cfg(target_os = "macos")]
    {
        let plist_path = launchd_plist_path(paths);
        if plist_path.exists() {
            let _ = Command::new("launchctl")
                .args(["unload", "-w", &plist_path.to_string_lossy()])
                .output();
            let _ = std::fs::remove_file(plist_path);
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    {
        let _ = Command::new("systemctl")
            .args(["--user", "disable", "--now", "agyctl-app-auth.timer"])
            .output();
        let dir = paths.home_dir.join(".config").join("systemd").join("user");
        let _ = std::fs::remove_file(dir.join("agyctl-app-auth.timer"));
        let _ = std::fs::remove_file(dir.join("agyctl-app-auth.service"));
        Ok(())
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = paths;
        bail!("background app-auth refresher is supported on macOS and Linux");
    }
}
