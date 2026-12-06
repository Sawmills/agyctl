//! Operational commands: `doctor`, `rate`, `state cap`, and secret-linted `sync`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Result, bail};
use comfy_table::{Cell, Table, presets::UTF8_FULL};
use serde::Serialize;

use crate::ansi;
use crate::auth::keyring::{KeyringBackend, SystemKeyring};
use crate::config::AppPaths;
use crate::quota::status_json::{CheckStatus, DoctorCheck, DoctorDocument, SCHEMA_VERSION};
use crate::relay::ca::RelayCa;
use crate::relay::classify::FailureClass;
use crate::relay::evidence::read_recent_evidence;
use crate::state_cap::{StateCapConfig, dir_size, run_state_cap};
use crate::store::ProfileStore;

/// Diagnose `agy` CLI, OS keyring, Antigravity 2.0 App / IDE surfaces, relay CA, account server,
/// and local `~/.gemini` state size.
pub async fn run_doctor(paths: &AppPaths, json: bool) -> Result<()> {
    let mut checks = Vec::new();

    // 1. Antigravity CLI binary
    match Command::new("agy").arg("--version").output() {
        Ok(out) if out.status.success() => {
            let ver = String::from_utf8_lossy(&out.stdout).trim().to_string();
            checks.push(DoctorCheck {
                name: "agy-cli".to_string(),
                status: CheckStatus::Ok,
                summary: format!("Antigravity CLI: {ver}"),
                fix: None,
            });
        }
        _ => {
            checks.push(DoctorCheck {
                name: "agy-cli".to_string(),
                status: CheckStatus::Error,
                summary: "Antigravity CLI (`agy`) not found on PATH".to_string(),
                fix: Some(
                    "Install Antigravity CLI: https://antigravity.google/download".to_string(),
                ),
            });
        }
    }

    // 2. OS Keyring & active session
    let keyring = SystemKeyring::new(&paths.gemini_dir);
    match keyring.read_active() {
        Ok(env) => {
            let email = if env.id_token_email.is_empty() {
                "<unknown>"
            } else {
                &env.id_token_email
            };
            let has_refresh = !env.token.refresh_token.is_empty();
            checks.push(DoctorCheck {
                name: "keyring".to_string(),
                status: CheckStatus::Ok,
                summary: format!(
                    "{}: signed in as {email} ({}, refresh_token={})",
                    keyring.backend_label(),
                    env.parsed_auth_method().display_name(),
                    if has_refresh {
                        "present"
                    } else {
                        "access-only"
                    }
                ),
                fix: None,
            });
        }
        Err(err) => {
            checks.push(DoctorCheck {
                name: "keyring".to_string(),
                status: CheckStatus::Warn,
                summary: format!("{}: {err}", keyring.backend_label()),
                fix: Some(
                    "Run `agy` to sign in or `agyctl use <alias>` to activate a profile"
                        .to_string(),
                ),
            });
        }
    }

    // 3. Local profiles
    let store = ProfileStore::new(paths.clone());
    let local_count = store.list().map(|v| v.len()).unwrap_or(0);
    checks.push(DoctorCheck {
        name: "local-profiles".to_string(),
        status: CheckStatus::Ok,
        summary: format!(
            "Local profiles: {local_count} saved in {}",
            paths.profiles_dir().display()
        ),
        fix: None,
    });

    // 4. Loopback relay CA
    match RelayCa::load_or_create(&paths.ca_dir()) {
        Ok(ca) => checks.push(DoctorCheck {
            name: "relay-ca".to_string(),
            status: CheckStatus::Ok,
            summary: format!("Relay CA ready at {}", ca.cert_path().display()),
            fix: None,
        }),
        Err(err) => checks.push(DoctorCheck {
            name: "relay-ca".to_string(),
            status: CheckStatus::Error,
            summary: format!("Relay CA error: {err}"),
            fix: Some("Check permissions on ~/.agyctl/ca/".to_string()),
        }),
    }

    // 5. Account server & app-auth
    #[cfg(feature = "central")]
    if let Ok(Some(conn)) = crate::central::client::ServerConnection::load(paths) {
        let client = crate::central::client::CentralClient::from_connection(&conn);
        match client.check_ready().await {
            Ok(_) => {
                let count = client.list_accounts().await.map(|a| a.len()).unwrap_or(0);
                checks.push(DoctorCheck {
                    name: "account-server".to_string(),
                    status: CheckStatus::Ok,
                    summary: format!(
                        "Connected to {} as {} ({count} accounts)",
                        conn.server_url, conn.user
                    ),
                    fix: None,
                });
            }
            Err(err) => checks.push(DoctorCheck {
                name: "account-server".to_string(),
                status: CheckStatus::Error,
                summary: format!("Account server {} unreachable: {err}", conn.server_url),
                fix: Some("Verify network connectivity or re-run `agyctl connect`".to_string()),
            }),
        }
        if let Ok(Some(aa)) = crate::central::app_auth::AppAuthConfig::load(paths) {
            checks.push(DoctorCheck {
                name: "app-auth".to_string(),
                status: CheckStatus::Ok,
                summary: format!(
                    "Antigravity App/IDE app-auth enabled for `{}` (interval {}s)",
                    aa.account_alias, aa.refresh_interval_secs
                ),
                fix: None,
            });
        }
    } else {
        checks.push(DoctorCheck {
            name: "account-server".to_string(),
            status: CheckStatus::Ok,
            summary: "Mode: local-only (not connected to agyctl-central)".to_string(),
            fix: None,
        });
    }

    // 6. Local Antigravity state footprint
    let cli_bytes = dir_size(&paths.agy_cli_dir());
    let app_bytes = dir_size(&paths.agy_app_dir());
    let total_mib = (cli_bytes + app_bytes) as f64 / (1024.0 * 1024.0);
    let state_status = if total_mib > 4096.0 {
        CheckStatus::Warn
    } else {
        CheckStatus::Ok
    };
    checks.push(DoctorCheck {
        name: "antigravity-state".to_string(),
        status: state_status,
        summary: format!(
            "~/.gemini state: {:.1} MiB (cli={:.1} MiB, app={:.1} MiB)",
            total_mib,
            cli_bytes as f64 / (1024.0 * 1024.0),
            app_bytes as f64 / (1024.0 * 1024.0)
        ),
        fix: (state_status == CheckStatus::Warn).then(|| {
            "Run `agyctl state cap --max-bytes 2147483648 --apply` to compact cold state"
                .to_string()
        }),
    });

    let ok = checks.iter().all(|c| c.status != CheckStatus::Error);
    let doc = DoctorDocument {
        schema_version: SCHEMA_VERSION,
        ok,
        checks,
    };

    if json {
        println!("{}", serde_json::to_string_pretty(&doc)?);
        return Ok(());
    }

    for c in &doc.checks {
        let icon = match c.status {
            CheckStatus::Ok => ansi::green("✔"),
            CheckStatus::Warn => ansi::yellow("⚠"),
            CheckStatus::Error => ansi::red("✖"),
        };
        println!("{icon} {}", c.summary);
        if let Some(fix) = &c.fix {
            println!("  fix: {fix}");
        }
    }
    Ok(())
}

#[derive(Debug, Default, Serialize)]
struct RateBucketStats {
    requests: usize,
    ok_2xx: usize,
    rate_limit_429: usize,
    quota_exhausted: usize,
    overload_503: usize,
    auth_errors: usize,
}

/// Summarize per-account requests, 429s, quota exhaustions, and 503 overloads from relay evidence
/// and local `cli-*.log` files.
pub fn run_rate(paths: &AppPaths, minutes: u32, json: bool) -> Result<()> {
    let mut by_alias: BTreeMap<String, RateBucketStats> = BTreeMap::new();

    // 1. Sanitized relay telemetry
    for rec in read_recent_evidence(&paths.relay_dir(), minutes) {
        let entry = by_alias.entry(rec.alias).or_default();
        entry.requests += 1;
        match rec.class {
            FailureClass::Ok => entry.ok_2xx += 1,
            FailureClass::RpmRateLimit => entry.rate_limit_429 += 1,
            FailureClass::Quota5hExhausted | FailureClass::QuotaWeeklyExhausted => {
                entry.rate_limit_429 += 1;
                entry.quota_exhausted += 1;
            }
            FailureClass::ModelOverload503 => entry.overload_503 += 1,
            FailureClass::AuthExpired401 | FailureClass::EntitlementDenied403 => {
                entry.auth_errors += 1;
            }
            _ => {}
        }
    }

    // 2. Scan recent `~/.gemini/antigravity-cli/log/cli-*.log` for unmanaged direct 429s
    if let Ok(entries) = std::fs::read_dir(paths.agy_cli_logs_dir()) {
        let mut logs: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("log"))
            .collect();
        logs.sort();
        for log_path in logs.into_iter().rev().take(3) {
            if let Ok(text) = std::fs::read_to_string(&log_path) {
                let mut direct_429 = 0usize;
                for line in text.lines() {
                    if line.contains("RESOURCE_EXHAUSTED") || line.contains("status 429") {
                        direct_429 += 1;
                    }
                }
                if direct_429 > 0 {
                    let e = by_alias.entry("direct-cli-log".to_string()).or_default();
                    e.rate_limit_429 += direct_429;
                }
            }
        }
    }

    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "schema_version": SCHEMA_VERSION,
                "minutes": minutes,
                "accounts": by_alias,
            }))?
        );
        return Ok(());
    }

    if by_alias.is_empty() {
        println!("No relay or rate-limit events recorded in the last {minutes}m.");
        return Ok(());
    }

    let mut table = Table::new();
    table.load_preset(UTF8_FULL).set_header(vec![
        "Account",
        "Requests",
        "2xx",
        "429s",
        "Quota Exhausted",
        "503 Overload",
        "Auth Err",
    ]);
    for (alias, s) in by_alias {
        table.add_row(vec![
            Cell::new(alias),
            Cell::new(s.requests),
            Cell::new(s.ok_2xx),
            Cell::new(s.rate_limit_429),
            Cell::new(s.quota_exhausted),
            Cell::new(s.overload_503),
            Cell::new(s.auth_errors),
        ]);
    }
    println!("{table}");
    Ok(())
}

pub fn run_state_cap_cmd(
    paths: &AppPaths,
    max_bytes: u64,
    older_than_days: u64,
    apply: bool,
    json: bool,
) -> Result<()> {
    let report = run_state_cap(
        paths,
        &StateCapConfig {
            max_bytes,
            older_than_days,
            apply,
        },
    )?;

    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(());
    }

    println!(
        "Antigravity state cap ({}): {:.1} MiB -> {:.1} MiB (cap: {:.1} MiB, active locks: {})",
        if report.applied { "APPLIED" } else { "DRY RUN" },
        report.total_bytes_before as f64 / (1024.0 * 1024.0),
        report.total_bytes_after as f64 / (1024.0 * 1024.0),
        report.max_bytes as f64 / (1024.0 * 1024.0),
        report.active_conversation_locks
    );
    if !report.sqlite_checkpointed.is_empty() {
        println!(
            "  SQLite WAL checkpoint: {} db(s)",
            report.sqlite_checkpointed.len()
        );
    }
    if !report.compressed_files.is_empty() {
        println!("  Cold files compressed: {}", report.compressed_files.len());
    }
    Ok(())
}

/// Secret-linted cross-machine customization export/import for `~/.gemini/config/`
/// (`skills/`, `mcp_config.json`, non-secret `settings.json`).
pub fn run_sync_export(paths: &AppPaths, dest_dir: &Path) -> Result<()> {
    std::fs::create_dir_all(dest_dir)?;
    let mut copied = 0usize;

    let settings = paths.agy_cli_settings_file();
    if settings.exists() {
        let raw = std::fs::read_to_string(&settings)?;
        lint_no_secrets(&raw, &settings)?;
        std::fs::write(dest_dir.join("cli-settings.json"), raw)?;
        copied += 1;
    }

    let mcp = paths.agy_config_dir().join("mcp_config.json");
    if mcp.exists() {
        let raw = std::fs::read_to_string(&mcp)?;
        lint_no_secrets(&raw, &mcp)?;
        std::fs::write(dest_dir.join("mcp_config.json"), raw)?;
        copied += 1;
    }

    let skills_src = paths.agy_config_dir().join("skills");
    if skills_src.exists() {
        let skills_dst = dest_dir.join("skills");
        copy_dir_linted(&skills_src, &skills_dst, &mut copied)?;
    }

    println!(
        "Exported {copied} secret-linted customization file(s) to {}",
        dest_dir.display()
    );
    Ok(())
}

pub fn run_sync_import(paths: &AppPaths, src_dir: &Path) -> Result<()> {
    if !src_dir.exists() {
        bail!(
            "sync source directory does not exist: {}",
            src_dir.display()
        );
    }
    let mut imported = 0usize;

    let cli_settings = src_dir.join("cli-settings.json");
    if cli_settings.exists() {
        let raw = std::fs::read_to_string(&cli_settings)?;
        lint_no_secrets(&raw, &cli_settings)?;
        crate::config::atomic_write_private(&paths.agy_cli_settings_file(), raw.as_bytes())?;
        imported += 1;
    }

    let mcp = src_dir.join("mcp_config.json");
    if mcp.exists() {
        let raw = std::fs::read_to_string(&mcp)?;
        lint_no_secrets(&raw, &mcp)?;
        crate::config::atomic_write_private(
            &paths.agy_config_dir().join("mcp_config.json"),
            raw.as_bytes(),
        )?;
        imported += 1;
    }

    let skills_src = src_dir.join("skills");
    if skills_src.exists() {
        copy_dir_linted(
            &skills_src,
            &paths.agy_config_dir().join("skills"),
            &mut imported,
        )?;
    }

    println!(
        "Imported {imported} customization file(s) from {}",
        src_dir.display()
    );
    Ok(())
}

fn copy_dir_linted(src: &Path, dst: &Path, count: &mut usize) -> Result<()> {
    std::fs::create_dir_all(dst)?;
    for entry in std::fs::read_dir(src)? {
        let entry = entry?;
        let p = entry.path();
        let target = dst.join(entry.file_name());
        if p.is_dir() {
            copy_dir_linted(&p, &target, count)?;
        } else if p.is_file() {
            if let Ok(text) = std::fs::read_to_string(&p) {
                lint_no_secrets(&text, &p)?;
                std::fs::write(&target, text)?;
            } else {
                std::fs::copy(&p, &target)?;
            }
            *count += 1;
        }
    }
    Ok(())
}

fn lint_no_secrets(text: &str, path: &Path) -> Result<()> {
    const FORBIDDEN: &[&str] = &[
        "ya29.",
        "1//0",
        "AIzaSy",
        "BEGIN PRIVATE KEY",
        "BEGIN RSA PRIVATE KEY",
        "refresh_token",
    ];
    for needle in FORBIDDEN {
        if text.contains(needle) {
            bail!(
                "refusing to sync {}: detected potential secret marker `{needle}`",
                path.display()
            );
        }
    }
    Ok(())
}
