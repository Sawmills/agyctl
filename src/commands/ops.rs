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
use crate::state_cap::{StateCapConfig, dir_size, run_state_cap};
use crate::store::ProfileStore;

/// Diagnose `agy` CLI, OS keyring, isolated exec homes, metadata coordination server,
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

    // 3. Local profiles & isolated exec homes
    let store = ProfileStore::new(paths.clone());
    let local_count = store.list().map(|v| v.len()).unwrap_or(0);
    checks.push(DoctorCheck {
        name: "local-profiles".to_string(),
        status: CheckStatus::Ok,
        summary: format!(
            "Local profiles: {local_count} saved in {} (isolated exec homes in {})",
            paths.profiles_dir().display(),
            paths.exec_homes_dir().display()
        ),
        fix: None,
    });

    // 4. Metadata coordination server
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
                        "Connected to {} as {} ({count} synced accounts, metadata-only)",
                        conn.server_url, conn.user
                    ),
                    fix: None,
                });
            }
            Err(err) => checks.push(DoctorCheck {
                name: "account-server".to_string(),
                status: CheckStatus::Error,
                summary: format!("Coordination server {} unreachable: {err}", conn.server_url),
                fix: Some("Verify network connectivity or re-run `agyctl connect`".to_string()),
            }),
        }
    } else {
        checks.push(DoctorCheck {
            name: "account-server".to_string(),
            status: CheckStatus::Ok,
            summary: "Mode: local-only (not connected to agyctl-central)".to_string(),
            fix: None,
        });
    }

    // 5. Local Antigravity state footprint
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
    rate_limit_429: usize,
    overload_503: usize,
}

/// Summarize recent 429s and 503 overloads observed in local `agy` CLI log files
/// (`~/.gemini/antigravity-cli/log/*.log`).
pub fn run_rate(paths: &AppPaths, minutes: u32, json: bool) -> Result<()> {
    let mut by_source: BTreeMap<String, RateBucketStats> = BTreeMap::new();

    if let Ok(entries) = std::fs::read_dir(paths.agy_cli_logs_dir()) {
        let mut logs: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("log"))
            .collect();
        logs.sort();
        for log_path in logs.into_iter().rev().take(5) {
            if let Ok(text) = std::fs::read_to_string(&log_path) {
                let mut count_429 = 0usize;
                let mut count_503 = 0usize;
                for line in text.lines() {
                    if line.contains("RESOURCE_EXHAUSTED") || line.contains("status 429") {
                        count_429 += 1;
                    } else if line.contains("status 503") || line.contains("UNAVAILABLE") {
                        count_503 += 1;
                    }
                }
                if count_429 > 0 || count_503 > 0 {
                    let name = log_path
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or("cli.log")
                        .to_string();
                    let e = by_source.entry(name).or_default();
                    e.rate_limit_429 += count_429;
                    e.overload_503 += count_503;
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
                "logs": by_source,
            }))?
        );
        return Ok(());
    }

    if by_source.is_empty() {
        println!("No rate-limit or 503 overload events found in recent `agy` CLI logs.");
        return Ok(());
    }

    let mut table = Table::new();
    table.load_preset(UTF8_FULL).set_header(vec![
        "Log File",
        "429 / Quota Exhausted",
        "503 Overload",
    ]);
    for (name, s) in by_source {
        table.add_row(vec![
            Cell::new(name),
            Cell::new(s.rate_limit_429),
            Cell::new(s.overload_503),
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
