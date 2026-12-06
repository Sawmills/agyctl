//! Account server client commands: `connect`, `disconnect`, `migrate`, `devices`,
//! `loans`, `lease`, and `app-auth`.

use std::time::Duration;

use anyhow::{Context, Result, bail};
use chrono::Utc;
use clap::Subcommand;
use comfy_table::{Cell, Table, presets::UTF8_FULL};

use crate::auth::keyring::SystemKeyring;
use crate::central::app_auth;
use crate::central::client::{CentralClient, ServerConnection};
use crate::config::AppPaths;
use crate::quota::QuotaGroup;
use crate::store::ProfileStore;

#[derive(Subcommand, Debug)]
pub enum LoansAction {
    /// Lend a server account to a teammate.
    Lend {
        alias: String,
        #[arg(long)]
        to: String,
        #[arg(long, default_value_t = 24)]
        hours: i64,
    },
    /// List active and recent loans.
    List {
        /// Print JSON array for scripts and AI agents.
        #[arg(long)]
        json: bool,
    },
    /// End an active loan by ID.
    End { loan_id: String },
    /// Show recent loan/account audit trail.
    Audit {
        /// Print JSON array for scripts and AI agents.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand, Debug)]
pub enum LeaseAction {
    /// Acquire a soft swarm/lane lease for a quota group (gemini or 3p).
    Acquire {
        #[arg(long)]
        account: Option<String>,
        #[arg(long, default_value = "gemini")]
        group: String,
        #[arg(long)]
        lane: Option<String>,
        #[arg(long, default_value_t = 30)]
        ttl_minutes: i64,
        #[arg(long)]
        json: bool,
    },
    /// List active swarm/lane leases.
    List {
        #[arg(long)]
        json: bool,
    },
    /// Release a lease by ID.
    Release { lease_id: String },
}

#[derive(Subcommand, Debug)]
pub enum AppAuthAction {
    /// Pin Antigravity 2.0 App & IDE Extensions to a server account (short-lived tokens only).
    Enable {
        #[arg(long)]
        account: String,
        /// Refresh interval in seconds (default: 1800s / 30m).
        #[arg(long, default_value_t = 1800)]
        interval_secs: u64,
    },
    /// Run a single short-lived keyring token refresh cycle now.
    Refresh,
    /// Show current app-auth status.
    Status,
    /// Disable app-auth and remove background launchd/systemd timer.
    Disable,
}

pub async fn run_connect(
    paths: &AppPaths,
    server: &str,
    name: Option<String>,
    no_browser: bool,
) -> Result<()> {
    let client = CentralClient::unauthenticated(server);
    client.check_ready().await?;

    let machine_name = name.unwrap_or_else(|| {
        hostname::get()
            .ok()
            .and_then(|h| h.into_string().ok())
            .unwrap_or_else(|| "workstation".to_string())
    });

    let start = client.start_enrollment(&machine_name).await?;
    println!("Enrollment code: {}", start.user_code);
    println!("Open to approve: {}", start.verification_url);
    if !no_browser {
        #[cfg(target_os = "macos")]
        let _ = std::process::Command::new("open")
            .arg(&start.verification_url)
            .spawn();
        #[cfg(target_os = "linux")]
        let _ = std::process::Command::new("xdg-open")
            .arg(&start.verification_url)
            .spawn();
    }

    println!("Waiting for approval...");
    for _ in 0..180 {
        tokio::time::sleep(Duration::from_secs(2)).await;
        let poll = client.poll_enrollment(&start.code).await?;
        match poll.status.as_str() {
            "approved" => {
                let conn = ServerConnection {
                    server_url: server.trim_end_matches('/').to_string(),
                    user: poll.user.context("missing user in approval")?,
                    machine_name,
                    machine_token: poll.token.context("missing machine token in approval")?,
                    connected_at: Utc::now(),
                };
                conn.save(paths)?;
                println!("Connected to {} as {}.", conn.server_url, conn.user);
                return Ok(());
            }
            "expired" => bail!("enrollment code expired; run `agyctl connect` again"),
            _ => {}
        }
    }
    bail!("timed out waiting for SSO enrollment approval")
}

pub fn run_disconnect(paths: &AppPaths, forget: bool) -> Result<()> {
    if forget {
        ServerConnection::remove(paths)?;
        println!("Disconnected and removed saved machine credentials.");
    } else {
        ServerConnection::remove(paths)?;
        println!("Disconnected from account server.");
    }
    Ok(())
}

pub async fn run_migrate(
    paths: &AppPaths,
    alias: Option<&str>,
    all: bool,
    remove_local: bool,
) -> Result<()> {
    let conn = match ServerConnection::load(paths)? {
        Some(c) => c,
        None => {
            bail!(
                "not connected to an account server.\n\
                 - To import your currently signed-in Antigravity login into local agyctl: run `agyctl save <alias>`\n\
                 - To migrate local profiles onto an account server: run `agyctl connect --server https://YOUR-SERVER`, then `agyctl migrate --all`\n\
                 - Run `agyctl quickstart migrate` for step-by-step instructions."
            );
        }
    };

    if !all && alias.is_none() {
        let store = ProfileStore::new(paths.clone());
        let saved: Vec<String> = store
            .list()
            .map(|list| list.into_iter().map(|p| p.alias).collect())
            .unwrap_or_default();
        if saved.is_empty() {
            bail!(
                "specify an alias (`agyctl migrate <alias>`) or `--all`.\n\
                 No local profiles are saved yet — import your live login first with `agyctl save <alias>`."
            );
        }
        bail!(
            "specify an alias (`agyctl migrate <alias>`) or `--all`.\n\
             Saved local profiles ready to migrate: {}",
            saved.join(", ")
        );
    }

    let client = CentralClient::from_connection(&conn);
    let store = ProfileStore::new(paths.clone());
    let profiles = if let Some(target) = alias {
        vec![store.get(target)?]
    } else {
        store.list()?
    };
    if profiles.is_empty() {
        println!(
            "No local profiles to migrate. Run `agyctl save <alias>` to import your current live login first."
        );
        return Ok(());
    }
    for prof in profiles {
        client
            .upsert_account(
                &prof.alias,
                prof.label.clone(),
                prof.identity.clone(),
                prof.plan_tier.clone(),
                prof.envelope.clone(),
                false,
            )
            .await?;
        println!("Migrated `{}` -> {}", prof.alias, conn.server_url);
        if remove_local {
            let _ = store.remove(&prof.alias);
        }
    }
    Ok(())
}

pub async fn run_devices(paths: &AppPaths, revoke: Option<String>, json: bool) -> Result<()> {
    let conn = require_connection(paths)?;
    let client = CentralClient::from_connection(&conn);
    if let Some(id) = revoke {
        client.revoke_device(&id).await?;
        if json {
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "schema_version": 1,
                    "revoked": id,
                }))?
            );
        } else {
            println!("Revoked machine `{id}`.");
        }
        return Ok(());
    }
    let devices = client.list_devices().await?;
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "schema_version": 1,
                "devices": devices,
            }))?
        );
        return Ok(());
    }
    let mut table = Table::new();
    table
        .load_preset(UTF8_FULL)
        .set_header(vec!["ID", "Name", "Last Seen", "Revoked"]);
    for d in devices {
        table.add_row(vec![
            Cell::new(d.id),
            Cell::new(d.name),
            Cell::new(d.last_seen_at.format("%Y-%m-%d %H:%M").to_string()),
            Cell::new(if d.revoked { "yes" } else { "no" }),
        ]);
    }
    println!("{table}");
    Ok(())
}

pub async fn run_loans(paths: &AppPaths, action: LoansAction) -> Result<()> {
    let conn = require_connection(paths)?;
    let client = CentralClient::from_connection(&conn);
    match action {
        LoansAction::Lend { alias, to, hours } => {
            let loan = client.create_loan(&alias, &to, hours).await?;
            println!(
                "Lent `{}` to {} until {} (loan_id: {})",
                loan.alias,
                loan.borrower_user,
                loan.expires_at.format("%Y-%m-%d %H:%M UTC"),
                loan.id
            );
        }
        LoansAction::List { json } => {
            let loans = client.list_loans().await?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "schema_version": 1,
                        "loans": loans,
                    }))?
                );
                return Ok(());
            }
            let mut table = Table::new();
            table.load_preset(UTF8_FULL).set_header(vec![
                "Loan ID", "Alias", "Lender", "Borrower", "Expires", "Ended",
            ]);
            for l in loans {
                table.add_row(vec![
                    Cell::new(l.id),
                    Cell::new(l.alias),
                    Cell::new(l.lender_user),
                    Cell::new(l.borrower_user),
                    Cell::new(l.expires_at.format("%Y-%m-%d %H:%M").to_string()),
                    Cell::new(
                        l.ended_at
                            .map(|t| t.format("%H:%M").to_string())
                            .unwrap_or_else(|| "-".into()),
                    ),
                ]);
            }
            println!("{table}");
        }
        LoansAction::End { loan_id } => {
            client.end_loan(&loan_id).await?;
            println!("Ended loan `{loan_id}`.");
        }
        LoansAction::Audit { json } => {
            let events = client.list_audit().await?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "schema_version": 1,
                        "events": events,
                    }))?
                );
                return Ok(());
            }
            for ev in events {
                println!(
                    "{}  {}  {}  {}  {}",
                    ev.timestamp.format("%Y-%m-%d %H:%M:%S"),
                    ev.actor,
                    ev.action,
                    ev.target,
                    ev.detail
                );
            }
        }
    }
    Ok(())
}

pub async fn run_lease(paths: &AppPaths, action: LeaseAction) -> Result<()> {
    let conn = require_connection(paths)?;
    let client = CentralClient::from_connection(&conn);
    match action {
        LeaseAction::Acquire {
            account,
            group,
            lane,
            ttl_minutes,
            json,
        } => {
            let quota_group = match group.to_ascii_lowercase().as_str() {
                "3p" | "claude" | "gpt" => QuotaGroup::ThirdParty,
                _ => QuotaGroup::Gemini,
            };
            let lane_id = lane.unwrap_or_else(|| format!("lane-{}", uuid::Uuid::new_v4()));
            let lease = client
                .acquire_lease(account, quota_group, &lane_id, ttl_minutes)
                .await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&lease)?);
            } else {
                println!(
                    "Acquired lease {} on `{}` ({}) until {}",
                    lease.id,
                    lease.alias,
                    lease.group.display_name(),
                    lease.expires_at.format("%H:%M:%S UTC")
                );
            }
        }
        LeaseAction::List { json } => {
            let leases = client.list_leases().await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&leases)?);
            } else if leases.is_empty() {
                println!("No active swarm/lane leases.");
            } else {
                let mut table = Table::new();
                table.load_preset(UTF8_FULL).set_header(vec![
                    "Lease ID", "Alias", "Group", "Lane", "Machine", "Expires",
                ]);
                for l in leases {
                    table.add_row(vec![
                        Cell::new(l.id),
                        Cell::new(l.alias),
                        Cell::new(l.group.display_name()),
                        Cell::new(l.lane_id),
                        Cell::new(l.holder_machine),
                        Cell::new(l.expires_at.format("%H:%M:%S").to_string()),
                    ]);
                }
                println!("{table}");
            }
        }
        LeaseAction::Release { lease_id } => {
            client.release_lease(&lease_id).await?;
            println!("Released lease `{lease_id}`.");
        }
    }
    Ok(())
}

pub async fn run_app_auth(paths: &AppPaths, action: AppAuthAction) -> Result<()> {
    match action {
        AppAuthAction::Enable {
            account,
            interval_secs,
        } => {
            let cfg = app_auth::enable(paths, &account, interval_secs).await?;
            println!(
                "Enabled app-auth for `{}` (Antigravity 2.0 App + IDE extensions; refreshes every {}s; no refresh tokens stored on disk).",
                cfg.account_alias, cfg.refresh_interval_secs
            );
        }
        AppAuthAction::Refresh => {
            let keyring = SystemKeyring::new(&paths.gemini_dir);
            let cfg = app_auth::refresh_once(paths, &keyring).await?;
            println!(
                "Refreshed short-lived access token for `{}` (expires: {}).",
                cfg.account_alias,
                cfg.token_expiry
                    .map(|t| t.to_rfc3339())
                    .unwrap_or_else(|| "unknown".to_string())
            );
        }
        AppAuthAction::Status => {
            if let Some(cfg) = app_auth::AppAuthConfig::load(paths)? {
                println!("app-auth: enabled");
                println!("  account:  {}", cfg.account_alias);
                println!("  interval: {}s", cfg.refresh_interval_secs);
                println!(
                    "  refreshed: {}",
                    cfg.last_refreshed_at
                        .map(|t| t.to_rfc3339())
                        .unwrap_or_else(|| "-".to_string())
                );
                println!(
                    "  expires:   {}",
                    cfg.token_expiry
                        .map(|t| t.to_rfc3339())
                        .unwrap_or_else(|| "-".to_string())
                );
            } else {
                println!("app-auth: disabled");
            }
        }
        AppAuthAction::Disable => {
            app_auth::disable(paths)?;
            println!("Disabled app-auth and removed background refresher.");
        }
    }
    Ok(())
}

fn require_connection(paths: &AppPaths) -> Result<ServerConnection> {
    ServerConnection::load(paths)?
        .context("not connected to an account server (run `agyctl connect --server <URL>`)")
}
