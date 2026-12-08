//! Metadata & soft-lease coordination server commands:
//! `connect`, `disconnect`, `push`, `devices`, `lease`, and `audit`.
//!
//! Strictly metadata-only: zero Google OAuth credentials are ever uploaded to or fetched from
//! `agyctl-central`, and cross-user account sharing/loans are unsupported.

use std::time::Duration;

use anyhow::{Context, Result, bail};
use chrono::Utc;
use clap::Subcommand;
use comfy_table::{Cell, Table, presets::UTF8_FULL};

use crate::central::client::{CentralClient, ServerConnection};
use crate::config::AppPaths;
use crate::quota::fetch::fetch_profile_via_isolated_agy;
use crate::quota::{QuotaGroup, QuotaSnapshot};
use crate::store::{PlanTier, ProfileStore};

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
        println!("Disconnected from coordination server.");
    }
    Ok(())
}

/// Push local profile quota metadata (zero OAuth tokens!) to `agyctl-central`.
pub async fn run_push(paths: &AppPaths, alias: Option<&str>, all: bool) -> Result<()> {
    let conn = match ServerConnection::load(paths)? {
        Some(c) => c,
        None => {
            bail!(
                "not connected to a coordination server.\n\
                 - To import your live Antigravity login locally: run `agyctl save <alias>`\n\
                 - To connect to agyctl-central: run `agyctl connect --server https://YOUR-SERVER`, then `agyctl push --all`"
            );
        }
    };

    let store = ProfileStore::new(paths.clone());
    let profiles = if let Some(target) = alias {
        vec![store.get(target)?]
    } else if all {
        store.list()?
    } else {
        let list = store.list()?;
        if list.is_empty() {
            bail!(
                "no local profiles saved yet — run `agyctl save <alias>` or `agyctl login <alias>` first."
            );
        }
        list
    };

    if profiles.is_empty() {
        println!(
            "No local profiles to sync. Run `agyctl save <alias>` to import your current live login first."
        );
        return Ok(());
    }

    let client = CentralClient::from_connection(&conn);
    for prof in profiles {
        let snap = fetch_profile_via_isolated_agy(paths, &prof.alias, &prof.envelope, false)
            .unwrap_or_else(|_| QuotaSnapshot {
                plan_tier: prof.plan_tier.clone(),
                ..Default::default()
            });
        let tier = if snap.plan_tier == PlanTier::Unknown {
            prof.plan_tier.clone()
        } else {
            snap.plan_tier.clone()
        };
        client
            .sync_account(&prof.alias, prof.label, prof.identity, tier, snap, false)
            .await?;
        println!(
            "Synced metadata for `{}` -> {} (OAuth credentials stayed local)",
            prof.alias, conn.server_url
        );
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

pub async fn run_audit(paths: &AppPaths, json: bool) -> Result<()> {
    let conn = require_connection(paths)?;
    let client = CentralClient::from_connection(&conn);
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
    if events.is_empty() {
        println!("No recent activity recorded.");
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

fn require_connection(paths: &AppPaths) -> Result<ServerConnection> {
    ServerConnection::load(paths)?
        .context("not connected to a coordination server (run `agyctl connect --server <URL>`)")
}
