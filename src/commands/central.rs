//! Metadata & soft-lease coordination server commands:
//! `connect`, `disconnect`, `push`, `devices`, `lease`, and `audit`.
//!
//! Strictly metadata-only: zero Google OAuth credentials are ever uploaded to or fetched from
//! `agyctl-central`, and cross-user account sharing/loans are unsupported.

use std::io::Read;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use chrono::Utc;
use clap::Subcommand;
use comfy_table::{Cell, Table, presets::UTF8_FULL};

use crate::central::client::{CentralClient, ServerConnection};
use crate::central::e2ee::E2eeSyncKey;
use crate::config::AppPaths;
use crate::error::StoreError;
use crate::quota::fetch::fetch_profile_via_isolated_agy;
use crate::quota::{QuotaGroup, QuotaSnapshot};
use crate::store::{PlanTier, ProfileStore, SaveOptions};

#[derive(Subcommand, Debug)]
pub enum SyncKeyAction {
    /// Generate a new 256-bit client-side E2EE sync key in `~/.agyctl/sync.key` (`0600`)
    Init {
        /// Overwrite an existing sync key (re-run `agyctl push --all` afterwards)
        #[arg(long)]
        force: bool,
    },
    /// Save an existing `agykey_v1_...` sync key on this machine (pass key arg or pipe via stdin)
    Set {
        /// Key string (`agykey_v1_...`); omit or pass `-` to read from stdin
        key: Option<String>,
    },
    /// Show sync key status and fingerprint (pass `--reveal` to print the raw key)
    Show {
        /// Print the full `agykey_v1_...` key for copying to another machine
        #[arg(long)]
        reveal: bool,
    },
    /// Remove `~/.agyctl/sync.key` from this machine (reverts to metadata-only sync)
    Remove,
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

/// Manage the local client-side E2EE sync key (`~/.agyctl/sync.key`).
pub fn run_sync_key(paths: &AppPaths, action: SyncKeyAction) -> Result<()> {
    match action {
        SyncKeyAction::Init { force } => {
            if paths.sync_key_file().exists() && !force {
                let existing = E2eeSyncKey::load(paths)?
                    .context("existing sync.key could not be read; pass --force to replace")?;
                bail!(
                    "sync key already configured (key id: `{}`) at {}.\n\
                     - Copy it to another machine with: agyctl sync-key show --reveal\n\
                     - Replace it with: agyctl sync-key init --force",
                    existing.key_id(),
                    paths.sync_key_file().display()
                );
            }
            let key = E2eeSyncKey::generate();
            key.save(paths)?;
            let encoded = key.to_encoded_string();
            let key_id = key.key_id();
            println!(
                "Generated E2EE sync key (key id: `{key_id}`) at {} (0600).",
                paths.sync_key_file().display()
            );
            println!("Keep this key in your password manager — `agyctl-central` never sees it:\n");
            println!("  {encoded}\n");
            println!("On your other machines, run:");
            println!("  printf '%s\\n' '{encoded}' | agyctl sync-key set");
            println!("  agyctl pull");
        }
        SyncKeyAction::Set { key } => {
            let raw = match key {
                Some(k) if k != "-" => k,
                _ => {
                    let mut buf = String::new();
                    std::io::stdin()
                        .read_to_string(&mut buf)
                        .context("read sync key from stdin")?;
                    buf
                }
            };
            let parsed = E2eeSyncKey::parse(&raw)?;
            parsed.save(paths)?;
            println!(
                "Saved E2EE sync key (key id: `{}`) at {} (0600).",
                parsed.key_id(),
                paths.sync_key_file().display()
            );
            println!("Run `agyctl pull` to fetch and decrypt your synced profiles.");
        }
        SyncKeyAction::Show { reveal } => match E2eeSyncKey::load(paths)? {
            Some(key) => {
                if reveal {
                    println!("{}", key.to_encoded_string());
                } else {
                    println!(
                        "E2EE sync key configured (key id: `{}`) at {}.",
                        key.key_id(),
                        paths.sync_key_file().display()
                    );
                    println!("Pass `--reveal` to print the raw key for another machine.");
                }
            }
            None => {
                println!(
                    "No E2EE sync key configured (metadata-only sync).\n\
                     Run `agyctl sync-key init` on your primary machine or `agyctl sync-key set` to import one."
                );
            }
        },
        SyncKeyAction::Remove => {
            if E2eeSyncKey::remove(paths)? {
                println!(
                    "Removed local E2EE sync key ({}). This machine now syncs metadata only.",
                    paths.sync_key_file().display()
                );
            } else {
                println!("No local E2EE sync key to remove.");
            }
        }
    }
    Ok(())
}

/// Push local profile quota metadata (and opaque client-encrypted E2EE profile blob if a local
/// `sync.key` is configured and `--metadata-only` is not set) to `agyctl-central`.
pub async fn run_push(
    paths: &AppPaths,
    alias: Option<&str>,
    all: bool,
    metadata_only: bool,
) -> Result<()> {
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

    let sync_key = if metadata_only {
        None
    } else {
        E2eeSyncKey::load(paths)?
    };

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
        let (blob, key_id) = if let Some(key) = &sync_key {
            let mut sealed_prof = prof.clone();
            sealed_prof.plan_tier = tier.clone();
            (
                Some(key.seal_profile(&conn.user, &sealed_prof)?),
                Some(key.key_id()),
            )
        } else {
            (None, None)
        };
        let summary = client
            .sync_account_with_e2ee(
                &prof.alias,
                prof.label,
                prof.identity,
                tier.clone(),
                snap,
                false,
                blob,
                key_id.clone(),
            )
            .await?;
        if prof.plan_tier == PlanTier::Unknown && summary.plan_tier != PlanTier::Unknown {
            let _ = store.set_plan_tier(&prof.alias, summary.plan_tier.clone());
        }
        let alias_note = if summary.alias != prof.alias {
            format!(" [merged into existing server alias `{}`]", summary.alias)
        } else {
            String::new()
        };
        if let Some(kid) = key_id {
            println!(
                "Synced metadata + E2EE profile for `{}` -> {} (key `{kid}`, server cannot decrypt){alias_note}",
                prof.alias, conn.server_url
            );
        } else {
            println!(
                "Synced metadata for `{}` -> {} (OAuth credentials stayed local){alias_note}",
                prof.alias, conn.server_url
            );
        }
    }
    if sync_key.is_none() && !metadata_only {
        println!(
            "(Tip: run `agyctl sync-key init` to enable end-to-end encrypted cross-machine profile sync.)"
        );
    }
    Ok(())
}

/// Fetch opaque client-encrypted E2EE profile blobs from `agyctl-central`, decrypt them locally
/// using `~/.agyctl/sync.key`, and save them into `~/.agyctl/profiles/`.
pub async fn run_pull(paths: &AppPaths, alias: Option<&str>, allow_adopt: bool) -> Result<()> {
    let conn = require_connection(paths)?;
    let sync_key = E2eeSyncKey::load(paths)?.context(
        "no local E2EE sync key configured.\n\
         - On your primary machine: run `agyctl sync-key show --reveal` (or `agyctl sync-key init` + `agyctl push --all`)\n\
         - On this machine: run `agyctl sync-key set <KEY>`, then `agyctl pull`",
    )?;
    let local_key_id = sync_key.key_id();

    let client = CentralClient::from_connection(&conn);
    let blobs = client.pull_e2ee_profiles(alias).await?;
    if blobs.is_empty() {
        if let Some(target) = alias {
            bail!(
                "account `{target}` has no E2EE synced profile on {} yet.\n\
                 On a machine that has `{target}` locally (with the same sync key `{local_key_id}`), run: agyctl push {target}",
                conn.server_url
            );
        }
        println!(
            "No E2EE synced profiles found on {}.\n\
             On your primary machine, run `agyctl push --all` after `agyctl sync-key init`.",
            conn.server_url
        );
        return Ok(());
    }

    let store = ProfileStore::new(paths.clone());
    let mut pulled = 0usize;
    let mut up_to_date = 0usize;

    for item in blobs {
        if let Some(remote_kid) = item.e2ee_key_id.as_deref()
            && remote_kid != local_key_id
        {
            bail!(
                "E2EE sync key mismatch for `{}`: server blob was encrypted with key `{remote_kid}`, \
                 but this machine has key `{local_key_id}`.\n\
                 Import the matching key with `agyctl sync-key set` or re-push with `agyctl push --all`.",
                item.alias
            );
        }

        let payload = sync_key
            .unseal_profile(&conn.user, &item.e2ee_blob)
            .with_context(|| format!("decrypt E2EE profile `{}`", item.alias))?;
        let label = item.label.or(payload.label);
        let plan_tier = if item.plan_tier == PlanTier::Unknown {
            payload.plan_tier
        } else {
            item.plan_tier
        };

        match store.save_profile(
            &item.alias,
            label,
            payload.identity,
            plan_tier,
            payload.envelope,
            SaveOptions {
                allow_adopt,
                redirect_existing: true,
            },
        ) {
            Ok(saved) => {
                pulled += 1;
                println!(
                    "Pulled `{}` ({}) into local store [decrypted locally with key `{local_key_id}`]",
                    saved.alias, saved.identity
                );
            }
            Err(StoreError::StaleToken { .. }) => {
                up_to_date += 1;
                println!(
                    "Skipped `{}` (local token is already newer than synced copy)",
                    item.alias
                );
            }
            Err(err) => return Err(err.into()),
        }
    }

    println!("Pull complete: {pulled} updated, {up_to_date} already up to date.");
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
