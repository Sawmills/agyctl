//! `agyctl resets`, `agyctl reset`, and `agyctl usage` commands.
//!
//! All live quota observations come strictly from unmodified `agy` (`agy usage --json` and
//! `agy -p /credits --output-format json`). Banked reset redemption opens unmodified `agy`
//! inside the account's isolated exec home so the user can claim the reset in `/usage`.

use std::process::Command;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use chrono::Utc;
use comfy_table::{Cell, ContentArrangement, Table, presets::UTF8_FULL};

use crate::ansi;
use crate::auth::keyring::{KeyringBackend, SystemKeyring};
use crate::commands::load_all_candidates;
use crate::config::{AppPaths, PINNED_ALIAS_ENV};
use crate::isolated_home::{capture_rotated_token, provision_exec_home};
use crate::quota::QuotaBucket;
use crate::quota::fetch::{fetch_active_via_agy_cli, fetch_profile_via_isolated_agy};
use crate::quota::pace::format_reset_countdown;
use crate::quota::status_json::SCHEMA_VERSION;
use crate::store::{PlanTier, ProfileStore};

/// Render live dual-group usage (`Gemini` + `3P` 5h/weekly), AI credits, and banked resets
/// strictly via unmodified `agy usage --json`.
pub async fn run_usage(
    paths: &AppPaths,
    account: Option<&str>,
    all: bool,
    json: bool,
    watch: Option<u64>,
) -> Result<()> {
    if let Some(secs) = watch {
        loop {
            print!("\x1b[2J\x1b[H");
            render_usage_once(paths, account, all, json).await?;
            println!(
                "\n{}",
                ansi::dim(&format!("Refreshing every {secs}s (Ctrl+C to exit)..."))
            );
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(secs)) => {}
                _ = tokio::signal::ctrl_c() => break,
            }
        }
        return Ok(());
    }
    render_usage_once(paths, account, all, json).await
}

async fn render_usage_once(
    paths: &AppPaths,
    account: Option<&str>,
    all: bool,
    json: bool,
) -> Result<()> {
    if all {
        return crate::commands::status::run(
            paths,
            crate::commands::status::StatusOptions {
                json,
                rate_limited: false,
                usage_based: false,
                group: None,
                watch: None,
            },
        )
        .await;
    }

    let now = Utc::now();
    let (label, email, tier, snap) = if let Some(alias) = account {
        let candidates = load_all_candidates(paths, true).await?;
        let found = candidates
            .into_iter()
            .find(|c| c.alias == alias)
            .with_context(|| format!("account `{alias}` not found"))?;
        (found.alias, found.email, found.plan_tier, found.snapshot)
    } else {
        let keyring = SystemKeyring::new(&paths.gemini_dir);
        let store = ProfileStore::new(paths.clone());
        let ptr_alias = store.read_active_pointer().ok().flatten().map(|p| p.alias);
        let live = keyring.read_active().ok();
        let email = live
            .as_ref()
            .map(|e| e.id_token_email.clone())
            .filter(|s| !s.is_empty());
        let label = live
            .as_ref()
            .and_then(|e| store.find_owner_for_envelope(e).ok().flatten())
            .or(ptr_alias)
            .or_else(|| email.clone())
            .unwrap_or_else(|| "active".to_string());

        let snap = fetch_active_via_agy_cli()?;
        let tier = snap.plan_tier.clone();
        (label, email, tier, snap)
    };

    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "schema_version": SCHEMA_VERSION,
                "account": label,
                "email": email,
                "plan_tier": tier,
                "quota": snap,
            }))?
        );
        return Ok(());
    }

    println!(
        "{} ({}, plan: {})",
        ansi::bold(&label),
        email.as_deref().unwrap_or("-"),
        tier.display_name()
    );

    let mut table = Table::new();
    table
        .load_preset(UTF8_FULL)
        .set_content_arrangement(ContentArrangement::Dynamic)
        .set_header(vec!["Model Group", "Window", "Remaining", "Bar", "Resets"]);

    let rows: [(&str, &str, &Option<QuotaBucket>); 4] = [
        ("Gemini Models", "5-hour", &snap.gemini_5h),
        ("Gemini Models", "Weekly", &snap.gemini_weekly),
        ("Claude & GPT (3P)", "5-hour", &snap.third_party_5h),
        ("Claude & GPT (3P)", "Weekly", &snap.third_party_weekly),
    ];
    for (group, window, bucket) in rows {
        let (pct_str, bar, reset_str) = if let Some(b) = bucket {
            let pct = b.remaining_pct();
            (
                format!("{pct}%"),
                render_bar(pct, 16),
                format_reset_countdown(b.effective_reset_time(), now),
            )
        } else {
            ("-".to_string(), "-".to_string(), "-".to_string())
        };
        table.add_row(vec![
            Cell::new(group),
            Cell::new(window),
            Cell::new(pct_str),
            Cell::new(bar),
            Cell::new(reset_str),
        ]);
    }
    println!("{table}");

    let credits = snap
        .remaining_credits
        .map(|c| c.to_string())
        .unwrap_or_else(|| "-".to_string());
    println!(
        "AI Credits: {}  ·  Banked Resets: {}/{} (total/claimable)",
        credits,
        snap.total_banked_resets(),
        snap.claimable_banked_resets()
    );

    if !snap.banked_resets.is_empty() {
        for r in &snap.banked_resets {
            let status = if r.is_claimable_now() {
                ansi::green("claimable in `agy` /usage")
            } else {
                ansi::dim(&r.ineligible_reason_label())
            };
            let exp = format_reset_countdown(r.expire_time, now);
            println!(
                "  reset `{}` (x{}, buckets: {}, expires: {}) — {}",
                r.reset_id,
                r.remaining_count,
                if r.bucket_ids.is_empty() {
                    "all".to_string()
                } else {
                    r.bucket_ids.join(",")
                },
                exp,
                status
            );
        }
    }

    Ok(())
}

/// `agyctl resets`: List banked resets across all accounts from unmodified `agy usage --json`.
pub async fn run_resets(paths: &AppPaths, json: bool) -> Result<()> {
    let now = Utc::now();
    let candidates = load_all_candidates(paths, true).await?;

    if json {
        let rows: Vec<serde_json::Value> = candidates
            .iter()
            .map(|c| {
                serde_json::json!({
                    "alias": c.alias,
                    "source": c.source,
                    "total_resets": c.snapshot.total_banked_resets(),
                    "claimable_resets": c.snapshot.claimable_banked_resets(),
                    "eligible_resets": c.snapshot.eligible_banked_resets(),
                    "banked_resets": c.snapshot.banked_resets,
                })
            })
            .collect();
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "schema_version": SCHEMA_VERSION,
                "accounts": rows,
            }))?
        );
        return Ok(());
    }

    let mut table = Table::new();
    table.load_preset(UTF8_FULL).set_header(vec![
        "Account", "Reset ID", "Count", "Buckets", "Expires", "Status",
    ]);

    let mut row_count = 0usize;
    for c in &candidates {
        for r in &c.snapshot.banked_resets {
            let status = if r.is_claimable_now() {
                "claimable".to_string()
            } else {
                r.ineligible_reason_label()
            };
            table.add_row(vec![
                Cell::new(&c.alias),
                Cell::new(&r.reset_id),
                Cell::new(r.remaining_count),
                Cell::new(if r.bucket_ids.is_empty() {
                    "all".to_string()
                } else {
                    r.bucket_ids.join(", ")
                }),
                Cell::new(format_reset_countdown(r.expire_time, now)),
                Cell::new(status),
            ]);
            row_count += 1;
        }
    }

    if row_count == 0 {
        println!("No banked quota resets currently held across your accounts.");
    } else {
        println!("{table}");
        println!(
            "{}",
            ansi::dim(
                "Tip: run `agyctl reset <alias>` to open unmodified `agy` for that account and claim a reset in `/usage`."
            )
        );
    }
    Ok(())
}

/// `agyctl reset [alias]`: Launch unmodified `agy -i /usage` inside `alias`'s isolated exec home
/// so the user lands directly on the interactive `/usage` view to apply a banked reset, then
/// capture any rotated token and sync refreshed quota metadata on exit.
pub async fn run_reset(paths: &AppPaths, alias: Option<&str>) -> Result<()> {
    let store = ProfileStore::new(paths.clone());
    let target_alias = if let Some(a) = alias {
        a.to_string()
    } else {
        store
            .read_active_pointer()?
            .map(|p| p.alias)
            .context("no active account set; pass an explicit alias: `agyctl reset <alias>`")?
    };

    let prof = store.get(&target_alias).with_context(|| {
        format!(
            "local profile `{target_alias}` not found (sign in locally with `agyctl login {target_alias}`)"
        )
    })?;

    let exec_home = provision_exec_home(paths, &prof.alias, &prof.envelope)?;
    println!(
        "Launching unmodified `agy -i /usage` for `{}` in isolated home {}.",
        prof.alias,
        exec_home.home_dir.display()
    );
    println!(
        "{}",
        ansi::cyan(
            "Apply your eligible banked reset inside `/usage`, then exit `agy` to refresh quota."
        )
    );

    let mut cmd = Command::new("agy");
    cmd.args(["-i", "/usage"])
        .env(PINNED_ALIAS_ENV, &prof.alias);
    exec_home.apply_env(&mut cmd);

    let status = cmd
        .status()
        .context("failed to spawn `agy` (is Antigravity CLI installed and on PATH?)")?;
    capture_rotated_token(paths, &prof.alias, &exec_home);

    if !status.success() {
        bail!("`agy` exited with status {}", status.code().unwrap_or(1));
    }

    // Refresh quota via unmodified `agy usage --json` and sync metadata if connected.
    let latest_env = exec_home
        .read_token()
        .ok()
        .flatten()
        .unwrap_or_else(|| prof.envelope.clone());
    if let Ok(mut snap) = fetch_profile_via_isolated_agy(paths, &prof.alias, &latest_env, false) {
        if snap.plan_tier == PlanTier::Unknown {
            snap.plan_tier = prof.plan_tier.clone();
        }
        #[cfg(feature = "central")]
        if let Ok(Some(conn)) = crate::central::client::ServerConnection::load(paths) {
            let client = crate::central::client::CentralClient::from_connection(&conn);
            if client
                .sync_account(
                    &prof.alias,
                    prof.label.clone(),
                    prof.identity.clone(),
                    snap.plan_tier.clone(),
                    snap,
                    false,
                )
                .await
                .is_ok()
            {
                println!(
                    "Synced refreshed quota metadata for `{}` -> {}.",
                    prof.alias, conn.server_url
                );
            }
        }
    }

    Ok(())
}

fn render_bar(pct: u8, width: usize) -> String {
    let filled = ((usize::from(pct) * width) + 50) / 100;
    let empty = width.saturating_sub(filled);
    format!("{}{}", "█".repeat(filled), "░".repeat(empty))
}
