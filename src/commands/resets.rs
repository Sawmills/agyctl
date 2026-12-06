//! `agyctl resets`, `agyctl reset`, and `agyctl usage` commands.
//!
//! - `agyctl usage`: Live dual-group usage bars (Gemini + 3P 5h/weekly), reset countdowns,
//!   AI credits, and banked resets for the active account, one `--account`, or `--all`.
//! - `agyctl resets`: List banked quota resets across all accounts, redeem for one alias
//!   (`--redeem`), or claim soon-expiring resets on exhausted accounts (`--claim --within-days N`).
//! - `agyctl reset [alias]`: Redeem the soonest-expiring eligible banked reset (or `--reset-id`)
//!   with explicit confirmation (or `-y/--yes` in non-interactive shells) and idempotency keys.

use std::io::IsTerminal;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use chrono::{Duration as ChronoDuration, Utc};
use comfy_table::{Cell, ContentArrangement, Table, presets::UTF8_FULL};
use uuid::Uuid;

use crate::ansi;
use crate::auth::keyring::{KeyringBackend, SystemKeyring};
use crate::commands::load_all_candidates;
use crate::config::AppPaths;
use crate::quota::fetch::{claim_banked_quota_reset, fetch_active_via_agy_cli, fetch_quota_direct};
use crate::quota::pace::format_reset_countdown;
use crate::quota::status_json::SCHEMA_VERSION;
use crate::quota::{BankedReset, QuotaBucket, QuotaSnapshot};
use crate::store::{ActiveSource, PlanTier, ProfileStore};

/// Render live dual-group usage (`Gemini` + `3P` 5h/weekly), AI credits, and banked resets.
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
        // Active account: try direct API + official `agy usage --json` so it works out of the box
        // even before any profile is saved!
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

        let mut merged = fetch_active_via_agy_cli().unwrap_or_default();
        if let Some(env) = &live
            && !env.token.access_token.is_empty()
            && let Ok(direct) =
                fetch_quota_direct(&reqwest::Client::new(), &env.token.access_token, None).await
        {
            if merged.plan_tier == PlanTier::Unknown {
                merged.plan_tier = direct.plan_tier;
            }
            if merged.banked_resets.is_empty() {
                merged.banked_resets = direct.banked_resets;
            }
            if merged.remaining_credits.is_none() {
                merged.remaining_credits = direct.remaining_credits;
            }
            if merged.cloudaicompanion_project.is_none() {
                merged.cloudaicompanion_project = direct.cloudaicompanion_project;
            }
            if merged.gemini_5h.is_none() {
                merged.gemini_5h = direct.gemini_5h;
            }
            if merged.gemini_weekly.is_none() {
                merged.gemini_weekly = direct.gemini_weekly;
            }
            if merged.third_party_5h.is_none() {
                merged.third_party_5h = direct.third_party_5h;
            }
            if merged.third_party_weekly.is_none() {
                merged.third_party_weekly = direct.third_party_weekly;
            }
        }
        let tier = merged.plan_tier.clone();
        (label, email, tier, merged)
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
        snap.eligible_banked_resets()
    );

    if !snap.banked_resets.is_empty() {
        for r in &snap.banked_resets {
            let status = if r.is_eligible_for(&snap) {
                ansi::green("claimable")
            } else {
                ansi::dim(
                    r.ineligible_reason
                        .as_deref()
                        .unwrap_or("waiting for exhausted window"),
                )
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

/// `agyctl resets`: List banked resets across all accounts, redeem for one alias, or claim
/// soon-expiring resets on exhausted accounts.
pub async fn run_resets(
    paths: &AppPaths,
    redeem: Option<&str>,
    claim: bool,
    within_days: i64,
    yes: bool,
    json: bool,
) -> Result<()> {
    if let Some(alias) = redeem {
        return run_reset(paths, Some(alias), None, yes).await;
    }

    let now = Utc::now();
    let candidates = load_all_candidates(paths, true).await?;

    if claim {
        let cutoff = now + ChronoDuration::days(within_days.max(0));
        let mut claimed = 0usize;
        for c in &candidates {
            if let Ok(reset) = c.snapshot.select_soonest_eligible_reset(None) {
                let lapses_soon = reset.expire_time.is_some_and(|exp| exp <= cutoff);
                if lapses_soon {
                    confirm_reset(&c.alias, reset, yes)?;
                    let updated = execute_reset_claim(
                        paths,
                        &c.alias,
                        c.source,
                        &reset.reset_id,
                        c.snapshot.cloudaicompanion_project.as_deref(),
                    )
                    .await?;
                    println!(
                        "Redeemed banked reset `{}` on `{}` (new Gemini 5h: {}, 3P 5h: {})",
                        reset.reset_id,
                        c.alias,
                        fmt_opt_bucket(&updated.gemini_5h),
                        fmt_opt_bucket(&updated.third_party_5h),
                    );
                    claimed += 1;
                }
            }
        }
        if claimed == 0 {
            println!(
                "No exhausted accounts have banked resets lapsing within {within_days} day(s)."
            );
        }
        return Ok(());
    }

    if json {
        let rows: Vec<serde_json::Value> = candidates
            .iter()
            .map(|c| {
                serde_json::json!({
                    "alias": c.alias,
                    "source": c.source,
                    "total_resets": c.snapshot.total_banked_resets(),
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
            let status = if r.is_eligible_for(&c.snapshot) {
                "claimable"
            } else {
                r.ineligible_reason
                    .as_deref()
                    .unwrap_or("window not exhausted")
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
    }
    Ok(())
}

/// `agyctl reset [alias]`: Redeem the soonest-expiring qualifying banked reset (or `--reset-id`).
pub async fn run_reset(
    paths: &AppPaths,
    alias: Option<&str>,
    reset_id: Option<&str>,
    yes: bool,
) -> Result<()> {
    let store = ProfileStore::new(paths.clone());
    let target_alias = if let Some(a) = alias {
        a.to_string()
    } else {
        store
            .read_active_pointer()?
            .map(|p| p.alias)
            .context("no active account set; pass an explicit alias: `agyctl reset <alias>`")?
    };

    let candidates = load_all_candidates(paths, true).await?;
    let found = candidates
        .into_iter()
        .find(|c| c.alias == target_alias)
        .with_context(|| format!("account `{target_alias}` not found"))?;

    let reset = found
        .snapshot
        .select_soonest_eligible_reset(reset_id)
        .map_err(anyhow::Error::from)?;

    confirm_reset(&found.alias, reset, yes)?;

    let updated = execute_reset_claim(
        paths,
        &found.alias,
        found.source,
        &reset.reset_id,
        found.snapshot.cloudaicompanion_project.as_deref(),
    )
    .await?;

    println!(
        "Redeemed banked reset `{}` on `{}` (Gemini 5h: {}, Weekly: {}, 3P 5h: {}, Weekly: {})",
        reset.reset_id,
        found.alias,
        fmt_opt_bucket(&updated.gemini_5h),
        fmt_opt_bucket(&updated.gemini_weekly),
        fmt_opt_bucket(&updated.third_party_5h),
        fmt_opt_bucket(&updated.third_party_weekly),
    );
    Ok(())
}

/// Execute the actual idempotent reset redemption locally or via `agyctl-central`.
pub async fn execute_reset_claim(
    paths: &AppPaths,
    alias: &str,
    source: ActiveSource,
    reset_id: &str,
    project: Option<&str>,
) -> Result<QuotaSnapshot> {
    let request_id = format!("agyctl-reset-{}", Uuid::new_v4());
    match source {
        ActiveSource::Local => {
            let store = ProfileStore::new(paths.clone());
            let prof = store.get(alias)?;
            let http = reqwest::Client::new();
            let updated = claim_banked_quota_reset(
                &http,
                &prof.envelope.token.access_token,
                reset_id,
                &request_id,
                project,
                None,
            )
            .await?;
            Ok(updated)
        }
        #[cfg(feature = "central")]
        ActiveSource::Server | ActiveSource::Borrowed => {
            let conn = crate::central::client::ServerConnection::load(paths)?
                .context("not connected to account server")?;
            let client = crate::central::client::CentralClient::from_connection(&conn);
            client
                .claim_reset(alias, Some(reset_id.to_string()), &request_id)
                .await
        }
        #[cfg(not(feature = "central"))]
        ActiveSource::Server | ActiveSource::Borrowed => {
            bail!("central feature disabled in this build")
        }
    }
}

fn confirm_reset(alias: &str, reset: &BankedReset, yes: bool) -> Result<()> {
    if yes {
        return Ok(());
    }
    if !std::io::stdin().is_terminal() {
        bail!(
            "refusing to redeem banked reset `{}` on `{alias}` in non-interactive shell without `-y`/`--yes`",
            reset.reset_id
        );
    }
    let ok = dialoguer::Confirm::new()
        .with_prompt(format!(
            "Redeem banked reset `{}` on `{alias}`?",
            reset.reset_id
        ))
        .default(false)
        .interact()?;
    if !ok {
        bail!("aborted reset redemption");
    }
    Ok(())
}

fn render_bar(pct: u8, width: usize) -> String {
    let filled = ((usize::from(pct) * width) + 50) / 100;
    let empty = width.saturating_sub(filled);
    format!("{}{}", "█".repeat(filled), "░".repeat(empty))
}

fn fmt_opt_bucket(b: &Option<QuotaBucket>) -> String {
    b.as_ref()
        .map(|x| format!("{}%", x.remaining_pct()))
        .unwrap_or_else(|| "-".to_string())
}
