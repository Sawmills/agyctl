//! `agyctl status`: Dual-group (`Gemini` + `3P`) 5h/weekly dashboard, fleet pace, `--watch`, `--json`.

use std::time::Duration;

use anyhow::Result;
use chrono::Utc;
use comfy_table::{Cell, ContentArrangement, Table, presets::UTF8_FULL};

use crate::ansi;
use crate::commands::load_all_candidates;
use crate::config::AppPaths;
use crate::quota::pace::{format_pace, format_reset_countdown, weekly_pace_delta};
use crate::quota::status_json::{SCHEMA_VERSION, StatusAccountJson, StatusDocument};
use crate::quota::{QuotaBucket, QuotaGroup};
use crate::statusline::{StatuslineCache, write_cache};
use crate::store::{ActiveSource, ProfileStore};

pub struct StatusOptions {
    pub json: bool,
    pub rate_limited: bool,
    pub usage_based: bool,
    pub group: Option<QuotaGroup>,
    pub watch: Option<u64>,
}

pub async fn run(paths: &AppPaths, opts: StatusOptions) -> Result<()> {
    if let Some(secs) = opts.watch {
        loop {
            print!("\x1b[2J\x1b[H");
            render_once(paths, &opts).await?;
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
    render_once(paths, &opts).await
}

async fn render_once(paths: &AppPaths, opts: &StatusOptions) -> Result<()> {
    let now = Utc::now();
    let store = ProfileStore::new(paths.clone());
    let active_alias = store.read_active_pointer().ok().flatten().map(|p| p.alias);
    let mut candidates = load_all_candidates(paths, true).await?;

    if opts.rate_limited {
        candidates.retain(|c| match opts.group {
            Some(g) => c.snapshot.is_group_exhausted(g),
            None => c.snapshot.is_any_exhausted(),
        });
    } else if opts.usage_based {
        candidates.retain(|c| c.auth_method.is_usage_based() || c.plan_tier.is_usage_based());
    }

    let mut gem_paces = Vec::new();
    let mut p3_paces = Vec::new();
    let mut json_rows = Vec::with_capacity(candidates.len());

    for c in &candidates {
        let gp = c
            .snapshot
            .gemini_weekly
            .as_ref()
            .and_then(|b| weekly_pace_delta(b, now));
        let pp = c
            .snapshot
            .third_party_weekly
            .as_ref()
            .and_then(|b| weekly_pace_delta(b, now));
        if let Some(v) = gp {
            gem_paces.push(v);
        }
        if let Some(v) = pp {
            p3_paces.push(v);
        }

        let is_active = active_alias.as_deref() == Some(c.alias.as_str());
        if is_active {
            let _ = write_cache(
                paths,
                &StatuslineCache {
                    updated_at: now,
                    alias: Some(c.alias.clone()),
                    email: c.email.clone(),
                    plan_tier: Some(c.plan_tier.display_name().to_string()),
                    gemini_5h_pct: c
                        .snapshot
                        .gemini_5h
                        .as_ref()
                        .map(QuotaBucket::remaining_pct),
                    gemini_weekly_pct: c
                        .snapshot
                        .gemini_weekly
                        .as_ref()
                        .map(QuotaBucket::remaining_pct),
                    gemini_weekly_reset: c
                        .snapshot
                        .gemini_weekly
                        .as_ref()
                        .and_then(QuotaBucket::effective_reset_time),
                    third_party_5h_pct: c
                        .snapshot
                        .third_party_5h
                        .as_ref()
                        .map(QuotaBucket::remaining_pct),
                    third_party_weekly_pct: c
                        .snapshot
                        .third_party_weekly
                        .as_ref()
                        .map(QuotaBucket::remaining_pct),
                    total_cost_usd: None,
                },
            );
        }

        json_rows.push(StatusAccountJson {
            alias: c.alias.clone(),
            label: c.label.clone(),
            email: c.email.clone(),
            source: c.source,
            auth_method: c.auth_method.clone(),
            plan_tier: c.plan_tier.clone(),
            active: is_active,
            quota: c.snapshot.clone(),
            gemini_pace: gp,
            third_party_pace: pp,
        });
    }

    let fleet_gem_pace = average_i32(&gem_paces);
    let fleet_3p_pace = average_i32(&p3_paces);

    if opts.json {
        let doc = StatusDocument {
            schema_version: SCHEMA_VERSION,
            generated_at: now,
            active_alias,
            accounts: json_rows,
            fleet_gemini_pace: fleet_gem_pace,
            fleet_3p_pace,
        };
        println!("{}", serde_json::to_string_pretty(&doc)?);
        return Ok(());
    }

    if candidates.is_empty() {
        println!(
            "No accounts found. Run `agyctl save <alias>` to import your live login, `agyctl login <alias>` to add an account, or `agyctl quickstart` for a guided walkthrough."
        );
        return Ok(());
    }

    let mut table = Table::new();
    table
        .load_preset(UTF8_FULL)
        .set_content_arrangement(ContentArrangement::Dynamic)
        .set_header(vec![
            "Account",
            "Plan",
            "Gemini 5h / Wk",
            "3P (Claude) 5h / Wk",
            "Wk Reset",
            "Resets",
            "AI Credits",
            "State",
            "Pace",
        ]);

    for (c, row) in candidates.iter().zip(&json_rows) {
        let name = if row.active {
            format!("* {}", c.alias)
        } else {
            c.alias.clone()
        };
        let gem_cell = format_pair(&c.snapshot.gemini_5h, &c.snapshot.gemini_weekly);
        let p3_cell = format_pair(&c.snapshot.third_party_5h, &c.snapshot.third_party_weekly);
        let reset_cell = format_reset_countdown(
            c.snapshot
                .gemini_weekly
                .as_ref()
                .and_then(QuotaBucket::effective_reset_time),
            now,
        );
        let resets_cell = {
            let total = c.snapshot.total_banked_resets();
            if total == 0 {
                "-".to_string()
            } else {
                format!("{total}/{}", c.snapshot.claimable_banked_resets())
            }
        };
        let credits_cell = c
            .snapshot
            .remaining_credits
            .map(|n| n.to_string())
            .unwrap_or_else(|| "-".to_string());
        let state_cell = if c.snapshot.error.is_some() {
            "error".to_string()
        } else {
            match c.source {
                ActiveSource::Local => {
                    if c.active_leases > 0 {
                        format!("local ({}L)", c.active_leases)
                    } else {
                        "local".to_string()
                    }
                }
                ActiveSource::Server => match &c.reported_by_machine {
                    Some(m) => format!("remote:{m} ({}L)", c.active_leases),
                    None => format!("remote ({}L)", c.active_leases),
                },
            }
        };
        let pace_cell = match opts.group {
            Some(QuotaGroup::ThirdParty) => row.third_party_pace.map(format_pace),
            _ => row.gemini_pace.map(format_pace),
        }
        .unwrap_or_else(|| "-".to_string());

        table.add_row(vec![
            Cell::new(name),
            Cell::new(c.plan_tier.display_name()),
            Cell::new(gem_cell),
            Cell::new(p3_cell),
            Cell::new(reset_cell),
            Cell::new(resets_cell),
            Cell::new(credits_cell),
            Cell::new(state_cell),
            Cell::new(pace_cell),
        ]);
    }

    if fleet_gem_pace.is_some() || fleet_3p_pace.is_some() {
        let pace_summary = match (fleet_gem_pace, fleet_3p_pace) {
            (Some(g), Some(p)) => format!("gem {} · 3p {}", format_pace(g), format_pace(p)),
            (Some(g), None) => format_pace(g),
            (None, Some(p)) => format_pace(p),
            (None, None) => "-".to_string(),
        };
        table.add_row(vec![
            Cell::new("Fleet"),
            Cell::new(""),
            Cell::new(""),
            Cell::new(""),
            Cell::new(""),
            Cell::new(""),
            Cell::new(""),
            Cell::new(""),
            Cell::new(pace_summary),
        ]);
    }

    println!("{table}");
    Ok(())
}

fn format_pair(five_h: &Option<QuotaBucket>, weekly: &Option<QuotaBucket>) -> String {
    match (five_h, weekly) {
        (Some(a), Some(b)) => format!("{}% / {}%", a.remaining_pct(), b.remaining_pct()),
        (Some(a), None) => format!("{}% / -", a.remaining_pct()),
        (None, Some(b)) => format!("- / {}%", b.remaining_pct()),
        (None, None) => "-".to_string(),
    }
}

fn average_i32(values: &[i32]) -> Option<i32> {
    if values.is_empty() {
        return None;
    }
    let sum: i64 = values.iter().map(|&v| i64::from(v)).sum();
    Some((sum as f64 / values.len() as f64).round() as i32)
}
