//! Dual-purpose statusline engine:
//! 1. Offline prompt formatter (`agyctl statusline`) for tmux, Starship, zsh, and Herdr.
//! 2. Native `agy` `statusLine` command hook (`agyctl statusline --ingest`) that passively
//!    harvests live quota, plan tier, email, and cost JSON from stdin into `~/.agyctl/statusline.json`.

use std::collections::HashMap;
use std::io::Read;

use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::config::{AppPaths, atomic_write_private};
use crate::quota::pace::format_reset_countdown;

/// Cached credential-free statusline snapshot persisted at `~/.agyctl/statusline.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StatuslineCache {
    pub updated_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alias: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plan_tier: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gemini_5h_pct: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gemini_weekly_pct: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gemini_weekly_reset: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub third_party_5h_pct: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub third_party_weekly_pct: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_cost_usd: Option<f64>,
}

/// Subset of the JSON payload piped by `agy` to its configured `statusLine.command`.
#[derive(Debug, Deserialize)]
struct AgyStatuslinePayload {
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    plan_tier: Option<String>,
    #[serde(default)]
    model: Option<AgyStatuslineModel>,
    #[serde(default)]
    agent_state: Option<String>,
    #[serde(default)]
    quota: HashMap<String, AgyStatuslineQuota>,
    #[serde(default)]
    cost: Option<AgyStatuslineCost>,
}

#[derive(Debug, Deserialize)]
struct AgyStatuslineModel {
    #[serde(default)]
    display_name: Option<String>,
}

#[derive(Debug, Deserialize)]
struct AgyStatuslineQuota {
    #[serde(default)]
    remaining_fraction: Option<f64>,
    #[serde(default)]
    reset_time: Option<DateTime<Utc>>,
}

#[derive(Debug, Deserialize)]
struct AgyStatuslineCost {
    #[serde(default)]
    total_usd: Option<f64>,
}

/// Write a cache entry atomically.
pub fn write_cache(paths: &AppPaths, cache: &StatuslineCache) -> Result<()> {
    let bytes = serde_json::to_vec_pretty(cache)?;
    atomic_write_private(&paths.statusline_cache_file(), &bytes)?;
    Ok(())
}

/// Read the cached statusline snapshot if present.
pub fn read_cache(paths: &AppPaths) -> Option<StatuslineCache> {
    let bytes = std::fs::read(paths.statusline_cache_file()).ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// Render a compact single-line status string for tmux/Starship/HerdR.
pub fn format_prompt_line(cache: &StatuslineCache, now: DateTime<Utc>) -> String {
    let name = cache
        .alias
        .as_deref()
        .or(cache.email.as_deref())
        .unwrap_or("agy");
    let mut parts = vec![name.to_string()];

    if let (Some(g5), Some(gw)) = (cache.gemini_5h_pct, cache.gemini_weekly_pct) {
        parts.push(format!("gem {g5}%/{gw}%"));
    } else if let Some(gw) = cache.gemini_weekly_pct {
        parts.push(format!("gem {gw}% wk"));
    }

    if let (Some(p5), Some(pw)) = (cache.third_party_5h_pct, cache.third_party_weekly_pct) {
        parts.push(format!("3p {p5}%/{pw}%"));
    }

    if let Some(reset) = cache.gemini_weekly_reset {
        let cd = format_reset_countdown(Some(reset), now);
        if cd != "-" {
            parts.push(cd);
        }
    }

    parts.join(" · ")
}

/// Ingest `agy`'s native `statusLine` JSON payload from stdin, update cache, and print a TUI line.
pub fn ingest_from_stdin(paths: &AppPaths, active_alias: Option<String>) -> Result<String> {
    let mut input = String::new();
    std::io::stdin()
        .read_to_string(&mut input)
        .context("failed reading agy statusLine payload from stdin")?;
    ingest_payload(paths, &input, active_alias)
}

/// Pure testable payload ingestion logic.
pub fn ingest_payload(
    paths: &AppPaths,
    raw_json: &str,
    active_alias: Option<String>,
) -> Result<String> {
    let payload: AgyStatuslinePayload =
        serde_json::from_str(raw_json).context("invalid agy statusLine JSON payload")?;

    let pct = |key: &str| -> Option<u8> {
        payload
            .quota
            .get(key)
            .and_then(|q| q.remaining_fraction)
            .map(|f| (f.clamp(0.0, 1.0) * 100.0).round() as u8)
    };

    let cache = StatuslineCache {
        updated_at: Utc::now(),
        alias: active_alias,
        email: payload.email.clone(),
        plan_tier: payload.plan_tier.clone(),
        gemini_5h_pct: pct("gemini-5h"),
        gemini_weekly_pct: pct("gemini-weekly"),
        gemini_weekly_reset: payload
            .quota
            .get("gemini-weekly")
            .and_then(|q| q.reset_time),
        third_party_5h_pct: pct("3p-5h"),
        third_party_weekly_pct: pct("3p-weekly"),
        total_cost_usd: payload.cost.and_then(|c| c.total_usd),
    };
    let _ = write_cache(paths, &cache);

    let mut line = format_prompt_line(&cache, Utc::now());
    if let Some(model) = payload.model.and_then(|m| m.display_name) {
        line.push_str(&format!(" · {model}"));
    }
    if let Some(state) = payload.agent_state {
        line.push_str(&format!(" [{state}]"));
    }
    Ok(line)
}

/// Install `agyctl statusline --ingest` into `~/.gemini/antigravity-cli/settings.json`.
pub fn install_agy_hook(paths: &AppPaths, stack_with_default: bool) -> Result<()> {
    let settings_path = paths.agy_cli_settings_file();
    let mut root: serde_json::Value = if settings_path.exists() {
        let raw = std::fs::read_to_string(&settings_path)?;
        serde_json::from_str(&raw).unwrap_or_else(|_| serde_json::json!({}))
    } else {
        serde_json::json!({})
    };

    let obj = root
        .as_object_mut()
        .context("settings.json top-level must be a JSON object")?;
    obj.insert(
        "statusLine".to_string(),
        serde_json::json!({
            "type": "command",
            "command": "agyctl statusline --ingest",
            "enabled": true,
            "stack_with_default": stack_with_default
        }),
    );

    atomic_write_private(&settings_path, &serde_json::to_vec_pretty(&root)?)?;
    Ok(())
}
