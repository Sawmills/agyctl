//! Quota, AI credits, and banked reset parsing via the **unmodified `agy` CLI**.
//!
//! `agyctl` never calls Google Antigravity APIs or uses Antigravity OAuth tokens directly.
//! All live quota observations are produced by invoking the official unmodified `agy` binary:
//! - `agy usage --json` (dual-group 5h + weekly buckets and `bankedResets[]`)
//! - `agy -p /credits --output-format json` (optional AI credits balance)
//! - Passive `statusLine` hook ingestion (`agyctl statusline --ingest`)

use std::process::Command;

use chrono::{DateTime, Utc};
use serde::Deserialize;

use crate::auth::AntigravityKeyringEnvelope;
use crate::config::AppPaths;
use crate::error::QuotaError;
use crate::isolated_home::{capture_rotated_token, provision_exec_home};
use crate::quota::{BankedReset, QuotaBucket, QuotaSnapshot};

/// Parse the JSON output emitted by `agy usage --json`.
pub fn parse_agy_usage_json(raw: &str) -> Result<QuotaSnapshot, QuotaError> {
    #[derive(Deserialize)]
    struct Root {
        status: Option<String>,
        error: Option<String>,
        command: Option<CommandObj>,
    }
    #[derive(Deserialize)]
    struct CommandObj {
        data: Option<UsageData>,
    }
    #[derive(Deserialize)]
    struct UsageData {
        #[serde(default)]
        groups: Vec<GroupObj>,
        #[serde(default, alias = "bankedResets")]
        banked_resets: Vec<serde_json::Value>,
    }
    #[derive(Deserialize)]
    struct GroupObj {
        #[serde(default)]
        name: String,
        #[serde(default)]
        description: String,
        #[serde(default)]
        buckets: Vec<BucketObj>,
    }
    #[derive(Deserialize)]
    struct BucketObj {
        id: String,
        #[serde(default)]
        window: String,
        #[serde(default)]
        remaining_fraction: f64,
        #[serde(default)]
        reset_time: Option<DateTime<Utc>>,
    }

    let parsed: Root = serde_json::from_str(raw)
        .map_err(|e| QuotaError::FetchFailed(format!("invalid agy usage JSON: {e}")))?;

    if parsed.status.as_deref() == Some("ERROR") {
        return Err(QuotaError::FetchFailed(
            parsed
                .error
                .unwrap_or_else(|| "agy usage returned ERROR".to_string()),
        ));
    }

    let mut snap = QuotaSnapshot {
        fetched_at: Some(Utc::now()),
        ..QuotaSnapshot::default()
    };

    if let Some(data) = parsed.command.and_then(|c| c.data) {
        for group in data.groups {
            if group.buckets.is_empty() {
                detect_admin_managed_group(&mut snap, &group.name, &group.description);
            }
            for b in group.buckets {
                let bucket = QuotaBucket {
                    id: b.id.clone(),
                    window: b.window,
                    remaining_fraction: b.remaining_fraction,
                    reset_time: b.reset_time,
                };
                assign_bucket(&mut snap, bucket);
            }
        }
        snap.banked_resets = parse_banked_resets_array(&data.banked_resets);
    }

    Ok(snap)
}

/// Parse the JSON output emitted by `agy -p /credits --output-format json`.
pub fn parse_agy_credits_json(raw: &str) -> Result<i64, QuotaError> {
    #[derive(Deserialize)]
    struct Root {
        command: Option<Cmd>,
    }
    #[derive(Deserialize)]
    struct Cmd {
        data: Option<Data>,
    }
    #[derive(Deserialize)]
    struct Data {
        remaining_credits: Option<i64>,
    }
    let parsed: Root = serde_json::from_str(raw)
        .map_err(|e| QuotaError::FetchFailed(format!("invalid agy credits JSON: {e}")))?;
    parsed
        .command
        .and_then(|c| c.data)
        .and_then(|d| d.remaining_credits)
        .ok_or_else(|| QuotaError::FetchFailed("missing remaining_credits field".to_string()))
}

/// Parse a `QuotaSummary` JSON structure (used for `agy usage --json` payloads and unit tests).
pub fn apply_quota_summary_json(snap: &mut QuotaSnapshot, body: &serde_json::Value) {
    let root = body
        .pointer("/summary/response")
        .or_else(|| body.get("response"))
        .or_else(|| body.get("quotaSummary"))
        .unwrap_or(body);

    if let Some(groups) = root.get("groups").and_then(|v| v.as_array()) {
        for group in groups {
            let Some(buckets) = group.get("buckets").and_then(|v| v.as_array()) else {
                continue;
            };
            if buckets.is_empty() {
                let name = group
                    .get("name")
                    .or_else(|| group.get("displayName"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let desc = group
                    .get("description")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                detect_admin_managed_group(snap, name, desc);
            }
            for item in buckets {
                let id = item
                    .get("bucketId")
                    .or_else(|| item.get("id"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let window = item
                    .get("window")
                    .or_else(|| item.get("refreshWindowLabel"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let remaining = item
                    .get("remainingFraction")
                    .or_else(|| item.get("remaining_fraction"))
                    .and_then(|v| v.as_f64())
                    .unwrap_or(1.0);
                let reset_time = item
                    .get("resetTime")
                    .or_else(|| item.get("reset_time"))
                    .and_then(|v| v.as_str())
                    .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
                    .map(|dt| dt.with_timezone(&Utc));
                assign_bucket(
                    snap,
                    QuotaBucket {
                        id,
                        window,
                        remaining_fraction: remaining,
                        reset_time,
                    },
                );
            }
        }
    }

    if let Some(resets) = root
        .get("bankedResets")
        .or_else(|| root.get("banked_resets"))
        .and_then(|v| v.as_array())
    {
        snap.banked_resets = parse_banked_resets_array(resets);
    }
}

fn parse_banked_resets_array(items: &[serde_json::Value]) -> Vec<BankedReset> {
    items
        .iter()
        .filter_map(|item| {
            let reset_id = item
                .get("resetId")
                .or_else(|| item.get("reset_id"))
                .and_then(|v| v.as_str())?
                .to_string();
            let display_label = item
                .get("displayLabel")
                .or_else(|| item.get("display_label"))
                .and_then(|v| v.as_str())
                .map(str::to_string);
            let bucket_ids = item
                .get("bucketIds")
                .or_else(|| item.get("bucket_ids"))
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default();
            let claimable = item
                .get("claimable")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let ineligible_reason = item
                .get("ineligibleReason")
                .or_else(|| item.get("ineligible_reason"))
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty() && !s.ends_with("_UNSPECIFIED"))
                .map(str::to_string);
            let expire_time = item
                .get("expireTime")
                .or_else(|| item.get("expire_time"))
                .and_then(|v| v.as_str())
                .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
                .map(|dt| dt.with_timezone(&Utc));
            let remaining_count = item
                .get("remainingCount")
                .or_else(|| item.get("remaining_count"))
                .and_then(|v| v.as_u64())
                .map(|n| n as u32)
                .unwrap_or(1);
            Some(BankedReset {
                reset_id,
                display_label,
                bucket_ids,
                claimable,
                ineligible_reason,
                expire_time,
                remaining_count,
            })
        })
        .collect()
}

fn detect_admin_managed_group(snap: &mut QuotaSnapshot, name: &str, description: &str) {
    let name_lower = name.to_ascii_lowercase();
    let desc_lower = description.to_ascii_lowercase();
    let is_gemini = name_lower.contains("gemini") || desc_lower.contains("gemini usage");
    let draws_included_quota = desc_lower.contains("draws from your quota")
        || (desc_lower.contains("your quota")
            && !desc_lower.contains("not included in base quota"));
    if is_gemini && draws_included_quota {
        snap.gemini_admin_managed = true;
        if snap.plan_tier == crate::store::PlanTier::Unknown && desc_lower.contains("administrator")
        {
            snap.plan_tier = crate::store::PlanTier::EnterpriseStandard;
        }
    }
}

fn assign_bucket(snap: &mut QuotaSnapshot, bucket: QuotaBucket) {
    let lower = bucket.id.to_ascii_lowercase();
    let is_3p = lower.contains("3p") || lower.contains("claude") || lower.contains("gpt");
    let is_weekly = lower.contains("week") || bucket.window.eq_ignore_ascii_case("weekly");
    let target = match (is_3p, is_weekly) {
        (false, false) => &mut snap.gemini_5h,
        (false, true) => &mut snap.gemini_weekly,
        (true, false) => &mut snap.third_party_5h,
        (true, true) => &mut snap.third_party_weekly,
    };
    *target = Some(bucket);
}

/// Invoke the official unmodified `agy usage --json` (and optionally `/credits`) for the currently
/// active OS keyring / file-store account.
pub fn fetch_active_via_agy_cli() -> Result<QuotaSnapshot, QuotaError> {
    let usage_out = Command::new("agy")
        .args(["usage", "--json"])
        .output()
        .map_err(|e| QuotaError::FetchFailed(format!("failed to run `agy usage --json`: {e}")))?;

    if !usage_out.status.success() {
        let stderr = String::from_utf8_lossy(&usage_out.stderr);
        let stdout = String::from_utf8_lossy(&usage_out.stdout);
        let msg = if !stderr.trim().is_empty() {
            stderr.trim().to_string()
        } else {
            stdout.trim().to_string()
        };
        return Err(QuotaError::FetchFailed(msg));
    }
    let mut snap = parse_agy_usage_json(&String::from_utf8_lossy(&usage_out.stdout))?;

    if let Ok(credits_out) = Command::new("agy")
        .args(["-p", "/credits", "--output-format", "json"])
        .output()
        && credits_out.status.success()
        && let Ok(credits) = parse_agy_credits_json(&String::from_utf8_lossy(&credits_out.stdout))
    {
        snap.remaining_credits = Some(credits);
    }

    Ok(snap)
}

/// Invoke the official unmodified `agy usage --json` inside an isolated exec home
/// (`~/.agyctl/exec-homes/<alias>`) so multiple local profiles can be queried concurrently without
/// touching the host OS keyring or calling Google APIs directly from `agyctl`.
pub fn fetch_profile_via_isolated_agy(
    paths: &AppPaths,
    alias: &str,
    envelope: &AntigravityKeyringEnvelope,
    include_credits: bool,
) -> Result<QuotaSnapshot, QuotaError> {
    let home = provision_exec_home(paths, alias, envelope)
        .map_err(|e| QuotaError::FetchFailed(format!("provision exec home for `{alias}`: {e}")))?;

    let mut cmd = Command::new("agy");
    cmd.args(["usage", "--json"]);
    home.apply_env(&mut cmd);

    let usage_out = cmd
        .output()
        .map_err(|e| QuotaError::FetchFailed(format!("failed to run `agy usage --json`: {e}")))?;

    // Capture any token refreshed by unmodified `agy` during the usage check.
    capture_rotated_token(paths, alias, &home);

    if !usage_out.status.success() {
        let stderr = String::from_utf8_lossy(&usage_out.stderr);
        let stdout = String::from_utf8_lossy(&usage_out.stdout);
        let msg = if !stderr.trim().is_empty() {
            stderr.trim().to_string()
        } else {
            stdout.trim().to_string()
        };
        return Err(QuotaError::FetchFailed(msg));
    }

    let mut snap = parse_agy_usage_json(&String::from_utf8_lossy(&usage_out.stdout))?;

    if include_credits {
        let mut cred_cmd = Command::new("agy");
        cred_cmd.args(["-p", "/credits", "--output-format", "json"]);
        home.apply_env(&mut cred_cmd);
        if let Ok(credits_out) = cred_cmd.output()
            && credits_out.status.success()
            && let Ok(credits) =
                parse_agy_credits_json(&String::from_utf8_lossy(&credits_out.stdout))
        {
            snap.remaining_credits = Some(credits);
        }
    }

    Ok(snap)
}
