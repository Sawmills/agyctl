//! Live Google Antigravity quota, AI credits, and banked reset RPCs:
//! - `POST /v1internal:loadCodeAssist` (plan tier `paidTier` > `currentTier`, project ID, credits)
//! - `POST /v1internal:retrieveUserQuotaSummary` (dual-group buckets + `bankedResets[]`)
//! - `POST /v1internal:fetchAvailableModels` (per-model live `quotaInfo` fallback for Gemini/3P)
//! - `POST /v1internal:claimBankedQuotaReset` (idempotent banked quota reset redemption)
//! - Official CLI fallback (`agy usage --json` and `agy -p /credits --output-format json`)

use std::process::Command;
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::Deserialize;

use crate::error::QuotaError;
use crate::quota::{BankedReset, QuotaBucket, QuotaSnapshot};
use crate::store::PlanTier;

pub const DEFAULT_AICODE_BASE: &str = "https://aicode.googleapis.com";
pub const DEFAULT_CLOUDCODE_BASE: &str = "https://daily-cloudcode-pa.googleapis.com";
pub const FALLBACK_CLOUDCODE_BASE: &str = "https://cloudcode-pa.googleapis.com";
const USER_AGENT: &str = "antigravity-cli/1.5.25";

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

/// Fetch live dual-group quota, plan tier (`paidTier` > `currentTier`), AI credits, and
/// `bankedResets[]` directly from Google's `cloudcode-pa` endpoints using an OAuth access token.
pub async fn fetch_quota_direct(
    client: &reqwest::Client,
    access_token: &str,
    base_url: Option<&str>,
) -> Result<QuotaSnapshot, QuotaError> {
    let base = resolve_base(base_url);
    let mut snap = QuotaSnapshot {
        fetched_at: Some(Utc::now()),
        ..QuotaSnapshot::default()
    };

    // 1. POST /v1internal:loadCodeAssist -> paidTier / currentTier / cloudaicompanionProject.
    let load_url = format!("{base}/v1internal:loadCodeAssist");
    if let Ok(resp) = client
        .post(&load_url)
        .timeout(Duration::from_secs(12))
        .header("User-Agent", USER_AGENT)
        .bearer_auth(access_token)
        .json(&serde_json::json!({ "metadata": { "ideType": "ANTIGRAVITY" } }))
        .send()
        .await
        && resp.status().is_success()
        && let Ok(val) = resp.json::<serde_json::Value>().await
    {
        // IMPORTANT: Check `paidTier` before `currentTier` (Google returns `free-tier` in
        // `currentTier` alongside `g1-ultra-tier` / `g1-pro-tier` in `paidTier`).
        if let Some(tier_id) = val
            .pointer("/paidTier/id")
            .or_else(|| val.pointer("/paidTier/name"))
            .or_else(|| val.pointer("/currentTier/id"))
            .or_else(|| val.pointer("/currentTier/name"))
            .and_then(|v| v.as_str())
        {
            snap.plan_tier = PlanTier::from_raw(tier_id);
        }
        if let Some(proj) = val
            .get("cloudaicompanionProject")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
        {
            snap.cloudaicompanion_project = Some(proj.to_string());
        }
        if let Some(credits) = val
            .pointer("/aiCredits/remainingCredits")
            .or_else(|| val.pointer("/remainingCredits"))
            .and_then(|v| v.as_i64())
        {
            snap.remaining_credits = Some(credits);
        }
    }

    let proj_payload = match &snap.cloudaicompanion_project {
        Some(p) => serde_json::json!({ "project": p }),
        None => serde_json::json!({}),
    };

    // 2. GET https://aicode.googleapis.com/v1alpha/remote:getUserQuotaSummary
    // Returns both Gemini (5h + weekly) and Claude/GPT (5h + weekly) plus `bankedResets[]`
    // for AICode-routed accounts (Google AI Pro/Ultra/Enterprise).
    let mut got_summary = false;
    if base_url.is_none() || std::env::var("AGYCTL_AICODE_BASE").is_ok() {
        let aicode_base = resolve_aicode_base();
        let aicode_url = format!("{aicode_base}/v1alpha/remote:getUserQuotaSummary");
        if let Ok(resp) = client
            .get(&aicode_url)
            .timeout(Duration::from_secs(12))
            .header("User-Agent", USER_AGENT)
            .bearer_auth(access_token)
            .send()
            .await
            && resp.status().is_success()
            && let Ok(val) = resp.json::<serde_json::Value>().await
        {
            apply_quota_summary_json(&mut snap, &val);
            got_summary = true;
        }
    }

    // 3. POST /v1internal:retrieveUserQuotaSummary -> fallback / merge for non-AICode accounts
    // or any buckets/resets only exposed on cloudcode-pa.
    let summary_url = format!("{base}/v1internal:retrieveUserQuotaSummary");
    match client
        .post(&summary_url)
        .timeout(Duration::from_secs(12))
        .header("User-Agent", USER_AGENT)
        .bearer_auth(access_token)
        .json(&proj_payload)
        .send()
        .await
    {
        Ok(resp) if resp.status().is_success() => {
            if let Ok(summary_val) = resp.json::<serde_json::Value>().await {
                let mut ccpa = QuotaSnapshot::default();
                apply_quota_summary_json(&mut ccpa, &summary_val);
                if snap.gemini_5h.is_none() {
                    snap.gemini_5h = ccpa.gemini_5h;
                }
                if snap.gemini_weekly.is_none() {
                    snap.gemini_weekly = ccpa.gemini_weekly;
                }
                if snap.third_party_5h.is_none() {
                    snap.third_party_5h = ccpa.third_party_5h;
                }
                if snap.third_party_weekly.is_none() {
                    snap.third_party_weekly = ccpa.third_party_weekly;
                }
                if snap.banked_resets.is_empty() && !ccpa.banked_resets.is_empty() {
                    snap.banked_resets = ccpa.banked_resets;
                }
            }
        }
        Ok(resp) if !got_summary => {
            return Err(QuotaError::FetchFailed(format!(
                "retrieveUserQuotaSummary returned HTTP {}",
                resp.status().as_u16()
            )));
        }
        Err(e) if !got_summary => {
            return Err(QuotaError::FetchFailed(e.to_string()));
        }
        _ => {}
    }

    // 4. If 5h buckets were omitted by summary, enrich from /v1internal:fetchAvailableModels.
    if snap.gemini_5h.is_none() || snap.third_party_5h.is_none() {
        let models_url = format!("{base}/v1internal:fetchAvailableModels");
        if let Ok(resp) = client
            .post(&models_url)
            .timeout(Duration::from_secs(12))
            .header("User-Agent", USER_AGENT)
            .bearer_auth(access_token)
            .json(&proj_payload)
            .send()
            .await
            && resp.status().is_success()
            && let Ok(models_val) = resp.json::<serde_json::Value>().await
        {
            apply_available_models_quota(&mut snap, &models_val);
        }
    }

    Ok(snap)
}

/// Claim/redeem a banked quota reset via `POST https://aicode.googleapis.com/v1alpha:claimBankedQuotaReset`
/// (with fallback to `POST /v1internal:claimBankedQuotaReset`), using an explicit idempotency
/// `request_id` so ambiguous retries never double-spend a reset.
pub async fn claim_banked_quota_reset(
    client: &reqwest::Client,
    access_token: &str,
    reset_id: &str,
    request_id: &str,
    project: Option<&str>,
    base_url: Option<&str>,
) -> Result<QuotaSnapshot, QuotaError> {
    if base_url.is_none() || std::env::var("AGYCTL_AICODE_BASE").is_ok() {
        let aicode_base = resolve_aicode_base();
        let aicode_url = format!("{aicode_base}/v1alpha:claimBankedQuotaReset");
        let aicode_payload = serde_json::json!({
            "resetId": reset_id,
            "requestId": request_id,
        });
        if let Ok(resp) = client
            .post(&aicode_url)
            .timeout(Duration::from_secs(15))
            .header("User-Agent", USER_AGENT)
            .bearer_auth(access_token)
            .json(&aicode_payload)
            .send()
            .await
            && resp.status().is_success()
            && let Ok(val) = resp.json::<serde_json::Value>().await
        {
            let mut snap = QuotaSnapshot {
                fetched_at: Some(Utc::now()),
                ..QuotaSnapshot::default()
            };
            apply_quota_summary_json(&mut snap, &val);
            return Ok(snap);
        }
    }

    let base = resolve_base(base_url);
    let url = format!("{base}/v1internal:claimBankedQuotaReset");
    let mut payload = serde_json::json!({
        "resetId": reset_id,
        "requestId": request_id,
    });
    if let Some(proj) = project
        && let Some(obj) = payload.as_object_mut()
    {
        obj.insert(
            "project".to_string(),
            serde_json::Value::String(proj.to_string()),
        );
    }

    let resp = client
        .post(&url)
        .timeout(Duration::from_secs(15))
        .header("User-Agent", USER_AGENT)
        .bearer_auth(access_token)
        .json(&payload)
        .send()
        .await
        .map_err(|e| QuotaError::FetchFailed(format!("claimBankedQuotaReset failed: {e}")))?;

    let status = resp.status();
    if !status.is_success() {
        let body = resp.text().await.unwrap_or_default();
        return Err(QuotaError::FetchFailed(format!(
            "claimBankedQuotaReset returned HTTP {}: {}",
            status.as_u16(),
            body.chars().take(240).collect::<String>()
        )));
    }

    let val: serde_json::Value = resp
        .json()
        .await
        .map_err(|e| QuotaError::FetchFailed(format!("invalid claim response JSON: {e}")))?;

    let mut snap = QuotaSnapshot {
        fetched_at: Some(Utc::now()),
        ..QuotaSnapshot::default()
    };
    let summary_node = val.get("quotaSummary").unwrap_or(&val);
    apply_quota_summary_json(&mut snap, summary_node);
    Ok(snap)
}

/// Parse `RetrieveUserQuotaSummaryResponse`, `GetUserQuotaSummaryResponse` (`summary.response`),
/// or `ClaimBankedQuotaResetResponse` (`quotaSummary`).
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

/// Extract Gemini / 3P 5-hour quota info from `/v1internal:fetchAvailableModels`.
pub fn apply_available_models_quota(snap: &mut QuotaSnapshot, body: &serde_json::Value) {
    let Some(models) = body.get("models").and_then(|v| v.as_object()) else {
        return;
    };
    for (model_id, info) in models {
        let Some(qi) = info.get("quotaInfo") else {
            continue;
        };
        let Some(rem) = qi.get("remainingFraction").and_then(|v| v.as_f64()) else {
            continue;
        };
        let reset_time = qi
            .get("resetTime")
            .and_then(|v| v.as_str())
            .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
            .map(|dt| dt.with_timezone(&Utc));
        let lower = model_id.to_ascii_lowercase();
        let is_3p = lower.contains("claude") || lower.contains("gpt");
        let is_gemini = lower.contains("gemini");
        if !is_3p && !is_gemini {
            continue;
        }
        let target = if is_3p {
            &mut snap.third_party_5h
        } else {
            &mut snap.gemini_5h
        };
        let bucket = QuotaBucket {
            id: if is_3p { "3p-5h" } else { "gemini-5h" }.to_string(),
            window: "5h".to_string(),
            remaining_fraction: rem,
            reset_time,
        };
        match target {
            Some(existing) if existing.remaining_fraction <= bucket.remaining_fraction => {}
            _ => *target = Some(bucket),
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

fn resolve_aicode_base() -> String {
    std::env::var("AGYCTL_AICODE_BASE")
        .unwrap_or_else(|_| DEFAULT_AICODE_BASE.to_string())
        .trim_end_matches('/')
        .to_string()
}

fn resolve_base(base_url: Option<&str>) -> String {
    base_url
        .map(str::to_string)
        .or_else(|| std::env::var("AGYCTL_CLOUDCODE_BASE").ok())
        .unwrap_or_else(|| DEFAULT_CLOUDCODE_BASE.to_string())
        .trim_end_matches('/')
        .to_string()
}

/// Invoke the local `agy usage --json` and `agy -p /credits --output-format json` commands
/// for the currently active OS keyring account (returns complete Gemini + 3P 5h & weekly buckets).
pub fn fetch_active_via_agy_cli() -> Result<QuotaSnapshot, QuotaError> {
    let usage_out = Command::new("agy")
        .args(["usage", "--json"])
        .output()
        .map_err(|e| QuotaError::FetchFailed(format!("failed to run `agy usage --json`: {e}")))?;

    if !usage_out.status.success() {
        let stderr = String::from_utf8_lossy(&usage_out.stderr);
        return Err(QuotaError::FetchFailed(stderr.trim().to_string()));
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
