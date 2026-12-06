//! Weekly fleet pace calculations for Antigravity's dual quota groups.

use chrono::{DateTime, Duration, Utc};

use crate::quota::QuotaBucket;

const WEEKLY_WINDOW_SECS: f64 = 7.0 * 24.0 * 3600.0;

/// Signed percentage-point pace relative to even linear consumption over the 7-day window.
///
/// Positive (`+ahead`) means burning faster than steady pace; negative (`-behind`) means spare
/// weekly budget remains relative to elapsed time.
pub fn weekly_pace_delta(bucket: &QuotaBucket, now: DateTime<Utc>) -> Option<i32> {
    let reset = bucket.effective_reset_time()?;
    let remaining_secs = (reset - now).num_seconds().max(0) as f64;
    if remaining_secs > WEEKLY_WINDOW_SECS {
        return None;
    }
    let elapsed_fraction =
        ((WEEKLY_WINDOW_SECS - remaining_secs) / WEEKLY_WINDOW_SECS).clamp(0.0, 1.0);
    let actual_used_pct = (1.0 - bucket.remaining_fraction.clamp(0.0, 1.0)) * 100.0;
    let expected_used_pct = elapsed_fraction * 100.0;
    Some((actual_used_pct - expected_used_pct).round() as i32)
}

/// Format a pace delta concisely (`+4 ahead`, `-8 behind`, `on pace`).
pub fn format_pace(delta: i32) -> String {
    if delta > 0 {
        format!("+{delta} ahead")
    } else if delta < 0 {
        format!("{delta} behind")
    } else {
        "on pace".to_string()
    }
}

/// Format a future reset timestamp as a compact relative countdown (`in 5d 14h`, `in 42m`).
pub fn format_reset_countdown(reset: Option<DateTime<Utc>>, now: DateTime<Utc>) -> String {
    let Some(ts) = reset.filter(|t| t.timestamp() > 86_400) else {
        return "-".to_string();
    };
    let diff = ts - now;
    if diff <= Duration::zero() {
        return "now".to_string();
    }
    let total_mins = diff.num_minutes();
    let days = total_mins / (24 * 60);
    let hours = (total_mins % (24 * 60)) / 60;
    let mins = total_mins % 60;
    if days > 0 {
        format!("in {days}d {hours}h")
    } else if hours > 0 {
        format!("in {hours}h {mins}m")
    } else {
        format!("in {mins}m")
    }
}
