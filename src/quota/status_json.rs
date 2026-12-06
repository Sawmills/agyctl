//! Versioned machine-readable JSON output schemas (`schema_version: 1`).

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::auth::AuthMethod;
use crate::quota::QuotaSnapshot;
use crate::store::{ActiveSource, PlanTier};

pub const SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StatusDocument {
    pub schema_version: u32,
    pub generated_at: DateTime<Utc>,
    pub active_alias: Option<String>,
    pub accounts: Vec<StatusAccountJson>,
    pub fleet_gemini_pace: Option<i32>,
    pub fleet_3p_pace: Option<i32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StatusAccountJson {
    pub alias: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    pub source: ActiveSource,
    pub auth_method: AuthMethod,
    pub plan_tier: PlanTier,
    pub active: bool,
    pub quota: QuotaSnapshot,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gemini_pace: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub third_party_pace: Option<i32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WhoamiDocument {
    pub schema_version: u32,
    pub alias: Option<String>,
    pub email: Option<String>,
    pub auth_method: Option<AuthMethod>,
    pub source: Option<ActiveSource>,
    pub app_auth_enabled: bool,
    pub token_remaining_minutes: Option<i64>,
    pub keyring_backend: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DoctorDocument {
    pub schema_version: u32,
    pub ok: bool,
    pub checks: Vec<DoctorCheck>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DoctorCheck {
    pub name: String,
    pub status: CheckStatus,
    pub summary: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fix: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CheckStatus {
    Ok,
    Warn,
    Error,
}
