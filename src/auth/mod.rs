//! Antigravity authentication envelopes, token freshness ordering, and Google identity/keyring adapters.

pub mod identity;
pub mod keyring;

use std::fmt;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};

use crate::error::KeyringError;

/// Prefix written by `zalando/go-keyring` on macOS/Linux when storing non-trivial payloads.
pub const GO_KEYRING_BASE64_PREFIX: &str = "go-keyring-base64:";

/// OS keyring service name used by Antigravity CLI, Antigravity 2.0 App, and IDE extensions.
pub const AGY_KEYRING_SERVICE: &str = "gemini";

/// OS keyring account name used by legacy Antigravity CLI, Antigravity 2.0 App, and IDE extensions.
pub const AGY_KEYRING_ACCOUNT: &str = "antigravity";

/// OS keyring account name used by `agy` v1.5.32+ unified auth sessions.
pub const AGY_KEYRING_ACCOUNT_UNIFIED: &str = "antigravity-unified";

/// Antigravity authentication / billing class for an account.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum AuthMethod {
    /// Personal Google Account OAuth (Free, Plus, Google AI Pro, Google AI Ultra).
    #[default]
    Personal,
    /// Business / Gemini Enterprise OAuth subscription (Standard / Plus seat license).
    Business,
    /// Google Cloud Pay-As-You-Go (billed per token to a GCP project; no included quota).
    GcpPayg,
    /// Headless Application Default Credentials (`AGY_ADC_AUTH=true`).
    Adc,
    /// Direct Gemini API key (`modelProvider: "gemini"` + `GEMINI_API_KEY`).
    GeminiApiKey,
}

impl AuthMethod {
    /// Parse the `auth_method` string found in Antigravity's keyring JSON envelope.
    pub fn from_envelope_str(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "consumer" | "personal" | "oauth-personal" | "" => Self::Personal,
            "enterprise" | "business" | "oauth-business" => Self::Business,
            "payg" | "gcp-payg" | "pay-as-you-go" => Self::GcpPayg,
            "adc" | "agent-platform" => Self::Adc,
            "gemini" | "gemini-api-key" | "api-key" => Self::GeminiApiKey,
            _ => Self::Personal,
        }
    }

    /// Wire string written back into Antigravity's keyring JSON envelope (`agy` CLI expects `"consumer"` / `"enterprise"`).
    pub fn as_envelope_str(&self) -> &'static str {
        match self {
            Self::Personal => "consumer",
            Self::Business => "enterprise",
            Self::GcpPayg => "enterprise",
            Self::Adc => "adc",
            Self::GeminiApiKey => "gemini",
        }
    }

    /// True if every request bills per-token (must NEVER be auto-selected without `--allow-billing`).
    pub fn is_usage_based(&self) -> bool {
        matches!(self, Self::GcpPayg | Self::GeminiApiKey)
    }

    /// Human-readable label for CLI tables.
    pub fn display_name(&self) -> &'static str {
        match self {
            Self::Personal => "personal",
            Self::Business => "enterprise",
            Self::GcpPayg => "gcp-payg",
            Self::Adc => "adc",
            Self::GeminiApiKey => "api-key",
        }
    }
}

/// OAuth token sub-object inside Antigravity's keyring JSON envelope.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OAuthToken {
    pub access_token: String,
    #[serde(default = "default_token_type")]
    pub token_type: String,
    #[serde(default)]
    pub refresh_token: String,
    #[serde(default)]
    pub expiry: Option<DateTime<Utc>>,
    #[serde(default)]
    pub expires_in: Option<i64>,
}

fn default_token_type() -> String {
    "Bearer".to_string()
}

impl fmt::Debug for OAuthToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OAuthToken")
            .field("access_token", &"<redacted>")
            .field("token_type", &self.token_type)
            .field(
                "refresh_token",
                &if self.refresh_token.is_empty() {
                    "<empty>"
                } else {
                    "<redacted>"
                },
            )
            .field("expiry", &self.expiry)
            .field("expires_in", &self.expires_in)
            .finish()
    }
}

impl OAuthToken {
    /// Returns true if the access token is expired or within `skew` of expiring.
    pub fn is_expired_within(&self, now: DateTime<Utc>, skew: Duration) -> bool {
        match self.expiry {
            Some(exp) => exp <= now + skew,
            None => self.access_token.is_empty(),
        }
    }

    /// Seconds remaining until expiry, or `None` if expiry is absent.
    pub fn remaining_seconds(&self, now: DateTime<Utc>) -> Option<i64> {
        self.expiry.map(|exp| (exp - now).num_seconds())
    }

    /// Returns true if `incoming` is strictly older than `self` (so overwriting would regress).
    pub fn is_newer_than(&self, incoming: &OAuthToken) -> bool {
        match (self.expiry, incoming.expiry) {
            (Some(stored_exp), Some(inc_exp)) => stored_exp > inc_exp,
            _ => false,
        }
    }

    /// Return a copy stripped of its `refresh_token` (used for `app-auth` and leased machine tokens).
    pub fn access_only(&self) -> Self {
        Self {
            access_token: self.access_token.clone(),
            token_type: self.token_type.clone(),
            refresh_token: String::new(),
            expiry: self.expiry,
            expires_in: self.expires_in,
        }
    }
}

/// Exact JSON payload stored by `agy` v1.5+ inside OS Keyring (`gemini`/`antigravity` or
/// `gemini`/`antigravity-unified`) and file-based token storage.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AntigravityKeyringEnvelope {
    pub token: OAuthToken,
    #[serde(default)]
    pub auth_method: String,
    #[serde(default)]
    pub id_token_email: String,
    #[serde(default)]
    pub writer_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unified: Option<bool>,
}

impl fmt::Debug for AntigravityKeyringEnvelope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AntigravityKeyringEnvelope")
            .field("token", &self.token)
            .field("auth_method", &self.auth_method)
            .field("id_token_email", &self.id_token_email)
            .field("writer_id", &self.writer_id)
            .field("unified", &self.unified)
            .finish()
    }
}

impl AntigravityKeyringEnvelope {
    /// Decode a raw keyring value (either `go-keyring-base64:<b64>` or plain UTF-8 JSON).
    pub fn decode_keyring_raw(raw: &str) -> Result<Self, KeyringError> {
        let trimmed = raw.trim();
        let json_bytes = if let Some(b64) = trimmed.strip_prefix(GO_KEYRING_BASE64_PREFIX) {
            BASE64_STD
                .decode(b64.trim())
                .map_err(|e| KeyringError::MalformedEnvelope(format!("invalid base64: {e}")))?
        } else if trimmed.starts_with('{') {
            trimmed.as_bytes().to_vec()
        } else {
            // Fallback: try raw base64 without prefix
            BASE64_STD
                .decode(trimmed)
                .map_err(|e| KeyringError::MalformedEnvelope(format!("unrecognized format: {e}")))?
        };
        serde_json::from_slice(&json_bytes)
            .map_err(|e| KeyringError::MalformedEnvelope(format!("invalid JSON envelope: {e}")))
    }

    /// Encode in `zalando/go-keyring`'s canonical `go-keyring-base64:` format,
    /// normalizing `auth_method` to `agy` CLI's expected `"consumer"` / `"enterprise"` strings.
    pub fn encode_keyring_raw(&self) -> Result<String, KeyringError> {
        let mut normalized = self.clone();
        normalized.auth_method = self.parsed_auth_method().as_envelope_str().to_string();
        let json_bytes = serde_json::to_vec(&normalized)
            .map_err(|e| KeyringError::MalformedEnvelope(format!("serialize failed: {e}")))?;
        Ok(format!(
            "{GO_KEYRING_BASE64_PREFIX}{}",
            BASE64_STD.encode(json_bytes)
        ))
    }

    /// Return a copy safe for `app-auth` (short-lived access token only, no refresh token).
    pub fn access_only(&self) -> Self {
        Self {
            token: self.token.access_only(),
            auth_method: self.auth_method.clone(),
            id_token_email: self.id_token_email.clone(),
            writer_id: format!("agyctl-app-auth-{}", uuid::Uuid::new_v4()),
            unified: self.unified,
        }
    }

    pub fn parsed_auth_method(&self) -> AuthMethod {
        AuthMethod::from_envelope_str(&self.auth_method)
    }

    /// True if this envelope was created by `agy` v1.5.32+ unified auth storage.
    pub fn is_unified(&self) -> bool {
        self.unified == Some(true)
    }
}
