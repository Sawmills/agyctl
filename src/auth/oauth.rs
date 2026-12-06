//! Google OAuth token refresh and OpenID userinfo inspection.
//!
//! OAuth client credentials are never hardcoded in source; operators supply
//! `AGYCTL_OAUTH_CLIENT_ID` and `AGYCTL_OAUTH_CLIENT_SECRET` via environment or secrets.

use std::time::Duration;

use anyhow::{Context, Result, bail};
use chrono::{Duration as ChronoDuration, Utc};
use serde::Deserialize;

use crate::auth::OAuthToken;

pub const GOOGLE_TOKEN_ENDPOINT: &str = "https://oauth2.googleapis.com/token";
pub const GOOGLE_USERINFO_ENDPOINT: &str = "https://www.googleapis.com/oauth2/v2/userinfo";

/// Runtime OAuth client configuration read from environment variables.
#[derive(Debug, Clone)]
pub struct OAuthClientConfig {
    pub client_id: String,
    pub client_secret: Option<String>,
    pub token_endpoint: String,
    pub userinfo_endpoint: String,
}

impl OAuthClientConfig {
    /// Load OAuth client settings from environment variables.
    pub fn from_env() -> Option<Self> {
        let client_id = std::env::var("AGYCTL_OAUTH_CLIENT_ID")
            .ok()
            .filter(|s| !s.trim().is_empty())?;
        let client_secret = std::env::var("AGYCTL_OAUTH_CLIENT_SECRET")
            .ok()
            .filter(|s| !s.trim().is_empty());
        let token_endpoint = std::env::var("AGYCTL_OAUTH_TOKEN_ENDPOINT")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| GOOGLE_TOKEN_ENDPOINT.to_string());
        let userinfo_endpoint = std::env::var("AGYCTL_USERINFO_ENDPOINT")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| GOOGLE_USERINFO_ENDPOINT.to_string());
        Some(Self {
            client_id,
            client_secret,
            token_endpoint,
            userinfo_endpoint,
        })
    }
}

/// Verified user claims returned by `https://www.googleapis.com/oauth2/v2/userinfo`.
#[derive(Debug, Clone, Deserialize)]
pub struct GoogleUserInfo {
    pub id: Option<String>,
    pub email: Option<String>,
    pub hd: Option<String>,
    pub name: Option<String>,
}

#[derive(Deserialize)]
struct RefreshResponse {
    access_token: String,
    #[serde(default)]
    expires_in: Option<i64>,
    #[serde(default)]
    token_type: Option<String>,
    #[serde(default)]
    refresh_token: Option<String>,
}

/// Refresh a Google OAuth token using `refresh_token` grant.
pub async fn refresh_google_token(
    client: &reqwest::Client,
    cfg: &OAuthClientConfig,
    existing: &OAuthToken,
) -> Result<OAuthToken> {
    if existing.refresh_token.trim().is_empty() {
        bail!("cannot refresh token: refresh_token is empty (run login renewal)");
    }

    let mut form = vec![
        ("grant_type", "refresh_token"),
        ("refresh_token", existing.refresh_token.as_str()),
        ("client_id", cfg.client_id.as_str()),
    ];
    if let Some(secret) = &cfg.client_secret {
        form.push(("client_secret", secret.as_str()));
    }

    let resp = client
        .post(&cfg.token_endpoint)
        .timeout(Duration::from_secs(15))
        .form(&form)
        .send()
        .await
        .context("Google OAuth refresh request failed")?;

    let status = resp.status();
    if !status.is_success() {
        let body = resp.text().await.unwrap_or_default();
        bail!(
            "Google OAuth refresh returned HTTP {}: {}",
            status.as_u16(),
            truncate_error(&body)
        );
    }

    let parsed: RefreshResponse = resp
        .json()
        .await
        .context("failed to parse Google OAuth refresh JSON")?;
    let now = Utc::now();
    let expires_in = parsed.expires_in.unwrap_or(3599);

    Ok(OAuthToken {
        access_token: parsed.access_token,
        token_type: parsed
            .token_type
            .unwrap_or_else(|| existing.token_type.clone()),
        refresh_token: parsed
            .refresh_token
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| existing.refresh_token.clone()),
        expiry: Some(now + ChronoDuration::seconds(expires_in)),
        expires_in: Some(expires_in),
    })
}

/// Fetch verified Google `sub` (`id`), `email`, and Workspace `hd` using a live access token.
pub async fn fetch_userinfo(
    client: &reqwest::Client,
    endpoint: &str,
    access_token: &str,
) -> Result<GoogleUserInfo> {
    let resp = client
        .get(endpoint)
        .timeout(Duration::from_secs(10))
        .bearer_auth(access_token)
        .send()
        .await
        .context("Google userinfo request failed")?;

    let status = resp.status();
    if !status.is_success() {
        bail!("Google userinfo returned HTTP {}", status.as_u16());
    }
    resp.json::<GoogleUserInfo>()
        .await
        .context("failed to decode Google userinfo JSON")
}

fn truncate_error(s: &str) -> String {
    let trimmed = s.trim();
    if trimmed.len() <= 200 {
        trimmed.to_string()
    } else {
        format!("{}...", &trimmed[..200])
    }
}
