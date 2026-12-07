//! Google OAuth token refresh and OpenID userinfo inspection.
//!
//! OAuth client credentials are never hardcoded in source; operators supply
//! `AGYCTL_OAUTH_CLIENT_ID` and `AGYCTL_OAUTH_CLIENT_SECRET` via environment or secrets.

use std::time::Duration;

use anyhow::{Context, Result, bail};
use chrono::{Duration as ChronoDuration, Utc};
use serde::Deserialize;

use crate::auth::OAuthToken;

pub const GOOGLE_AUTH_ENDPOINT: &str = "https://accounts.google.com/o/oauth2/auth";
pub const GOOGLE_TOKEN_ENDPOINT: &str = "https://oauth2.googleapis.com/token";
pub const GOOGLE_USERINFO_ENDPOINT: &str = "https://www.googleapis.com/oauth2/v2/userinfo";
pub const ANTIGRAVITY_OAUTH_REDIRECT_URI: &str = "https://antigravity.google/oauth-callback";
pub const ANTIGRAVITY_OAUTH_SCOPES: &str = "https://www.googleapis.com/auth/cloud-platform https://www.googleapis.com/auth/userinfo.email https://www.googleapis.com/auth/userinfo.profile https://www.googleapis.com/auth/cclog https://www.googleapis.com/auth/experimentsandconfigs https://www.googleapis.com/auth/aicode openid";

/// Runtime OAuth client configuration read from environment variables.
#[derive(Debug, Clone)]
pub struct OAuthClientConfig {
    pub client_id: String,
    pub client_secret: Option<String>,
    pub auth_endpoint: String,
    pub token_endpoint: String,
    pub userinfo_endpoint: String,
    pub redirect_uri: String,
}

impl OAuthClientConfig {
    /// Load OAuth client settings from environment variables.
    pub fn from_env() -> Option<Self> {
        let client_id = std::env::var("AGYCTL_OAUTH_CLIENT_ID")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())?;
        let client_secret = std::env::var("AGYCTL_OAUTH_CLIENT_SECRET")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .or_else(|| {
                std::env::var("AGYCTL_OAUTH_CLIENT_SECRET_FILE")
                    .ok()
                    .and_then(|p| std::fs::read_to_string(p).ok())
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
            });
        let auth_endpoint = std::env::var("AGYCTL_OAUTH_AUTH_ENDPOINT")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| GOOGLE_AUTH_ENDPOINT.to_string());
        let token_endpoint = std::env::var("AGYCTL_OAUTH_TOKEN_ENDPOINT")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| GOOGLE_TOKEN_ENDPOINT.to_string());
        let userinfo_endpoint = std::env::var("AGYCTL_USERINFO_ENDPOINT")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| GOOGLE_USERINFO_ENDPOINT.to_string());
        let redirect_uri = std::env::var("AGYCTL_OAUTH_REDIRECT_URI")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| ANTIGRAVITY_OAUTH_REDIRECT_URI.to_string());
        Some(Self {
            client_id,
            client_secret,
            auth_endpoint,
            token_endpoint,
            userinfo_endpoint,
            redirect_uri,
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

/// Build the Google OAuth PKCE authorization URL used by Antigravity CLI/server account onboarding.
pub fn build_antigravity_authorize_url(
    cfg: &OAuthClientConfig,
    state: &str,
    code_challenge: &str,
) -> Result<String> {
    let mut url = reqwest::Url::parse(&cfg.auth_endpoint)
        .context("invalid OAuth authorization endpoint URL")?;
    url.query_pairs_mut()
        .append_pair("access_type", "offline")
        .append_pair("client_id", &cfg.client_id)
        .append_pair("code_challenge", code_challenge)
        .append_pair("code_challenge_method", "S256")
        .append_pair("prompt", "consent")
        .append_pair("redirect_uri", &cfg.redirect_uri)
        .append_pair("response_type", "code")
        .append_pair("scope", ANTIGRAVITY_OAUTH_SCOPES)
        .append_pair("state", state);
    Ok(url.to_string())
}

/// Extract an authorization code from either a raw pasted code or a full callback URL.
/// When a URL includes a `state` parameter and `expected_state` is supplied, validates it.
pub fn parse_pasted_auth_code(raw: &str, expected_state: Option<&str>) -> Result<String> {
    let trimmed = raw.trim().trim_matches(|c| c == '"' || c == '\'');
    if trimmed.is_empty() {
        bail!("authorization code is empty");
    }
    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        let url = reqwest::Url::parse(trimmed).context("invalid callback URL")?;
        if let Some(err) = url
            .query_pairs()
            .find(|(k, _)| k == "error")
            .map(|(_, v)| v.into_owned())
        {
            bail!("Google sign-in returned error: {err}");
        }
        if let Some(expected) = expected_state
            && let Some(actual_state) = url
                .query_pairs()
                .find(|(k, _)| k == "state")
                .map(|(_, v)| v.into_owned())
            && actual_state != expected
        {
            bail!("OAuth state mismatch — start a fresh sign-in from the dashboard");
        }
        let code = url
            .query_pairs()
            .find(|(k, _)| k == "code")
            .map(|(_, v)| v.trim().to_string())
            .filter(|s| !s.is_empty())
            .context("pasted URL does not contain a `code=` parameter")?;
        return Ok(code);
    }
    if trimmed.chars().any(char::is_whitespace) {
        bail!("paste only the authorization code or the full callback URL");
    }
    Ok(trimmed.to_string())
}

/// Exchange an authorization code + PKCE `code_verifier` for a Google OAuth token pair.
pub async fn exchange_google_auth_code(
    client: &reqwest::Client,
    cfg: &OAuthClientConfig,
    code: &str,
    code_verifier: &str,
) -> Result<OAuthToken> {
    let mut form = vec![
        ("grant_type", "authorization_code"),
        ("code", code),
        ("code_verifier", code_verifier),
        ("redirect_uri", cfg.redirect_uri.as_str()),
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
        .context("Google OAuth code exchange request failed")?;

    let status = resp.status();
    if !status.is_success() {
        let body = resp.text().await.unwrap_or_default();
        bail!(
            "Google OAuth code exchange returned HTTP {}: {}",
            status.as_u16(),
            truncate_error(&body)
        );
    }

    let parsed: RefreshResponse = resp
        .json()
        .await
        .context("failed to parse Google OAuth token response")?;
    let now = Utc::now();
    let expires_in = parsed.expires_in.unwrap_or(3599);

    Ok(OAuthToken {
        access_token: parsed.access_token,
        token_type: parsed.token_type.unwrap_or_else(|| "Bearer".to_string()),
        refresh_token: parsed.refresh_token.unwrap_or_default(),
        expiry: Some(now + ChronoDuration::seconds(expires_in)),
        expires_in: Some(expires_in),
    })
}

fn truncate_error(s: &str) -> String {
    let trimmed = s.trim();
    if trimmed.len() <= 200 {
        trimmed.to_string()
    } else {
        format!("{}...", &trimmed[..200])
    }
}
