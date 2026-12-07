//! Google Workspace OIDC SSO for `agyctl-central` (PKCE + state + nonce + AES-GCM sealed cookies).
//!
//! All state (`agyctl_oidc` login challenge and `agyctl_session` browser session) is sealed with
//! the shared `VaultCipher` key so multiple HA replicas stay stateless with zero sticky sessions.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use axum::http::HeaderMap;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{Duration, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::OnceCell;

use crate::central::vault::{VaultCipher, generate_secret_token};
use crate::error::CentralError;

pub const OIDC_COOKIE_NAME: &str = "agyctl_oidc";
pub const SESSION_COOKIE_NAME: &str = "agyctl_session";
const GOOGLE_ISSUER: &str = "https://accounts.google.com";

#[derive(Debug, Clone, Deserialize)]
pub struct SsoConfigFile {
    pub issuer: String,
    pub client_id: String,
    pub client_secret_file: PathBuf,
    #[serde(default)]
    pub allowed_domains: Vec<String>,
    #[serde(default)]
    pub allowed_hosted_domains: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct DiscoveryDocument {
    authorization_endpoint: String,
    token_endpoint: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PendingOidcLogin {
    state: String,
    nonce: String,
    code_verifier: String,
    next: String,
    exp: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SsoSession {
    pub email: String,
    pub csrf: String,
    pub exp: i64,
}

#[derive(Debug, Deserialize)]
struct TokenResponse {
    id_token: Option<String>,
}

#[derive(Debug, Deserialize)]
struct IdTokenClaims {
    iss: Option<String>,
    aud: Option<serde_json::Value>,
    exp: Option<i64>,
    nonce: Option<String>,
    email: Option<String>,
    email_verified: Option<bool>,
    hd: Option<String>,
}

pub struct SsoManager {
    pub issuer: String,
    pub client_id: String,
    client_secret: String,
    pub allowed_domains: Vec<String>,
    pub allowed_hosted_domains: Vec<String>,
    pub allowed_users: Vec<String>,
    http: reqwest::Client,
    discovery: OnceCell<DiscoveryDocument>,
}

impl SsoManager {
    pub fn from_config_file(path: &Path, allowed_users: Vec<String>) -> Result<Arc<Self>> {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read SSO config {}", path.display()))?;
        let cfg: SsoConfigFile = serde_json::from_str(&raw)
            .with_context(|| format!("invalid SSO config JSON in {}", path.display()))?;
        let secret = std::fs::read_to_string(&cfg.client_secret_file)
            .with_context(|| {
                format!(
                    "failed to read OIDC client secret {}",
                    cfg.client_secret_file.display()
                )
            })?
            .trim()
            .to_string();
        if secret.is_empty() {
            bail!(
                "OIDC client secret file {} is empty",
                cfg.client_secret_file.display()
            );
        }
        let allowed_domains: Vec<String> = cfg
            .allowed_domains
            .into_iter()
            .map(|d| d.trim().to_ascii_lowercase())
            .filter(|d| !d.is_empty())
            .collect();
        let allowed_hosted_domains: Vec<String> = if cfg.allowed_hosted_domains.is_empty()
            && cfg.issuer.trim_end_matches('/') == GOOGLE_ISSUER
        {
            allowed_domains.clone()
        } else {
            cfg.allowed_hosted_domains
                .into_iter()
                .map(|d| d.trim().to_ascii_lowercase())
                .filter(|d| !d.is_empty())
                .collect()
        };
        let allowed_users: Vec<String> = allowed_users
            .into_iter()
            .map(|u| u.trim().to_ascii_lowercase())
            .filter(|u| !u.is_empty())
            .collect();

        if allowed_domains.is_empty() && allowed_users.is_empty() {
            bail!("SSO config must specify at least one allowed_domains or --allow-user entry");
        }

        Ok(Arc::new(Self {
            issuer: cfg.issuer.trim_end_matches('/').to_string(),
            client_id: cfg.client_id.trim().to_string(),
            client_secret: secret,
            allowed_domains,
            allowed_hosted_domains,
            allowed_users,
            http: reqwest::Client::new(),
            discovery: OnceCell::new(),
        }))
    }

    async fn discovery(&self) -> Result<&DiscoveryDocument, CentralError> {
        self.discovery
            .get_or_try_init(|| async {
                let url = format!("{}/.well-known/openid-configuration", self.issuer);
                let resp =
                    self.http.get(&url).send().await.map_err(|e| {
                        CentralError::Storage(format!("OIDC discovery failed: {e}"))
                    })?;
                if !resp.status().is_success() {
                    return Err(CentralError::Storage(format!(
                        "OIDC discovery returned HTTP {}",
                        resp.status()
                    )));
                }
                resp.json::<DiscoveryDocument>()
                    .await
                    .map_err(|e| CentralError::Storage(format!("invalid OIDC discovery JSON: {e}")))
            })
            .await
    }

    /// Build the Google OIDC authorization redirect URL and sealed PKCE state cookie value.
    pub async fn start_login(
        &self,
        next_raw: Option<&str>,
        vault: &VaultCipher,
        public_url: &str,
    ) -> Result<(String, String), CentralError> {
        let disc = self.discovery().await?;
        let state = generate_secret_token("st");
        let nonce = generate_secret_token("nc");
        let code_verifier = generate_secret_token("pkce");
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(code_verifier.as_bytes()));
        let next = sanitize_next(next_raw);

        let pending = PendingOidcLogin {
            state: state.clone(),
            nonce: nonce.clone(),
            code_verifier,
            next,
            exp: (Utc::now() + Duration::minutes(10)).timestamp(),
        };
        let sealed = vault.seal_json(&pending)?;

        let redirect_uri = format!("{}/auth/callback", public_url.trim_end_matches('/'));
        let mut auth_url = reqwest::Url::parse(&disc.authorization_endpoint)
            .map_err(|e| CentralError::Storage(format!("invalid authorization_endpoint: {e}")))?;
        {
            let mut q = auth_url.query_pairs_mut();
            q.append_pair("response_type", "code")
                .append_pair("client_id", &self.client_id)
                .append_pair("redirect_uri", &redirect_uri)
                .append_pair("scope", "openid email profile")
                .append_pair("state", &state)
                .append_pair("nonce", &nonce)
                .append_pair("code_challenge", &challenge)
                .append_pair("code_challenge_method", "S256")
                .append_pair("prompt", "select_account");
            if let Some(hd) = self.allowed_hosted_domains.first() {
                q.append_pair("hd", hd);
            }
        }

        let cookie = build_cookie(OIDC_COOKIE_NAME, &sealed, 600, public_url);
        Ok((auth_url.to_string(), cookie))
    }

    /// Exchange the OIDC callback code, verify the ID token claims, and mint a sealed session cookie.
    pub async fn finish_callback(
        &self,
        code: &str,
        state: &str,
        headers: &HeaderMap,
        vault: &VaultCipher,
        public_url: &str,
    ) -> Result<(SsoSession, String, String), CentralError> {
        let raw_cookie = extract_cookie(headers, OIDC_COOKIE_NAME).ok_or_else(|| {
            CentralError::Unauthorized("missing OIDC login state cookie; retry sign-in".to_string())
        })?;
        let pending: PendingOidcLogin = vault.unseal_json(&raw_cookie).map_err(|_| {
            CentralError::Unauthorized("invalid OIDC login state cookie".to_string())
        })?;
        if pending.exp < Utc::now().timestamp() {
            return Err(CentralError::Unauthorized(
                "OIDC login state expired; retry sign-in".to_string(),
            ));
        }
        if pending.state != state {
            return Err(CentralError::Unauthorized(
                "OIDC state mismatch".to_string(),
            ));
        }

        let disc = self.discovery().await?;
        let redirect_uri = format!("{}/auth/callback", public_url.trim_end_matches('/'));
        let resp = self
            .http
            .post(&disc.token_endpoint)
            .form(&[
                ("grant_type", "authorization_code"),
                ("code", code),
                ("client_id", self.client_id.as_str()),
                ("client_secret", self.client_secret.as_str()),
                ("redirect_uri", redirect_uri.as_str()),
                ("code_verifier", pending.code_verifier.as_str()),
            ])
            .send()
            .await
            .map_err(|e| CentralError::Unauthorized(format!("OIDC token exchange failed: {e}")))?;

        if !resp.status().is_success() {
            return Err(CentralError::Unauthorized(format!(
                "OIDC token endpoint rejected code (HTTP {})",
                resp.status()
            )));
        }

        let tok: TokenResponse = resp
            .json()
            .await
            .map_err(|e| CentralError::Unauthorized(format!("invalid OIDC token response: {e}")))?;
        let id_token = tok
            .id_token
            .ok_or_else(|| CentralError::Unauthorized("OIDC response missing id_token".into()))?;

        let claims = decode_jwt_payload(&id_token)?;
        let email = self.validate_claims(&claims, &pending.nonce)?;

        let session = SsoSession {
            email,
            csrf: generate_secret_token("csrf"),
            exp: (Utc::now() + Duration::hours(12)).timestamp(),
        };
        let sealed_session = vault.seal_json(&session)?;
        let session_cookie =
            build_cookie(SESSION_COOKIE_NAME, &sealed_session, 12 * 3600, public_url);
        Ok((session, session_cookie, sanitize_next(Some(&pending.next))))
    }

    pub fn verify_session(&self, headers: &HeaderMap, vault: &VaultCipher) -> Option<SsoSession> {
        let raw = extract_cookie(headers, SESSION_COOKIE_NAME)?;
        let session: SsoSession = vault.unseal_json(&raw).ok()?;
        if session.exp < Utc::now().timestamp() {
            return None;
        }
        Some(session)
    }

    fn validate_claims(
        &self,
        claims: &IdTokenClaims,
        expected_nonce: &str,
    ) -> Result<String, CentralError> {
        let iss = claims
            .iss
            .as_deref()
            .unwrap_or_default()
            .trim_end_matches('/');
        let iss_ok =
            iss == self.issuer || (self.issuer == GOOGLE_ISSUER && iss == "accounts.google.com");
        if !iss_ok {
            return Err(CentralError::Unauthorized("OIDC issuer mismatch".into()));
        }

        let aud_ok = match &claims.aud {
            Some(serde_json::Value::String(s)) => s == &self.client_id,
            Some(serde_json::Value::Array(arr)) => arr
                .iter()
                .any(|v| v.as_str() == Some(self.client_id.as_str())),
            _ => false,
        };
        if !aud_ok {
            return Err(CentralError::Unauthorized("OIDC audience mismatch".into()));
        }

        let exp = claims.exp.unwrap_or(0);
        if exp <= Utc::now().timestamp() {
            return Err(CentralError::Unauthorized("OIDC ID token expired".into()));
        }

        if claims.nonce.as_deref() != Some(expected_nonce) {
            return Err(CentralError::Unauthorized("OIDC nonce mismatch".into()));
        }

        if claims.email_verified != Some(true) {
            return Err(CentralError::Forbidden(
                "OIDC account email is not verified".into(),
            ));
        }

        let email = claims
            .email
            .as_deref()
            .map(|e| e.trim().to_ascii_lowercase())
            .filter(|e| e.contains('@'))
            .ok_or_else(|| CentralError::Forbidden("OIDC token missing email claim".into()))?;

        if !self.allowed_domains.is_empty() {
            let domain = email.split('@').nth(1).unwrap_or_default();
            if !self.allowed_domains.iter().any(|d| d == domain) {
                return Err(CentralError::Forbidden(format!(
                    "email domain `{domain}` is not permitted"
                )));
            }
        }

        if !self.allowed_hosted_domains.is_empty() {
            let hd = claims
                .hd
                .as_deref()
                .map(|h| h.trim().to_ascii_lowercase())
                .unwrap_or_default();
            if !self.allowed_hosted_domains.iter().any(|d| d == &hd) {
                return Err(CentralError::Forbidden(
                    "Google Workspace hosted domain (`hd`) is not permitted".into(),
                ));
            }
        }

        if !self.allowed_users.is_empty() && !self.allowed_users.iter().any(|u| u == &email) {
            return Err(CentralError::Forbidden(format!(
                "user `{email}` is not in the server allow-list"
            )));
        }

        Ok(email)
    }
}

fn decode_jwt_payload(jwt: &str) -> Result<IdTokenClaims, CentralError> {
    let payload_b64 = jwt
        .split('.')
        .nth(1)
        .ok_or_else(|| CentralError::Unauthorized("malformed JWT id_token".into()))?;
    let bytes = URL_SAFE_NO_PAD
        .decode(payload_b64)
        .map_err(|e| CentralError::Unauthorized(format!("invalid JWT base64: {e}")))?;
    serde_json::from_slice(&bytes)
        .map_err(|e| CentralError::Unauthorized(format!("invalid JWT claims JSON: {e}")))
}

pub fn sanitize_next(raw: Option<&str>) -> String {
    match raw {
        Some(s)
            if s.starts_with('/')
                && !s.starts_with("//")
                && !s.contains('\r')
                && !s.contains('\n') =>
        {
            s.to_string()
        }
        _ => "/".to_string(),
    }
}

pub fn extract_cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    for val in headers.get_all(axum::http::header::COOKIE) {
        let Ok(raw) = val.to_str() else {
            continue;
        };
        for pair in raw.split(';') {
            let trimmed = pair.trim();
            if let Some((k, v)) = trimmed.split_once('=')
                && k.trim() == name
            {
                return Some(v.trim().to_string());
            }
        }
    }
    None
}

pub fn build_cookie(name: &str, value: &str, max_age_secs: i64, public_url: &str) -> String {
    let secure = if public_url.starts_with("https://") {
        "; Secure"
    } else {
        ""
    };
    format!("{name}={value}; Path=/; HttpOnly; SameSite=Lax; Max-Age={max_age_secs}{secure}")
}

pub fn clear_cookie(name: &str, public_url: &str) -> String {
    build_cookie(name, "", 0, public_url)
}

/// Percent-encode a query parameter value using RFC 3986 unreserved characters.
pub fn encode_query_component(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}
