//! Authenticated HTTP client for `agyctl` -> `agyctl-central` (metadata & soft-leases only).
//!
//! Zero Google Antigravity OAuth tokens are ever uploaded to or downloaded from `agyctl-central`.

use std::time::Duration;

use anyhow::{Context, Result, bail};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::auth::identity::AccountIdentity;
use crate::central::server::{AccountSummary, EnrollPollResponse, EnrollStartResponse};
use crate::central::storage::{AuditEvent, MachineRecord, SoftLeaseRecord};
use crate::config::{AppPaths, atomic_write_private};
use crate::quota::{QuotaGroup, QuotaSnapshot};
use crate::store::PlanTier;

/// Local machine connection record saved at `~/.agyctl/connection.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerConnection {
    pub server_url: String,
    pub user: String,
    pub machine_name: String,
    pub machine_token: String,
    pub connected_at: DateTime<Utc>,
}

impl ServerConnection {
    pub fn load(paths: &AppPaths) -> Result<Option<Self>> {
        let path = paths.connection_file();
        if !path.exists() {
            return Ok(None);
        }
        let bytes = std::fs::read(&path)?;
        Ok(Some(serde_json::from_slice(&bytes)?))
    }

    pub fn save(&self, paths: &AppPaths) -> Result<()> {
        atomic_write_private(&paths.connection_file(), &serde_json::to_vec_pretty(self)?)?;
        Ok(())
    }

    pub fn remove(paths: &AppPaths) -> Result<()> {
        let path = paths.connection_file();
        if path.exists() {
            std::fs::remove_file(path)?;
        }
        Ok(())
    }
}

/// Async client talking to `agyctl-central`.
#[derive(Clone)]
pub struct CentralClient {
    server_url: String,
    token: Option<String>,
    http: reqwest::Client,
}

impl CentralClient {
    pub fn unauthenticated(server_url: &str) -> Self {
        Self {
            server_url: server_url.trim_end_matches('/').to_string(),
            token: None,
            http: reqwest::Client::new(),
        }
    }

    pub fn from_connection(conn: &ServerConnection) -> Self {
        Self {
            server_url: conn.server_url.trim_end_matches('/').to_string(),
            token: Some(conn.machine_token.clone()),
            http: reqwest::Client::new(),
        }
    }

    fn url(&self, path: &str) -> String {
        format!("{}{path}", self.server_url)
    }

    fn auth_req(&self, req: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        let req = req.timeout(Duration::from_secs(15));
        if let Some(tok) = &self.token {
            req.bearer_auth(tok)
        } else {
            req
        }
    }

    pub async fn check_ready(&self) -> Result<serde_json::Value> {
        let resp = self
            .http
            .get(self.url("/ready"))
            .timeout(Duration::from_secs(10))
            .send()
            .await
            .context("could not reach agyctl-central /ready")?;
        let status = resp.status();
        let val: serde_json::Value = resp.json().await?;
        if !status.is_success() {
            bail!("server not ready (HTTP {}): {val}", status.as_u16());
        }
        Ok(val)
    }

    pub async fn start_enrollment(&self, machine_name: &str) -> Result<EnrollStartResponse> {
        let resp = self
            .http
            .post(self.url("/v1/enroll/start"))
            .json(&serde_json::json!({ "machine_name": machine_name }))
            .send()
            .await?;
        parse_json_or_err(resp).await
    }

    pub async fn poll_enrollment(&self, code: &str) -> Result<EnrollPollResponse> {
        let resp = self
            .http
            .get(self.url(&format!("/v1/enroll/poll/{code}")))
            .send()
            .await?;
        parse_json_or_err(resp).await
    }

    pub async fn list_devices(&self) -> Result<Vec<MachineRecord>> {
        let resp = self
            .auth_req(self.http.get(self.url("/v1/devices")))
            .send()
            .await?;
        parse_json_or_err(resp).await
    }

    pub async fn revoke_device(&self, id: &str) -> Result<()> {
        let resp = self
            .auth_req(self.http.delete(self.url(&format!("/v1/devices/{id}"))))
            .send()
            .await?;
        ensure_ok(resp).await
    }

    pub async fn list_accounts(&self) -> Result<Vec<AccountSummary>> {
        let resp = self
            .auth_req(self.http.get(self.url("/v1/accounts")))
            .send()
            .await?;
        parse_json_or_err(resp).await
    }

    /// Sync non-secret account metadata and live quota snapshot to `agyctl-central`.
    /// Never transmits OAuth access or refresh tokens.
    pub async fn sync_account(
        &self,
        alias: &str,
        label: Option<String>,
        identity: AccountIdentity,
        plan_tier: PlanTier,
        quota: QuotaSnapshot,
        allow_adopt: bool,
    ) -> Result<AccountSummary> {
        let resp = self
            .auth_req(self.http.post(self.url("/v1/accounts")))
            .json(&serde_json::json!({
                "alias": alias,
                "label": label,
                "identity": identity,
                "plan_tier": plan_tier,
                "quota": quota,
                "allow_adopt": allow_adopt,
            }))
            .send()
            .await?;
        parse_json_or_err(resp).await
    }

    pub async fn rename_account(&self, old_alias: &str, new_alias: &str) -> Result<AccountSummary> {
        let resp = self
            .auth_req(
                self.http
                    .post(self.url(&format!("/v1/accounts/{old_alias}/rename"))),
            )
            .json(&serde_json::json!({ "new_alias": new_alias }))
            .send()
            .await?;
        parse_json_or_err(resp).await
    }

    pub async fn label_account(
        &self,
        alias: &str,
        label: Option<String>,
    ) -> Result<AccountSummary> {
        let resp = self
            .auth_req(
                self.http
                    .post(self.url(&format!("/v1/accounts/{alias}/label"))),
            )
            .json(&serde_json::json!({ "label": label }))
            .send()
            .await?;
        parse_json_or_err(resp).await
    }

    pub async fn delete_account(&self, alias: &str) -> Result<()> {
        let resp = self
            .auth_req(self.http.delete(self.url(&format!("/v1/accounts/{alias}"))))
            .send()
            .await?;
        ensure_ok(resp).await
    }

    pub async fn list_audit(&self) -> Result<Vec<AuditEvent>> {
        let resp = self
            .auth_req(self.http.get(self.url("/v1/audit")))
            .send()
            .await?;
        parse_json_or_err(resp).await
    }

    pub async fn acquire_lease(
        &self,
        alias: Option<String>,
        group: QuotaGroup,
        lane_id: &str,
        ttl_minutes: i64,
    ) -> Result<SoftLeaseRecord> {
        let resp = self
            .auth_req(self.http.post(self.url("/v1/leases")))
            .json(&serde_json::json!({
                "alias": alias,
                "group": group,
                "lane_id": lane_id,
                "ttl_minutes": ttl_minutes,
            }))
            .send()
            .await?;
        parse_json_or_err(resp).await
    }

    pub async fn list_leases(&self) -> Result<Vec<SoftLeaseRecord>> {
        let resp = self
            .auth_req(self.http.get(self.url("/v1/leases")))
            .send()
            .await?;
        parse_json_or_err(resp).await
    }

    pub async fn release_lease(&self, id: &str) -> Result<()> {
        let resp = self
            .auth_req(self.http.delete(self.url(&format!("/v1/leases/{id}"))))
            .send()
            .await?;
        ensure_ok(resp).await
    }
}

async fn parse_json_or_err<T: for<'de> Deserialize<'de>>(resp: reqwest::Response) -> Result<T> {
    let status = resp.status();
    let text = resp.text().await?;
    if !status.is_success() {
        bail!("agyctl-central returned HTTP {}: {text}", status.as_u16());
    }
    serde_json::from_str(&text).with_context(|| format!("invalid JSON from agyctl-central: {text}"))
}

async fn ensure_ok(resp: reqwest::Response) -> Result<()> {
    let status = resp.status();
    if !status.is_success() {
        let text = resp.text().await.unwrap_or_default();
        bail!("agyctl-central returned HTTP {}: {text}", status.as_u16());
    }
    Ok(())
}
