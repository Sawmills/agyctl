//! Single Refresh Owner coordinator for `agyctl-central`.
//!
//! Ensures at most one replica refreshes a server account's Google OAuth refresh token at any
//! time (guarded by `CentralStore::try_acquire_refresh_lease`), updates the encrypted vault,
//! and polls dual-group quotas (`gemini` + `3p`) in the background.

use std::sync::Arc;
use std::time::Duration;

use chrono::{Duration as ChronoDuration, Utc};

use crate::auth::AntigravityKeyringEnvelope;
use crate::auth::oauth::{OAuthClientConfig, refresh_google_token};
use crate::central::storage::{CentralStore, ServerAccountRecord};
use crate::central::vault::VaultCipher;
use crate::error::CentralError;
use crate::quota::fetch::fetch_quota_direct;

/// Refresh threshold before access-token expiry.
const REFRESH_SKEW_SECS: i64 = 300;

/// Single Refresh Owner coordinator shared across Axum handlers and background pollers.
pub struct RefreshOwner {
    store: Arc<dyn CentralStore>,
    vault: VaultCipher,
    http: reqwest::Client,
    oauth_cfg: Option<OAuthClientConfig>,
}

impl RefreshOwner {
    pub fn new(
        store: Arc<dyn CentralStore>,
        vault: VaultCipher,
        oauth_cfg: Option<OAuthClientConfig>,
    ) -> Self {
        Self {
            store,
            vault,
            http: reqwest::Client::new(),
            oauth_cfg,
        }
    }

    /// Runtime Google OAuth client config used for token refresh and browser account onboarding.
    pub fn oauth_config(&self) -> Option<&OAuthClientConfig> {
        self.oauth_cfg.as_ref()
    }

    /// Return a fresh, **access-token-only** envelope (`refresh_token` stripped) for `account`.
    ///
    /// If the stored access token is within 5 minutes of expiry and OAuth client config is present,
    /// acquires the refresh-owner advisory lease, refreshes once, persists the rotated encrypted
    /// envelope, and releases the lease before returning the access-only copy.
    pub async fn lease_access_envelope(
        &self,
        account: &ServerAccountRecord,
    ) -> Result<AntigravityKeyringEnvelope, CentralError> {
        let mut envelope = self.vault.decrypt_envelope(&account.encrypted_envelope)?;
        let now = Utc::now();

        if envelope
            .token
            .is_expired_within(now, ChronoDuration::seconds(REFRESH_SKEW_SECS))
            && !envelope.token.refresh_token.is_empty()
            && let Some(cfg) = &self.oauth_cfg
        {
            let acquired = self.store.try_acquire_refresh_lease(&account.id).await?;
            if acquired {
                let refresh_res = refresh_google_token(&self.http, cfg, &envelope.token).await;
                let _ = self.store.release_refresh_lease(&account.id).await;
                match refresh_res {
                    Ok(fresh_token) => {
                        envelope.token = fresh_token;
                        let mut updated = account.clone();
                        updated.encrypted_envelope = self.vault.encrypt_envelope(&envelope)?;
                        updated.updated_at = Utc::now();
                        let _ = self.store.upsert_account(updated).await;
                    }
                    Err(err) => {
                        return Err(CentralError::Storage(format!(
                            "OAuth refresh failed for `{}`: {err}",
                            account.alias
                        )));
                    }
                }
            } else {
                // Another HA replica holds the refresh lease; wait briefly and re-read latest vault row.
                tokio::time::sleep(Duration::from_millis(350)).await;
                if let Some(reloaded) = self.store.get_account_by_id(&account.id).await? {
                    envelope = self.vault.decrypt_envelope(&reloaded.encrypted_envelope)?;
                }
            }
        }

        // Normalize legacy `auth_method` strings ("personal"/"oauth-personal") to `"consumer"` / `"enterprise"`
        // so `agy` CLI v1.5+ accepts leased envelopes cleanly without prompting for interactive OAuth.
        envelope.auth_method = crate::auth::AuthMethod::from_envelope_str(&envelope.auth_method)
            .as_envelope_str()
            .to_string();

        // CRITICAL INVARIANT: Refresh tokens NEVER leave the account server.
        Ok(envelope.access_only())
    }

    /// Background loop that periodically polls dual-group quotas for all server accounts.
    pub fn spawn_quota_poller(self: Arc<Self>, interval: Duration) {
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval);
            loop {
                ticker.tick().await;
                let Ok(accounts) = self.store.list_all_accounts().await else {
                    continue;
                };
                for account in accounts {
                    if let Ok(access_env) = self.lease_access_envelope(&account).await
                        && !access_env.token.access_token.is_empty()
                        && let Ok(quota) =
                            fetch_quota_direct(&self.http, &access_env.token.access_token, None)
                                .await
                    {
                        let _ = self.store.update_account_quota(&account.id, quota).await;
                    }
                }
            }
        });
    }
}
