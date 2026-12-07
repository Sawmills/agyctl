//! `agyctl agy`: Bucket-aware launcher, zero-`$HOME`-breakage loopback relay pinning,
//! billing/overage guards, and automatic 429/`RESOURCE_EXHAUSTED` failover with `--conversation`.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::process::Command;
use std::sync::Arc;

use anyhow::{Context, Result, bail};

use crate::agy_args::{ParsedAgyArgs, apply_overage_guard, build_recovery_args};
use crate::alias_suggest::format_unknown_alias;
use crate::auth::keyring::{KeyringBackend, SystemKeyring};
use crate::auth::{AntigravityKeyringEnvelope, AuthMethod};
use crate::commands::{load_all_candidates, read_default_agy_model};
use crate::config::{AGY_CA_CERT_ENV, AppPaths, PINNED_ALIAS_ENV};
use crate::error::KeyringError;
use crate::quota::{SelectionPolicy, select_best_account};
use crate::relay::{StaticTokenSupplier, TokenSupplier, start_relay};
use crate::store::{ActiveSource, ProfileStore};

pub const DEFAULT_RECOVERY_PROMPT: &str = "Continue from where the previous turn hit a rate limit.";

pub struct AgyLaunchOptions {
    pub account: Option<String>,
    pub recovery_prompt: String,
    pub allow_billing: bool,
    pub allow_overage: bool,
    pub allow_resets: bool,
    pub max_recoveries: usize,
    pub args: Vec<String>,
}

/// Launch `agy` with bucket-aware account selection, loopback relay token injection,
/// and automatic failover on quota exhaustion.
pub async fn run(paths: &AppPaths, opts: AgyLaunchOptions) -> Result<i32> {
    let parsed = ParsedAgyArgs::parse(&opts.args);
    let fallback_model = read_default_agy_model(paths);
    let demand = parsed.quota_demand(fallback_model.as_deref());

    let mut excluded: Vec<String> = std::env::var(PINNED_ALIAS_ENV)
        .ok()
        .filter(|s| !s.trim().is_empty())
        .into_iter()
        .collect();

    let mut current_args = apply_overage_guard(&opts.args, opts.allow_overage);
    let mut forced_alias = opts.account.clone();

    for attempt in 0..=opts.max_recoveries {
        let (alias, source, supplier) = resolve_lane_supplier(
            paths,
            forced_alias.as_deref(),
            &SelectionPolicy {
                demand,
                allow_billing: opts.allow_billing,
                allow_overage: opts.allow_overage,
                allow_resets: opts.allow_resets && forced_alias.is_none(),
                exclude_aliases: excluded.clone(),
            },
        )
        .await?;

        let bind = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
        let relay = start_relay(bind, paths.ca_dir(), paths.relay_dir(), supplier).await?;

        eprintln!(
            "[agyctl] launching agy on `{alias}` ({:?}, {}) via loopback relay {}",
            source,
            demand.display_name(),
            relay.proxy_url()
        );

        let status = Command::new("agy")
            .args(&current_args)
            .env("HTTPS_PROXY", relay.proxy_url())
            .env("https_proxy", relay.proxy_url())
            .env(AGY_CA_CERT_ENV, &relay.ca_cert_path)
            .env(PINNED_ALIAS_ENV, &alias)
            .status()
            .context("failed to execute `agy` (is Antigravity CLI installed and on PATH?)")?;

        let code = status.code().unwrap_or(1);
        let exhausted = relay.observed_quota_exhaustion();
        relay.shutdown();

        if !exhausted || opts.account.is_some() || attempt == opts.max_recoveries {
            return Ok(code);
        }

        // Automatic failover: exclude exhausted alias and resume conversation on next best account.
        eprintln!(
            "[agyctl] quota exhaustion observed on `{alias}`; attempting automatic failover..."
        );
        excluded.push(alias);
        forced_alias = None;

        if let Some(conv_id) = parsed
            .conversation_id
            .clone()
            .or_else(|| find_most_recent_conversation_id(paths))
        {
            current_args = build_recovery_args(
                &opts.args,
                &conv_id,
                &opts.recovery_prompt,
                opts.allow_overage,
            );
        }
    }

    Ok(1)
}

/// Resolve a `TokenSupplier` for either an explicit alias or automatic bucket-aware selection.
pub async fn resolve_lane_supplier(
    paths: &AppPaths,
    explicit_alias: Option<&str>,
    policy: &SelectionPolicy,
) -> Result<(String, ActiveSource, Arc<dyn TokenSupplier>)> {
    let candidates = load_all_candidates(paths, explicit_alias.is_none()).await?;
    let all_aliases: Vec<String> = candidates.iter().map(|c| c.alias.clone()).collect();

    let (alias, source) = if let Some(target) = explicit_alias {
        let Some(found) = candidates.iter().find(|c| c.alias == target) else {
            bail!("{}", format_unknown_alias(target, &all_aliases));
        };
        if (found.auth_method.is_usage_based() || found.plan_tier.is_usage_based())
            && !policy.allow_billing
        {
            bail!(
                "`{target}` is a usage-based account ({}); pass --allow-billing to authorize",
                found.auth_method.display_name()
            );
        }
        (found.alias.clone(), found.source)
    } else {
        let outcome = select_best_account(&candidates, policy)?;
        eprintln!("[agyctl] selected `{}` — {}", outcome.alias, outcome.reason);
        if let Some(reset_id) = &outcome.redeem_reset_id {
            let proj = candidates
                .iter()
                .find(|c| c.alias == outcome.alias)
                .and_then(|c| c.snapshot.cloudaicompanion_project.as_deref());
            eprintln!(
                "[agyctl] redeeming banked reset `{reset_id}` on `{}`...",
                outcome.alias
            );
            crate::commands::resets::execute_reset_claim(
                paths,
                &outcome.alias,
                outcome.source,
                reset_id,
                proj,
            )
            .await?;
        }
        (outcome.alias, outcome.source)
    };

    let supplier: Arc<dyn TokenSupplier> = match source {
        ActiveSource::Local => {
            let store = ProfileStore::new(paths.clone());
            let prof = store.get(&alias)?;
            seed_empty_keyring_if_missing(paths, &prof.envelope.access_only());
            Arc::new(StaticTokenSupplier::new(
                prof.alias,
                prof.envelope.token.access_token,
            ))
        }
        #[cfg(feature = "central")]
        ActiveSource::Server | ActiveSource::Borrowed => {
            let conn = crate::central::client::ServerConnection::load(paths)?
                .context("server connection disappeared")?;
            let client = crate::central::client::CentralClient::from_connection(&conn);
            let initial = client.lease_token(&alias).await?;
            seed_empty_keyring_if_missing(paths, &initial);
            Arc::new(crate::central::client::ServerTokenSupplier::new(
                alias.clone(),
                conn,
                initial,
            ))
        }
        #[cfg(not(feature = "central"))]
        ActiveSource::Server | ActiveSource::Borrowed => {
            bail!("central feature disabled in this build")
        }
    };

    Ok((alias, source, supplier))
}

/// On a fresh machine where `agy` has never been signed in locally (empty keyring), seed a
/// short-lived access-only envelope (never a refresh token) so `agy` passes its startup auth check
/// and sends requests through the loopback relay without popping an interactive Google OAuth tab.
/// Never overwrites an existing keyring credential.
fn seed_empty_keyring_if_missing(paths: &AppPaths, access_env: &AntigravityKeyringEnvelope) {
    let keyring = SystemKeyring::new(&paths.gemini_dir);
    if matches!(keyring.read_active(), Err(KeyringError::NotFound)) {
        let mut seed = access_env.access_only();
        seed.auth_method = AuthMethod::from_envelope_str(&seed.auth_method)
            .as_envelope_str()
            .to_string();
        if seed.token.expiry.is_none() {
            seed.token.expiry = Some(chrono::Utc::now() + chrono::Duration::minutes(45));
        }
        let _ = keyring.write_active(&seed);
    }
}

fn find_most_recent_conversation_id(paths: &AppPaths) -> Option<String> {
    let last_file = paths
        .agy_cli_dir()
        .join("cache")
        .join("last_conversations.json");
    let raw = std::fs::read_to_string(last_file).ok()?;
    let val: serde_json::Value = serde_json::from_str(&raw).ok()?;
    val.as_array()?
        .first()?
        .get("id")
        .or_else(|| val.as_array()?.first()?.get("conversation_id"))
        .and_then(|v| v.as_str())
        .map(str::to_string)
}
