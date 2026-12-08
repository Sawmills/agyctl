//! CLI command implementations for `agyctl`.

pub mod agy;
#[cfg(feature = "central")]
pub mod central;
pub mod exec;
pub mod ops;
pub mod profiles;
pub mod quickstart;
pub mod resets;
pub mod status;

#[cfg(feature = "central")]
use std::collections::HashMap;

use anyhow::Result;

use crate::auth::keyring::{KeyringBackend, SystemKeyring};
use crate::config::AppPaths;
use crate::quota::fetch::{fetch_active_via_agy_cli, fetch_profile_via_isolated_agy};
use crate::quota::{AccountCandidate, QuotaSnapshot};
use crate::store::{ActiveSource, PlanTier, ProfileStore, SavedProfile};

/// Collect all available account candidates:
/// - Local profiles (`~/.agyctl/profiles/`), refreshed via unmodified `agy usage --json` in
///   per-account isolated homes (`~/.agyctl/exec-homes/<alias>`) when `refresh_local_quotas` is true.
/// - When connected to `agyctl-central`, attaches active soft-lease counts to local profiles,
///   pushes fresh local metadata (zero OAuth tokens!) best-effort, and appends any remote-only
///   metadata entries synced from other machines owned by the same user.
pub async fn load_all_candidates(
    paths: &AppPaths,
    refresh_local_quotas: bool,
) -> Result<Vec<AccountCandidate>> {
    #[cfg(feature = "central")]
    let central_conn = crate::central::client::ServerConnection::load(paths)
        .ok()
        .flatten();
    #[cfg(feature = "central")]
    let mut remote_map: HashMap<String, crate::central::server::AccountSummary> = HashMap::new();
    #[cfg(feature = "central")]
    if let Some(conn) = &central_conn {
        let client = crate::central::client::CentralClient::from_connection(conn);
        if let Ok(accounts) = client.list_accounts().await {
            for acc in accounts {
                remote_map.insert(acc.alias.clone(), acc);
            }
        }
    }

    let store = ProfileStore::new(paths.clone());
    let local_profiles = store.list()?;
    let keyring = SystemKeyring::new(&paths.gemini_dir);
    let active_owner = keyring
        .read_active()
        .ok()
        .and_then(|env| store.find_owner_for_envelope(&env).ok().flatten());

    // Fetch local profile quotas concurrently via unmodified `agy usage --json` in isolated homes.
    let local_results: Vec<(SavedProfile, QuotaSnapshot)> = if refresh_local_quotas {
        let mut join_set = tokio::task::JoinSet::new();
        for (idx, prof) in local_profiles.into_iter().enumerate() {
            let paths_cloned = paths.clone();
            let is_active = active_owner.as_deref() == Some(prof.alias.as_str());
            join_set.spawn_blocking(move || {
                let snap = fetch_local_snapshot(&paths_cloned, &prof, is_active);
                (idx, prof, snap)
            });
        }
        let mut collected = Vec::new();
        while let Some(res) = join_set.join_next().await {
            if let Ok(item) = res {
                collected.push(item);
            }
        }
        collected.sort_by_key(|(idx, _, _)| *idx);
        collected
            .into_iter()
            .map(|(_, prof, snap)| (prof, snap))
            .collect()
    } else {
        local_profiles
            .into_iter()
            .map(|prof| {
                let snap = QuotaSnapshot {
                    plan_tier: prof.plan_tier.clone(),
                    ..Default::default()
                };
                (prof, snap)
            })
            .collect()
    };

    let mut candidates = Vec::new();
    for (prof, mut snapshot) in local_results {
        if snapshot.plan_tier == PlanTier::Unknown {
            snapshot.plan_tier = prof.plan_tier.clone();
        }
        #[allow(unused_mut)]
        let mut active_leases = 0usize;
        #[allow(unused_mut)]
        let mut reported_by_machine: Option<String> = None;

        #[cfg(feature = "central")]
        if let Some(remote) = remote_map.remove(&prof.alias) {
            active_leases = remote.active_leases;
            reported_by_machine = remote.reported_by_machine;
            // If we didn't refresh locally, fall back to the freshest server metadata snapshot.
            if !refresh_local_quotas && remote.quota.fetched_at.is_some() {
                snapshot = remote.quota;
                if snapshot.plan_tier == PlanTier::Unknown {
                    snapshot.plan_tier = prof.plan_tier.clone();
                }
            }
        }

        // Best-effort metadata-only push to `agyctl-central` after a live local refresh.
        // Never sends any Google OAuth tokens.
        #[cfg(feature = "central")]
        if refresh_local_quotas
            && snapshot.error.is_none()
            && let Some(conn) = &central_conn
        {
            let client = crate::central::client::CentralClient::from_connection(conn);
            let _ = client
                .sync_account(
                    &prof.alias,
                    prof.label.clone(),
                    prof.identity.clone(),
                    snapshot.plan_tier.clone(),
                    snapshot.clone(),
                    false,
                )
                .await;
            reported_by_machine = Some(conn.machine_name.clone());
        }

        candidates.push(AccountCandidate {
            alias: prof.alias,
            label: prof.label,
            email: prof.identity.email,
            source: ActiveSource::Local,
            reported_by_machine,
            auth_method: prof.identity.auth_method,
            plan_tier: snapshot.plan_tier.clone(),
            snapshot,
            active_leases,
        });
    }

    // Append remote-only metadata entries synced from the user's other machines.
    #[cfg(feature = "central")]
    {
        let mut remote_only: Vec<_> = remote_map.into_values().collect();
        remote_only.sort_by(|a, b| a.alias.cmp(&b.alias));
        for acc in remote_only {
            candidates.push(AccountCandidate {
                alias: acc.alias,
                label: acc.label,
                email: acc.identity.email.clone(),
                source: ActiveSource::Server,
                reported_by_machine: acc.reported_by_machine,
                auth_method: acc.identity.auth_method,
                plan_tier: acc.plan_tier,
                snapshot: acc.quota,
                active_leases: acc.active_leases,
            });
        }
    }

    Ok(candidates)
}

fn fetch_local_snapshot(paths: &AppPaths, prof: &SavedProfile, is_active: bool) -> QuotaSnapshot {
    let res = if is_active {
        fetch_active_via_agy_cli()
            .or_else(|_| fetch_profile_via_isolated_agy(paths, &prof.alias, &prof.envelope, false))
    } else {
        fetch_profile_via_isolated_agy(paths, &prof.alias, &prof.envelope, false)
    };
    match res {
        Ok(mut s) => {
            if s.plan_tier == PlanTier::Unknown {
                s.plan_tier = prof.plan_tier.clone();
            }
            s
        }
        Err(err) => QuotaSnapshot {
            plan_tier: prof.plan_tier.clone(),
            error: Some(err.to_string()),
            ..Default::default()
        },
    }
}

/// Read the user's default configured `model` from `~/.gemini/antigravity-cli/settings.json`.
pub fn read_default_agy_model(paths: &AppPaths) -> Option<String> {
    let raw = std::fs::read_to_string(paths.agy_cli_settings_file()).ok()?;
    let val: serde_json::Value = serde_json::from_str(&raw).ok()?;
    val.get("model")
        .and_then(|v| v.as_str())
        .filter(|s| !s.trim().is_empty())
        .map(str::to_string)
}
