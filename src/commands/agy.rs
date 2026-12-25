//! `agyctl agy`: Bucket-aware launcher, per-account isolated `$HOME` execution (zero MITM,
//! zero host keyring mutation), billing/overage guards, and automatic quota-exhaustion failover
//! with `--conversation`.

use std::process::Command;

use anyhow::{Context, Result, bail};

use crate::agy_args::{ParsedAgyArgs, build_recovery_args, prepare_launch_args};
use crate::alias_suggest::format_unknown_alias;
use crate::commands::{load_all_candidates, read_default_agy_model};
use crate::config::{AppPaths, PINNED_ALIAS_ENV};
use crate::isolated_home::{IsolatedHome, capture_rotated_token, provision_exec_home};
use crate::quota::fetch::fetch_profile_via_isolated_agy;
use crate::quota::{QuotaDemand, SelectionPolicy, select_best_account};
use crate::store::{ActiveSource, ProfileStore, SavedProfile};

pub const DEFAULT_RECOVERY_PROMPT: &str = "Continue from where the previous turn hit a rate limit.";

pub struct AgyLaunchOptions {
    pub account: Option<String>,
    pub recovery_prompt: String,
    pub allow_billing: bool,
    pub allow_overage: bool,
    pub dangerously_skip_permissions: bool,
    pub max_recoveries: usize,
    pub args: Vec<String>,
}

/// Launch unmodified `agy` inside a per-account isolated home (`~/.agyctl/exec-homes/<alias>`),
/// preserving the current working directory and all `~/.gemini` skills/conversations/MCP config
/// via symlinks while never touching the host OS keyring or intercepting TLS.
pub async fn run(paths: &AppPaths, opts: AgyLaunchOptions) -> Result<i32> {
    let parsed = ParsedAgyArgs::parse(&opts.args);
    let fallback_model = read_default_agy_model(paths);
    let demand = parsed.quota_demand(fallback_model.as_deref());

    let mut excluded: Vec<String> = std::env::var(PINNED_ALIAS_ENV)
        .ok()
        .filter(|s| !s.trim().is_empty())
        .into_iter()
        .collect();

    let skip_permissions =
        opts.dangerously_skip_permissions || paths.host_skip_permissions_enabled();
    let mut current_args = prepare_launch_args(&opts.args, opts.allow_overage, skip_permissions);
    let mut forced_alias = opts.account.clone();

    for attempt in 0..=opts.max_recoveries {
        let (prof, exec_home) = resolve_local_exec_home(
            paths,
            forced_alias.as_deref(),
            &SelectionPolicy {
                demand,
                allow_billing: opts.allow_billing,
                allow_overage: opts.allow_overage,
                allow_resets: false,
                exclude_aliases: excluded.clone(),
            },
        )
        .await?;

        eprintln!(
            "[agyctl] launching unmodified agy on `{}` ({}) in isolated home {}",
            prof.alias,
            demand.display_name(),
            exec_home.home_dir.display()
        );

        let mut cmd = Command::new("agy");
        cmd.args(&current_args).env(PINNED_ALIAS_ENV, &prof.alias);
        exec_home.apply_env(&mut cmd);

        let status = cmd
            .status()
            .context("failed to execute `agy` (is Antigravity CLI installed and on PATH?)")?;

        capture_rotated_token(paths, &prof.alias, &exec_home);
        let code = status.code().unwrap_or(1);

        if code == 0 || opts.account.is_some() || attempt == opts.max_recoveries {
            return Ok(code);
        }

        // Check via unmodified `agy usage --json` whether the selected account exhausted its pool.
        let latest_env = exec_home
            .read_token()
            .ok()
            .flatten()
            .unwrap_or_else(|| prof.envelope.clone());
        let exhausted = is_pool_exhausted(paths, &prof.alias, &latest_env, demand);

        if !exhausted {
            return Ok(code);
        }

        eprintln!(
            "[agyctl] `{}` exhausted its {} quota; attempting automatic failover...",
            prof.alias,
            demand.display_name()
        );
        excluded.push(prof.alias);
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
                skip_permissions,
            );
        }
    }

    Ok(1)
}

/// Resolve an explicit alias or auto-select the least-loaded **local** profile, then provision
/// its isolated exec home (`~/.agyctl/exec-homes/<alias>`).
pub async fn resolve_local_exec_home(
    paths: &AppPaths,
    explicit_alias: Option<&str>,
    policy: &SelectionPolicy,
) -> Result<(SavedProfile, IsolatedHome)> {
    let candidates = load_all_candidates(paths, explicit_alias.is_none()).await?;
    let local_candidates: Vec<_> = candidates
        .iter()
        .filter(|c| c.source == ActiveSource::Local)
        .cloned()
        .collect();
    let local_aliases: Vec<String> = local_candidates.iter().map(|c| c.alias.clone()).collect();

    let alias = if let Some(target) = explicit_alias {
        if let Some(found) = local_candidates.iter().find(|c| c.alias == target) {
            if (found.auth_method.is_usage_based() || found.plan_tier.is_usage_based())
                && !policy.allow_billing
            {
                bail!(
                    "`{target}` is a usage-based account ({}); pass --allow-billing to authorize",
                    found.auth_method.display_name()
                );
            }
            found.alias.clone()
        } else if let Some(remote) = candidates
            .iter()
            .find(|c| c.alias == target && c.source == ActiveSource::Server)
        {
            let via = remote
                .reported_by_machine
                .as_deref()
                .unwrap_or("another machine");
            bail!(
                "account `{target}` is synced from `{via}` but not saved locally on this machine yet.\n\
                 Pull it with your E2EE sync key (`agyctl pull {target}`) or sign in locally (`agyctl login {target}`)."
            );
        } else {
            bail!("{}", format_unknown_alias(target, &local_aliases));
        }
    } else {
        if local_candidates.is_empty() {
            bail!(
                "no local profiles saved on this machine; run `agyctl save <alias>` or `agyctl login <alias>` first"
            );
        }
        let outcome = select_best_account(&local_candidates, policy)?;
        eprintln!("[agyctl] selected `{}` — {}", outcome.alias, outcome.reason);
        outcome.alias
    };

    let store = ProfileStore::new(paths.clone());
    let prof = store.get(&alias)?;
    let exec_home = provision_exec_home(paths, &prof.alias, &prof.envelope)?;
    Ok((prof, exec_home))
}

fn is_pool_exhausted(
    paths: &AppPaths,
    alias: &str,
    envelope: &crate::auth::AntigravityKeyringEnvelope,
    demand: QuotaDemand,
) -> bool {
    let Ok(snap) = fetch_profile_via_isolated_agy(paths, alias, envelope, false) else {
        return false;
    };
    match demand {
        QuotaDemand::GeminiOnly => snap.is_group_exhausted(crate::quota::QuotaGroup::Gemini),
        QuotaDemand::ThirdPartyPrimary => {
            snap.is_group_exhausted(crate::quota::QuotaGroup::ThirdParty)
        }
        QuotaDemand::Both => snap.is_any_exhausted(),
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
