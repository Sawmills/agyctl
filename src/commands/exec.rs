//! `agyctl exec` and `agyctl acp`: Run any command, Python SDK script, or IDE ACP server
//! pinned to one account inside an isolated exec home (`~/.agyctl/exec-homes/<alias>`)
//! without mutating the active OS keyring or intercepting TLS.

use std::process::Command;

use anyhow::{Context, Result, bail};

use crate::commands::agy::resolve_local_exec_home;
use crate::config::{AppPaths, PINNED_ALIAS_ENV};
use crate::isolated_home::capture_rotated_token;
use crate::quota::{QuotaDemand, SelectionPolicy};

/// Execute `args` pinned to `account` via an isolated `$HOME` (`~/.agyctl/exec-homes/<alias>`).
/// Preserves the current working directory and captures rotated tokens back to the saved profile.
pub async fn run_exec(
    paths: &AppPaths,
    account: &str,
    allow_billing: bool,
    args: &[String],
) -> Result<i32> {
    if args.is_empty() {
        bail!("exec requires a command to run");
    }

    let policy = SelectionPolicy {
        demand: QuotaDemand::GeminiOnly,
        allow_billing,
        allow_overage: false,
        allow_resets: false,
        exclude_aliases: Vec::new(),
    };
    let (prof, exec_home) = resolve_local_exec_home(paths, Some(account), &policy).await?;

    let mut cmd = Command::new(&args[0]);
    cmd.args(&args[1..]).env(PINNED_ALIAS_ENV, &prof.alias);
    exec_home.apply_env(&mut cmd);

    let status = cmd
        .status()
        .with_context(|| format!("failed to execute `{}`", args[0]))?;

    capture_rotated_token(paths, &prof.alias, &exec_home);
    Ok(status.code().unwrap_or(1))
}

/// Start unmodified `agy acp` pinned to an explicit or least-loaded local account for IDEs.
pub async fn run_acp(
    paths: &AppPaths,
    account: Option<&str>,
    allow_billing: bool,
    extra_args: &[String],
) -> Result<i32> {
    let policy = SelectionPolicy {
        demand: QuotaDemand::GeminiOnly,
        allow_billing,
        allow_overage: false,
        allow_resets: false,
        exclude_aliases: Vec::new(),
    };
    let (prof, exec_home) = resolve_local_exec_home(paths, account, &policy).await?;

    let mut full_args = vec!["acp".to_string()];
    full_args.extend_from_slice(extra_args);

    let mut cmd = Command::new("agy");
    cmd.args(&full_args).env(PINNED_ALIAS_ENV, &prof.alias);
    exec_home.apply_env(&mut cmd);

    let status = cmd.status().context("failed to start `agy acp`")?;

    capture_rotated_token(paths, &prof.alias, &exec_home);
    Ok(status.code().unwrap_or(1))
}
