//! `agyctl exec` and `agyctl acp`: Run any command, Python SDK script, or IDE ACP server
//! pinned to one account via the loopback relay without changing the active OS keyring.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::process::Command;

use anyhow::{Context, Result, bail};

use crate::commands::agy::resolve_lane_supplier;
use crate::config::{AGY_CA_CERT_ENV, AppPaths, PINNED_ALIAS_ENV};
use crate::quota::{QuotaDemand, SelectionPolicy};
use crate::relay::start_relay;

/// Execute `args` pinned to `account` via an ephemeral loopback relay (zero `$HOME` mutation).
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
    let (alias, _source, supplier) = resolve_lane_supplier(paths, Some(account), &policy).await?;

    let bind = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let relay = start_relay(bind, paths.ca_dir(), paths.relay_dir(), supplier).await?;

    let status = Command::new(&args[0])
        .args(&args[1..])
        .env("HTTPS_PROXY", relay.proxy_url())
        .env("https_proxy", relay.proxy_url())
        .env(AGY_CA_CERT_ENV, &relay.ca_cert_path)
        .env(PINNED_ALIAS_ENV, &alias)
        .status()
        .with_context(|| format!("failed to execute `{}`", args[0]))?;

    relay.shutdown();
    Ok(status.code().unwrap_or(1))
}

/// Start `agy acp` pinned to an explicit or least-loaded account for Zed, JetBrains, Xcode, etc.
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
    let (alias, _source, supplier) = resolve_lane_supplier(paths, account, &policy).await?;

    let bind = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let relay = start_relay(bind, paths.ca_dir(), paths.relay_dir(), supplier).await?;

    let mut full_args = vec!["acp".to_string()];
    full_args.extend_from_slice(extra_args);

    let status = Command::new("agy")
        .args(&full_args)
        .env("HTTPS_PROXY", relay.proxy_url())
        .env("https_proxy", relay.proxy_url())
        .env(AGY_CA_CERT_ENV, &relay.ca_cert_path)
        .env(PINNED_ALIAS_ENV, &alias)
        .status()
        .context("failed to start `agy acp`")?;

    relay.shutdown();
    Ok(status.code().unwrap_or(1))
}
