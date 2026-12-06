//! CLI actions for `agyctl relay`.

use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::{Context, Result};
use clap::Subcommand;

use crate::config::AppPaths;
use crate::relay::ca::RelayCa;
use crate::relay::evidence::read_recent_evidence;
use crate::relay::{StaticTokenSupplier, start_relay};
use crate::store::ProfileStore;

#[derive(Subcommand, Debug)]
pub enum RelayAction {
    /// Start a foreground loopback relay pinned to an account alias.
    Start {
        /// Account alias whose Bearer token will be injected in-flight.
        #[arg(long)]
        account: String,
        /// Loopback listen address (default: 127.0.0.1:18787).
        #[arg(long, default_value = "127.0.0.1:18787")]
        listen: SocketAddr,
    },
    /// Initialize (if needed) and print the local relay CA certificate path for `AGY_CA_CERT`.
    CaPath,
    /// Inspect recent sanitized relay telemetry evidence.
    Inspect {
        /// Lookback window in minutes.
        #[arg(long, default_value_t = 30)]
        minutes: u32,
        /// Emit JSON array.
        #[arg(long)]
        json: bool,
    },
}

pub async fn run(paths: &AppPaths, action: RelayAction) -> Result<()> {
    match action {
        RelayAction::CaPath => {
            let ca = RelayCa::load_or_create(&paths.ca_dir())?;
            println!("{}", ca.cert_path().display());
        }
        RelayAction::Inspect { minutes, json } => {
            let records = read_recent_evidence(&paths.relay_dir(), minutes);
            if json {
                println!("{}", serde_json::to_string_pretty(&records)?);
            } else if records.is_empty() {
                println!("No relay telemetry recorded in the last {minutes}m.");
            } else {
                for r in records {
                    println!(
                        "{}  {:16}  {}  {} {}  {:?} -> {:?}",
                        r.timestamp.format("%H:%M:%S"),
                        r.alias,
                        r.status,
                        r.host,
                        r.path,
                        r.class,
                        r.advice
                    );
                }
            }
        }
        RelayAction::Start { account, listen } => {
            let store = ProfileStore::new(paths.clone());
            let profile = store
                .get(&account)
                .with_context(|| format!("could not load local profile `{account}`"))?;
            let supplier = Arc::new(StaticTokenSupplier::new(
                profile.alias.clone(),
                profile.envelope.token.access_token.clone(),
            ));
            let relay = start_relay(listen, paths.ca_dir(), paths.relay_dir(), supplier).await?;
            println!("agyctl relay listening on {}", relay.proxy_url());
            println!("export HTTPS_PROXY={}", relay.proxy_url());
            println!("export AGY_CA_CERT={}", relay.ca_cert_path.display());
            println!("Press Ctrl+C to stop.");
            tokio::signal::ctrl_c().await?;
            relay.shutdown();
        }
    }
    Ok(())
}
