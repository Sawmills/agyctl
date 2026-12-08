//! `agyctl` library facade.

pub mod agy_args;
pub mod alias_suggest;
pub mod ansi;
pub mod auth;
#[cfg(feature = "central")]
pub mod central;
pub(crate) mod cli;
pub(crate) mod commands;
pub mod config;
pub mod error;
pub mod isolated_home;
pub mod quota;
pub mod state_cap;
pub mod statusline;
pub mod store;

/// Run the `agyctl` CLI and return its process exit code.
pub async fn run_cli() -> anyhow::Result<i32> {
    cli::run().await
}
