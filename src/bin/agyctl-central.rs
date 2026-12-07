//! Thin entry point for the `agyctl-central` HA account server binary.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};

use agyctl::auth::oauth::OAuthClientConfig;
use agyctl::central::owner::RefreshOwner;
use agyctl::central::server::{CentralAppState, build_router};
use agyctl::central::sso::SsoManager;
use agyctl::central::storage::CentralStore;
use agyctl::central::storage::memory::MemoryStore;
use agyctl::central::storage::postgres::PostgresStore;
use agyctl::central::vault::VaultCipher;

#[derive(Parser)]
#[command(
    name = "agyctl-central",
    about = "PostgreSQL HA account server for Google Antigravity (`agyctl`)",
    version
)]
struct CentralCli {
    #[command(subcommand)]
    command: CentralCommand,
}

#[derive(Subcommand)]
enum CentralCommand {
    /// Generate a fresh 256-bit vault key file if it does not exist.
    Setup {
        #[arg(long)]
        key_file: PathBuf,
    },
    /// Run PostgreSQL schema migrations and verify database readiness.
    Migrate {
        #[arg(long)]
        database_url: Option<String>,
        #[arg(long)]
        db_ca_file: Option<PathBuf>,
    },
    /// Check HTTP health endpoint (used by scratch container HEALTHCHECK).
    HealthCheck {
        #[arg(long, default_value = "http://127.0.0.1:8787/health")]
        url: String,
    },
    /// Serve the `agyctl-central` HTTP API and web dashboard.
    Serve {
        #[arg(long, default_value = "0.0.0.0:8787")]
        listen: SocketAddr,
        #[arg(long, default_value = "http://127.0.0.1:8787")]
        public_url: String,
        #[arg(long)]
        key_file: PathBuf,
        /// Optional local snapshot file when `AGYCTL_CENTRAL_STORE=file`.
        #[arg(long)]
        state_file: Option<PathBuf>,
        /// Optional PostgreSQL connection string (or `DATABASE_URL` / `DB_*` env vars).
        #[arg(long)]
        database_url: Option<String>,
        /// Optional RDS CA PEM bundle (or `AGYCTL_CENTRAL_DB_CA_FILE`).
        #[arg(long)]
        db_ca_file: Option<PathBuf>,
        /// Quota poll interval in seconds (0 disables background polling).
        #[arg(long, default_value_t = 120)]
        poll_interval_secs: u64,
        /// Trusted SSO identity header used only when `--sso-config` is omitted.
        #[arg(long, default_value = "x-agyctl-sso-user")]
        sso_header: String,
        /// Google Workspace OIDC config JSON (`issuer`, `client_id`, `client_secret_file`, `allowed_domains`).
        #[arg(long)]
        sso_config: Option<PathBuf>,
        /// Optional explicit company email allow-list (repeatable).
        #[arg(long)]
        allow_user: Vec<String>,
    },
}

#[tokio::main]
async fn main() {
    if let Err(err) = run().await {
        eprintln!("agyctl-central error: {err:#}");
        std::process::exit(1);
    }
}

async fn run() -> Result<()> {
    let cli = CentralCli::parse();
    match cli.command {
        CentralCommand::Setup { key_file } => {
            if key_file.exists() {
                println!("Vault key already exists at {}", key_file.display());
            } else {
                VaultCipher::generate_key_file(&key_file)?;
                println!("Generated 256-bit vault key at {}", key_file.display());
            }
        }
        CentralCommand::Migrate {
            database_url,
            db_ca_file,
        } => {
            let conn = resolve_database_url(database_url)?;
            let ca = db_ca_file
                .or_else(|| std::env::var_os("AGYCTL_CENTRAL_DB_CA_FILE").map(PathBuf::from));
            let store = PostgresStore::connect_and_migrate(&conn, ca.as_deref()).await?;
            store.check_ready().await?;
            println!("PostgreSQL schema migration verified.");
        }
        CentralCommand::HealthCheck { url } => {
            let resp = reqwest::Client::builder()
                .timeout(Duration::from_secs(4))
                .build()?
                .get(&url)
                .send()
                .await
                .with_context(|| format!("health check request to {url} failed"))?;
            if !resp.status().is_success() {
                bail!("health check returned HTTP {}", resp.status());
            }
        }
        CentralCommand::Serve {
            listen,
            public_url,
            key_file,
            state_file,
            database_url,
            db_ca_file,
            poll_interval_secs,
            sso_header,
            sso_config,
            allow_user,
        } => {
            let vault = VaultCipher::from_key_file(&key_file)
                .with_context(|| format!("failed to load vault key {}", key_file.display()))?;

            let sso = match sso_config {
                Some(path) => Some(SsoManager::from_config_file(&path, allow_user)?),
                None => None,
            };

            let store_mode = std::env::var("AGYCTL_CENTRAL_STORE")
                .unwrap_or_else(|_| "postgres".to_string())
                .to_ascii_lowercase();

            let store: Arc<dyn CentralStore> = match store_mode.as_str() {
                "memory" => Arc::new(MemoryStore::in_memory()),
                "file" => {
                    let path = state_file.unwrap_or_else(|| PathBuf::from("./agyctl-state.json"));
                    Arc::new(MemoryStore::with_file_snapshot(path)?)
                }
                "postgres" => {
                    let conn = resolve_database_url(database_url)?;
                    let ca = db_ca_file.or_else(|| {
                        std::env::var_os("AGYCTL_CENTRAL_DB_CA_FILE").map(PathBuf::from)
                    });
                    Arc::new(PostgresStore::connect(&conn, ca.as_deref()).await?)
                }
                other => {
                    bail!("unsupported AGYCTL_CENTRAL_STORE `{other}` (use postgres|file|memory)")
                }
            };

            let oauth_cfg = OAuthClientConfig::from_env();
            let owner = Arc::new(RefreshOwner::new(
                Arc::clone(&store),
                vault.clone(),
                oauth_cfg,
            ));
            if poll_interval_secs > 0 {
                Arc::clone(&owner).spawn_quota_poller(Duration::from_secs(poll_interval_secs));
            }

            let state = Arc::new(CentralAppState {
                store,
                vault,
                owner,
                public_url,
                sso_header,
                sso,
            });
            let router = build_router(state);
            let listener = tokio::net::TcpListener::bind(listen).await?;
            println!("agyctl-central listening on http://{listen}");
            axum::serve(listener, router)
                .with_graceful_shutdown(shutdown_signal())
                .await?;
        }
    }
    Ok(())
}

fn resolve_database_url(explicit: Option<String>) -> Result<String> {
    if let Some(url) = explicit
        && !url.trim().is_empty()
    {
        return Ok(url);
    }
    if let Ok(url) = std::env::var("DATABASE_URL")
        && !url.trim().is_empty()
    {
        return Ok(url);
    }
    let host = std::env::var("DB_HOST").context("set DATABASE_URL or DB_HOST")?;
    let port = std::env::var("DB_PORT").unwrap_or_else(|_| "5432".to_string());
    let name = std::env::var("DB_NAME").context("DB_NAME required")?;
    let user = std::env::var("DB_USER").context("DB_USER required")?;
    let pass = std::env::var("DB_PASSWORD").context("DB_PASSWORD required")?;
    Ok(format!(
        "host={host} port={port} dbname={name} user={user} password={pass} sslmode=require"
    ))
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {}
        _ = terminate => {}
    }
}
