//! Command-line interface definition and dispatch for `agyctl`.

use std::path::PathBuf;

use anyhow::Result;
use chrono::Utc;
use clap::builder::styling::{AnsiColor, Effects, Styles};
use clap::{Parser, Subcommand};
use clap_complete::Shell;

use crate::commands;
use crate::config::AppPaths;
use crate::quota::QuotaGroup;
use crate::statusline;
use crate::store::ProfileStore;

const CLI_STYLES: Styles = Styles::styled()
    .header(AnsiColor::Cyan.on_default().effects(Effects::BOLD))
    .usage(AnsiColor::Cyan.on_default().effects(Effects::BOLD))
    .literal(AnsiColor::Green.on_default().effects(Effects::BOLD))
    .placeholder(AnsiColor::Cyan.on_default())
    .valid(AnsiColor::Green.on_default())
    .invalid(AnsiColor::Red.on_default().effects(Effects::BOLD));

const ROOT_AFTER_HELP: &str = "\
Quickstart & Common Workflows:
  agyctl quickstart                         State-aware guide (import, add, migrate, resets, agents)
  agyctl quickstart migrate                 How to import your live login or migrate to agyctl-central
  agyctl save work                          Import your currently signed-in Antigravity login
  agyctl login personal                     Add another Google account in an isolated login home
  agyctl usage                              Show Gemini & 3P (Claude/GPT) quotas, credits, and resets
  agyctl agy                                Launch agy on the least-loaded account with 429 recovery
  agyctl agy --account work                 Pin one session via loopback relay (no keyring mutation)
  agyctl doctor                             Diagnose agy CLI, keyring, relay CA, server, and ~/.gemini

For AI Agents & Automation:
  agyctl quickstart --json                  Offline machine-readable state, workflows & agent contract
  agyctl status --json | doctor --json      Structured schema_version=1 outputs (no table scraping)
  agyctl exec --account <alias> -- <cmd>    Pin a child process via relay without mutating global auth
  Pass --yes (-y) for resets and --allow-billing / --allow-overage / --allow-resets explicitly.";

#[derive(Parser)]
#[command(
    name = "agyctl",
    about = "Manage multiple Google Antigravity accounts (agy CLI, Antigravity 2.0 App, IDE extensions, and SDK)",
    version,
    styles = CLI_STYLES,
    after_help = ROOT_AFTER_HELP
)]
pub(crate) struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand)]
enum Commands {
    /// State-aware interactive & agent-readable quickstart guide (import, add, migrate, usage, resets)
    #[command(
        visible_alias = "guide",
        alias = "howto",
        after_help = "Examples:\n  agyctl quickstart                 Full guide tailored to your current machine state\n  agyctl quickstart migrate         Step-by-step account import & server migration\n  agyctl quickstart add             Add, label, rename, or remove accounts\n  agyctl quickstart agents          AI agent contract, JSON commands & safety rules\n  agyctl quickstart --json          Machine-readable quickstart & detected state (offline)"
    )]
    Quickstart {
        /// Optional topic filter (`migrate`, `add`, `usage`, `launch`, `server`, `agents`)
        #[arg(value_enum)]
        topic: Option<commands::quickstart::QuickstartTopic>,
        /// Print versioned JSON (`schema_version: 1`) for AI agents and scripts
        #[arg(long)]
        json: bool,
    },
    /// Launch `agy` with bucket-aware selection, relay pinning, and automatic 429 recovery
    #[command(
        after_help = "Examples:\n  agyctl agy                                    Auto-select least-loaded account for your model\n  agyctl agy --account work                     Pin one session via relay (does not switch keyring)\n  agyctl agy -- --model claude-sonnet-4-6       Select best 3P (Claude/GPT) account\n  agyctl agy --allow-resets                     Permit redeeming an eligible banked reset on 429"
    )]
    Agy {
        /// Pin this launch to one account via loopback relay without switching global keyring
        #[arg(long, conflicts_with = "allow_resets")]
        account: Option<String>,
        /// Prompt sent when resuming an interrupted session after automatic failover
        #[arg(long, default_value = commands::agy::DEFAULT_RECOVERY_PROMPT)]
        recovery_prompt: String,
        /// Authorize pay-as-you-go (GCP PAYG or Gemini API key) accounts
        #[arg(long)]
        allow_billing: bool,
        /// Authorize Google One AI Premium credit overages (`useG1Credits: true`)
        #[arg(long)]
        allow_overage: bool,
        /// Authorize redeeming a banked quota reset during auto-selection or failover
        #[arg(long)]
        allow_resets: bool,
        /// Maximum automatic failover retries per launch
        #[arg(long, default_value_t = 3)]
        max_recoveries: usize,
        /// Arguments forwarded directly to `agy`
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Show dual-group (`Gemini` + `3P`) rate-limit status, AI credits, and fleet pace
    Status {
        /// Print versioned JSON (`schema_version: 1`)
        #[arg(long)]
        json: bool,
        /// Show only rate-limited accounts
        #[arg(long, conflicts_with = "usage_based")]
        rate_limited: bool,
        /// Show only usage-based accounts (GCP PAYG / Gemini API key)
        #[arg(long, conflicts_with = "rate_limited")]
        usage_based: bool,
        /// Filter or display pace for one quota group (`gemini` or `3p`)
        #[arg(long)]
        group: Option<String>,
        /// Continuously refresh every N seconds (default: 15)
        #[arg(
            long,
            value_name = "SECONDS",
            num_args = 0..=1,
            default_missing_value = "15",
            conflicts_with = "json",
            value_parser = clap::value_parser!(u64).range(1..=3600)
        )]
        watch: Option<u64>,
    },
    /// Switch active Antigravity account (offline keyring swap) or show switch history
    Use {
        /// Account alias to activate (omit to auto-select least-loaded)
        #[arg(conflicts_with = "history")]
        alias: Option<String>,
        /// Print recent active-account switch history
        #[arg(long, value_name = "N", num_args = 0..=1, default_missing_value = "20")]
        history: Option<usize>,
        /// Emit JSON array (with --history)
        #[arg(long, requires = "history")]
        json: bool,
        /// Allow usage-based accounts during auto-selection
        #[arg(long)]
        allow_billing: bool,
        /// Allow AI credit overage accounts during auto-selection
        #[arg(long)]
        allow_overage: bool,
        /// Allow redeeming a banked quota reset when auto-selecting and all windows are exhausted
        #[arg(long)]
        allow_resets: bool,
    },
    /// Show live dual-group usage bars (`Gemini` + `3P` 5h/weekly), credits, and banked resets
    Usage {
        /// Inspect one specific account alias (defaults to active account)
        #[arg(long, conflicts_with = "all")]
        account: Option<String>,
        /// Show fleet-wide status table across all accounts
        #[arg(long)]
        all: bool,
        /// Print versioned JSON (`schema_version: 1`)
        #[arg(long)]
        json: bool,
        /// Continuously refresh every N seconds (default: 15)
        #[arg(
            long,
            value_name = "SECONDS",
            num_args = 0..=1,
            default_missing_value = "15",
            conflicts_with = "json",
            value_parser = clap::value_parser!(u64).range(1..=3600)
        )]
        watch: Option<u64>,
    },
    /// List banked quota resets across all accounts, redeem one, or claim soon-expiring resets
    Resets {
        /// Redeem one eligible banked reset for an exhausted account
        #[arg(long, conflicts_with = "claim")]
        redeem: Option<String>,
        /// Claim banked resets lapsing soon on exhausted accounts
        #[arg(long)]
        claim: bool,
        /// Horizon in days for `--claim` (default: 3)
        #[arg(long, default_value_t = 3, requires = "claim")]
        within_days: i64,
        /// Redeem without interactive confirmation (required in non-interactive shells)
        #[arg(long, short = 'y')]
        yes: bool,
        /// Print versioned JSON
        #[arg(long)]
        json: bool,
    },
    /// Redeem the soonest-expiring qualifying banked quota reset on an exhausted account
    Reset {
        /// Account alias to redeem for (defaults to active account)
        alias: Option<String>,
        /// Specific banked reset ID (defaults to soonest-expiring eligible reset)
        #[arg(long)]
        reset_id: Option<String>,
        /// Redeem without interactive confirmation
        #[arg(long, short = 'y')]
        yes: bool,
    },
    /// Interactive fuzzy picker to switch accounts
    Switch,
    /// Show active Antigravity account, mode, app-auth state, and token lifetime
    Whoami {
        #[arg(long)]
        json: bool,
    },
    /// Diagnose agy CLI, OS keyring, relay CA, account server, app-auth, and ~/.gemini state
    Doctor {
        #[arg(long)]
        json: bool,
    },
    /// List saved local, server, and borrowed accounts
    List {
        #[arg(long)]
        json: bool,
    },
    /// Sign into a Google Antigravity account in an isolated login home
    #[command(
        after_help = "Examples:\n  agyctl login personal                       Sign in via isolated home (never touches live keyring)\n  agyctl login personal --label \"AI Ultra\"    Attach a display label\n  agyctl login --local personal               Save locally even when connected to agyctl-central"
    )]
    Login {
        alias: String,
        #[arg(long)]
        label: Option<String>,
        #[arg(long)]
        allow_adopt: bool,
        /// Save locally even when connected to agyctl-central
        #[arg(long)]
        local: bool,
    },
    /// Save (import) the currently signed-in OS keyring account as a local profile
    #[command(
        visible_alias = "import",
        after_help = "Examples:\n  agyctl save                                 Import current live login (alias inferred from email)\n  agyctl save work --label \"Work Pro\"         Import current live login under alias `work`"
    )]
    Save {
        alias: Option<String>,
        #[arg(long)]
        label: Option<String>,
        #[arg(long)]
        allow_adopt: bool,
    },
    /// Rename an account alias
    Rename { old: String, new: String },
    /// Set or clear a display label on an account
    Label { alias: String, text: Option<String> },
    /// Remove a saved profile or server account
    Remove { alias: String },
    /// Show Google One AI Premium credit balances and overage policy
    Credits {
        #[arg(long)]
        json: bool,
    },
    /// Summarize per-account requests, 429s, quota exhaustions, and 503 overloads
    Rate {
        #[arg(long)]
        json: bool,
        #[arg(long, default_value_t = 30, value_parser = clap::value_parser!(u32).range(1..=525600))]
        minutes: u32,
    },
    /// Offline prompt statusline OR native `agy` statusLine passive-ingest hook
    Statusline {
        /// Read `agy`'s statusLine JSON payload from stdin, update cache, and print TUI bar
        #[arg(long, conflicts_with = "install")]
        ingest: bool,
        /// Install `agyctl statusline --ingest` into `~/.gemini/antigravity-cli/settings.json`
        #[arg(long)]
        install: bool,
        /// Stack with Antigravity's built-in statusline when installing
        #[arg(long, requires = "install")]
        stack_with_default: bool,
    },
    /// Manage the loopback HTTPS_PROXY + AGY_CA_CERT relay
    Relay {
        #[command(subcommand)]
        action: crate::relay::cli::RelayAction,
    },
    /// Run any command (CLI, Python SDK script, tool) pinned to one account via relay
    Exec {
        #[arg(long)]
        account: String,
        #[arg(long)]
        allow_billing: bool,
        #[arg(trailing_var_arg = true, allow_hyphen_values = true, required = true)]
        args: Vec<String>,
    },
    /// Start `agy acp` pinned to an explicit or least-loaded account for IDEs
    Acp {
        #[arg(long)]
        account: Option<String>,
        #[arg(long)]
        allow_billing: bool,
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Maintain local ~/.gemini/{antigravity-cli,antigravity} disk footprint
    State {
        #[command(subcommand)]
        action: StateAction,
    },
    /// Secret-linted cross-machine sync for ~/.gemini/config/ (skills, MCP, CLI settings)
    Sync {
        #[command(subcommand)]
        action: SyncAction,
    },
    #[cfg(feature = "central")]
    /// Connect this machine to `agyctl-central` with company SSO
    Connect {
        #[arg(long)]
        server: String,
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        no_browser: bool,
    },
    #[cfg(feature = "central")]
    /// Disconnect this machine from `agyctl-central`
    Disconnect {
        #[arg(long)]
        forget: bool,
    },
    #[cfg(feature = "central")]
    /// Migrate saved local profile(s) to `agyctl-central` (use `agyctl save` to import live login first)
    #[command(
        after_help = "Examples:\n  agyctl save work                            First: import your current live login locally\n  agyctl connect --server https://YOUR-SERVER Connect this machine to agyctl-central\n  agyctl migrate work                         Upload one saved profile (`work`) to the server\n  agyctl migrate --all                        Upload all saved local profiles to the server\n  agyctl migrate --all --remove-local         Upload all and remove local refresh tokens"
    )]
    Migrate {
        /// Optional single local profile alias to migrate (or pass `--all`)
        #[arg(conflicts_with = "all")]
        alias: Option<String>,
        /// Migrate every saved local profile to `agyctl-central`
        #[arg(long)]
        all: bool,
        /// Remove local copies after the server verifies the upload
        #[arg(long)]
        remove_local: bool,
    },
    #[cfg(feature = "central")]
    /// List or revoke enrolled machines on `agyctl-central`
    Devices {
        #[arg(long)]
        revoke: Option<String>,
        /// Print versioned JSON (`schema_version: 1`)
        #[arg(long)]
        json: bool,
    },
    #[cfg(feature = "central")]
    /// Lend a server account to a teammate or audit active loans
    Loans {
        #[command(subcommand)]
        action: commands::central::LoansAction,
    },
    #[cfg(feature = "central")]
    /// Acquire/release soft account leases for `/swarm` and parallel lanes
    Lease {
        #[command(subcommand)]
        action: commands::central::LeaseAction,
    },
    #[cfg(feature = "central")]
    /// Pin Antigravity 2.0 App & IDE extensions to a server account (short-lived tokens)
    AppAuth {
        #[command(subcommand)]
        action: commands::central::AppAuthAction,
    },
    /// Generate shell completions (zsh, bash, fish)
    Completions { shell: Shell },
    #[command(hide = true)]
    CompleteAliases,
}

#[derive(Subcommand)]
enum StateAction {
    /// Report or apply the holder-aware state cap on ~/.gemini/{antigravity-cli,antigravity}
    Cap {
        #[arg(long, default_value_t = 2 * 1024 * 1024 * 1024)]
        max_bytes: u64,
        #[arg(long, default_value_t = 7)]
        older_than_days: u64,
        #[arg(long)]
        apply: bool,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum SyncAction {
    /// Export secret-linted ~/.gemini/config/ customizations to a directory
    Export { dest: PathBuf },
    /// Import secret-linted customizations into ~/.gemini/config/
    Import { src: PathBuf },
}

/// Entry point invoked by `src/main.rs`.
pub async fn run() -> Result<i32> {
    let cli = Cli::parse();
    let paths = AppPaths::discover()?;

    let Some(command) = cli.command else {
        commands::quickstart::run(&paths, None, false)?;
        return Ok(0);
    };

    match command {
        Commands::Quickstart { topic, json } => {
            commands::quickstart::run(&paths, topic, json)?;
        }
        Commands::Agy {
            account,
            recovery_prompt,
            allow_billing,
            allow_overage,
            allow_resets,
            max_recoveries,
            args,
        } => {
            return commands::agy::run(
                &paths,
                commands::agy::AgyLaunchOptions {
                    account,
                    recovery_prompt,
                    allow_billing,
                    allow_overage,
                    allow_resets,
                    max_recoveries,
                    args,
                },
            )
            .await;
        }
        Commands::Status {
            json,
            rate_limited,
            usage_based,
            group,
            watch,
        } => {
            let parsed_group = group
                .as_deref()
                .map(|g| match g.to_ascii_lowercase().as_str() {
                    "3p" | "claude" | "gpt" => QuotaGroup::ThirdParty,
                    _ => QuotaGroup::Gemini,
                });
            commands::status::run(
                &paths,
                commands::status::StatusOptions {
                    json,
                    rate_limited,
                    usage_based,
                    group: parsed_group,
                    watch,
                },
            )
            .await?;
        }
        Commands::Use {
            alias,
            history,
            json,
            allow_billing,
            allow_overage,
            allow_resets,
        } => {
            commands::profiles::run_use(
                &paths,
                alias.as_deref(),
                history,
                json,
                allow_billing,
                allow_overage,
                allow_resets,
            )
            .await?;
        }
        Commands::Usage {
            account,
            all,
            json,
            watch,
        } => {
            commands::resets::run_usage(&paths, account.as_deref(), all, json, watch).await?;
        }
        Commands::Resets {
            redeem,
            claim,
            within_days,
            yes,
            json,
        } => {
            commands::resets::run_resets(&paths, redeem.as_deref(), claim, within_days, yes, json)
                .await?;
        }
        Commands::Reset {
            alias,
            reset_id,
            yes,
        } => {
            commands::resets::run_reset(&paths, alias.as_deref(), reset_id.as_deref(), yes).await?;
        }
        Commands::Switch => commands::profiles::run_switch(&paths).await?,
        Commands::Whoami { json } => commands::profiles::run_whoami(&paths, json)?,
        Commands::Doctor { json } => commands::ops::run_doctor(&paths, json).await?,
        Commands::List { json } => commands::profiles::run_list(&paths, json).await?,
        Commands::Login {
            alias,
            label,
            allow_adopt,
            local,
        } => {
            commands::profiles::run_login(&paths, &alias, label, allow_adopt, local).await?;
        }
        Commands::Save {
            alias,
            label,
            allow_adopt,
        } => {
            commands::profiles::run_save(&paths, alias.as_deref(), label, allow_adopt).await?;
        }
        Commands::Rename { old, new } => {
            commands::profiles::run_rename(&paths, &old, &new).await?;
        }
        Commands::Label { alias, text } => {
            commands::profiles::run_label(&paths, &alias, text).await?;
        }
        Commands::Remove { alias } => commands::profiles::run_remove(&paths, &alias).await?,
        Commands::Credits { json } => commands::profiles::run_credits(&paths, json).await?,
        Commands::Rate { json, minutes } => commands::ops::run_rate(&paths, minutes, json)?,
        Commands::Statusline {
            ingest,
            install,
            stack_with_default,
        } => {
            if install {
                statusline::install_agy_hook(&paths, stack_with_default)?;
                println!(
                    "Installed `agyctl statusline --ingest` in {}",
                    paths.agy_cli_settings_file().display()
                );
            } else if ingest {
                let store = ProfileStore::new(paths.clone());
                let active = store.read_active_pointer().ok().flatten().map(|p| p.alias);
                let line = statusline::ingest_from_stdin(&paths, active)?;
                println!("{line}");
            } else if let Some(cache) = statusline::read_cache(&paths) {
                println!("{}", statusline::format_prompt_line(&cache, Utc::now()));
            }
        }
        Commands::Relay { action } => crate::relay::cli::run(&paths, action).await?,
        Commands::Exec {
            account,
            allow_billing,
            args,
        } => return commands::exec::run_exec(&paths, &account, allow_billing, &args).await,
        Commands::Acp {
            account,
            allow_billing,
            args,
        } => {
            return commands::exec::run_acp(&paths, account.as_deref(), allow_billing, &args).await;
        }
        Commands::State { action } => match action {
            StateAction::Cap {
                max_bytes,
                older_than_days,
                apply,
                json,
            } => commands::ops::run_state_cap_cmd(&paths, max_bytes, older_than_days, apply, json)?,
        },
        Commands::Sync { action } => match action {
            SyncAction::Export { dest } => commands::ops::run_sync_export(&paths, &dest)?,
            SyncAction::Import { src } => commands::ops::run_sync_import(&paths, &src)?,
        },
        #[cfg(feature = "central")]
        Commands::Connect {
            server,
            name,
            no_browser,
        } => commands::central::run_connect(&paths, &server, name, no_browser).await?,
        #[cfg(feature = "central")]
        Commands::Disconnect { forget } => commands::central::run_disconnect(&paths, forget)?,
        #[cfg(feature = "central")]
        Commands::Migrate {
            alias,
            all,
            remove_local,
        } => {
            commands::central::run_migrate(&paths, alias.as_deref(), all, remove_local).await?;
        }
        #[cfg(feature = "central")]
        Commands::Devices { revoke, json } => {
            commands::central::run_devices(&paths, revoke, json).await?
        }
        #[cfg(feature = "central")]
        Commands::Loans { action } => commands::central::run_loans(&paths, action).await?,
        #[cfg(feature = "central")]
        Commands::Lease { action } => commands::central::run_lease(&paths, action).await?,
        #[cfg(feature = "central")]
        Commands::AppAuth { action } => commands::central::run_app_auth(&paths, action).await?,
        Commands::Completions { shell } => commands::profiles::run_completions(shell),
        Commands::CompleteAliases => commands::profiles::run_complete_aliases(&paths),
    }

    Ok(0)
}
