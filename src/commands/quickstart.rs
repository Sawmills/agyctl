//! State-aware interactive & agent-readable quickstart (`agyctl quickstart [TOPIC] [--json]`).
//!
//! Designed for two audiences at once:
//! 1. Humans who forgot how to import/migrate an account, add a second account, check quotas,
//!    redeem a banked reset, or connect to `agyctl-central`.
//! 2. AI coding agents discovering the CLI contract, JSON-capable commands, non-interactive flags,
//!    and safety invariants in a single fast offline call (`agyctl quickstart --json`).

use std::process::Command;

use anyhow::Result;
use clap::ValueEnum;
use serde::Serialize;

use crate::ansi;
use crate::auth::keyring::{KeyringBackend, SystemKeyring};
use crate::config::AppPaths;
use crate::quota::status_json::SCHEMA_VERSION;
use crate::store::ProfileStore;

#[derive(Copy, Clone, Debug, Eq, PartialEq, ValueEnum, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum QuickstartTopic {
    /// Import your current live Antigravity login or migrate local profiles to agyctl-central
    #[value(alias = "import", alias = "adopt", alias = "transfer")]
    Migrate,
    /// Add, label, rename, list, or remove Google AI Pro/Ultra accounts
    #[value(alias = "accounts", alias = "login")]
    Add,
    /// Inspect Gemini + 3P (Claude/GPT) quotas, AI credits, and redeem banked resets
    #[value(alias = "quotas", alias = "resets", alias = "status")]
    Usage,
    /// Launch `agy` with failover, switch accounts, pin sessions via relay, or run `exec`/`acp`
    #[value(alias = "switch", alias = "pin", alias = "relay", alias = "exec")]
    Launch,
    /// Connect to agyctl-central, pin Antigravity App/IDE (`app-auth`), lend accounts, or lease
    #[value(alias = "central", alias = "app-auth", alias = "team")]
    Server,
    /// Machine-readable contract, JSON commands, non-interactive flags, and safety rules for AI agents
    #[value(
        alias = "agent",
        alias = "automation",
        alias = "scripts",
        alias = "json"
    )]
    Agents,
}

impl QuickstartTopic {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Migrate => "migrate",
            Self::Add => "add",
            Self::Usage => "usage",
            Self::Launch => "launch",
            Self::Server => "server",
            Self::Agents => "agents",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct DetectedState {
    pub agy_cli_installed: bool,
    pub agy_cli_version: Option<String>,
    pub keyring_backend: String,
    pub live_keyring_signed_in: bool,
    pub live_keyring_email: Option<String>,
    pub live_keyring_auth_method: Option<String>,
    pub live_keyring_saved_as: Option<String>,
    pub saved_profiles: Vec<String>,
    pub active_alias: Option<String>,
    pub active_source: Option<String>,
    pub central_connected: bool,
    pub central_server_url: Option<String>,
    pub central_user: Option<String>,
    pub app_auth_account: Option<String>,
    pub relay_ca_ready: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct RecommendedStep {
    pub step: usize,
    pub command: String,
    pub why: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct WorkflowCommand {
    pub command: String,
    pub description: &'static str,
    pub interactive: bool,
    pub mutates_global_keyring: bool,
    pub json_supported: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct WorkflowPlaybook {
    pub topic: &'static str,
    pub title: &'static str,
    pub summary: &'static str,
    pub commands: Vec<WorkflowCommand>,
    pub notes: Vec<&'static str>,
}

#[derive(Debug, Clone, Serialize)]
pub struct EnvVarSpec {
    pub name: &'static str,
    pub purpose: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub struct AgentContract {
    pub discovery_command: &'static str,
    pub json_commands: Vec<&'static str>,
    pub non_interactive_rules: Vec<&'static str>,
    pub preferred_agent_patterns: Vec<&'static str>,
    pub safety_invariants: Vec<&'static str>,
    pub env_vars: Vec<EnvVarSpec>,
    pub exit_codes: Vec<(&'static str, &'static str)>,
}

#[derive(Debug, Clone, Serialize)]
pub struct QuickstartDocument {
    pub schema_version: u32,
    pub cli_version: &'static str,
    pub topic: Option<String>,
    pub detected_state: DetectedState,
    pub recommended_next: Vec<RecommendedStep>,
    pub workflows: Vec<WorkflowPlaybook>,
    pub agent_contract: AgentContract,
}

/// Execute `agyctl quickstart [TOPIC] [--json]`.
/// Strictly offline (zero network calls) so both humans and AI agents get instant answers.
pub fn run(paths: &AppPaths, topic: Option<QuickstartTopic>, json: bool) -> Result<()> {
    let state = detect_machine_state(paths);
    let recommended_next = build_recommendations(&state);
    let mut workflows = all_workflows(&state);
    if let Some(t) = topic {
        workflows.retain(|w| w.topic == t.as_str());
    }
    let agent_contract = build_agent_contract();

    if json {
        let doc = QuickstartDocument {
            schema_version: SCHEMA_VERSION,
            cli_version: env!("CARGO_PKG_VERSION"),
            topic: topic.map(|t| t.as_str().to_string()),
            detected_state: state,
            recommended_next,
            workflows,
            agent_contract,
        };
        println!("{}", serde_json::to_string_pretty(&doc)?);
        return Ok(());
    }

    print_human(
        &state,
        &recommended_next,
        &workflows,
        &agent_contract,
        topic,
    );
    Ok(())
}

pub fn detect_machine_state(paths: &AppPaths) -> DetectedState {
    let (agy_cli_installed, agy_cli_version) = match Command::new("agy").arg("--version").output() {
        Ok(out) if out.status.success() => {
            let v = String::from_utf8_lossy(&out.stdout).trim().to_string();
            (true, (!v.is_empty()).then_some(v))
        }
        _ => (false, None),
    };

    let store = ProfileStore::new(paths.clone());
    let saved_profiles: Vec<String> = store
        .list()
        .map(|mut list| {
            list.sort_by(|a, b| a.alias.cmp(&b.alias));
            list.into_iter().map(|p| p.alias).collect()
        })
        .unwrap_or_default();

    let (active_alias, active_source) = store
        .read_active_pointer()
        .ok()
        .flatten()
        .map(|p| {
            (
                Some(p.alias),
                Some(format!("{:?}", p.source).to_lowercase()),
            )
        })
        .unwrap_or((None, None));

    let keyring = SystemKeyring::new(&paths.gemini_dir);
    let keyring_backend = keyring.backend_label().to_string();
    let (
        live_keyring_signed_in,
        live_keyring_email,
        live_keyring_auth_method,
        live_keyring_saved_as,
    ) = match keyring.read_active() {
        Ok(env) => {
            let email = (!env.id_token_email.trim().is_empty()).then(|| env.id_token_email.clone());
            let method = Some(env.parsed_auth_method().display_name().to_string());
            let owner = store.find_owner_for_envelope(&env).ok().flatten();
            (true, email, method, owner)
        }
        Err(_) => (false, None, None, None),
    };

    #[cfg(feature = "central")]
    let (central_connected, central_server_url, central_user, app_auth_account) = {
        let conn = crate::central::client::ServerConnection::load(paths)
            .ok()
            .flatten();
        let aa = crate::central::app_auth::AppAuthConfig::load(paths)
            .ok()
            .flatten();
        match conn {
            Some(c) => (
                true,
                Some(c.server_url),
                Some(c.user),
                aa.map(|a| a.account_alias),
            ),
            None => (false, None, None, aa.map(|a| a.account_alias)),
        }
    };

    #[cfg(not(feature = "central"))]
    let (central_connected, central_server_url, central_user, app_auth_account) =
        (false, None, None, None);

    let relay_ca_ready = paths.ca_dir().join("relay-ca.pem").exists();

    DetectedState {
        agy_cli_installed,
        agy_cli_version,
        keyring_backend,
        live_keyring_signed_in,
        live_keyring_email,
        live_keyring_auth_method,
        live_keyring_saved_as,
        saved_profiles,
        active_alias,
        active_source,
        central_connected,
        central_server_url,
        central_user,
        app_auth_account,
        relay_ca_ready,
    }
}

fn suggest_alias_from_email(email: Option<&str>, existing: &[String]) -> String {
    let base = email
        .and_then(|e| e.split('@').next())
        .map(|local| {
            local
                .chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                        c.to_ascii_lowercase()
                    } else {
                        '-'
                    }
                })
                .collect::<String>()
        })
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "work".to_string());

    if !existing.iter().any(|a| a == &base) {
        return base;
    }
    for n in 2..=99 {
        let candidate = format!("{base}-{n}");
        if !existing.iter().any(|a| a == &candidate) {
            return candidate;
        }
    }
    "primary".to_string()
}

fn build_recommendations(state: &DetectedState) -> Vec<RecommendedStep> {
    let mut steps = Vec::new();
    let mut push = |command: String, why: String| {
        let idx = steps.len() + 1;
        steps.push(RecommendedStep {
            step: idx,
            command,
            why,
        });
    };

    if !state.agy_cli_installed {
        push(
            "Install Antigravity CLI from https://antigravity.google/download".to_string(),
            "`agy` was not found on PATH; install it before signing in or launching sessions."
                .to_string(),
        );
    }

    if state.live_keyring_signed_in && state.live_keyring_saved_as.is_none() {
        let suggested =
            suggest_alias_from_email(state.live_keyring_email.as_deref(), &state.saved_profiles);
        push(
            format!("agyctl save {suggested}"),
            "Import your current live Antigravity login into agyctl without signing in again."
                .to_string(),
        );
    } else if state.saved_profiles.is_empty() && !state.central_connected {
        push(
            "agyctl login work".to_string(),
            "Sign into your first Google Antigravity account in an isolated login home."
                .to_string(),
        );
    }

    if state.saved_profiles.len() <= 1 && !state.central_connected {
        let second = if state.saved_profiles.iter().any(|a| a == "personal") {
            "ultra-2"
        } else {
            "personal"
        };
        push(
            format!("agyctl login {second}"),
            "Add another Google AI Pro/Ultra account (isolated home; never clobbers your live login) so `agyctl agy` can balance load and recover past 429s."
                .to_string(),
        );
    }

    if state.central_connected && !state.saved_profiles.is_empty() {
        push(
            "agyctl migrate --all".to_string(),
            format!(
                "Upload your {} local profile(s) to {} (add `--remove-local` to delete local copies after upload).",
                state.saved_profiles.len(),
                state
                    .central_server_url
                    .as_deref()
                    .unwrap_or("agyctl-central")
            ),
        );
    }

    push(
        "agyctl usage".to_string(),
        "View live Gemini & 3P (Claude/GPT) quotas, AI credits, and banked resets.".to_string(),
    );
    push(
        "agyctl agy".to_string(),
        "Launch `agy` on the least-loaded account for your model with automatic 429 failover."
            .to_string(),
    );

    steps
}

fn all_workflows(state: &DetectedState) -> Vec<WorkflowPlaybook> {
    let suggested =
        suggest_alias_from_email(state.live_keyring_email.as_deref(), &state.saved_profiles);

    vec![
        WorkflowPlaybook {
            topic: "migrate",
            title: "1. Import or Migrate Your Accounts",
            summary: "Capture your current signed-in Antigravity account locally, or transfer saved profiles onto agyctl-central.",
            commands: vec![
                WorkflowCommand {
                    command: format!("agyctl save {suggested}"),
                    description: "Import the account currently signed into `agy` / OS keyring into `~/.agyctl/profiles/` (no re-login needed).",
                    interactive: false,
                    mutates_global_keyring: false,
                    json_supported: false,
                },
                WorkflowCommand {
                    command: "agyctl connect --server https://YOUR-SERVER".to_string(),
                    description: "Enroll this machine with your team's `agyctl-central` server via company SSO.",
                    interactive: true,
                    mutates_global_keyring: false,
                    json_supported: false,
                },
                WorkflowCommand {
                    command: "agyctl migrate --all".to_string(),
                    description: "Upload all saved local profiles to `agyctl-central` (or pass a single alias: `agyctl migrate work`).",
                    interactive: false,
                    mutates_global_keyring: false,
                    json_supported: false,
                },
                WorkflowCommand {
                    command: "agyctl migrate --all --remove-local".to_string(),
                    description: "Upload all local profiles to `agyctl-central` and remove local refresh tokens once verified.",
                    interactive: false,
                    mutates_global_keyring: false,
                    json_supported: false,
                },
            ],
            notes: vec![
                "Already logged into `agy`? Start with `agyctl save <alias>` — it reads your OS keyring directly.",
                "In `agyctl-central` mode, refresh tokens stay encrypted on the server and never live on laptops.",
            ],
        },
        WorkflowPlaybook {
            topic: "add",
            title: "2. Add & Manage Accounts",
            summary: "Sign into additional Google AI Pro/Ultra accounts in isolated login homes without touching your active session.",
            commands: vec![
                WorkflowCommand {
                    command: "agyctl login personal".to_string(),
                    description: "Open an isolated sign-in (`~/.agyctl/login-homes/personal`); uploads to `agyctl-central` if connected, else saves locally.",
                    interactive: true,
                    mutates_global_keyring: false,
                    json_supported: false,
                },
                WorkflowCommand {
                    command: "agyctl login --local personal".to_string(),
                    description: "Save a profile locally even when this machine is connected to `agyctl-central`.",
                    interactive: true,
                    mutates_global_keyring: false,
                    json_supported: false,
                },
                WorkflowCommand {
                    command: "agyctl list --json".to_string(),
                    description: "List all local, server, and borrowed accounts (omit `--json` for a table).",
                    interactive: false,
                    mutates_global_keyring: false,
                    json_supported: true,
                },
                WorkflowCommand {
                    command: "agyctl label personal \"Personal Ultra\"".to_string(),
                    description: "Attach a human-readable label (also `agyctl rename <old> <new>` and `agyctl remove <alias>`).",
                    interactive: false,
                    mutates_global_keyring: false,
                    json_supported: false,
                },
            ],
            notes: vec![
                "Each account is identified by its Google subject (`sub`) + email + workspace domain (`hd`), never by alias alone.",
                "Re-running `agyctl login` for an account you already saved updates that existing profile instead of creating a duplicate.",
            ],
        },
        WorkflowPlaybook {
            topic: "usage",
            title: "3. Check Quotas, Credits & Banked Resets",
            summary: "Monitor dual-group (`Gemini` + `3P` Claude/GPT) 5h/weekly windows, AI credits, and redeem banked quota resets.",
            commands: vec![
                WorkflowCommand {
                    command: "agyctl usage".to_string(),
                    description: "Show live Gemini + 3P usage bars, reset countdowns, AI credits, and banked resets (`--all`, `--watch`, `--json`).",
                    interactive: false,
                    mutates_global_keyring: false,
                    json_supported: true,
                },
                WorkflowCommand {
                    command: "agyctl status".to_string(),
                    description: "Show fleet-wide table with weekly pace across all accounts (`--watch`, `--group 3p`, `--json`).",
                    interactive: false,
                    mutates_global_keyring: false,
                    json_supported: true,
                },
                WorkflowCommand {
                    command: "agyctl resets".to_string(),
                    description: "List banked quota resets and expiry across accounts (`--json` for scripts).",
                    interactive: false,
                    mutates_global_keyring: false,
                    json_supported: true,
                },
                WorkflowCommand {
                    command: "agyctl reset work --yes".to_string(),
                    description: "Redeem the soonest-expiring eligible reset on an exhausted account (or `agyctl resets --claim --yes`).",
                    interactive: false,
                    mutates_global_keyring: false,
                    json_supported: false,
                },
            ],
            notes: vec![
                "Banked resets are only redeemed when a quota window is exhausted; explicit account selection never spends a reset.",
                "Install the native statusline hook once with `agyctl statusline --install` for passive real-time quota updates.",
            ],
        },
        WorkflowPlaybook {
            topic: "launch",
            title: "4. Switch, Pin & Auto-Recover Sessions",
            summary: "Launch `agy` with model-aware selection and automatic 429 recovery, or pin parallel lanes without touching your global keyring.",
            commands: vec![
                WorkflowCommand {
                    command: "agyctl agy".to_string(),
                    description: "Auto-select the least-loaded included account for your model and recover automatically on 429s.",
                    interactive: true,
                    mutates_global_keyring: false,
                    json_supported: false,
                },
                WorkflowCommand {
                    command: "agyctl agy --account work -- --model claude-sonnet-4-6".to_string(),
                    description: "Pin one session via loopback HTTPS relay without mutating the OS keyring or moving other terminals.",
                    interactive: true,
                    mutates_global_keyring: false,
                    json_supported: false,
                },
                WorkflowCommand {
                    command: "agyctl exec --account work -- python3 agent.py".to_string(),
                    description: "Run any CLI, SDK script, or tool pinned to `work` via relay (`HTTPS_PROXY` + `AGY_CA_CERT`).",
                    interactive: false,
                    mutates_global_keyring: false,
                    json_supported: false,
                },
                WorkflowCommand {
                    command: "agyctl use work".to_string(),
                    description: "Offline OS keyring swap for plain `agy`, IDE, and App (zero network calls; omit alias to auto-select, or run `agyctl switch`).",
                    interactive: false,
                    mutates_global_keyring: true,
                    json_supported: false,
                },
            ],
            notes: vec![
                "Prefer `agyctl agy --account <alias>` or `agyctl exec --account <alias> -- <cmd>` when running multiple parallel lanes.",
                "GCP PAYG (`--allow-billing`), AI credit overages (`--allow-overage`), and resets (`--allow-resets`) are opt-in and independent.",
            ],
        },
        WorkflowPlaybook {
            topic: "server",
            title: "5. Account Server, Desktop App & Team Workflows",
            summary: "Pin Antigravity 2.0 App & IDE extensions to short-lived server tokens, lend spare accounts, and coordinate parallel swarms.",
            commands: vec![
                WorkflowCommand {
                    command: "agyctl app-auth enable --account work".to_string(),
                    description: "Refresh short-lived access tokens for Antigravity 2.0 App & IDE extensions via launchd/systemd (no refresh token on disk).",
                    interactive: false,
                    mutates_global_keyring: true,
                    json_supported: false,
                },
                WorkflowCommand {
                    command: "agyctl loans lend personal --to teammate@company.com".to_string(),
                    description: "Temporarily lend a server account to a teammate (lender lanes keep priority).",
                    interactive: false,
                    mutates_global_keyring: false,
                    json_supported: false,
                },
                WorkflowCommand {
                    command: "agyctl lease acquire --group 3p --lane worker-1 --json".to_string(),
                    description: "Acquire a soft swarm lease so parallel agents spread cleanly across accounts.",
                    interactive: false,
                    mutates_global_keyring: false,
                    json_supported: true,
                },
                WorkflowCommand {
                    command: "agyctl doctor --json".to_string(),
                    description: "Verify `agy` CLI, keyring, relay CA, account server, `app-auth`, and `~/.gemini` state.",
                    interactive: false,
                    mutates_global_keyring: false,
                    json_supported: true,
                },
            ],
            notes: vec![
                "Run `agyctl devices --json` and `agyctl devices --revoke <ID>` to audit or revoke enrolled machines.",
                "Cap local `~/.gemini` growth safely with `agyctl state cap` (dry-run) or `agyctl state cap --apply`.",
            ],
        },
        WorkflowPlaybook {
            topic: "agents",
            title: "6. Using `agyctl` from AI Agents & Automation",
            summary: "Deterministic JSON output, non-interactive flags, and zero-mutation pinning for autonomous coding agents and CI.",
            commands: vec![
                WorkflowCommand {
                    command: "agyctl quickstart --json".to_string(),
                    description: "Inspect live machine state, recommended next commands, workflows, and the full agent contract offline.",
                    interactive: false,
                    mutates_global_keyring: false,
                    json_supported: true,
                },
                WorkflowCommand {
                    command: "agyctl status --json".to_string(),
                    description: "Read structured `schema_version: 1` quotas, remaining %, resets, credits, and fleet pace.",
                    interactive: false,
                    mutates_global_keyring: false,
                    json_supported: true,
                },
                WorkflowCommand {
                    command: "agyctl doctor --json".to_string(),
                    description: "Run structured environment diagnostics with actionable `fix` hints.",
                    interactive: false,
                    mutates_global_keyring: false,
                    json_supported: true,
                },
                WorkflowCommand {
                    command: "agyctl exec --account <alias> -- <cmd>".to_string(),
                    description: "Execute a child command pinned to one account via loopback relay without mutating global OS auth.",
                    interactive: false,
                    mutates_global_keyring: false,
                    json_supported: false,
                },
            ],
            notes: vec![
                "Never parse ANSI tables in agent loops; use `--json` (available on `quickstart`, `status`, `usage`, `list`, `whoami`, `doctor`, `resets`, `credits`, `rate`, `devices`, `loans list`, `lease`, `state cap`, `use --history`).",
                "In non-interactive shells, pass `--yes` (`-y`) for `reset`/`resets` and explicit `--allow-billing`, `--allow-overage`, or `--allow-resets` when authorized.",
                "Set `NO_COLOR=1` for plain text logs. Child processes receive `AGYCTL_PINNED_ALIAS` automatically.",
            ],
        },
    ]
}

fn build_agent_contract() -> AgentContract {
    AgentContract {
        discovery_command: "agyctl quickstart --json",
        json_commands: vec![
            "agyctl quickstart --json",
            "agyctl status --json",
            "agyctl usage --json",
            "agyctl list --json",
            "agyctl whoami --json",
            "agyctl doctor --json",
            "agyctl resets --json",
            "agyctl credits --json",
            "agyctl rate --json",
            "agyctl use --history --json",
            "agyctl state cap --json",
            "agyctl devices --json",
            "agyctl loans list --json",
            "agyctl lease acquire --json",
            "agyctl lease list --json",
        ],
        non_interactive_rules: vec![
            "Use `--json` for machine parsing instead of scraping terminal tables.",
            "Pass `--yes` (`-y`) to `agyctl reset` or `agyctl resets --redeem` / `--claim` in non-interactive shells.",
            "Pass `--allow-billing`, `--allow-overage`, and `--allow-resets` separately and only when explicitly authorized; none implies another.",
            "Pass `--allow-adopt` to `save`/`login` only when intentionally adopting an unidentifiable legacy profile.",
            "Avoid `agyctl switch` and `agyctl login` in headless scripts (both require interactive TTY/browser); use `agyctl use <alias>` or `agyctl exec --account <alias> -- <cmd>` instead.",
        ],
        preferred_agent_patterns: vec![
            "Check setup state offline first: `agyctl quickstart --json`.",
            "Pick an account with remaining headroom for the target model group (`gemini` vs `3p`): `agyctl status --json`.",
            "Pin concurrent subagents without fighting over the OS keyring: `agyctl exec --account <alias> -- <command>` or `agyctl agy --account <alias> -- <args>`.",
            "Coordinate swarm workers on `agyctl-central`: `agyctl lease acquire --group <gemini|3p> --lane <id> --json`.",
        ],
        safety_invariants: vec![
            "Recovery never auto-selects usage-based (GCP PAYG / Gemini API key) accounts.",
            "Overage billing (`useG1Credits: true`) is disabled unless `--allow-overage` is passed.",
            "Explicit account selection (`use <alias>`, `agy --account <alias>`, `exec --account <alias>`) never redeems banked resets.",
            "Loopback relay pinning (`agy --account`, `exec --account`, `acp --account`) never mutates the global OS keyring.",
            "Refresh tokens never leave `agyctl-central` in account-server mode.",
        ],
        env_vars: vec![
            EnvVarSpec {
                name: "AGYCTL_HOME",
                purpose: "Override `~/.agyctl` data directory (useful for isolated tests or sandboxes).",
            },
            EnvVarSpec {
                name: "AGYCTL_GEMINI_HOME",
                purpose: "Override `~/.gemini` directory.",
            },
            EnvVarSpec {
                name: "AGYCTL_PINNED_ALIAS",
                purpose: "Exported to pinned child processes so nested recovery excludes the already-selected account.",
            },
            EnvVarSpec {
                name: "NO_COLOR",
                purpose: "Any non-empty value disables ANSI escape sequences in human output.",
            },
        ],
        exit_codes: vec![
            (
                "0",
                "Command succeeded (or child process exited 0 for `agy`/`exec`/`acp`).",
            ),
            (
                "1",
                "Operational error, refused safety boundary, missing auth, or invalid arguments.",
            ),
            ("2", "CLI argument parse error (clap)."),
        ],
    }
}

fn print_human(
    state: &DetectedState,
    recommended_next: &[RecommendedStep],
    workflows: &[WorkflowPlaybook],
    agent_contract: &AgentContract,
    topic: Option<QuickstartTopic>,
) {
    let title = match topic {
        Some(t) => format!("agyctl quickstart — {}", t.as_str()),
        None => format!("agyctl v{} — Quickstart", env!("CARGO_PKG_VERSION")),
    };
    println!("{}", ansi::bold(&ansi::cyan(&title)));
    println!(
        "{}\n",
        ansi::dim(
            "Multi-account manager, dual-group quota router, and automatic 429 recovery for Google Antigravity."
        )
    );

    // 1. Live detected state (instant, offline)
    println!("{}", ansi::bold("Detected Setup (offline check)"));
    if state.agy_cli_installed {
        println!(
            "  {} Antigravity CLI: {}",
            ansi::green("✔"),
            state.agy_cli_version.as_deref().unwrap_or("installed")
        );
    } else {
        println!("  {} Antigravity CLI: not found on PATH", ansi::yellow("○"));
    }

    if state.live_keyring_signed_in {
        let email = state.live_keyring_email.as_deref().unwrap_or("signed in");
        let saved_note = match &state.live_keyring_saved_as {
            Some(alias) => format!("saved in agyctl as `{alias}`"),
            None => ansi::yellow("not imported into agyctl yet"),
        };
        println!(
            "  {} Live keyring ({}): {} — {}",
            ansi::green("✔"),
            state.keyring_backend,
            email,
            saved_note
        );
    } else {
        println!(
            "  {} Live keyring ({}): no active login detected",
            ansi::yellow("○"),
            state.keyring_backend
        );
    }

    if state.saved_profiles.is_empty() {
        println!("  {} Saved local profiles: 0", ansi::yellow("○"));
    } else {
        let active = state
            .active_alias
            .as_deref()
            .map(|a| format!(" (active: `{a}`)"))
            .unwrap_or_default();
        println!(
            "  {} Saved local profiles: {} [{}]{}",
            ansi::green("✔"),
            state.saved_profiles.len(),
            state.saved_profiles.join(", "),
            active
        );
    }

    if state.central_connected {
        println!(
            "  {} Account server: connected to {} as {}",
            ansi::green("✔"),
            state.central_server_url.as_deref().unwrap_or("unknown"),
            state.central_user.as_deref().unwrap_or("unknown")
        );
    } else {
        println!("  {} Account server: local-only mode", ansi::dim("·"));
    }

    // 2. Recommended next steps (only on full quickstart or migrate/add)
    if topic.is_none() || matches!(topic, Some(QuickstartTopic::Migrate | QuickstartTopic::Add)) {
        println!("\n{}", ansi::bold("Recommended Next Steps"));
        for step in recommended_next {
            println!(
                "  {}. {}  {}",
                step.step,
                ansi::green(&step.command),
                ansi::dim(&format!("# {}", step.why))
            );
        }
    }

    // 3. Workflow playbooks
    for wf in workflows {
        println!("\n{}", ansi::bold(&ansi::cyan(wf.title)));
        println!("  {}", ansi::dim(wf.summary));
        for cmd in &wf.commands {
            println!("  {} {}", ansi::green("$"), ansi::bold(&cmd.command));
            println!("    {}", cmd.description);
        }
        if topic.is_some() {
            for note in &wf.notes {
                println!("  {} {}", ansi::yellow("note:"), note);
            }
        }
    }

    // Extra deep-dive when user specifically asks for `agents`
    if topic == Some(QuickstartTopic::Agents) {
        println!("\n{}", ansi::bold("JSON-Capable Commands"));
        for cmd in &agent_contract.json_commands {
            println!("  - {}", ansi::green(cmd));
        }
        println!("\n{}", ansi::bold("Safety Invariants"));
        for inv in &agent_contract.safety_invariants {
            println!("  - {inv}");
        }
    }

    println!(
        "\n{}",
        ansi::dim(
            "Filter by topic: agyctl quickstart <migrate|add|usage|launch|server|agents>  ·  Machine-readable for AI agents: agyctl quickstart --json"
        )
    );
}
