//! State-aware interactive & agent-readable quickstart (`agyctl quickstart [TOPIC] [--json]`).
//!
//! Strictly offline (zero network calls) so both humans and AI agents get instant answers.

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
    /// Import your current live Antigravity login or sync metadata to agyctl-central
    #[value(alias = "import", alias = "adopt", alias = "push")]
    Migrate,
    /// Add, label, rename, list, or remove Google AI Pro/Ultra accounts
    #[value(alias = "accounts", alias = "login")]
    Add,
    /// Inspect Gemini + 3P (Claude/GPT) quotas, AI credits, and banked resets
    #[value(alias = "quotas", alias = "resets", alias = "status")]
    Usage,
    /// Launch unmodified `agy` in isolated homes, switch accounts, or run `exec`/`acp`
    #[value(alias = "switch", alias = "pin", alias = "exec")]
    Launch,
    /// Connect machines to `agyctl-central` for metadata dashboard & swarm soft leases
    #[value(alias = "central", alias = "leases")]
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
    let (central_connected, central_server_url, central_user) = {
        match crate::central::client::ServerConnection::load(paths)
            .ok()
            .flatten()
        {
            Some(c) => (true, Some(c.server_url), Some(c.user)),
            None => (false, None, None),
        }
    };

    #[cfg(not(feature = "central"))]
    let (central_connected, central_server_url, central_user) = (false, None, None);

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
    } else if state.saved_profiles.is_empty() {
        push(
            "agyctl login work".to_string(),
            "Sign into your first Google Antigravity account via unmodified `agy` in an isolated login home."
                .to_string(),
        );
    }

    if state.saved_profiles.len() <= 1 {
        let second = if state.saved_profiles.iter().any(|a| a == "personal") {
            "ultra-2"
        } else {
            "personal"
        };
        push(
            format!("agyctl login {second}"),
            "Add another Google AI Pro/Ultra account in an isolated home so `agyctl agy` can balance load across your own accounts."
                .to_string(),
        );
    }

    if state.central_connected && !state.saved_profiles.is_empty() {
        push(
            "agyctl push --all".to_string(),
            format!(
                "Sync quota metadata for your {} local profile(s) to {} (OAuth tokens stay local).",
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
        "View live Gemini & 3P (Claude/GPT) quotas, AI credits, and banked resets via unmodified `agy`.".to_string(),
    );
    push(
        "agyctl agy".to_string(),
        "Launch unmodified `agy` on your least-loaded account in an isolated home with automatic quota failover."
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
            title: "1. Import Local Accounts & Sync Metadata",
            summary: "Capture your current signed-in Antigravity account locally, and optionally sync quota metadata to agyctl-central.",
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
                    description: "Enroll this machine with `agyctl-central` via SSO for dashboard visibility & soft swarm leases.",
                    interactive: true,
                    mutates_global_keyring: false,
                    json_supported: false,
                },
                WorkflowCommand {
                    command: "agyctl push --all".to_string(),
                    description: "Sync quota metadata for all local profiles to `agyctl-central` (zero OAuth tokens leave your machine).",
                    interactive: false,
                    mutates_global_keyring: false,
                    json_supported: false,
                },
            ],
            notes: vec![
                "Google OAuth credentials stay strictly local on each machine — `agyctl-central` stores only quota metadata and soft leases.",
                "All token refreshes and quota queries are executed by the unmodified `agy` CLI.",
            ],
        },
        WorkflowPlaybook {
            topic: "add",
            title: "2. Add & Manage Accounts",
            summary: "Sign into additional Google AI Pro/Ultra accounts via unmodified `agy` in isolated login homes without touching your active session.",
            commands: vec![
                WorkflowCommand {
                    command: "agyctl login personal".to_string(),
                    description: "Launch unmodified `agy` in `~/.agyctl/login-homes/personal` and save the resulting local profile.",
                    interactive: true,
                    mutates_global_keyring: false,
                    json_supported: false,
                },
                WorkflowCommand {
                    command: "agyctl list --json".to_string(),
                    description: "List all local and remote-synced accounts (omit `--json` for a table).",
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
                "Each account is identified by email + auth method + workspace domain, never by alias alone.",
                "Re-running `agyctl login` for an account you already saved updates that existing profile instead of creating a duplicate.",
            ],
        },
        WorkflowPlaybook {
            topic: "usage",
            title: "3. Check Quotas, Credits & Banked Resets",
            summary: "Monitor dual-group (`Gemini` + `3P` Claude/GPT) 5h/weekly windows, AI credits, and banked resets via unmodified `agy`.",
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
                    command: "agyctl reset work".to_string(),
                    description: "Open unmodified `agy` in `work`'s isolated home so you can apply a banked reset inside `/usage`.",
                    interactive: true,
                    mutates_global_keyring: false,
                    json_supported: false,
                },
            ],
            notes: vec![
                "Install the native statusline hook once with `agyctl statusline --install` for passive real-time quota updates.",
            ],
        },
        WorkflowPlaybook {
            topic: "launch",
            title: "4. Switch, Pin & Auto-Recover Sessions",
            summary: "Launch unmodified `agy` in per-account isolated `$HOME` directories with zero TLS interception and zero host keyring mutation.",
            commands: vec![
                WorkflowCommand {
                    command: "agyctl agy".to_string(),
                    description: "Auto-select your least-loaded included account for the requested model and fail over automatically on quota exhaustion.",
                    interactive: true,
                    mutates_global_keyring: false,
                    json_supported: false,
                },
                WorkflowCommand {
                    command: "agyctl agy --account work -- --model claude-sonnet-4-6".to_string(),
                    description: "Pin one session in `~/.agyctl/exec-homes/work` without mutating the host OS keyring or moving other terminals.",
                    interactive: true,
                    mutates_global_keyring: false,
                    json_supported: false,
                },
                WorkflowCommand {
                    command: "agyctl exec --account work -- agy -p \"hello\"".to_string(),
                    description: "Run any child command pinned to `work` inside its isolated exec home.",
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
                "Isolated exec homes share `~/.gemini/config`, skills, MCP config, conversations, `.ssh`, and `.gitconfig` via symlinks while keeping `antigravity-oauth-token` private per account.",
                "GCP PAYG (`--allow-billing`) and AI credit overages (`--allow-overage`) are opt-in and independent.",
            ],
        },
        WorkflowPlaybook {
            topic: "server",
            title: "5. Multi-Machine Coordination (`agyctl-central`)",
            summary: "Coordinate quotas and swarm soft leases across your own machines without ever uploading Google OAuth credentials.",
            commands: vec![
                WorkflowCommand {
                    command: "agyctl lease acquire --group 3p --lane worker-1 --json".to_string(),
                    description: "Acquire a soft swarm lease so parallel agents spread cleanly across your accounts.",
                    interactive: false,
                    mutates_global_keyring: false,
                    json_supported: true,
                },
                WorkflowCommand {
                    command: "agyctl devices --json".to_string(),
                    description: "List enrolled machines (pass `--revoke <ID>` to revoke a machine).",
                    interactive: false,
                    mutates_global_keyring: false,
                    json_supported: true,
                },
                WorkflowCommand {
                    command: "agyctl audit --json".to_string(),
                    description: "Inspect recent metadata sync, machine enrollment, and lease activity.",
                    interactive: false,
                    mutates_global_keyring: false,
                    json_supported: true,
                },
                WorkflowCommand {
                    command: "agyctl doctor --json".to_string(),
                    description: "Verify `agy` CLI, keyring, local profiles, coordination server, and `~/.gemini` state.",
                    interactive: false,
                    mutates_global_keyring: false,
                    json_supported: true,
                },
            ],
            notes: vec![
                "Cap local `~/.gemini` growth safely with `agyctl state cap` (dry-run) or `agyctl state cap --apply`.",
            ],
        },
        WorkflowPlaybook {
            topic: "agents",
            title: "6. Using `agyctl` from AI Agents & Automation",
            summary: "Deterministic JSON output, non-interactive flags, and zero-mutation isolated homes for autonomous coding agents and CI.",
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
                    description: "Execute a child command pinned to one account inside its isolated exec home without mutating global OS auth.",
                    interactive: false,
                    mutates_global_keyring: false,
                    json_supported: false,
                },
            ],
            notes: vec![
                "Never parse ANSI tables in agent loops; use `--json` (available on `quickstart`, `status`, `usage`, `list`, `whoami`, `doctor`, `resets`, `credits`, `rate`, `devices`, `audit`, `lease`, `state cap`, `use --history`).",
                "Pass explicit `--allow-billing` or `--allow-overage` only when authorized.",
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
            "agyctl audit --json",
            "agyctl lease acquire --json",
            "agyctl lease list --json",
        ],
        non_interactive_rules: vec![
            "Use `--json` for machine parsing instead of scraping terminal tables.",
            "Pass `--allow-billing` and `--allow-overage` separately and only when explicitly authorized; neither implies the other.",
            "Pass `--allow-adopt` to `save`/`login` only when intentionally adopting an unidentifiable legacy profile.",
            "Avoid `agyctl switch`, `agyctl login`, and `agyctl reset` in headless scripts (they require interactive TTY/browser); use `agyctl use <alias>` or `agyctl exec --account <alias> -- <cmd>` instead.",
        ],
        preferred_agent_patterns: vec![
            "Check setup state offline first: `agyctl quickstart --json`.",
            "Pick a local account with remaining headroom for the target model group (`gemini` vs `3p`): `agyctl status --json`.",
            "Pin concurrent subagents without fighting over the OS keyring: `agyctl exec --account <alias> -- <command>` or `agyctl agy --account <alias> -- <args>`.",
            "Coordinate swarm workers across your own machines on `agyctl-central`: `agyctl lease acquire --group <gemini|3p> --lane <id> --json`.",
        ],
        safety_invariants: vec![
            "Zero direct calls to Google Antigravity APIs or Google OAuth endpoints: unmodified `agy` handles all auth, refreshes, and quota queries.",
            "Zero TLS interception / MITM proxy: per-account isolation uses isolated `$HOME` directories (`~/.agyctl/exec-homes/<alias>`).",
            "Zero Google OAuth credentials stored on `agyctl-central`; zero cross-user account sharing.",
            "Recovery never auto-selects usage-based (GCP PAYG / Gemini API key) accounts.",
            "Overage billing (`useG1Credits: true`) is disabled unless `--allow-overage` is passed.",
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
            "Multi-account manager and dual-group quota router for unmodified Google Antigravity (`agy`)."
        )
    );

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
            "  {} Coordination server: connected to {} as {} (metadata-only)",
            ansi::green("✔"),
            state.central_server_url.as_deref().unwrap_or("unknown"),
            state.central_user.as_deref().unwrap_or("unknown")
        );
    } else {
        println!("  {} Coordination server: local-only mode", ansi::dim("·"));
    }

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
            "Run `agyctl quickstart <topic>` for details (migrate|add|usage|launch|server|agents) or `agyctl quickstart --json`."
        )
    );
}
