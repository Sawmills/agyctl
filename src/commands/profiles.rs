//! Profile lifecycle & daily ergonomics commands:
//! `login`, `save`, `use`, `switch`, `whoami`, `list`, `label`, `rename`, `remove`, `credits`, `completions`.

use std::io::IsTerminal;
use std::process::Command;

use anyhow::{Context, Result, bail};
use chrono::Utc;
use clap::CommandFactory;
use clap_complete::{Shell, generate};
use comfy_table::{Cell, Table, presets::UTF8_FULL};

use crate::alias_suggest::format_unknown_alias;
use crate::auth::identity::AccountIdentity;
use crate::auth::keyring::{KeyringBackend, SystemKeyring};
use crate::commands::load_all_candidates;
use crate::config::AppPaths;
use crate::isolated_home::provision_login_home;
use crate::quota::fetch::{fetch_active_via_agy_cli, fetch_profile_via_isolated_agy};
use crate::quota::status_json::{SCHEMA_VERSION, WhoamiDocument};
use crate::quota::{QuotaDemand, SelectionPolicy, select_best_account};
use crate::store::{ActiveSource, PlanTier, ProfileStore, SaveOptions, infer_alias_from_email};

/// Capture the currently active OS keyring / SSH file session into `~/.agyctl/profiles/`.
/// Never calls Google OAuth APIs directly; plan tier is read via unmodified `agy usage --json`.
pub async fn run_save(
    paths: &AppPaths,
    alias: Option<&str>,
    label: Option<String>,
    allow_adopt: bool,
) -> Result<()> {
    let keyring = SystemKeyring::new(&paths.gemini_dir);
    let envelope = keyring.read_active().context(
        "could not read active Antigravity login from keyring; sign in with `agy` first",
    )?;

    let email =
        (!envelope.id_token_email.trim().is_empty()).then(|| envelope.id_token_email.clone());
    let domain = email
        .as_deref()
        .and_then(|e| e.split('@').nth(1))
        .map(str::to_string);
    let identity = AccountIdentity::new(
        None,
        email.clone(),
        domain,
        envelope.parsed_auth_method(),
        None,
        None,
    );

    let store = ProfileStore::new(paths.clone());
    let existing_profiles = store.list().unwrap_or_default();
    let target_alias = alias
        .map(str::to_string)
        .or_else(|| {
            email
                .as_deref()
                .and_then(|e| infer_alias_from_email(e, &identity, &existing_profiles))
        })
        .context(
            "could not infer alias from email; pass an explicit alias: `agyctl save <alias>`",
        )?;

    let live_snap = fetch_active_via_agy_cli().ok();
    let tier = live_snap
        .as_ref()
        .map(|s| s.plan_tier.clone())
        .unwrap_or(PlanTier::Unknown);

    let saved = store.save_profile(
        &target_alias,
        label,
        identity,
        tier,
        envelope,
        SaveOptions {
            allow_adopt,
            redirect_existing: false,
        },
    )?;

    store.set_active_pointer(&saved.alias, ActiveSource::Local, "save")?;
    println!("Saved local profile `{}` ({})", saved.alias, saved.identity);

    // Best-effort sync to `agyctl-central` if connected (includes client-encrypted E2EE blob if local sync key is configured).
    #[cfg(feature = "central")]
    if let Ok(Some(conn)) = crate::central::client::ServerConnection::load(paths) {
        let client = crate::central::client::CentralClient::from_connection(&conn);
        let snap = live_snap.unwrap_or_default();
        let sync_key = crate::central::e2ee::E2eeSyncKey::load(paths)
            .ok()
            .flatten();
        let (blob, key_id) = match sync_key {
            Some(ref key) => match key.seal_profile(&conn.user, &saved) {
                Ok(b) => (Some(b), Some(key.key_id())),
                Err(_) => (None, None),
            },
            None => (None, None),
        };
        if let Ok(summary) = client
            .sync_account_with_e2ee(
                &saved.alias,
                saved.label.clone(),
                saved.identity.clone(),
                saved.plan_tier.clone(),
                snap,
                allow_adopt,
                blob,
                key_id.clone(),
            )
            .await
        {
            if saved.plan_tier == PlanTier::Unknown && summary.plan_tier != PlanTier::Unknown {
                let _ = store.set_plan_tier(&saved.alias, summary.plan_tier.clone());
            }
            let alias_note = if summary.alias != saved.alias {
                format!(" [merged into existing server alias `{}`]", summary.alias)
            } else {
                String::new()
            };
            if let Some(kid) = key_id {
                println!(
                    "Synced metadata + E2EE profile for `{}` -> {} (key `{kid}`, server cannot decrypt){alias_note}",
                    saved.alias, conn.server_url
                );
            } else {
                println!(
                    "Synced quota metadata for `{}` -> {} (credentials stayed local){alias_note}",
                    saved.alias, conn.server_url
                );
            }
        }
    }

    Ok(())
}

/// Sign in via an isolated login home (`~/.agyctl/login-homes/<alias>`) using unmodified `agy`
/// and `AGY_CLI_FORCE_FILE_TOKEN_STORAGE=1` file-based token storage (never clobbering the user's
/// live OS keyring, even when macOS Keychain is unlocked).
/// Saves the profile locally and optionally syncs metadata (zero tokens!) to `agyctl-central`.
pub async fn run_login(
    paths: &AppPaths,
    alias: &str,
    label: Option<String>,
    allow_adopt: bool,
    local_only: bool,
) -> Result<()> {
    let login_home = provision_login_home(paths, alias)?;

    println!("Launching unmodified `agy` in isolated login home for `{alias}`...");
    println!(
        "(Using {} — your live OS keyring will not be touched. Sign in, then exit `agy` to finish saving.)",
        login_home.home_dir.display()
    );

    let mut cmd = Command::new("agy");
    login_home.apply_env(&mut cmd);
    let status = cmd.status().context("failed to spawn `agy` for login")?;

    let isolated_keyring = SystemKeyring::file_only(login_home.token_file.clone());
    let envelope = match isolated_keyring.read_active() {
        Ok(env) => env,
        Err(_) if !status.success() => {
            bail!(
                "`agy` login exited with status {}",
                status.code().unwrap_or(1)
            );
        }
        Err(err) => {
            return Err(err).context(
                "could not locate `antigravity-oauth-token` or `antigravity-oauth-token-unified` in isolated login home; complete sign-in inside `agy` and try again",
            );
        }
    };

    let email =
        (!envelope.id_token_email.trim().is_empty()).then(|| envelope.id_token_email.clone());
    let domain = email
        .as_deref()
        .and_then(|e| e.split('@').nth(1))
        .map(str::to_string);
    let identity = AccountIdentity::new(
        None,
        email,
        domain,
        envelope.parsed_auth_method(),
        None,
        None,
    );

    let live_snap = fetch_profile_via_isolated_agy(paths, alias, &envelope, false).ok();
    let tier = live_snap
        .as_ref()
        .map(|s| s.plan_tier.clone())
        .unwrap_or(PlanTier::Unknown);

    let store = ProfileStore::new(paths.clone());
    let saved = store.save_profile(
        alias,
        label,
        identity,
        tier,
        envelope,
        SaveOptions {
            allow_adopt,
            redirect_existing: true,
        },
    )?;
    println!("Saved local profile `{}` ({})", saved.alias, saved.identity);

    #[cfg(feature = "central")]
    if !local_only && let Ok(Some(conn)) = crate::central::client::ServerConnection::load(paths) {
        let client = crate::central::client::CentralClient::from_connection(&conn);
        let snap = live_snap.unwrap_or_default();
        let sync_key = crate::central::e2ee::E2eeSyncKey::load(paths)
            .ok()
            .flatten();
        let (blob, key_id) = match sync_key {
            Some(ref key) => match key.seal_profile(&conn.user, &saved) {
                Ok(b) => (Some(b), Some(key.key_id())),
                Err(_) => (None, None),
            },
            None => (None, None),
        };
        if let Ok(summary) = client
            .sync_account_with_e2ee(
                &saved.alias,
                saved.label.clone(),
                saved.identity.clone(),
                saved.plan_tier.clone(),
                snap,
                allow_adopt,
                blob,
                key_id.clone(),
            )
            .await
        {
            if saved.plan_tier == PlanTier::Unknown && summary.plan_tier != PlanTier::Unknown {
                let _ = store.set_plan_tier(&saved.alias, summary.plan_tier.clone());
            }
            let alias_note = if summary.alias != saved.alias {
                format!(" [merged into existing server alias `{}`]", summary.alias)
            } else {
                String::new()
            };
            if let Some(kid) = key_id {
                println!(
                    "Synced metadata + E2EE profile for `{}` -> {} (key `{kid}`, server cannot decrypt){alias_note}",
                    saved.alias, conn.server_url
                );
            } else {
                println!(
                    "Synced metadata for `{}` -> {} (credentials stay local){alias_note}",
                    saved.alias, conn.server_url
                );
            }
        }
    }

    #[cfg(not(feature = "central"))]
    let _ = local_only;

    Ok(())
}

/// Offline swap of the active OS keyring slot (`service="gemini"`, `account="antigravity"`),
/// or print switch history (`--history`). Zero network calls when an alias is given.
pub async fn run_use(
    paths: &AppPaths,
    alias: Option<&str>,
    history: Option<usize>,
    json: bool,
    allow_billing: bool,
    allow_overage: bool,
) -> Result<()> {
    let store = ProfileStore::new(paths.clone());

    if let Some(limit) = history {
        let entries = store.read_history(limit)?;
        if json {
            println!("{}", serde_json::to_string_pretty(&entries)?);
        } else if entries.is_empty() {
            println!("No account switches recorded yet.");
        } else {
            for e in entries {
                println!(
                    "{}  {} -> {}  [{:?}]  ({})",
                    e.timestamp.format("%Y-%m-%d %H:%M:%S"),
                    e.from_alias.as_deref().unwrap_or("-"),
                    e.to_alias,
                    e.source,
                    e.reason
                );
            }
        }
        return Ok(());
    }

    let keyring = SystemKeyring::new(&paths.gemini_dir);
    let target_alias = if let Some(a) = alias {
        a.to_string()
    } else {
        let candidates: Vec<_> = load_all_candidates(paths, true)
            .await?
            .into_iter()
            .filter(|c| c.source == ActiveSource::Local)
            .collect();
        let outcome = select_best_account(
            &candidates,
            &SelectionPolicy {
                demand: QuotaDemand::GeminiOnly,
                allow_billing,
                allow_overage,
                allow_resets: false,
                exclude_aliases: Vec::new(),
            },
        )?;
        println!("Auto-selected `{}` ({})", outcome.alias, outcome.reason);
        outcome.alias
    };

    if store.get(&target_alias).is_ok() {
        let prof = store.switch_active_offline(&target_alias, &keyring, "use")?;
        println!(
            "Switched active Antigravity account to `{}` ({}) [offline keyring swap]",
            prof.alias, prof.identity
        );
        return Ok(());
    }

    let known: Vec<String> = store.list()?.into_iter().map(|p| p.alias).collect();
    bail!(
        "{}\nNote: `agyctl use` only switches local profiles. Pull an E2EE synced profile with `agyctl pull {target_alias}` or sign in locally with `agyctl login {target_alias}`.",
        format_unknown_alias(&target_alias, &known)
    );
}

/// Interactive fuzzy picker across local accounts.
pub async fn run_switch(paths: &AppPaths) -> Result<()> {
    if !std::io::stdin().is_terminal() {
        bail!("`agyctl switch` requires an interactive terminal (use `agyctl use <alias>`)");
    }
    let candidates: Vec<_> = load_all_candidates(paths, false)
        .await?
        .into_iter()
        .filter(|c| c.source == ActiveSource::Local)
        .collect();
    if candidates.is_empty() {
        bail!("no local accounts available; run `agyctl login <alias>` or `agyctl save`");
    }
    let items: Vec<String> = candidates
        .iter()
        .map(|c| {
            format!(
                "{:<18} {:<10} {}",
                c.alias,
                c.plan_tier.display_name(),
                c.email.as_deref().unwrap_or("-")
            )
        })
        .collect();

    let selection = dialoguer::FuzzySelect::new()
        .with_prompt("Select Antigravity account")
        .items(&items)
        .default(0)
        .interact()?;

    let chosen = &candidates[selection].alias;
    run_use(paths, Some(chosen), None, false, false, false).await
}

/// Show current active account, source, and token lifetime.
pub fn run_whoami(paths: &AppPaths, json: bool) -> Result<()> {
    let store = ProfileStore::new(paths.clone());
    let keyring = SystemKeyring::new(&paths.gemini_dir);
    let ptr = store.read_active_pointer().ok().flatten();
    let live = keyring.read_active().ok();

    let alias = live
        .as_ref()
        .and_then(|env| store.find_owner_for_envelope(env).ok().flatten())
        .or_else(|| ptr.as_ref().map(|p| p.alias.clone()));
    let email = live
        .as_ref()
        .map(|e| e.id_token_email.clone())
        .filter(|s| !s.is_empty());
    let auth_method = live.as_ref().map(|e| e.parsed_auth_method());
    let remaining_mins = live
        .as_ref()
        .and_then(|e| e.token.remaining_seconds(Utc::now()))
        .map(|s| s / 60);

    let doc = WhoamiDocument {
        schema_version: SCHEMA_VERSION,
        alias: alias.clone(),
        email: email.clone(),
        auth_method: auth_method.clone(),
        source: ptr.as_ref().map(|p| p.source),
        token_remaining_minutes: remaining_mins,
        keyring_backend: keyring.backend_label().to_string(),
    };

    if json {
        println!("{}", serde_json::to_string_pretty(&doc)?);
        return Ok(());
    }

    let who = alias
        .or(email)
        .unwrap_or_else(|| "<not signed in>".to_string());
    let mode = match doc.source {
        Some(ActiveSource::Server) => "synced",
        Some(ActiveSource::Local) => "local",
        None => "unmanaged",
    };
    let expiry_note = match remaining_mins {
        Some(m) if m > 0 => format!("token expires in {m} min"),
        Some(_) => "token expired".to_string(),
        None => "expiry unknown".to_string(),
    };
    println!(
        "{who} [{mode}] ({}, {expiry_note})",
        auth_method.map(|m| m.display_name()).unwrap_or("unknown")
    );
    Ok(())
}

/// List all local and synced remote-metadata accounts.
pub async fn run_list(paths: &AppPaths, json: bool) -> Result<()> {
    let candidates = load_all_candidates(paths, false).await?;
    if json {
        let rows: Vec<serde_json::Value> = candidates
            .iter()
            .map(|c| {
                serde_json::json!({
                    "alias": c.alias,
                    "label": c.label,
                    "email": c.email,
                    "plan_tier": c.plan_tier,
                    "auth_method": c.auth_method,
                    "source": c.source,
                    "reported_by_machine": c.reported_by_machine,
                })
            })
            .collect();
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "schema_version": SCHEMA_VERSION,
                "accounts": rows,
            }))?
        );
        return Ok(());
    }

    if candidates.is_empty() {
        println!("No accounts configured.");
        return Ok(());
    }
    let mut table = Table::new();
    table
        .load_preset(UTF8_FULL)
        .set_header(vec!["Alias", "Email", "Plan", "Auth", "Label", "Source"]);
    for c in candidates {
        let src_label = match c.source {
            ActiveSource::Local => "local".to_string(),
            ActiveSource::Server => match &c.reported_by_machine {
                Some(m) => format!("remote ({m})"),
                None => "remote".to_string(),
            },
        };
        table.add_row(vec![
            Cell::new(c.alias),
            Cell::new(c.email.unwrap_or_else(|| "-".to_string())),
            Cell::new(c.plan_tier.display_name()),
            Cell::new(c.auth_method.display_name()),
            Cell::new(c.label.unwrap_or_else(|| "-".to_string())),
            Cell::new(src_label),
        ]);
    }
    println!("{table}");
    Ok(())
}

pub async fn run_label(paths: &AppPaths, alias: &str, text: Option<String>) -> Result<()> {
    let store = ProfileStore::new(paths.clone());
    let mut updated = false;
    if store.get(alias).is_ok() {
        store.set_label(alias, text.clone())?;
        println!("Updated label on local profile `{alias}`.");
        updated = true;
    }
    #[cfg(feature = "central")]
    if let Ok(Some(conn)) = crate::central::client::ServerConnection::load(paths) {
        let client = crate::central::client::CentralClient::from_connection(&conn);
        if client.label_account(alias, text).await.is_ok() {
            println!("Updated label on synced metadata `{alias}`.");
            updated = true;
        }
    }
    if !updated {
        bail!("account `{alias}` not found");
    }
    Ok(())
}

pub async fn run_rename(paths: &AppPaths, old: &str, new: &str) -> Result<()> {
    let store = ProfileStore::new(paths.clone());
    let mut updated = false;
    if store.get(old).is_ok() {
        store.rename(old, new)?;
        println!("Renamed local profile `{old}` -> `{new}`.");
        updated = true;
    }
    #[cfg(feature = "central")]
    if let Ok(Some(conn)) = crate::central::client::ServerConnection::load(paths) {
        let client = crate::central::client::CentralClient::from_connection(&conn);
        if client.rename_account(old, new).await.is_ok() {
            println!("Renamed synced metadata `{old}` -> `{new}`.");
            updated = true;
        }
    }
    if !updated {
        bail!("account `{old}` not found");
    }
    Ok(())
}

pub async fn run_remove(paths: &AppPaths, alias: &str) -> Result<()> {
    let store = ProfileStore::new(paths.clone());
    let mut removed = false;
    if store.get(alias).is_ok() {
        store.remove(alias)?;
        println!("Removed local profile `{alias}`.");
        removed = true;
    }
    #[cfg(feature = "central")]
    if let Ok(Some(conn)) = crate::central::client::ServerConnection::load(paths) {
        let client = crate::central::client::CentralClient::from_connection(&conn);
        if client.delete_account(alias).await.is_ok() {
            println!(
                "Removed synced metadata `{alias}` from {}.",
                conn.server_url
            );
            removed = true;
        }
    }
    if !removed {
        bail!("account `{alias}` not found");
    }
    Ok(())
}

/// Show AI credit balances and overage guard status across all accounts.
pub async fn run_credits(paths: &AppPaths, json: bool) -> Result<()> {
    let candidates = load_all_candidates(paths, true).await?;
    let g1_setting = std::fs::read_to_string(paths.agy_cli_settings_file())
        .ok()
        .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok())
        .and_then(|v| v.get("useG1Credits").and_then(|b| b.as_bool()))
        .unwrap_or(false);

    if json {
        let rows: Vec<serde_json::Value> = candidates
            .iter()
            .map(|c| {
                serde_json::json!({
                    "alias": c.alias,
                    "plan_tier": c.plan_tier,
                    "remaining_credits": c.snapshot.remaining_credits,
                    "source": c.source,
                })
            })
            .collect();
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "schema_version": SCHEMA_VERSION,
                "settings_use_g1_credits": g1_setting,
                "accounts": rows,
            }))?
        );
        return Ok(());
    }

    println!(
        "Global settings.json useG1Credits: {} (agyctl agy forces false unless --allow-overage)",
        if g1_setting { "ON" } else { "OFF" }
    );
    let mut table = Table::new();
    table
        .load_preset(UTF8_FULL)
        .set_header(vec!["Account", "Plan", "AI Credits", "Source"]);
    for c in candidates {
        table.add_row(vec![
            Cell::new(c.alias),
            Cell::new(c.plan_tier.display_name()),
            Cell::new(
                c.snapshot
                    .remaining_credits
                    .map(|n| n.to_string())
                    .unwrap_or_else(|| "-".to_string()),
            ),
            Cell::new(format!("{:?}", c.source).to_ascii_lowercase()),
        ]);
    }
    println!("{table}");
    Ok(())
}

pub fn run_completions(shell: Shell) {
    let mut cmd = crate::cli::Cli::command();
    generate(shell, &mut cmd, "agyctl", &mut std::io::stdout());
}

pub fn run_complete_aliases(paths: &AppPaths) {
    let store = ProfileStore::new(paths.clone());
    if let Ok(list) = store.list() {
        for p in list {
            println!("{}", p.alias);
        }
    }
}
