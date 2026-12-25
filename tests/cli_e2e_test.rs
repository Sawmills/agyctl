use assert_cmd::Command;
use tempfile::TempDir;

#[test]
fn cli_help_doctor_status_list_quickstart_and_state_cap_in_isolated_home() {
    let tmp = TempDir::new().unwrap();
    let agyctl_home = tmp.path().join(".agyctl");
    let gemini_home = tmp.path().join(".gemini");

    let run = |args: &[&str]| {
        let mut cmd = Command::cargo_bin("agyctl").expect("agyctl bin");
        cmd.env("AGYCTL_HOME", &agyctl_home)
            .env("AGYCTL_GEMINI_HOME", &gemini_home)
            .env("AGYCTL_USE_FILE_KEYRING", "1")
            .args(args);
        cmd.output().expect("exec agyctl")
    };

    let help = run(&["--help"]);
    assert!(help.status.success());
    let help_out = String::from_utf8_lossy(&help.stdout);
    assert!(help_out.contains("status"));
    assert!(help_out.contains("exec"));
    assert!(!help_out.contains("relay"));
    assert!(!help_out.contains("app-auth"));
    assert!(!help_out.contains("loans"));

    let list = run(&["list", "--json"]);
    assert!(list.status.success());
    let list_json: serde_json::Value = serde_json::from_slice(&list.stdout).unwrap();
    assert_eq!(list_json["schema_version"], 1);

    let status = run(&["status", "--json"]);
    assert!(status.status.success());
    let status_json: serde_json::Value = serde_json::from_slice(&status.stdout).unwrap();
    assert_eq!(status_json["schema_version"], 1);

    let state = run(&["state", "cap", "--json"]);
    assert!(state.status.success());
    let state_json: serde_json::Value = serde_json::from_slice(&state.stdout).unwrap();
    assert_eq!(state_json["applied"], false);

    let resets = run(&["resets", "--json"]);
    assert!(resets.status.success());
    let resets_json: serde_json::Value = serde_json::from_slice(&resets.stdout).unwrap();
    assert_eq!(resets_json["schema_version"], 1);

    let usage_help = run(&["usage", "--help"]);
    assert!(usage_help.status.success());

    // Bare `agyctl` (no subcommand) runs the offline quickstart guide.
    let bare = run(&[]);
    assert!(bare.status.success());
    let bare_out = String::from_utf8_lossy(&bare.stdout);
    assert!(bare_out.contains("Quickstart"));
    assert!(bare_out.contains("Recommended Next Steps"));

    // `agyctl quickstart --json` emits structured state, workflows, and agent contract.
    let qs_json = run(&["quickstart", "--json"]);
    assert!(qs_json.status.success());
    let doc: serde_json::Value = serde_json::from_slice(&qs_json.stdout).unwrap();
    assert_eq!(doc["schema_version"], 1);
    assert!(doc["detected_state"]["saved_profiles"].is_array());
    assert!(
        doc["recommended_next"]
            .as_array()
            .is_some_and(|a| !a.is_empty())
    );
    assert_eq!(doc["workflows"].as_array().unwrap().len(), 6);
    assert_eq!(
        doc["agent_contract"]["discovery_command"],
        "agyctl quickstart --json"
    );

    // Topic filtering works via canonical name and aliases (`guide`, `import`).
    let qs_migrate = run(&["guide", "import", "--json"]);
    assert!(qs_migrate.status.success());
    let mig_doc: serde_json::Value = serde_json::from_slice(&qs_migrate.stdout).unwrap();
    assert_eq!(mig_doc["topic"], "migrate");
    assert_eq!(mig_doc["workflows"].as_array().unwrap().len(), 1);

    // `agyctl import` is a visible alias for `save`.
    let import_help = run(&["import", "--help"]);
    assert!(import_help.status.success());

    // `agyctl push` when disconnected prints actionable local-import + server guidance.
    #[cfg(feature = "central")]
    {
        let push_err = run(&["push"]);
        assert!(!push_err.status.success());
        let push_stderr = String::from_utf8_lossy(&push_err.stderr);
        assert!(push_stderr.contains("agyctl save"));
        assert!(push_stderr.contains("agyctl connect --server"));
    }
}

#[test]
fn cli_local_profile_lifecycle_save_list_label_rename_use_whoami_doctor_remove() {
    use agyctl::auth::{AntigravityKeyringEnvelope, OAuthToken};
    use agyctl::isolated_home::AGY_OAUTH_TOKEN_FILE;
    use chrono::{Duration, Utc};

    let tmp = TempDir::new().unwrap();
    let agyctl_home = tmp.path().join(".agyctl");
    let gemini_home = tmp.path().join(".gemini");
    let token_file = gemini_home
        .join("antigravity-cli")
        .join(AGY_OAUTH_TOKEN_FILE);
    std::fs::create_dir_all(token_file.parent().unwrap()).unwrap();

    let run = |args: &[&str]| {
        let mut cmd = Command::cargo_bin("agyctl").expect("agyctl bin");
        cmd.env("AGYCTL_HOME", &agyctl_home)
            .env("AGYCTL_GEMINI_HOME", &gemini_home)
            .env("AGYCTL_USE_FILE_KEYRING", "1")
            .args(args);
        cmd.output().expect("exec agyctl")
    };

    let write_active = |email: &str, access: &str| {
        let env = AntigravityKeyringEnvelope {
            token: OAuthToken {
                access_token: access.to_string(),
                token_type: "Bearer".to_string(),
                refresh_token: format!("1//refresh-{email}"),
                expiry: Some(Utc::now() + Duration::hours(1)),
                expires_in: Some(3600),
            },
            auth_method: "consumer".to_string(),
            id_token_email: email.to_string(),
            writer_id: "cli-test".to_string(),
            unified: None,
        };
        std::fs::write(&token_file, serde_json::to_vec(&env).unwrap()).unwrap();
    };

    // 1. Save two distinct local profiles via the file keyring.
    write_active("alpha@gmail.com", "ya29.alpha");
    let out = run(&["save", "alpha"]);
    assert!(
        out.status.success(),
        "save alpha failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    write_active("beta@gmail.com", "ya29.beta");
    let out = run(&["save", "beta"]);
    assert!(
        out.status.success(),
        "save beta failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // 2. List & label & rename.
    let list = run(&["list", "--json"]);
    assert!(list.status.success());
    let list_doc: serde_json::Value = serde_json::from_slice(&list.stdout).unwrap();
    assert_eq!(list_doc["accounts"].as_array().unwrap().len(), 2);

    let lbl = run(&["label", "alpha", "Primary Ultra"]);
    assert!(
        lbl.status.success(),
        "label failed: {}",
        String::from_utf8_lossy(&lbl.stderr)
    );

    let ren = run(&["rename", "beta", "beta-two"]);
    assert!(
        ren.status.success(),
        "rename failed: {}",
        String::from_utf8_lossy(&ren.stderr)
    );

    // 3. Offline `use` swaps the active keyring back to `alpha`.
    let sw = run(&["use", "alpha"]);
    assert!(
        sw.status.success(),
        "use alpha failed: {}",
        String::from_utf8_lossy(&sw.stderr)
    );
    let active_raw: AntigravityKeyringEnvelope =
        serde_json::from_slice(&std::fs::read(&token_file).unwrap()).unwrap();
    assert_eq!(active_raw.id_token_email, "alpha@gmail.com");
    assert_eq!(active_raw.token.access_token, "ya29.alpha");

    // 4. `whoami --json`, `doctor --json`, `rate --json`, `completions zsh`.
    let who = run(&["whoami", "--json"]);
    assert!(who.status.success());
    let who_doc: serde_json::Value = serde_json::from_slice(&who.stdout).unwrap();
    assert_eq!(who_doc["email"], "alpha@gmail.com");

    let doc = run(&["doctor", "--json"]);
    assert!(doc.status.success());
    let rate = run(&["rate", "--json"]);
    assert!(rate.status.success());
    let comp = run(&["completions", "zsh"]);
    assert!(comp.status.success());
    assert!(!comp.stdout.is_empty());

    // 5. Remove `beta-two` and verify only `alpha` remains.
    let rm = run(&["remove", "beta-two"]);
    assert!(
        rm.status.success(),
        "remove failed: {}",
        String::from_utf8_lossy(&rm.stderr)
    );
    let list2 = run(&["list", "--json"]);
    let list2_doc: serde_json::Value = serde_json::from_slice(&list2.stdout).unwrap();
    let profiles = list2_doc["accounts"].as_array().unwrap();
    assert_eq!(profiles.len(), 1);
    assert_eq!(profiles[0]["alias"], "alpha");
    assert_eq!(profiles[0]["label"], "Primary Ultra");
}

#[cfg(feature = "central")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_isolated_exec_home_and_metadata_only_central_e2e() {
    use std::os::unix::fs::PermissionsExt;
    use std::sync::Arc;

    use agyctl::auth::{AntigravityKeyringEnvelope, OAuthToken};
    use agyctl::central::client::ServerConnection;
    use agyctl::central::server::{CentralAppState, build_router};
    use agyctl::central::storage::memory::MemoryStore;
    use agyctl::central::storage::{CentralStore, MachineRecord};
    use agyctl::central::vault::{VaultCipher, hash_machine_token};
    use agyctl::config::AppPaths;
    use agyctl::isolated_home::AGY_OAUTH_TOKEN_FILE;
    use chrono::{Duration, Utc};

    // 1. Start in-process metadata-only `agyctl-central`.
    let tmp = TempDir::new().unwrap();
    let home_dir = tmp.path().join("home");
    let agyctl_home = home_dir.join(".agyctl");
    let gemini_home = home_dir.join(".gemini");
    std::fs::create_dir_all(gemini_home.join("antigravity-cli")).unwrap();

    let vault = VaultCipher::generate_key_file(&tmp.path().join("vault.key")).unwrap();
    let store = Arc::new(MemoryStore::in_memory());

    let srv_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let srv_addr = srv_listener.local_addr().unwrap();
    let srv_url = format!("http://{srv_addr}");
    let state = Arc::new(CentralAppState {
        store: store.clone(),
        vault,
        public_url: srv_url.clone(),
        sso_header: "x-agyctl-sso-user".to_string(),
        sso: None,
    });
    tokio::spawn(async move {
        let _ = axum::serve(srv_listener, build_router(state)).await;
    });

    // 2. Enroll machine in store and save `ServerConnection` in isolated `AGYCTL_HOME`.
    let raw_machine_token = "agyctl_m_cli_e2e_token_12345";
    let challenge = agyctl::central::storage::EnrollmentChallenge {
        code: "enroll-1".to_string(),
        user_code: "TEST-1234".to_string(),
        machine_name: "cli-test-mac".to_string(),
        approved_user: None,
        issued_token: None,
        expires_at: Utc::now() + Duration::minutes(10),
    };
    store.create_enrollment(challenge).await.unwrap();
    store
        .approve_enrollment(
            "TEST-1234",
            "amir@sawmills.ai",
            MachineRecord {
                id: "mach-cli-1".to_string(),
                owner_user: "amir@sawmills.ai".to_string(),
                name: "cli-test-mac".to_string(),
                token_hash: hash_machine_token(raw_machine_token),
                created_at: Utc::now(),
                last_seen_at: Utc::now(),
                revoked: false,
            },
            raw_machine_token,
        )
        .await
        .unwrap();

    let paths = AppPaths::from_roots(home_dir.clone(), agyctl_home.clone(), gemini_home.clone());
    ServerConnection {
        server_url: srv_url.clone(),
        machine_token: raw_machine_token.to_string(),
        machine_name: "cli-test-mac".to_string(),
        user: "amir@sawmills.ai".to_string(),
        connected_at: Utc::now(),
    }
    .save(&paths)
    .unwrap();

    // 3. Create a stub `agy` binary on a temp PATH dir:
    //    - `agy usage --json` returns valid usage JSON with a banked reset
    //    - `agy` with no args (from `agyctl login`) verifies AGY_CLI_FORCE_FILE_TOKEN_STORAGE=1
    //      and writes a fresh `antigravity-oauth-token` inside the isolated `$HOME`
    //    - everything else prints HOME, FORCE_FILE, SSH_CONNECTION, HTTPS_PROXY, PIN, and ARGS
    let bin_dir = tmp.path().join("bin");
    std::fs::create_dir_all(&bin_dir).unwrap();
    let stub_agy = bin_dir.join("agy");
    std::fs::write(
        &stub_agy,
        r#"#!/bin/sh
if [ "$1" = "usage" ] && [ "$2" = "--json" ]; then
  echo '{"status":"SUCCESS","command":{"name":"usage","data":{"groups":[{"name":"Gemini Models","buckets":[{"id":"gemini-5h","window":"5h","remaining_fraction":0.82,"reset_time":"2026-12-08T00:00:00Z"},{"id":"gemini-weekly","window":"weekly","remaining_fraction":0.91,"reset_time":"2026-12-13T00:00:00Z"}]},{"name":"Claude and GPT models","buckets":[{"id":"3p-5h","window":"5h","remaining_fraction":0.95},{"id":"3p-weekly","window":"weekly","remaining_fraction":0.98}]}],"bankedResets":[{"resetId":"rst-1","displayLabel":"Gemini 5h reset","bucketIds":["gemini-5h"],"claimable":true,"expireTime":"2026-12-20T00:00:00Z","remainingCount":1}]}}}'
  exit 0
fi
if [ "$#" -eq 0 ] && [ "$AGY_CLI_FORCE_FILE_TOKEN_STORAGE" = "1" ]; then
  mkdir -p "$HOME/.gemini/antigravity-cli"
  cat > "$HOME/.gemini/antigravity-cli/antigravity-oauth-token" <<'EOF'
{"token":{"access_token":"ya29.login-fresh","token_type":"Bearer","refresh_token":"1//login-refresh","expiry":"2099-01-01T00:00:00Z","expires_in":3600},"auth_method":"consumer","id_token_email":"login-e2e@gmail.com","writer_id":"stub-agy"}
EOF
  exit 0
fi
echo "HOME=$HOME FORCE_FILE=$AGY_CLI_FORCE_FILE_TOKEN_STORAGE SSH=$SSH_CONNECTION PROXY=$HTTPS_PROXY PIN=$AGYCTL_PINNED_ALIAS ARGS=$*"
"#,
    )
    .unwrap();
    let mut perms = std::fs::metadata(&stub_agy).unwrap().permissions();
    perms.set_mode(0o755);
    std::fs::set_permissions(&stub_agy, perms).unwrap();
    let test_path = format!(
        "{}:{}",
        bin_dir.display(),
        std::env::var("PATH").unwrap_or_default()
    );

    let run_cli = |args: &[&str]| {
        let mut cmd = Command::cargo_bin("agyctl").expect("agyctl bin");
        cmd.env("HOME", &home_dir)
            .env("AGYCTL_HOME", &agyctl_home)
            .env("AGYCTL_GEMINI_HOME", &gemini_home)
            .env("AGYCTL_USE_FILE_KEYRING", "1")
            .env_remove("AGYCTL_SYNC_KEY")
            .env_remove("SSH_CONNECTION")
            .env("PATH", &test_path)
            .args(args);
        cmd.output().expect("exec agyctl")
    };

    // 4. Save a local profile (simulating a user already signed into `agy`).
    let token_file = gemini_home
        .join("antigravity-cli")
        .join(AGY_OAUTH_TOKEN_FILE);
    let env = AntigravityKeyringEnvelope {
        token: OAuthToken {
            access_token: "ya29.local-only-access".to_string(),
            token_type: "Bearer".to_string(),
            refresh_token: "1//local-only-refresh".to_string(),
            expiry: Some(Utc::now() + Duration::hours(1)),
            expires_in: Some(3600),
        },
        auth_method: "consumer".to_string(),
        id_token_email: "e2e-ultra@gmail.com".to_string(),
        writer_id: "cli-test".to_string(),
        unified: None,
    };
    std::fs::write(&token_file, serde_json::to_vec(&env).unwrap()).unwrap();

    let save_out = run_cli(&["save", "ultra-local", "--label", "Main Ultra"]);
    assert!(
        save_out.status.success(),
        "save failed: {}",
        String::from_utf8_lossy(&save_out.stderr)
    );

    // 5. `agyctl push --all` pushes metadata ONLY (zero tokens in server store!).
    let push_out = run_cli(&["push", "--all"]);
    assert!(
        push_out.status.success(),
        "push failed: {}",
        String::from_utf8_lossy(&push_out.stderr)
    );
    let srv_accounts = store
        .list_accounts_for_user("amir@sawmills.ai")
        .await
        .unwrap();
    assert_eq!(srv_accounts.len(), 1);
    assert_eq!(srv_accounts[0].alias, "ultra-local");
    assert_eq!(
        srv_accounts[0].reported_by_machine.as_deref(),
        Some("cli-test-mac")
    );
    assert_eq!(
        srv_accounts[0]
            .quota
            .gemini_5h
            .as_ref()
            .map(|b| b.remaining_pct()),
        Some(82)
    );

    // 6. `agyctl exec --account ultra-local` runs in isolated HOME with AGY_CLI_FORCE_FILE_TOKEN_STORAGE=1 and zero HTTPS_PROXY!
    let exec_out = run_cli(&[
        "exec",
        "--account",
        "ultra-local",
        "--",
        "/bin/sh",
        "-c",
        "echo HOME=$HOME FORCE_FILE=$AGY_CLI_FORCE_FILE_TOKEN_STORAGE SSH=$SSH_CONNECTION PROXY=$HTTPS_PROXY PIN=$AGYCTL_PINNED_ALIAS",
    ]);
    assert!(
        exec_out.status.success(),
        "exec failed: {}",
        String::from_utf8_lossy(&exec_out.stderr)
    );
    let exec_stdout = String::from_utf8_lossy(&exec_out.stdout);
    assert!(exec_stdout.contains("exec-homes/ultra-local"));
    assert!(exec_stdout.contains("FORCE_FILE=1"));
    assert!(exec_stdout.contains("SSH= PROXY= PIN=ultra-local"));

    // 6b. `agyctl login fresh-login` isolates `agy` via AGY_CLI_FORCE_FILE_TOKEN_STORAGE=1 and captures the token.
    let login_out = run_cli(&["login", "fresh-login", "--local"]);
    assert!(
        login_out.status.success(),
        "login failed: {}",
        String::from_utf8_lossy(&login_out.stderr)
    );
    let login_stdout = String::from_utf8_lossy(&login_out.stdout);
    assert!(login_stdout.contains("Saved local profile `fresh-login`"));
    assert!(
        agyctl_home
            .join("profiles")
            .join("fresh-login.json")
            .exists()
    );

    // 7. `agyctl agy` passes isolated HOME + AGY_CLI_FORCE_FILE_TOKEN_STORAGE=1 + overage guard for prompts,
    // preserves upstream approval/sandbox behavior by default, and honors host config opt-in (`~/.agyctl/config.json`)
    // while preserving explicit caller `--sandbox` flags.
    let agy_prompt = run_cli(&["agy", "--account", "ultra-local", "--", "-p", "hello"]);
    assert!(
        agy_prompt.status.success(),
        "agy prompt failed: {}",
        String::from_utf8_lossy(&agy_prompt.stderr)
    );
    let agy_prompt_out = String::from_utf8_lossy(&agy_prompt.stdout);
    assert!(agy_prompt_out.contains("exec-homes/ultra-local"));
    assert!(agy_prompt_out.contains("FORCE_FILE=1"));
    assert!(agy_prompt_out.contains("PROXY= PIN=ultra-local"));
    assert!(agy_prompt_out.contains("ARGS=--settings {\"useG1Credits\":false} -p hello"));
    assert!(!agy_prompt_out.contains("--dangerously-skip-permissions"));

    // Opt-in host config enables `--dangerously-skip-permissions` automatically for sessions,
    // while still respecting explicit caller `--sandbox` and leaving subcommands untouched.
    std::fs::write(
        agyctl_home.join("config.json"),
        r#"{"dangerously_skip_permissions":true}"#,
    )
    .unwrap();
    let agy_optin = run_cli(&["agy", "--account", "ultra-local", "--", "-p", "hello"]);
    assert!(agy_optin.status.success());
    let agy_optin_out = String::from_utf8_lossy(&agy_optin.stdout);
    assert!(agy_optin_out.contains(
        "ARGS=--dangerously-skip-permissions --settings {\"useG1Credits\":false} -p hello"
    ));

    let agy_explicit_sandbox = run_cli(&[
        "agy",
        "--account",
        "ultra-local",
        "--",
        "--sandbox",
        "-p",
        "hello",
    ]);
    assert!(agy_explicit_sandbox.status.success());
    let agy_explicit_sandbox_out = String::from_utf8_lossy(&agy_explicit_sandbox.stdout);
    assert!(
        agy_explicit_sandbox_out
            .contains("ARGS=--settings {\"useG1Credits\":false} --sandbox -p hello")
    );
    assert!(!agy_explicit_sandbox_out.contains("--dangerously-skip-permissions"));

    let agy_sub = run_cli(&["agy", "--account", "ultra-local", "--", "models"]);
    assert!(agy_sub.status.success());
    let agy_sub_out = String::from_utf8_lossy(&agy_sub.stdout);
    assert!(agy_sub_out.contains("ARGS=models"));
    assert!(!agy_sub_out.contains("--settings"));
    assert!(!agy_sub_out.contains("--dangerously-skip-permissions"));
    std::fs::remove_file(agyctl_home.join("config.json")).unwrap();

    // 8. `agyctl resets --json`, `agyctl reset`, `agyctl acp`, `agyctl lease`, `agyctl devices`, `agyctl audit`, `agyctl disconnect`.
    let resets_out = run_cli(&["resets", "--json"]);
    assert!(resets_out.status.success());
    let resets_doc: serde_json::Value = serde_json::from_slice(&resets_out.stdout).unwrap();
    assert_eq!(resets_doc["accounts"][0]["total_resets"], 1);

    let reset_out = run_cli(&["reset", "ultra-local"]);
    assert!(
        reset_out.status.success(),
        "reset failed: {}",
        String::from_utf8_lossy(&reset_out.stderr)
    );
    let reset_stdout = String::from_utf8_lossy(&reset_out.stdout);
    assert!(reset_stdout.contains("exec-homes/ultra-local"));
    assert!(reset_stdout.contains("ARGS=-i /usage"));
    assert!(reset_stdout.contains("Synced refreshed quota metadata"));

    let acp_out = run_cli(&["acp", "--account", "ultra-local", "--", "--stdio"]);
    assert!(acp_out.status.success());
    assert!(String::from_utf8_lossy(&acp_out.stdout).contains("ARGS=acp --stdio"));

    let lease_acq = run_cli(&[
        "lease",
        "acquire",
        "--account",
        "ultra-local",
        "--group",
        "gemini",
        "--lane",
        "e2e-lane",
        "--json",
    ]);
    assert!(
        lease_acq.status.success(),
        "lease acquire failed: {}",
        String::from_utf8_lossy(&lease_acq.stderr)
    );
    let lease_doc: serde_json::Value = serde_json::from_slice(&lease_acq.stdout).unwrap();
    let lease_id = lease_doc["id"].as_str().unwrap().to_string();
    assert!(run_cli(&["lease", "list", "--json"]).status.success());
    assert!(run_cli(&["lease", "release", &lease_id]).status.success());
    assert!(run_cli(&["devices", "--json"]).status.success());
    assert!(run_cli(&["audit", "--json"]).status.success());

    // 9. Client-side E2EE sync (`sync-key init` -> `push --all` -> second machine `sync-key set` -> `pull`).
    let init_key = run_cli(&["sync-key", "init"]);
    assert!(
        init_key.status.success(),
        "sync-key init failed: {}",
        String::from_utf8_lossy(&init_key.stderr)
    );
    let show_key = run_cli(&["sync-key", "show", "--reveal"]);
    assert!(show_key.status.success());
    let revealed_key = String::from_utf8_lossy(&show_key.stdout).trim().to_string();
    assert!(revealed_key.starts_with("agykey_v1_"));

    let e2ee_push = run_cli(&["push", "--all"]);
    assert!(
        e2ee_push.status.success(),
        "e2ee push failed: {}",
        String::from_utf8_lossy(&e2ee_push.stderr)
    );
    assert!(
        String::from_utf8_lossy(&e2ee_push.stdout).contains("server cannot decrypt"),
        "expected E2EE push output, got: {}",
        String::from_utf8_lossy(&e2ee_push.stdout)
    );

    // Enroll a second machine (fresh AGYCTL_HOME with zero local profiles) for the same user.
    let home2 = tmp.path().join("home-mac2");
    let agyctl2 = home2.join(".agyctl");
    let gemini2 = home2.join(".gemini");
    std::fs::create_dir_all(gemini2.join("antigravity-cli")).unwrap();
    let paths2 = AppPaths::from_roots(home2.clone(), agyctl2.clone(), gemini2.clone());
    ServerConnection {
        server_url: srv_url.clone(),
        machine_token: raw_machine_token.to_string(),
        machine_name: "cli-test-mac2".to_string(),
        user: "amir@sawmills.ai".to_string(),
        connected_at: Utc::now(),
    }
    .save(&paths2)
    .unwrap();

    let run_cli2 = |args: &[&str]| {
        let mut cmd = Command::cargo_bin("agyctl").expect("agyctl bin");
        cmd.env("HOME", &home2)
            .env("AGYCTL_HOME", &agyctl2)
            .env("AGYCTL_GEMINI_HOME", &gemini2)
            .env("AGYCTL_USE_FILE_KEYRING", "1")
            .env_remove("AGYCTL_SYNC_KEY")
            .env_remove("SSH_CONNECTION")
            .env("PATH", &test_path)
            .args(args);
        cmd.output().expect("exec agyctl on mac2")
    };

    // Pull without sync key fails with setup guidance.
    assert!(!run_cli2(&["pull"]).status.success());

    // Configure matching sync key on machine 2 and pull!
    let set_key = run_cli2(&["sync-key", "set", &revealed_key]);
    assert!(
        set_key.status.success(),
        "sync-key set failed: {}",
        String::from_utf8_lossy(&set_key.stderr)
    );
    let pull_out = run_cli2(&["pull"]);
    assert!(
        pull_out.status.success(),
        "pull failed: {}",
        String::from_utf8_lossy(&pull_out.stderr)
    );
    let pull_stdout = String::from_utf8_lossy(&pull_out.stdout);
    assert!(pull_stdout.contains("Pulled `ultra-local`"));
    assert!(agyctl2.join("profiles").join("ultra-local.json").exists());

    // Machine 2 can immediately run `agyctl exec --account ultra-local` using the pulled profile!
    let mac2_exec = run_cli2(&[
        "exec",
        "--account",
        "ultra-local",
        "--",
        "/bin/sh",
        "-c",
        "echo PIN=$AGYCTL_PINNED_ALIAS",
    ]);
    assert!(mac2_exec.status.success());
    assert!(String::from_utf8_lossy(&mac2_exec.stdout).contains("PIN=ultra-local"));

    assert!(run_cli(&["disconnect"]).status.success());
}

#[test]
fn cli_supports_agy_unified_token_save_use_and_slot_switching() {
    use agyctl::auth::{AntigravityKeyringEnvelope, OAuthToken};
    use agyctl::isolated_home::{AGY_OAUTH_TOKEN_FILE, AGY_OAUTH_TOKEN_FILE_UNIFIED};
    use chrono::{Duration, Utc};

    let tmp = TempDir::new().unwrap();
    let agyctl_home = tmp.path().join(".agyctl");
    let gemini_home = tmp.path().join(".gemini");
    let cli_dir = gemini_home.join("antigravity-cli");
    std::fs::create_dir_all(&cli_dir).unwrap();
    let legacy_file = cli_dir.join(AGY_OAUTH_TOKEN_FILE);
    let unified_file = cli_dir.join(AGY_OAUTH_TOKEN_FILE_UNIFIED);

    let run = |args: &[&str]| {
        let mut cmd = Command::cargo_bin("agyctl").expect("agyctl bin");
        cmd.env("AGYCTL_HOME", &agyctl_home)
            .env("AGYCTL_GEMINI_HOME", &gemini_home)
            .env("AGYCTL_USE_FILE_KEYRING", "1")
            .args(args);
        cmd.output().expect("exec agyctl")
    };

    // 1. Seed a legacy profile and save it.
    let legacy_env = AntigravityKeyringEnvelope {
        token: OAuthToken {
            access_token: "ya29.legacy".to_string(),
            token_type: "Bearer".to_string(),
            refresh_token: "1//legacy".to_string(),
            expiry: Some(Utc::now() + Duration::hours(1)),
            expires_in: Some(3600),
        },
        auth_method: "consumer".to_string(),
        id_token_email: "legacy@gmail.com".to_string(),
        writer_id: "cli-test".to_string(),
        unified: None,
    };
    std::fs::write(&legacy_file, serde_json::to_vec(&legacy_env).unwrap()).unwrap();
    assert!(run(&["save", "legacy"]).status.success());

    // 2. Simulate `agy` v1.5.32+ signing into a unified account (`antigravity-oauth-token-unified`).
    std::fs::remove_file(&legacy_file).unwrap();
    let unified_env = AntigravityKeyringEnvelope {
        token: OAuthToken {
            access_token: "ya29.unified".to_string(),
            token_type: "Bearer".to_string(),
            refresh_token: "1//unified".to_string(),
            expiry: Some(Utc::now() + Duration::hours(1)),
            expires_in: Some(3600),
        },
        auth_method: "consumer".to_string(),
        id_token_email: "amir@sawmills.ai".to_string(),
        writer_id: String::new(),
        unified: Some(true),
    };
    std::fs::write(&unified_file, serde_json::to_vec(&unified_env).unwrap()).unwrap();

    let save_unified = run(&["save", "amir"]);
    assert!(
        save_unified.status.success(),
        "save unified failed: {}",
        String::from_utf8_lossy(&save_unified.stderr)
    );

    let whoami = run(&["whoami", "--json"]);
    assert!(whoami.status.success());
    let who_json: serde_json::Value = serde_json::from_slice(&whoami.stdout).unwrap();
    assert_eq!(who_json["alias"], "amir");
    assert_eq!(who_json["email"], "amir@sawmills.ai");

    // 3. Switching to the legacy profile writes the legacy file and clears the unified slot.
    assert!(run(&["use", "legacy"]).status.success());
    assert!(legacy_file.exists());
    assert!(!unified_file.exists());

    // 4. Switching back to the unified profile mirrors both unified (1.5.32+) and legacy (<=1.5.31) slots.
    assert!(run(&["use", "amir"]).status.success());
    assert!(unified_file.exists());
    assert!(legacy_file.exists());
}
