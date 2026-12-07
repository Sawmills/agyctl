use assert_cmd::Command;
use tempfile::TempDir;

#[test]
fn cli_help_doctor_status_list_relay_and_state_cap_in_isolated_home() {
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
    assert!(help_out.contains("relay"));
    assert!(help_out.contains("app-auth"));

    let list = run(&["list", "--json"]);
    assert!(list.status.success());
    let list_json: serde_json::Value = serde_json::from_slice(&list.stdout).unwrap();
    assert_eq!(list_json["schema_version"], 1);

    let status = run(&["status", "--json"]);
    assert!(status.status.success());
    let status_json: serde_json::Value = serde_json::from_slice(&status.stdout).unwrap();
    assert_eq!(status_json["schema_version"], 1);

    let ca = run(&["relay", "ca-path"]);
    assert!(ca.status.success());
    let ca_path = String::from_utf8_lossy(&ca.stdout).trim().to_string();
    assert!(std::path::Path::new(&ca_path).exists());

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

    // `agyctl migrate` when disconnected prints actionable local-import + server-migration guidance.
    let mig_err = run(&["migrate"]);
    assert!(!mig_err.status.success());
    let mig_stderr = String::from_utf8_lossy(&mig_err.stderr);
    assert!(mig_stderr.contains("agyctl save"));
    assert!(mig_stderr.contains("agyctl connect --server"));
}

#[test]
fn cli_local_profile_lifecycle_save_list_label_rename_use_whoami_doctor_remove() {
    use agyctl::auth::{AntigravityKeyringEnvelope, OAuthToken};
    use chrono::{Duration, Utc};

    let tmp = TempDir::new().unwrap();
    let agyctl_home = tmp.path().join(".agyctl");
    let gemini_home = tmp.path().join(".gemini");
    let token_file = gemini_home.join("antigravity-cli").join("oauth_token.json");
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
            auth_method: "oauth-personal".to_string(),
            id_token_email: email.to_string(),
            writer_id: "cli-test".to_string(),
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
async fn cli_central_server_e2e_list_status_resets_reset_exec_agy_loans_and_leases() {
    use std::os::unix::fs::PermissionsExt;
    use std::sync::{Arc, Mutex};

    use agyctl::auth::oauth::OAuthClientConfig;
    use agyctl::central::client::ServerConnection;
    use agyctl::central::owner::RefreshOwner;
    use agyctl::central::server::{CentralAppState, build_router};
    use agyctl::central::storage::memory::MemoryStore;
    use agyctl::central::storage::{CentralStore, MachineRecord};
    use agyctl::central::vault::{VaultCipher, hash_machine_token};
    use agyctl::config::AppPaths;
    use axum::routing::{get, post};
    use axum::{Json, Router};
    use chrono::Utc;

    // 1. Mock Google OAuth + AICode quota/reset server.
    let claimed = Arc::new(Mutex::new(false));
    let claimed_for_summary = Arc::clone(&claimed);
    let claimed_for_claim = Arc::clone(&claimed);

    let mock_google = Router::new()
        .route(
            "/token",
            post(|| async {
                Json(serde_json::json!({
                    "access_token": "ya29.cli-e2e-access",
                    "refresh_token": "1//cli-e2e-refresh",
                    "expires_in": 3599,
                    "token_type": "Bearer"
                }))
            }),
        )
        .route(
            "/userinfo",
            get(|| async {
                Json(serde_json::json!({
                    "id": "sub-cli-e2e",
                    "email": "e2e-ultra@gmail.com",
                    "name": "E2E User"
                }))
            }),
        )
        .route(
            "/v1internal:loadCodeAssist",
            post(|| async {
                Json(serde_json::json!({
                    "paidTier": { "id": "g1-ultra-tier", "name": "Google AI Ultra" },
                    "cloudaicompanionProject": "aicode-consumers",
                    "aiCredits": { "remainingCredits": 250 }
                }))
            }),
        )
        .route(
            "/v1alpha/remote:getUserQuotaSummary",
            get(move || {
                let is_claimed = *claimed_for_summary.lock().unwrap();
                async move {
                    let (gem_5h, resets) = if is_claimed {
                        (1.0, serde_json::json!([]))
                    } else {
                        (
                            0.25,
                            serde_json::json!([{
                                "resetId": "rst-cli-1",
                                "displayLabel": "Gemini 5h reset",
                                "bucketIds": ["gemini-5h"],
                                "claimable": true,
                                "ineligibleReason": "BANKED_QUOTA_RESET_INELIGIBLE_REASON_UNSPECIFIED",
                                "expireTime": "2026-12-20T00:00:00Z",
                                "remainingCount": 1
                            }]),
                        )
                    };
                    Json(serde_json::json!({
                        "summary": {
                            "response": {
                                "groups": [
                                    {
                                        "displayName": "Gemini Models",
                                        "buckets": [
                                            { "bucketId": "gemini-5h", "window": "5h", "remainingFraction": gem_5h, "resetTime": "2026-12-08T00:00:00Z" },
                                            { "bucketId": "gemini-weekly", "window": "weekly", "remainingFraction": 0.72, "resetTime": "2026-12-13T00:00:00Z" }
                                        ]
                                    },
                                    {
                                        "displayName": "Claude and GPT models",
                                        "buckets": [
                                            { "bucketId": "3p-5h", "window": "5h", "remainingFraction": 0.90 },
                                            { "bucketId": "3p-weekly", "window": "weekly", "remainingFraction": 0.95 }
                                        ]
                                    }
                                ],
                                "bankedResets": resets
                            }
                        }
                    }))
                }
            }),
        )
        .route(
            "/v1alpha:claimBankedQuotaReset",
            post(move || {
                *claimed_for_claim.lock().unwrap() = true;
                async {
                    Json(serde_json::json!({
                        "quotaSummary": {
                            "groups": [
                                {
                                    "displayName": "Gemini Models",
                                    "buckets": [
                                        { "bucketId": "gemini-5h", "window": "5h", "remainingFraction": 1.0 },
                                        { "bucketId": "gemini-weekly", "window": "weekly", "remainingFraction": 0.72 }
                                    ]
                                }
                            ],
                            "bankedResets": []
                        }
                    }))
                }
            }),
        );

    let mock_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_addr = mock_listener.local_addr().unwrap();
    let mock_base = format!("http://{mock_addr}");
    tokio::spawn(async move {
        let _ = axum::serve(mock_listener, mock_google).await;
    });

    // Point server's direct Google quota/reset calls at our mock server for this test process.
    // SAFETY: integration test runs in its own test binary.
    unsafe {
        std::env::set_var("AGYCTL_AICODE_BASE", &mock_base);
        std::env::set_var("AGYCTL_CLOUDCODE_BASE", &mock_base);
    }

    // 2. Start in-process `agyctl-central` with real vault + MemoryStore.
    let tmp = TempDir::new().unwrap();
    let agyctl_home = tmp.path().join(".agyctl");
    let gemini_home = tmp.path().join(".gemini");
    let vault = VaultCipher::generate_key_file(&tmp.path().join("vault.key")).unwrap();
    let store = Arc::new(MemoryStore::in_memory());
    let oauth_cfg = OAuthClientConfig {
        client_id: "test-client".to_string(),
        client_secret: Some("test-secret".to_string()),
        auth_endpoint: "https://accounts.google.com/o/oauth2/auth".to_string(),
        token_endpoint: format!("{mock_base}/token"),
        userinfo_endpoint: format!("{mock_base}/userinfo"),
        redirect_uri: "https://antigravity.google/oauth-callback".to_string(),
    };
    let owner = Arc::new(RefreshOwner::new(
        store.clone(),
        vault.clone(),
        Some(oauth_cfg),
    ));

    let srv_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let srv_addr = srv_listener.local_addr().unwrap();
    let srv_url = format!("http://{srv_addr}");
    let state = Arc::new(CentralAppState {
        store: store.clone(),
        vault,
        owner,
        public_url: srv_url.clone(),
        sso_header: "x-agyctl-sso-user".to_string(),
        sso: None,
    });
    tokio::spawn(async move {
        let _ = axum::serve(srv_listener, build_router(state)).await;
    });

    // 3. Add account via browser OAuth flow (exercises v1: vault encryption + AICode quota fetch!).
    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let start_resp = http
        .post(format!("{srv_url}/accounts/add"))
        .header("x-agyctl-sso-user", "amir@sawmills.ai")
        .form(&[
            ("csrf", "dev-local-csrf"),
            ("alias", "ultra-srv"),
            ("label", "Staging Ultra"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(start_resp.status(), reqwest::StatusCode::OK);
    let cookie = start_resp
        .headers()
        .get("set-cookie")
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();
    let complete_resp = http
        .post(format!("{srv_url}/accounts/login/complete"))
        .header("x-agyctl-sso-user", "amir@sawmills.ai")
        .header("cookie", &cookie)
        .form(&[("csrf", "dev-local-csrf"), ("code", "4/0mockcode")])
        .send()
        .await
        .unwrap();
    assert!(complete_resp.status().is_redirection());

    // 4. Enroll machine in store and save `ServerConnection` in isolated `AGYCTL_HOME`.
    let raw_machine_token = "agyctl_m_cli_e2e_token_12345";
    let challenge = agyctl::central::storage::EnrollmentChallenge {
        code: "enroll-1".to_string(),
        user_code: "TEST-1234".to_string(),
        machine_name: "cli-test-mac".to_string(),
        approved_user: None,
        issued_token: None,
        expires_at: Utc::now() + chrono::Duration::minutes(10),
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

    let paths = AppPaths::from_roots(
        tmp.path().to_path_buf(),
        agyctl_home.clone(),
        gemini_home.clone(),
    );
    ServerConnection {
        server_url: srv_url.clone(),
        machine_token: raw_machine_token.to_string(),
        machine_name: "cli-test-mac".to_string(),
        user: "amir@sawmills.ai".to_string(),
        connected_at: Utc::now(),
    }
    .save(&paths)
    .unwrap();

    // Create a stub `agy` binary on a temp PATH dir that echoes its env & args.
    let bin_dir = tmp.path().join("bin");
    std::fs::create_dir_all(&bin_dir).unwrap();
    let stub_agy = bin_dir.join("agy");
    std::fs::write(
        &stub_agy,
        "#!/bin/sh\necho \"PROXY=$HTTPS_PROXY CA=$AGY_CA_CERT PIN=$AGYCTL_PINNED_ALIAS ARGS=$*\"\n",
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
        cmd.env("AGYCTL_HOME", &agyctl_home)
            .env("AGYCTL_GEMINI_HOME", &gemini_home)
            .env("AGYCTL_USE_FILE_KEYRING", "1")
            .env("AGYCTL_AICODE_BASE", &mock_base)
            .env("AGYCTL_CLOUDCODE_BASE", &mock_base)
            .env("PATH", &test_path)
            .args(args);
        cmd.output().expect("exec agyctl")
    };

    // 5. `agyctl list --json` and `agyctl status --json` see the browser-added server account.
    let list_out = run_cli(&["list", "--json"]);
    assert!(
        list_out.status.success(),
        "list failed: {}",
        String::from_utf8_lossy(&list_out.stderr)
    );
    let list_doc: serde_json::Value = serde_json::from_slice(&list_out.stdout).unwrap();
    assert_eq!(list_doc["accounts"][0]["alias"], "ultra-srv");
    assert_eq!(list_doc["accounts"][0]["source"], "server");

    let status_out = run_cli(&["status", "--json"]);
    assert!(status_out.status.success());
    let status_doc: serde_json::Value = serde_json::from_slice(&status_out.stdout).unwrap();
    assert_eq!(status_doc["accounts"][0]["alias"], "ultra-srv");

    // 6. `agyctl resets --json` shows the banked reset, and `agyctl reset ultra-srv --yes` claims it!
    let resets_out = run_cli(&["resets", "--json"]);
    assert!(resets_out.status.success());
    let resets_doc: serde_json::Value = serde_json::from_slice(&resets_out.stdout).unwrap();
    assert_eq!(resets_doc["accounts"][0]["total_resets"], 1);
    assert_eq!(resets_doc["accounts"][0]["claimable_resets"], 1);

    let claim_out = run_cli(&["reset", "ultra-srv", "--yes"]);
    assert!(
        claim_out.status.success(),
        "reset claim failed: {}",
        String::from_utf8_lossy(&claim_out.stderr)
    );
    let claim_stdout = String::from_utf8_lossy(&claim_out.stdout);
    assert!(claim_stdout.contains("Redeemed banked reset `rst-cli-1` on `ultra-srv`"));
    assert!(claim_stdout.contains("Gemini 5h: 100%"));

    // 7. `agyctl exec --account ultra-srv` leases token from vault + runs via loopback relay!
    let exec_out = run_cli(&[
        "exec",
        "--account",
        "ultra-srv",
        "--",
        "/bin/sh",
        "-c",
        "echo PIN=$AGYCTL_PINNED_ALIAS PROXY=$HTTPS_PROXY CA=$AGY_CA_CERT",
    ]);
    assert!(
        exec_out.status.success(),
        "exec failed: {}",
        String::from_utf8_lossy(&exec_out.stderr)
    );
    let exec_stdout = String::from_utf8_lossy(&exec_out.stdout);
    assert!(exec_stdout.contains("PIN=ultra-srv"));
    assert!(exec_stdout.contains("PROXY=http://127.0.0.1:"));
    assert!(exec_stdout.contains("relay-ca.pem"));

    // 8. `agyctl agy` works for BOTH prompt invocations (--settings prepended) AND subcommands (no --settings)!
    let agy_prompt = run_cli(&["agy", "--account", "ultra-srv", "--", "-p", "hello"]);
    assert!(
        agy_prompt.status.success(),
        "agy prompt failed: {}",
        String::from_utf8_lossy(&agy_prompt.stderr)
    );
    let agy_prompt_out = String::from_utf8_lossy(&agy_prompt.stdout);
    assert!(agy_prompt_out.contains("PIN=ultra-srv"));
    assert!(agy_prompt_out.contains("ARGS=--settings {\"useG1Credits\":false} -p hello"));

    let agy_sub = run_cli(&["agy", "--account", "ultra-srv", "--", "usage", "--json"]);
    assert!(
        agy_sub.status.success(),
        "agy usage subcommand failed: {}",
        String::from_utf8_lossy(&agy_sub.stderr)
    );
    let agy_sub_out = String::from_utf8_lossy(&agy_sub.stdout);
    assert!(agy_sub_out.contains("ARGS=usage --json"));
    assert!(!agy_sub_out.contains("--settings"));

    // Verify empty-keyring bootstrap seeded an access-only consumer token (no refresh_token!)
    // into the isolated file keyring without ever touching the host OS keyring.
    let seeded_file = gemini_home.join("antigravity-cli").join("oauth_token.json");
    assert!(
        seeded_file.exists(),
        "fresh machine keyring should be seeded"
    );
    let seeded_env: agyctl::auth::AntigravityKeyringEnvelope =
        serde_json::from_slice(&std::fs::read(&seeded_file).unwrap()).unwrap();
    assert_eq!(seeded_env.auth_method, "consumer");
    assert!(seeded_env.token.refresh_token.is_empty());

    // 8b. `agyctl usage --account`, `agyctl credits --json`, `agyctl acp`, `agyctl label`, `agyctl rename`.
    let usage_out = run_cli(&["usage", "--account", "ultra-srv", "--json"]);
    assert!(
        usage_out.status.success(),
        "usage --account failed: {}",
        String::from_utf8_lossy(&usage_out.stderr)
    );
    let usage_doc: serde_json::Value = serde_json::from_slice(&usage_out.stdout).unwrap();
    assert_eq!(usage_doc["account"], "ultra-srv");

    let credits_out = run_cli(&["credits", "--json"]);
    assert!(credits_out.status.success());

    let acp_out = run_cli(&["acp", "--account", "ultra-srv", "--", "--stdio"]);
    assert!(
        acp_out.status.success(),
        "acp failed: {}",
        String::from_utf8_lossy(&acp_out.stderr)
    );
    assert!(String::from_utf8_lossy(&acp_out.stdout).contains("ARGS=acp --stdio"));

    let lbl_out = run_cli(&["label", "ultra-srv", "Renamed Label"]);
    assert!(
        lbl_out.status.success(),
        "server label failed: {}",
        String::from_utf8_lossy(&lbl_out.stderr)
    );

    let ren_out = run_cli(&["rename", "ultra-srv", "ultra-main"]);
    assert!(
        ren_out.status.success(),
        "server rename failed: {}",
        String::from_utf8_lossy(&ren_out.stderr)
    );

    // 9. `agyctl loans` (lend, list, audit, end) and `agyctl lease` and `agyctl devices` and `agyctl disconnect`.
    let lend = run_cli(&[
        "loans",
        "lend",
        "ultra-main",
        "--to",
        "teammate@sawmills.ai",
        "--hours",
        "4",
    ]);
    assert!(
        lend.status.success(),
        "loans lend failed: {}",
        String::from_utf8_lossy(&lend.stderr)
    );
    let loans_list = run_cli(&["loans", "list", "--json"]);
    assert!(loans_list.status.success());
    let loans_doc: serde_json::Value = serde_json::from_slice(&loans_list.stdout).unwrap();
    let loan_id = loans_doc["loans"][0]["id"].as_str().unwrap().to_string();
    let audit = run_cli(&["loans", "audit", "--json"]);
    assert!(audit.status.success());
    let end_loan = run_cli(&["loans", "end", &loan_id]);
    assert!(end_loan.status.success());

    let lease_acq = run_cli(&[
        "lease",
        "acquire",
        "--account",
        "ultra-main",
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
    let lease_list = run_cli(&["lease", "list", "--json"]);
    assert!(lease_list.status.success());
    let lease_rel = run_cli(&["lease", "release", &lease_id]);
    assert!(lease_rel.status.success());

    let devs = run_cli(&["devices", "--json"]);
    assert!(devs.status.success());

    let disc = run_cli(&["disconnect"]);
    assert!(disc.status.success());
}
