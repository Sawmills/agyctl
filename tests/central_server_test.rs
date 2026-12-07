#![cfg(feature = "central")]

use std::sync::Arc;

use chrono::{Duration, Utc};
use tempfile::TempDir;

use agyctl::auth::identity::AccountIdentity;
use agyctl::auth::keyring::{KeyringBackend, MemoryKeyring};
use agyctl::auth::{AntigravityKeyringEnvelope, AuthMethod, OAuthToken};
use agyctl::central::app_auth::{AppAuthConfig, refresh_once};
use agyctl::central::client::{CentralClient, ServerConnection};
use agyctl::central::owner::RefreshOwner;
use agyctl::central::server::{CentralAppState, build_router};
use agyctl::central::storage::memory::MemoryStore;
use agyctl::central::vault::VaultCipher;
use agyctl::config::AppPaths;
use agyctl::quota::QuotaGroup;
use agyctl::store::PlanTier;

#[tokio::test]
async fn central_server_end_to_end_enrollment_vault_token_lease_loans_and_app_auth() {
    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_roots(
        tmp.path().to_path_buf(),
        tmp.path().join(".agyctl"),
        tmp.path().join(".gemini"),
    );

    let vault = VaultCipher::generate_key_file(&tmp.path().join("vault.key")).unwrap();
    let store = Arc::new(MemoryStore::in_memory());
    let owner = Arc::new(RefreshOwner::new(store.clone(), vault.clone(), None));

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");

    let state = Arc::new(CentralAppState {
        store: store.clone(),
        vault,
        owner,
        public_url: base_url.clone(),
        sso_header: "x-agyctl-sso-user".to_string(),
        sso: None,
    });
    let router = build_router(state);
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });

    // 1. Check /ready
    let unauth = CentralClient::unauthenticated(&base_url);
    let ready = unauth.check_ready().await.expect("/ready");
    assert_eq!(ready["ready"], true);
    assert_eq!(ready["storeMode"], "memory");

    // 2. Enroll Alice's machine
    let start = unauth.start_enrollment("alice-macbook").await.unwrap();
    let http = reqwest::Client::new();
    let approve = http
        .post(format!("{base_url}/v1/enroll/approve"))
        .header("x-agyctl-sso-user", "alice@company.com")
        .json(&serde_json::json!({ "user_code": start.user_code }))
        .send()
        .await
        .unwrap();
    assert!(approve.status().is_success());

    let poll = unauth.poll_enrollment(&start.code).await.unwrap();
    assert_eq!(poll.status, "approved");
    let alice_conn = ServerConnection {
        server_url: base_url.clone(),
        user: poll.user.unwrap(),
        machine_name: "alice-macbook".into(),
        machine_token: poll.token.unwrap(),
        connected_at: Utc::now(),
    };
    alice_conn.save(&paths).unwrap();
    let alice = CentralClient::from_connection(&alice_conn);

    // 3. Upload a Personal Google AI Ultra account (with refresh token encrypted in vault)
    let env = AntigravityKeyringEnvelope {
        token: OAuthToken {
            access_token: "ya29.short-lived".into(),
            token_type: "Bearer".into(),
            refresh_token: "1//0secret-refresh-never-leaves-server".into(),
            expiry: Some(Utc::now() + Duration::minutes(50)),
            expires_in: Some(3599),
        },
        auth_method: "personal".into(),
        id_token_email: "alice-ultra@gmail.com".into(),
        writer_id: "test".into(),
    };
    let id = AccountIdentity::new(
        Some("sub-alice-ultra".into()),
        Some("alice-ultra@gmail.com".into()),
        None,
        AuthMethod::Personal,
        None,
        None,
    );
    let summary = alice
        .upsert_account(
            "ultra-1",
            Some("main".into()),
            id,
            PlanTier::Ultra,
            env,
            false,
        )
        .await
        .unwrap();
    assert_eq!(summary.alias, "ultra-1");

    // 4. Leasing a token MUST strip refresh_token!
    let leased = alice.lease_token("ultra-1").await.unwrap();
    assert_eq!(leased.token.access_token, "ya29.short-lived");
    assert!(
        leased.token.refresh_token.is_empty(),
        "refresh token must NEVER leave agyctl-central"
    );

    // 5. app-auth refresh writes access-only token to the shared OS keyring slot
    let mem_keyring = MemoryKeyring::empty();
    AppAuthConfig {
        account_alias: "ultra-1".into(),
        enabled_at: Utc::now(),
        last_refreshed_at: None,
        token_expiry: None,
        refresh_interval_secs: 1800,
    }
    .save(&paths)
    .unwrap();
    let refreshed_cfg = refresh_once(&paths, &mem_keyring).await.unwrap();
    assert!(refreshed_cfg.last_refreshed_at.is_some());
    let live_kr = mem_keyring.read_active().unwrap();
    assert_eq!(live_kr.token.access_token, "ya29.short-lived");
    assert!(live_kr.token.refresh_token.is_empty());

    // 6. Soft swarm/lane lease acquire -> list -> release
    let lease = alice
        .acquire_lease(None, QuotaGroup::ThirdParty, "swarm-worker-1", 30)
        .await
        .unwrap();
    assert_eq!(lease.alias, "ultra-1");
    assert_eq!(alice.list_leases().await.unwrap().len(), 1);
    alice.release_lease(&lease.id).await.unwrap();
    assert!(alice.list_leases().await.unwrap().is_empty());

    // 7. Teammate loan: Alice lends ultra-1 to Bob -> Bob can lease token -> Alice ends loan
    let bob_start = unauth.start_enrollment("bob-devbox").await.unwrap();
    http.post(format!("{base_url}/v1/enroll/approve"))
        .header("x-agyctl-sso-user", "bob@company.com")
        .json(&serde_json::json!({ "user_code": bob_start.user_code }))
        .send()
        .await
        .unwrap();
    let bob_poll = unauth.poll_enrollment(&bob_start.code).await.unwrap();
    let bob = CentralClient::from_connection(&ServerConnection {
        server_url: base_url.clone(),
        user: bob_poll.user.unwrap(),
        machine_name: "bob-devbox".into(),
        machine_token: bob_poll.token.unwrap(),
        connected_at: Utc::now(),
    });

    let loan = alice
        .create_loan("ultra-1", "bob@company.com", 12)
        .await
        .unwrap();
    let bob_accounts = bob.list_accounts().await.unwrap();
    assert_eq!(bob_accounts.len(), 1);
    assert!(bob_accounts[0].borrowed);
    let bob_tok = bob.lease_token("ultra-1").await.unwrap();
    assert_eq!(bob_tok.token.access_token, "ya29.short-lived");
    assert!(bob_tok.token.refresh_token.is_empty());

    alice.end_loan(&loan.id).await.unwrap();
    assert!(bob.list_accounts().await.unwrap().is_empty());

    // 8. Web dashboard renders cleanly
    let dash_html = http
        .get(&base_url)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(dash_html.contains("agyctl-central"));
    assert!(dash_html.contains("ultra-1"));
}

#[tokio::test]
async fn central_server_sso_redirects_dashboard_and_blocks_unauthenticated_enrollment_approval() {
    let tmp = TempDir::new().unwrap();
    let vault = VaultCipher::generate_key_file(&tmp.path().join("vault.key")).unwrap();
    let secret_file = tmp.path().join("oidc-secret");
    std::fs::write(&secret_file, "test-oidc-secret").unwrap();
    let sso_cfg_file = tmp.path().join("sso.json");
    std::fs::write(
        &sso_cfg_file,
        serde_json::json!({
            "issuer": "https://accounts.google.com",
            "client_id": "test-client-id.apps.googleusercontent.com",
            "client_secret_file": secret_file,
            "allowed_domains": ["sawmills.ai"],
            "allowed_hosted_domains": ["sawmills.ai"]
        })
        .to_string(),
    )
    .unwrap();
    let sso = agyctl::central::sso::SsoManager::from_config_file(&sso_cfg_file, vec![]).unwrap();

    let store = Arc::new(MemoryStore::in_memory());
    let owner = Arc::new(RefreshOwner::new(store.clone(), vault.clone(), None));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");

    let state = Arc::new(CentralAppState {
        store,
        vault: vault.clone(),
        owner,
        public_url: base_url.clone(),
        sso_header: "x-agyctl-sso-user".to_string(),
        sso: Some(sso),
    });
    tokio::spawn(async move {
        let _ = axum::serve(listener, build_router(state)).await;
    });

    let no_redirect = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    // Unauthenticated `/` redirects to `/auth/login`.
    let dash = no_redirect
        .get(format!("{base_url}/"))
        .send()
        .await
        .unwrap();
    assert!(dash.status().is_redirection());
    let loc = dash.headers().get("location").unwrap().to_str().unwrap();
    assert!(loc.starts_with("/auth/login?next="));

    // Unauthenticated `POST /v1/enroll/approve` is rejected even with forged headers/body!
    let unauth = CentralClient::unauthenticated(&base_url);
    let start = unauth.start_enrollment("forged-laptop").await.unwrap();
    let forged = no_redirect
        .post(format!("{base_url}/v1/enroll/approve"))
        .header("x-agyctl-sso-user", "attacker@sawmills.ai")
        .json(&serde_json::json!({
            "user_code": start.user_code,
            "owner_user": "attacker@sawmills.ai"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(forged.status(), reqwest::StatusCode::UNAUTHORIZED);

    // Valid sealed session cookie authorizes enrollment approval cleanly.
    let session = agyctl::central::sso::SsoSession {
        email: "amir@sawmills.ai".to_string(),
        csrf: "csrf_123".to_string(),
        exp: (Utc::now() + Duration::hours(1)).timestamp(),
    };
    let cookie = format!(
        "{}={}",
        agyctl::central::sso::SESSION_COOKIE_NAME,
        vault.seal_json(&session).unwrap()
    );
    let ok = no_redirect
        .post(format!("{base_url}/v1/enroll/approve"))
        .header("cookie", cookie)
        .json(&serde_json::json!({ "user_code": start.user_code }))
        .send()
        .await
        .unwrap();
    assert!(ok.status().is_success());
}
