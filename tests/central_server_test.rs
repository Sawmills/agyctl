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
        .header("cookie", &cookie)
        .json(&serde_json::json!({ "user_code": start.user_code }))
        .send()
        .await
        .unwrap();
    assert!(ok.status().is_success());

    // Static dashboard assets and authenticated dashboard + partial + CSRF actions work end-to-end.
    let css = no_redirect
        .get(format!("{base_url}/assets/dashboard.css"))
        .send()
        .await
        .unwrap();
    assert_eq!(css.status(), reqwest::StatusCode::OK);
    assert!(css.text().await.unwrap().contains("--gemini:"));

    let js = no_redirect
        .get(format!("{base_url}/assets/dashboard.js"))
        .send()
        .await
        .unwrap();
    assert_eq!(js.status(), reqwest::StatusCode::OK);
    assert!(js.text().await.unwrap().contains("refreshDashboard"));

    // Unauthenticated `/dashboard/partial` returns 401.
    let unauth_partial = no_redirect
        .get(format!("{base_url}/dashboard/partial"))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth_partial.status(), reqwest::StatusCode::UNAUTHORIZED);

    // Authenticated `/` renders Mission Control dashboard with strict CSP & onboarding.
    let authed_dash = no_redirect
        .get(format!("{base_url}/"))
        .header("cookie", &cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(authed_dash.status(), reqwest::StatusCode::OK);
    assert!(
        authed_dash
            .headers()
            .contains_key("content-security-policy")
    );
    let html = authed_dash.text().await.unwrap();
    assert!(html.contains("agyctl-central"));
    assert!(html.contains("amir@sawmills.ai"));

    // Upload an account via the approved machine so we can test interactive UI mutations.
    let poll = unauth.poll_enrollment(&start.code).await.unwrap();
    let amir_client = CentralClient::from_connection(&ServerConnection {
        server_url: base_url.clone(),
        user: poll.user.unwrap(),
        machine_name: "forged-laptop".into(),
        machine_token: poll.token.unwrap(),
        connected_at: Utc::now(),
    });
    let env = AntigravityKeyringEnvelope {
        token: OAuthToken {
            access_token: "ya29.ui-test".into(),
            token_type: "Bearer".into(),
            refresh_token: "1//0never-exposed".into(),
            expiry: Some(Utc::now() + Duration::minutes(45)),
            expires_in: Some(3599),
        },
        auth_method: "personal".into(),
        id_token_email: "amir-ultra@gmail.com".into(),
        writer_id: "test".into(),
    };
    let id = AccountIdentity::new(
        Some("sub-ui-1".into()),
        Some("amir-ultra@gmail.com".into()),
        None,
        AuthMethod::Personal,
        None,
        None,
    );
    amir_client
        .upsert_account("ultra-main", None, id, PlanTier::Ultra, env, false)
        .await
        .unwrap();

    // Cross-origin POST is rejected with 403.
    let bad_origin = no_redirect
        .post(format!("{base_url}/ui/accounts/label"))
        .header("cookie", &cookie)
        .header("origin", "https://evil.example")
        .form(&[
            ("csrf", "csrf_123"),
            ("alias", "ultra-main"),
            ("label", "hacked"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(bad_origin.status(), reqwest::StatusCode::FORBIDDEN);

    // Bad CSRF token is rejected with 403.
    let bad_csrf = no_redirect
        .post(format!("{base_url}/ui/accounts/label"))
        .header("cookie", &cookie)
        .header("origin", &base_url)
        .form(&[
            ("csrf", "wrong_csrf"),
            ("alias", "ultra-main"),
            ("label", "hacked"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(bad_csrf.status(), reqwest::StatusCode::FORBIDDEN);

    // Valid same-origin CSRF label, rename, loan create/end, lease release, and delete work!
    let label_resp = no_redirect
        .post(format!("{base_url}/ui/accounts/label"))
        .header("cookie", &cookie)
        .header("origin", &base_url)
        .form(&[
            ("csrf", "csrf_123"),
            ("alias", "ultra-main"),
            ("label", "Primary Ultra"),
        ])
        .send()
        .await
        .unwrap();
    assert!(label_resp.status().is_redirection());

    let rename_resp = no_redirect
        .post(format!("{base_url}/ui/accounts/rename"))
        .header("cookie", &cookie)
        .header("origin", &base_url)
        .form(&[
            ("csrf", "csrf_123"),
            ("alias", "ultra-main"),
            ("new_alias", "ultra-primary"),
        ])
        .send()
        .await
        .unwrap();
    assert!(rename_resp.status().is_redirection());

    let loan_resp = no_redirect
        .post(format!("{base_url}/ui/loans/create"))
        .header("cookie", &cookie)
        .header("origin", &base_url)
        .form(&[
            ("csrf", "csrf_123"),
            ("alias", "ultra-primary"),
            ("borrower_user", "teammate@sawmills.ai"),
            ("duration_hours", "12"),
        ])
        .send()
        .await
        .unwrap();
    assert!(loan_resp.status().is_redirection());

    // Partial refresh shows renamed account, updated label, and teammate loan (never refresh token).
    let partial = no_redirect
        .get(format!("{base_url}/dashboard/partial"))
        .header("cookie", &cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(partial.status(), reqwest::StatusCode::OK);
    let partial_html = partial.text().await.unwrap();
    assert!(partial_html.contains("ultra-primary"));
    assert!(partial_html.contains("Primary Ultra"));
    assert!(partial_html.contains("teammate@sawmills.ai"));
    assert!(!partial_html.contains("1//0never-exposed"));

    // Soft-delete requires exact alias confirmation.
    let bad_confirm = no_redirect
        .post(format!("{base_url}/ui/accounts/delete"))
        .header("cookie", &cookie)
        .header("origin", &base_url)
        .form(&[
            ("csrf", "csrf_123"),
            ("alias", "ultra-primary"),
            ("confirm", "wrong-alias"),
        ])
        .send()
        .await
        .unwrap();
    assert!(bad_confirm.status().is_redirection());
    assert_eq!(amir_client.list_accounts().await.unwrap().len(), 1);

    let good_delete = no_redirect
        .post(format!("{base_url}/ui/accounts/delete"))
        .header("cookie", &cookie)
        .header("origin", &base_url)
        .form(&[
            ("csrf", "csrf_123"),
            ("alias", "ultra-primary"),
            ("confirm", "ultra-primary"),
        ])
        .send()
        .await
        .unwrap();
    assert!(good_delete.status().is_redirection());
    assert!(amir_client.list_accounts().await.unwrap().is_empty());
}

#[tokio::test]
async fn central_server_browser_add_and_renew_account_oauth_flow() {
    use axum::routing::{get, post};
    use axum::{Json, Router};

    // Mock Google OAuth token + userinfo endpoints.
    let sub_state = Arc::new(std::sync::Mutex::new("sub-google-1".to_string()));
    let sub_for_userinfo = Arc::clone(&sub_state);
    let mock_router = Router::new()
        .route(
            "/token",
            post(|| async {
                Json(serde_json::json!({
                    "access_token": "ya29.mock-access",
                    "refresh_token": "1//0mock-refresh-secret",
                    "expires_in": 3599,
                    "token_type": "Bearer"
                }))
            }),
        )
        .route(
            "/userinfo",
            get(move || {
                let sub = sub_for_userinfo.lock().unwrap().clone();
                async move {
                    Json(serde_json::json!({
                        "id": sub,
                        "email": "amir-ultra@gmail.com",
                        "name": "Amir"
                    }))
                }
            }),
        );
    let mock_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_addr = mock_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(mock_listener, mock_router).await;
    });

    let tmp = TempDir::new().unwrap();
    let vault = VaultCipher::generate_key_file(&tmp.path().join("vault.key")).unwrap();
    let store = Arc::new(MemoryStore::in_memory());
    let oauth_cfg = agyctl::auth::oauth::OAuthClientConfig {
        client_id: "test-agy-client.apps.googleusercontent.com".to_string(),
        client_secret: Some("test-secret".to_string()),
        auth_endpoint: "https://accounts.google.com/o/oauth2/auth".to_string(),
        token_endpoint: format!("http://{mock_addr}/token"),
        userinfo_endpoint: format!("http://{mock_addr}/userinfo"),
        redirect_uri: "https://antigravity.google/oauth-callback".to_string(),
    };
    let owner = Arc::new(RefreshOwner::new(
        store.clone(),
        vault.clone(),
        Some(oauth_cfg),
    ));

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");
    let vault_for_test = vault.clone();
    let owner_for_test = owner.clone();
    let state = Arc::new(CentralAppState {
        store: store.clone(),
        vault,
        owner,
        public_url: base_url.clone(),
        sso_header: "x-agyctl-sso-user".to_string(),
        sso: None,
    });
    tokio::spawn(async move {
        let _ = axum::serve(listener, build_router(state)).await;
    });

    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    // 1. Dashboard shows Add account CTA when OAuth config is active.
    let dash = http
        .get(&base_url)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(dash.contains("/accounts/add"));

    // 2. GET /accounts/add renders form.
    let add_page = http
        .get(format!("{base_url}/accounts/add"))
        .send()
        .await
        .unwrap();
    assert_eq!(add_page.status(), reqwest::StatusCode::OK);
    assert!(
        add_page
            .text()
            .await
            .unwrap()
            .contains("Continue to Google sign-in")
    );

    // 3. POST /accounts/add sets sealed agyctl_acct_login cookie and renders Google OAuth link.
    let start_resp = http
        .post(format!("{base_url}/accounts/add"))
        .header("x-agyctl-sso-user", "amir@sawmills.ai")
        .form(&[
            ("csrf", "dev-local-csrf"),
            ("alias", "ultra-web"),
            ("label", "Web Ultra"),
            ("auth_method", "personal"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(start_resp.status(), reqwest::StatusCode::OK);
    let set_cookie = start_resp
        .headers()
        .get("set-cookie")
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();
    assert!(set_cookie.starts_with("agyctl_acct_login="));
    let step2_html = start_resp.text().await.unwrap();
    assert!(step2_html.contains("accounts.google.com/o/oauth2/auth"));
    assert!(step2_html.contains("antigravity.google"));

    // 4. Complete with pasted full callback URL -> saves account in vault!
    let done_resp = http
        .post(format!("{base_url}/accounts/login/complete"))
        .header("x-agyctl-sso-user", "amir@sawmills.ai")
        .header("cookie", &set_cookie)
        .form(&[
            ("csrf", "dev-local-csrf"),
            (
                "code",
                "https://antigravity.google/oauth-callback?code=4/0mockcode123",
            ),
        ])
        .send()
        .await
        .unwrap();
    assert!(done_resp.status().is_redirection());
    let accounts = agyctl::central::storage::CentralStore::list_accounts_for_user(
        store.as_ref(),
        "amir@sawmills.ai",
    )
    .await
    .unwrap();
    assert_eq!(accounts.len(), 1);
    assert_eq!(accounts[0].alias, "ultra-web");
    assert_eq!(accounts[0].label.as_deref(), Some("Web Ultra"));
    assert_eq!(
        accounts[0].identity.email.as_deref(),
        Some("amir-ultra@gmail.com")
    );
    assert!(
        accounts[0].encrypted_envelope.starts_with("v1:"),
        "browser-added accounts must store v1: vault ciphertexts"
    );
    // Leasing an access-only token (used by `agyctl agy`) must decrypt cleanly and strip refresh_token.
    let leased = owner_for_test
        .lease_access_envelope(&accounts[0])
        .await
        .expect("lease_access_envelope");
    assert_eq!(leased.token.access_token, "ya29.mock-access");
    assert!(leased.token.refresh_token.is_empty());
    // Backward-compatibility check: legacy unprefixed `seal_json` ciphertexts also decrypt.
    let legacy_ct = vault_for_test.seal_json(&leased).unwrap();
    let legacy_dec = vault_for_test.decrypt_envelope(&legacy_ct).unwrap();
    assert_eq!(legacy_dec.token.access_token, "ya29.mock-access");

    // 5. Renew rejects signing into a DIFFERENT Google account (identity mismatch).
    let renew_start = http
        .post(format!("{base_url}/accounts/renew"))
        .header("x-agyctl-sso-user", "amir@sawmills.ai")
        .form(&[("csrf", "dev-local-csrf"), ("alias", "ultra-web")])
        .send()
        .await
        .unwrap();
    let renew_cookie = renew_start
        .headers()
        .get("set-cookie")
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();

    *sub_state.lock().unwrap() = "sub-different-person".to_string();
    let mismatch = http
        .post(format!("{base_url}/accounts/login/complete"))
        .header("x-agyctl-sso-user", "amir@sawmills.ai")
        .header("cookie", &renew_cookie)
        .form(&[("csrf", "dev-local-csrf"), ("code", "4/0mockcode456")])
        .send()
        .await
        .unwrap();
    assert_eq!(mismatch.status(), reqwest::StatusCode::OK);
    assert!(
        mismatch
            .text()
            .await
            .unwrap()
            .contains("different Google account")
    );
}
