#![cfg(feature = "central")]

use std::sync::Arc;

use chrono::{Duration, Utc};
use tempfile::TempDir;

use agyctl::auth::AuthMethod;
use agyctl::auth::identity::AccountIdentity;
use agyctl::central::client::{CentralClient, ServerConnection};
use agyctl::central::server::{CentralAppState, build_router};
use agyctl::central::storage::memory::MemoryStore;
use agyctl::central::vault::VaultCipher;
use agyctl::config::AppPaths;
use agyctl::quota::{QuotaBucket, QuotaGroup, QuotaSnapshot};
use agyctl::store::PlanTier;

fn sample_quota(gem_5h: f64, p3_5h: f64) -> QuotaSnapshot {
    QuotaSnapshot {
        gemini_5h: Some(QuotaBucket {
            id: "gemini-5h".into(),
            window: "5h".into(),
            remaining_fraction: gem_5h,
            reset_time: Some(Utc::now() + Duration::hours(4)),
        }),
        gemini_weekly: Some(QuotaBucket {
            id: "gemini-weekly".into(),
            window: "weekly".into(),
            remaining_fraction: 0.85,
            reset_time: Some(Utc::now() + Duration::days(5)),
        }),
        third_party_5h: Some(QuotaBucket {
            id: "3p-5h".into(),
            window: "5h".into(),
            remaining_fraction: p3_5h,
            reset_time: Some(Utc::now() + Duration::hours(4)),
        }),
        third_party_weekly: Some(QuotaBucket {
            id: "3p-weekly".into(),
            window: "weekly".into(),
            remaining_fraction: 0.90,
            reset_time: Some(Utc::now() + Duration::days(5)),
        }),
        plan_tier: PlanTier::Ultra,
        fetched_at: Some(Utc::now()),
        ..QuotaSnapshot::default()
    }
}

#[tokio::test]
async fn central_server_metadata_sync_isolation_and_soft_leases() {
    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_roots(
        tmp.path().to_path_buf(),
        tmp.path().join(".agyctl"),
        tmp.path().join(".gemini"),
    );

    let vault = VaultCipher::generate_key_file(&tmp.path().join("vault.key")).unwrap();
    let store = Arc::new(MemoryStore::in_memory());

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");

    let state = Arc::new(CentralAppState {
        store: store.clone(),
        vault,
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

    // 3. Sync metadata-only account snapshot (zero OAuth tokens!).
    let id = AccountIdentity::new(
        Some("sub-alice-ultra".into()),
        Some("alice-ultra@gmail.com".into()),
        None,
        AuthMethod::Personal,
        None,
        None,
    );
    let summary = alice
        .sync_account(
            "ultra-1",
            Some("main".into()),
            id,
            PlanTier::Ultra,
            sample_quota(0.92, 0.88),
            false,
        )
        .await
        .unwrap();
    assert_eq!(summary.alias, "ultra-1");
    assert_eq!(
        summary.reported_by_machine.as_deref(),
        Some("alice-macbook")
    );

    // 4. Token-leasing & cross-user loans endpoints must NOT exist (404).
    let no_token = http
        .post(format!("{base_url}/v1/accounts/ultra-1/token"))
        .bearer_auth(&alice_conn.machine_token)
        .send()
        .await
        .unwrap();
    assert_eq!(no_token.status(), reqwest::StatusCode::NOT_FOUND);

    let no_loans = http
        .get(format!("{base_url}/v1/loans"))
        .bearer_auth(&alice_conn.machine_token)
        .send()
        .await
        .unwrap();
    assert_eq!(no_loans.status(), reqwest::StatusCode::NOT_FOUND);

    // 5. Soft swarm/lane lease acquire -> list -> release
    let lease = alice
        .acquire_lease(None, QuotaGroup::ThirdParty, "swarm-worker-1", 30)
        .await
        .unwrap();
    assert_eq!(lease.alias, "ultra-1");
    assert_eq!(alice.list_leases().await.unwrap().len(), 1);
    alice.release_lease(&lease.id).await.unwrap();
    assert!(alice.list_leases().await.unwrap().is_empty());

    // 6. Strict per-user isolation: Bob sees ZERO of Alice's accounts or leases.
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
    assert!(bob.list_accounts().await.unwrap().is_empty());
    assert!(bob.list_leases().await.unwrap().is_empty());

    // 7. Web dashboard renders cleanly for Alice without loans or OAuth add flows,
    //    and never leaks Alice's accounts to Bob or unauthenticated requests.
    let dash_html = http
        .get(&base_url)
        .header("x-agyctl-sso-user", "alice@company.com")
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(dash_html.contains("agyctl-central"));
    assert!(dash_html.contains("ultra-1"));
    assert!(dash_html.contains("zero Google OAuth tokens stored"));
    assert!(!dash_html.contains("/accounts/add"));
    assert!(!dash_html.contains("Lend to teammate"));

    let bob_dash = http
        .get(&base_url)
        .header("x-agyctl-sso-user", "bob@company.com")
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(!bob_dash.contains("ultra-1"));
}

#[tokio::test]
async fn central_server_sso_redirects_dashboard_and_protects_csrf_mutations() {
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
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");

    let state = Arc::new(CentralAppState {
        store,
        vault: vault.clone(),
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

    // Authenticated `/` renders dashboard with strict CSP & onboarding.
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

    // Sync an account via the approved machine so we can test interactive UI mutations.
    let poll = unauth.poll_enrollment(&start.code).await.unwrap();
    let amir_client = CentralClient::from_connection(&ServerConnection {
        server_url: base_url.clone(),
        user: poll.user.unwrap(),
        machine_name: "forged-laptop".into(),
        machine_token: poll.token.unwrap(),
        connected_at: Utc::now(),
    });
    let id = AccountIdentity::new(
        Some("sub-ui-1".into()),
        Some("amir-ultra@gmail.com".into()),
        None,
        AuthMethod::Personal,
        None,
        None,
    );
    amir_client
        .sync_account(
            "ultra-main",
            None,
            id,
            PlanTier::Ultra,
            sample_quota(0.95, 0.90),
            false,
        )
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

    // Valid same-origin CSRF label, rename, and delete work!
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

    // Partial refresh shows renamed account and updated label.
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
