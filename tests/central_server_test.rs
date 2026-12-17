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

#[tokio::test]
async fn central_server_e2ee_profile_sync_is_zero_knowledge_and_user_isolated() {
    use agyctl::auth::{AntigravityKeyringEnvelope, OAuthToken};
    use agyctl::central::e2ee::{E2eeSyncKey, validate_opaque_e2ee_blob};
    use agyctl::central::storage::CentralStore;
    use agyctl::store::SavedProfile;

    let tmp = TempDir::new().unwrap();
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
    tokio::spawn(async move {
        let _ = axum::serve(listener, build_router(state)).await;
    });

    let unauth = CentralClient::unauthenticated(&base_url);
    let http = reqwest::Client::new();

    // Helper to enroll a user's machine.
    let enroll = |user: &str, name: &str| {
        let unauth = unauth.clone();
        let http = http.clone();
        let base_url = base_url.clone();
        let user = user.to_string();
        let name = name.to_string();
        async move {
            let start = unauth.start_enrollment(&name).await.unwrap();
            let resp = http
                .post(format!("{base_url}/v1/enroll/approve"))
                .header("x-agyctl-sso-user", &user)
                .json(&serde_json::json!({ "user_code": start.user_code }))
                .send()
                .await
                .unwrap();
            assert!(resp.status().is_success());
            let poll = unauth.poll_enrollment(&start.code).await.unwrap();
            ServerConnection {
                server_url: base_url,
                user: poll.user.unwrap(),
                machine_name: name,
                machine_token: poll.token.unwrap(),
                connected_at: Utc::now(),
            }
        }
    };

    let alice_mac1 = enroll("alice@company.com", "alice-mbp").await;
    let alice_mac2 = enroll("alice@company.com", "alice-mini").await;
    let bob_mac = enroll("bob@company.com", "bob-mbp").await;

    let alice1 = CentralClient::from_connection(&alice_mac1);
    let alice2 = CentralClient::from_connection(&alice_mac2);
    let bob = CentralClient::from_connection(&bob_mac);

    // 1. Client-side E2EE key generation & profile sealing.
    let alice_key = E2eeSyncKey::generate();
    let reparsed = E2eeSyncKey::parse(&alice_key.to_encoded_string()).unwrap();
    assert_eq!(alice_key.key_id(), reparsed.key_id());

    let profile = SavedProfile {
        alias: "ultra-1".to_string(),
        label: Some("Main Ultra".to_string()),
        identity: AccountIdentity::new(
            Some("sub-alice-ultra".into()),
            Some("alice-ultra@gmail.com".into()),
            Some("gmail.com".into()),
            AuthMethod::Personal,
            None,
            None,
        ),
        plan_tier: PlanTier::Ultra,
        envelope: AntigravityKeyringEnvelope {
            token: OAuthToken {
                access_token: "ya29.super-secret-access".to_string(),
                token_type: "Bearer".to_string(),
                refresh_token: "1//super-secret-refresh".to_string(),
                expiry: Some(Utc::now() + Duration::hours(1)),
                expires_in: Some(3600),
            },
            auth_method: "consumer".to_string(),
            id_token_email: "alice-ultra@gmail.com".to_string(),
            writer_id: "test".to_string(),
            unified: None,
        },
        saved_at: Utc::now(),
        updated_at: Utc::now(),
    };

    let blob = alice_key
        .seal_profile(&alice_mac1.user, &profile)
        .expect("seal_profile");
    assert!(blob.starts_with("e2ee:v1:"));
    assert!(!blob.contains("ya29.super-secret-access"));
    assert!(!blob.contains("1//super-secret-refresh"));
    assert!(!blob.contains("alice-ultra@gmail.com"));

    // Wrong key & wrong owner AAD must fail decryption.
    let other_key = E2eeSyncKey::generate();
    assert!(other_key.unseal_profile(&alice_mac1.user, &blob).is_err());
    assert!(alice_key.unseal_profile("bob@company.com", &blob).is_err());

    // Server validator rejects plaintext JSON masquerading as an E2EE blob.
    assert!(validate_opaque_e2ee_blob(r#"{"token":"ya29.leak"}"#).is_err());
    let bad_upload = alice1
        .sync_account_with_e2ee(
            "ultra-1",
            profile.label.clone(),
            profile.identity.clone(),
            PlanTier::Ultra,
            sample_quota(0.9, 0.8),
            false,
            Some(r#"{"token":"ya29.leak"}"#.to_string()),
            Some(alice_key.key_id()),
        )
        .await;
    assert!(bad_upload.is_err());

    // 2. Alice Mac 1 uploads metadata + opaque E2EE blob.
    let summary = alice1
        .sync_account_with_e2ee(
            "ultra-1",
            profile.label.clone(),
            profile.identity.clone(),
            PlanTier::Ultra,
            sample_quota(0.92, 0.88),
            false,
            Some(blob.clone()),
            Some(alice_key.key_id()),
        )
        .await
        .unwrap();
    assert!(summary.has_e2ee_blob);
    assert_eq!(
        summary.e2ee_key_id.as_deref(),
        Some(alice_key.key_id().as_str())
    );

    // Verify stored server record holds only opaque ciphertext (zero plaintext tokens).
    let stored = store
        .get_account_by_alias("alice@company.com", "ultra-1")
        .await
        .unwrap()
        .unwrap();
    let stored_blob = stored.e2ee_blob.as_deref().unwrap();
    assert!(stored_blob.starts_with("e2ee:v1:"));
    assert!(!stored_blob.contains("1//super-secret-refresh"));

    // 3. Metadata-only update from another machine MUST preserve the existing E2EE blob.
    let meta_only = alice2
        .sync_account(
            "ultra-1",
            None,
            profile.identity.clone(),
            PlanTier::Ultra,
            sample_quota(0.75, 0.70),
            false,
        )
        .await
        .unwrap();
    assert!(meta_only.has_e2ee_blob);

    // 4. Rename preserves the E2EE blob and remains decryptable (AAD is bound to owner_user).
    alice1
        .rename_account("ultra-1", "ultra-renamed")
        .await
        .unwrap();

    // 5. Bob cannot pull Alice's E2EE blobs.
    assert!(bob.pull_e2ee_profiles(None).await.unwrap().is_empty());
    assert!(bob.pull_e2ee_profiles(Some("ultra-renamed")).await.is_err());

    // 6. Alice Mac 2 pulls and decrypts locally with the same sync key.
    let pulled = alice2.pull_e2ee_profiles(None).await.unwrap();
    assert_eq!(pulled.len(), 1);
    assert_eq!(pulled[0].alias, "ultra-renamed");
    let decrypted = alice_key
        .unseal_profile(&alice_mac2.user, &pulled[0].e2ee_blob)
        .expect("decrypt on mac2");
    assert_eq!(
        decrypted.envelope.token.refresh_token,
        "1//super-secret-refresh"
    );
    assert_eq!(
        decrypted.envelope.token.access_token,
        "ya29.super-secret-access"
    );

    // 7. Identity deduplication: syncing the same Google account under a different alias
    //    (e.g. `alice-ultra@gmail.com` with `PlanTier::Unknown`) merges onto `ultra-renamed`
    //    and preserves its `Ultra` tier instead of creating a duplicate row.
    let dedup = alice2
        .sync_account(
            "alice-ultra@gmail.com",
            None,
            profile.identity.clone(),
            PlanTier::Unknown,
            sample_quota(0.61, 0.72),
            false,
        )
        .await
        .unwrap();
    assert_eq!(dedup.alias, "ultra-renamed");
    assert_eq!(dedup.plan_tier, PlanTier::Ultra);
    assert_eq!(alice1.list_accounts().await.unwrap().len(), 1);
}

#[test]
fn dashboard_recommendation_prefers_fresh_account_over_stale_snapshot() {
    use agyctl::central::dashboard::{DashboardContext, DashboardSnapshot, render_dashboard_html};
    use agyctl::central::storage::ServerAccountRecord;

    let now = Utc::now();
    let mut stale_quota = sample_quota(0.98, 1.0);
    stale_quota.fetched_at = Some(now - Duration::hours(17));
    let mut fresh_quota = sample_quota(0.76, 1.0);
    fresh_quota.fetched_at = Some(now - Duration::minutes(1));

    let accounts = vec![
        ServerAccountRecord {
            id: "id-stale".into(),
            owner_user: "dev@example.com".into(),
            alias: "stale-ghost".into(),
            label: None,
            identity: AccountIdentity::new(
                None,
                Some("stale@example.com".into()),
                None,
                AuthMethod::Personal,
                None,
                None,
            ),
            plan_tier: PlanTier::Ultra,
            reported_by_machine: Some("old-mac".into()),
            quota: stale_quota,
            e2ee_blob: None,
            e2ee_key_id: None,
            e2ee_updated_at: None,
            created_at: now - Duration::days(2),
            updated_at: now - Duration::hours(17),
        },
        ServerAccountRecord {
            id: "id-fresh".into(),
            owner_user: "dev@example.com".into(),
            alias: "fresh-active".into(),
            label: None,
            identity: AccountIdentity::new(
                None,
                Some("fresh@example.com".into()),
                None,
                AuthMethod::Personal,
                None,
                None,
            ),
            plan_tier: PlanTier::Ultra,
            reported_by_machine: Some("mac-mini".into()),
            quota: fresh_quota,
            e2ee_blob: None,
            e2ee_key_id: None,
            e2ee_updated_at: None,
            created_at: now - Duration::days(2),
            updated_at: now - Duration::minutes(1),
        },
    ];

    let snap = DashboardSnapshot {
        accounts: &accounts,
        leases: &[],
        machines: &[],
        audit: &[],
        store_mode: "memory",
        public_url: "https://agyctl.example.com",
        server_time: now,
    };
    let ctx = DashboardContext {
        signed_in_user: Some("dev@example.com"),
        csrf_token: "csrf",
        enroll_code: None,
        enroll_machine_name: None,
        notice: None,
        error: None,
    };

    let html = render_dashboard_html(&snap, &ctx);
    assert!(
        html.contains("Use fresh-active"),
        "expected fresh-active to beat stale-ghost as Recommended Next"
    );
    assert!(!html.contains("Use stale-ghost"));
}
