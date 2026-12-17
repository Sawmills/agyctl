use chrono::{Duration, Utc};
use tempfile::TempDir;

use agyctl::auth::identity::AccountIdentity;
use agyctl::auth::keyring::{KeyringBackend, MemoryKeyring};
use agyctl::auth::{AntigravityKeyringEnvelope, AuthMethod, GO_KEYRING_BASE64_PREFIX, OAuthToken};
use agyctl::config::AppPaths;
use agyctl::error::{IdentityError, StoreError};
use agyctl::store::{PlanTier, ProfileStore, SaveOptions};

fn make_paths(tmp: &TempDir) -> AppPaths {
    AppPaths::from_roots(
        tmp.path().to_path_buf(),
        tmp.path().join(".agyctl"),
        tmp.path().join(".gemini"),
    )
}

fn make_envelope(
    email: &str,
    access: &str,
    refresh: &str,
    exp_mins: i64,
) -> AntigravityKeyringEnvelope {
    AntigravityKeyringEnvelope {
        token: OAuthToken {
            access_token: access.to_string(),
            token_type: "Bearer".to_string(),
            refresh_token: refresh.to_string(),
            expiry: Some(Utc::now() + Duration::minutes(exp_mins)),
            expires_in: Some(3599),
        },
        auth_method: "consumer".to_string(),
        id_token_email: email.to_string(),
        writer_id: "test-writer".to_string(),
        unified: None,
    }
}

#[test]
fn keyring_envelope_roundtrip_and_access_only_strips_refresh() {
    let env = make_envelope("alice@example.com", "ya29.access", "1//0refresh", 45);
    let raw = env.encode_keyring_raw().expect("encode");
    assert!(raw.starts_with(GO_KEYRING_BASE64_PREFIX));

    let decoded = AntigravityKeyringEnvelope::decode_keyring_raw(&raw).expect("decode");
    assert_eq!(decoded, env);

    // Legacy "personal" / "oauth-personal" strings normalize to "consumer" on encode.
    let mut legacy = env.clone();
    legacy.auth_method = "oauth-personal".to_string();
    let legacy_raw = legacy.encode_keyring_raw().expect("encode legacy");
    let legacy_decoded =
        AntigravityKeyringEnvelope::decode_keyring_raw(&legacy_raw).expect("decode legacy");
    assert_eq!(legacy_decoded.auth_method, "consumer");

    let access_only = decoded.access_only();
    assert_eq!(access_only.token.access_token, "ya29.access");
    assert!(access_only.token.refresh_token.is_empty());
}

#[test]
fn store_enforces_composite_identity_freshness_and_offline_switch() {
    let tmp = TempDir::new().unwrap();
    let store = ProfileStore::new(make_paths(&tmp));
    let keyring = MemoryKeyring::empty();

    let id_alice = AccountIdentity::new(
        Some("sub-alice".into()),
        Some("alice@example.com".into()),
        None,
        AuthMethod::Personal,
        None,
        None,
    );
    let env1 = make_envelope("alice@example.com", "tok-v1", "ref-alice", 60);
    store
        .save_profile(
            "ultra-1",
            Some("primary".into()),
            id_alice.clone(),
            PlanTier::Ultra,
            env1,
            SaveOptions {
                allow_adopt: false,
                redirect_existing: false,
            },
        )
        .expect("save ultra-1");

    // Proven conflict: Bob cannot overwrite Alice's alias even with allow_adopt=true!
    let id_bob = AccountIdentity::new(
        Some("sub-bob".into()),
        Some("bob@example.com".into()),
        None,
        AuthMethod::Personal,
        None,
        None,
    );
    let err = store
        .save_profile(
            "ultra-1",
            None,
            id_bob.clone(),
            PlanTier::Ultra,
            make_envelope("bob@example.com", "tok-bob", "ref-bob", 90),
            SaveOptions {
                allow_adopt: true,
                redirect_existing: false,
            },
        )
        .unwrap_err();
    assert!(matches!(
        err,
        StoreError::Identity(IdentityError::Conflict { .. })
    ));

    // Stale token rejected even for same identity.
    let stale_err = store
        .save_profile(
            "ultra-1",
            None,
            id_alice.clone(),
            PlanTier::Ultra,
            make_envelope("alice@example.com", "tok-old", "ref-alice", 10),
            SaveOptions {
                allow_adopt: false,
                redirect_existing: false,
            },
        )
        .unwrap_err();
    assert!(matches!(stale_err, StoreError::StaleToken { .. }));

    // Duplicate account under new alias: save refuses, login redirects to existing alias.
    let dup_err = store
        .save_profile(
            "alice-dup",
            None,
            id_alice.clone(),
            PlanTier::Ultra,
            make_envelope("alice@example.com", "tok-v2", "ref-alice", 90),
            SaveOptions {
                allow_adopt: false,
                redirect_existing: false,
            },
        )
        .unwrap_err();
    assert!(matches!(
        dup_err,
        StoreError::Identity(IdentityError::DuplicateAccount { .. })
    ));

    let redirected = store
        .save_profile(
            "mistyped-alias",
            None,
            id_alice,
            PlanTier::Ultra,
            make_envelope("alice@example.com", "tok-v2", "ref-alice", 90),
            SaveOptions {
                allow_adopt: false,
                redirect_existing: true,
            },
        )
        .expect("login redirects to existing profile");
    assert_eq!(redirected.alias, "ultra-1");
    assert_eq!(redirected.envelope.token.access_token, "tok-v2");

    // Offline switch updates keyring + active pointer + history.
    store
        .switch_active_offline("ultra-1", &keyring, "test-switch")
        .expect("offline switch");
    assert_eq!(keyring.read_active().unwrap().token.access_token, "tok-v2");
    assert_eq!(
        store.read_active_pointer().unwrap().unwrap().alias,
        "ultra-1"
    );
    assert_eq!(store.read_history(10).unwrap().len(), 1);

    // Rename updates active pointer as well.
    store.rename("ultra-1", "ultra-main").unwrap();
    assert_eq!(
        store.read_active_pointer().unwrap().unwrap().alias,
        "ultra-main"
    );

    // Persisting a known plan_tier onto an Unknown profile works cleanly.
    let updated_tier = store.set_plan_tier("ultra-main", PlanTier::Pro).unwrap();
    assert_eq!(updated_tier.plan_tier, PlanTier::Pro);
    assert_eq!(store.get("ultra-main").unwrap().plan_tier, PlanTier::Pro);
}

#[test]
fn infer_alias_prefers_short_prefix_reuses_existing_and_disambiguates_domain() {
    use agyctl::store::infer_alias_from_email;

    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_roots(
        tmp.path().to_path_buf(),
        tmp.path().join(".agyctl"),
        tmp.path().join(".gemini"),
    );
    let store = ProfileStore::new(paths);

    let id_gmail = AccountIdentity::new(
        None,
        Some("amirjak@gmail.com".into()),
        Some("gmail.com".into()),
        AuthMethod::Personal,
        None,
        None,
    );
    assert_eq!(
        infer_alias_from_email("amirjak@gmail.com", &id_gmail, &[]).as_deref(),
        Some("amirjak")
    );

    // Once saved under a custom alias, re-saving the same identity reuses that alias.
    store
        .save_profile(
            "work-main",
            None,
            id_gmail.clone(),
            PlanTier::Ultra,
            make_envelope("amirjak@gmail.com", "tok-1", "ref-1", 60),
            SaveOptions {
                allow_adopt: false,
                redirect_existing: false,
            },
        )
        .unwrap();
    let existing = store.list().unwrap();
    assert_eq!(
        infer_alias_from_email("amirjak@gmail.com", &id_gmail, &existing).as_deref(),
        Some("work-main")
    );

    // When `amirjak` is taken by gmail, a distinct account with the same prefix gets `amirjak-sawmills`.
    store.rename("work-main", "amirjak").unwrap();
    let existing = store.list().unwrap();
    let id_work = AccountIdentity::new(
        None,
        Some("amirjak@sawmills.ai".into()),
        Some("sawmills.ai".into()),
        AuthMethod::Business,
        None,
        None,
    );
    assert_eq!(
        infer_alias_from_email("amirjak@sawmills.ai", &id_work, &existing).as_deref(),
        Some("amirjak-sawmills")
    );
}
