use std::fs;

use chrono::{Duration, Utc};
use tempfile::TempDir;

use agyctl::auth::AuthMethod;
use agyctl::auth::identity::AccountIdentity;
use agyctl::auth::{AntigravityKeyringEnvelope, OAuthToken};
use agyctl::config::AppPaths;
use agyctl::isolated_home::{
    AGY_GEMINI_UNIFIED_SESSION_FILE, AGY_OAUTH_TOKEN_FILE, AGY_OAUTH_TOKEN_FILE_UNIFIED,
    AGY_OAUTH_TOKEN_UNIFIED_SESSION_FILE, capture_rotated_token, provision_exec_home,
    provision_login_home,
};
use agyctl::state_cap::{StateCapConfig, run_state_cap};
use agyctl::store::{PlanTier, ProfileStore, SaveOptions};

fn make_envelope(email: &str, access: &str, exp_mins: i64) -> AntigravityKeyringEnvelope {
    AntigravityKeyringEnvelope {
        token: OAuthToken {
            access_token: access.to_string(),
            token_type: "Bearer".to_string(),
            refresh_token: format!("1//refresh-{email}"),
            expiry: Some(Utc::now() + Duration::minutes(exp_mins)),
            expires_in: Some(3600),
        },
        auth_method: "consumer".to_string(),
        id_token_email: email.to_string(),
        writer_id: "test".to_string(),
        unified: None,
    }
}

#[test]
fn isolated_exec_home_seeds_token_symlinks_config_and_captures_rotation() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let agyctl_home = home.join(".agyctl");
    let gemini_home = home.join(".gemini");
    fs::create_dir_all(home.join(".ssh")).unwrap();
    fs::write(home.join(".gitconfig"), "[user]\nname = Test\n").unwrap();
    fs::create_dir_all(gemini_home.join("config")).unwrap();
    fs::write(gemini_home.join("config").join("mcp_config.json"), "{}").unwrap();
    fs::create_dir_all(gemini_home.join("antigravity-cli")).unwrap();
    fs::write(
        gemini_home.join("antigravity-cli").join("settings.json"),
        r#"{"model":"gemini-3-pro"}"#,
    )
    .unwrap();
    // Put host token files and a daemon dir to ensure none of them are symlinked into the isolated home.
    fs::write(
        gemini_home
            .join("antigravity-cli")
            .join(AGY_OAUTH_TOKEN_FILE),
        r#"{"id_token_email":"host@example.com"}"#,
    )
    .unwrap();
    fs::write(
        gemini_home.join("jetski-standalone-oauth-token"),
        r#"{"id_token_email":"host-standalone@example.com"}"#,
    )
    .unwrap();
    fs::create_dir_all(gemini_home.join("antigravity-cli").join("daemon")).unwrap();

    let paths = AppPaths::from_roots(home.clone(), agyctl_home, gemini_home);
    let store = ProfileStore::new(paths.clone());

    let env_v1 = make_envelope("work@example.com", "ya29.v1", 30);
    store
        .save_profile(
            "work",
            None,
            AccountIdentity::new(
                None,
                Some("work@example.com".into()),
                Some("example.com".into()),
                AuthMethod::Personal,
                None,
                None,
            ),
            PlanTier::Ultra,
            env_v1.clone(),
            SaveOptions {
                allow_adopt: false,
                redirect_existing: false,
            },
        )
        .unwrap();

    let exec_home = provision_exec_home(&paths, "work", &env_v1).expect("provision_exec_home");

    // Token file is a real file (not a symlink) holding only work's token.
    assert!(exec_home.token_file.exists());
    assert!(
        !exec_home
            .token_file
            .symlink_metadata()
            .unwrap()
            .file_type()
            .is_symlink()
    );
    let seeded = exec_home.read_token().unwrap().unwrap();
    assert_eq!(seeded.id_token_email, "work@example.com");
    assert_eq!(seeded.token.access_token, "ya29.v1");

    // Standalone token file and shared daemon directory must NOT be symlinked across accounts.
    assert!(
        exec_home
            .gemini_dir
            .join("jetski-standalone-oauth-token")
            .symlink_metadata()
            .is_err()
    );
    assert!(
        exec_home
            .gemini_dir
            .join("antigravity-cli")
            .join("daemon")
            .symlink_metadata()
            .is_err()
    );

    // Non-auth entries (.gitconfig, .ssh, .gemini/config, settings.json) are shared via symlinks.
    assert!(exec_home.home_dir.join(".gitconfig").exists());
    assert!(exec_home.home_dir.join(".ssh").exists());
    assert!(
        exec_home
            .gemini_dir
            .join("config")
            .join("mcp_config.json")
            .exists()
    );
    assert!(
        exec_home
            .gemini_dir
            .join("antigravity-cli")
            .join("settings.json")
            .exists()
    );

    // Simulate unmodified `agy` rotating the token in place -> capture_rotated_token persists it!
    let env_v2 = make_envelope("work@example.com", "ya29.v2-rotated", 60);
    fs::write(&exec_home.token_file, serde_json::to_vec(&env_v2).unwrap()).unwrap();
    capture_rotated_token(&paths, "work", &exec_home);

    let updated = store.get("work").unwrap();
    assert_eq!(updated.envelope.token.access_token, "ya29.v2-rotated");

    // Stale token never overwrites fresher saved token.
    let env_old = make_envelope("work@example.com", "ya29.stale", 10);
    fs::write(&exec_home.token_file, serde_json::to_vec(&env_old).unwrap()).unwrap();
    capture_rotated_token(&paths, "work", &exec_home);
    assert_eq!(
        store.get("work").unwrap().envelope.token.access_token,
        "ya29.v2-rotated"
    );

    // Login home has empty token slot so unmodified `agy` starts a fresh sign-in.
    let login_home = provision_login_home(&paths, "new-acct").expect("provision_login_home");
    assert!(!login_home.token_file.exists());
    assert!(!login_home.unified_token_file().exists());
    assert!(login_home.home_dir.join(".gitconfig").exists());
}

#[test]
fn isolated_home_supports_unified_token_storage_and_skips_host_unified_markers() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let agyctl_home = home.join(".agyctl");
    let gemini_home = home.join(".gemini");
    fs::create_dir_all(gemini_home.join("antigravity-cli")).unwrap();

    // Host unified token & session markers must never be symlinked into isolated homes.
    fs::write(gemini_home.join(AGY_GEMINI_UNIFIED_SESSION_FILE), "").unwrap();
    fs::write(
        gemini_home
            .join("antigravity-cli")
            .join(AGY_OAUTH_TOKEN_FILE_UNIFIED),
        r#"{"id_token_email":"host@example.com","unified":true}"#,
    )
    .unwrap();
    fs::write(
        gemini_home
            .join("antigravity-cli")
            .join(AGY_OAUTH_TOKEN_UNIFIED_SESSION_FILE),
        "",
    )
    .unwrap();

    let paths = AppPaths::from_roots(home, agyctl_home, gemini_home);
    let store = ProfileStore::new(paths.clone());

    let mut env_unified = make_envelope("work@sawmills.ai", "ya29.unified-v1", 45);
    env_unified.unified = Some(true);
    store
        .save_profile(
            "work",
            None,
            AccountIdentity::new(
                None,
                Some("work@sawmills.ai".into()),
                Some("sawmills.ai".into()),
                AuthMethod::Personal,
                None,
                None,
            ),
            PlanTier::Unknown,
            env_unified.clone(),
            SaveOptions {
                allow_adopt: false,
                redirect_existing: false,
            },
        )
        .unwrap();

    let exec_home = provision_exec_home(&paths, "work", &env_unified).expect("provision_exec_home");
    // Unified profiles seed both unified (agy 1.5.32+) and legacy (agy <= 1.5.31) token files.
    assert!(exec_home.unified_token_file().exists());
    assert!(exec_home.token_file.exists());
    assert!(
        exec_home
            .gemini_dir
            .join(AGY_GEMINI_UNIFIED_SESSION_FILE)
            .symlink_metadata()
            .is_err()
    );
    assert!(
        exec_home
            .gemini_dir
            .join("antigravity-cli")
            .join(AGY_OAUTH_TOKEN_UNIFIED_SESSION_FILE)
            .symlink_metadata()
            .is_err()
    );

    let seeded = exec_home.read_token().unwrap().unwrap();
    assert_eq!(seeded.id_token_email, "work@sawmills.ai");
    assert_eq!(seeded.unified, Some(true));

    // Rotating the unified token in place is captured monotonically back to the profile store.
    let mut env_v2 = make_envelope("work@sawmills.ai", "ya29.unified-v2", 90);
    env_v2.unified = Some(true);
    fs::write(
        exec_home.unified_token_file(),
        serde_json::to_vec(&env_v2).unwrap(),
    )
    .unwrap();
    capture_rotated_token(&paths, "work", &exec_home);
    let updated = store.get("work").unwrap();
    assert_eq!(updated.envelope.token.access_token, "ya29.unified-v2");
    assert_eq!(updated.envelope.unified, Some(true));

    // Provisioning a login home clears any pre-existing unified token/session files.
    let login_home = provision_login_home(&paths, "fresh").expect("provision_login_home");
    fs::write(
        login_home.unified_token_file(),
        serde_json::to_vec(&env_v2).unwrap(),
    )
    .unwrap();
    assert_eq!(
        login_home.read_token().unwrap().unwrap().id_token_email,
        "work@sawmills.ai"
    );
    let login_home_again = provision_login_home(&paths, "fresh").expect("re-provision_login_home");
    assert!(!login_home_again.unified_token_file().exists());
}

#[test]
fn state_cap_dry_run_and_apply_compresses_cold_logs() {
    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_roots(
        tmp.path().to_path_buf(),
        tmp.path().join(".agyctl"),
        tmp.path().join(".gemini"),
    );

    let log_dir = paths.agy_cli_logs_dir();
    fs::create_dir_all(&log_dir).unwrap();
    let big_log = log_dir.join("cli-old.log");
    fs::write(&big_log, "A".repeat(32_768)).unwrap();

    // Dry run reports candidate without deleting file.
    let dry = run_state_cap(
        &paths,
        &StateCapConfig {
            max_bytes: 1024,
            older_than_days: 0,
            apply: false,
        },
    )
    .unwrap();
    assert!(!dry.applied);
    assert_eq!(dry.compressed_files.len(), 1);
    assert!(big_log.exists());

    // Apply compresses in place.
    let applied = run_state_cap(
        &paths,
        &StateCapConfig {
            max_bytes: 1024,
            older_than_days: 0,
            apply: true,
        },
    )
    .unwrap();
    assert!(applied.applied);
    assert!(!big_log.exists());
    assert!(log_dir.join("cli-old.log.gz").exists());
    assert!(applied.total_bytes_after < applied.total_bytes_before);
}
