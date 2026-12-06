use std::fs;

use tempfile::TempDir;

use agyctl::config::AppPaths;
use agyctl::quota::QuotaGroup;
use agyctl::relay::ca::{RelayCa, is_intercepted_host};
use agyctl::relay::classify::{FailureClass, RetryAdvice, classify_response};
use agyctl::relay::rewrite_request_head;
use agyctl::state_cap::{StateCapConfig, run_state_cap};

#[test]
fn relay_ca_generates_root_and_caches_per_host_leaf_configs() {
    let tmp = TempDir::new().unwrap();
    let ca_dir = tmp.path().join("ca");
    let ca = RelayCa::load_or_create(&ca_dir).expect("create CA");
    assert!(ca.cert_path().exists());

    let cfg1 = ca
        .server_config_for_host("daily-cloudcode-pa.googleapis.com")
        .expect("leaf cert");
    let cfg2 = ca
        .server_config_for_host("daily-cloudcode-pa.googleapis.com")
        .expect("cached leaf cert");
    assert!(std::sync::Arc::ptr_eq(&cfg1, &cfg2));

    assert!(is_intercepted_host("daily-cloudcode-pa.googleapis.com"));
    assert!(is_intercepted_host("www.googleapis.com"));
    assert!(!is_intercepted_host("github.com"));
    assert!(!is_intercepted_host("crates.io"));
}

#[test]
fn relay_rewrites_bearer_header_and_classifies_google_failures() {
    let raw = "POST /v1internal:loadCodeAssist HTTP/1.1\r\nHost: daily-cloudcode-pa.googleapis.com\r\nAuthorization: Bearer old-token\r\nConnection: keep-alive\r\nContent-Length: 2\r\n\r\n";
    let (path, rewritten) = rewrite_request_head(raw, Some("fresh-leased-token"));
    assert_eq!(path, "/v1internal:loadCodeAssist");
    assert!(rewritten.contains("Authorization: Bearer fresh-leased-token\r\n"));
    assert!(!rewritten.contains("old-token"));
    assert!(rewritten.contains("Connection: close\r\n"));

    let c1 = classify_response(
        429,
        None,
        "RESOURCE_EXHAUSTED: 5-hour Claude quota exhausted",
    );
    assert_eq!(c1.class, FailureClass::Quota5hExhausted);
    assert_eq!(
        c1.advice,
        RetryAdvice::FailoverAccount {
            group: Some(QuotaGroup::ThirdParty)
        }
    );

    let c2 = classify_response(429, Some(12), "RESOURCE_EXHAUSTED: per-minute rate limit");
    assert_eq!(c2.class, FailureClass::RpmRateLimit);
    assert_eq!(c2.advice, RetryAdvice::RetryAfterSeconds(12));

    let c3 = classify_response(503, None, "UNAVAILABLE: model overloaded");
    assert_eq!(c3.class, FailureClass::ModelOverload503);

    let c4 = classify_response(401, None, "UNAUTHENTICATED");
    assert_eq!(c4.class, FailureClass::AuthExpired401);
    assert_eq!(c4.advice, RetryAdvice::RenewLogin);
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
