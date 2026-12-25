use chrono::{Duration, Utc};
use tempfile::TempDir;

use agyctl::agy_args::{
    ParsedAgyArgs, apply_overage_guard, apply_skip_permissions_policy, build_recovery_args,
    prepare_launch_args,
};
use agyctl::auth::AuthMethod;
use agyctl::config::AppPaths;
use agyctl::error::QuotaError;
use agyctl::quota::fetch::{
    apply_quota_summary_json, parse_agy_credits_json, parse_agy_usage_json,
};
use agyctl::quota::{
    AccountCandidate, BankedReset, QuotaBucket, QuotaDemand, QuotaSnapshot, SelectionPolicy,
    select_best_account,
};
use agyctl::statusline::{format_prompt_line, ingest_payload, read_cache};
use agyctl::store::{ActiveSource, PlanTier};

fn bucket(id: &str, frac: f64) -> QuotaBucket {
    QuotaBucket {
        id: id.to_string(),
        window: if id.contains("weekly") {
            "weekly"
        } else {
            "5h"
        }
        .to_string(),
        remaining_fraction: frac,
        reset_time: Some(Utc::now() + Duration::days(3)),
    }
}

fn candidate(
    alias: &str,
    tier: PlanTier,
    auth: AuthMethod,
    gem_5h: f64,
    p3_5h: f64,
    credits: Option<i64>,
    leases: usize,
) -> AccountCandidate {
    AccountCandidate {
        alias: alias.to_string(),
        label: None,
        email: Some(format!("{alias}@example.com")),
        source: ActiveSource::Local,
        reported_by_machine: None,
        auth_method: auth,
        plan_tier: tier.clone(),
        snapshot: QuotaSnapshot {
            gemini_5h: Some(bucket("gemini-5h", gem_5h)),
            gemini_weekly: Some(bucket("gemini-weekly", gem_5h)),
            third_party_5h: Some(bucket("3p-5h", p3_5h)),
            third_party_weekly: Some(bucket("3p-weekly", p3_5h)),
            remaining_credits: credits,
            banked_resets: Vec::new(),
            cloudaicompanion_project: None,
            plan_tier: tier,
            gemini_admin_managed: false,
            fetched_at: Some(Utc::now()),
            error: None,
        },
        active_leases: leases,
    }
}

#[test]
fn parses_official_agy_usage_and_credits_json() {
    let usage_raw = r#"{"conversation_id":"","status":"SUCCESS","command":{"name":"usage","data":{"groups":[{"name":"Gemini Models","buckets":[{"id":"gemini-weekly","window":"weekly","remaining_fraction":0.95,"reset_time":"2026-12-12T21:51:29Z"},{"id":"gemini-5h","window":"5h","remaining_fraction":0.82,"reset_time":"2026-12-06T02:51:29Z"}]},{"name":"Claude and GPT models","buckets":[{"id":"3p-weekly","window":"weekly","remaining_fraction":1.0,"reset_time":"1970-01-01T00:00:00Z"},{"id":"3p-5h","window":"5h","remaining_fraction":0.40,"reset_time":"2026-12-06T02:51:29Z"}]}]}}}"#;
    let snap = parse_agy_usage_json(usage_raw).expect("parse usage");
    assert_eq!(snap.gemini_weekly.unwrap().remaining_pct(), 95);
    assert_eq!(snap.gemini_5h.unwrap().remaining_pct(), 82);
    assert_eq!(snap.third_party_5h.unwrap().remaining_pct(), 40);

    let credits_raw =
        r#"{"status":"SUCCESS","command":{"name":"credits","data":{"remaining_credits":42}}}"#;
    assert_eq!(parse_agy_credits_json(credits_raw).unwrap(), 42);
}

#[test]
fn bucket_and_orchestrator_aware_selection_respects_billing_guards() {
    // Account A has 95% Gemini left, 0% Claude left.
    // Account B has 20% Gemini left, 90% Claude left.
    // Account C is Free tier (no 3P models).
    let pool = vec![
        candidate(
            "gem-rich",
            PlanTier::Ultra,
            AuthMethod::Personal,
            0.95,
            0.0,
            None,
            0,
        ),
        candidate(
            "claude-rich",
            PlanTier::Ultra,
            AuthMethod::Personal,
            0.20,
            0.90,
            None,
            0,
        ),
        candidate(
            "free-acct",
            PlanTier::Free,
            AuthMethod::Personal,
            1.0,
            1.0,
            None,
            0,
        ),
    ];

    // Gemini prompt -> picks gem-rich.
    let gem_pick = select_best_account(
        &pool,
        &SelectionPolicy {
            demand: QuotaDemand::GeminiOnly,
            allow_billing: false,
            allow_overage: false,
            allow_resets: false,
            exclude_aliases: vec![],
        },
    )
    .unwrap();
    assert_eq!(gem_pick.alias, "gem-rich");

    // Claude Opus prompt -> picks claude-rich (ignores gem-rich with 0% 3P and free-acct).
    let claude_pick = select_best_account(
        &pool,
        &SelectionPolicy {
            demand: QuotaDemand::ThirdPartyPrimary,
            allow_billing: false,
            allow_overage: false,
            allow_resets: false,
            exclude_aliases: vec![],
        },
    )
    .unwrap();
    assert_eq!(claude_pick.alias, "claude-rich");

    // Exhausted pool with AI credits refuses unless allow_overage=true.
    let exhausted_with_credits = vec![candidate(
        "ultra-credits",
        PlanTier::Ultra,
        AuthMethod::Personal,
        0.0,
        0.0,
        Some(120),
        0,
    )];
    let err = select_best_account(
        &exhausted_with_credits,
        &SelectionPolicy {
            demand: QuotaDemand::GeminiOnly,
            allow_billing: true, // billing must NOT imply overage!
            allow_overage: false,
            allow_resets: false,
            exclude_aliases: vec![],
        },
    )
    .unwrap_err();
    assert!(matches!(err, QuotaError::OverageApprovalRequired { .. }));

    let ok_overage = select_best_account(
        &exhausted_with_credits,
        &SelectionPolicy {
            demand: QuotaDemand::GeminiOnly,
            allow_billing: false,
            allow_overage: true,
            allow_resets: false,
            exclude_aliases: vec![],
        },
    )
    .unwrap();
    assert!(ok_overage.used_overage);

    // Usage-based PAYG account refuses unless allow_billing=true.
    let payg_only = vec![candidate(
        "gcp-payg",
        PlanTier::GcpPayg,
        AuthMethod::GcpPayg,
        1.0,
        1.0,
        None,
        0,
    )];
    let err = select_best_account(
        &payg_only,
        &SelectionPolicy {
            demand: QuotaDemand::GeminiOnly,
            allow_billing: false,
            allow_overage: true, // overage must NOT imply PAYG billing!
            allow_resets: false,
            exclude_aliases: vec![],
        },
    )
    .unwrap_err();
    assert!(matches!(err, QuotaError::BillingApprovalRequired { .. }));
}

#[test]
fn agy_args_overage_guard_and_model_demand_inference() {
    let args = vec![
        "--model".to_string(),
        "claude-opus-5-5-high".to_string(),
        "--settings".to_string(),
        r#"{"verbosity":"low","useG1Credits":true}"#.to_string(),
    ];
    let parsed = ParsedAgyArgs::parse(&args);
    assert_eq!(parsed.quota_demand(None), QuotaDemand::ThirdPartyPrimary);

    let guarded = apply_overage_guard(&args, false);
    let joined = guarded.join(" ");
    assert!(joined.contains(r#""useG1Credits":false"#));
    assert!(joined.contains(r#""verbosity":"low""#));

    let recovered = build_recovery_args(&args, "conv-123", "resume now", false, false);
    assert!(recovered.contains(&"--conversation".to_string()));
    assert!(recovered.contains(&"conv-123".to_string()));
    assert!(!recovered.contains(&"--dangerously-skip-permissions".to_string()));
}

#[test]
fn agy_args_skip_permissions_is_opt_in_and_preserves_explicit_safety_flags() {
    let base: Vec<String> = vec!["--model", "gemini-4-neon-high", "-p", "--sandbox"]
        .into_iter()
        .map(String::from)
        .collect();

    // Default (skip_permissions=false) leaves args unchanged.
    assert_eq!(apply_skip_permissions_policy(&base, false), base);

    // Opt-in injects `--dangerously-skip-permissions` even when `-p` value is "--sandbox".
    let opted_in = apply_skip_permissions_policy(&base, true);
    assert_eq!(opted_in[0], "--dangerously-skip-permissions");
    assert_eq!(&opted_in[1..], &base[..]);

    // Idempotent when `--dangerously-skip-permissions` is already present.
    assert_eq!(apply_skip_permissions_policy(&opted_in, true), opted_in);

    // Explicit caller `--sandbox` or `--dangerously-skip-permissions=false` is always preserved.
    for explicit in [
        vec!["--sandbox", "--model", "gemini-4-neon-high"],
        vec!["--sandbox=true", "--model", "gemini-4-neon-high"],
        vec!["--dangerously-skip-permissions=false", "-p", "hi"],
    ] {
        let owned: Vec<String> = explicit.into_iter().map(String::from).collect();
        assert_eq!(apply_skip_permissions_policy(&owned, true), owned);
    }

    // Text after `--` is positional, not a safety flag, so opt-in still applies.
    let with_dd: Vec<String> = vec!["--model", "gemini-4-neon-high", "--", "--sandbox"]
        .into_iter()
        .map(String::from)
        .collect();
    let with_dd_out = apply_skip_permissions_policy(&with_dd, true);
    assert_eq!(with_dd_out[0], "--dangerously-skip-permissions");
    assert_eq!(&with_dd_out[1..], &with_dd[..]);

    // Recovery inserts `--conversation` and `-i` BEFORE `--`.
    let recovered = build_recovery_args(&with_dd, "conv-99", "resume now", false, true);
    let dd_pos = recovered.iter().position(|a| a == "--").unwrap();
    let conv_pos = recovered
        .iter()
        .position(|a| a == "--conversation")
        .unwrap();
    assert!(conv_pos < dd_pos);
    assert_eq!(recovered[dd_pos + 1], "--sandbox");
    assert_eq!(recovered[0], "--dangerously-skip-permissions");

    // Non-session subcommands stay untouched even when opted in.
    for sub in ["usage", "models", "mcp", "server", "--version", "help"] {
        let sub_args = vec![sub.to_string(), "--json".to_string()];
        assert_eq!(prepare_launch_args(&sub_args, false, true), sub_args);
    }
}

#[test]
fn statusline_passive_ingest_writes_cache_and_formats_prompt() {
    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_roots(
        tmp.path().to_path_buf(),
        tmp.path().join(".agyctl"),
        tmp.path().join(".gemini"),
    );
    let payload = r#"{
        "email": "dev@example.com",
        "plan_tier": "Ultra",
        "model": {"display_name": "Gemini 4 Neon (High)"},
        "agent_state": "idle",
        "quota": {
            "gemini-5h": {"remaining_fraction": 0.84},
            "gemini-weekly": {"remaining_fraction": 0.93, "reset_time": "2026-12-12T00:00:00Z"},
            "3p-5h": {"remaining_fraction": 0.70},
            "3p-weekly": {"remaining_fraction": 0.90}
        },
        "cost": {"total_usd": 0.42}
    }"#;
    let tui_line = ingest_payload(&paths, payload, Some("ultra-1".into())).expect("ingest");
    assert!(tui_line.contains("ultra-1"));
    assert!(tui_line.contains("gem 84%/93%"));
    assert!(tui_line.contains("3p 70%/90%"));

    let cached = read_cache(&paths).expect("cache persisted");
    let prompt = format_prompt_line(&cached, Utc::now());
    assert!(prompt.contains("ultra-1"));
    assert!(prompt.contains("gem 84%/93%"));
}

#[test]
fn banked_resets_enforce_exhaustion_soonest_expiry_and_separate_approval() {
    let summary_json = serde_json::json!({
        "groups": [
            {
                "displayName": "Gemini Models",
                "buckets": [
                    { "bucketId": "gemini-5h", "window": "5h", "remainingFraction": 0.0 },
                    { "bucketId": "gemini-weekly", "window": "weekly", "remainingFraction": 0.5 }
                ]
            }
        ],
        "bankedResets": [
            {
                "resetId": "reset-later",
                "bucketIds": ["gemini-5h"],
                "claimable": true,
                "expireTime": "2026-12-20T00:00:00Z",
                "remainingCount": 1
            },
            {
                "resetId": "reset-sooner",
                "bucketIds": ["gemini-5h"],
                "claimable": true,
                "expireTime": "2026-12-10T00:00:00Z",
                "remainingCount": 1
            }
        ]
    });
    let mut snap = QuotaSnapshot::default();
    apply_quota_summary_json(&mut snap, &summary_json);
    assert_eq!(snap.total_banked_resets(), 2);
    assert_eq!(snap.eligible_banked_resets(), 2);

    // Must pick soonest-expiring eligible reset.
    let chosen = snap.select_soonest_eligible_reset(None).unwrap();
    assert_eq!(chosen.reset_id, "reset-sooner");

    // Must refuse redemption if window is NOT exhausted!
    let mut healthy = snap.clone();
    healthy.gemini_5h = Some(bucket("gemini-5h", 0.5));
    assert!(healthy.select_soonest_eligible_reset(None).is_err());

    // Selection requires `--allow-resets` (neither `--allow-billing` nor `--allow-overage` implies it).
    let mut acct = candidate(
        "ultra-reset",
        PlanTier::Ultra,
        AuthMethod::Personal,
        0.0,
        1.0,
        None,
        0,
    );
    acct.snapshot.banked_resets = vec![BankedReset {
        reset_id: "reset-sooner".into(),
        display_label: Some("5h reset".into()),
        bucket_ids: vec!["gemini-5h".into()],
        claimable: true,
        ineligible_reason: None,
        expire_time: Some(Utc::now() + Duration::days(2)),
        remaining_count: 1,
    }];

    let err = select_best_account(
        std::slice::from_ref(&acct),
        &SelectionPolicy {
            demand: QuotaDemand::GeminiOnly,
            allow_billing: true,
            allow_overage: true,
            allow_resets: false,
            exclude_aliases: vec![],
        },
    )
    .unwrap_err();
    assert!(matches!(err, QuotaError::ResetApprovalRequired { .. }));

    let ok = select_best_account(
        &[acct],
        &SelectionPolicy {
            demand: QuotaDemand::GeminiOnly,
            allow_billing: false,
            allow_overage: false,
            allow_resets: true,
            exclude_aliases: vec![],
        },
    )
    .unwrap();
    assert_eq!(ok.redeem_reset_id.as_deref(), Some("reset-sooner"));
}

#[test]
fn aicode_summary_response_parses_dual_pools_and_manual_claimable_resets() {
    let aicode_json = serde_json::json!({
        "summary": {
            "response": {
                "groups": [
                    {
                        "displayName": "Gemini Models",
                        "buckets": [
                            {
                                "bucketId": "gemini-weekly",
                                "window": "weekly",
                                "remainingFraction": 0.43,
                                "resetTime": "2026-12-12T21:51:29Z"
                            },
                            {
                                "bucketId": "gemini-5h",
                                "window": "5h",
                                "remainingFraction": 0.65,
                                "resetTime": "2026-12-07T08:51:29Z"
                            }
                        ]
                    },
                    {
                        "displayName": "Claude and GPT models",
                        "buckets": [
                            {
                                "bucketId": "3p-weekly",
                                "window": "weekly",
                                "remainingFraction": 1.0
                            },
                            {
                                "bucketId": "3p-5h",
                                "window": "5h",
                                "remainingFraction": 1.0
                            }
                        ]
                    }
                ],
                "bankedResets": [
                    {
                        "resetId": "reset-ready",
                        "displayLabel": "Gemini 5h reset",
                        "bucketIds": ["gemini-5h"],
                        "claimable": true,
                        "ineligibleReason": "BANKED_QUOTA_RESET_INELIGIBLE_REASON_UNSPECIFIED",
                        "expireTime": "2026-12-10T00:00:00Z",
                        "remainingCount": 1
                    },
                    {
                        "resetId": "reset-standby",
                        "displayLabel": "Weekly reset",
                        "bucketIds": ["gemini-weekly"],
                        "claimable": false,
                        "ineligibleReason": "USAGE_BELOW_THRESHOLD",
                        "expireTime": "2026-12-20T00:00:00Z",
                        "remainingCount": 2
                    }
                ]
            }
        }
    });

    let mut snap = QuotaSnapshot::default();
    apply_quota_summary_json(&mut snap, &aicode_json);
    assert_eq!(snap.gemini_weekly.as_ref().unwrap().remaining_pct(), 43);
    assert_eq!(snap.gemini_5h.as_ref().unwrap().remaining_pct(), 65);
    assert_eq!(
        snap.third_party_weekly.as_ref().unwrap().remaining_pct(),
        100
    );
    assert_eq!(snap.total_banked_resets(), 3);
    assert_eq!(snap.claimable_banked_resets(), 1);
    // Automatic recovery still requires exhaustion:
    assert_eq!(snap.eligible_banked_resets(), 0);
    assert!(snap.select_soonest_eligible_reset(None).is_err());
    // Explicit manual claim honors Google's `claimable: true`:
    let manual = snap.select_claimable_reset(None).unwrap();
    assert_eq!(manual.reset_id, "reset-ready");
    assert!(manual.ineligible_reason.is_none());
    // Standby reset reports clear human-readable reason:
    let err = snap
        .select_claimable_reset(Some("reset-standby"))
        .unwrap_err()
        .to_string();
    assert!(err.contains("Usage below threshold"));
}

#[test]
fn admin_managed_workspace_usage_selects_for_gemini_only_not_payg_3p() {
    let usage_json = r#"{
        "status": "SUCCESS",
        "command": {
            "name": "usage",
            "data": {
                "groups": [
                    {
                        "name": "Gemini Models",
                        "description": "Your Gemini usage draws from your quota, with optional pay-as-you-go overages managed by your administrator. Contact your administrator for usage details.",
                        "buckets": []
                    },
                    {
                        "name": "Third-Party Models",
                        "description": "Not included in base quota. Usage is billed pay-as-you-go. Contact your administrator for access.",
                        "buckets": []
                    }
                ]
            }
        }
    }"#;

    let snap = parse_agy_usage_json(usage_json).expect("parse workspace usage");
    assert!(snap.gemini_admin_managed);
    assert_eq!(snap.plan_tier, PlanTier::EnterpriseStandard);
    assert!(snap.gemini_5h.is_none());
    assert!(snap.third_party_5h.is_none());

    let exhausted_ultra = candidate(
        "ultra-1",
        PlanTier::Ultra,
        AuthMethod::Personal,
        0.0,
        0.0,
        None,
        0,
    );
    let workspace = AccountCandidate {
        alias: "amir".to_string(),
        label: None,
        email: Some("amir@sawmills.ai".to_string()),
        source: ActiveSource::Local,
        reported_by_machine: None,
        auth_method: AuthMethod::Personal,
        plan_tier: snap.plan_tier.clone(),
        snapshot: snap,
        active_leases: 0,
    };

    // Gemini demand falls back cleanly to admin-managed Workspace quota when Ultra is exhausted.
    let gemini_pick = select_best_account(
        &[exhausted_ultra.clone(), workspace.clone()],
        &SelectionPolicy {
            demand: QuotaDemand::GeminiOnly,
            allow_billing: false,
            allow_overage: false,
            allow_resets: false,
            exclude_aliases: vec![],
        },
    )
    .expect("select workspace for gemini");
    assert_eq!(gemini_pick.alias, "amir");
    assert!(!gemini_pick.used_billing);

    // 3P demand must NOT silently bill pay-as-you-go on the Workspace account.
    let p3_err = select_best_account(
        &[exhausted_ultra, workspace],
        &SelectionPolicy {
            demand: QuotaDemand::ThirdPartyPrimary,
            allow_billing: false,
            allow_overage: false,
            allow_resets: false,
            exclude_aliases: vec![],
        },
    )
    .unwrap_err();
    assert!(matches!(p3_err, QuotaError::NoEligibleAccount { .. }));
}
