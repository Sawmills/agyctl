#![cfg(feature = "central")]

use agyctl::auth::AuthMethod;
use agyctl::auth::identity::AccountIdentity;
use agyctl::central::storage::postgres::PostgresStore;
use agyctl::central::storage::{
    AuditEvent, CentralStore, EnrollmentChallenge, LoanRecord, MachineRecord, ServerAccountRecord,
    SoftLeaseRecord,
};
use agyctl::quota::{QuotaBucket, QuotaGroup, QuotaSnapshot};
use agyctl::store::PlanTier;
use chrono::{Duration, Utc};
use uuid::Uuid;

#[tokio::test]
async fn postgres_store_full_roundtrip() {
    let Ok(db_url) = std::env::var("AGYCTL_TEST_DATABASE_URL") else {
        return;
    };

    let store = PostgresStore::connect_and_migrate(&db_url, None)
        .await
        .expect("connect_and_migrate");
    store.check_ready().await.expect("check_ready");

    let now = Utc::now();
    let user = format!("test-{}@sawmills.ai", Uuid::new_v4());
    let alias = format!("pg-{}", &Uuid::new_v4().to_string()[..8]);

    let mut quota = QuotaSnapshot {
        plan_tier: PlanTier::Pro,
        third_party_5h: Some(QuotaBucket {
            id: "3p-5h".to_string(),
            window: "5h".to_string(),
            remaining_fraction: 0.85,
            reset_time: Some(now + Duration::hours(3)),
        }),
        gemini_5h: Some(QuotaBucket {
            id: "gemini-5h".to_string(),
            window: "5h".to_string(),
            remaining_fraction: 0.95,
            reset_time: Some(now + Duration::hours(5)),
        }),
        ..QuotaSnapshot::default()
    };

    let acct = ServerAccountRecord {
        id: Uuid::new_v4().to_string(),
        owner_user: user.clone(),
        alias: alias.clone(),
        label: Some("Primary Pro".to_string()),
        identity: AccountIdentity::new(
            Some("sub-pg-1".to_string()),
            Some(user.clone()),
            Some("sawmills.ai".to_string()),
            AuthMethod::from_envelope_str("oauth-personal"),
            None,
            None,
        ),
        plan_tier: PlanTier::Pro,
        encrypted_envelope: "sealed-v1".to_string(),
        quota: quota.clone(),
        created_at: now,
        updated_at: now,
    };

    // 1. Insert account with JSONB identity + quota.
    let saved = store
        .upsert_account(acct.clone())
        .await
        .expect("upsert insert");
    assert_eq!(saved.id, acct.id);
    assert_eq!(saved.identity.email.as_deref(), Some(user.as_str()));
    assert_eq!(
        saved
            .quota
            .third_party_5h
            .as_ref()
            .map(|b| b.remaining_fraction),
        Some(0.85)
    );

    // 2. Update quota JSONB directly.
    quota.third_party_5h.as_mut().unwrap().remaining_fraction = 0.42;
    store
        .update_account_quota(&saved.id, quota.clone())
        .await
        .expect("update_account_quota");
    let loaded = store
        .get_account_by_id(&saved.id)
        .await
        .expect("get_account_by_id")
        .expect("account exists");
    assert_eq!(
        loaded
            .quota
            .third_party_5h
            .as_ref()
            .map(|b| b.remaining_fraction),
        Some(0.42)
    );

    // 3. Label + rename.
    let labeled = store
        .set_account_label(&user, &alias, Some("Updated".to_string()))
        .await
        .expect("set_account_label");
    assert_eq!(labeled.label.as_deref(), Some("Updated"));

    let renamed_alias = format!("{alias}-v2");
    let renamed = store
        .rename_account(&user, &alias, &renamed_alias)
        .await
        .expect("rename_account");
    assert_eq!(renamed.alias, renamed_alias);

    // 4. Enrollment + machine lifecycle.
    let code = Uuid::new_v4().to_string();
    let user_code = format!("PG-{}", Uuid::new_v4().to_string()[..6].to_uppercase());
    store
        .create_enrollment(EnrollmentChallenge {
            code: code.clone(),
            user_code: user_code.clone(),
            machine_name: "macbook-pg".to_string(),
            approved_user: None,
            issued_token: None,
            expires_at: now + Duration::minutes(10),
        })
        .await
        .expect("create_enrollment");
    let machine = store
        .approve_enrollment(
            &user_code,
            &user,
            MachineRecord {
                id: Uuid::new_v4().to_string(),
                owner_user: user.clone(),
                name: "fallback".to_string(),
                token_hash: Uuid::new_v4().to_string(),
                created_at: now,
                last_seen_at: now,
                revoked: false,
            },
            "raw-tok",
        )
        .await
        .expect("approve_enrollment");
    assert_eq!(machine.name, "macbook-pg");
    assert!(
        store
            .authenticate_machine(&machine.token_hash)
            .await
            .expect("auth")
            .is_some()
    );
    store
        .revoke_machine(&user, &machine.id)
        .await
        .expect("revoke_machine");

    // 5. Loan + soft lease + advisory lease + audit.
    let loan = store
        .create_loan(LoanRecord {
            id: Uuid::new_v4().to_string(),
            account_id: saved.id.clone(),
            alias: renamed_alias.clone(),
            lender_user: user.clone(),
            borrower_user: "borrower@sawmills.ai".to_string(),
            expires_at: now + Duration::hours(2),
            created_at: now,
            ended_at: None,
        })
        .await
        .expect("create_loan");
    assert_eq!(
        store
            .list_loans_for_user(&user)
            .await
            .expect("list_loans")
            .len(),
        1
    );
    store.end_loan(&user, &loan.id).await.expect("end_loan");

    let lease = store
        .acquire_soft_lease(SoftLeaseRecord {
            id: Uuid::new_v4().to_string(),
            account_id: saved.id.clone(),
            alias: renamed_alias.clone(),
            holder_user: user.clone(),
            holder_machine: machine.name.clone(),
            lane_id: "lane-1".to_string(),
            group: QuotaGroup::ThirdParty,
            expires_at: now + Duration::minutes(5),
            created_at: now,
        })
        .await
        .expect("acquire_soft_lease");
    store
        .release_soft_lease(&lease.id)
        .await
        .expect("release_soft_lease");

    assert!(
        store
            .try_acquire_refresh_lease(&saved.id)
            .await
            .expect("advisory lock")
    );
    store
        .release_refresh_lease(&saved.id)
        .await
        .expect("advisory unlock");

    store
        .record_audit(AuditEvent {
            id: Uuid::new_v4().to_string(),
            timestamp: now,
            actor: user.clone(),
            action: "account.add".to_string(),
            target: renamed_alias.clone(),
            detail: "postgres test".to_string(),
        })
        .await
        .expect("record_audit");
    assert_eq!(
        store.list_audit(&user, 10).await.expect("list_audit").len(),
        1
    );

    // 6. Soft-delete and resurrect same alias via ON CONFLICT.
    store
        .delete_account(&user, &renamed_alias)
        .await
        .expect("delete_account");
    assert!(
        store
            .get_account_by_alias(&user, &renamed_alias)
            .await
            .expect("get deleted")
            .is_none()
    );
    let mut revived = acct;
    revived.id = Uuid::new_v4().to_string();
    revived.alias = renamed_alias.clone();
    let resurrected = store
        .upsert_account(revived)
        .await
        .expect("resurrect upsert");
    assert_eq!(resurrected.id, saved.id);
    assert_eq!(resurrected.alias, renamed_alias);
}
