//! Storage trait and domain records for `agyctl-central`.

pub mod memory;
pub mod postgres;

use std::future::Future;
use std::pin::Pin;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::auth::identity::AccountIdentity;
use crate::error::CentralError;
use crate::quota::{QuotaGroup, QuotaSnapshot};
use crate::store::PlanTier;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Encrypted server account row owned by one company user.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerAccountRecord {
    pub id: String,
    pub owner_user: String,
    pub alias: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    pub identity: AccountIdentity,
    pub plan_tier: PlanTier,
    /// Encrypted `AntigravityKeyringEnvelope` (`v1:...`).
    pub encrypted_envelope: String,
    #[serde(default)]
    pub quota: QuotaSnapshot,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Enrolled developer/devbox machine record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MachineRecord {
    pub id: String,
    pub owner_user: String,
    pub name: String,
    pub token_hash: String,
    pub created_at: DateTime<Utc>,
    pub last_seen_at: DateTime<Utc>,
    pub revoked: bool,
}

/// Pending device-code SSO enrollment challenge.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnrollmentChallenge {
    pub code: String,
    pub user_code: String,
    pub machine_name: String,
    pub approved_user: Option<String>,
    pub issued_token: Option<String>,
    pub expires_at: DateTime<Utc>,
}

/// Time-bounded account loan from lender to borrower with backoff policy.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoanRecord {
    pub id: String,
    pub account_id: String,
    pub alias: String,
    pub lender_user: String,
    pub borrower_user: String,
    pub expires_at: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
    pub ended_at: Option<DateTime<Utc>>,
}

/// Soft lane/swarm lease reserving an account + quota group for a worker.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SoftLeaseRecord {
    pub id: String,
    pub account_id: String,
    pub alias: String,
    pub holder_user: String,
    pub holder_machine: String,
    pub lane_id: String,
    pub group: QuotaGroup,
    pub expires_at: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
}

/// Audit log record for loans, renewals, and revocations.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEvent {
    pub id: String,
    pub timestamp: DateTime<Utc>,
    pub actor: String,
    pub action: String,
    pub target: String,
    pub detail: String,
}

/// Persistence contract implemented by both `PostgresStore` (production HA) and `MemoryStore` (tests/dev).
pub trait CentralStore: Send + Sync {
    fn store_mode(&self) -> &'static str;
    fn check_ready(&self) -> BoxFuture<'_, Result<(), CentralError>>;

    // Machines & enrollment
    fn create_enrollment(&self, ch: EnrollmentChallenge)
    -> BoxFuture<'_, Result<(), CentralError>>;
    fn get_enrollment(
        &self,
        code: &str,
    ) -> BoxFuture<'_, Result<Option<EnrollmentChallenge>, CentralError>>;
    fn approve_enrollment(
        &self,
        user_code: &str,
        owner_user: &str,
        machine: MachineRecord,
        raw_token: &str,
    ) -> BoxFuture<'_, Result<MachineRecord, CentralError>>;
    fn authenticate_machine(
        &self,
        token_hash: &str,
    ) -> BoxFuture<'_, Result<Option<MachineRecord>, CentralError>>;
    fn list_machines(
        &self,
        owner_user: &str,
    ) -> BoxFuture<'_, Result<Vec<MachineRecord>, CentralError>>;
    fn revoke_machine(
        &self,
        owner_user: &str,
        machine_id: &str,
    ) -> BoxFuture<'_, Result<(), CentralError>>;

    // Server accounts
    fn upsert_account(
        &self,
        record: ServerAccountRecord,
    ) -> BoxFuture<'_, Result<ServerAccountRecord, CentralError>>;
    fn list_accounts_for_user(
        &self,
        user: &str,
    ) -> BoxFuture<'_, Result<Vec<ServerAccountRecord>, CentralError>>;
    fn list_all_accounts(&self) -> BoxFuture<'_, Result<Vec<ServerAccountRecord>, CentralError>>;
    fn get_account_by_alias(
        &self,
        owner_user: &str,
        alias: &str,
    ) -> BoxFuture<'_, Result<Option<ServerAccountRecord>, CentralError>>;
    fn get_account_by_id(
        &self,
        account_id: &str,
    ) -> BoxFuture<'_, Result<Option<ServerAccountRecord>, CentralError>>;
    fn rename_account(
        &self,
        owner_user: &str,
        old_alias: &str,
        new_alias: &str,
    ) -> BoxFuture<'_, Result<ServerAccountRecord, CentralError>>;
    fn set_account_label(
        &self,
        owner_user: &str,
        alias: &str,
        label: Option<String>,
    ) -> BoxFuture<'_, Result<ServerAccountRecord, CentralError>>;
    fn delete_account(
        &self,
        owner_user: &str,
        alias: &str,
    ) -> BoxFuture<'_, Result<(), CentralError>>;
    fn update_account_quota(
        &self,
        account_id: &str,
        quota: QuotaSnapshot,
    ) -> BoxFuture<'_, Result<(), CentralError>>;

    // Refresh owner advisory lease
    fn try_acquire_refresh_lease(
        &self,
        account_id: &str,
    ) -> BoxFuture<'_, Result<bool, CentralError>>;
    fn release_refresh_lease(&self, account_id: &str) -> BoxFuture<'_, Result<(), CentralError>>;

    // Loans
    fn create_loan(&self, loan: LoanRecord) -> BoxFuture<'_, Result<LoanRecord, CentralError>>;
    fn list_loans_for_user(
        &self,
        user: &str,
    ) -> BoxFuture<'_, Result<Vec<LoanRecord>, CentralError>>;
    fn end_loan(&self, actor: &str, loan_id: &str) -> BoxFuture<'_, Result<(), CentralError>>;

    // Soft swarm / multi-lane leases
    fn acquire_soft_lease(
        &self,
        lease: SoftLeaseRecord,
    ) -> BoxFuture<'_, Result<SoftLeaseRecord, CentralError>>;
    fn list_active_leases(&self) -> BoxFuture<'_, Result<Vec<SoftLeaseRecord>, CentralError>>;
    fn release_soft_lease(&self, lease_id: &str) -> BoxFuture<'_, Result<(), CentralError>>;

    // Audit trail
    fn record_audit(&self, event: AuditEvent) -> BoxFuture<'_, Result<(), CentralError>>;
    fn list_audit(
        &self,
        actor: &str,
        limit: usize,
    ) -> BoxFuture<'_, Result<Vec<AuditEvent>, CentralError>>;
}
