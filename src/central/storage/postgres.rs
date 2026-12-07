//! PostgreSQL HA `CentralStore` with TLS (RDS CA support) and advisory refresh-owner leases.

use std::path::Path;
use std::sync::Arc;

use chrono::Utc;
use sha2::{Digest, Sha256};
use tokio::sync::Mutex;
use tokio_postgres::Client;
use tokio_postgres::types::Json;

use crate::central::storage::{
    AuditEvent, BoxFuture, CentralStore, EnrollmentChallenge, LoanRecord, MachineRecord,
    ServerAccountRecord, SoftLeaseRecord,
};
use crate::error::CentralError;
use crate::quota::QuotaSnapshot;

const SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS agyctl_machines (
    id TEXT PRIMARY KEY,
    owner_user TEXT NOT NULL,
    name TEXT NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,
    created_at TIMESTAMPTZ NOT NULL,
    last_seen_at TIMESTAMPTZ NOT NULL,
    revoked BOOLEAN NOT NULL DEFAULT FALSE
);

CREATE TABLE IF NOT EXISTS agyctl_enrollments (
    code TEXT PRIMARY KEY,
    user_code TEXT NOT NULL UNIQUE,
    machine_name TEXT NOT NULL,
    approved_user TEXT,
    issued_token TEXT,
    expires_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS agyctl_accounts (
    id TEXT PRIMARY KEY,
    owner_user TEXT NOT NULL,
    alias TEXT NOT NULL,
    label TEXT,
    identity_json JSONB NOT NULL,
    plan_tier TEXT NOT NULL,
    encrypted_envelope TEXT NOT NULL,
    quota_json JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    deleted_at TIMESTAMPTZ,
    UNIQUE(owner_user, alias)
);

ALTER TABLE agyctl_accounts ADD COLUMN IF NOT EXISTS deleted_at TIMESTAMPTZ;

CREATE TABLE IF NOT EXISTS agyctl_loans (
    id TEXT PRIMARY KEY,
    account_id TEXT NOT NULL REFERENCES agyctl_accounts(id),
    alias TEXT NOT NULL,
    lender_user TEXT NOT NULL,
    borrower_user TEXT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    ended_at TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS agyctl_soft_leases (
    id TEXT PRIMARY KEY,
    account_id TEXT NOT NULL REFERENCES agyctl_accounts(id),
    alias TEXT NOT NULL,
    holder_user TEXT NOT NULL,
    holder_machine TEXT NOT NULL,
    lane_id TEXT NOT NULL,
    quota_group TEXT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    released_at TIMESTAMPTZ
);

ALTER TABLE agyctl_soft_leases ADD COLUMN IF NOT EXISTS released_at TIMESTAMPTZ;

CREATE TABLE IF NOT EXISTS agyctl_audit (
    id TEXT PRIMARY KEY,
    timestamp TIMESTAMPTZ NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT NOT NULL,
    detail TEXT NOT NULL
);
"#;

pub struct PostgresStore {
    client: Arc<Mutex<Client>>,
}

impl PostgresStore {
    /// Connect to PostgreSQL using TLS (`ca_file` optional for AWS RDS CA bundles) WITHOUT running DDL.
    /// Used by runtime server replicas whose DB role has DML-only privileges.
    pub async fn connect(conn_str: &str, ca_file: Option<&Path>) -> Result<Self, CentralError> {
        let mut root_store = rustls::RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

        if let Some(path) = ca_file {
            let pem_bytes = std::fs::read(path).map_err(|e| {
                CentralError::Storage(format!("read DB CA {}: {e}", path.display()))
            })?;
            let mut reader = std::io::Cursor::new(pem_bytes);
            let certs = parse_pem_certs(&mut reader)?;
            for cert in certs {
                root_store
                    .add(cert)
                    .map_err(|e| CentralError::Storage(format!("add DB CA cert: {e}")))?;
            }
        }

        let provider = crate::config::default_crypto_provider();
        let tls_cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| CentralError::Storage(e.to_string()))?
            .with_root_certificates(root_store)
            .with_no_client_auth();
        let tls = tokio_postgres_rustls::MakeRustlsConnect::new(tls_cfg);

        let (client, connection) = tokio_postgres::connect(conn_str, tls)
            .await
            .map_err(|e| CentralError::Storage(format!("postgres connect failed: {e}")))?;
        tokio::spawn(async move {
            let _ = connection.await;
        });

        Ok(Self {
            client: Arc::new(Mutex::new(client)),
        })
    }

    /// Connect to PostgreSQL as the schema-owner migrator role and apply idempotent schema DDL.
    pub async fn connect_and_migrate(
        conn_str: &str,
        ca_file: Option<&Path>,
    ) -> Result<Self, CentralError> {
        let store = Self::connect(conn_str, ca_file).await?;
        {
            let c = store.client.lock().await;
            c.batch_execute(SCHEMA_SQL)
                .await
                .map_err(|e| CentralError::Storage(format!("schema migration failed: {e}")))?;
        }
        Ok(store)
    }

    fn advisory_key(account_id: &str) -> i64 {
        let digest = Sha256::digest(account_id.as_bytes());
        let mut bytes = [0u8; 8];
        bytes.copy_from_slice(&digest[..8]);
        i64::from_be_bytes(bytes)
    }
}

fn parse_pem_certs(
    reader: &mut std::io::Cursor<Vec<u8>>,
) -> Result<Vec<rustls::pki_types::CertificateDer<'static>>, CentralError> {
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD as BASE64_STD;

    let text = String::from_utf8(reader.get_ref().clone())
        .map_err(|e| CentralError::Storage(format!("CA bundle is not UTF-8: {e}")))?;
    let mut certs = Vec::new();
    let mut in_block = false;
    let mut b64 = String::new();
    for line in text.lines() {
        let t = line.trim();
        if t == "-----BEGIN CERTIFICATE-----" {
            in_block = true;
            b64.clear();
        } else if t == "-----END CERTIFICATE-----" && in_block {
            in_block = false;
            let der = BASE64_STD
                .decode(&b64)
                .map_err(|e| CentralError::Storage(format!("decode PEM cert: {e}")))?;
            certs.push(rustls::pki_types::CertificateDer::from(der));
        } else if in_block {
            b64.push_str(t);
        }
    }
    Ok(certs)
}

fn map_pg_err(err: tokio_postgres::Error) -> CentralError {
    CentralError::Storage(err.to_string())
}

fn row_to_account(row: &tokio_postgres::Row) -> Result<ServerAccountRecord, CentralError> {
    let identity_str: String = row.get(4);
    let plan_tier_str: String = row.get(5);
    let quota_str: String = row.get(7);
    Ok(ServerAccountRecord {
        id: row.get(0),
        owner_user: row.get(1),
        alias: row.get(2),
        label: row.get(3),
        identity: serde_json::from_str(&identity_str)
            .map_err(|e| CentralError::Storage(e.to_string()))?,
        plan_tier: serde_json::from_str(&plan_tier_str).unwrap_or(crate::store::PlanTier::Unknown),
        encrypted_envelope: row.get(6),
        quota: serde_json::from_str(&quota_str).unwrap_or_default(),
        created_at: row.get(8),
        updated_at: row.get(9),
    })
}

impl CentralStore for PostgresStore {
    fn store_mode(&self) -> &'static str {
        "postgres"
    }

    fn check_ready(&self) -> BoxFuture<'_, Result<(), CentralError>> {
        Box::pin(async move {
            let c = self.client.lock().await;
            c.simple_query("SELECT 1").await.map_err(map_pg_err)?;
            Ok(())
        })
    }

    fn create_enrollment(
        &self,
        ch: EnrollmentChallenge,
    ) -> BoxFuture<'_, Result<(), CentralError>> {
        Box::pin(async move {
            let c = self.client.lock().await;
            c.execute(
                "INSERT INTO agyctl_enrollments (code, user_code, machine_name, approved_user, issued_token, expires_at)
                 VALUES ($1, $2, $3, $4, $5, $6)",
                &[&ch.code, &ch.user_code, &ch.machine_name, &ch.approved_user, &ch.issued_token, &ch.expires_at],
            )
            .await
            .map_err(map_pg_err)?;
            Ok(())
        })
    }

    fn get_enrollment(
        &self,
        code: &str,
    ) -> BoxFuture<'_, Result<Option<EnrollmentChallenge>, CentralError>> {
        let code = code.to_string();
        Box::pin(async move {
            let c = self.client.lock().await;
            let row = c
                .query_opt(
                    "SELECT code, user_code, machine_name, approved_user, issued_token, expires_at
                     FROM agyctl_enrollments WHERE code = $1",
                    &[&code],
                )
                .await
                .map_err(map_pg_err)?;
            Ok(row.map(|r| EnrollmentChallenge {
                code: r.get(0),
                user_code: r.get(1),
                machine_name: r.get(2),
                approved_user: r.get(3),
                issued_token: r.get(4),
                expires_at: r.get(5),
            }))
        })
    }

    fn approve_enrollment(
        &self,
        user_code: &str,
        owner_user: &str,
        machine: MachineRecord,
        raw_token: &str,
    ) -> BoxFuture<'_, Result<MachineRecord, CentralError>> {
        let user_code = user_code.to_string();
        let owner_user = owner_user.to_string();
        let raw_token = raw_token.to_string();
        Box::pin(async move {
            let c = self.client.lock().await;
            let row = c
                .query_opt(
                    "UPDATE agyctl_enrollments
                     SET approved_user = $1, issued_token = $2
                     WHERE LOWER(user_code) = LOWER($3) AND expires_at > NOW()
                     RETURNING machine_name",
                    &[&owner_user, &raw_token, &user_code],
                )
                .await
                .map_err(map_pg_err)?;
            let Some(row) = row else {
                return Err(CentralError::NotFound(
                    "enrollment code not found or expired".to_string(),
                ));
            };
            let mut machine = machine;
            let enrolled_name: String = row.get(0);
            if !enrolled_name.trim().is_empty() {
                machine.name = enrolled_name;
            }
            c.execute(
                "INSERT INTO agyctl_machines (id, owner_user, name, token_hash, created_at, last_seen_at, revoked)
                 VALUES ($1, $2, $3, $4, $5, $6, FALSE)",
                &[
                    &machine.id,
                    &machine.owner_user,
                    &machine.name,
                    &machine.token_hash,
                    &machine.created_at,
                    &machine.last_seen_at,
                ],
            )
            .await
            .map_err(map_pg_err)?;
            Ok(machine)
        })
    }

    fn authenticate_machine(
        &self,
        token_hash: &str,
    ) -> BoxFuture<'_, Result<Option<MachineRecord>, CentralError>> {
        let hash = token_hash.to_string();
        Box::pin(async move {
            let c = self.client.lock().await;
            let row = c
                .query_opt(
                    "UPDATE agyctl_machines SET last_seen_at = NOW()
                     WHERE token_hash = $1 AND NOT revoked
                     RETURNING id, owner_user, name, token_hash, created_at, last_seen_at, revoked",
                    &[&hash],
                )
                .await
                .map_err(map_pg_err)?;
            Ok(row.map(|r| MachineRecord {
                id: r.get(0),
                owner_user: r.get(1),
                name: r.get(2),
                token_hash: r.get(3),
                created_at: r.get(4),
                last_seen_at: r.get(5),
                revoked: r.get(6),
            }))
        })
    }

    fn list_machines(
        &self,
        owner_user: &str,
    ) -> BoxFuture<'_, Result<Vec<MachineRecord>, CentralError>> {
        let owner = owner_user.to_string();
        Box::pin(async move {
            let c = self.client.lock().await;
            let rows = c
                .query(
                    "SELECT id, owner_user, name, token_hash, created_at, last_seen_at, revoked
                     FROM agyctl_machines WHERE owner_user = $1 ORDER BY created_at ASC",
                    &[&owner],
                )
                .await
                .map_err(map_pg_err)?;
            Ok(rows
                .into_iter()
                .map(|r| MachineRecord {
                    id: r.get(0),
                    owner_user: r.get(1),
                    name: r.get(2),
                    token_hash: r.get(3),
                    created_at: r.get(4),
                    last_seen_at: r.get(5),
                    revoked: r.get(6),
                })
                .collect())
        })
    }

    fn revoke_machine(
        &self,
        owner_user: &str,
        machine_id: &str,
    ) -> BoxFuture<'_, Result<(), CentralError>> {
        let owner = owner_user.to_string();
        let id = machine_id.to_string();
        Box::pin(async move {
            let c = self.client.lock().await;
            let n = c
                .execute(
                    "UPDATE agyctl_machines SET revoked = TRUE WHERE id = $1 AND owner_user = $2",
                    &[&id, &owner],
                )
                .await
                .map_err(map_pg_err)?;
            if n == 0 {
                return Err(CentralError::NotFound(format!("machine `{id}` not found")));
            }
            Ok(())
        })
    }

    fn upsert_account(
        &self,
        record: ServerAccountRecord,
    ) -> BoxFuture<'_, Result<ServerAccountRecord, CentralError>> {
        Box::pin(async move {
            let tier_json = serde_json::to_string(&record.plan_tier)
                .map_err(|e| CentralError::Storage(e.to_string()))?;
            let identity_json = Json(&record.identity);
            let quota_json = Json(&record.quota);
            let c = self.client.lock().await;
            let row = c
                .query_one(
                    "INSERT INTO agyctl_accounts
                     (id, owner_user, alias, label, identity_json, plan_tier, encrypted_envelope, quota_json, created_at, updated_at, deleted_at)
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, NULL)
                     ON CONFLICT (owner_user, alias) DO UPDATE SET
                       label = EXCLUDED.label,
                       identity_json = EXCLUDED.identity_json,
                       plan_tier = EXCLUDED.plan_tier,
                       encrypted_envelope = EXCLUDED.encrypted_envelope,
                       quota_json = EXCLUDED.quota_json,
                       updated_at = EXCLUDED.updated_at,
                       deleted_at = NULL
                     RETURNING id, owner_user, alias, label, identity_json::text, plan_tier,
                               encrypted_envelope, quota_json::text, created_at, updated_at",
                    &[
                        &record.id,
                        &record.owner_user,
                        &record.alias,
                        &record.label,
                        &identity_json,
                        &tier_json,
                        &record.encrypted_envelope,
                        &quota_json,
                        &record.created_at,
                        &record.updated_at,
                    ],
                )
                .await
                .map_err(map_pg_err)?;
            row_to_account(&row)
        })
    }

    fn list_accounts_for_user(
        &self,
        user: &str,
    ) -> BoxFuture<'_, Result<Vec<ServerAccountRecord>, CentralError>> {
        let user = user.to_string();
        Box::pin(async move {
            let c = self.client.lock().await;
            let rows = c
                .query(
                    "SELECT id, owner_user, alias, label, identity_json::text, plan_tier,
                            encrypted_envelope, quota_json::text, created_at, updated_at
                     FROM agyctl_accounts
                     WHERE deleted_at IS NULL
                       AND (owner_user = $1
                        OR id IN (
                            SELECT account_id FROM agyctl_loans
                            WHERE borrower_user = $1 AND ended_at IS NULL AND expires_at > NOW()
                        ))
                     ORDER BY alias ASC",
                    &[&user],
                )
                .await
                .map_err(map_pg_err)?;
            rows.iter().map(row_to_account).collect()
        })
    }

    fn list_all_accounts(&self) -> BoxFuture<'_, Result<Vec<ServerAccountRecord>, CentralError>> {
        Box::pin(async move {
            let c = self.client.lock().await;
            let rows = c
                .query(
                    "SELECT id, owner_user, alias, label, identity_json::text, plan_tier,
                            encrypted_envelope, quota_json::text, created_at, updated_at
                     FROM agyctl_accounts WHERE deleted_at IS NULL ORDER BY alias ASC",
                    &[],
                )
                .await
                .map_err(map_pg_err)?;
            rows.iter().map(row_to_account).collect()
        })
    }

    fn get_account_by_alias(
        &self,
        owner_user: &str,
        alias: &str,
    ) -> BoxFuture<'_, Result<Option<ServerAccountRecord>, CentralError>> {
        let owner = owner_user.to_string();
        let alias = alias.to_string();
        Box::pin(async move {
            let c = self.client.lock().await;
            let row = c
                .query_opt(
                    "SELECT id, owner_user, alias, label, identity_json::text, plan_tier,
                            encrypted_envelope, quota_json::text, created_at, updated_at
                     FROM agyctl_accounts
                     WHERE deleted_at IS NULL
                       AND ((owner_user = $1 AND alias = $2)
                        OR id IN (
                            SELECT account_id FROM agyctl_loans
                            WHERE borrower_user = $1 AND alias = $2 AND ended_at IS NULL AND expires_at > NOW()
                        ))
                     LIMIT 1",
                    &[&owner, &alias],
                )
                .await
                .map_err(map_pg_err)?;
            row.as_ref().map(row_to_account).transpose()
        })
    }

    fn get_account_by_id(
        &self,
        account_id: &str,
    ) -> BoxFuture<'_, Result<Option<ServerAccountRecord>, CentralError>> {
        let id = account_id.to_string();
        Box::pin(async move {
            let c = self.client.lock().await;
            let row = c
                .query_opt(
                    "SELECT id, owner_user, alias, label, identity_json::text, plan_tier,
                            encrypted_envelope, quota_json::text, created_at, updated_at
                     FROM agyctl_accounts WHERE id = $1 AND deleted_at IS NULL",
                    &[&id],
                )
                .await
                .map_err(map_pg_err)?;
            row.as_ref().map(row_to_account).transpose()
        })
    }

    fn rename_account(
        &self,
        owner_user: &str,
        old_alias: &str,
        new_alias: &str,
    ) -> BoxFuture<'_, Result<ServerAccountRecord, CentralError>> {
        let owner = owner_user.to_string();
        let old = old_alias.to_string();
        let new = new_alias.to_string();
        Box::pin(async move {
            let c = self.client.lock().await;
            let row = c
                .query_opt(
                    "UPDATE agyctl_accounts SET alias = $1, updated_at = NOW()
                     WHERE owner_user = $2 AND alias = $3 AND deleted_at IS NULL
                     RETURNING id, owner_user, alias, label, identity_json::text, plan_tier,
                               encrypted_envelope, quota_json::text, created_at, updated_at",
                    &[&new, &owner, &old],
                )
                .await
                .map_err(map_pg_err)?;
            row.as_ref()
                .map(row_to_account)
                .transpose()?
                .ok_or_else(|| CentralError::NotFound(format!("account `{old}` not found")))
        })
    }

    fn set_account_label(
        &self,
        owner_user: &str,
        alias: &str,
        label: Option<String>,
    ) -> BoxFuture<'_, Result<ServerAccountRecord, CentralError>> {
        let owner = owner_user.to_string();
        let alias = alias.to_string();
        Box::pin(async move {
            let c = self.client.lock().await;
            let row = c
                .query_opt(
                    "UPDATE agyctl_accounts SET label = $1, updated_at = NOW()
                     WHERE owner_user = $2 AND alias = $3 AND deleted_at IS NULL
                     RETURNING id, owner_user, alias, label, identity_json::text, plan_tier,
                               encrypted_envelope, quota_json::text, created_at, updated_at",
                    &[&label, &owner, &alias],
                )
                .await
                .map_err(map_pg_err)?;
            row.as_ref()
                .map(row_to_account)
                .transpose()?
                .ok_or_else(|| CentralError::NotFound(format!("account `{alias}` not found")))
        })
    }

    fn delete_account(
        &self,
        owner_user: &str,
        alias: &str,
    ) -> BoxFuture<'_, Result<(), CentralError>> {
        let owner = owner_user.to_string();
        let alias = alias.to_string();
        Box::pin(async move {
            let c = self.client.lock().await;
            let row = c
                .query_opt(
                    "UPDATE agyctl_accounts
                     SET deleted_at = NOW(), encrypted_envelope = '', updated_at = NOW()
                     WHERE owner_user = $1 AND alias = $2 AND deleted_at IS NULL
                     RETURNING id",
                    &[&owner, &alias],
                )
                .await
                .map_err(map_pg_err)?;
            let Some(row) = row else {
                return Err(CentralError::NotFound(format!(
                    "account `{alias}` not found"
                )));
            };
            let account_id: String = row.get(0);
            let _ = c
                .execute(
                    "UPDATE agyctl_loans SET ended_at = NOW() WHERE account_id = $1 AND ended_at IS NULL",
                    &[&account_id],
                )
                .await;
            let _ = c
                .execute(
                    "UPDATE agyctl_soft_leases SET released_at = NOW() WHERE account_id = $1 AND released_at IS NULL",
                    &[&account_id],
                )
                .await;
            Ok(())
        })
    }

    fn update_account_quota(
        &self,
        account_id: &str,
        quota: QuotaSnapshot,
    ) -> BoxFuture<'_, Result<(), CentralError>> {
        let id = account_id.to_string();
        Box::pin(async move {
            let quota_json = Json(&quota);
            let c = self.client.lock().await;
            c.execute(
                "UPDATE agyctl_accounts SET quota_json = $1, updated_at = NOW() WHERE id = $2 AND deleted_at IS NULL",
                &[&quota_json, &id],
            )
            .await
            .map_err(map_pg_err)?;
            Ok(())
        })
    }

    fn try_acquire_refresh_lease(
        &self,
        account_id: &str,
    ) -> BoxFuture<'_, Result<bool, CentralError>> {
        let key = Self::advisory_key(account_id);
        Box::pin(async move {
            let c = self.client.lock().await;
            let row = c
                .query_one("SELECT pg_try_advisory_lock($1)", &[&key])
                .await
                .map_err(map_pg_err)?;
            Ok(row.get(0))
        })
    }

    fn release_refresh_lease(&self, account_id: &str) -> BoxFuture<'_, Result<(), CentralError>> {
        let key = Self::advisory_key(account_id);
        Box::pin(async move {
            let c = self.client.lock().await;
            let _ = c
                .query_one("SELECT pg_advisory_unlock($1)", &[&key])
                .await
                .map_err(map_pg_err)?;
            Ok(())
        })
    }

    fn create_loan(&self, loan: LoanRecord) -> BoxFuture<'_, Result<LoanRecord, CentralError>> {
        Box::pin(async move {
            let c = self.client.lock().await;
            c.execute(
                "INSERT INTO agyctl_loans (id, account_id, alias, lender_user, borrower_user, expires_at, created_at, ended_at)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
                &[
                    &loan.id,
                    &loan.account_id,
                    &loan.alias,
                    &loan.lender_user,
                    &loan.borrower_user,
                    &loan.expires_at,
                    &loan.created_at,
                    &loan.ended_at,
                ],
            )
            .await
            .map_err(map_pg_err)?;
            Ok(loan)
        })
    }

    fn list_loans_for_user(
        &self,
        user: &str,
    ) -> BoxFuture<'_, Result<Vec<LoanRecord>, CentralError>> {
        let user = user.to_string();
        Box::pin(async move {
            let c = self.client.lock().await;
            let rows = c
                .query(
                    "SELECT id, account_id, alias, lender_user, borrower_user, expires_at, created_at, ended_at
                     FROM agyctl_loans WHERE lender_user = $1 OR borrower_user = $1 ORDER BY created_at DESC",
                    &[&user],
                )
                .await
                .map_err(map_pg_err)?;
            Ok(rows
                .into_iter()
                .map(|r| LoanRecord {
                    id: r.get(0),
                    account_id: r.get(1),
                    alias: r.get(2),
                    lender_user: r.get(3),
                    borrower_user: r.get(4),
                    expires_at: r.get(5),
                    created_at: r.get(6),
                    ended_at: r.get(7),
                })
                .collect())
        })
    }

    fn end_loan(&self, actor: &str, loan_id: &str) -> BoxFuture<'_, Result<(), CentralError>> {
        let actor = actor.to_string();
        let id = loan_id.to_string();
        Box::pin(async move {
            let c = self.client.lock().await;
            let n = c
                .execute(
                    "UPDATE agyctl_loans SET ended_at = NOW()
                     WHERE id = $1 AND (lender_user = $2 OR borrower_user = $2)",
                    &[&id, &actor],
                )
                .await
                .map_err(map_pg_err)?;
            if n == 0 {
                return Err(CentralError::NotFound(format!("loan `{id}` not found")));
            }
            Ok(())
        })
    }

    fn acquire_soft_lease(
        &self,
        lease: SoftLeaseRecord,
    ) -> BoxFuture<'_, Result<SoftLeaseRecord, CentralError>> {
        Box::pin(async move {
            let group_str = serde_json::to_string(&lease.group)
                .map_err(|e| CentralError::Storage(e.to_string()))?;
            let c = self.client.lock().await;
            c.execute(
                "INSERT INTO agyctl_soft_leases
                 (id, account_id, alias, holder_user, holder_machine, lane_id, quota_group, expires_at, created_at, released_at)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, NULL)",
                &[
                    &lease.id,
                    &lease.account_id,
                    &lease.alias,
                    &lease.holder_user,
                    &lease.holder_machine,
                    &lease.lane_id,
                    &group_str,
                    &lease.expires_at,
                    &lease.created_at,
                ],
            )
            .await
            .map_err(map_pg_err)?;
            Ok(lease)
        })
    }

    fn list_active_leases(&self) -> BoxFuture<'_, Result<Vec<SoftLeaseRecord>, CentralError>> {
        Box::pin(async move {
            let c = self.client.lock().await;
            let rows = c
                .query(
                    "SELECT id, account_id, alias, holder_user, holder_machine, lane_id, quota_group, expires_at, created_at
                     FROM agyctl_soft_leases WHERE released_at IS NULL AND expires_at > NOW() ORDER BY created_at ASC",
                    &[],
                )
                .await
                .map_err(map_pg_err)?;
            Ok(rows
                .into_iter()
                .map(|r| {
                    let grp: String = r.get(6);
                    SoftLeaseRecord {
                        id: r.get(0),
                        account_id: r.get(1),
                        alias: r.get(2),
                        holder_user: r.get(3),
                        holder_machine: r.get(4),
                        lane_id: r.get(5),
                        group: serde_json::from_str(&grp)
                            .unwrap_or(crate::quota::QuotaGroup::Gemini),
                        expires_at: r.get(7),
                        created_at: r.get(8),
                    }
                })
                .collect())
        })
    }

    fn release_soft_lease(&self, lease_id: &str) -> BoxFuture<'_, Result<(), CentralError>> {
        let id = lease_id.to_string();
        Box::pin(async move {
            let c = self.client.lock().await;
            c.execute(
                "UPDATE agyctl_soft_leases SET released_at = NOW() WHERE id = $1 AND released_at IS NULL",
                &[&id],
            )
            .await
            .map_err(map_pg_err)?;
            Ok(())
        })
    }

    fn record_audit(&self, event: AuditEvent) -> BoxFuture<'_, Result<(), CentralError>> {
        Box::pin(async move {
            let c = self.client.lock().await;
            c.execute(
                "INSERT INTO agyctl_audit (id, timestamp, actor, action, target, detail)
                 VALUES ($1, $2, $3, $4, $5, $6)",
                &[
                    &event.id,
                    &event.timestamp,
                    &event.actor,
                    &event.action,
                    &event.target,
                    &event.detail,
                ],
            )
            .await
            .map_err(map_pg_err)?;
            let _ = Utc::now();
            Ok(())
        })
    }

    fn list_audit(
        &self,
        actor: &str,
        limit: usize,
    ) -> BoxFuture<'_, Result<Vec<AuditEvent>, CentralError>> {
        let actor = actor.to_string();
        let lim = limit as i64;
        Box::pin(async move {
            let c = self.client.lock().await;
            let rows = c
                .query(
                    "SELECT id, timestamp, actor, action, target, detail
                     FROM agyctl_audit WHERE actor = $1 ORDER BY timestamp DESC LIMIT $2",
                    &[&actor, &lim],
                )
                .await
                .map_err(map_pg_err)?;
            Ok(rows
                .into_iter()
                .map(|r| AuditEvent {
                    id: r.get(0),
                    timestamp: r.get(1),
                    actor: r.get(2),
                    action: r.get(3),
                    target: r.get(4),
                    detail: r.get(5),
                })
                .collect())
        })
    }
}
