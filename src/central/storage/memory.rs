//! In-memory (with optional atomic JSON snapshot) `CentralStore` for local dev & tests.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::RwLock;

use chrono::Utc;
use serde::{Deserialize, Serialize};

use crate::central::storage::{
    AuditEvent, BoxFuture, CentralStore, EnrollmentChallenge, MachineRecord, ServerAccountRecord,
    SoftLeaseRecord,
};
use crate::config::{atomic_write_private, read_unpoisoned, write_unpoisoned};
use crate::error::CentralError;
use crate::quota::QuotaSnapshot;

#[derive(Default, Serialize, Deserialize)]
struct SnapshotState {
    accounts: HashMap<String, ServerAccountRecord>,
    machines: HashMap<String, MachineRecord>,
    enrollments: HashMap<String, EnrollmentChallenge>,
    leases: HashMap<String, SoftLeaseRecord>,
    audits: Vec<AuditEvent>,
}

pub struct MemoryStore {
    state: RwLock<SnapshotState>,
    snapshot_path: Option<PathBuf>,
}

impl MemoryStore {
    pub fn in_memory() -> Self {
        Self {
            state: RwLock::new(SnapshotState::default()),
            snapshot_path: None,
        }
    }

    pub fn with_file_snapshot(path: PathBuf) -> Result<Self, CentralError> {
        let state = if path.exists() {
            let bytes = std::fs::read(&path)
                .map_err(|e| CentralError::Storage(format!("read snapshot: {e}")))?;
            serde_json::from_slice(&bytes)
                .map_err(|e| CentralError::Storage(format!("decode snapshot: {e}")))?
        } else {
            SnapshotState::default()
        };
        Ok(Self {
            state: RwLock::new(state),
            snapshot_path: Some(path),
        })
    }

    fn persist_unlocked(&self, state: &SnapshotState) -> Result<(), CentralError> {
        if let Some(path) = &self.snapshot_path {
            let bytes = serde_json::to_vec_pretty(state)
                .map_err(|e| CentralError::Storage(e.to_string()))?;
            atomic_write_private(path, &bytes).map_err(|e| CentralError::Storage(e.to_string()))?;
        }
        Ok(())
    }
}

impl CentralStore for MemoryStore {
    fn store_mode(&self) -> &'static str {
        if self.snapshot_path.is_some() {
            "file"
        } else {
            "memory"
        }
    }

    fn check_ready(&self) -> BoxFuture<'_, Result<(), CentralError>> {
        Box::pin(async { Ok(()) })
    }

    fn create_enrollment(
        &self,
        ch: EnrollmentChallenge,
    ) -> BoxFuture<'_, Result<(), CentralError>> {
        Box::pin(async move {
            let mut st = write_unpoisoned(&self.state);
            st.enrollments.insert(ch.code.clone(), ch);
            self.persist_unlocked(&st)
        })
    }

    fn get_enrollment(
        &self,
        code: &str,
    ) -> BoxFuture<'_, Result<Option<EnrollmentChallenge>, CentralError>> {
        let code = code.to_string();
        Box::pin(async move {
            let st = read_unpoisoned(&self.state);
            Ok(st.enrollments.get(&code).cloned())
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
            let mut st = write_unpoisoned(&self.state);
            let ch = st
                .enrollments
                .values_mut()
                .find(|c| c.user_code.eq_ignore_ascii_case(&user_code))
                .ok_or_else(|| CentralError::NotFound("enrollment code not found".to_string()))?;
            if ch.expires_at < Utc::now() {
                return Err(CentralError::Unauthorized(
                    "enrollment code expired".to_string(),
                ));
            }
            ch.approved_user = Some(owner_user);
            ch.issued_token = Some(raw_token);
            let mut machine = machine;
            if !ch.machine_name.trim().is_empty() {
                machine.name = ch.machine_name.clone();
            }
            st.machines.insert(machine.id.clone(), machine.clone());
            self.persist_unlocked(&st)?;
            Ok(machine)
        })
    }

    fn authenticate_machine(
        &self,
        token_hash: &str,
    ) -> BoxFuture<'_, Result<Option<MachineRecord>, CentralError>> {
        let token_hash = token_hash.to_string();
        Box::pin(async move {
            let mut st = write_unpoisoned(&self.state);
            let found = st
                .machines
                .values_mut()
                .find(|m| !m.revoked && m.token_hash == token_hash);
            if let Some(m) = found {
                m.last_seen_at = Utc::now();
                return Ok(Some(m.clone()));
            }
            Ok(None)
        })
    }

    fn list_machines(
        &self,
        owner_user: &str,
    ) -> BoxFuture<'_, Result<Vec<MachineRecord>, CentralError>> {
        let owner = owner_user.to_string();
        Box::pin(async move {
            let st = read_unpoisoned(&self.state);
            let mut list: Vec<MachineRecord> = st
                .machines
                .values()
                .filter(|m| m.owner_user == owner)
                .cloned()
                .collect();
            list.sort_by_key(|a| a.created_at);
            Ok(list)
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
            let mut st = write_unpoisoned(&self.state);
            let m = st
                .machines
                .get_mut(&id)
                .ok_or_else(|| CentralError::NotFound(format!("machine `{id}` not found")))?;
            if m.owner_user != owner {
                return Err(CentralError::Forbidden("not machine owner".to_string()));
            }
            m.revoked = true;
            self.persist_unlocked(&st)
        })
    }

    fn upsert_account(
        &self,
        record: ServerAccountRecord,
    ) -> BoxFuture<'_, Result<ServerAccountRecord, CentralError>> {
        Box::pin(async move {
            let mut st = write_unpoisoned(&self.state);
            if let Some(prev) = st
                .accounts
                .values()
                .find(|a| a.owner_user == record.owner_user && a.alias == record.alias)
                .cloned()
            {
                let existing_id = prev.id.clone();
                let mut merged = record;
                merged.id = existing_id.clone();
                if merged.e2ee_blob.is_none() {
                    merged.e2ee_blob = prev.e2ee_blob;
                    merged.e2ee_key_id = prev.e2ee_key_id;
                    merged.e2ee_updated_at = prev.e2ee_updated_at;
                }
                st.accounts.insert(existing_id, merged.clone());
                self.persist_unlocked(&st)?;
                return Ok(merged);
            }
            st.accounts.insert(record.id.clone(), record.clone());
            self.persist_unlocked(&st)?;
            Ok(record)
        })
    }

    fn list_accounts_for_user(
        &self,
        user: &str,
    ) -> BoxFuture<'_, Result<Vec<ServerAccountRecord>, CentralError>> {
        let user = user.to_string();
        Box::pin(async move {
            let st = read_unpoisoned(&self.state);
            let mut list: Vec<ServerAccountRecord> = st
                .accounts
                .values()
                .filter(|a| a.owner_user == user)
                .cloned()
                .collect();
            list.sort_by(|a, b| a.alias.cmp(&b.alias));
            Ok(list)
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
            let st = read_unpoisoned(&self.state);
            Ok(st
                .accounts
                .values()
                .find(|a| a.owner_user == owner && a.alias == alias)
                .cloned())
        })
    }

    fn get_account_by_id(
        &self,
        account_id: &str,
    ) -> BoxFuture<'_, Result<Option<ServerAccountRecord>, CentralError>> {
        let id = account_id.to_string();
        Box::pin(async move {
            let st = read_unpoisoned(&self.state);
            Ok(st.accounts.get(&id).cloned())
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
            let mut st = write_unpoisoned(&self.state);
            if st
                .accounts
                .values()
                .any(|a| a.owner_user == owner && a.alias == new)
            {
                return Err(CentralError::Conflict(format!(
                    "alias `{new}` already exists"
                )));
            }
            let Some(acc) = st
                .accounts
                .values_mut()
                .find(|a| a.owner_user == owner && a.alias == old)
            else {
                return Err(CentralError::NotFound(format!("account `{old}` not found")));
            };
            acc.alias = new;
            acc.updated_at = Utc::now();
            let cloned = acc.clone();
            self.persist_unlocked(&st)?;
            Ok(cloned)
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
            let mut st = write_unpoisoned(&self.state);
            let Some(acc) = st
                .accounts
                .values_mut()
                .find(|a| a.owner_user == owner && a.alias == alias)
            else {
                return Err(CentralError::NotFound(format!(
                    "account `{alias}` not found"
                )));
            };
            acc.label = label;
            acc.updated_at = Utc::now();
            let cloned = acc.clone();
            self.persist_unlocked(&st)?;
            Ok(cloned)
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
            let mut st = write_unpoisoned(&self.state);
            let Some(id) = st
                .accounts
                .values()
                .find(|a| a.owner_user == owner && a.alias == alias)
                .map(|a| a.id.clone())
            else {
                return Err(CentralError::NotFound(format!(
                    "account `{alias}` not found"
                )));
            };
            st.accounts.remove(&id);
            st.leases.retain(|_, l| l.account_id != id);
            self.persist_unlocked(&st)
        })
    }

    fn update_account_quota(
        &self,
        account_id: &str,
        quota: QuotaSnapshot,
    ) -> BoxFuture<'_, Result<(), CentralError>> {
        let id = account_id.to_string();
        Box::pin(async move {
            let mut st = write_unpoisoned(&self.state);
            if let Some(acc) = st.accounts.get_mut(&id) {
                acc.quota = quota;
                acc.updated_at = Utc::now();
                self.persist_unlocked(&st)?;
            }
            Ok(())
        })
    }

    fn acquire_soft_lease(
        &self,
        lease: SoftLeaseRecord,
    ) -> BoxFuture<'_, Result<SoftLeaseRecord, CentralError>> {
        Box::pin(async move {
            let mut st = write_unpoisoned(&self.state);
            st.leases.insert(lease.id.clone(), lease.clone());
            self.persist_unlocked(&st)?;
            Ok(lease)
        })
    }

    fn list_active_leases_for_user(
        &self,
        user: &str,
    ) -> BoxFuture<'_, Result<Vec<SoftLeaseRecord>, CentralError>> {
        let user = user.to_string();
        Box::pin(async move {
            let st = read_unpoisoned(&self.state);
            let now = Utc::now();
            let mut list: Vec<SoftLeaseRecord> = st
                .leases
                .values()
                .filter(|l| l.holder_user == user && l.expires_at > now)
                .cloned()
                .collect();
            list.sort_by_key(|a| a.created_at);
            Ok(list)
        })
    }

    fn release_soft_lease(
        &self,
        actor: &str,
        lease_id: &str,
    ) -> BoxFuture<'_, Result<(), CentralError>> {
        let actor = actor.to_string();
        let id = lease_id.to_string();
        Box::pin(async move {
            let mut st = write_unpoisoned(&self.state);
            if let Some(lease) = st.leases.get(&id)
                && lease.holder_user != actor
            {
                return Err(CentralError::Forbidden("not lease owner".to_string()));
            }
            st.leases.remove(&id);
            self.persist_unlocked(&st)
        })
    }

    fn record_audit(&self, event: AuditEvent) -> BoxFuture<'_, Result<(), CentralError>> {
        Box::pin(async move {
            let mut st = write_unpoisoned(&self.state);
            st.audits.push(event);
            if st.audits.len() > 2000 {
                let drain = st.audits.len() - 2000;
                st.audits.drain(..drain);
            }
            self.persist_unlocked(&st)
        })
    }

    fn list_audit(
        &self,
        actor: &str,
        limit: usize,
    ) -> BoxFuture<'_, Result<Vec<AuditEvent>, CentralError>> {
        let actor = actor.to_string();
        Box::pin(async move {
            let st = read_unpoisoned(&self.state);
            let mut list: Vec<AuditEvent> = st
                .audits
                .iter()
                .filter(|e| e.actor == actor)
                .cloned()
                .collect();
            list.sort_by_key(|a| std::cmp::Reverse(a.timestamp));
            list.truncate(limit);
            Ok(list)
        })
    }
}
