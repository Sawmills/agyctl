//! `agyctl-central` metadata & coordination server, HTTP client, SSO, and swarm soft-leases.
//!
//! `agyctl-central` stores **zero Google OAuth tokens**. Each machine authenticates locally using
//! the unmodified `agy` CLI and syncs only non-secret account metadata, dual-pool quota snapshots,
//! banked reset counts, and swarm soft-leases.

pub mod client;
pub mod dashboard;
pub mod server;
pub mod sso;
pub mod storage;
pub mod vault;
