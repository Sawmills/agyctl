//! `agyctl-central` metadata & coordination server, HTTP client, SSO, zero-knowledge E2EE
//! profile sync, and swarm soft-leases.
//!
//! `agyctl-central` stores **zero plaintext or server-decryptable Google OAuth tokens** and never
//! calls Google Antigravity APIs. Clients optionally encrypt their own local profiles end-to-end
//! with a local `sync.key` (`AES-256-GCM`) before uploading opaque `e2ee:v1:` blobs scoped strictly
//! to `owner_user`.

pub mod client;
pub mod dashboard;
pub mod e2ee;
pub mod server;
pub mod sso;
pub mod storage;
pub mod vault;
