//! Typed domain errors for `agyctl` internal module boundaries.

use thiserror::Error;

/// Errors returned by composite account identity verification.
#[derive(Debug, Error)]
pub enum IdentityError {
    #[error(
        "account identity conflict: stored profile is {existing}, arriving login is {incoming}"
    )]
    Conflict { existing: String, incoming: String },

    #[error(
        "cannot confirm account identity for `{alias}` ({reason}); re-run interactively or pass --allow-adopt"
    )]
    Unprovable { alias: String, reason: String },

    #[error("account already stored under alias `{existing_alias}` (refusing duplicate profile)")]
    DuplicateAccount { existing_alias: String },
}

/// Errors returned by OS keyring and file-based token storage adapters.
#[derive(Debug, Error)]
pub enum KeyringError {
    #[error("no active Antigravity credential found in keyring or file store")]
    NotFound,

    #[error("OS keyring is locked or unavailable: {0}")]
    Unavailable(String),

    #[error("malformed Antigravity credential envelope: {0}")]
    MalformedEnvelope(String),

    #[error("I/O error accessing credential store: {0}")]
    Io(#[from] std::io::Error),
}

/// Errors returned by local profile store operations.
#[derive(Debug, Error)]
pub enum StoreError {
    #[error("invalid profile alias `{0}` (use letters, digits, `.`, `_`, or `-`)")]
    InvalidAlias(String),

    #[error("profile `{0}` not found")]
    NotFound(String),

    #[error("identity check failed: {0}")]
    Identity(#[from] IdentityError),

    #[error("refusing to overwrite fresher token (stored expiry {stored} > incoming {incoming})")]
    StaleToken { stored: String, incoming: String },

    #[error("I/O error in profile store: {0}")]
    Io(#[from] std::io::Error),

    #[error("serialization error in profile store: {0}")]
    Serde(#[from] serde_json::Error),
}

/// Errors returned by quota fetching and account selection.
#[derive(Debug, Error)]
pub enum QuotaError {
    #[error("no eligible account has available headroom for {group}")]
    NoEligibleAccount { group: String },

    #[error("billing approval required: {reason}; pass --allow-billing to authorize")]
    BillingApprovalRequired { reason: String },

    #[error("AI credit overage approval required: {reason}; pass --allow-overage to authorize")]
    OverageApprovalRequired { reason: String },

    #[error("banked reset approval required: {reason}; pass --allow-resets to authorize")]
    ResetApprovalRequired { reason: String },

    #[error("banked reset not eligible: {0}")]
    ResetIneligible(String),

    #[error("quota fetch failed: {0}")]
    FetchFailed(String),
}

/// Errors returned by the loopback relay.
#[derive(Debug, Error)]
pub enum RelayError {
    #[error("failed to initialize relay CA certificate: {0}")]
    CaInit(String),

    #[error("failed to bind loopback relay listener: {0}")]
    Bind(#[from] std::io::Error),

    #[error("upstream request failed: {0}")]
    Upstream(String),
}

/// Errors returned by `agyctl-central` vault and storage layers.
#[cfg(feature = "central")]
#[derive(Debug, Error)]
pub enum CentralError {
    #[error("unauthorized: {0}")]
    Unauthorized(String),

    #[error("forbidden: {0}")]
    Forbidden(String),

    #[error("not found: {0}")]
    NotFound(String),

    #[error("conflict: {0}")]
    Conflict(String),

    #[error("vault cryptographic error: {0}")]
    Vault(String),

    #[error("storage backend error: {0}")]
    Storage(String),

    #[error("refresh owner lease unavailable for account `{0}`")]
    LeaseUnavailable(String),
}
