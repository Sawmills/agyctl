//! Composite Google Antigravity account identity and strict replacement/dedup rules.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::auth::AuthMethod;
use crate::error::IdentityError;

/// Canonical composite identity for an Antigravity account.
///
/// An alias is only a local handle — never proof of identity. Two accounts are the same seat
/// only when their Google identity (`google_sub` or normalized `email`), `auth_method`, and
/// any GCP project/location binding positively agree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct AccountIdentity {
    /// Immutable Google OpenID `sub` / userinfo `id`, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub google_sub: Option<String>,
    /// Normalized lowercase email address (`id_token_email` / userinfo `email`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    /// Google Workspace hosted domain (`hd`), if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hosted_domain: Option<String>,
    /// Authentication/billing mode (`personal`, `business`, `gcp-payg`, `adc`, `gemini-api-key`).
    #[serde(default)]
    pub auth_method: AuthMethod,
    /// GCP project ID for Business / Enterprise / PAYG / ADC bindings.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gcp_project: Option<String>,
    /// Regional endpoint (`global`, `us`, `eu`) for Business / Enterprise / PAYG / ADC bindings.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gcp_location: Option<String>,
}

impl fmt::Display for AccountIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let who = self
            .email
            .as_deref()
            .or(self.google_sub.as_deref())
            .unwrap_or("<unknown>");
        write!(f, "{who} [{}]", self.auth_method.display_name())?;
        if let Some(proj) = &self.gcp_project {
            write!(f, " project={proj}")?;
            if let Some(loc) = &self.gcp_location {
                write!(f, " ({loc})")?;
            }
        }
        Ok(())
    }
}

/// Outcome of comparing two `AccountIdentity` values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdentityComparison {
    /// Both sides declare sufficient claims and positively agree.
    ConfirmedMatch,
    /// At least one comparable claim positively disagrees (cannot be overridden by any flag).
    ProvenConflict,
    /// Neither side contradicts the other, but there are not enough claims to prove agreement.
    Unprovable,
}

impl AccountIdentity {
    /// Construct a normalized identity from raw claims.
    pub fn new(
        google_sub: Option<String>,
        email: Option<String>,
        hosted_domain: Option<String>,
        auth_method: AuthMethod,
        gcp_project: Option<String>,
        gcp_location: Option<String>,
    ) -> Self {
        Self {
            google_sub: normalize_opt(google_sub, false),
            email: normalize_opt(email, true),
            hosted_domain: normalize_opt(hosted_domain, true),
            auth_method,
            gcp_project: normalize_opt(gcp_project, false),
            gcp_location: normalize_opt(gcp_location, true),
        }
    }

    /// True if this identity carries at least one concrete user claim (`google_sub` or `email`).
    pub fn has_login_claim(&self) -> bool {
        self.google_sub.is_some() || self.email.is_some()
    }

    /// Compare two identities strictly within matching namespaces.
    pub fn compare(&self, other: &Self) -> IdentityComparison {
        // Different auth modes (e.g., personal vs enterprise vs payg) are distinct seats.
        if self.auth_method != other.auth_method {
            return IdentityComparison::ProvenConflict;
        }

        // GCP project / location bindings must agree when both sides declare them.
        if let (Some(a), Some(b)) = (&self.gcp_project, &other.gcp_project)
            && a != b
        {
            return IdentityComparison::ProvenConflict;
        }
        if let (Some(a), Some(b)) = (&self.gcp_location, &other.gcp_location)
            && a != b
        {
            return IdentityComparison::ProvenConflict;
        }

        // Compare `google_sub` in its own namespace if both sides have it.
        let sub_match = match (&self.google_sub, &other.google_sub) {
            (Some(a), Some(b)) => {
                if a != b {
                    return IdentityComparison::ProvenConflict;
                }
                true
            }
            _ => false,
        };

        // Compare normalized `email` in its own namespace if both sides have it.
        let email_match = match (&self.email, &other.email) {
            (Some(a), Some(b)) => {
                if a != b {
                    return IdentityComparison::ProvenConflict;
                }
                true
            }
            _ => false,
        };

        // Positive confirmation requires at least one matching login claim and (for GCP modes)
        // no one-sided missing project when comparing business bindings.
        if sub_match || email_match {
            let gcp_ambiguous = matches!(
                self.auth_method,
                AuthMethod::Business | AuthMethod::GcpPayg | AuthMethod::Adc
            ) && (self.gcp_project.is_some() != other.gcp_project.is_some());
            if gcp_ambiguous {
                IdentityComparison::Unprovable
            } else {
                IdentityComparison::ConfirmedMatch
            }
        } else {
            IdentityComparison::Unprovable
        }
    }

    /// Merge newly learned claims into an existing identity without dropping previously proven ones.
    pub fn merge_proven(&self, incoming: &Self) -> Self {
        Self {
            google_sub: incoming
                .google_sub
                .clone()
                .or_else(|| self.google_sub.clone()),
            email: incoming.email.clone().or_else(|| self.email.clone()),
            hosted_domain: incoming
                .hosted_domain
                .clone()
                .or_else(|| self.hosted_domain.clone()),
            auth_method: self.auth_method.clone(),
            gcp_project: incoming
                .gcp_project
                .clone()
                .or_else(|| self.gcp_project.clone()),
            gcp_location: incoming
                .gcp_location
                .clone()
                .or_else(|| self.gcp_location.clone()),
        }
    }
}

/// Enforce replacement safety before overwriting an existing profile's credentials.
///
/// - `ConfirmedMatch` → permitted.
/// - `ProvenConflict` → ALWAYS refused (`--allow-adopt` cannot override).
/// - `Unprovable` → permitted only when `allow_adopt` is true.
pub fn verify_replacement(
    alias: &str,
    existing: &AccountIdentity,
    incoming: &AccountIdentity,
    allow_adopt: bool,
) -> Result<(), IdentityError> {
    match existing.compare(incoming) {
        IdentityComparison::ConfirmedMatch => Ok(()),
        IdentityComparison::ProvenConflict => Err(IdentityError::Conflict {
            existing: existing.to_string(),
            incoming: incoming.to_string(),
        }),
        IdentityComparison::Unprovable => {
            if allow_adopt {
                Ok(())
            } else {
                Err(IdentityError::Unprovable {
                    alias: alias.to_string(),
                    reason: format!("stored={existing}, incoming={incoming}"),
                })
            }
        }
    }
}

fn normalize_opt(value: Option<String>, lowercase: bool) -> Option<String> {
    let trimmed = value?.trim().to_string();
    if trimmed.is_empty() {
        None
    } else if lowercase {
        Some(trimmed.to_ascii_lowercase())
    } else {
        Some(trimmed)
    }
}
