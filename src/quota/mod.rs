//! Dual-group Antigravity quota domain model and bucket/Orchestrator-aware account selector.

pub mod fetch;
pub mod pace;
pub mod status_json;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::auth::AuthMethod;
use crate::error::QuotaError;
use crate::store::{ActiveSource, PlanTier};

/// Independent model-quota pool tracked by Google Antigravity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum QuotaGroup {
    /// Gemini Models (`Gemini 4 Neon`, `Carbon`, `Hydrogen`, `Orchestrator`).
    Gemini,
    /// Third-party partner models (`Claude Opus 5.5`, `Claude Sonnet 5.5`).
    ThirdParty,
}

impl QuotaGroup {
    pub fn display_name(self) -> &'static str {
        match self {
            Self::Gemini => "gemini",
            Self::ThirdParty => "3p",
        }
    }
}

/// Which quota group(s) a requested `--model` / Orchestrator configuration consumes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuotaDemand {
    /// Pure Gemini workload (`gemini-5h` + `gemini-weekly`).
    GeminiOnly,
    /// Third-party primary workload (`3p-5h` + `3p-weekly`, plus small background `gemini`).
    ThirdPartyPrimary,
    /// Orchestrator pairing a 3P planner with Gemini executor (or vice versa): requires both.
    Both,
}

impl QuotaDemand {
    pub fn display_name(self) -> &'static str {
        match self {
            Self::GeminiOnly => "Gemini Models",
            Self::ThirdPartyPrimary => "Claude/GPT Models (3P)",
            Self::Both => "Gemini + Claude/GPT (Orchestrator)",
        }
    }
}

/// Single quota window bucket (5-hour or weekly) reported by Antigravity.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct QuotaBucket {
    pub id: String,
    pub window: String,
    /// Remaining fraction in `[0.0, 1.0]`.
    pub remaining_fraction: f64,
    /// Reset timestamp (epoch `1970-01-01T00:00:00Z` when untouched/full).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reset_time: Option<DateTime<Utc>>,
}

impl QuotaBucket {
    /// Remaining percentage rounded to nearest integer (`0..=100`).
    pub fn remaining_pct(&self) -> u8 {
        (self.remaining_fraction.clamp(0.0, 1.0) * 100.0).round() as u8
    }

    /// Used percentage (`0..=100`).
    pub fn used_pct(&self) -> u8 {
        100u8.saturating_sub(self.remaining_pct())
    }

    /// True if this bucket has effectively zero remaining capacity.
    pub fn is_exhausted(&self) -> bool {
        self.remaining_fraction <= 0.005
    }

    /// True if `reset_time` is a meaningful future/real timestamp (not Unix epoch sentinel).
    pub fn effective_reset_time(&self) -> Option<DateTime<Utc>> {
        self.reset_time.filter(|ts| ts.timestamp() > 86_400)
    }
}

/// Banked quota reset returned by Antigravity (`QuotaSummary.bankedResets`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BankedReset {
    pub reset_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_label: Option<String>,
    #[serde(default)]
    pub bucket_ids: Vec<String>,
    #[serde(default)]
    pub claimable: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ineligible_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expire_time: Option<DateTime<Utc>>,
    #[serde(default = "default_remaining_count")]
    pub remaining_count: u32,
}

fn default_remaining_count() -> u32 {
    1
}

impl BankedReset {
    /// True if this reset targets `group` (or applies globally when `bucket_ids` is empty).
    pub fn applies_to_group(&self, group: QuotaGroup) -> bool {
        if self.bucket_ids.is_empty() {
            return true;
        }
        self.bucket_ids.iter().any(|id| {
            let lower = id.to_ascii_lowercase();
            match group {
                QuotaGroup::Gemini => lower.contains("gemini"),
                QuotaGroup::ThirdParty => {
                    lower.contains("3p") || lower.contains("claude") || lower.contains("gpt")
                }
            }
        })
    }

    /// True if Google currently marks this banked reset as claimable (`remaining_count > 0 && claimable`).
    /// Used for explicit manual redemption in the dashboard/UI, where Google determines threshold eligibility.
    pub fn is_claimable_now(&self) -> bool {
        self.remaining_count > 0 && self.claimable
    }

    /// Plain-English explanation of why this banked reset cannot be applied yet.
    pub fn ineligible_reason_label(&self) -> String {
        if self.remaining_count == 0 {
            return "Already spent".to_string();
        }
        match self.ineligible_reason.as_deref() {
            Some(r) if r.to_ascii_uppercase().contains("USAGE_BELOW_THRESHOLD") => {
                "Usage below threshold — available once more quota is used".to_string()
            }
            Some(r) if r.to_ascii_uppercase().contains("PLAN_MANAGER_ONLY") => {
                "Plan manager only".to_string()
            }
            Some(r) if !r.trim().is_empty() => r.trim().replace('_', " ").to_ascii_lowercase(),
            _ => "Not currently claimable".to_string(),
        }
    }

    /// True if this reset can be safely auto-redeemed right now on `snapshot`:
    /// `remaining_count > 0`, marked `claimable`, and at least one targeted bucket is exhausted.
    pub fn is_eligible_for(&self, snapshot: &QuotaSnapshot) -> bool {
        if self.remaining_count == 0 || !self.claimable {
            return false;
        }
        if self.bucket_ids.is_empty() {
            return snapshot.is_any_exhausted();
        }
        self.bucket_ids.iter().any(|id| match id.as_str() {
            "gemini-5h" => snapshot
                .gemini_5h
                .as_ref()
                .is_some_and(QuotaBucket::is_exhausted),
            "gemini-weekly" => snapshot
                .gemini_weekly
                .as_ref()
                .is_some_and(QuotaBucket::is_exhausted),
            "3p-5h" => snapshot
                .third_party_5h
                .as_ref()
                .is_some_and(QuotaBucket::is_exhausted),
            "3p-weekly" => snapshot
                .third_party_weekly
                .as_ref()
                .is_some_and(QuotaBucket::is_exhausted),
            _ => snapshot.is_any_exhausted(),
        })
    }
}

/// Dual-group quota + AI credit + banked reset snapshot for one account.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct QuotaSnapshot {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gemini_5h: Option<QuotaBucket>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gemini_weekly: Option<QuotaBucket>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub third_party_5h: Option<QuotaBucket>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub third_party_weekly: Option<QuotaBucket>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remaining_credits: Option<i64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub banked_resets: Vec<BankedReset>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cloudaicompanion_project: Option<String>,
    #[serde(default)]
    pub plan_tier: PlanTier,
    /// True when Google Workspace / Enterprise reports an admin-managed Gemini quota with no
    /// client-visible percentage buckets (`buckets: []`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub gemini_admin_managed: bool,
    #[serde(default)]
    pub fetched_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl QuotaSnapshot {
    /// Effective minimum remaining fraction for `group` across its 5h and weekly buckets.
    pub fn group_headroom(&self, group: QuotaGroup) -> Option<f64> {
        let (five_h, weekly) = match group {
            QuotaGroup::Gemini => (&self.gemini_5h, &self.gemini_weekly),
            QuotaGroup::ThirdParty => (&self.third_party_5h, &self.third_party_weekly),
        };
        match (five_h, weekly) {
            (Some(a), Some(b)) => Some(a.remaining_fraction.min(b.remaining_fraction)),
            (Some(a), None) => Some(a.remaining_fraction),
            (None, Some(b)) => Some(b.remaining_fraction),
            (None, None) => None,
        }
    }

    /// True if `group` is rate-limited (either 5h or weekly bucket exhausted).
    pub fn is_group_exhausted(&self, group: QuotaGroup) -> bool {
        self.group_headroom(group)
            .map(|h| h <= 0.005)
            .unwrap_or(false)
    }

    /// True if either group is currently exhausted.
    pub fn is_any_exhausted(&self) -> bool {
        self.is_group_exhausted(QuotaGroup::Gemini)
            || self.is_group_exhausted(QuotaGroup::ThirdParty)
    }

    /// Total remaining banked reset count across all grants on this account.
    pub fn total_banked_resets(&self) -> u32 {
        self.banked_resets.iter().map(|r| r.remaining_count).sum()
    }

    /// Count of banked resets currently eligible to claim on an exhausted bucket.
    pub fn eligible_banked_resets(&self) -> u32 {
        self.banked_resets
            .iter()
            .filter(|r| r.is_eligible_for(self))
            .map(|r| r.remaining_count)
            .sum()
    }

    /// Count of banked resets currently marked claimable by Google (`remaining_count > 0 && claimable`).
    pub fn claimable_banked_resets(&self) -> u32 {
        self.banked_resets
            .iter()
            .filter(|r| r.is_claimable_now())
            .map(|r| r.remaining_count)
            .sum()
    }

    /// Select a banked reset that Google currently marks claimable for explicit manual redemption
    /// (by explicit `reset_id`, or the soonest-expiring claimable reset).
    pub fn select_claimable_reset(
        &self,
        explicit_reset_id: Option<&str>,
    ) -> Result<&BankedReset, QuotaError> {
        if let Some(id) = explicit_reset_id {
            let found = self
                .banked_resets
                .iter()
                .find(|r| r.reset_id == id)
                .ok_or_else(|| {
                    QuotaError::ResetIneligible(format!("banked reset `{id}` not found"))
                })?;
            if !found.is_claimable_now() {
                return Err(QuotaError::ResetIneligible(format!(
                    "banked reset `{id}` cannot be applied yet ({})",
                    found.ineligible_reason_label()
                )));
            }
            return Ok(found);
        }

        let mut claimable: Vec<&BankedReset> = self
            .banked_resets
            .iter()
            .filter(|r| r.is_claimable_now())
            .collect();
        if claimable.is_empty() {
            return Err(QuotaError::ResetIneligible(
                "no banked reset is currently claimable on this account".to_string(),
            ));
        }
        claimable.sort_by(|a, b| {
            let ta = a.expire_time.unwrap_or(DateTime::<Utc>::MAX_UTC);
            let tb = b.expire_time.unwrap_or(DateTime::<Utc>::MAX_UTC);
            ta.cmp(&tb).then_with(|| a.reset_id.cmp(&b.reset_id))
        });
        Ok(claimable[0])
    }

    /// Select the qualifying banked reset closest to expiry (or an explicit `reset_id`).
    /// Never selects a reset before its targeted bucket is exhausted.
    pub fn select_soonest_eligible_reset(
        &self,
        explicit_reset_id: Option<&str>,
    ) -> Result<&BankedReset, QuotaError> {
        if let Some(id) = explicit_reset_id {
            let found = self
                .banked_resets
                .iter()
                .find(|r| r.reset_id == id)
                .ok_or_else(|| {
                    QuotaError::ResetIneligible(format!("banked reset `{id}` not found"))
                })?;
            if !found.is_eligible_for(self) {
                let reason = found
                    .ineligible_reason
                    .as_deref()
                    .unwrap_or("target quota window is not exhausted");
                return Err(QuotaError::ResetIneligible(format!(
                    "banked reset `{id}` cannot be redeemed yet ({reason})"
                )));
            }
            return Ok(found);
        }

        let mut eligible: Vec<&BankedReset> = self
            .banked_resets
            .iter()
            .filter(|r| r.is_eligible_for(self))
            .collect();
        if eligible.is_empty() {
            return Err(QuotaError::ResetIneligible(
                "no eligible banked reset (account must have an exhausted window and a claimable reset)"
                    .to_string(),
            ));
        }
        eligible.sort_by(|a, b| {
            let ta = a.expire_time.unwrap_or(DateTime::<Utc>::MAX_UTC);
            let tb = b.expire_time.unwrap_or(DateTime::<Utc>::MAX_UTC);
            ta.cmp(&tb).then_with(|| a.reset_id.cmp(&b.reset_id))
        });
        Ok(eligible[0])
    }
}

/// Candidate account considered during automatic selection or recovery.
#[derive(Debug, Clone)]
pub struct AccountCandidate {
    pub alias: String,
    pub label: Option<String>,
    pub email: Option<String>,
    pub source: ActiveSource,
    pub reported_by_machine: Option<String>,
    pub auth_method: AuthMethod,
    pub plan_tier: PlanTier,
    pub snapshot: QuotaSnapshot,
    pub active_leases: usize,
}

/// Policy constraints for automatic account selection.
#[derive(Debug, Clone)]
pub struct SelectionPolicy {
    pub demand: QuotaDemand,
    pub allow_billing: bool,
    pub allow_overage: bool,
    pub allow_resets: bool,
    pub exclude_aliases: Vec<String>,
}

/// Selected account and human-readable rationale.
#[derive(Debug, Clone)]
pub struct SelectionOutcome {
    pub alias: String,
    pub source: ActiveSource,
    pub redeem_reset_id: Option<String>,
    pub used_overage: bool,
    pub used_billing: bool,
    pub reason: String,
}

/// Choose the least-loaded eligible account matching `policy`.
///
/// Priority tiers:
/// 1. Included subscription accounts (Ultra > Pro > Enterprise Seat > Plus/Free) with available
///    headroom in the demanded quota bucket(s), penalized lightly by `active_leases` so parallel
///    swarm/Herdr lanes disperse across accounts.
/// 2. Included accounts with AI credits remaining (ONLY if `allow_overage == true`).
/// 3. Usage-based accounts (`gcp-payg`, `enterprise-payg`, `gemini-api-key`) ONLY if
///    `allow_billing == true`.
pub fn select_best_account(
    candidates: &[AccountCandidate],
    policy: &SelectionPolicy,
) -> Result<SelectionOutcome, QuotaError> {
    let eligible: Vec<&AccountCandidate> = candidates
        .iter()
        .filter(|c| !policy.exclude_aliases.iter().any(|ex| ex == &c.alias))
        .filter(|c| c.snapshot.error.is_none())
        .filter(|c| {
            // 3P models are unavailable on Free / Plus / ProTrial.
            if matches!(
                policy.demand,
                QuotaDemand::ThirdPartyPrimary | QuotaDemand::Both
            ) {
                c.plan_tier.supports_third_party_models()
            } else {
                true
            }
        })
        .collect();

    // Tier 1: Included accounts with live headroom in the demanded bucket(s).
    let mut tier1: Vec<(f64, &AccountCandidate)> = eligible
        .iter()
        .copied()
        .filter(|c| !c.auth_method.is_usage_based() && !c.plan_tier.is_usage_based())
        .filter_map(|c| {
            let headroom = demand_headroom(&c.snapshot, policy.demand)?;
            if headroom <= 0.005 {
                return None;
            }
            // Apply soft spread penalties so parallel swarm/Herdr lanes disperse across accounts.
            let lease_penalty = (c.active_leases as f64) * 0.12;
            let tier_bonus = match c.plan_tier {
                PlanTier::Ultra => 0.08,
                PlanTier::Pro | PlanTier::EnterprisePlus => 0.04,
                _ => 0.0,
            };
            let score = headroom + tier_bonus - lease_penalty;
            Some((score, c))
        })
        .collect();

    if !tier1.is_empty() {
        tier1.sort_by(|a, b| {
            b.0.partial_cmp(&a.0)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.1.alias.cmp(&b.1.alias))
        });
        let best = tier1[0].1;
        let headroom_pct =
            (demand_headroom(&best.snapshot, policy.demand).unwrap_or(0.0) * 100.0).round() as u8;
        return Ok(SelectionOutcome {
            alias: best.alias.clone(),
            source: best.source,
            redeem_reset_id: None,
            used_overage: false,
            used_billing: false,
            reason: format!(
                "{} headroom {headroom_pct}% (leases: {})",
                policy.demand.display_name(),
                best.active_leases
            ),
        });
    }

    // Tier 1.25: Admin-managed Workspace / Enterprise accounts with included Gemini quota whose
    // numeric percentage buckets are hidden (`buckets: []`). Applies ONLY to `GeminiOnly` so
    // pay-as-you-go 3P models are never billed silently.
    if policy.demand == QuotaDemand::GeminiOnly {
        let mut admin_gemini: Vec<&AccountCandidate> = eligible
            .iter()
            .copied()
            .filter(|c| !c.auth_method.is_usage_based() && !c.plan_tier.is_usage_based())
            .filter(|c| {
                c.snapshot.gemini_admin_managed
                    && !c.snapshot.is_group_exhausted(QuotaGroup::Gemini)
            })
            .collect();
        if !admin_gemini.is_empty() {
            admin_gemini.sort_by(|a, b| {
                a.active_leases
                    .cmp(&b.active_leases)
                    .then_with(|| a.alias.cmp(&b.alias))
            });
            let best = admin_gemini[0];
            return Ok(SelectionOutcome {
                alias: best.alias.clone(),
                source: best.source,
                redeem_reset_id: None,
                used_overage: false,
                used_billing: false,
                reason: format!(
                    "admin-managed Gemini quota (leases: {})",
                    best.active_leases
                ),
            });
        }
    }

    // Tier 1.5: Exhausted included accounts with an eligible banked quota reset
    // (spending the qualifying reset closest to expiry, ONLY if `allow_resets == true`).
    let mut reset_candidates: Vec<(&AccountCandidate, &BankedReset)> = eligible
        .iter()
        .copied()
        .filter(|c| !c.auth_method.is_usage_based() && !c.plan_tier.is_usage_based())
        .filter_map(|c| {
            let reset = c.snapshot.select_soonest_eligible_reset(None).ok()?;
            let matches_demand = match policy.demand {
                QuotaDemand::GeminiOnly => reset.applies_to_group(QuotaGroup::Gemini),
                QuotaDemand::ThirdPartyPrimary => reset.applies_to_group(QuotaGroup::ThirdParty),
                QuotaDemand::Both => {
                    reset.applies_to_group(QuotaGroup::Gemini)
                        || reset.applies_to_group(QuotaGroup::ThirdParty)
                }
            };
            matches_demand.then_some((c, reset))
        })
        .collect();
    if !reset_candidates.is_empty() {
        reset_candidates.sort_by(|a, b| {
            let ta = a.1.expire_time.unwrap_or(DateTime::<Utc>::MAX_UTC);
            let tb = b.1.expire_time.unwrap_or(DateTime::<Utc>::MAX_UTC);
            ta.cmp(&tb).then_with(|| a.0.alias.cmp(&b.0.alias))
        });
        let (best, reset) = reset_candidates[0];
        if !policy.allow_resets {
            return Err(QuotaError::ResetApprovalRequired {
                reason: format!(
                    "all included accounts are exhausted for {}; `{}` has a claimable banked reset `{}`",
                    policy.demand.display_name(),
                    best.alias,
                    reset.reset_id
                ),
            });
        }
        return Ok(SelectionOutcome {
            alias: best.alias.clone(),
            source: best.source,
            redeem_reset_id: Some(reset.reset_id.clone()),
            used_overage: false,
            used_billing: false,
            reason: format!("banked reset `{}` (soonest expiry)", reset.reset_id),
        });
    }

    // Tier 2: Exhausted included accounts with Google One AI Credits remaining.
    let mut overage_candidates: Vec<&AccountCandidate> = eligible
        .iter()
        .copied()
        .filter(|c| !c.auth_method.is_usage_based() && !c.plan_tier.is_usage_based())
        .filter(|c| c.snapshot.remaining_credits.unwrap_or(0) > 0)
        .collect();
    if !overage_candidates.is_empty() {
        if !policy.allow_overage {
            return Err(QuotaError::OverageApprovalRequired {
                reason: format!(
                    "all included accounts are exhausted for {}; {} account(s) have AI credits",
                    policy.demand.display_name(),
                    overage_candidates.len()
                ),
            });
        }
        overage_candidates.sort_by(|a, b| {
            b.snapshot
                .remaining_credits
                .cmp(&a.snapshot.remaining_credits)
                .then_with(|| a.alias.cmp(&b.alias))
        });
        let best = overage_candidates[0];
        return Ok(SelectionOutcome {
            alias: best.alias.clone(),
            source: best.source,
            redeem_reset_id: None,
            used_overage: true,
            used_billing: false,
            reason: format!(
                "AI credit overage ({} credits remaining)",
                best.snapshot.remaining_credits.unwrap_or(0)
            ),
        });
    }

    // Tier 3: Usage-based accounts (GCP PAYG / Enterprise PAYG / Gemini API Key).
    let mut billing_candidates: Vec<&AccountCandidate> = eligible
        .iter()
        .copied()
        .filter(|c| c.auth_method.is_usage_based() || c.plan_tier.is_usage_based())
        .collect();
    if !billing_candidates.is_empty() {
        if !policy.allow_billing {
            return Err(QuotaError::BillingApprovalRequired {
                reason: format!(
                    "no included quota available for {}; only usage-based account(s) remain",
                    policy.demand.display_name()
                ),
            });
        }
        billing_candidates.sort_by(|a, b| {
            a.active_leases
                .cmp(&b.active_leases)
                .then_with(|| a.alias.cmp(&b.alias))
        });
        let best = billing_candidates[0];
        return Ok(SelectionOutcome {
            alias: best.alias.clone(),
            source: best.source,
            redeem_reset_id: None,
            used_overage: false,
            used_billing: true,
            reason: format!("usage-based fallback ({})", best.auth_method.display_name()),
        });
    }

    Err(QuotaError::NoEligibleAccount {
        group: policy.demand.display_name().to_string(),
    })
}

fn demand_headroom(snapshot: &QuotaSnapshot, demand: QuotaDemand) -> Option<f64> {
    match demand {
        QuotaDemand::GeminiOnly => snapshot.group_headroom(QuotaGroup::Gemini),
        QuotaDemand::ThirdPartyPrimary => {
            let p3 = snapshot.group_headroom(QuotaGroup::ThirdParty)?;
            // Hybrid execution still needs minimal Gemini headroom for background coordination.
            if let Some(gem) = snapshot.group_headroom(QuotaGroup::Gemini)
                && gem <= 0.005
            {
                return Some(0.0);
            }
            Some(p3)
        }
        QuotaDemand::Both => {
            let gem = snapshot.group_headroom(QuotaGroup::Gemini)?;
            let p3 = snapshot.group_headroom(QuotaGroup::ThirdParty)?;
            Some(gem.min(p3))
        }
    }
}
