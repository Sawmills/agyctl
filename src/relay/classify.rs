//! Google Antigravity HTTP/gRPC-JSON failure classifier and retry/failover advisor.

use serde::{Deserialize, Serialize};

use crate::quota::QuotaGroup;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum FailureClass {
    Ok,
    RpmRateLimit,
    Quota5hExhausted,
    QuotaWeeklyExhausted,
    ModelOverload503,
    AuthExpired401,
    EntitlementDenied403,
    ServerError5xx,
    ClientError4xx,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RetryAdvice {
    PassThrough,
    RetryAfterSeconds(u64),
    FailoverAccount { group: Option<QuotaGroup> },
    RenewLogin,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Classification {
    pub class: FailureClass,
    pub advice: RetryAdvice,
    pub group: Option<QuotaGroup>,
}

/// Classify a Google Antigravity API response from its HTTP status, Retry-After header,
/// and (truncated, non-secret) response snippet.
pub fn classify_response(
    status: u16,
    retry_after_secs: Option<u64>,
    body_snippet: &str,
) -> Classification {
    if (200..300).contains(&status) {
        return Classification {
            class: FailureClass::Ok,
            advice: RetryAdvice::PassThrough,
            group: None,
        };
    }

    let lower = body_snippet.to_ascii_lowercase();
    let group = if lower.contains("claude")
        || lower.contains("anthropic")
        || lower.contains("3p-")
        || lower.contains("gpt")
    {
        Some(QuotaGroup::ThirdParty)
    } else if lower.contains("gemini") {
        Some(QuotaGroup::Gemini)
    } else {
        None
    };

    match status {
        401 => Classification {
            class: FailureClass::AuthExpired401,
            advice: RetryAdvice::RenewLogin,
            group,
        },
        403 => Classification {
            class: FailureClass::EntitlementDenied403,
            advice: RetryAdvice::FailoverAccount { group },
            group,
        },
        429 => {
            if lower.contains("per-minute")
                || lower.contains("per minute")
                || lower.contains("rpm")
                || lower.contains("requests per minute")
            {
                Classification {
                    class: FailureClass::RpmRateLimit,
                    advice: RetryAdvice::RetryAfterSeconds(
                        retry_after_secs.unwrap_or(5).clamp(1, 60),
                    ),
                    group,
                }
            } else if lower.contains("weekly") || lower.contains("7-day") || lower.contains("week")
            {
                Classification {
                    class: FailureClass::QuotaWeeklyExhausted,
                    advice: RetryAdvice::FailoverAccount { group },
                    group,
                }
            } else if lower.contains("5-hour")
                || lower.contains("five hour")
                || lower.contains("5h")
                || lower.contains("quota_exhausted")
                || lower.contains("quota exhausted")
                || lower.contains("quota reached")
            {
                Classification {
                    class: FailureClass::Quota5hExhausted,
                    advice: RetryAdvice::FailoverAccount { group },
                    group,
                }
            } else {
                Classification {
                    class: FailureClass::RpmRateLimit,
                    advice: RetryAdvice::RetryAfterSeconds(
                        retry_after_secs.unwrap_or(5).clamp(1, 60),
                    ),
                    group,
                }
            }
        }
        503 | 529 => Classification {
            class: FailureClass::ModelOverload503,
            advice: RetryAdvice::RetryAfterSeconds(retry_after_secs.unwrap_or(3).clamp(1, 30)),
            group,
        },
        500..=599 => Classification {
            class: FailureClass::ServerError5xx,
            advice: RetryAdvice::RetryAfterSeconds(2),
            group,
        },
        _ => Classification {
            class: FailureClass::ClientError4xx,
            advice: RetryAdvice::PassThrough,
            group,
        },
    }
}
