//! Axum HTTP server for `agyctl-central`.

use std::sync::Arc;

use axum::extract::{Form, Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, Uri, header};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use chrono::{Duration, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::auth::AntigravityKeyringEnvelope;
use crate::auth::identity::{AccountIdentity, verify_replacement};
use crate::central::dashboard::{
    DashboardContext, DashboardSnapshot, SCRIPT_JS, STYLE_CSS, render_dashboard_html,
    render_dashboard_partial,
};
use crate::central::owner::RefreshOwner;
use crate::central::sso::{
    OIDC_COOKIE_NAME, SESSION_COOKIE_NAME, SsoManager, clear_cookie, encode_query_component,
    sanitize_next,
};
use crate::central::storage::{
    AuditEvent, CentralStore, EnrollmentChallenge, LoanRecord, MachineRecord, ServerAccountRecord,
    SoftLeaseRecord,
};
use crate::central::vault::{VaultCipher, generate_secret_token, hash_machine_token};
use crate::config::validate_alias;
use crate::error::CentralError;
use crate::quota::{QuotaGroup, QuotaSnapshot};
use crate::store::PlanTier;

/// Shared server application state.
pub struct CentralAppState {
    pub store: Arc<dyn CentralStore>,
    pub vault: VaultCipher,
    pub owner: Arc<RefreshOwner>,
    pub public_url: String,
    /// Optional trusted header used only when OIDC SSO is disabled (local dev/tests).
    pub sso_header: String,
    /// Optional Google Workspace OIDC SSO manager (`--sso-config`).
    pub sso: Option<Arc<SsoManager>>,
}

impl IntoResponse for CentralError {
    fn into_response(self) -> Response {
        let status = match &self {
            Self::Unauthorized(_) => StatusCode::UNAUTHORIZED,
            Self::Forbidden(_) => StatusCode::FORBIDDEN,
            Self::NotFound(_) => StatusCode::NOT_FOUND,
            Self::Conflict(_) => StatusCode::CONFLICT,
            Self::LeaseUnavailable(_) => StatusCode::SERVICE_UNAVAILABLE,
            Self::Vault(_) | Self::Storage(_) => StatusCode::INTERNAL_SERVER_ERROR,
        };
        (
            status,
            Json(serde_json::json!({ "error": self.to_string() })),
        )
            .into_response()
    }
}

/// Build the Axum router for `agyctl-central`.
pub fn build_router(state: Arc<CentralAppState>) -> Router {
    Router::new()
        .route("/", get(dashboard_handler))
        .route("/dashboard/partial", get(dashboard_partial_handler))
        .route("/assets/dashboard.css", get(dashboard_css_handler))
        .route("/assets/dashboard.js", get(dashboard_js_handler))
        .route("/health", get(health_handler))
        .route("/ready", get(ready_handler))
        // Google Workspace OIDC SSO & browser enrollment approval
        .route("/auth/login", get(auth_login_handler))
        .route("/auth/callback", get(auth_callback_handler))
        .route("/auth/logout", post(auth_logout_handler))
        .route("/enroll/approve", post(browser_enroll_approve))
        // Browser dashboard actions (CSRF + same-origin guarded)
        .route("/ui/accounts/refresh", post(ui_refresh_account))
        .route("/ui/accounts/refresh-all", post(ui_refresh_all_accounts))
        .route("/ui/accounts/label", post(ui_label_account))
        .route("/ui/accounts/rename", post(ui_rename_account))
        .route("/ui/accounts/delete", post(ui_delete_account))
        .route("/ui/accounts/reset", post(ui_claim_reset))
        .route("/ui/loans/create", post(ui_create_loan))
        .route("/ui/loans/end", post(ui_end_loan))
        .route("/ui/leases/release", post(ui_release_lease))
        .route("/ui/machines/revoke", post(ui_revoke_machine))
        // Machine enrollment & devices
        .route("/v1/enroll/start", post(enroll_start))
        .route("/v1/enroll/poll/{code}", get(enroll_poll))
        .route("/v1/enroll/approve", post(enroll_approve))
        .route("/v1/devices", get(list_devices))
        .route("/v1/devices/{id}", delete(revoke_device))
        // Server accounts & short-lived token leasing
        .route("/v1/accounts", get(list_accounts).post(upsert_account))
        .route("/v1/accounts/{alias}", delete(delete_account))
        .route("/v1/accounts/{alias}/token", get(lease_account_token))
        .route(
            "/v1/accounts/{alias}/resets/claim",
            post(claim_account_reset),
        )
        .route("/v1/accounts/{alias}/rename", post(rename_account))
        .route("/v1/accounts/{alias}/label", post(label_account))
        // Teammate loans
        .route("/v1/loans", get(list_loans).post(create_loan))
        .route("/v1/loans/{id}", delete(end_loan))
        .route("/v1/loans/audit", get(list_audit))
        // Soft swarm / multi-lane leases
        .route("/v1/leases", get(list_leases).post(acquire_lease))
        .route("/v1/leases/{id}", delete(release_lease))
        .with_state(state)
}

async fn health_handler() -> impl IntoResponse {
    Json(serde_json::json!({ "ok": true }))
}

async fn ready_handler(State(st): State<Arc<CentralAppState>>) -> impl IntoResponse {
    match st.store.check_ready().await {
        Ok(()) => (
            StatusCode::OK,
            Json(serde_json::json!({
                "ready": true,
                "databaseReachable": true,
                "storeMode": st.store.store_mode(),
            })),
        ),
        Err(err) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({
                "ready": false,
                "databaseReachable": false,
                "storeMode": st.store.store_mode(),
                "error": err.to_string(),
            })),
        ),
    }
}

const DASHBOARD_CSP: &str = "default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self' data:; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";
const DEV_LOCAL_CSRF: &str = "dev-local-csrf";

fn apply_html_security_headers(resp: &mut Response) {
    let h = resp.headers_mut();
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("same-origin"),
    );
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(DASHBOARD_CSP),
    );
}

async fn dashboard_css_handler() -> impl IntoResponse {
    (
        [
            (header::CONTENT_TYPE, "text/css; charset=utf-8"),
            (header::CACHE_CONTROL, "public, max-age=300"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        STYLE_CSS,
    )
}

async fn dashboard_js_handler() -> impl IntoResponse {
    (
        [
            (
                header::CONTENT_TYPE,
                "application/javascript; charset=utf-8",
            ),
            (header::CACHE_CONTROL, "public, max-age=300"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        SCRIPT_JS,
    )
}

#[derive(Deserialize)]
struct DashboardQuery {
    enroll: Option<String>,
    approved: Option<String>,
    notice: Option<String>,
    error: Option<String>,
}

struct DashboardData {
    accounts: Vec<ServerAccountRecord>,
    leases: Vec<SoftLeaseRecord>,
    loans: Vec<LoanRecord>,
    machines: Vec<MachineRecord>,
    audit: Vec<AuditEvent>,
}

async fn load_dashboard_data(st: &CentralAppState, user: Option<&str>) -> DashboardData {
    let accounts = match user {
        Some(email) => st
            .store
            .list_accounts_for_user(email)
            .await
            .unwrap_or_default(),
        None => st.store.list_all_accounts().await.unwrap_or_default(),
    };
    let effective_user = user.or_else(|| accounts.first().map(|a| a.owner_user.as_str()));
    let loans = match effective_user {
        Some(email) => st
            .store
            .list_loans_for_user(email)
            .await
            .unwrap_or_default(),
        None => Vec::new(),
    };
    let machines = match effective_user {
        Some(email) => st.store.list_machines(email).await.unwrap_or_default(),
        None => Vec::new(),
    };
    let audit = match effective_user {
        Some(email) => st.store.list_audit(email, 25).await.unwrap_or_default(),
        None => Vec::new(),
    };
    let all_leases = st.store.list_active_leases().await.unwrap_or_default();
    let leases = match user {
        Some(email) => all_leases
            .into_iter()
            .filter(|l| {
                l.holder_user.eq_ignore_ascii_case(email)
                    || accounts.iter().any(|a| a.id == l.account_id)
            })
            .collect(),
        None => all_leases,
    };
    DashboardData {
        accounts,
        leases,
        loans,
        machines,
        audit,
    }
}

async fn dashboard_handler(
    State(st): State<Arc<CentralAppState>>,
    headers: HeaderMap,
    uri: Uri,
    Query(query): Query<DashboardQuery>,
) -> Response {
    let session = match &st.sso {
        Some(sso) => match sso.verify_session(&headers, &st.vault) {
            Some(sess) => Some(sess),
            None => {
                let next_uri = uri.path_and_query().map(|pq| pq.as_str()).unwrap_or("/");
                let encoded = encode_query_component(next_uri);
                return Redirect::to(&format!("/auth/login?next={encoded}")).into_response();
            }
        },
        None => None,
    };

    let data = load_dashboard_data(&st, session.as_ref().map(|s| s.email.as_str())).await;
    let approved_notice = query.approved.as_deref().map(|code| {
        format!("Approved machine enrollment for code {code}. You may return to your terminal.")
    });
    let notice = query.notice.as_deref().or(approved_notice.as_deref());
    let csrf_token = session
        .as_ref()
        .map(|s| s.csrf.as_str())
        .unwrap_or(DEV_LOCAL_CSRF);

    let snap = DashboardSnapshot {
        accounts: &data.accounts,
        leases: &data.leases,
        loans: &data.loans,
        machines: &data.machines,
        audit: &data.audit,
        store_mode: st.store.store_mode(),
        public_url: &st.public_url,
        server_time: Utc::now(),
    };
    let ctx = DashboardContext {
        signed_in_user: session.as_ref().map(|s| s.email.as_str()),
        csrf_token,
        enroll_code: query.enroll.as_deref(),
        enroll_machine_name: None,
        notice,
        error: query.error.as_deref(),
    };

    let mut resp = Html(render_dashboard_html(&snap, &ctx)).into_response();
    apply_html_security_headers(&mut resp);
    resp
}

async fn dashboard_partial_handler(
    State(st): State<Arc<CentralAppState>>,
    headers: HeaderMap,
    Query(query): Query<DashboardQuery>,
) -> Response {
    let session = match &st.sso {
        Some(sso) => match sso.verify_session(&headers, &st.vault) {
            Some(sess) => Some(sess),
            None => return StatusCode::UNAUTHORIZED.into_response(),
        },
        None => None,
    };

    let data = load_dashboard_data(&st, session.as_ref().map(|s| s.email.as_str())).await;
    let csrf_token = session
        .as_ref()
        .map(|s| s.csrf.as_str())
        .unwrap_or(DEV_LOCAL_CSRF);
    let snap = DashboardSnapshot {
        accounts: &data.accounts,
        leases: &data.leases,
        loans: &data.loans,
        machines: &data.machines,
        audit: &data.audit,
        store_mode: st.store.store_mode(),
        public_url: &st.public_url,
        server_time: Utc::now(),
    };
    let ctx = DashboardContext {
        signed_in_user: session.as_ref().map(|s| s.email.as_str()),
        csrf_token,
        enroll_code: query.enroll.as_deref(),
        enroll_machine_name: None,
        notice: None,
        error: None,
    };

    let mut resp = Html(render_dashboard_partial(&snap, &ctx)).into_response();
    apply_html_security_headers(&mut resp);
    resp
}

fn check_same_origin(st: &CentralAppState, headers: &HeaderMap) -> Result<(), CentralError> {
    let expected = reqwest::Url::parse(&st.public_url)
        .map_err(|_| CentralError::Storage("invalid public_url".into()))?;
    if let Some(raw_origin) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) {
        let parsed = reqwest::Url::parse(raw_origin)
            .map_err(|_| CentralError::Forbidden("invalid Origin header".into()))?;
        if parsed.origin() != expected.origin() {
            return Err(CentralError::Forbidden(
                "cross-origin request refused".into(),
            ));
        }
        return Ok(());
    }
    if st.sso.is_some() {
        return Err(CentralError::Forbidden(
            "missing Origin header on browser mutation".into(),
        ));
    }
    Ok(())
}

fn verify_browser_mutation(
    st: &CentralAppState,
    headers: &HeaderMap,
    form_csrf: &str,
) -> Result<String, CentralError> {
    check_same_origin(st, headers)?;
    match &st.sso {
        Some(sso) => {
            let session = sso.verify_session(headers, &st.vault).ok_or_else(|| {
                CentralError::Unauthorized("sign in first to perform this action".into())
            })?;
            if session.csrf != form_csrf {
                return Err(CentralError::Forbidden("invalid CSRF token".into()));
            }
            Ok(session.email)
        }
        None => {
            if form_csrf != DEV_LOCAL_CSRF {
                return Err(CentralError::Forbidden("invalid CSRF token".into()));
            }
            let user = headers
                .get(&st.sso_header)
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("local")
                .to_string();
            Ok(user)
        }
    }
}

fn redirect_notice(msg: &str) -> Response {
    let encoded = encode_query_component(msg);
    let mut resp = Redirect::to(&format!("/?notice={encoded}")).into_response();
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

fn redirect_error(msg: &str) -> Response {
    let encoded = encode_query_component(msg);
    let mut resp = Redirect::to(&format!("/?error={encoded}")).into_response();
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

#[derive(Deserialize)]
struct UiAliasForm {
    csrf: String,
    alias: String,
}

#[derive(Deserialize)]
struct UiCsrfOnlyForm {
    csrf: String,
}

#[derive(Deserialize)]
struct UiLabelForm {
    csrf: String,
    alias: String,
    #[serde(default)]
    label: String,
}

#[derive(Deserialize)]
struct UiRenameForm {
    csrf: String,
    alias: String,
    new_alias: String,
}

#[derive(Deserialize)]
struct UiDeleteForm {
    csrf: String,
    alias: String,
    confirm: String,
}

#[derive(Deserialize)]
struct UiResetForm {
    csrf: String,
    alias: String,
    #[serde(default)]
    reset_id: String,
}

#[derive(Deserialize)]
struct UiCreateLoanForm {
    csrf: String,
    alias: String,
    borrower_user: String,
    #[serde(default = "default_loan_hours")]
    duration_hours: i64,
}

#[derive(Deserialize)]
struct UiIdForm {
    csrf: String,
    id: String,
}

async fn ui_refresh_account(
    State(st): State<Arc<CentralAppState>>,
    headers: HeaderMap,
    Form(form): Form<UiAliasForm>,
) -> Result<Response, CentralError> {
    let user = verify_browser_mutation(&st, &headers, &form.csrf)?;
    let Some(account) = st
        .store
        .get_account_by_alias(&user, form.alias.trim())
        .await?
    else {
        return Ok(redirect_error(&format!(
            "Account `{}` not found.",
            form.alias.trim()
        )));
    };
    let access_env = match st.owner.lease_access_envelope(&account).await {
        Ok(env) => env,
        Err(e) => {
            return Ok(redirect_error(&format!(
                "Could not lease token for `{}`: {e}",
                account.alias
            )));
        }
    };
    let http = reqwest::Client::new();
    match crate::quota::fetch::fetch_quota_direct(&http, &access_env.token.access_token, None).await
    {
        Ok(snap) => {
            st.store.update_account_quota(&account.id, snap).await?;
            Ok(redirect_notice(&format!(
                "Refreshed live quota for `{}`.",
                account.alias
            )))
        }
        Err(e) => Ok(redirect_error(&format!(
            "Live quota refresh failed for `{}`: {e}",
            account.alias
        ))),
    }
}

async fn ui_refresh_all_accounts(
    State(st): State<Arc<CentralAppState>>,
    headers: HeaderMap,
    Form(form): Form<UiCsrfOnlyForm>,
) -> Result<Response, CentralError> {
    let user = verify_browser_mutation(&st, &headers, &form.csrf)?;
    let accounts = st.store.list_accounts_for_user(&user).await?;
    let http = reqwest::Client::new();
    let mut ok_count = 0usize;
    let mut err_count = 0usize;
    for account in accounts {
        match st.owner.lease_access_envelope(&account).await {
            Ok(env) => {
                match crate::quota::fetch::fetch_quota_direct(&http, &env.token.access_token, None)
                    .await
                {
                    Ok(snap) => {
                        if st
                            .store
                            .update_account_quota(&account.id, snap)
                            .await
                            .is_ok()
                        {
                            ok_count += 1;
                        } else {
                            err_count += 1;
                        }
                    }
                    Err(_) => err_count += 1,
                }
            }
            Err(_) => err_count += 1,
        }
    }
    if err_count == 0 {
        Ok(redirect_notice(&format!(
            "Refreshed live quota for {ok_count} account{}.",
            if ok_count == 1 { "" } else { "s" }
        )))
    } else {
        Ok(redirect_notice(&format!(
            "Refreshed {ok_count} account(s); {err_count} failed — check credentials or retry."
        )))
    }
}

async fn ui_label_account(
    State(st): State<Arc<CentralAppState>>,
    headers: HeaderMap,
    Form(form): Form<UiLabelForm>,
) -> Result<Response, CentralError> {
    let user = verify_browser_mutation(&st, &headers, &form.csrf)?;
    let alias = form.alias.trim();
    let label = {
        let trimmed = form.label.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.chars().take(64).collect::<String>())
        }
    };
    match st
        .store
        .set_account_label(&user, alias, label.clone())
        .await
    {
        Ok(saved) => {
            let _ = st
                .store
                .record_audit(AuditEvent {
                    id: Uuid::new_v4().to_string(),
                    timestamp: Utc::now(),
                    actor: user,
                    action: "account.label".to_string(),
                    target: saved.alias.clone(),
                    detail: label
                        .as_deref()
                        .map(|l| format!("set label to `{l}`"))
                        .unwrap_or_else(|| "cleared label".to_string()),
                })
                .await;
            Ok(redirect_notice(&format!(
                "Updated label for `{}`.",
                saved.alias
            )))
        }
        Err(e) => Ok(redirect_error(&e.to_string())),
    }
}

async fn ui_rename_account(
    State(st): State<Arc<CentralAppState>>,
    headers: HeaderMap,
    Form(form): Form<UiRenameForm>,
) -> Result<Response, CentralError> {
    let user = verify_browser_mutation(&st, &headers, &form.csrf)?;
    let old = form.alias.trim();
    let new = form.new_alias.trim();
    if let Err(e) = validate_alias(new) {
        return Ok(redirect_error(&format!("Invalid alias `{new}`: {e}")));
    }
    match st.store.rename_account(&user, old, new).await {
        Ok(saved) => {
            let _ = st
                .store
                .record_audit(AuditEvent {
                    id: Uuid::new_v4().to_string(),
                    timestamp: Utc::now(),
                    actor: user,
                    action: "account.rename".to_string(),
                    target: saved.alias.clone(),
                    detail: format!("renamed `{old}` -> `{}`", saved.alias),
                })
                .await;
            Ok(redirect_notice(&format!(
                "Renamed account `{old}` to `{}`.",
                saved.alias
            )))
        }
        Err(e) => Ok(redirect_error(&e.to_string())),
    }
}

async fn ui_delete_account(
    State(st): State<Arc<CentralAppState>>,
    headers: HeaderMap,
    Form(form): Form<UiDeleteForm>,
) -> Result<Response, CentralError> {
    let user = verify_browser_mutation(&st, &headers, &form.csrf)?;
    let alias = form.alias.trim();
    if form.confirm.trim() != alias {
        return Ok(redirect_error(&format!(
            "Confirmation mismatch: type `{alias}` exactly to remove it."
        )));
    }
    match st.store.delete_account(&user, alias).await {
        Ok(()) => {
            let _ = st
                .store
                .record_audit(AuditEvent {
                    id: Uuid::new_v4().to_string(),
                    timestamp: Utc::now(),
                    actor: user,
                    action: "account.delete".to_string(),
                    target: alias.to_string(),
                    detail: "soft-deleted via dashboard and ended active loans/leases".to_string(),
                })
                .await;
            Ok(redirect_notice(&format!("Removed account `{alias}`.")))
        }
        Err(e) => Ok(redirect_error(&e.to_string())),
    }
}

async fn ui_claim_reset(
    State(st): State<Arc<CentralAppState>>,
    headers: HeaderMap,
    Form(form): Form<UiResetForm>,
) -> Result<Response, CentralError> {
    let user = verify_browser_mutation(&st, &headers, &form.csrf)?;
    let alias = form.alias.trim();
    let Some(account) = st.store.get_account_by_alias(&user, alias).await? else {
        return Ok(redirect_error(&format!("Account `{alias}` not found.")));
    };
    if !account.owner_user.eq_ignore_ascii_case(&user) {
        return Ok(redirect_error(
            "Borrowers cannot redeem a lender's banked quota resets.",
        ));
    }
    let requested = (!form.reset_id.trim().is_empty()).then_some(form.reset_id.trim());
    let chosen_reset = match account.quota.select_soonest_eligible_reset(requested) {
        Ok(r) => r.clone(),
        Err(e) => return Ok(redirect_error(&e.to_string())),
    };
    let access_env = match st.owner.lease_access_envelope(&account).await {
        Ok(env) => env,
        Err(e) => return Ok(redirect_error(&format!("Token lease failed: {e}"))),
    };
    let request_id = Uuid::new_v4().to_string();
    let http = reqwest::Client::new();
    match crate::quota::fetch::claim_banked_quota_reset(
        &http,
        &access_env.token.access_token,
        &chosen_reset.reset_id,
        &request_id,
        account.quota.cloudaicompanion_project.as_deref(),
        None,
    )
    .await
    {
        Ok(updated) => {
            let _ = st.store.update_account_quota(&account.id, updated).await;
            let _ = st
                .store
                .record_audit(AuditEvent {
                    id: Uuid::new_v4().to_string(),
                    timestamp: Utc::now(),
                    actor: user,
                    action: "reset.claim".to_string(),
                    target: account.alias.clone(),
                    detail: format!(
                        "reset_id={} request_id={request_id} (dashboard)",
                        chosen_reset.reset_id
                    ),
                })
                .await;
            Ok(redirect_notice(&format!(
                "Claimed banked reset `{}` on `{}`.",
                chosen_reset
                    .display_label
                    .as_deref()
                    .unwrap_or(&chosen_reset.reset_id),
                account.alias
            )))
        }
        Err(e) => Ok(redirect_error(&format!("Reset claim failed: {e}"))),
    }
}

async fn ui_create_loan(
    State(st): State<Arc<CentralAppState>>,
    headers: HeaderMap,
    Form(form): Form<UiCreateLoanForm>,
) -> Result<Response, CentralError> {
    let user = verify_browser_mutation(&st, &headers, &form.csrf)?;
    let alias = form.alias.trim();
    let borrower = form.borrower_user.trim().to_ascii_lowercase();
    if borrower.is_empty() || !borrower.contains('@') {
        return Ok(redirect_error("Enter a valid teammate email address."));
    }
    if borrower.eq_ignore_ascii_case(&user) {
        return Ok(redirect_error("You already own this account."));
    }
    let Some(acc) = st.store.get_account_by_alias(&user, alias).await? else {
        return Ok(redirect_error(&format!("Account `{alias}` not found.")));
    };
    if !acc.owner_user.eq_ignore_ascii_case(&user) {
        return Ok(redirect_error("Cannot sub-lend a borrowed account."));
    }
    let now = Utc::now();
    let hours = form.duration_hours.clamp(1, 720);
    let loan = LoanRecord {
        id: Uuid::new_v4().to_string(),
        account_id: acc.id,
        alias: acc.alias.clone(),
        lender_user: user.clone(),
        borrower_user: borrower.clone(),
        expires_at: now + Duration::hours(hours),
        created_at: now,
        ended_at: None,
    };
    match st.store.create_loan(loan).await {
        Ok(saved) => {
            let _ = st
                .store
                .record_audit(AuditEvent {
                    id: Uuid::new_v4().to_string(),
                    timestamp: now,
                    actor: user,
                    action: "loan.create".to_string(),
                    target: format!("{} -> {}", saved.alias, saved.borrower_user),
                    detail: format!("loan_id={} duration={}h (dashboard)", saved.id, hours),
                })
                .await;
            Ok(redirect_notice(&format!(
                "Lent `{}` to {} for {}h.",
                saved.alias, saved.borrower_user, hours
            )))
        }
        Err(e) => Ok(redirect_error(&e.to_string())),
    }
}

async fn ui_end_loan(
    State(st): State<Arc<CentralAppState>>,
    headers: HeaderMap,
    Form(form): Form<UiIdForm>,
) -> Result<Response, CentralError> {
    let user = verify_browser_mutation(&st, &headers, &form.csrf)?;
    match st.store.end_loan(&user, form.id.trim()).await {
        Ok(()) => {
            let _ = st
                .store
                .record_audit(AuditEvent {
                    id: Uuid::new_v4().to_string(),
                    timestamp: Utc::now(),
                    actor: user,
                    action: "loan.end".to_string(),
                    target: form.id.trim().to_string(),
                    detail: "ended via dashboard".to_string(),
                })
                .await;
            Ok(redirect_notice("Ended teammate loan."))
        }
        Err(e) => Ok(redirect_error(&e.to_string())),
    }
}

async fn ui_release_lease(
    State(st): State<Arc<CentralAppState>>,
    headers: HeaderMap,
    Form(form): Form<UiIdForm>,
) -> Result<Response, CentralError> {
    let user = verify_browser_mutation(&st, &headers, &form.csrf)?;
    let lease_id = form.id.trim();
    let accounts = st.store.list_accounts_for_user(&user).await?;
    let active = st.store.list_active_leases().await?;
    let owned_or_held = active.iter().find(|l| {
        l.id == lease_id
            && (l.holder_user.eq_ignore_ascii_case(&user)
                || accounts.iter().any(|a| a.id == l.account_id))
    });
    if owned_or_held.is_none() {
        return Ok(redirect_error(
            "Lease not found or not authorized to release.",
        ));
    }
    match st.store.release_soft_lease(lease_id).await {
        Ok(()) => {
            let _ = st
                .store
                .record_audit(AuditEvent {
                    id: Uuid::new_v4().to_string(),
                    timestamp: Utc::now(),
                    actor: user,
                    action: "lease.release".to_string(),
                    target: lease_id.to_string(),
                    detail: "released via dashboard".to_string(),
                })
                .await;
            Ok(redirect_notice("Released swarm soft lease."))
        }
        Err(e) => Ok(redirect_error(&e.to_string())),
    }
}

async fn ui_revoke_machine(
    State(st): State<Arc<CentralAppState>>,
    headers: HeaderMap,
    Form(form): Form<UiIdForm>,
) -> Result<Response, CentralError> {
    let user = verify_browser_mutation(&st, &headers, &form.csrf)?;
    let id = form.id.trim();
    match st.store.revoke_machine(&user, id).await {
        Ok(()) => {
            let _ = st
                .store
                .record_audit(AuditEvent {
                    id: Uuid::new_v4().to_string(),
                    timestamp: Utc::now(),
                    actor: user,
                    action: "machine.revoke".to_string(),
                    target: id.to_string(),
                    detail: "revoked via dashboard".to_string(),
                })
                .await;
            Ok(redirect_notice(
                "Revoked machine. Existing short-lived access tokens remain valid until expiry.",
            ))
        }
        Err(e) => Ok(redirect_error(&e.to_string())),
    }
}

#[derive(Deserialize)]
struct LoginQuery {
    next: Option<String>,
}

async fn auth_login_handler(
    State(st): State<Arc<CentralAppState>>,
    Query(query): Query<LoginQuery>,
) -> Result<Response, CentralError> {
    let sso = st
        .sso
        .as_ref()
        .ok_or_else(|| CentralError::NotFound("SSO is not configured on this server".into()))?;
    let (auth_url, cookie) = sso
        .start_login(query.next.as_deref(), &st.vault, &st.public_url)
        .await?;
    let mut resp = Redirect::to(&auth_url).into_response();
    if let Ok(val) = HeaderValue::from_str(&cookie) {
        resp.headers_mut().append(header::SET_COOKIE, val);
    }
    Ok(resp)
}

#[derive(Deserialize)]
struct CallbackQuery {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
}

async fn auth_callback_handler(
    State(st): State<Arc<CentralAppState>>,
    headers: HeaderMap,
    Query(query): Query<CallbackQuery>,
) -> Result<Response, CentralError> {
    if let Some(err) = query.error {
        return Err(CentralError::Unauthorized(format!(
            "OIDC sign-in rejected: {err}"
        )));
    }
    let sso = st
        .sso
        .as_ref()
        .ok_or_else(|| CentralError::NotFound("SSO is not configured on this server".into()))?;
    let code = query
        .code
        .as_deref()
        .ok_or_else(|| CentralError::Unauthorized("missing OIDC code".into()))?;
    let state = query
        .state
        .as_deref()
        .ok_or_else(|| CentralError::Unauthorized("missing OIDC state".into()))?;

    let (_session, session_cookie, next_path) = sso
        .finish_callback(code, state, &headers, &st.vault, &st.public_url)
        .await?;

    let mut resp = Redirect::to(&sanitize_next(Some(&next_path))).into_response();
    if let Ok(val) = HeaderValue::from_str(&session_cookie) {
        resp.headers_mut().append(header::SET_COOKIE, val);
    }
    if let Ok(clear_val) = HeaderValue::from_str(&clear_cookie(OIDC_COOKIE_NAME, &st.public_url)) {
        resp.headers_mut().append(header::SET_COOKIE, clear_val);
    }
    Ok(resp)
}

async fn auth_logout_handler(
    State(st): State<Arc<CentralAppState>>,
    headers: HeaderMap,
    form: Result<Form<UiCsrfOnlyForm>, axum::extract::rejection::FormRejection>,
) -> Result<Response, CentralError> {
    if let Some(sso) = &st.sso
        && let Some(session) = sso.verify_session(&headers, &st.vault)
    {
        check_same_origin(&st, &headers)?;
        let provided = form.as_ref().ok().map(|f| f.csrf.as_str()).unwrap_or("");
        if session.csrf != provided {
            return Err(CentralError::Forbidden("invalid CSRF token".into()));
        }
    }
    let mut resp = Redirect::to("/").into_response();
    if let Ok(val) = HeaderValue::from_str(&clear_cookie(SESSION_COOKIE_NAME, &st.public_url)) {
        resp.headers_mut().append(header::SET_COOKIE, val);
    }
    Ok(resp)
}

#[derive(Deserialize)]
struct BrowserEnrollApproveForm {
    user_code: String,
    csrf: String,
}

async fn browser_enroll_approve(
    State(st): State<Arc<CentralAppState>>,
    headers: HeaderMap,
    Form(form): Form<BrowserEnrollApproveForm>,
) -> Result<Response, CentralError> {
    check_same_origin(&st, &headers)?;
    let sso = st
        .sso
        .as_ref()
        .ok_or_else(|| CentralError::Unauthorized("SSO session required".into()))?;
    let session = sso
        .verify_session(&headers, &st.vault)
        .ok_or_else(|| CentralError::Unauthorized("sign in first to approve enrollment".into()))?;
    if session.csrf != form.csrf {
        return Err(CentralError::Forbidden("invalid CSRF token".into()));
    }

    let raw_token = generate_secret_token("agydev");
    let now = Utc::now();
    let machine = MachineRecord {
        id: Uuid::new_v4().to_string(),
        owner_user: session.email.clone(),
        name: format!("machine-{}", form.user_code.trim()),
        token_hash: hash_machine_token(&raw_token),
        created_at: now,
        last_seen_at: now,
        revoked: false,
    };
    let approved = st
        .store
        .approve_enrollment(form.user_code.trim(), &session.email, machine, &raw_token)
        .await?;
    let _ = st
        .store
        .record_audit(AuditEvent {
            id: Uuid::new_v4().to_string(),
            timestamp: now,
            actor: session.email,
            action: "enroll_approve".to_string(),
            target: approved.id,
            detail: format!("approved via Google SSO ({})", form.user_code.trim()),
        })
        .await;
    let encoded_code = encode_query_component(form.user_code.trim());
    Ok(Redirect::to(&format!("/?approved={encoded_code}")).into_response())
}

async fn authenticate(
    st: &CentralAppState,
    headers: &HeaderMap,
) -> Result<MachineRecord, CentralError> {
    let raw = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .ok_or_else(|| CentralError::Unauthorized("missing Bearer machine token".to_string()))?;
    let hash = hash_machine_token(raw.trim());
    st.store
        .authenticate_machine(&hash)
        .await?
        .ok_or_else(|| CentralError::Unauthorized("invalid or revoked machine token".to_string()))
}

#[derive(Deserialize)]
pub struct EnrollStartRequest {
    pub machine_name: String,
}

#[derive(Serialize, Deserialize)]
pub struct EnrollStartResponse {
    pub code: String,
    pub user_code: String,
    pub verification_url: String,
    pub expires_at: chrono::DateTime<Utc>,
}

async fn enroll_start(
    State(st): State<Arc<CentralAppState>>,
    Json(req): Json<EnrollStartRequest>,
) -> Result<Json<EnrollStartResponse>, CentralError> {
    let code = Uuid::new_v4().to_string();
    let short = &code[..8].to_ascii_uppercase();
    let user_code = format!("{}-{}", &short[..4], &short[4..8]);
    let expires_at = Utc::now() + Duration::minutes(10);
    let ch = EnrollmentChallenge {
        code: code.clone(),
        user_code: user_code.clone(),
        machine_name: req.machine_name,
        approved_user: None,
        issued_token: None,
        expires_at,
    };
    st.store.create_enrollment(ch).await?;
    Ok(Json(EnrollStartResponse {
        code,
        user_code: user_code.clone(),
        verification_url: format!(
            "{}/?enroll={}",
            st.public_url.trim_end_matches('/'),
            user_code
        ),
        expires_at,
    }))
}

#[derive(Serialize, Deserialize)]
pub struct EnrollPollResponse {
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
}

async fn enroll_poll(
    State(st): State<Arc<CentralAppState>>,
    Path(code): Path<String>,
) -> Result<Json<EnrollPollResponse>, CentralError> {
    let ch = st
        .store
        .get_enrollment(&code)
        .await?
        .ok_or_else(|| CentralError::NotFound("enrollment code not found".to_string()))?;
    if let (Some(user), Some(token)) = (ch.approved_user, ch.issued_token) {
        return Ok(Json(EnrollPollResponse {
            status: "approved".to_string(),
            user: Some(user),
            token: Some(token),
        }));
    }
    if ch.expires_at < Utc::now() {
        return Ok(Json(EnrollPollResponse {
            status: "expired".to_string(),
            user: None,
            token: None,
        }));
    }
    Ok(Json(EnrollPollResponse {
        status: "pending".to_string(),
        user: None,
        token: None,
    }))
}

#[derive(Deserialize)]
pub struct EnrollApproveRequest {
    pub user_code: String,
    #[serde(default)]
    pub owner_user: Option<String>,
}

async fn enroll_approve(
    State(st): State<Arc<CentralAppState>>,
    headers: HeaderMap,
    Json(req): Json<EnrollApproveRequest>,
) -> Result<Json<MachineRecord>, CentralError> {
    let owner = if let Some(sso) = &st.sso {
        sso.verify_session(&headers, &st.vault)
            .map(|s| s.email)
            .ok_or_else(|| {
                CentralError::Unauthorized(
                    "valid SSO session required to approve enrollment".into(),
                )
            })?
    } else {
        headers
            .get(&st.sso_header)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string)
            .or(req.owner_user)
            .ok_or_else(|| CentralError::Unauthorized("missing SSO user identity".to_string()))?
    };
    let raw_token = generate_secret_token("agydev");
    let now = Utc::now();
    let machine = MachineRecord {
        id: Uuid::new_v4().to_string(),
        owner_user: owner.clone(),
        name: format!("machine-{}", req.user_code),
        token_hash: hash_machine_token(&raw_token),
        created_at: now,
        last_seen_at: now,
        revoked: false,
    };
    let saved = st
        .store
        .approve_enrollment(&req.user_code, &owner, machine, &raw_token)
        .await?;
    Ok(Json(saved))
}

async fn list_devices(
    State(st): State<Arc<CentralAppState>>,
    headers: HeaderMap,
) -> Result<Json<Vec<MachineRecord>>, CentralError> {
    let machine = authenticate(&st, &headers).await?;
    Ok(Json(st.store.list_machines(&machine.owner_user).await?))
}

async fn revoke_device(
    State(st): State<Arc<CentralAppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<StatusCode, CentralError> {
    let machine = authenticate(&st, &headers).await?;
    st.store.revoke_machine(&machine.owner_user, &id).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Sanitized server account summary returned to machines (NEVER includes refresh token).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountSummary {
    pub id: String,
    pub alias: String,
    pub owner_user: String,
    pub borrowed: bool,
    pub label: Option<String>,
    pub identity: AccountIdentity,
    pub plan_tier: PlanTier,
    pub quota: QuotaSnapshot,
    pub active_leases: usize,
}

async fn list_accounts(
    State(st): State<Arc<CentralAppState>>,
    headers: HeaderMap,
) -> Result<Json<Vec<AccountSummary>>, CentralError> {
    let machine = authenticate(&st, &headers).await?;
    let accounts = st.store.list_accounts_for_user(&machine.owner_user).await?;
    let leases = st.store.list_active_leases().await?;
    let summaries = accounts
        .into_iter()
        .map(|a| {
            let active_leases = leases.iter().filter(|l| l.account_id == a.id).count();
            let borrowed = a.owner_user != machine.owner_user;
            AccountSummary {
                id: a.id,
                alias: a.alias,
                owner_user: a.owner_user,
                borrowed,
                label: a.label,
                identity: a.identity,
                plan_tier: a.plan_tier,
                quota: a.quota,
                active_leases,
            }
        })
        .collect();
    Ok(Json(summaries))
}

#[derive(Deserialize)]
pub struct UpsertAccountRequest {
    pub alias: String,
    pub label: Option<String>,
    pub identity: AccountIdentity,
    #[serde(default)]
    pub plan_tier: PlanTier,
    pub envelope: AntigravityKeyringEnvelope,
    #[serde(default)]
    pub allow_adopt: bool,
}

async fn upsert_account(
    State(st): State<Arc<CentralAppState>>,
    headers: HeaderMap,
    Json(req): Json<UpsertAccountRequest>,
) -> Result<Json<AccountSummary>, CentralError> {
    let machine = authenticate(&st, &headers).await?;
    validate_alias(&req.alias).map_err(|e| CentralError::Conflict(e.to_string()))?;

    let existing = st
        .store
        .get_account_by_alias(&machine.owner_user, &req.alias)
        .await?;
    let now = Utc::now();

    let record = if let Some(prev) = existing {
        if prev.owner_user != machine.owner_user {
            return Err(CentralError::Forbidden(
                "cannot overwrite a borrowed account".to_string(),
            ));
        }
        verify_replacement(&req.alias, &prev.identity, &req.identity, req.allow_adopt)
            .map_err(|e| CentralError::Conflict(e.to_string()))?;
        ServerAccountRecord {
            id: prev.id,
            owner_user: machine.owner_user.clone(),
            alias: req.alias.clone(),
            label: req.label.or(prev.label),
            identity: prev.identity.merge_proven(&req.identity),
            plan_tier: if req.plan_tier == PlanTier::Unknown {
                prev.plan_tier
            } else {
                req.plan_tier
            },
            encrypted_envelope: st.vault.encrypt_envelope(&req.envelope)?,
            quota: prev.quota,
            created_at: prev.created_at,
            updated_at: now,
        }
    } else {
        ServerAccountRecord {
            id: Uuid::new_v4().to_string(),
            owner_user: machine.owner_user.clone(),
            alias: req.alias.clone(),
            label: req.label,
            identity: req.identity,
            plan_tier: req.plan_tier,
            encrypted_envelope: st.vault.encrypt_envelope(&req.envelope)?,
            quota: QuotaSnapshot::default(),
            created_at: now,
            updated_at: now,
        }
    };

    let saved = st.store.upsert_account(record).await?;
    let _ = st
        .store
        .record_audit(AuditEvent {
            id: Uuid::new_v4().to_string(),
            timestamp: now,
            actor: machine.owner_user.clone(),
            action: "account.upsert".to_string(),
            target: saved.alias.clone(),
            detail: format!("machine={}", machine.name),
        })
        .await;

    Ok(Json(AccountSummary {
        id: saved.id,
        alias: saved.alias,
        owner_user: saved.owner_user,
        borrowed: false,
        label: saved.label,
        identity: saved.identity,
        plan_tier: saved.plan_tier,
        quota: saved.quota,
        active_leases: 0,
    }))
}

async fn lease_account_token(
    State(st): State<Arc<CentralAppState>>,
    headers: HeaderMap,
    Path(alias): Path<String>,
) -> Result<Json<AntigravityKeyringEnvelope>, CentralError> {
    let machine = authenticate(&st, &headers).await?;
    let account = st
        .store
        .get_account_by_alias(&machine.owner_user, &alias)
        .await?
        .ok_or_else(|| CentralError::NotFound(format!("server account `{alias}` not found")))?;
    let access_only = st.owner.lease_access_envelope(&account).await?;
    Ok(Json(access_only))
}

#[derive(Deserialize)]
pub struct ClaimResetRequest {
    #[serde(default)]
    pub reset_id: Option<String>,
    pub request_id: String,
}

async fn claim_account_reset(
    State(st): State<Arc<CentralAppState>>,
    headers: HeaderMap,
    Path(alias): Path<String>,
    Json(req): Json<ClaimResetRequest>,
) -> Result<Json<QuotaSnapshot>, CentralError> {
    let machine = authenticate(&st, &headers).await?;
    let account = st
        .store
        .get_account_by_alias(&machine.owner_user, &alias)
        .await?
        .ok_or_else(|| CentralError::NotFound(format!("server account `{alias}` not found")))?;
    if account.owner_user != machine.owner_user {
        return Err(CentralError::Forbidden(
            "borrowers cannot redeem a lender's banked quota resets".to_string(),
        ));
    }

    let chosen_reset = account
        .quota
        .select_soonest_eligible_reset(req.reset_id.as_deref())
        .map_err(|e| CentralError::Conflict(e.to_string()))?
        .clone();

    let access_env = st.owner.lease_access_envelope(&account).await?;
    let http = reqwest::Client::new();
    let updated = crate::quota::fetch::claim_banked_quota_reset(
        &http,
        &access_env.token.access_token,
        &chosen_reset.reset_id,
        &req.request_id,
        account.quota.cloudaicompanion_project.as_deref(),
        None,
    )
    .await
    .map_err(|e| CentralError::Storage(e.to_string()))?;

    let _ = st
        .store
        .update_account_quota(&account.id, updated.clone())
        .await;
    let _ = st
        .store
        .record_audit(AuditEvent {
            id: Uuid::new_v4().to_string(),
            timestamp: Utc::now(),
            actor: machine.owner_user,
            action: "reset.claim".to_string(),
            target: account.alias,
            detail: format!(
                "reset_id={} request_id={}",
                chosen_reset.reset_id, req.request_id
            ),
        })
        .await;

    Ok(Json(updated))
}

#[derive(Deserialize)]
pub struct RenameRequest {
    pub new_alias: String,
}

async fn rename_account(
    State(st): State<Arc<CentralAppState>>,
    headers: HeaderMap,
    Path(alias): Path<String>,
    Json(req): Json<RenameRequest>,
) -> Result<Json<AccountSummary>, CentralError> {
    let machine = authenticate(&st, &headers).await?;
    validate_alias(&req.new_alias).map_err(|e| CentralError::Conflict(e.to_string()))?;
    let saved = st
        .store
        .rename_account(&machine.owner_user, &alias, &req.new_alias)
        .await?;
    Ok(Json(AccountSummary {
        id: saved.id,
        alias: saved.alias,
        owner_user: saved.owner_user,
        borrowed: false,
        label: saved.label,
        identity: saved.identity,
        plan_tier: saved.plan_tier,
        quota: saved.quota,
        active_leases: 0,
    }))
}

#[derive(Deserialize)]
pub struct LabelRequest {
    pub label: Option<String>,
}

async fn label_account(
    State(st): State<Arc<CentralAppState>>,
    headers: HeaderMap,
    Path(alias): Path<String>,
    Json(req): Json<LabelRequest>,
) -> Result<Json<AccountSummary>, CentralError> {
    let machine = authenticate(&st, &headers).await?;
    let saved = st
        .store
        .set_account_label(&machine.owner_user, &alias, req.label)
        .await?;
    Ok(Json(AccountSummary {
        id: saved.id,
        alias: saved.alias,
        owner_user: saved.owner_user,
        borrowed: false,
        label: saved.label,
        identity: saved.identity,
        plan_tier: saved.plan_tier,
        quota: saved.quota,
        active_leases: 0,
    }))
}

async fn delete_account(
    State(st): State<Arc<CentralAppState>>,
    headers: HeaderMap,
    Path(alias): Path<String>,
) -> Result<StatusCode, CentralError> {
    let machine = authenticate(&st, &headers).await?;
    st.store.delete_account(&machine.owner_user, &alias).await?;
    let _ = st
        .store
        .record_audit(AuditEvent {
            id: Uuid::new_v4().to_string(),
            timestamp: Utc::now(),
            actor: machine.owner_user,
            action: "account.delete".to_string(),
            target: alias,
            detail: "soft-deleted account and ended active loans/leases".to_string(),
        })
        .await;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
pub struct CreateLoanRequest {
    pub alias: String,
    pub borrower_user: String,
    #[serde(default = "default_loan_hours")]
    pub duration_hours: i64,
}

fn default_loan_hours() -> i64 {
    24
}

async fn create_loan(
    State(st): State<Arc<CentralAppState>>,
    headers: HeaderMap,
    Json(req): Json<CreateLoanRequest>,
) -> Result<Json<LoanRecord>, CentralError> {
    let machine = authenticate(&st, &headers).await?;
    let acc = st
        .store
        .get_account_by_alias(&machine.owner_user, &req.alias)
        .await?
        .ok_or_else(|| CentralError::NotFound(format!("account `{}` not found", req.alias)))?;
    if acc.owner_user != machine.owner_user {
        return Err(CentralError::Forbidden(
            "cannot sub-lend a borrowed account".to_string(),
        ));
    }
    let now = Utc::now();
    let loan = LoanRecord {
        id: Uuid::new_v4().to_string(),
        account_id: acc.id,
        alias: acc.alias,
        lender_user: machine.owner_user.clone(),
        borrower_user: req.borrower_user.clone(),
        expires_at: now + Duration::hours(req.duration_hours.clamp(1, 720)),
        created_at: now,
        ended_at: None,
    };
    let saved = st.store.create_loan(loan).await?;
    let _ = st
        .store
        .record_audit(AuditEvent {
            id: Uuid::new_v4().to_string(),
            timestamp: now,
            actor: machine.owner_user,
            action: "loan.create".to_string(),
            target: format!("{} -> {}", saved.alias, saved.borrower_user),
            detail: format!("loan_id={}", saved.id),
        })
        .await;
    Ok(Json(saved))
}

async fn list_loans(
    State(st): State<Arc<CentralAppState>>,
    headers: HeaderMap,
) -> Result<Json<Vec<LoanRecord>>, CentralError> {
    let machine = authenticate(&st, &headers).await?;
    Ok(Json(
        st.store.list_loans_for_user(&machine.owner_user).await?,
    ))
}

async fn end_loan(
    State(st): State<Arc<CentralAppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<StatusCode, CentralError> {
    let machine = authenticate(&st, &headers).await?;
    st.store.end_loan(&machine.owner_user, &id).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn list_audit(
    State(st): State<Arc<CentralAppState>>,
    headers: HeaderMap,
) -> Result<Json<Vec<AuditEvent>>, CentralError> {
    let machine = authenticate(&st, &headers).await?;
    Ok(Json(st.store.list_audit(&machine.owner_user, 50).await?))
}

#[derive(Deserialize)]
pub struct AcquireLeaseRequest {
    #[serde(default)]
    pub alias: Option<String>,
    pub group: QuotaGroup,
    pub lane_id: String,
    #[serde(default = "default_lease_minutes")]
    pub ttl_minutes: i64,
}

fn default_lease_minutes() -> i64 {
    30
}

async fn acquire_lease(
    State(st): State<Arc<CentralAppState>>,
    headers: HeaderMap,
    Json(req): Json<AcquireLeaseRequest>,
) -> Result<Json<SoftLeaseRecord>, CentralError> {
    let machine = authenticate(&st, &headers).await?;
    let accounts = st.store.list_accounts_for_user(&machine.owner_user).await?;
    let active_leases = st.store.list_active_leases().await?;

    let chosen = if let Some(alias) = &req.alias {
        accounts
            .into_iter()
            .find(|a| &a.alias == alias)
            .ok_or_else(|| CentralError::NotFound(format!("account `{alias}` not found")))?
    } else {
        // Pick account with most headroom in `req.group` and fewest active leases.
        accounts
            .into_iter()
            .max_by(|a, b| {
                let ha = a.quota.group_headroom(req.group).unwrap_or(0.5);
                let hb = b.quota.group_headroom(req.group).unwrap_or(0.5);
                let la = active_leases
                    .iter()
                    .filter(|l| l.account_id == a.id)
                    .count() as f64;
                let lb = active_leases
                    .iter()
                    .filter(|l| l.account_id == b.id)
                    .count() as f64;
                let sa = ha - la * 0.15;
                let sb = hb - lb * 0.15;
                sa.partial_cmp(&sb).unwrap_or(std::cmp::Ordering::Equal)
            })
            .ok_or_else(|| CentralError::NotFound("no server accounts available".to_string()))?
    };

    let now = Utc::now();
    let lease = SoftLeaseRecord {
        id: Uuid::new_v4().to_string(),
        account_id: chosen.id,
        alias: chosen.alias,
        holder_user: machine.owner_user,
        holder_machine: machine.name,
        lane_id: req.lane_id,
        group: req.group,
        expires_at: now + Duration::minutes(req.ttl_minutes.clamp(1, 480)),
        created_at: now,
    };
    Ok(Json(st.store.acquire_soft_lease(lease).await?))
}

async fn list_leases(
    State(st): State<Arc<CentralAppState>>,
    headers: HeaderMap,
) -> Result<Json<Vec<SoftLeaseRecord>>, CentralError> {
    let _machine = authenticate(&st, &headers).await?;
    Ok(Json(st.store.list_active_leases().await?))
}

async fn release_lease(
    State(st): State<Arc<CentralAppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<StatusCode, CentralError> {
    let _machine = authenticate(&st, &headers).await?;
    st.store.release_soft_lease(&id).await?;
    Ok(StatusCode::NO_CONTENT)
}
