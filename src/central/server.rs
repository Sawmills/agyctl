//! Axum HTTP server for `agyctl-central` (metadata dashboard & swarm soft-lease coordinator).
//!
//! `agyctl-central` never stores Google Antigravity OAuth tokens, never calls Google Antigravity
//! APIs, and enforces strict single-user isolation (no cross-user account sharing or lending).

use std::sync::Arc;

use axum::extract::{Form, Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, Uri, header};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use chrono::{Duration, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::auth::identity::{AccountIdentity, IdentityComparison, verify_replacement};
use crate::central::dashboard::{
    DashboardContext, DashboardSnapshot, SCRIPT_JS, STYLE_CSS, render_dashboard_html,
    render_dashboard_partial,
};
use crate::central::e2ee::{validate_e2ee_key_id, validate_opaque_e2ee_blob};
use crate::central::sso::{
    OIDC_COOKIE_NAME, SESSION_COOKIE_NAME, SsoManager, clear_cookie, encode_query_component,
    sanitize_next,
};
use crate::central::storage::{
    AuditEvent, CentralStore, EnrollmentChallenge, MachineRecord, ServerAccountRecord,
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
        .route("/ui/accounts/label", post(ui_label_account))
        .route("/ui/accounts/rename", post(ui_rename_account))
        .route("/ui/accounts/delete", post(ui_delete_account))
        .route("/ui/leases/release", post(ui_release_lease))
        .route("/ui/machines/revoke", post(ui_revoke_machine))
        // Machine enrollment & devices
        .route("/v1/enroll/start", post(enroll_start))
        .route("/v1/enroll/poll/{code}", get(enroll_poll))
        .route("/v1/enroll/approve", post(enroll_approve))
        .route("/v1/devices", get(list_devices))
        .route("/v1/devices/{id}", delete(revoke_device))
        // Per-user metadata + optional opaque client-encrypted E2EE profile blobs
        .route("/v1/accounts", get(list_accounts).post(sync_account))
        .route("/v1/accounts/{alias}", delete(delete_account))
        .route("/v1/accounts/{alias}/rename", post(rename_account))
        .route("/v1/accounts/{alias}/label", post(label_account))
        .route("/v1/e2ee/profiles", get(list_e2ee_profiles))
        // Per-user audit log & swarm soft-leases
        .route("/v1/audit", get(list_audit))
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
    machines: Vec<MachineRecord>,
    audit: Vec<AuditEvent>,
}

async fn load_dashboard_data(st: &CentralAppState, user: Option<&str>) -> DashboardData {
    let Some(email) = user else {
        return DashboardData {
            accounts: Vec::new(),
            leases: Vec::new(),
            machines: Vec::new(),
            audit: Vec::new(),
        };
    };
    let accounts = st
        .store
        .list_accounts_for_user(email)
        .await
        .unwrap_or_default();
    let machines = st.store.list_machines(email).await.unwrap_or_default();
    let audit = st.store.list_audit(email, 25).await.unwrap_or_default();
    let leases = st
        .store
        .list_active_leases_for_user(email)
        .await
        .unwrap_or_default();
    DashboardData {
        accounts,
        leases,
        machines,
        audit,
    }
}

fn resolve_dashboard_user(st: &CentralAppState, headers: &HeaderMap) -> Option<(String, String)> {
    match &st.sso {
        Some(sso) => sso
            .verify_session(headers, &st.vault)
            .map(|s| (s.email, s.csrf)),
        None => {
            let user = headers
                .get(&st.sso_header)
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("local")
                .to_string();
            Some((user, DEV_LOCAL_CSRF.to_string()))
        }
    }
}

async fn dashboard_handler(
    State(st): State<Arc<CentralAppState>>,
    headers: HeaderMap,
    uri: Uri,
    Query(query): Query<DashboardQuery>,
) -> Response {
    let Some((user_email, csrf_token)) = resolve_dashboard_user(&st, &headers) else {
        let next_uri = uri.path_and_query().map(|pq| pq.as_str()).unwrap_or("/");
        let encoded = encode_query_component(next_uri);
        return Redirect::to(&format!("/auth/login?next={encoded}")).into_response();
    };

    let data = load_dashboard_data(&st, Some(&user_email)).await;
    let approved_notice = query.approved.as_deref().map(|code| {
        format!("Approved machine enrollment for code {code}. You may return to your terminal.")
    });
    let notice = query.notice.as_deref().or(approved_notice.as_deref());

    let snap = DashboardSnapshot {
        accounts: &data.accounts,
        leases: &data.leases,
        machines: &data.machines,
        audit: &data.audit,
        store_mode: st.store.store_mode(),
        public_url: &st.public_url,
        server_time: Utc::now(),
    };
    let ctx = DashboardContext {
        signed_in_user: Some(&user_email),
        csrf_token: &csrf_token,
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
    let Some((user_email, csrf_token)) = resolve_dashboard_user(&st, &headers) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };

    let data = load_dashboard_data(&st, Some(&user_email)).await;
    let snap = DashboardSnapshot {
        accounts: &data.accounts,
        leases: &data.leases,
        machines: &data.machines,
        audit: &data.audit,
        store_mode: st.store.store_mode(),
        public_url: &st.public_url,
        server_time: Utc::now(),
    };
    let ctx = DashboardContext {
        signed_in_user: Some(&user_email),
        csrf_token: &csrf_token,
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
struct UiIdForm {
    csrf: String,
    id: String,
}

async fn ui_label_account(
    State(st): State<Arc<CentralAppState>>,
    headers: HeaderMap,
    Form(form): Form<UiLabelForm>,
) -> Result<Response, CentralError> {
    let user = verify_browser_mutation(&st, &headers, &form.csrf)?;
    let alias = form.alias.trim();
    let label = (!form.label.trim().is_empty()).then(|| form.label.trim().to_string());
    match st
        .store
        .set_account_label(&user, alias, label.clone())
        .await
    {
        Ok(_) => {
            let _ = st
                .store
                .record_audit(AuditEvent {
                    id: Uuid::new_v4().to_string(),
                    timestamp: Utc::now(),
                    actor: user,
                    action: "account.label".to_string(),
                    target: alias.to_string(),
                    detail: format!("label={}", label.as_deref().unwrap_or("<cleared>")),
                })
                .await;
            Ok(redirect_notice(&format!("Updated label for `{alias}`.")))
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
    let alias = form.alias.trim();
    let new_alias = form.new_alias.trim();
    if let Err(e) = validate_alias(new_alias) {
        return Ok(redirect_error(&e.to_string()));
    }
    match st.store.rename_account(&user, alias, new_alias).await {
        Ok(_) => {
            let _ = st
                .store
                .record_audit(AuditEvent {
                    id: Uuid::new_v4().to_string(),
                    timestamp: Utc::now(),
                    actor: user,
                    action: "account.rename".to_string(),
                    target: format!("{alias} -> {new_alias}"),
                    detail: "renamed via dashboard".to_string(),
                })
                .await;
            Ok(redirect_notice(&format!(
                "Renamed `{alias}` to `{new_alias}`."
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
            "Confirmation mismatch: type `{alias}` to remove."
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
                    detail: "removed metadata via dashboard".to_string(),
                })
                .await;
            Ok(redirect_notice(&format!(
                "Removed `{alias}` from dashboard."
            )))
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
    match st.store.release_soft_lease(&user, lease_id).await {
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
            Ok(redirect_notice("Revoked machine API token."))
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
            target: approved.name,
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

/// Account summary returned to enrolled machines (never includes ciphertext blobs).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountSummary {
    pub id: String,
    pub alias: String,
    pub owner_user: String,
    pub label: Option<String>,
    pub identity: AccountIdentity,
    pub plan_tier: PlanTier,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reported_by_machine: Option<String>,
    pub quota: QuotaSnapshot,
    pub active_leases: usize,
    #[serde(default)]
    pub has_e2ee_blob: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub e2ee_key_id: Option<String>,
}

/// Client-encrypted E2EE profile blob returned by `GET /v1/e2ee/profiles` strictly to the owner.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedProfileBlob {
    pub alias: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    pub identity: AccountIdentity,
    pub plan_tier: PlanTier,
    pub e2ee_blob: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub e2ee_key_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub e2ee_updated_at: Option<chrono::DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reported_by_machine: Option<String>,
}

#[derive(Deserialize)]
struct E2eeListQuery {
    alias: Option<String>,
}

async fn list_e2ee_profiles(
    State(st): State<Arc<CentralAppState>>,
    headers: HeaderMap,
    Query(query): Query<E2eeListQuery>,
) -> Result<Json<Vec<EncryptedProfileBlob>>, CentralError> {
    let machine = authenticate(&st, &headers).await?;
    let accounts = if let Some(alias) = query.alias.as_deref() {
        match st
            .store
            .get_account_by_alias(&machine.owner_user, alias)
            .await?
        {
            Some(acc) => vec![acc],
            None => {
                return Err(CentralError::NotFound(format!(
                    "account `{alias}` not found"
                )));
            }
        }
    } else {
        st.store.list_accounts_for_user(&machine.owner_user).await?
    };

    let blobs: Vec<EncryptedProfileBlob> = accounts
        .into_iter()
        .filter_map(|a| {
            let blob = a.e2ee_blob?;
            Some(EncryptedProfileBlob {
                alias: a.alias,
                label: a.label,
                identity: a.identity,
                plan_tier: a.plan_tier,
                e2ee_blob: blob,
                e2ee_key_id: a.e2ee_key_id,
                e2ee_updated_at: a.e2ee_updated_at,
                reported_by_machine: a.reported_by_machine,
            })
        })
        .collect();

    if !blobs.is_empty() {
        let target = query
            .alias
            .clone()
            .unwrap_or_else(|| format!("{} profile(s)", blobs.len()));
        let _ = st
            .store
            .record_audit(AuditEvent {
                id: Uuid::new_v4().to_string(),
                timestamp: Utc::now(),
                actor: machine.owner_user,
                action: "account.pull".to_string(),
                target,
                detail: format!(
                    "fetched {} opaque E2EE blob(s) to {}",
                    blobs.len(),
                    machine.name
                ),
            })
            .await;
    }

    Ok(Json(blobs))
}

async fn list_accounts(
    State(st): State<Arc<CentralAppState>>,
    headers: HeaderMap,
) -> Result<Json<Vec<AccountSummary>>, CentralError> {
    let machine = authenticate(&st, &headers).await?;
    let accounts = st.store.list_accounts_for_user(&machine.owner_user).await?;
    let leases = st
        .store
        .list_active_leases_for_user(&machine.owner_user)
        .await?;
    let summaries = accounts
        .into_iter()
        .map(|a| {
            let active_leases = leases.iter().filter(|l| l.account_id == a.id).count();
            AccountSummary {
                id: a.id,
                alias: a.alias,
                owner_user: a.owner_user,
                label: a.label,
                identity: a.identity,
                plan_tier: a.plan_tier,
                reported_by_machine: a.reported_by_machine,
                quota: a.quota,
                active_leases,
                has_e2ee_blob: a.e2ee_blob.is_some(),
                e2ee_key_id: a.e2ee_key_id,
            }
        })
        .collect();
    Ok(Json(summaries))
}

#[derive(Deserialize)]
pub struct SyncAccountRequest {
    pub alias: String,
    #[serde(default)]
    pub label: Option<String>,
    pub identity: AccountIdentity,
    #[serde(default)]
    pub plan_tier: PlanTier,
    #[serde(default)]
    pub quota: QuotaSnapshot,
    #[serde(default)]
    pub allow_adopt: bool,
    /// Optional client-encrypted opaque `e2ee:v1:` profile blob.
    #[serde(default)]
    pub e2ee_blob: Option<String>,
    /// Non-secret 12-hex-char fingerprint of the client key that sealed `e2ee_blob`.
    #[serde(default)]
    pub e2ee_key_id: Option<String>,
}

async fn sync_account(
    State(st): State<Arc<CentralAppState>>,
    headers: HeaderMap,
    Json(req): Json<SyncAccountRequest>,
) -> Result<Json<AccountSummary>, CentralError> {
    let machine = authenticate(&st, &headers).await?;
    validate_alias(&req.alias).map_err(|e| CentralError::Conflict(e.to_string()))?;

    if let Some(blob) = req.e2ee_blob.as_deref() {
        validate_opaque_e2ee_blob(blob)?;
    }
    if let Some(key_id) = req.e2ee_key_id.as_deref() {
        validate_e2ee_key_id(key_id)?;
    }
    let has_incoming_blob = req.e2ee_blob.is_some();

    let existing_by_alias = st
        .store
        .get_account_by_alias(&machine.owner_user, &req.alias)
        .await?;
    let (existing, matched_by_identity) = if let Some(prev) = existing_by_alias {
        (Some(prev), false)
    } else {
        // Enforce one-account-one-row per user even when another machine syncs the same Google
        // account under a different local alias (e.g. `amirjak@gmail.com` vs `amirjak`).
        let user_accounts = st.store.list_accounts_for_user(&machine.owner_user).await?;
        let by_identity = user_accounts
            .into_iter()
            .find(|a| a.identity.compare(&req.identity) == IdentityComparison::ConfirmedMatch);
        let matched = by_identity.is_some();
        (by_identity, matched)
    };
    let requested_alias = req.alias.clone();
    let now = Utc::now();
    let e2ee_updated_at = has_incoming_blob.then_some(now);
    let record = if let Some(prev) = existing {
        let canonical_alias = prev.alias.clone();
        verify_replacement(
            &canonical_alias,
            &prev.identity,
            &req.identity,
            req.allow_adopt,
        )
        .map_err(|e| CentralError::Conflict(e.to_string()))?;
        ServerAccountRecord {
            id: prev.id,
            owner_user: machine.owner_user.clone(),
            alias: canonical_alias,
            label: req.label.or(prev.label),
            identity: prev.identity.merge_proven(&req.identity),
            plan_tier: if req.plan_tier == PlanTier::Unknown {
                prev.plan_tier
            } else {
                req.plan_tier
            },
            reported_by_machine: Some(machine.name.clone()),
            quota: req.quota,
            e2ee_blob: req.e2ee_blob.or(prev.e2ee_blob),
            e2ee_key_id: req.e2ee_key_id.or(prev.e2ee_key_id),
            e2ee_updated_at: e2ee_updated_at.or(prev.e2ee_updated_at),
            created_at: prev.created_at,
            updated_at: now,
        }
    } else {
        ServerAccountRecord {
            id: Uuid::new_v4().to_string(),
            owner_user: machine.owner_user.clone(),
            alias: req.alias,
            label: req.label,
            identity: req.identity,
            plan_tier: req.plan_tier,
            reported_by_machine: Some(machine.name.clone()),
            quota: req.quota,
            e2ee_blob: req.e2ee_blob,
            e2ee_key_id: req.e2ee_key_id,
            e2ee_updated_at,
            created_at: now,
            updated_at: now,
        }
    };

    let saved = st.store.upsert_account(record).await?;
    let mut audit_detail = if has_incoming_blob {
        format!(
            "metadata + opaque E2EE profile synced from {}",
            machine.name
        )
    } else {
        format!("quota metadata synced from {}", machine.name)
    };
    if matched_by_identity && saved.alias != requested_alias {
        audit_detail.push_str(&format!(" (deduplicated from alias `{requested_alias}`)"));
    }
    let _ = st
        .store
        .record_audit(AuditEvent {
            id: Uuid::new_v4().to_string(),
            timestamp: now,
            actor: machine.owner_user,
            action: "account.sync".to_string(),
            target: saved.alias.clone(),
            detail: audit_detail,
        })
        .await;

    Ok(Json(AccountSummary {
        id: saved.id,
        alias: saved.alias,
        owner_user: saved.owner_user,
        label: saved.label,
        identity: saved.identity,
        plan_tier: saved.plan_tier,
        reported_by_machine: saved.reported_by_machine,
        quota: saved.quota,
        active_leases: 0,
        has_e2ee_blob: saved.e2ee_blob.is_some(),
        e2ee_key_id: saved.e2ee_key_id,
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
            detail: format!("removed from {}", machine.name),
        })
        .await;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct RenameRequest {
    new_alias: String,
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
        label: saved.label,
        identity: saved.identity,
        plan_tier: saved.plan_tier,
        reported_by_machine: saved.reported_by_machine,
        quota: saved.quota,
        active_leases: 0,
        has_e2ee_blob: saved.e2ee_blob.is_some(),
        e2ee_key_id: saved.e2ee_key_id,
    }))
}

#[derive(Deserialize)]
struct LabelRequest {
    label: Option<String>,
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
        label: saved.label,
        identity: saved.identity,
        plan_tier: saved.plan_tier,
        reported_by_machine: saved.reported_by_machine,
        quota: saved.quota,
        active_leases: 0,
        has_e2ee_blob: saved.e2ee_blob.is_some(),
        e2ee_key_id: saved.e2ee_key_id,
    }))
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
    #[serde(default = "default_lease_ttl")]
    pub ttl_minutes: i64,
}

fn default_lease_ttl() -> i64 {
    30
}

async fn list_leases(
    State(st): State<Arc<CentralAppState>>,
    headers: HeaderMap,
) -> Result<Json<Vec<SoftLeaseRecord>>, CentralError> {
    let machine = authenticate(&st, &headers).await?;
    Ok(Json(
        st.store
            .list_active_leases_for_user(&machine.owner_user)
            .await?,
    ))
}

async fn acquire_lease(
    State(st): State<Arc<CentralAppState>>,
    headers: HeaderMap,
    Json(req): Json<AcquireLeaseRequest>,
) -> Result<Json<SoftLeaseRecord>, CentralError> {
    let machine = authenticate(&st, &headers).await?;
    let accounts = st.store.list_accounts_for_user(&machine.owner_user).await?;
    let active = st
        .store
        .list_active_leases_for_user(&machine.owner_user)
        .await?;

    let chosen = if let Some(alias) = &req.alias {
        accounts
            .into_iter()
            .find(|a| a.alias == *alias)
            .ok_or_else(|| CentralError::NotFound(format!("account `{alias}` not found")))?
    } else {
        // Least-loaded account with highest headroom for the requested quota group.
        accounts
            .into_iter()
            .max_by(|a, b| {
                let la = active.iter().filter(|l| l.account_id == a.id).count();
                let lb = active.iter().filter(|l| l.account_id == b.id).count();
                let ha = a.quota.group_headroom(req.group).unwrap_or(0.5);
                let hb = b.quota.group_headroom(req.group).unwrap_or(0.5);
                lb.cmp(&la).then_with(|| ha.total_cmp(&hb))
            })
            .ok_or_else(|| CentralError::NotFound("no synced accounts available".to_string()))?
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
        expires_at: now + Duration::minutes(req.ttl_minutes.clamp(1, 240)),
        created_at: now,
    };
    let saved = st.store.acquire_soft_lease(lease).await?;
    Ok(Json(saved))
}

async fn release_lease(
    State(st): State<Arc<CentralAppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<StatusCode, CentralError> {
    let machine = authenticate(&st, &headers).await?;
    st.store
        .release_soft_lease(&machine.owner_user, &id)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}
