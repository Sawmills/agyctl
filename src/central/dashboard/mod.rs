//! Built-in Mission Control web dashboard and interactive actions UI for `agyctl-central`.
//!
//! Styled with zero external CDN dependencies and strict CSP hygiene (no inline styles or scripts).

mod render;

use chrono::{DateTime, Utc};

use crate::central::storage::{
    AuditEvent, LoanRecord, MachineRecord, ServerAccountRecord, SoftLeaseRecord,
};

pub const STYLE_CSS: &str = include_str!("style.css");
pub const SCRIPT_JS: &str = include_str!("script.js");

/// Secret-free snapshot rendered by the dashboard.
pub struct DashboardSnapshot<'a> {
    pub accounts: &'a [ServerAccountRecord],
    pub leases: &'a [SoftLeaseRecord],
    pub loans: &'a [LoanRecord],
    pub machines: &'a [MachineRecord],
    pub audit: &'a [AuditEvent],
    pub store_mode: &'a str,
    pub public_url: &'a str,
    pub server_time: DateTime<Utc>,
}

/// Optional browser session, enrollment, and flash context.
pub struct DashboardContext<'a> {
    pub signed_in_user: Option<&'a str>,
    pub csrf_token: &'a str,
    pub enroll_code: Option<&'a str>,
    pub enroll_machine_name: Option<&'a str>,
    pub notice: Option<&'a str>,
    pub error: Option<&'a str>,
    pub browser_add_enabled: bool,
}

/// Render the full HTML document for `GET /`.
pub fn render_dashboard_html(
    snapshot: &DashboardSnapshot<'_>,
    ctx: &DashboardContext<'_>,
) -> String {
    render::render_full_page(snapshot, ctx)
}

/// Render only the `#dashboard-root` fragment for background 60s refreshes (`GET /dashboard/partial`).
pub fn render_dashboard_partial(
    snapshot: &DashboardSnapshot<'_>,
    ctx: &DashboardContext<'_>,
) -> String {
    render::render_root_fragment(snapshot, ctx)
}

/// Render the Step 1 "Add an Antigravity account" page (`GET /accounts/add`).
pub fn render_add_account_page(
    signed_in_user: Option<&str>,
    csrf_token: &str,
    error: Option<&str>,
) -> String {
    render::render_add_account_page(signed_in_user, csrf_token, error)
}

/// Render the Step 2 "Open Google sign-in & paste code" page (`POST /accounts/add` / `POST /accounts/renew`).
pub fn render_oauth_code_page(
    signed_in_user: Option<&str>,
    alias: &str,
    renew: bool,
    authorize_url: &str,
    csrf_token: &str,
    error: Option<&str>,
) -> String {
    render::render_oauth_code_page(
        signed_in_user,
        alias,
        renew,
        authorize_url,
        csrf_token,
        error,
    )
}
