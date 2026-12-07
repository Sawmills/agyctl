//! Pure HTML rendering for the `agyctl-central` Mission Control dashboard.
//!
//! Receives only secret-free records (`ServerAccountRecord::encrypted_envelope` and
//! `MachineRecord::token_hash` are never read or rendered).

use std::fmt::Write as _;

use chrono::{DateTime, Utc};

use crate::central::dashboard::{DashboardContext, DashboardSnapshot};
use crate::central::storage::{LoanRecord, MachineRecord, ServerAccountRecord, SoftLeaseRecord};
use crate::quota::{BankedReset, QuotaBucket, QuotaDemand, QuotaGroup};
use crate::store::PlanTier;

const BRAND_ICON: &str = r#"<svg viewBox="0 0 18 18" width="15" height="15" fill="none" aria-hidden="true"><circle cx="9" cy="9" r="6.5" stroke="currentColor" stroke-width="1.6" stroke-dasharray="14 5"/><circle cx="9" cy="9" r="2.6" fill="currentColor"/><circle cx="14.2" cy="4.2" r="1.4" fill="currentColor"/></svg>"#;

pub(super) fn render_full_page(snap: &DashboardSnapshot<'_>, ctx: &DashboardContext<'_>) -> String {
    let root = render_root_fragment(snap, ctx);
    let user_bar = match ctx.signed_in_user {
        Some(email) => format!(
            r#"<span class="user-pill" translate="no">{}</span><form method="post" action="/auth/logout"><input type="hidden" name="csrf" value="{}"><button class="btn sm ghost" type="submit">Sign out</button></form>"#,
            escape_html(email),
            escape_html(ctx.csrf_token),
        ),
        None => r#"<span class="user-pill">Local mode</span>"#.to_string(),
    };

    let active_machines = snap.machines.iter().filter(|m| !m.revoked).count();
    let active_loans = snap
        .loans
        .iter()
        .filter(|l| l.ended_at.is_none() && l.expires_at > snap.server_time)
        .count();

    format!(
        r##"<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>agyctl-central · Mission Control</title>
  <link rel="stylesheet" href="/assets/dashboard.css" />
</head>
<body>
  <a class="skip" href="#main">Skip to dashboard</a>
  <header class="topbar">
    <div class="wrap topbar-inner">
      <div class="brand-group">
        <a class="wordmark" href="/" translate="no">
          <span class="wordmark-badge">{BRAND_ICON}</span>
          <span>agyctl-central</span>
        </a>
        <span class="store-pill" title="Active persistence backend"><span class="store-dot"></span>{}</span>
      </div>
      <nav class="nav-links" aria-label="Dashboard sections">
        <a class="nav-link" href="#accounts">Accounts <span class="nav-count">{}</span></a>
        <a class="nav-link" href="#loans">Loans <span class="nav-count">{}</span></a>
        <a class="nav-link" href="#leases">Leases <span class="nav-count">{}</span></a>
        <a class="nav-link" href="#machines">Machines <span class="nav-count">{}</span></a>
        <a class="nav-link" href="#activity">Activity</a>
      </nav>
      <div class="topbar-right">
        <span class="sync-indicator" id="sync-age">Auto-refresh 60s</span>
        <button class="btn sm ghost" type="button" id="manual-refresh" title="Refresh dashboard view now">Refresh</button>
        <button class="btn sm ghost" type="button" id="theme-toggle">Dark</button>
        {user_bar}
      </div>
    </div>
  </header>
  {root}
  <div id="dash-toast" class="toast" role="status" aria-live="polite"></div>
  <script src="/assets/dashboard.js" defer></script>
</body>
</html>"##,
        escape_html(snap.store_mode),
        snap.accounts.len(),
        active_loans,
        snap.leases.len(),
        active_machines,
    )
}

pub(super) fn render_root_fragment(
    snap: &DashboardSnapshot<'_>,
    ctx: &DashboardContext<'_>,
) -> String {
    let now = snap.server_time;
    let best_both = recommend_account(snap.accounts, snap.leases, QuotaDemand::Both);
    let best_gemini = recommend_account(snap.accounts, snap.leases, QuotaDemand::GeminiOnly);
    let best_3p = recommend_account(snap.accounts, snap.leases, QuotaDemand::ThirdPartyPrimary);

    let flash_html = render_flash(ctx);
    let enroll_html = render_enroll_banner(ctx);
    let hero_html = if snap.accounts.is_empty() {
        render_onboarding_hero(snap.public_url)
    } else {
        render_recommendation_hero(snap, best_both, best_gemini, best_3p, now)
    };
    let kpi_html = render_kpi_ribbon(snap, now);
    let connect_drawer_html = render_connect_drawer(snap.public_url);
    let attention_html = render_attention_rail(snap, ctx, now);
    let accounts_html = render_accounts_section(snap, ctx, best_both, now);
    let loans_html = render_loans_section(snap, ctx, now);
    let leases_html = render_leases_section(snap, ctx, now);
    let machines_html = render_machines_section(snap, ctx, now);
    let activity_html = render_activity_section(snap, now);

    format!(
        r#"<main id="main" class="wrap dashboard-main"><div id="dashboard-root">
{flash_html}
{enroll_html}
{hero_html}
{connect_drawer_html}
{kpi_html}
{attention_html}
{accounts_html}
<div class="split-grid">
  {loans_html}
  {leases_html}
</div>
{machines_html}
{activity_html}
<footer class="dash-footer">
  <span>agyctl-central · Google Antigravity HA Account Server · storeMode <code>{}</code></span>
  <span>Server time {} · Refresh tokens stay sealed in server vault</span>
</footer>
</div></main>"#,
        escape_html(snap.store_mode),
        now.format("%Y-%m-%d %H:%M:%S UTC"),
    )
}

fn render_flash(ctx: &DashboardContext<'_>) -> String {
    let mut out = String::new();
    if let Some(msg) = ctx.notice.filter(|s| !s.trim().is_empty()) {
        let _ = write!(
            out,
            r#"<div class="flash ok" role="status"><span>{}</span><a class="btn xs ghost" href="/">Dismiss</a></div>"#,
            escape_html(msg)
        );
    }
    if let Some(err) = ctx.error.filter(|s| !s.trim().is_empty()) {
        let _ = write!(
            out,
            r#"<div class="flash bad" role="alert"><span>{}</span><a class="btn xs ghost" href="/">Dismiss</a></div>"#,
            escape_html(err)
        );
    }
    out
}

fn render_enroll_banner(ctx: &DashboardContext<'_>) -> String {
    let Some(code) = ctx.enroll_code.map(str::trim).filter(|c| !c.is_empty()) else {
        return String::new();
    };
    let machine_hint = match ctx.enroll_machine_name {
        Some(name) if !name.trim().is_empty() => format!(
            "Machine <strong>{}</strong> is requesting access. Confirm the code below matches your terminal.",
            escape_html(name.trim())
        ),
        _ => "Confirm the code below matches the code shown in your terminal before approving."
            .to_string(),
    };
    format!(
        r#"<section class="enroll-banner" aria-labelledby="enroll-title">
  <div class="enroll-copy">
    <h2 id="enroll-title">Approve Machine Enrollment</h2>
    <p>{machine_hint}</p>
  </div>
  <div class="enroll-code-row">
    <div class="code-chip" translate="no">{}</div>
    <div class="enroll-actions">
      <form method="post" action="/enroll/approve">
        <input type="hidden" name="user_code" value="{}" />
        <input type="hidden" name="csrf" value="{}" />
        <button class="btn accent" type="submit">Approve Machine</button>
      </form>
      <a class="btn ghost" href="/">Cancel</a>
    </div>
  </div>
</section>"#,
        escape_html(code),
        escape_html(code),
        escape_html(ctx.csrf_token),
    )
}

fn render_onboarding_hero(public_url: &str) -> String {
    let connect_cmd = format!(
        "agyctl connect --server {}",
        shell_quote(if public_url.is_empty() {
            "https://agyctl.ue1.staging.plat.sm-svc.com"
        } else {
            public_url
        })
    );
    format!(
        r#"<section class="panel onboarding" aria-labelledby="onboard-title">
  <div>
    <h1 id="onboard-title">Connect your first machine &amp; Antigravity accounts</h1>
    <p class="onboarding-lede">No server accounts yet. Connect a Mac, Mac mini, or devbox to this account server, then migrate your local Antigravity profiles so every machine shares live dual-pool quotas, banked resets, and vault-sealed refresh tokens.</p>
  </div>
  <div class="onboarding-steps">
    <div class="step-card">
      <h3><span class="step-num">1</span>Connect this machine</h3>
      <p>Enrolls your machine via Google Workspace SSO in one browser click.</p>
      {}
    </div>
    <div class="step-card">
      <h3><span class="step-num">2</span>Migrate or add accounts</h3>
      <p>Upload existing Antigravity profiles (or run <code>agyctl login &lt;alias&gt;</code>).</p>
      {}
    </div>
    <div class="step-card">
      <h3><span class="step-num">3</span>Verify live dual-pool quota</h3>
      <p>Check Gemini + Claude/GPT headroom, AI credits, and resets.</p>
      {}
    </div>
  </div>
</section>"#,
        render_command("cmd-onboard-connect", &connect_cmd, true),
        render_command("cmd-onboard-migrate", "agyctl migrate", false),
        render_command("cmd-onboard-status", "agyctl status", false),
    )
}

fn render_connect_drawer(public_url: &str) -> String {
    let server = if public_url.is_empty() {
        "https://agyctl.ue1.staging.plat.sm-svc.com"
    } else {
        public_url
    };
    let cmd = format!("agyctl connect --server {}", shell_quote(server));
    format!(
        r#"<section id="connect-drawer" class="panel connect-panel" hidden aria-label="Connect a new machine">
  <div class="section-head">
    <div class="section-title-group">
      <h3>Connect a new machine</h3>
      <span class="section-desc">Run on any Mac, Linux workstation, or devbox with <code>agyctl</code> installed</span>
    </div>
    <button class="btn xs ghost" type="button" data-toggle-connect>Close</button>
  </div>
  {}
  <p class="hero-foot">After approving in your browser, run <code>agyctl migrate</code> to upload local accounts or <code>agyctl quickstart</code> for the full guide.</p>
</section>"#,
        render_command("cmd-drawer-connect", &cmd, true)
    )
}

fn render_recommendation_hero(
    snap: &DashboardSnapshot<'_>,
    best_both: Option<&ServerAccountRecord>,
    best_gemini: Option<&ServerAccountRecord>,
    best_3p: Option<&ServerAccountRecord>,
    now: DateTime<Utc>,
) -> String {
    let panel_both = render_demand_panel("both", QuotaDemand::Both, best_both, snap, now, false);
    let panel_gemini = render_demand_panel(
        "gemini",
        QuotaDemand::GeminiOnly,
        best_gemini,
        snap,
        now,
        true,
    );
    let panel_3p = render_demand_panel(
        "3p",
        QuotaDemand::ThirdPartyPrimary,
        best_3p,
        snap,
        now,
        true,
    );

    format!(
        r#"<section class="panel hero" aria-label="Recommended account">
  <div class="hero-top">
    <div class="hero-eyebrow">Recommended next account</div>
    <div class="demand-switcher" role="tablist" aria-label="Workload demand">
      <button class="demand-tab" type="button" role="tab" data-demand="both" aria-selected="true">Orchestrator · Both</button>
      <button class="demand-tab" type="button" role="tab" data-demand="gemini" aria-selected="false">Gemini Models</button>
      <button class="demand-tab" type="button" role="tab" data-demand="3p" aria-selected="false">Claude / GPT (3P)</button>
    </div>
  </div>
  {panel_both}
  {panel_gemini}
  {panel_3p}
</section>"#
    )
}

fn render_demand_panel(
    key: &str,
    demand: QuotaDemand,
    pick: Option<&ServerAccountRecord>,
    snap: &DashboardSnapshot<'_>,
    now: DateTime<Utc>,
    hidden: bool,
) -> String {
    let hidden_attr = if hidden { " hidden" } else { "" };
    let Some(acc) = pick else {
        // Check if any account has an eligible banked reset we can recommend!
        let reset_candidate = snap
            .accounts
            .iter()
            .find(|a| a.quota.select_soonest_eligible_reset(None).is_ok());
        let hint = match reset_candidate {
            Some(a) => format!(
                "No account currently has free {} headroom, but <strong>{}</strong> has an eligible banked reset ready to claim below.",
                escape_html(demand.display_name()),
                escape_html(display_name(a))
            ),
            None => format!(
                "No account currently has available headroom for {}. Refresh quotas or wait for the next window reset below.",
                escape_html(demand.display_name())
            ),
        };
        return format!(
            r#"<div class="demand-panel" data-demand-panel="{key}"{hidden_attr}>
  <div class="hero-grid">
    <div>
      <div class="hero-title-row"><h1>No {} account ready</h1></div>
      <p class="hero-subtitle">{hint}</p>
    </div>
    <div class="hero-cmd-box">
      <div class="hero-cmd-label">Inspect live quota from terminal</div>
      {}
    </div>
  </div>
</div>"#,
            escape_html(demand.display_name()),
            render_command(
                &format!("cmd-status-{key}"),
                "agyctl status --refresh",
                true
            ),
        );
    };

    let name = display_name(acc);
    let leases = count_leases_for(snap.leases, &acc.id);
    let tier_badge = render_tier_badge(&acc.plan_tier);
    let lease_text = match leases {
        0 => "0 active leases".to_string(),
        1 => "1 active lease".to_string(),
        n => format!("{n} active leases"),
    };
    let use_cmd = format!("agyctl use {}", shell_quote(&acc.alias));
    let agy_cmd = format!("agyctl agy --account {}", shell_quote(&acc.alias));
    let exec_cmd = format!("agyctl exec --account {} -- ", shell_quote(&acc.alias));

    let g5 = render_hero_gauge("Gemini 5h", acc.quota.gemini_5h.as_ref(), "gemini", now);
    let gw = render_hero_gauge(
        "Gemini Weekly",
        acc.quota.gemini_weekly.as_ref(),
        "gemini",
        now,
    );
    let p5 = render_hero_gauge(
        "Claude/GPT 5h",
        acc.quota.third_party_5h.as_ref(),
        "third-party",
        now,
    );
    let pw = render_hero_gauge(
        "Claude/GPT Weekly",
        acc.quota.third_party_weekly.as_ref(),
        "third-party",
        now,
    );

    let credits_str = acc
        .quota
        .remaining_credits
        .map(|c| format!("{c} AI credits"))
        .unwrap_or_else(|| "Credits unknown".to_string());
    let updated_span = render_age_span(
        acc.quota.fetched_at.or(Some(acc.updated_at)),
        now,
        "Updated ",
    );

    format!(
        r#"<div class="demand-panel" data-demand-panel="{key}"{hidden_attr}>
  <div class="hero-grid">
    <div>
      <div class="hero-title-row">
        <h1>Use {}</h1>
        <span class="alias-tag" translate="no">{}</span>
        {tier_badge}
      </div>
      <p class="hero-subtitle">Best available headroom for <strong>{}</strong> · {credits_str} · {lease_text} · {updated_span}</p>
      <div class="hero-gauges">{g5}{gw}{p5}{pw}</div>
    </div>
    <div class="hero-cmd-box">
      <div class="hero-cmd-label">Switch active account (POSIX shell)</div>
      {}
      <div class="quick-cmds">
        <button class="btn xs" type="button" data-copy-text="{}">Copy <code>agy --account</code></button>
        <button class="btn xs" type="button" data-copy-text="{}">Copy <code>exec --account</code></button>
      </div>
      <p class="hero-foot">Instant local switch with vault-leased access token; refresh token never leaves this server.</p>
    </div>
  </div>
</div>"#,
        escape_html(name),
        escape_html(&acc.alias),
        escape_html(demand.display_name()),
        render_command(&format!("cmd-use-{key}"), &use_cmd, true),
        escape_html(&agy_cmd),
        escape_html(&exec_cmd),
    )
}

fn render_hero_gauge(
    label: &str,
    bucket: Option<&QuotaBucket>,
    pool_class: &str,
    now: DateTime<Utc>,
) -> String {
    match bucket {
        Some(b) => {
            let pct = b.remaining_pct();
            let sev = bucket_severity(pct);
            let fill_class = if sev.is_empty() { pool_class } else { sev };
            let reset_str = format_reset(b.effective_reset_time(), now);
            format!(
                r#"<div class="gauge">
  <div class="gauge-head"><span><span class="pool-dot {pool_class}"></span>{label}</span></div>
  <div class="gauge-num {sev}">{pct}<small>% left</small></div>
  <progress class="meter {fill_class}" max="100" value="{pct}" aria-hidden="true"></progress>
  <div class="gauge-sub">{reset_str}</div>
</div>"#
            )
        }
        None => format!(
            r#"<div class="gauge">
  <div class="gauge-head"><span><span class="pool-dot {pool_class}"></span>{label}</span></div>
  <div class="gauge-num none">—</div>
  <div class="meter-unknown" aria-hidden="true"></div>
  <div class="gauge-sub">No observation yet</div>
</div>"#
        ),
    }
}

fn render_kpi_ribbon(snap: &DashboardSnapshot<'_>, now: DateTime<Utc>) -> String {
    let total = snap.accounts.len();
    let ready = snap
        .accounts
        .iter()
        .filter(|a| account_state(a, now).0 == "ok")
        .count();

    let gemini_vals: Vec<f64> = snap
        .accounts
        .iter()
        .filter_map(|a| a.quota.group_headroom(QuotaGroup::Gemini))
        .collect();
    let tp_vals: Vec<f64> = snap
        .accounts
        .iter()
        .filter_map(|a| a.quota.group_headroom(QuotaGroup::ThirdParty))
        .collect();

    let gemini_avg = if gemini_vals.is_empty() {
        "—".to_string()
    } else {
        format!(
            "{:.0}%",
            (gemini_vals.iter().sum::<f64>() / gemini_vals.len() as f64) * 100.0
        )
    };
    let tp_avg = if tp_vals.is_empty() {
        "—".to_string()
    } else {
        format!(
            "{:.0}%",
            (tp_vals.iter().sum::<f64>() / tp_vals.len() as f64) * 100.0
        )
    };

    let total_credits: i64 = snap
        .accounts
        .iter()
        .filter_map(|a| a.quota.remaining_credits)
        .sum();
    let total_resets: u32 = snap
        .accounts
        .iter()
        .flat_map(|a| a.quota.banked_resets.iter())
        .map(|r| r.remaining_count)
        .sum();
    let eligible_resets: usize = snap
        .accounts
        .iter()
        .filter(|a| a.quota.select_soonest_eligible_reset(None).is_ok())
        .count();

    let active_machines = snap.machines.iter().filter(|m| !m.revoked).count();
    let active_loans = snap
        .loans
        .iter()
        .filter(|l| l.ended_at.is_none() && l.expires_at > now)
        .count();

    format!(
        r#"<section class="kpi-grid" aria-label="Fleet summary">
  <div class="kpi-card">
    <span class="kpi-label">Available Accounts</span>
    <span class="kpi-value">{ready} / {total}</span>
    <span class="kpi-sub">Healthy headroom across pool</span>
  </div>
  <div class="kpi-card">
    <span class="kpi-label">Avg Gemini Headroom</span>
    <span class="kpi-value gemini">{gemini_avg}</span>
    <span class="kpi-sub">{} accounts with live telemetry</span>
  </div>
  <div class="kpi-card">
    <span class="kpi-label">Avg Claude/GPT Headroom</span>
    <span class="kpi-value third-party">{tp_avg}</span>
    <span class="kpi-sub">{} accounts with live telemetry</span>
  </div>
  <div class="kpi-card">
    <span class="kpi-label">AI Credits &amp; Resets</span>
    <span class="kpi-value">{total_credits}</span>
    <span class="kpi-sub">{total_resets} banked resets ({eligible_resets} ready)</span>
  </div>
  <div class="kpi-card">
    <span class="kpi-label">Fleet Activity</span>
    <span class="kpi-value">{} / {active_machines}</span>
    <span class="kpi-sub">{} leases · {active_loans} loans · {active_machines} machines</span>
  </div>
</section>"#,
        gemini_vals.len(),
        tp_vals.len(),
        snap.leases.len(),
        snap.leases.len(),
    )
}

fn render_attention_rail(
    snap: &DashboardSnapshot<'_>,
    ctx: &DashboardContext<'_>,
    now: DateTime<Utc>,
) -> String {
    let mut cards = Vec::new();
    let viewer = ctx.signed_in_user;

    for acc in snap.accounts {
        let is_owner = viewer.is_none_or(|u| u.eq_ignore_ascii_case(&acc.owner_user));
        let (sev, label) = account_state(acc, now);

        if sev == "bad" || sev == "warn" {
            let detail;
            let mut actions = String::new();

            if acc.quota.is_any_exhausted() {
                let mut ex = Vec::new();
                if acc
                    .quota
                    .gemini_5h
                    .as_ref()
                    .is_some_and(QuotaBucket::is_exhausted)
                {
                    ex.push(format!(
                        "Gemini 5h ({})",
                        format_reset(
                            acc.quota
                                .gemini_5h
                                .as_ref()
                                .and_then(QuotaBucket::effective_reset_time),
                            now
                        )
                    ));
                }
                if acc
                    .quota
                    .gemini_weekly
                    .as_ref()
                    .is_some_and(QuotaBucket::is_exhausted)
                {
                    ex.push(format!(
                        "Gemini Weekly ({})",
                        format_reset(
                            acc.quota
                                .gemini_weekly
                                .as_ref()
                                .and_then(QuotaBucket::effective_reset_time),
                            now
                        )
                    ));
                }
                if acc
                    .quota
                    .third_party_5h
                    .as_ref()
                    .is_some_and(QuotaBucket::is_exhausted)
                {
                    ex.push(format!(
                        "Claude/GPT 5h ({})",
                        format_reset(
                            acc.quota
                                .third_party_5h
                                .as_ref()
                                .and_then(QuotaBucket::effective_reset_time),
                            now
                        )
                    ));
                }
                if acc
                    .quota
                    .third_party_weekly
                    .as_ref()
                    .is_some_and(QuotaBucket::is_exhausted)
                {
                    ex.push(format!(
                        "Claude/GPT Weekly ({})",
                        format_reset(
                            acc.quota
                                .third_party_weekly
                                .as_ref()
                                .and_then(QuotaBucket::effective_reset_time),
                            now
                        )
                    ));
                }
                detail = format!("Exhausted: {}.", ex.join(" · "));

                if is_owner && let Ok(reset) = acc.quota.select_soonest_eligible_reset(None) {
                    let reset_label = reset.display_label.as_deref().unwrap_or(&reset.reset_id);
                    let _ = write!(
                        actions,
                        r#"<form method="post" action="/ui/accounts/reset"><input type="hidden" name="csrf" value="{}"><input type="hidden" name="alias" value="{}"><input type="hidden" name="reset_id" value="{}"><button class="btn xs accent" type="submit">Claim Reset ({})</button></form>"#,
                        escape_html(ctx.csrf_token),
                        escape_html(&acc.alias),
                        escape_html(&reset.reset_id),
                        escape_html(reset_label),
                    );
                }
            } else if is_stale(acc, now) {
                detail = "Quota observation is older than 5 minutes or missing.".to_string();
                let _ = write!(
                    actions,
                    r#"<form method="post" action="/ui/accounts/refresh"><input type="hidden" name="csrf" value="{}"><input type="hidden" name="alias" value="{}"><button class="btn xs" type="submit">Refresh Quota</button></form>"#,
                    escape_html(ctx.csrf_token),
                    escape_html(&acc.alias),
                );
            } else {
                detail = "Headroom below 20% on at least one quota pool.".to_string();
                let _ = write!(
                    actions,
                    r#"<form method="post" action="/ui/accounts/refresh"><input type="hidden" name="csrf" value="{}"><input type="hidden" name="alias" value="{}"><button class="btn xs" type="submit">Refresh</button></form>"#,
                    escape_html(ctx.csrf_token),
                    escape_html(&acc.alias),
                );
            }

            cards.push(format!(
                r#"<article class="issue-card {sev}">
  <div class="issue-head">
    <div class="issue-name"><span>{}</span><span class="alias-tag" translate="no">{}</span></div>
    <span class="state {sev}">{label}</span>
  </div>
  <p class="issue-body">{detail}</p>
  <div class="issue-actions">{actions}</div>
</article>"#,
                escape_html(display_name(acc)),
                escape_html(&acc.alias),
            ));
        }

        // Expiring banked reset warning (< 72h)
        for r in &acc.quota.banked_resets {
            if r.remaining_count > 0
                && let Some(exp) = r.expire_time
            {
                let rem = (exp - now).num_hours();
                if (0..=72).contains(&rem) {
                    cards.push(format!(
                        r#"<article class="issue-card warn">
  <div class="issue-head">
    <div class="issue-name"><span>{}</span><span class="alias-tag" translate="no">{}</span></div>
    <span class="state warn">Reset expiring</span>
  </div>
  <p class="issue-body">Banked reset <code>{}</code> expires in {}h (can be redeemed once a window is exhausted).</p>
</article>"#,
                        escape_html(display_name(acc)),
                        escape_html(&acc.alias),
                        escape_html(r.display_label.as_deref().unwrap_or(&r.reset_id)),
                        rem,
                    ));
                }
            }
        }
    }

    // Expiring loans (< 6h)
    for loan in snap.loans {
        if loan.ended_at.is_none() && loan.expires_at > now {
            let rem_mins = (loan.expires_at - now).num_minutes();
            if rem_mins <= 360 {
                cards.push(format!(
                    r#"<article class="issue-card warn">
  <div class="issue-head">
    <div class="issue-name"><span>Loan: {}</span></div>
    <span class="state warn">Expiring soon</span>
  </div>
  <p class="issue-body">{} → {} expires {}.</p>
  <div class="issue-actions">
    <form method="post" action="/ui/loans/end"><input type="hidden" name="csrf" value="{}"><input type="hidden" name="id" value="{}"><button class="btn xs" type="submit">End Loan Now</button></form>
  </div>
</article>"#,
                    escape_html(&loan.alias),
                    escape_html(&loan.lender_user),
                    escape_html(&loan.borrower_user),
                    format_until(loan.expires_at, now),
                    escape_html(ctx.csrf_token),
                    escape_html(&loan.id),
                ));
            }
        }
    }

    let body = if cards.is_empty() {
        r#"<div class="all-clear-bar"><span class="state ok">All clear</span><span>No exhausted buckets, expiring resets, or stale telemetry requiring action.</span></div>"#.to_string()
    } else {
        format!(r#"<div class="attention-grid">{}</div>"#, cards.join("\n"))
    };

    format!(
        r#"<section class="section" aria-labelledby="attention-title">
  <div class="section-head">
    <div class="section-title-group">
      <h2 id="attention-title">Needs attention <span class="count-pill">{}</span></h2>
    </div>
  </div>
  {body}
</section>"#,
        cards.len()
    )
}

fn render_accounts_section(
    snap: &DashboardSnapshot<'_>,
    ctx: &DashboardContext<'_>,
    best_both: Option<&ServerAccountRecord>,
    now: DateTime<Utc>,
) -> String {
    let viewer = ctx.signed_in_user;

    let mut ordered: Vec<&ServerAccountRecord> = snap.accounts.iter().collect();
    ordered.sort_by(|a, b| {
        let a_best = best_both.is_some_and(|p| p.id == a.id);
        let b_best = best_both.is_some_and(|p| p.id == b.id);
        b_best
            .cmp(&a_best)
            .then_with(|| {
                state_rank(account_state(a, now).0).cmp(&state_rank(account_state(b, now).0))
            })
            .then_with(|| a.alias.cmp(&b.alias))
    });

    let mut rows = String::new();
    for acc in ordered {
        let is_best = best_both.is_some_and(|p| p.id == acc.id);
        let is_borrowed = viewer.is_some_and(|u| !u.eq_ignore_ascii_case(&acc.owner_user));
        let (sev, state_label) = account_state(acc, now);
        let active_leases = count_leases_for(snap.leases, &acc.id);
        let email = acc.identity.email.as_deref().unwrap_or("—");
        let name = display_name(acc);
        let tier_badge = render_tier_badge(&acc.plan_tier);
        let next_badge = if is_best {
            r#"<span class="badge next">Next</span>"#
        } else {
            ""
        };
        let borrowed_badge = if is_borrowed {
            format!(
                r#"<span class="badge borrowed">Borrowed · {}</span>"#,
                escape_html(&acc.owner_user)
            )
        } else {
            String::new()
        };
        let alias_sub = if acc
            .label
            .as_deref()
            .is_some_and(|l| !l.is_empty() && l != acc.alias)
        {
            format!(
                r#"<span class="alias-tag" translate="no">{}</span>"#,
                escape_html(&acc.alias)
            )
        } else {
            String::new()
        };

        let gemini_cell = render_dual_pool_cell(
            acc.quota.gemini_5h.as_ref(),
            acc.quota.gemini_weekly.as_ref(),
            "gemini",
            now,
        );
        let tp_cell = render_dual_pool_cell(
            acc.quota.third_party_5h.as_ref(),
            acc.quota.third_party_weekly.as_ref(),
            "third-party",
            now,
        );
        let credits_resets_cell = render_credits_and_resets_cell(acc, ctx, is_borrowed, now);

        let lease_badge = if active_leases > 0 {
            format!(
                r#"<span class="badge">{} lease{}</span>"#,
                active_leases,
                if active_leases == 1 { "" } else { "s" }
            )
        } else {
            String::new()
        };

        let updated_span = render_age_span(
            acc.quota.fetched_at.or(Some(acc.updated_at)),
            now,
            "Updated ",
        );
        let use_cmd = format!("agyctl use {}", shell_quote(&acc.alias));
        let has_resets = acc
            .quota
            .banked_resets
            .iter()
            .any(|r| r.remaining_count > 0);
        let eligible_reset = if !is_borrowed {
            acc.quota.select_soonest_eligible_reset(None).ok()
        } else {
            None
        };

        let reset_action_html = if let Some(reset) = eligible_reset {
            let label = reset.display_label.as_deref().unwrap_or(&reset.reset_id);
            format!(
                r#"<details class="popover-menu">
  <summary class="btn xs accent">Reset</summary>
  <div class="popover">
    <div class="popover-head"><span>Claim banked reset?</span></div>
    <p class="popover-copy">Redeems <strong>{}</strong> on <code>{}</code>. Only spends a reset because a targeted window is exhausted.</p>
    <div class="inline-row">
      <button class="btn xs ghost" type="button" data-close-details>Cancel</button>
      <form method="post" action="/ui/accounts/reset">
        <input type="hidden" name="csrf" value="{}" />
        <input type="hidden" name="alias" value="{}" />
        <input type="hidden" name="reset_id" value="{}" />
        <button class="btn xs accent" type="submit">Claim Reset</button>
      </form>
    </div>
  </div>
</details>"#,
                escape_html(label),
                escape_html(&acc.alias),
                escape_html(ctx.csrf_token),
                escape_html(&acc.alias),
                escape_html(&reset.reset_id),
            )
        } else {
            String::new()
        };

        let manage_popover = render_account_manage_popover(acc, ctx, is_borrowed);

        let search_blob = format!(
            "{} {} {} {} {}",
            acc.alias,
            acc.label.as_deref().unwrap_or(""),
            email,
            acc.plan_tier.display_name(),
            acc.owner_user
        );

        let row_class = if is_best { "recommended" } else { "" };

        let _ = write!(
            rows,
            r#"<tr class="{row_class}" data-account-row data-search="{}" data-status="{sev}" data-borrowed="{is_borrowed}" data-has-resets="{has_resets}">
  <td>
    <div class="account-cell">
      <div class="account-title">
        <strong translate="no">{}</strong>
        {alias_sub}
        {next_badge}
        {tier_badge}
        {borrowed_badge}
      </div>
      <div class="account-meta">
        <span translate="no">{}</span>
        {lease_badge}
      </div>
    </div>
  </td>
  <td>{gemini_cell}</td>
  <td>{tp_cell}</td>
  <td>{credits_resets_cell}</td>
  <td>
    <div class="status-col">
      <span class="state {sev}">{state_label}</span>
      <span class="status-detail">{updated_span}</span>
    </div>
  </td>
  <td>
    <div class="row-actions">
      <button class="btn xs" type="button" data-copy-text="{}" title="Copy agyctl use command">Copy use</button>
      {reset_action_html}
      {manage_popover}
    </div>
  </td>
</tr>"#,
            escape_html(&search_blob),
            escape_html(name),
            escape_html(email),
            escape_html(&use_cmd),
        );
    }

    let table_body = if snap.accounts.is_empty() {
        r#"<div class="empty-state">No accounts registered yet. Use the steps above to connect a machine and migrate your local accounts.</div>"#.to_string()
    } else {
        format!(
            r#"<div class="toolbar">
    <div class="search-box">
      <input id="account-search" class="search-input" type="search" placeholder="Filter by alias, label, email, or plan..." autocomplete="off" />
    </div>
    <div class="filter-chips" role="group" aria-label="Account filters">
      <button class="chip" type="button" data-filter="all" aria-pressed="true">All</button>
      <button class="chip" type="button" data-filter="ready" aria-pressed="false">Available</button>
      <button class="chip" type="button" data-filter="attention" aria-pressed="false">Low / Exhausted</button>
      <button class="chip" type="button" data-filter="borrowed" aria-pressed="false">Borrowed</button>
      <button class="chip" type="button" data-filter="resets" aria-pressed="false">Has Resets</button>
    </div>
  </div>
  <div class="table-wrap">
    <table class="ledger" aria-labelledby="accounts-title">
      <thead>
        <tr>
          <th scope="col">Account</th>
          <th scope="col"><span class="pool-dot gemini"></span>Gemini Pool (5h / Wk)</th>
          <th scope="col"><span class="pool-dot third-party"></span>Claude / GPT 3P (5h / Wk)</th>
          <th scope="col">Credits &amp; Resets</th>
          <th scope="col">State</th>
          <th scope="col" aria-label="Actions"></th>
        </tr>
      </thead>
      <tbody id="accounts-tbody">{rows}</tbody>
    </table>
  </div>
  <div id="accounts-filter-empty" class="empty-state" hidden>No accounts match your current filter.</div>"#
        )
    };

    let refresh_all_btn = if snap.accounts.is_empty() {
        String::new()
    } else {
        format!(
            r#"<form method="post" action="/ui/accounts/refresh-all"><input type="hidden" name="csrf" value="{}"><button class="btn sm" type="submit">Refresh All Quotas</button></form>"#,
            escape_html(ctx.csrf_token),
        )
    };

    format!(
        r#"<section id="accounts" class="section" aria-labelledby="accounts-title">
  <div class="section-head">
    <div class="section-title-group">
      <h2 id="accounts-title">Accounts <span class="count-pill">{}</span></h2>
      <span class="section-desc">Live dual-group quotas, banked resets, and inline management</span>
    </div>
    <div class="section-actions">
      {refresh_all_btn}
      <button class="btn sm primary" type="button" data-toggle-connect>+ Connect Machine</button>
    </div>
  </div>
  <div class="panel">{table_body}</div>
</section>"#,
        snap.accounts.len(),
    )
}

fn render_dual_pool_cell(
    five_h: Option<&QuotaBucket>,
    weekly: Option<&QuotaBucket>,
    pool_class: &str,
    now: DateTime<Utc>,
) -> String {
    let row_5h = render_meter_row("5h", five_h, pool_class, now);
    let row_wk = render_meter_row("Wk", weekly, pool_class, now);
    format!(r#"<div class="pool-cell">{row_5h}{row_wk}</div>"#)
}

fn render_meter_row(
    label: &str,
    bucket: Option<&QuotaBucket>,
    pool_class: &str,
    now: DateTime<Utc>,
) -> String {
    match bucket {
        Some(b) => {
            let pct = b.remaining_pct();
            let sev = bucket_severity(pct);
            let fill = if sev.is_empty() { pool_class } else { sev };
            let reset_str = format_reset_short(b.effective_reset_time(), now);
            format!(
                r#"<div class="meter-row">
  <div class="meter-top">
    <span class="meter-label">{label} <span class="meter-val {sev}">{pct}%</span></span>
    <span class="meter-reset">{reset_str}</span>
  </div>
  <progress class="meter {fill}" max="100" value="{pct}" aria-hidden="true"></progress>
</div>"#
            )
        }
        None => format!(
            r#"<div class="meter-row">
  <div class="meter-top">
    <span class="meter-label">{label} <span class="meter-val none">—</span></span>
  </div>
  <div class="meter-unknown" aria-hidden="true"></div>
</div>"#
        ),
    }
}

fn render_credits_and_resets_cell(
    acc: &ServerAccountRecord,
    ctx: &DashboardContext<'_>,
    is_borrowed: bool,
    now: DateTime<Utc>,
) -> String {
    let credits = acc
        .quota
        .remaining_credits
        .map(|c| format!(r#"<span class="credits-num">{c} cr</span>"#))
        .unwrap_or_else(|| r#"<span class="meter-val none">— credits</span>"#.to_string());

    let active_resets: Vec<&BankedReset> = acc
        .quota
        .banked_resets
        .iter()
        .filter(|r| r.remaining_count > 0)
        .collect();
    if active_resets.is_empty() {
        return format!(
            r#"<div class="credits-cell">{credits}<span class="status-detail">No banked resets</span></div>"#
        );
    }

    let total_count: u32 = active_resets.iter().map(|r| r.remaining_count).sum();
    let eligible_count = active_resets
        .iter()
        .filter(|r| r.is_eligible_for(&acc.quota))
        .count();

    let mut items = String::new();
    for r in &active_resets {
        let label = r.display_label.as_deref().unwrap_or(&r.reset_id);
        let buckets = if r.bucket_ids.is_empty() {
            "All buckets".to_string()
        } else {
            r.bucket_ids.join(", ")
        };
        let exp = r
            .expire_time
            .map(|t| format!("Expires {}", format_until(t, now)))
            .unwrap_or_else(|| "No expiry".to_string());
        let elig_badge = if r.is_eligible_for(&acc.quota) {
            r#"<span class="state ok">Eligible now</span>"#
        } else {
            r#"<span class="state idle">Wait for exhaustion</span>"#
        };
        let claim_btn = if !is_borrowed && r.is_eligible_for(&acc.quota) {
            format!(
                r#"<form method="post" action="/ui/accounts/reset"><input type="hidden" name="csrf" value="{}"><input type="hidden" name="alias" value="{}"><input type="hidden" name="reset_id" value="{}"><button class="btn xs accent" type="submit">Claim now</button></form>"#,
                escape_html(ctx.csrf_token),
                escape_html(&acc.alias),
                escape_html(&r.reset_id),
            )
        } else {
            String::new()
        };
        let _ = write!(
            items,
            r#"<li class="offer-item">
  <div class="inline-row"><strong>{}</strong>{elig_badge}</div>
  <span>{} · {} (×{})</span>
  {claim_btn}
</li>"#,
            escape_html(label),
            escape_html(&buckets),
            escape_html(&exp),
            r.remaining_count,
        );
    }

    let pill_class = if eligible_count > 0 { "ok" } else { "idle" };
    format!(
        r#"<div class="credits-cell">
  {credits}
  <details class="popover-menu align-left">
    <summary class="state {pill_class}">{total_count} reset{} ▾</summary>
    <div class="popover">
      <div class="popover-head"><span>Banked resets</span><span>{total_count}</span></div>
      <ul class="offer-list">{items}</ul>
      <p class="popover-copy">A banked reset can only be spent once a targeted quota window is exhausted.</p>
    </div>
  </details>
</div>"#,
        if total_count == 1 { "" } else { "s" },
    )
}

fn render_account_manage_popover(
    acc: &ServerAccountRecord,
    ctx: &DashboardContext<'_>,
    is_borrowed: bool,
) -> String {
    let csrf = escape_html(ctx.csrf_token);
    let alias = escape_html(&acc.alias);
    let current_label = escape_html(acc.label.as_deref().unwrap_or(""));

    let refresh_section = format!(
        r#"<div class="popover-section">
  <span class="popover-label">Live Telemetry</span>
  <form class="inline-form" method="post" action="/ui/accounts/refresh">
    <input type="hidden" name="csrf" value="{csrf}" />
    <input type="hidden" name="alias" value="{alias}" />
    <button class="btn sm" type="submit">Refresh Quota from Google</button>
  </form>
</div>"#
    );

    if is_borrowed {
        return format!(
            r#"<details class="popover-menu">
  <summary class="btn xs ghost">Manage ▾</summary>
  <div class="popover">
    <div class="popover-head"><span>Borrowed account</span><code>{alias}</code></div>
    {refresh_section}
    <p class="popover-copy">Owned by <strong>{}</strong>. Only the owner can rename, relabel, lend, or remove this account.</p>
  </div>
</details>"#,
            escape_html(&acc.owner_user)
        );
    }

    format!(
        r#"<details class="popover-menu">
  <summary class="btn xs ghost">Manage ▾</summary>
  <div class="popover">
    <div class="popover-head"><span>Manage account</span><code>{alias}</code></div>
    {refresh_section}
    <div class="popover-section">
      <span class="popover-label">Label</span>
      <form class="inline-form" method="post" action="/ui/accounts/label">
        <input type="hidden" name="csrf" value="{csrf}" />
        <input type="hidden" name="alias" value="{alias}" />
        <div class="inline-row">
          <input class="field-input" name="label" value="{current_label}" placeholder="e.g. Primary Ultra" maxlength="64" />
          <button class="btn xs primary" type="submit">Save</button>
        </div>
      </form>
    </div>
    <div class="popover-section">
      <span class="popover-label">Rename Alias</span>
      <form class="inline-form" method="post" action="/ui/accounts/rename">
        <input type="hidden" name="csrf" value="{csrf}" />
        <input type="hidden" name="alias" value="{alias}" />
        <div class="inline-row">
          <input class="field-input" name="new_alias" placeholder="new-alias" maxlength="64" required />
          <button class="btn xs" type="submit">Rename</button>
        </div>
      </form>
    </div>
    <div class="popover-section">
      <span class="popover-label">Lend to Teammate</span>
      <form class="inline-form" method="post" action="/ui/loans/create">
        <input type="hidden" name="csrf" value="{csrf}" />
        <input type="hidden" name="alias" value="{alias}" />
        <input class="field-input" name="borrower_user" type="email" placeholder="teammate@sawmills.ai" required />
        <div class="inline-row">
          <select class="field-select" name="duration_hours" aria-label="Loan duration">
            <option value="4">4 hours</option>
            <option value="12">12 hours</option>
            <option value="24" selected>24 hours</option>
            <option value="72">3 days</option>
            <option value="168">7 days</option>
          </select>
          <button class="btn xs accent" type="submit">Lend</button>
        </div>
      </form>
    </div>
    <div class="popover-section danger-zone">
      <span class="popover-label">Remove Account</span>
      <p class="popover-copy">Soft-deletes this account and ends its active loans &amp; leases. Type <code>{alias}</code> to confirm.</p>
      <form class="inline-form" method="post" action="/ui/accounts/delete">
        <input type="hidden" name="csrf" value="{csrf}" />
        <input type="hidden" name="alias" value="{alias}" />
        <div class="inline-row">
          <input class="field-input" name="confirm" placeholder="{alias}" autocomplete="off" required />
          <button class="btn xs danger" type="submit">Remove</button>
        </div>
      </form>
    </div>
  </div>
</details>"#
    )
}

fn render_loans_section(
    snap: &DashboardSnapshot<'_>,
    ctx: &DashboardContext<'_>,
    now: DateTime<Utc>,
) -> String {
    let active_loans: Vec<&LoanRecord> = snap
        .loans
        .iter()
        .filter(|l| l.ended_at.is_none() && l.expires_at > now)
        .collect();

    let viewer = ctx.signed_in_user;
    let owned_accounts: Vec<&ServerAccountRecord> = snap
        .accounts
        .iter()
        .filter(|a| viewer.is_none_or(|u| u.eq_ignore_ascii_case(&a.owner_user)))
        .collect();

    let lend_popover = if owned_accounts.is_empty() {
        String::new()
    } else {
        let mut opts = String::new();
        for a in &owned_accounts {
            let _ = write!(
                opts,
                r#"<option value="{}">{}</option>"#,
                escape_html(&a.alias),
                escape_html(&a.alias)
            );
        }
        format!(
            r#"<details class="popover-menu">
  <summary class="btn sm">+ Lend Account</summary>
  <div class="popover">
    <div class="popover-head"><span>Create Teammate Loan</span></div>
    <form class="inline-form" method="post" action="/ui/loans/create">
      <input type="hidden" name="csrf" value="{}" />
      <label class="popover-label" for="loan-alias">Account</label>
      <select id="loan-alias" class="field-select" name="alias" required>{opts}</select>
      <label class="popover-label" for="loan-borrower">Teammate Email</label>
      <input id="loan-borrower" class="field-input" name="borrower_user" type="email" placeholder="teammate@sawmills.ai" required />
      <label class="popover-label" for="loan-hours">Duration</label>
      <select id="loan-hours" class="field-select" name="duration_hours">
        <option value="4">4 hours</option>
        <option value="12">12 hours</option>
        <option value="24" selected>24 hours</option>
        <option value="72">3 days</option>
        <option value="168">7 days</option>
      </select>
      <button class="btn sm accent" type="submit">Start Loan</button>
    </form>
  </div>
</details>"#,
            escape_html(ctx.csrf_token),
        )
    };

    let body = if active_loans.is_empty() {
        r#"<div class="empty-state">No active teammate loans. Borrowers receive access-only tokens and cannot sub-lend or spend your resets.</div>"#.to_string()
    } else {
        let mut rows = String::new();
        for loan in &active_loans {
            let role_badge = if viewer.is_some_and(|u| u.eq_ignore_ascii_case(&loan.borrower_user))
            {
                r#"<span class="badge borrowed">Borrowed</span>"#
            } else {
                r#"<span class="badge pro">Lent</span>"#
            };
            let _ = write!(
                rows,
                r#"<tr>
  <td><strong translate="no">{}</strong> {role_badge}</td>
  <td class="status-detail" translate="no">{} → {}</td>
  <td class="status-detail">Expires {}</td>
  <td>
    <div class="row-actions">
      <form method="post" action="/ui/loans/end">
        <input type="hidden" name="csrf" value="{}" />
        <input type="hidden" name="id" value="{}" />
        <button class="btn xs danger" type="submit">End Loan</button>
      </form>
    </div>
  </td>
</tr>"#,
                escape_html(&loan.alias),
                escape_html(&loan.lender_user),
                escape_html(&loan.borrower_user),
                format_until(loan.expires_at, now),
                escape_html(ctx.csrf_token),
                escape_html(&loan.id),
            );
        }
        format!(
            r#"<div class="table-wrap"><table class="ledger" aria-labelledby="loans-title"><thead><tr><th>Account</th><th>Lender → Borrower</th><th>Expiry</th><th aria-label="Actions"></th></tr></thead><tbody>{rows}</tbody></table></div>"#
        )
    };

    format!(
        r#"<section id="loans" class="section" aria-labelledby="loans-title">
  <div class="section-head">
    <div class="section-title-group">
      <h2 id="loans-title">Teammate Loans <span class="count-pill">{}</span></h2>
    </div>
    <div class="section-actions">{lend_popover}</div>
  </div>
  <div class="panel">{body}</div>
</section>"#,
        active_loans.len(),
    )
}

fn render_leases_section(
    snap: &DashboardSnapshot<'_>,
    ctx: &DashboardContext<'_>,
    now: DateTime<Utc>,
) -> String {
    let body = if snap.leases.is_empty() {
        r#"<div class="empty-state">No active swarm or multi-lane soft leases. Parallel agents automatically acquire soft leases to spread quota across accounts.</div>"#.to_string()
    } else {
        let mut rows = String::new();
        for lease in snap.leases {
            let (pool_cls, pool_lbl) = match lease.group {
                QuotaGroup::Gemini => ("gemini", "Gemini"),
                QuotaGroup::ThirdParty => ("third-party", "Claude/GPT"),
            };
            let _ = write!(
                rows,
                r#"<tr>
  <td><code translate="no">{}</code></td>
  <td><strong translate="no">{}</strong> <span class="badge {pool_cls}">{pool_lbl}</span></td>
  <td class="status-detail" translate="no">{}</td>
  <td class="status-detail">Expires {}</td>
  <td>
    <div class="row-actions">
      <form method="post" action="/ui/leases/release">
        <input type="hidden" name="csrf" value="{}" />
        <input type="hidden" name="id" value="{}" />
        <button class="btn xs ghost" type="submit">Release</button>
      </form>
    </div>
  </td>
</tr>"#,
                escape_html(&lease.lane_id),
                escape_html(&lease.alias),
                escape_html(&lease.holder_machine),
                format_until(lease.expires_at, now),
                escape_html(ctx.csrf_token),
                escape_html(&lease.id),
            );
        }
        format!(
            r#"<div class="table-wrap"><table class="ledger" aria-labelledby="leases-title"><thead><tr><th>Lane</th><th>Account / Pool</th><th>Machine</th><th>Expiry</th><th aria-label="Actions"></th></tr></thead><tbody>{rows}</tbody></table></div>"#
        )
    };

    format!(
        r#"<section id="leases" class="section" aria-labelledby="leases-title">
  <div class="section-head">
    <div class="section-title-group">
      <h2 id="leases-title">Swarm Leases <span class="count-pill">{}</span></h2>
    </div>
  </div>
  <div class="panel">{body}</div>
</section>"#,
        snap.leases.len(),
    )
}

fn render_machines_section(
    snap: &DashboardSnapshot<'_>,
    ctx: &DashboardContext<'_>,
    now: DateTime<Utc>,
) -> String {
    let mut active: Vec<&MachineRecord> = snap.machines.iter().filter(|m| !m.revoked).collect();
    let mut revoked: Vec<&MachineRecord> = snap.machines.iter().filter(|m| m.revoked).collect();
    active.sort_by_key(|a| std::cmp::Reverse(a.last_seen_at));
    revoked.sort_by_key(|a| std::cmp::Reverse(a.last_seen_at));

    let body = if active.is_empty() {
        r#"<div class="empty-state">No enrolled machines yet. Click <strong>+ Connect Machine</strong> above to enroll your laptop or devbox.</div>"#.to_string()
    } else {
        let mut rows = String::new();
        for m in &active {
            let age_secs = (now - m.last_seen_at).num_seconds().max(0);
            let (st_cls, st_lbl) = if age_secs < 900 {
                ("ok", "Connected")
            } else {
                ("idle", "Idle")
            };
            let short_id = &m.id[..m.id.len().min(12)];
            let seen = render_age_span(Some(m.last_seen_at), now, "Seen ");
            let _ = write!(
                rows,
                r#"<tr>
  <td><strong translate="no">{}</strong></td>
  <td><span class="alias-tag" translate="no">{}</span></td>
  <td>
    <div class="status-col">
      <span class="state {st_cls}">{st_lbl}</span>
      <span class="status-detail">{seen}</span>
    </div>
  </td>
  <td>
    <div class="row-actions">
      <details class="popover-menu">
        <summary class="btn xs ghost">Revoke</summary>
        <div class="popover">
          <div class="popover-head"><span>Revoke machine?</span></div>
          <p class="popover-copy">Immediately blocks <strong>{}</strong> from leasing new access tokens. Existing short-lived access tokens stay valid until expiry.</p>
          <div class="inline-row">
            <button class="btn xs ghost" type="button" data-close-details>Cancel</button>
            <form method="post" action="/ui/machines/revoke">
              <input type="hidden" name="csrf" value="{}" />
              <input type="hidden" name="id" value="{}" />
              <button class="btn xs danger" type="submit">Revoke Machine</button>
            </form>
          </div>
        </div>
      </details>
    </div>
  </td>
</tr>"#,
                escape_html(&m.name),
                escape_html(short_id),
                escape_html(&m.name),
                escape_html(ctx.csrf_token),
                escape_html(&m.id),
            );
        }
        format!(
            r#"<div class="table-wrap"><table class="ledger" aria-labelledby="machines-title"><thead><tr><th>Machine</th><th>ID</th><th>State</th><th aria-label="Actions"></th></tr></thead><tbody>{rows}</tbody></table></div>"#
        )
    };

    let revoked_disclosure = if revoked.is_empty() {
        String::new()
    } else {
        let mut items = String::new();
        for m in &revoked {
            let short_id = &m.id[..m.id.len().min(12)];
            let _ = write!(
                items,
                r#"<li><span><strong translate="no">{}</strong> <code translate="no">{}</code></span><span>Revoked</span></li>"#,
                escape_html(&m.name),
                escape_html(short_id),
            );
        }
        format!(
            r#"<details class="disclosure" data-param="revoked" data-value="show"><summary>{} revoked machine{}</summary><ul class="revoked-list">{items}</ul></details>"#,
            revoked.len(),
            if revoked.len() == 1 { "" } else { "s" }
        )
    };

    format!(
        r#"<section id="machines" class="section" aria-labelledby="machines-title">
  <div class="section-head">
    <div class="section-title-group">
      <h2 id="machines-title">Connected Machines <span class="count-pill">{}</span></h2>
      <span class="section-desc">Enrolled workstations &amp; devboxes authorized to lease short-lived access tokens</span>
    </div>
    <div class="section-actions">
      <button class="btn sm" type="button" data-toggle-connect>+ Connect Machine</button>
    </div>
  </div>
  <div class="panel">{body}</div>
  {revoked_disclosure}
</section>"#,
        active.len(),
    )
}

fn render_activity_section(snap: &DashboardSnapshot<'_>, now: DateTime<Utc>) -> String {
    let body = if snap.audit.is_empty() {
        r#"<div class="empty-state">No audit events recorded yet. Enrollments, loans, resets, and account updates appear here.</div>"#.to_string()
    } else {
        let mut items = String::new();
        for ev in snap.audit.iter().take(25) {
            let badge_cls = if ev.action.contains("delete") || ev.action.contains("revoke") {
                "bad"
            } else if ev.action.contains("reset") || ev.action.contains("approve") {
                "ok"
            } else {
                "idle"
            };
            let when = render_age_span(Some(ev.timestamp), now, "");
            let _ = write!(
                items,
                r#"<div class="audit-item">
  <span class="audit-time">{when}</span>
  <span><span class="state {badge_cls}">{}</span></span>
  <span class="audit-detail"><strong>{}</strong> · {}</span>
  <span class="audit-actor" translate="no">{}</span>
</div>"#,
                escape_html(&ev.action),
                escape_html(&ev.target),
                escape_html(&ev.detail),
                escape_html(&ev.actor),
            );
        }
        format!(r#"<div class="audit-list">{items}</div>"#)
    };

    format!(
        r#"<section id="activity" class="section" aria-labelledby="activity-title">
  <div class="section-head">
    <div class="section-title-group">
      <h2 id="activity-title">Recent Activity <span class="count-pill">{}</span></h2>
      <span class="section-desc">Audit log of enrollments, loans, resets, and account mutations</span>
    </div>
  </div>
  <div class="panel">{body}</div>
</section>"#,
        snap.audit.len().min(25),
    )
}

// ---------- Recommendation & Classification Helpers ----------

fn recommend_account<'a>(
    accounts: &'a [ServerAccountRecord],
    leases: &[SoftLeaseRecord],
    demand: QuotaDemand,
) -> Option<&'a ServerAccountRecord> {
    let eligible: Vec<&ServerAccountRecord> = accounts
        .iter()
        .filter(|a| match demand {
            QuotaDemand::GeminiOnly => !a.quota.is_group_exhausted(QuotaGroup::Gemini),
            QuotaDemand::ThirdPartyPrimary => !a.quota.is_group_exhausted(QuotaGroup::ThirdParty),
            QuotaDemand::Both => {
                !a.quota.is_group_exhausted(QuotaGroup::Gemini)
                    && !a.quota.is_group_exhausted(QuotaGroup::ThirdParty)
            }
        })
        .collect();

    eligible.into_iter().max_by(|a, b| {
        let sa = demand_score(a, leases, demand);
        let sb = demand_score(b, leases, demand);
        sa.total_cmp(&sb).then_with(|| b.alias.cmp(&a.alias))
    })
}

fn demand_score(acc: &ServerAccountRecord, leases: &[SoftLeaseRecord], demand: QuotaDemand) -> f64 {
    let g = acc.quota.group_headroom(QuotaGroup::Gemini).unwrap_or(0.5);
    let tp = acc
        .quota
        .group_headroom(QuotaGroup::ThirdParty)
        .unwrap_or(0.5);
    let base = match demand {
        QuotaDemand::GeminiOnly => g,
        QuotaDemand::ThirdPartyPrimary => tp,
        QuotaDemand::Both => g.min(tp) * 0.75 + (g + tp) * 0.125,
    };
    let lease_penalty = count_leases_for(leases, &acc.id) as f64 * 0.12;
    let tier_bonus = match acc.plan_tier {
        PlanTier::Ultra => 0.04,
        PlanTier::EnterprisePlus | PlanTier::EnterpriseStandard => 0.02,
        PlanTier::Pro | PlanTier::ProTrial | PlanTier::Plus => 0.01,
        _ => 0.0,
    };
    base + tier_bonus - lease_penalty
}

fn account_state(acc: &ServerAccountRecord, now: DateTime<Utc>) -> (&'static str, &'static str) {
    if acc.quota.is_any_exhausted() {
        return ("bad", "Exhausted");
    }
    let min_headroom = [
        acc.quota.group_headroom(QuotaGroup::Gemini),
        acc.quota.group_headroom(QuotaGroup::ThirdParty),
    ]
    .into_iter()
    .flatten()
    .fold(None::<f64>, |m, v| Some(m.map_or(v, |cur| cur.min(v))));

    if min_headroom.is_some_and(|h| h < 0.20) {
        return ("warn", "Low headroom");
    }
    if is_stale(acc, now) {
        return ("warn", "Stale quota");
    }
    ("ok", "Available")
}

fn is_stale(acc: &ServerAccountRecord, now: DateTime<Utc>) -> bool {
    match acc.quota.fetched_at {
        Some(ts) => (now - ts).num_seconds() > 300,
        None => true,
    }
}

fn state_rank(sev: &str) -> u8 {
    match sev {
        "ok" => 0,
        "warn" => 1,
        "bad" => 2,
        _ => 3,
    }
}

fn bucket_severity(pct: u8) -> &'static str {
    if pct == 0 {
        "bad"
    } else if pct < 20 {
        "warn"
    } else {
        ""
    }
}

fn count_leases_for(leases: &[SoftLeaseRecord], account_id: &str) -> usize {
    leases.iter().filter(|l| l.account_id == account_id).count()
}

fn display_name(acc: &ServerAccountRecord) -> &str {
    acc.label
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(&acc.alias)
}

fn render_tier_badge(tier: &PlanTier) -> String {
    let cls = match tier {
        PlanTier::Ultra | PlanTier::EnterprisePlus => "ultra",
        PlanTier::Pro | PlanTier::EnterpriseStandard => "pro",
        _ => "",
    };
    format!(
        r#"<span class="badge {cls}">{}</span>"#,
        escape_html(tier.display_name())
    )
}

fn render_command(id: &str, cmd: &str, primary: bool) -> String {
    let btn_cls = if primary { "btn sm primary" } else { "btn sm" };
    let escaped = escape_html(cmd);
    format!(
        r#"<div class="command"><pre tabindex="0"><code id="{id}" translate="no">{escaped}</code></pre><button class="{btn_cls}" type="button" data-copy="{id}">Copy</button></div>"#
    )
}

fn render_age_span(ts: Option<DateTime<Utc>>, now: DateTime<Utc>, prefix: &str) -> String {
    let Some(ts) = ts else {
        return "Never observed".to_string();
    };
    let secs = (now - ts).num_seconds().max(0);
    let label = if secs < 60 {
        format!("{secs}s ago")
    } else if secs < 3600 {
        format!("{}m ago", secs / 60)
    } else if secs < 86_400 {
        format!("{}h ago", secs / 3600)
    } else {
        format!("{}d ago", secs / 86_400)
    };
    format!(
        r#"<time title="{}" data-age-secs="{secs}" data-age-prefix="{}">{prefix}{label}</time>"#,
        ts.format("%b %-d, %H:%M UTC"),
        escape_html(prefix),
    )
}

fn format_reset(at: Option<DateTime<Utc>>, now: DateTime<Utc>) -> String {
    let Some(at) = at else {
        return "Reset time unknown".to_string();
    };
    format!(
        r#"<time title="{}">Resets {}</time>"#,
        at.format("%b %-d, %H:%M UTC"),
        format_until(at, now)
    )
}

fn format_reset_short(at: Option<DateTime<Utc>>, now: DateTime<Utc>) -> String {
    let Some(at) = at else {
        return String::new();
    };
    format!(
        r#"<time title="{}">↻ {}</time>"#,
        at.format("%b %-d, %H:%M UTC"),
        format_until(at, now)
    )
}

fn format_until(at: DateTime<Utc>, now: DateTime<Utc>) -> String {
    let mins = ((at - now).num_seconds().max(0) as u64).div_ceil(60);
    if mins == 0 {
        "now".to_string()
    } else if mins >= 1440 {
        format!("in {}d {}h", mins / 1440, (mins % 1440) / 60)
    } else if mins >= 60 {
        format!("in {}h {}m", mins / 60, mins % 60)
    } else {
        format!("in {mins}m")
    }
}

fn shell_quote(s: &str) -> String {
    if !s.is_empty()
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_-./:@".contains(&c))
    {
        s.to_string()
    } else {
        format!("'{}'", s.replace('\'', "'\\''"))
    }
}

fn escape_html(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}
