//! Pure HTML rendering for the `agyctl-central` operational dashboard.
//!
//! Calm, minimal, high-signal layout inspired by `claudectl` and `codexctl`, tailored for
//! Antigravity's dual-pool quotas (`Gemini` + `Claude/GPT 3P`), AI credits, banked resets,
//! teammate loans, and swarm soft leases. Never reads or renders secret vault fields.

use std::fmt::Write as _;

use chrono::{DateTime, Utc};

use crate::central::dashboard::{DashboardContext, DashboardSnapshot};
use crate::central::storage::{LoanRecord, MachineRecord, ServerAccountRecord, SoftLeaseRecord};
use crate::quota::{BankedReset, QuotaBucket, QuotaDemand, QuotaGroup};
use crate::store::PlanTier;

const BRAND_ICON: &str = r#"<svg viewBox="0 0 16 16" width="13" height="13" fill="none" aria-hidden="true"><circle cx="8" cy="8" r="5.5" stroke="currentColor" stroke-width="1.6" stroke-dasharray="12 4"/><circle cx="8" cy="8" r="2.2" fill="currentColor"/></svg>"#;
const FAVICON_DATA_URI: &str = "data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 16 16'%3E%3Crect width='16' height='16' rx='4' fill='%23111318'/%3E%3Ccircle cx='8' cy='8' r='4.8' fill='none' stroke='%23ffffff' stroke-width='1.5' stroke-dasharray='11 4'/%3E%3Ccircle cx='8' cy='8' r='2' fill='%2360a5fa'/%3E%3C/svg%3E";

pub(super) fn render_full_page(snap: &DashboardSnapshot<'_>, ctx: &DashboardContext<'_>) -> String {
    let root = render_root_fragment(snap, ctx);
    let identity = match ctx.signed_in_user {
        Some(email) => format!(
            r#"<span class="email" translate="no">{}</span><button class="btn sm ghost" type="button" id="theme-toggle">Dark</button><form method="post" action="/auth/logout"><input type="hidden" name="csrf" value="{}"><button class="btn sm ghost" type="submit">Sign out</button></form>"#,
            escape_html(email),
            escape_html(ctx.csrf_token),
        ),
        None => r#"<span class="email">Local mode</span><button class="btn sm ghost" type="button" id="theme-toggle">Dark</button>"#.to_string(),
    };

    format!(
        r##"<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>agyctl-central</title>
  <link rel="icon" href="{FAVICON_DATA_URI}" />
  <link rel="stylesheet" href="/assets/dashboard.css" />
</head>
<body>
  <a class="skip" href="#main">Skip to accounts</a>
  <header class="topbar">
    <div class="wrap topbar-inner">
      <a class="wordmark" href="/" translate="no" aria-label="agyctl-central">
        <span class="wordmark-mark">{BRAND_ICON}</span>
        <span>agyctl</span>
      </a>
      <div class="identity">{identity}</div>
    </div>
  </header>
  {root}
  <div id="dash-toast" class="toast" role="status" aria-live="polite"></div>
  <script src="/assets/dashboard.js" defer></script>
</body>
</html>"##
    )
}

pub(super) fn render_root_fragment(
    snap: &DashboardSnapshot<'_>,
    ctx: &DashboardContext<'_>,
) -> String {
    let now = snap.server_time;
    let flash_html = render_flash(ctx);
    let enroll_html = render_enroll_banner(ctx);

    if snap.accounts.is_empty() {
        let onboarding = render_onboarding_hero(snap.public_url, ctx.browser_add_enabled);
        let machines_if_any = if snap.machines.is_empty() {
            String::new()
        } else {
            render_fleet_section(snap, ctx, now)
        };
        return format!(
            r#"<main id="main" class="wrap dashboard-main"><div id="dashboard-root">
{flash_html}
{enroll_html}
{onboarding}
{machines_if_any}
<footer class="dash-footer">
  <span>agyctl-central · {}</span>
  <span>Refresh tokens stay sealed in server vault</span>
</footer>
</div></main>"#,
            escape_html(snap.store_mode),
        );
    }

    let best_both = recommend_account(snap.accounts, snap.leases, QuotaDemand::Both);
    let best_gemini = recommend_account(snap.accounts, snap.leases, QuotaDemand::GeminiOnly);
    let best_3p = recommend_account(snap.accounts, snap.leases, QuotaDemand::ThirdPartyPrimary);

    let hero_html = render_recommendation_hero(snap, best_both, best_gemini, best_3p, now);
    let connect_drawer_html = render_connect_drawer(snap.public_url);
    let attention_html = render_attention_strip(snap, ctx, now);
    let accounts_html = render_accounts_section(snap, ctx, best_both, now);
    let fleet_html = render_fleet_section(snap, ctx, now);

    format!(
        r#"<main id="main" class="wrap dashboard-main"><div id="dashboard-root">
{flash_html}
{enroll_html}
{hero_html}
{connect_drawer_html}
{attention_html}
{accounts_html}
{fleet_html}
<footer class="dash-footer">
  <span>agyctl-central · {} · refreshes every 60s</span>
  <span>Refresh tokens stay sealed in server vault</span>
</footer>
</div></main>"#,
        escape_html(snap.store_mode),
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
            "Machine <strong>{}</strong> is requesting access. Confirm this code matches your terminal.",
            escape_html(name.trim())
        ),
        _ => "Confirm this code matches your terminal before approving.".to_string(),
    };
    format!(
        r#"<section class="enroll-banner" aria-labelledby="enroll-title">
  <div class="enroll-copy">
    <h2 id="enroll-title">Approve machine enrollment</h2>
    <p>{machine_hint}</p>
  </div>
  <div class="enroll-code-row">
    <div class="code-chip" translate="no">{}</div>
    <form method="post" action="/enroll/approve">
      <input type="hidden" name="user_code" value="{}" />
      <input type="hidden" name="csrf" value="{}" />
      <button class="btn primary" type="submit">Approve</button>
    </form>
    <a class="btn ghost" href="/">Cancel</a>
  </div>
</section>"#,
        escape_html(code),
        escape_html(code),
        escape_html(ctx.csrf_token),
    )
}

fn render_onboarding_hero(public_url: &str, browser_add_enabled: bool) -> String {
    let server = if public_url.is_empty() {
        "https://agyctl.ue1.staging.plat.sm-svc.com"
    } else {
        public_url
    };
    let connect_cmd = format!("agyctl connect --server {}", shell_quote(server));
    let browser_cta = if browser_add_enabled {
        r#"<div class="onboard-cta">
    <a class="btn primary" href="/accounts/add">Add account</a>
    <span class="onboard-divider">or connect a machine from your terminal below</span>
  </div>"#
    } else {
        ""
    };
    format!(
        r#"<section class="panel onboarding" aria-labelledby="onboard-title">
  <div>
    <h1 id="onboard-title">No server accounts yet</h1>
    <p class="onboarding-lede">Add a Google Antigravity account directly here, or connect a machine and migrate your local profiles. Refresh tokens stay sealed in this server's vault.</p>
  </div>
  {browser_cta}
  <div class="onboard-steps">
    <div class="onboard-step">
      <div class="onboard-step-label">1. Connect your machine <span>(opens browser to approve)</span></div>
      {}
    </div>
    <div class="onboard-step">
      <div class="onboard-step-label">2. Upload existing accounts <span>(or run <code>agyctl login &lt;alias&gt;</code>)</span></div>
      {}
    </div>
  </div>
</section>"#,
        render_command("cmd-onboard-connect", &connect_cmd, !browser_add_enabled),
        render_command("cmd-onboard-migrate", "agyctl migrate", false),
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
        r#"<section id="connect-drawer" class="panel connect-panel" hidden aria-label="Connect a machine">
  <div class="section-head">
    <div class="section-title"><h3>Connect another machine</h3><span class="count">Run on any Mac or devbox</span></div>
    <button class="btn xs ghost" type="button" data-toggle-connect>Close</button>
  </div>
  {}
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
    let ready = snap
        .accounts
        .iter()
        .filter(|a| account_state(a, now).0 == "ok")
        .count();
    let total_credits: i64 = snap
        .accounts
        .iter()
        .filter_map(|a| a.quota.remaining_credits)
        .sum();
    let total_resets: u32 = snap
        .accounts
        .iter()
        .map(|a| a.quota.total_banked_resets())
        .sum();
    let claimable_resets: u32 = snap
        .accounts
        .iter()
        .map(|a| a.quota.claimable_banked_resets())
        .sum();

    let mut summary_parts = vec![format!("{ready} of {} accounts ready", snap.accounts.len())];
    if total_credits > 0 {
        summary_parts.push(format!("{total_credits} AI credits"));
    }
    if total_resets > 0 {
        let reset_summary = if claimable_resets > 0 {
            format!(
                "{total_resets} banked reset{} ({claimable_resets} ready)",
                if total_resets == 1 { "" } else { "s" }
            )
        } else {
            format!(
                "{total_resets} banked reset{}",
                if total_resets == 1 { "" } else { "s" }
            )
        };
        summary_parts.push(reset_summary);
    } else {
        summary_parts.push("0 banked resets".to_string());
    }
    if !snap.leases.is_empty() {
        summary_parts.push(format!(
            "{} active lease{}",
            snap.leases.len(),
            if snap.leases.len() == 1 { "" } else { "s" }
        ));
    }
    let summary_line = summary_parts.join(" · ");

    let panel_both = render_demand_panel(
        "both",
        QuotaDemand::Both,
        best_both,
        &summary_line,
        now,
        false,
    );
    let panel_gemini = render_demand_panel(
        "gemini",
        QuotaDemand::GeminiOnly,
        best_gemini,
        &summary_line,
        now,
        true,
    );
    let panel_3p = render_demand_panel(
        "3p",
        QuotaDemand::ThirdPartyPrimary,
        best_3p,
        &summary_line,
        now,
        true,
    );

    format!(
        r#"<section class="panel hero-card" aria-label="Recommended account">
  <div class="hero-head">
    <span class="hero-eyebrow">Recommended next</span>
    <div class="segmented" role="tablist" aria-label="Workload pool">
      <button class="seg-btn demand-tab" type="button" role="tab" data-demand="both" aria-selected="true">Both</button>
      <button class="seg-btn demand-tab" type="button" role="tab" data-demand="gemini" aria-selected="false">Gemini</button>
      <button class="seg-btn demand-tab" type="button" role="tab" data-demand="3p" aria-selected="false">Claude / GPT</button>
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
    summary_line: &str,
    now: DateTime<Utc>,
    hidden: bool,
) -> String {
    let hidden_attr = if hidden { " hidden" } else { "" };
    let Some(acc) = pick else {
        return format!(
            r#"<div class="demand-panel" data-demand-panel="{key}"{hidden_attr}>
  <div class="hero-body">
    <div class="hero-main">
      <div class="hero-title-row"><h1>No {} account has headroom</h1></div>
      <div class="hero-meta"><span>{summary_line}</span></div>
    </div>
    <div class="hero-side">{}</div>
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
    let alias_span = if name != acc.alias {
        format!(
            r#"<span class="alias-text" translate="no">{}</span>"#,
            escape_html(&acc.alias)
        )
    } else {
        String::new()
    };
    let tier_badge = render_tier_badge(&acc.plan_tier);
    let use_cmd = format!("agyctl use {}", shell_quote(&acc.alias));

    let g_pct = acc
        .quota
        .group_headroom(QuotaGroup::Gemini)
        .map(|v| (v * 100.0).round() as u8);
    let tp_pct = acc
        .quota
        .group_headroom(QuotaGroup::ThirdParty)
        .map(|v| (v * 100.0).round() as u8);

    let metrics_html = if g_pct.is_none() && tp_pct.is_none() {
        r#"<div class="hero-meta"><span>Live quota not observed yet — click <strong>Refresh</strong> below to pull limits from Google.</span></div>"#.to_string()
    } else {
        format!(
            r#"<div class="hero-metrics">{}{}</div>"#,
            render_hero_pool("Gemini", g_pct, "gemini"),
            render_hero_pool("Claude / GPT", tp_pct, "third-party"),
        )
    };

    let updated = render_age_span(
        acc.quota.fetched_at.or(Some(acc.updated_at)),
        now,
        "Updated ",
    );

    format!(
        r#"<div class="demand-panel" data-demand-panel="{key}"{hidden_attr}>
  <div class="hero-body">
    <div class="hero-main">
      <div class="hero-title-row">
        <h1>Use {}</h1>
        {alias_span}
        {tier_badge}
      </div>
      {metrics_html}
      <div class="hero-meta"><span>{summary_line}</span><span>·</span><span>{updated}</span></div>
    </div>
    <div class="hero-side">
      {}
      <span class="command-hint">Switches active account with a vault-leased access token.</span>
    </div>
  </div>
</div>"#,
        escape_html(name),
        render_command(&format!("cmd-use-{key}"), &use_cmd, true),
    )
}

fn render_hero_pool(label: &str, pct: Option<u8>, pool_class: &str) -> String {
    match pct {
        Some(n) => {
            let sev = bucket_severity(n);
            let fill = if sev.is_empty() { pool_class } else { sev };
            format!(
                r#"<div class="hero-pool">
  <div class="hero-pool-top">
    <span class="hero-pool-label"><span class="pool-dot {pool_class}"></span>{label}</span>
    <span class="hero-pool-val">{n}%</span>
  </div>
  <progress class="meter {fill}" max="100" value="{n}" aria-hidden="true"></progress>
</div>"#
            )
        }
        None => format!(
            r#"<div class="hero-pool">
  <div class="hero-pool-top">
    <span class="hero-pool-label"><span class="pool-dot {pool_class}"></span>{label}</span>
    <span class="hero-pool-val">—</span>
  </div>
  <div class="meter-unknown" aria-hidden="true"></div>
</div>"#
        ),
    }
}

/// Only renders when there is an actionable exception (exhausted bucket, expiring reset, or expiring loan).
fn render_attention_strip(
    snap: &DashboardSnapshot<'_>,
    ctx: &DashboardContext<'_>,
    now: DateTime<Utc>,
) -> String {
    let viewer = ctx.signed_in_user;
    let mut items = Vec::new();

    for acc in snap.accounts {
        let is_owner = viewer.is_none_or(|u| u.eq_ignore_ascii_case(&acc.owner_user));
        if acc.quota.is_any_exhausted() {
            let action = if is_owner && let Ok(reset) = acc.quota.select_claimable_reset(None) {
                let lbl = reset.display_label.as_deref().unwrap_or(&reset.reset_id);
                format!(
                    r#"<form method="post" action="/ui/accounts/reset"><input type="hidden" name="csrf" value="{}"><input type="hidden" name="alias" value="{}"><input type="hidden" name="reset_id" value="{}"><button class="btn xs accent" type="submit">Apply reset ({})</button></form>"#,
                    escape_html(ctx.csrf_token),
                    escape_html(&acc.alias),
                    escape_html(&reset.reset_id),
                    escape_html(lbl),
                )
            } else {
                String::new()
            };
            items.push(format!(
                r#"<div class="attention-strip bad"><span><strong>{}</strong> (<code>{}</code>) has an exhausted quota bucket.</span>{action}</div>"#,
                escape_html(display_name(acc)),
                escape_html(&acc.alias),
            ));
        }

        for r in &acc.quota.banked_resets {
            if r.remaining_count > 0
                && let Some(exp) = r.expire_time
            {
                let rem = (exp - now).num_hours();
                if (0..=72).contains(&rem) {
                    items.push(format!(
                        r#"<div class="attention-strip"><span>Banked reset <code>{}</code> on <strong>{}</strong> expires in {}h.</span></div>"#,
                        escape_html(r.display_label.as_deref().unwrap_or(&r.reset_id)),
                        escape_html(display_name(acc)),
                        rem,
                    ));
                }
            }
        }
    }

    for loan in snap.loans {
        if loan.ended_at.is_none() && loan.expires_at > now {
            let rem_mins = (loan.expires_at - now).num_minutes();
            if rem_mins <= 360 {
                items.push(format!(
                    r#"<div class="attention-strip"><span>Loan <strong>{}</strong> ({} → {}) expires {}.</span><form method="post" action="/ui/loans/end"><input type="hidden" name="csrf" value="{}"><input type="hidden" name="id" value="{}"><button class="btn xs" type="submit">End Loan</button></form></div>"#,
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

    if items.is_empty() {
        return String::new();
    }
    format!(r#"<div class="attention-list">{}</div>"#, items.join("\n"))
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
        let email = acc.identity.email.as_deref().unwrap_or("");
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
        let mut meta_parts = Vec::new();
        if name != acc.alias {
            meta_parts.push(escape_html(&acc.alias));
        }
        if !email.is_empty() {
            meta_parts.push(escape_html(email));
        }
        if active_leases > 0 {
            meta_parts.push(format!(
                "{active_leases} lease{}",
                if active_leases == 1 { "" } else { "s" }
            ));
        }
        let meta_line = meta_parts.join(" · ");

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
        let updated = render_age_span(acc.quota.fetched_at.or(Some(acc.updated_at)), now, "");
        let use_cmd = format!("agyctl use {}", shell_quote(&acc.alias));
        let has_resets = acc
            .quota
            .banked_resets
            .iter()
            .any(|r| r.remaining_count > 0);
        let claimable_reset = if !is_borrowed {
            acc.quota.select_claimable_reset(None).ok()
        } else {
            None
        };

        let reset_btn = if let Some(reset) = claimable_reset {
            let lbl = reset.display_label.as_deref().unwrap_or(&reset.reset_id);
            format!(
                r#"<details class="popover-menu">
  <summary class="btn xs accent">Apply reset</summary>
  <div class="popover">
    <div class="popover-head"><span>Apply banked reset?</span></div>
    <p class="popover-copy">Redeems <strong>{}</strong> on <code>{}</code> and refreshes quota immediately.</p>
    <div class="inline-row">
      <button class="btn xs ghost" type="button" data-close-details>Cancel</button>
      <form method="post" action="/ui/accounts/reset">
        <input type="hidden" name="csrf" value="{}" />
        <input type="hidden" name="alias" value="{}" />
        <input type="hidden" name="reset_id" value="{}" />
        <button class="btn xs accent" type="submit">Apply reset</button>
      </form>
    </div>
  </div>
</details>"#,
                escape_html(lbl),
                escape_html(&acc.alias),
                escape_html(ctx.csrf_token),
                escape_html(&acc.alias),
                escape_html(&reset.reset_id),
            )
        } else {
            String::new()
        };

        let manage = render_account_manage_popover(acc, ctx, is_borrowed, now);
        let search_blob = format!(
            "{} {} {} {}",
            acc.alias,
            acc.label.as_deref().unwrap_or(""),
            email,
            acc.plan_tier.display_name(),
        );
        let row_class = if is_best { "recommended" } else { "" };

        let _ = write!(
            rows,
            r#"<tr class="{row_class}" data-account-row data-search="{}" data-status="{sev}" data-borrowed="{is_borrowed}" data-has-resets="{has_resets}">
  <td>
    <div class="account-cell">
      <div class="account-title">
        <strong translate="no">{}</strong>
        {next_badge}
        {tier_badge}
        {borrowed_badge}
      </div>
      <div class="account-meta" translate="no">{meta_line}</div>
    </div>
  </td>
  <td>{gemini_cell}</td>
  <td>{tp_cell}</td>
  <td>{credits_resets_cell}</td>
  <td>
    <div class="status-col">
      <span class="state {sev}">{state_label}</span>
      <span class="status-detail">{updated}</span>
    </div>
  </td>
  <td>
    <div class="row-actions">
      <button class="btn xs" type="button" data-copy-text="{}" title="Copy agyctl use command">Copy</button>
      {reset_btn}
      {manage}
    </div>
  </td>
</tr>"#,
            escape_html(&search_blob),
            escape_html(name),
            escape_html(&use_cmd),
        );
    }

    // Only show search/filter bar when there are 5+ accounts (keeps small pools calm & clean).
    let toolbar = if snap.accounts.len() >= 5 {
        r#"<div class="toolbar">
    <input id="account-search" class="search-input" type="search" placeholder="Filter accounts..." autocomplete="off" />
    <div class="filter-chips" role="group" aria-label="Account filters">
      <button class="chip" type="button" data-filter="all" aria-pressed="true">All</button>
      <button class="chip" type="button" data-filter="ready" aria-pressed="false">Available</button>
      <button class="chip" type="button" data-filter="attention" aria-pressed="false">Attention</button>
      <button class="chip" type="button" data-filter="borrowed" aria-pressed="false">Borrowed</button>
      <button class="chip" type="button" data-filter="resets" aria-pressed="false">Resets</button>
    </div>
  </div>"#
    } else {
        ""
    };

    let add_btn = if ctx.browser_add_enabled {
        r#"<a class="btn sm primary" href="/accounts/add">Add account</a>"#
    } else {
        ""
    };
    let connect_cls = if ctx.browser_add_enabled {
        "btn sm"
    } else {
        "btn sm primary"
    };

    format!(
        r#"<section id="accounts" class="section" aria-labelledby="accounts-title">
  <div class="section-head">
    <div class="section-title">
      <h2 id="accounts-title">Accounts</h2>
      <span class="count">{}</span>
    </div>
    <div class="section-actions">
      <form method="post" action="/ui/accounts/refresh-all"><input type="hidden" name="csrf" value="{}"><button class="btn sm" type="submit">Refresh</button></form>
      <button class="{connect_cls}" type="button" data-toggle-connect>Connect machine</button>
      {add_btn}
    </div>
  </div>
  <div class="panel">
    {toolbar}
    <div class="table-wrap">
      <table class="ledger" aria-labelledby="accounts-title">
        <thead>
          <tr>
            <th scope="col">Account</th>
            <th scope="col"><span class="pool-dot gemini"></span> Gemini</th>
            <th scope="col"><span class="pool-dot third-party"></span> Claude / GPT</th>
            <th scope="col">Resets / Credits</th>
            <th scope="col">State</th>
            <th scope="col" aria-label="Actions"></th>
          </tr>
        </thead>
        <tbody id="accounts-tbody">{rows}</tbody>
      </table>
    </div>
    <div id="accounts-filter-empty" class="empty-state" hidden>No accounts match that filter.</div>
  </div>
</section>"#,
        snap.accounts.len(),
        escape_html(ctx.csrf_token),
    )
}

fn render_dual_pool_cell(
    five_h: Option<&QuotaBucket>,
    weekly: Option<&QuotaBucket>,
    pool_class: &str,
    now: DateTime<Utc>,
) -> String {
    format!(
        r#"<div class="pool-cell">{}{}</div>"#,
        render_meter_row("5h", five_h, pool_class, now),
        render_meter_row("Wk", weekly, pool_class, now),
    )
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
    <span class="meter-label">{label}<span class="meter-val {sev}">{pct}%</span></span>
    <span class="meter-reset">{reset_str}</span>
  </div>
  <progress class="meter {fill}" max="100" value="{pct}" aria-hidden="true"></progress>
</div>"#
            )
        }
        None => format!(
            r#"<div class="meter-row">
  <div class="meter-top"><span class="meter-label">{label}<span class="meter-val none">—</span></span></div>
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
    let credits_line = acc
        .quota
        .remaining_credits
        .filter(|c| *c > 0)
        .map(|c| format!(r#"<span class="status-detail">{c} credits</span>"#))
        .unwrap_or_default();

    let active_resets: Vec<&BankedReset> = acc
        .quota
        .banked_resets
        .iter()
        .filter(|r| r.remaining_count > 0)
        .collect();
    if active_resets.is_empty() {
        return format!(
            r#"<div class="status-col"><span class="status-detail">0 resets</span>{credits_line}</div>"#
        );
    }

    let total_count: u32 = active_resets.iter().map(|r| r.remaining_count).sum();
    let claimable_count: u32 = active_resets
        .iter()
        .filter(|r| r.is_claimable_now())
        .map(|r| r.remaining_count)
        .sum();

    let mut items = String::new();
    for r in &active_resets {
        let label = r.display_label.as_deref().unwrap_or(&r.reset_id);
        let buckets = if r.bucket_ids.is_empty() {
            "All pools".to_string()
        } else {
            r.bucket_ids.join(", ")
        };
        let exp = r
            .expire_time
            .map(|t| format!("Expires {}", format_until(t, now)))
            .unwrap_or_else(|| "No expiry".to_string());
        let action_html = if is_borrowed {
            r#"<span class="offer-reason">Owner-only action</span>"#.to_string()
        } else if r.is_claimable_now() {
            format!(
                r#"<form method="post" action="/ui/accounts/reset"><input type="hidden" name="csrf" value="{}"><input type="hidden" name="alias" value="{}"><input type="hidden" name="reset_id" value="{}"><button class="btn xs accent" type="submit">Apply reset</button></form>"#,
                escape_html(ctx.csrf_token),
                escape_html(&acc.alias),
                escape_html(&r.reset_id),
            )
        } else {
            format!(
                r#"<span class="offer-reason">{}</span><button class="btn xs" type="button" disabled>Apply reset</button>"#,
                escape_html(&r.ineligible_reason_label()),
            )
        };
        let _ = write!(
            items,
            r#"<li class="offer-item"><strong>{}</strong><span>{} · {} (×{})</span>{action_html}</li>"#,
            escape_html(label),
            escape_html(&buckets),
            escape_html(&exp),
            r.remaining_count,
        );
    }

    let (pill_cls, pill_text) = if claimable_count > 0 {
        let txt = if claimable_count == total_count {
            format!("{claimable_count} ready ▾")
        } else {
            format!("{total_count} ({claimable_count} ready) ▾")
        };
        ("ok", txt)
    } else {
        ("idle", format!("{total_count} banked ▾"))
    };
    format!(
        r#"<div class="status-col">
  <details class="popover-menu align-left">
    <summary class="state {pill_cls}">{pill_text}</summary>
    <div class="popover">
      <div class="popover-head"><span>Banked resets</span><span>{total_count}</span></div>
      <ul class="offer-list">{items}</ul>
    </div>
  </details>
  {credits_line}
</div>"#
    )
}

fn render_account_manage_popover(
    acc: &ServerAccountRecord,
    ctx: &DashboardContext<'_>,
    is_borrowed: bool,
    now: DateTime<Utc>,
) -> String {
    let csrf = escape_html(ctx.csrf_token);
    let alias = escape_html(&acc.alias);
    let current_label = escape_html(acc.label.as_deref().unwrap_or(""));

    let refresh_section = format!(
        r#"<div class="popover-section">
  <form class="inline-form" method="post" action="/ui/accounts/refresh">
    <input type="hidden" name="csrf" value="{csrf}" />
    <input type="hidden" name="alias" value="{alias}" />
    <button class="btn sm" type="submit">Refresh quota now</button>
  </form>
</div>"#
    );

    if is_borrowed {
        return format!(
            r#"<details class="popover-menu">
  <summary class="btn xs ghost">Manage</summary>
  <div class="popover">
    <div class="popover-head"><span>Borrowed</span><code>{alias}</code></div>
    {refresh_section}
    <p class="popover-copy">Owned by <strong>{}</strong>.</p>
  </div>
</details>"#,
            escape_html(&acc.owner_user)
        );
    }

    let renew_section = if ctx.browser_add_enabled {
        format!(
            r#"<div class="popover-section">
  <form class="inline-form" method="post" action="/accounts/renew">
    <input type="hidden" name="csrf" value="{csrf}" />
    <input type="hidden" name="alias" value="{alias}" />
    <button class="btn sm" type="submit">Renew Google login</button>
  </form>
</div>"#
        )
    } else {
        String::new()
    };

    let resets_section = {
        let active: Vec<&BankedReset> = acc
            .quota
            .banked_resets
            .iter()
            .filter(|r| r.remaining_count > 0)
            .collect();
        if active.is_empty() {
            r#"<div class="popover-section">
  <span class="popover-label">Banked resets</span>
  <p class="popover-copy">No banked resets available on this account.</p>
</div>"#
                .to_string()
        } else {
            let mut list = String::new();
            for r in active {
                let lbl = r.display_label.as_deref().unwrap_or(&r.reset_id);
                let exp = r
                    .expire_time
                    .map(|t| format!("Expires {}", format_until(t, now)))
                    .unwrap_or_else(|| "No expiry".to_string());
                let ctrl = if r.is_claimable_now() {
                    format!(
                        r#"<form method="post" action="/ui/accounts/reset"><input type="hidden" name="csrf" value="{csrf}" /><input type="hidden" name="alias" value="{alias}" /><input type="hidden" name="reset_id" value="{}" /><button class="btn xs accent" type="submit">Apply reset</button></form>"#,
                        escape_html(&r.reset_id),
                    )
                } else {
                    format!(
                        r#"<span class="offer-reason">{}</span>"#,
                        escape_html(&r.ineligible_reason_label()),
                    )
                };
                let _ = write!(
                    list,
                    r#"<li class="offer-item"><strong>{}</strong><span>{} (×{})</span>{ctrl}</li>"#,
                    escape_html(lbl),
                    escape_html(&exp),
                    r.remaining_count,
                );
            }
            format!(
                r#"<div class="popover-section">
  <span class="popover-label">Banked resets</span>
  <ul class="offer-list">{list}</ul>
</div>"#
            )
        }
    };

    format!(
        r#"<details class="popover-menu">
  <summary class="btn xs ghost">Manage</summary>
  <div class="popover">
    <div class="popover-head"><span>Manage</span><code>{alias}</code></div>
    {refresh_section}
    {renew_section}
    {resets_section}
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
      <span class="popover-label">Rename alias</span>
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
      <span class="popover-label">Lend to teammate</span>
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
      <span class="popover-label">Remove account</span>
      <p class="popover-copy">Type <code>{alias}</code> to remove and end active loans/leases.</p>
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

/// Unified tabbed Fleet section: keeps Machines, Loans, Swarm Leases, and Activity 1 click away
/// without stacking four separate tables vertically.
fn render_fleet_section(
    snap: &DashboardSnapshot<'_>,
    ctx: &DashboardContext<'_>,
    now: DateTime<Utc>,
) -> String {
    let active_machines = snap.machines.iter().filter(|m| !m.revoked).count();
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

    let lend_btn = if owned_accounts.is_empty() {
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
  <summary class="btn sm">Lend account</summary>
  <div class="popover">
    <div class="popover-head"><span>Lend to teammate</span></div>
    <form class="inline-form" method="post" action="/ui/loans/create">
      <input type="hidden" name="csrf" value="{}" />
      <label class="popover-label" for="loan-alias">Account</label>
      <select id="loan-alias" class="field-select" name="alias" required>{opts}</select>
      <label class="popover-label" for="loan-borrower">Teammate email</label>
      <input id="loan-borrower" class="field-input" name="borrower_user" type="email" placeholder="teammate@sawmills.ai" required />
      <label class="popover-label" for="loan-hours">Duration</label>
      <select id="loan-hours" class="field-select" name="duration_hours">
        <option value="4">4 hours</option>
        <option value="12">12 hours</option>
        <option value="24" selected>24 hours</option>
        <option value="72">3 days</option>
        <option value="168">7 days</option>
      </select>
      <button class="btn sm primary" type="submit">Start loan</button>
    </form>
  </div>
</details>"#,
            escape_html(ctx.csrf_token),
        )
    };

    let machines_panel = render_machines_panel(snap.machines, ctx, now);
    let loans_panel = render_loans_panel(&active_loans, ctx, now);
    let leases_panel = render_leases_panel(snap.leases, ctx, now);
    let activity_panel = render_activity_panel(snap, now);

    format!(
        r#"<section class="section" aria-label="Fleet and activity">
  <div class="section-head">
    <div class="segmented" role="tablist" aria-label="Fleet tabs">
      <button class="seg-btn fleet-tab" type="button" role="tab" data-fleet-tab="machines" aria-selected="true">Machines ({active_machines})</button>
      <button class="seg-btn fleet-tab" type="button" role="tab" data-fleet-tab="loans" aria-selected="false">Loans ({})</button>
      <button class="seg-btn fleet-tab" type="button" role="tab" data-fleet-tab="leases" aria-selected="false">Leases ({})</button>
      <button class="seg-btn fleet-tab" type="button" role="tab" data-fleet-tab="activity" aria-selected="false">Activity ({})</button>
    </div>
    <div class="section-actions">{lend_btn}</div>
  </div>
  <div class="panel">
    <div class="tab-panel" data-fleet-panel="machines">{machines_panel}</div>
    <div class="tab-panel" data-fleet-panel="loans" hidden>{loans_panel}</div>
    <div class="tab-panel" data-fleet-panel="leases" hidden>{leases_panel}</div>
    <div class="tab-panel" data-fleet-panel="activity" hidden>{activity_panel}</div>
  </div>
</section>"#,
        active_loans.len(),
        snap.leases.len(),
        snap.audit.len().min(25),
    )
}

fn render_machines_panel(
    machines: &[MachineRecord],
    ctx: &DashboardContext<'_>,
    now: DateTime<Utc>,
) -> String {
    let mut active: Vec<&MachineRecord> = machines.iter().filter(|m| !m.revoked).collect();
    let mut revoked: Vec<&MachineRecord> = machines.iter().filter(|m| m.revoked).collect();
    active.sort_by_key(|a| std::cmp::Reverse(a.last_seen_at));
    revoked.sort_by_key(|a| std::cmp::Reverse(a.last_seen_at));

    let body = if active.is_empty() {
        r#"<div class="empty-state">No connected machines yet. Click <strong>Connect machine</strong> above to enroll a workstation or devbox.</div>"#.to_string()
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
  <td><span class="alias-text" translate="no">{}</span></td>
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
          <p class="popover-copy">Blocks <strong>{}</strong> from leasing new tokens. Active short-lived tokens remain valid until expiry.</p>
          <div class="inline-row">
            <button class="btn xs ghost" type="button" data-close-details>Cancel</button>
            <form method="post" action="/ui/machines/revoke">
              <input type="hidden" name="csrf" value="{}" />
              <input type="hidden" name="id" value="{}" />
              <button class="btn xs danger" type="submit">Revoke</button>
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
            r#"<div class="table-wrap"><table class="ledger"><thead><tr><th>Machine</th><th>ID</th><th>State</th><th aria-label="Actions"></th></tr></thead><tbody>{rows}</tbody></table></div>"#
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

    format!("{body}{revoked_disclosure}")
}

fn render_loans_panel(
    active_loans: &[&LoanRecord],
    ctx: &DashboardContext<'_>,
    now: DateTime<Utc>,
) -> String {
    if active_loans.is_empty() {
        return r#"<div class="empty-state">No active teammate loans. Borrowers receive access-only tokens and cannot sub-lend or redeem resets.</div>"#.to_string();
    }
    let viewer = ctx.signed_in_user;
    let mut rows = String::new();
    for loan in active_loans {
        let role_badge = if viewer.is_some_and(|u| u.eq_ignore_ascii_case(&loan.borrower_user)) {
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
        <button class="btn xs danger" type="submit">End loan</button>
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
        r#"<div class="table-wrap"><table class="ledger"><thead><tr><th>Account</th><th>Lender → Borrower</th><th>Expiry</th><th aria-label="Actions"></th></tr></thead><tbody>{rows}</tbody></table></div>"#
    )
}

fn render_leases_panel(
    leases: &[SoftLeaseRecord],
    ctx: &DashboardContext<'_>,
    now: DateTime<Utc>,
) -> String {
    if leases.is_empty() {
        return r#"<div class="empty-state">No active swarm soft leases. Parallel agents automatically acquire leases to spread quota across accounts.</div>"#.to_string();
    }
    let mut rows = String::new();
    for lease in leases {
        let (pool_cls, pool_lbl) = match lease.group {
            QuotaGroup::Gemini => ("pro", "Gemini"),
            QuotaGroup::ThirdParty => ("ultra", "Claude/GPT"),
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
        r#"<div class="table-wrap"><table class="ledger"><thead><tr><th>Lane</th><th>Account / Pool</th><th>Machine</th><th>Expiry</th><th aria-label="Actions"></th></tr></thead><tbody>{rows}</tbody></table></div>"#
    )
}

fn render_activity_panel(snap: &DashboardSnapshot<'_>, now: DateTime<Utc>) -> String {
    if snap.audit.is_empty() {
        return r#"<div class="empty-state">No recent activity yet.</div>"#.to_string();
    }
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
}

// ---------- Action Pages (Add / Renew Account) ----------

fn render_action_frame(
    signed_in_user: Option<&str>,
    title: &str,
    error: Option<&str>,
    body: &str,
) -> String {
    let identity = match signed_in_user {
        Some(email) => format!(
            r#"<span class="email" translate="no">{}</span><button class="btn sm ghost" type="button" id="theme-toggle">Dark</button>"#,
            escape_html(email)
        ),
        None => r#"<span class="email">Local mode</span><button class="btn sm ghost" type="button" id="theme-toggle">Dark</button>"#.to_string(),
    };
    let err_html = match error.filter(|s| !s.trim().is_empty()) {
        Some(msg) => format!(
            r#"<div class="flash bad" role="alert"><span>{}</span></div>"#,
            escape_html(msg)
        ),
        None => String::new(),
    };
    format!(
        r##"<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>{} · agyctl-central</title>
  <link rel="icon" href="{FAVICON_DATA_URI}" />
  <link rel="stylesheet" href="/assets/dashboard.css" />
</head>
<body>
  <header class="topbar">
    <div class="wrap topbar-inner">
      <a class="wordmark" href="/" translate="no" aria-label="agyctl-central">
        <span class="wordmark-mark">{BRAND_ICON}</span>
        <span>agyctl</span>
      </a>
      <div class="identity">{identity}</div>
    </div>
  </header>
  <main id="main" class="wrap dashboard-main">
    <div class="action-shell">
      <a class="back-link" href="/">← Back to accounts</a>
      {err_html}
      <section class="panel action-card">
        <h1>{}</h1>
        {body}
      </section>
    </div>
  </main>
  <script src="/assets/dashboard.js" defer></script>
</body>
</html>"##,
        escape_html(title),
        escape_html(title),
    )
}

pub(super) fn render_add_account_page(
    signed_in_user: Option<&str>,
    csrf_token: &str,
    error: Option<&str>,
) -> String {
    let body = format!(
        r#"<p class="action-lede">Name the account, then sign in with the Google account you want to store in this server's encrypted vault.</p>
<form class="action-form" method="post" action="/accounts/add">
  <input type="hidden" name="csrf" value="{}" />
  <div class="form-field">
    <label for="alias">Alias</label>
    <input id="alias" class="field-input" name="alias" required maxlength="64" autocomplete="off" spellcheck="false" placeholder="e.g. ultra-1" />
    <span class="hint">Short handle used with <code>agyctl use &lt;alias&gt;</code> (letters, digits, <code>-</code>, <code>_</code>).</span>
  </div>
  <div class="form-field">
    <label for="label">Label (optional)</label>
    <input id="label" class="field-input" name="label" maxlength="64" autocomplete="off" placeholder="e.g. Primary Ultra" />
  </div>
  <div class="form-field">
    <label for="auth_method">Account type</label>
    <select id="auth_method" class="field-select" name="auth_method">
      <option value="personal" selected>Personal Google Account (Ultra / Pro / Free)</option>
      <option value="business">Business / Gemini Enterprise</option>
    </select>
  </div>
  <div>
    <button class="btn primary" type="submit">Continue to Google sign-in</button>
  </div>
</form>"#,
        escape_html(csrf_token),
    );
    render_action_frame(signed_in_user, "Add an Antigravity account", error, &body)
}

pub(super) fn render_oauth_code_page(
    signed_in_user: Option<&str>,
    alias: &str,
    renew: bool,
    authorize_url: &str,
    csrf_token: &str,
    error: Option<&str>,
) -> String {
    let verb = if renew { "Renew" } else { "Add" };
    let title = format!("{verb} {alias}");
    let body = format!(
        r#"<p class="action-lede">Sign in with the Google account for <strong translate="no">{}</strong>, then paste the authorization code (or full callback URL) below within 10 minutes.</p>
<div class="oauth-steps">
  <div class="oauth-step">
    <div class="oauth-step-title">1. Open Google sign-in</div>
    <p>Choose the Google account you want to connect and grant Antigravity access.</p>
    <div>
      <a class="btn accent" href="{}" target="_blank" rel="noopener noreferrer">Open Google sign-in ↗</a>
    </div>
  </div>
  <div class="oauth-step">
    <div class="oauth-step-title">2. Paste the authorization code</div>
    <p>After signing in, copy the code shown on <code>antigravity.google/oauth-callback</code> (or copy the page URL) and paste it here.</p>
    <form class="action-form" method="post" action="/accounts/login/complete">
      <input type="hidden" name="csrf" value="{}" />
      <div class="form-field">
        <label for="code">Authorization code or callback URL</label>
        <input id="code" class="field-input" name="code" required autocomplete="off" spellcheck="false" placeholder="4/0A... or https://antigravity.google/oauth-callback?code=..." />
      </div>
      <div>
        <button class="btn primary" type="submit">Save account</button>
      </div>
    </form>
  </div>
</div>"#,
        escape_html(alias),
        escape_html(authorize_url),
        escape_html(csrf_token),
    );
    render_action_frame(signed_in_user, &title, error, &body)
}

// ---------- Helpers ----------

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
        return ("warn", "Low");
    }
    if is_stale(acc, now) {
        return ("warn", "Stale");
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
        return "Not observed".to_string();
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
