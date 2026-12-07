//! Built-in HTML web dashboard and interactive machine enrollment approval UI for `agyctl-central`.

use crate::central::storage::{LoanRecord, ServerAccountRecord, SoftLeaseRecord};

/// Optional browser session + enrollment context rendered in the dashboard.
pub struct DashboardContext<'a> {
    pub signed_in_user: Option<&'a str>,
    pub csrf_token: Option<&'a str>,
    pub enroll_code: Option<&'a str>,
    pub notice: Option<&'a str>,
}

/// Render a lightweight, zero-JS-dependency HTML overview of server accounts,
/// dual-group quotas (`Gemini` + `3P`), AI credits, active swarm leases, loans,
/// and (when `?enroll=XXXX-XXXX` is present) an interactive machine approval card.
pub fn render_dashboard_html(
    accounts: &[ServerAccountRecord],
    leases: &[SoftLeaseRecord],
    loans: &[LoanRecord],
    store_mode: &str,
    ctx: &DashboardContext<'_>,
) -> String {
    let mut rows = String::new();
    for acc in accounts {
        let g5 = acc
            .quota
            .gemini_5h
            .as_ref()
            .map(|b| format!("{}%", b.remaining_pct()))
            .unwrap_or_else(|| "-".to_string());
        let gw = acc
            .quota
            .gemini_weekly
            .as_ref()
            .map(|b| format!("{}%", b.remaining_pct()))
            .unwrap_or_else(|| "-".to_string());
        let p5 = acc
            .quota
            .third_party_5h
            .as_ref()
            .map(|b| format!("{}%", b.remaining_pct()))
            .unwrap_or_else(|| "-".to_string());
        let pw = acc
            .quota
            .third_party_weekly
            .as_ref()
            .map(|b| format!("{}%", b.remaining_pct()))
            .unwrap_or_else(|| "-".to_string());
        let credits = acc
            .quota
            .remaining_credits
            .map(|c| c.to_string())
            .unwrap_or_else(|| "-".to_string());
        let active_leases = leases.iter().filter(|l| l.account_id == acc.id).count();
        let email = acc.identity.email.as_deref().unwrap_or("-");

        rows.push_str(&format!(
            "<tr><td><b>{}</b></td><td>{}</td><td>{}</td><td>{}</td><td>{} / {}</td><td>{} / {}</td><td>{}</td><td>{}</td></tr>\n",
            escape_html(&acc.alias),
            escape_html(&acc.owner_user),
            escape_html(email),
            escape_html(acc.plan_tier.display_name()),
            g5,
            gw,
            p5,
            pw,
            credits,
            active_leases,
        ));
    }

    let user_bar = match ctx.signed_in_user {
        Some(email) => format!(
            r#"<div class="userbar">Signed in as <b>{}</b> · <form method="post" action="/auth/logout" style="display:inline"><button class="btn-link" type="submit">Sign out</button></form></div>"#,
            escape_html(email)
        ),
        None => String::new(),
    };

    let notice_html = match ctx.notice {
        Some(msg) => format!(r#"<div class="notice">{}</div>"#, escape_html(msg)),
        None => String::new(),
    };

    let enroll_html = match (ctx.enroll_code, ctx.csrf_token) {
        (Some(code), Some(csrf)) if !code.trim().is_empty() => format!(
            r#"<div class="enroll-card">
  <h2>Approve Machine Enrollment</h2>
  <p>Confirm the code below matches the code shown in your terminal before approving.</p>
  <div class="code-box">{}</div>
  <form method="post" action="/enroll/approve">
    <input type="hidden" name="user_code" value="{}" />
    <input type="hidden" name="csrf" value="{}" />
    <button class="btn-primary" type="submit">Approve Machine</button>
  </form>
</div>"#,
            escape_html(code.trim()),
            escape_html(code.trim()),
            escape_html(csrf),
        ),
        _ => String::new(),
    };

    format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>agyctl-central Dashboard</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; background:#0d1117; color:#e6edf3; margin:2rem auto; max-width:1100px; padding:0 1rem; }}
  .header {{ display:flex; justify-content:space-between; align-items:baseline; flex-wrap:wrap; gap:1rem; }}
  h1 {{ font-size:1.5rem; margin:0; }}
  .meta {{ color:#8b949e; margin:0.35rem 0 1.5rem; font-size:0.9rem; }}
  .userbar {{ color:#8b949e; font-size:0.9rem; }}
  .btn-link {{ background:none; border:none; color:#58a6ff; cursor:pointer; font-size:0.9rem; padding:0; text-decoration:underline; }}
  .notice {{ background:#112a1c; border:1px solid #2ea043; color:#7ee787; padding:0.85rem 1.1rem; border-radius:8px; margin-bottom:1.25rem; }}
  .enroll-card {{ background:#161b22; border:1px solid #388bfd; border-radius:10px; padding:1.25rem 1.5rem; margin-bottom:1.5rem; }}
  .enroll-card h2 {{ margin:0 0 0.4rem; font-size:1.15rem; color:#58a6ff; }}
  .enroll-card p {{ margin:0 0 1rem; color:#8b949e; font-size:0.92rem; }}
  .code-box {{ font-family:ui-monospace, SFMono-Regular, Menlo, monospace; font-size:1.6rem; font-weight:700; letter-spacing:0.12em; color:#f0f6fc; background:#0d1117; border:1px solid #30363d; border-radius:8px; padding:0.75rem 1.25rem; display:inline-block; margin-bottom:1rem; }}
  .btn-primary {{ background:#238636; color:#ffffff; border:1px solid #2ea043; border-radius:6px; padding:0.6rem 1.2rem; font-size:0.95rem; font-weight:600; cursor:pointer; }}
  .btn-primary:hover {{ background:#2ea043; }}
  table {{ border-collapse:collapse; width:100%; background:#161b22; border:1px solid #30363d; border-radius:8px; overflow:hidden; }}
  th, td {{ padding:0.65rem 0.9rem; text-align:left; border-bottom:1px solid #21262d; font-size:0.9rem; }}
  th {{ background:#1f242c; color:#8b949e; font-weight:600; }}
  .cards {{ display:flex; gap:1rem; margin-bottom:1.5rem; flex-wrap:wrap; }}
  .card {{ background:#161b22; border:1px solid #30363d; border-radius:8px; padding:0.9rem 1.2rem; min-width:140px; }}
  .card .num {{ font-size:1.4rem; font-weight:700; color:#58a6ff; }}
</style>
</head>
<body>
  <div class="header">
    <h1>agyctl-central</h1>
    {user_bar}
  </div>
  <div class="meta">Google Antigravity HA Account Server · storeMode: <code>{store_mode}</code></div>
  {notice_html}
  {enroll_html}
  <div class="cards">
    <div class="card"><div class="num">{}</div><div>Accounts</div></div>
    <div class="card"><div class="num">{}</div><div>Active Leases</div></div>
    <div class="card"><div class="num">{}</div><div>Loans</div></div>
  </div>
  <table>
    <thead>
      <tr>
        <th>Alias</th><th>Owner</th><th>Email</th><th>Plan</th>
        <th>Gemini (5h / Wk)</th><th>Claude/GPT (5h / Wk)</th><th>AI Credits</th><th>Leases</th>
      </tr>
    </thead>
    <tbody>
      {}
    </tbody>
  </table>
</body>
</html>"#,
        accounts.len(),
        leases.len(),
        loans.len(),
        rows
    )
}

fn escape_html(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}
