//! Built-in HTML web dashboard for `agyctl-central`.

use crate::central::storage::{LoanRecord, ServerAccountRecord, SoftLeaseRecord};

/// Render a lightweight, zero-JS-dependency HTML overview of server accounts,
/// dual-group quotas (`Gemini` + `3P`), AI credits, active swarm leases, and loans.
pub fn render_dashboard_html(
    accounts: &[ServerAccountRecord],
    leases: &[SoftLeaseRecord],
    loans: &[LoanRecord],
    store_mode: &str,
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

    format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>agyctl-central Dashboard</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; background:#0d1117; color:#e6edf3; margin:2rem; }}
  h1 {{ font-size:1.5rem; margin-bottom:0.25rem; }}
  .meta {{ color:#8b949e; margin-bottom:1.5rem; font-size:0.9rem; }}
  table {{ border-collapse:collapse; width:100%; background:#161b22; border:1px solid #30363d; border-radius:8px; overflow:hidden; }}
  th, td {{ padding:0.65rem 0.9rem; text-align:left; border-bottom:1px solid #21262d; font-size:0.9rem; }}
  th {{ background:#1f242c; color:#8b949e; font-weight:600; }}
  .cards {{ display:flex; gap:1rem; margin-bottom:1.5rem; flex-wrap:wrap; }}
  .card {{ background:#161b22; border:1px solid #30363d; border-radius:8px; padding:0.9rem 1.2rem; min-width:140px; }}
  .card .num {{ font-size:1.4rem; font-weight:700; color:#58a6ff; }}
</style>
</head>
<body>
  <h1>agyctl-central</h1>
  <div class="meta">Google Antigravity HA Account Server · storeMode: <code>{store_mode}</code></div>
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
