// agyctl-central Mission Control progressive enhancement.
// Zero external dependencies; strict CSP safe (no inline handlers).
(() => {
  "use strict";

  const THEME_KEY = "agyctl_dash_theme";
  const DEMAND_KEY = "agyctl_dash_demand";
  const REFRESH_MS = 60_000;

  let toastTimer = null;
  let pollTimer = null;
  let inFlight = false;
  let lastSync = performance.now();
  let currentFilter = "all";
  let currentSearch = "";

  function showToast(msg) {
    const el = document.getElementById("dash-toast");
    if (!el) return;
    el.textContent = msg;
    el.dataset.visible = "true";
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => {
      delete el.dataset.visible;
    }, 2200);
  }

  // ---------- Theme Toggle ----------
  function applyTheme(theme) {
    if (theme === "light" || theme === "dark") {
      document.documentElement.dataset.theme = theme;
    } else {
      delete document.documentElement.dataset.theme;
    }
    const btn = document.getElementById("theme-toggle");
    if (btn) {
      const dark =
        theme === "dark" ||
        (!theme && window.matchMedia("(prefers-color-scheme: dark)").matches);
      btn.setAttribute("aria-label", dark ? "Switch to light mode" : "Switch to dark mode");
      btn.title = dark ? "Switch to light mode" : "Switch to dark mode";
      btn.textContent = dark ? "Light" : "Dark";
    }
  }

  function initTheme() {
    let saved = null;
    try {
      saved = localStorage.getItem(THEME_KEY);
    } catch {}
    applyTheme(saved);
    document.addEventListener("click", (e) => {
      const btn = e.target.closest("#theme-toggle");
      if (!btn) return;
      const cur = document.documentElement.dataset.theme;
      const isDark =
        cur === "dark" ||
        (!cur && window.matchMedia("(prefers-color-scheme: dark)").matches);
      const next = isDark ? "light" : "dark";
      try {
        localStorage.setItem(THEME_KEY, next);
      } catch {}
      applyTheme(next);
    });
  }

  // ---------- Workload Demand Switcher ----------
  function setDemand(mode) {
    const tabs = document.querySelectorAll(".demand-tab");
    const panels = document.querySelectorAll(".demand-panel");
    if (!tabs.length) return;
    let found = false;
    for (const tab of tabs) {
      const active = tab.dataset.demand === mode;
      if (active) found = true;
      tab.setAttribute("aria-selected", active ? "true" : "false");
    }
    const effective = found ? mode : tabs[0].dataset.demand;
    if (!found && tabs[0]) tabs[0].setAttribute("aria-selected", "true");
    for (const panel of panels) {
      panel.hidden = panel.dataset.demandPanel !== effective;
    }
  }

  function bindDemandSwitcher() {
    let saved = "both";
    try {
      saved = localStorage.getItem(DEMAND_KEY) || "both";
    } catch {}
    setDemand(saved);
    for (const tab of document.querySelectorAll(".demand-tab")) {
      tab.addEventListener("click", () => {
        const mode = tab.dataset.demand;
        try {
          localStorage.setItem(DEMAND_KEY, mode);
        } catch {}
        setDemand(mode);
      });
    }
  }

  // ---------- Clipboard Copy ----------
  function bindCopyButtons() {
    for (const button of document.querySelectorAll("[data-copy], [data-copy-text]")) {
      const original = button.textContent.trim();
      button.addEventListener("click", async () => {
        let text = button.dataset.copyText || "";
        if (!text && button.dataset.copy) {
          const src = document.getElementById(button.dataset.copy);
          if (src) text = src.textContent.trim();
        }
        if (!text) return;
        try {
          await navigator.clipboard.writeText(text);
          button.dataset.copied = "";
          button.textContent = "Copied";
          showToast("Copied command to clipboard");
          setTimeout(() => {
            delete button.dataset.copied;
            button.textContent = original;
          }, 1800);
        } catch {
          showToast("Clipboard unavailable — select and copy manually");
        }
      });
    }
  }

  // ---------- Connect Machine Drawer Toggle ----------
  function bindConnectToggle() {
    for (const btn of document.querySelectorAll("[data-toggle-connect]")) {
      btn.addEventListener("click", () => {
        const panel = document.getElementById("connect-drawer");
        if (!panel) return;
        panel.hidden = !panel.hidden;
        if (!panel.hidden) {
          panel.scrollIntoView({ behavior: "smooth", block: "nearest" });
        }
      });
    }
  }

  // ---------- Account Search & Filter Chips ----------
  function applyAccountFilters() {
    const tbody = document.getElementById("accounts-tbody");
    if (!tbody) return;
    const q = currentSearch.trim().toLowerCase();
    let visible = 0;
    const rows = tbody.querySelectorAll("tr[data-account-row]");
    for (const row of rows) {
      const hay = (row.dataset.search || "").toLowerCase();
      const status = row.dataset.status || "";
      const borrowed = row.dataset.borrowed === "true";
      const hasResets = row.dataset.hasResets === "true";
      let ok = !q || hay.includes(q);
      if (ok) {
        if (currentFilter === "ready") ok = status === "ok";
        else if (currentFilter === "attention") ok = status === "warn" || status === "bad";
        else if (currentFilter === "borrowed") ok = borrowed;
        else if (currentFilter === "resets") ok = hasResets;
      }
      row.hidden = !ok;
      if (ok) visible += 1;
    }
    const empty = document.getElementById("accounts-filter-empty");
    if (empty) empty.hidden = visible > 0 || rows.length === 0;
  }

  function bindAccountFilters() {
    const input = document.getElementById("account-search");
    if (input) {
      input.value = currentSearch;
      input.addEventListener("input", () => {
        currentSearch = input.value;
        applyAccountFilters();
      });
    }
    for (const chip of document.querySelectorAll("[data-filter]")) {
      chip.setAttribute(
        "aria-pressed",
        chip.dataset.filter === currentFilter ? "true" : "false",
      );
      chip.addEventListener("click", () => {
        currentFilter = chip.dataset.filter;
        for (const other of document.querySelectorAll("[data-filter]")) {
          other.setAttribute(
            "aria-pressed",
            other.dataset.filter === currentFilter ? "true" : "false",
          );
        }
        applyAccountFilters();
      });
    }
    applyAccountFilters();
  }

  // ---------- Popovers & URL Disclosures ----------
  function bindPopovers() {
    const menus = [...document.querySelectorAll("details.popover-menu")];
    for (const menu of menus) {
      menu.addEventListener("toggle", () => {
        if (!menu.open) {
          delete menu.dataset.flip;
          return;
        }
        for (const other of menus) {
          if (other !== menu && other.open) other.open = false;
        }
        const panel = menu.querySelector(".popover");
        if (!panel) return;
        delete menu.dataset.flip;
        const rect = panel.getBoundingClientRect();
        if (rect.bottom > window.innerHeight - 16) {
          menu.dataset.flip = "up";
        }
      });
    }

    for (const closeBtn of document.querySelectorAll("[data-close-details]")) {
      closeBtn.addEventListener("click", () => {
        const d = closeBtn.closest("details");
        if (d) d.open = false;
      });
    }

    for (const details of document.querySelectorAll("details[data-param]")) {
      const { param, value } = details.dataset;
      if (new URL(location.href).searchParams.get(param) === value) {
        details.open = true;
      }
      details.addEventListener("toggle", () => {
        const next = new URL(location.href);
        if (details.open) next.searchParams.set(param, value);
        else next.searchParams.delete(param);
        history.replaceState(null, "", next);
      });
    }
  }

  // ---------- Live Ticking Ages ----------
  function formatAge(secs) {
    if (secs < 60) return `${secs}s ago`;
    if (secs < 3600) return `${Math.floor(secs / 60)}m ago`;
    if (secs < 86400) return `${Math.floor(secs / 3600)}h ago`;
    return `${Math.floor(secs / 86400)}d ago`;
  }

  function tick() {
    const elapsed = Math.floor((performance.now() - lastSync) / 1000);
    for (const el of document.querySelectorAll("[data-age-secs]")) {
      const base = Number(el.dataset.ageSecs);
      if (!Number.isFinite(base)) continue;
      const prefix = el.dataset.agePrefix || "";
      el.textContent = `${prefix}${formatAge(Math.max(0, base + elapsed))}`;
    }
    const syncEl = document.getElementById("sync-age");
    if (syncEl) {
      const rem = Math.max(0, Math.ceil((REFRESH_MS - (performance.now() - lastSync)) / 1000));
      syncEl.textContent = inFlight ? "Syncing..." : `Auto-refresh ${rem}s`;
    }
  }

  // ---------- Non-Disruptive Background Refresh ----------
  function userIsInteracting() {
    if (document.querySelector("details.popover-menu[open]")) return true;
    const active = document.activeElement;
    if (active && ["INPUT", "TEXTAREA", "SELECT"].includes(active.tagName)) return true;
    return false;
  }

  async function refreshDashboard(force = false) {
    if (inFlight) return;
    if (!force && (document.hidden || userIsInteracting())) {
      schedulePoll();
      return;
    }
    const root = document.getElementById("dashboard-root");
    if (!root) return;
    inFlight = true;
    tick();
    try {
      const resp = await fetch("/dashboard/partial" + location.search, {
        credentials: "same-origin",
        cache: "no-store",
        headers: { Accept: "text/html" },
      });
      if (resp.status === 401 || resp.status === 403) {
        location.reload();
        return;
      }
      if (!resp.ok) throw new Error("refresh failed");
      const html = await resp.text();
      const doc = new DOMParser().parseFromString(html, "text/html");
      const next = doc.getElementById("dashboard-root");
      if (next) {
        root.replaceWith(next);
        lastSync = performance.now();
        bindAll();
        if (force) showToast("Dashboard refreshed");
      }
    } catch {
      if (force) showToast("Refresh failed — retrying shortly");
    } finally {
      inFlight = false;
      tick();
      schedulePoll();
    }
  }

  function schedulePoll() {
    clearTimeout(pollTimer);
    pollTimer = setTimeout(() => refreshDashboard(false), REFRESH_MS);
  }

  function bindManualRefresh() {
    const btn = document.getElementById("manual-refresh");
    if (btn) {
      btn.addEventListener("click", () => refreshDashboard(true));
    }
  }

  function bindAll() {
    bindDemandSwitcher();
    bindCopyButtons();
    bindConnectToggle();
    bindAccountFilters();
    bindPopovers();
    bindManualRefresh();
    tick();
  }

  // Global outside-click & Escape close for popovers
  document.addEventListener("click", (e) => {
    for (const menu of document.querySelectorAll("details.popover-menu[open]")) {
      if (!menu.contains(e.target)) menu.open = false;
    }
  });
  document.addEventListener("keydown", (e) => {
    if (e.key !== "Escape") return;
    for (const menu of document.querySelectorAll("details.popover-menu[open]")) {
      menu.open = false;
    }
  });
  document.addEventListener("visibilitychange", () => {
    if (!document.hidden && performance.now() - lastSync > REFRESH_MS / 2) {
      refreshDashboard(false);
    }
  });

  initTheme();
  bindAll();
  schedulePoll();
  setInterval(tick, 1000);
})();
