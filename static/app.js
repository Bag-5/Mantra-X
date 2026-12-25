/* Mantra-X front-end: talks to the FastAPI backend and renders results. */
(() => {
  "use strict";

  const $ = (id) => document.getElementById(id);

  const VERDICTS = {
    phishing: { label: "Phishing", tone: "bad" },
    suspicious: { label: "Suspicious", tone: "warn" },
    legitimate: { label: "Legitimate", tone: "good" },
  };

  const ICONS = {
    shield: '<svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 2l8 4v6c0 5-3.5 8.5-8 10-4.5-1.5-8-5-8-10V6z"/></svg>',
    alert: '<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 3l10 18H2z"/><path d="M12 10v5"/><circle cx="12" cy="18" r=".6" fill="currentColor"/></svg>',
    arrow: '<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M5 12h14"/><path d="M13 6l6 6-6 6"/></svg>',
    trash: '<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4 7h16"/><path d="M9 7V4h6v3"/><path d="M6 7l1 13h10l1-13"/></svg>',
    info: '<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path d="M12 11v5"/><circle cx="12" cy="7.7" r=".7" fill="currentColor"/></svg>',
  };

  const state = {
    busy: false, current: null, samples: [], history: [],
    tab: "manual", mailboxes: [], scanned: [], filter: "all",
    monitorTimer: null, monitorBusy: false, detailOpen: false, googleConfigured: null,
    selected: new Set(), blocked: [], lastAction: null,
  };

  // ---------- theme (System / Light / Dark) ----------
  const THEME_KEY = "mantra-x-theme";
  const darkQuery = window.matchMedia("(prefers-color-scheme: dark)");

  function themePref() {
    const q = new URLSearchParams(window.location.search).get("theme");
    if (q === "light" || q === "dark" || q === "system") return q;
    try { return localStorage.getItem(THEME_KEY) || "system"; } catch (_) { return "system"; }
  }

  function applyTheme(pref) {
    const resolved = pref === "system" ? (darkQuery.matches ? "dark" : "light") : pref;
    document.documentElement.dataset.theme = resolved;
    document.querySelectorAll("[data-theme-choice]").forEach((btn) => {
      btn.setAttribute("aria-pressed", String(btn.dataset.themeChoice === pref));
    });
  }

  function setTheme(pref) {
    try { localStorage.setItem(THEME_KEY, pref); } catch (_) { /* private mode */ }
    applyTheme(pref);
  }

  function initTheme() {
    applyTheme(themePref());
    const sw = $("themeSwitch");
    if (sw) {
      sw.addEventListener("click", (e) => {
        const btn = e.target.closest("[data-theme-choice]");
        if (btn) setTheme(btn.dataset.themeChoice);
      });
    }
    const onSystemChange = () => { if (themePref() === "system") applyTheme("system"); };
    if (darkQuery.addEventListener) darkQuery.addEventListener("change", onSystemChange);
    else if (darkQuery.addListener) darkQuery.addListener(onSystemChange);
  }

  // ---------- helpers ----------
  const esc = (value) =>
    String(value ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");

  const clamp = (n, lo, hi) => Math.min(Math.max(Number(n) || 0, lo), hi);
  const pct = (x) => `${Math.round(clamp(x, 0, 1) * 100)}%`;
  const cap = (s) => (s ? s.charAt(0).toUpperCase() + s.slice(1) : "");

  function fmtDate(iso) {
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return "";
    return d.toLocaleString(undefined, {
      day: "2-digit", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit",
    });
  }

  async function api(path, options) {
    const res = await fetch(path, options);
    let data = null;
    try { data = await res.json(); } catch (_) { /* ignore */ }
    if (!res.ok) {
      const detail = data && data.detail ? (typeof data.detail === "string" ? data.detail : JSON.stringify(data.detail)) : `Request failed (${res.status})`;
      throw new Error(detail);
    }
    return data;
  }

  // ---------- health pills ----------
  async function loadHealth() {
    const box = $("statusPills");
    try {
      const h = await api("/api/health");
      const ml = h.ml_model || {};
      const ai = h.ai || {};
      const vt = h.virustotal || {};
      const gmail = h.gmail || {};
      state.googleConfigured = Boolean(gmail.configured);
      const aiModel = (ai.models && ai.models[0]) || "not configured";
      const extra = ai.models && ai.models.length > 1 ? ` +${ai.models.length - 1} fallback` : "";
      box.innerHTML = `
        <span class="pill" title="${ml.loaded ? esc(ml.name || "") : "Baseline model not loaded"}">
          <i class="dot ${ml.loaded ? "ok" : "off"}"></i><b>ML baseline</b> ${ml.loaded ? "ready" : "missing"}
        </span>
        <span class="pill" title="${esc(aiModel)}">
          <i class="dot ${ai.configured ? "ai" : "off"}"></i><b>AI</b> ${esc(aiModel)}${esc(extra)}
        </span>
        <span class="pill"><i class="dot ${vt.configured ? "vt" : "off"}"></i><b>VirusTotal</b> ${vt.configured ? "on" : "off"}</span>
        <span class="pill" title="Gmail OAuth for the staff mailbox monitor"><i class="dot ${gmail.configured ? "ok" : "off"}"></i><b>Gmail</b> ${gmail.configured ? "on" : "off"}</span>`;
    } catch (_) {
      state.googleConfigured = false;
      box.innerHTML = '<span class="pill"><i class="dot off"></i>Backend unreachable</span>';
    }
  }

  // ---------- samples ----------
  async function loadSamples() {
    try {
      const data = await api("/api/samples");
      state.samples = data.samples || [];
      $("sampleChips").innerHTML = state.samples
        .map((s) => `<button class="chip" type="button" data-tag="${esc(s.tag)}" data-id="${esc(s.id)}"><i></i>${esc(s.title)}</button>`)
        .join("");
    } catch (_) { /* leave empty */ }
  }

  // ---------- history ----------
  async function refreshHistory() {
    try {
      const [history, stats] = await Promise.all([api("/api/history?limit=30"), api("/api/stats")]);
      state.history = history || [];
      renderHistory(stats);
    } catch (_) { /* ignore */ }
  }

  function renderHistory(stats) {
    if (stats) {
      $("statsLine").textContent = stats.total
        ? `${stats.total} analyses · ${stats.phishing} phishing · ${stats.suspicious} suspicious · ${stats.legitimate} legitimate`
        : "No analyses yet.";
    }
    const list = $("historyList");
    if (!state.history.length) {
      list.innerHTML = '<div class="history-empty">Nothing analysed yet — paste an e-mail or pick a sample to get started.</div>';
      return;
    }
    list.innerHTML = state.history.map((item) => {
      const subject = item.subject || "(no subject)";
      const sender = item.sender || "unknown sender";
      return `
        <div class="history-item v-${esc(item.verdict)}" data-id="${item.id}" role="button" tabindex="0" title="Open this analysis">
          <div class="hi-main">
            <div class="hi-subject">${esc(subject)}</div>
            <div class="hi-meta">${esc(sender)} · ${esc(fmtDate(item.created_at))}</div>
          </div>
          <div class="hi-score"><b>${item.risk_score}</b><span>risk</span></div>
          <button class="icon-btn" type="button" data-del="${item.id}" title="Delete" aria-label="Delete analysis">${ICONS.trash}</button>
        </div>`;
    }).join("");
  }

  // ---------- result rendering ----------
  function gaugeSvg(score, verdict) {
    const r = 40;
    const c = 2 * Math.PI * r;
    const offset = c * (1 - clamp(score, 0, 100) / 100);
    return `
      <div class="gauge v-${esc(verdict)}">
        <svg viewBox="0 0 96 96" aria-hidden="true">
          <circle class="ring-bg" cx="48" cy="48" r="${r}"></circle>
          <circle class="ring-fg" cx="48" cy="48" r="${r}" stroke-dasharray="${c.toFixed(1)}" stroke-dashoffset="${offset.toFixed(1)}"></circle>
        </svg>
        <div class="gauge-label"><b>${Math.round(score)}</b><span>risk</span></div>
      </div>`;
  }

  function signalCard(kind, title, value, tone, sub, barWidth) {
    const bar = typeof barWidth === "number"
      ? `<div class="bar tone-${tone}"><i style="width:${clamp(barWidth, 0, 100)}%"></i></div>`
      : "";
    return `
      <div class="signal">
        <div class="signal-head"><i class="${kind}"></i>${esc(title)}</div>
        <div class="signal-value tone-${tone}">${esc(value)}</div>
        ${bar}
        <div class="signal-sub">${sub}</div>
      </div>`;
  }

  function signalCards(r) {
    let ml;
    if (r.ml) {
      const p = clamp(r.ml.probability, 0, 1);
      const tone = p >= 0.65 ? "bad" : p >= 0.35 ? "warn" : "good";
      ml = signalCard("ml", "ML baseline", `${cap(r.ml.label)} · ${pct(p)}`, tone, esc(r.ml.model_name), p * 100);
    } else {
      ml = signalCard("ml", "ML baseline", "Unavailable", "muted", "Baseline model not loaded", null);
    }

    let ai;
    if (r.ai) {
      const v = VERDICTS[r.ai.verdict] || VERDICTS.suspicious;
      ai = signalCard("ai", "AI analysis", `${v.label} · ${r.ai.risk_score}/100`, v.tone, esc(r.ai_model || "language model"), r.ai.risk_score);
    } else if (r.ai_skipped) {
      ai = signalCard("ai", "AI analysis", "Skipped", "muted", "Fast-path triage: ML + rules found no strong signals", null);
    } else {
      ai = signalCard("ai", "AI analysis", "Unavailable", "muted", "See the note above", null);
    }

    let vt;
    const ti = r.threat_intel || { checked: [] };
    const checked = ti.checked || [];
    if (checked.length) {
      const flagged = checked.filter((c) => c.status === "malicious" || c.status === "suspicious").length;
      const anyMal = checked.some((c) => c.status === "malicious");
      const tone = anyMal ? "bad" : flagged ? "warn" : "good";
      const value = flagged ? `${flagged} flagged` : "No flags";
      vt = signalCard("vt", "VirusTotal", value, tone, `${checked.length} domain(s) checked`, flagged ? 100 : 0);
    } else {
      vt = signalCard("vt", "VirusTotal", r.ai_skipped ? "Skipped" : (ti.available === false ? "Not checked" : "No links"), "muted", esc(ti.note || "Nothing to look up"), null);
    }

    return ml + ai + vt;
  }

  function formulaLine(r) {
    const b = r.breakdown || {};
    const ml = b.ml_risk === null || b.ml_risk === undefined ? "n/a" : Number(b.ml_risk).toFixed(1);
    const ai = b.ai_risk === null || b.ai_risk === undefined ? "n/a" : Math.round(b.ai_risk);
    const boost = Number(b.vt_boost || 0);
    return `risk = ${b.weights || "n/a"}  |  ML ${ml} · AI ${ai} · VirusTotal +${boost}  →  ${r.risk_score}/100`;
  }

  function flagsCard(r) {
    const flags = (r.ai && r.ai.red_flags) || [];
    if (!flags.length) return "";
    return `
      <div class="card">
        <div class="card-title">Red flags found by the AI <small>${flags.length}</small></div>
        <ol class="flag-list">
          ${flags.map((f, i) => `
            <li class="flag">
              <span class="flag-num">${i + 1}</span>
              <div><strong>${esc(f.title)}</strong>${f.evidence ? `<span>${esc(f.evidence)}</span>` : ""}</div>
            </li>`).join("")}
        </ol>
      </div>`;
  }

  function indicatorsCard(r) {
    const inds = r.indicators || [];
    if (!inds.length) return "";
    return `
      <div class="card">
        <div class="card-title">Rule-based indicators <small>${inds.length} signal(s)</small></div>
        <div class="ind-list">
          ${inds.map((ind) => `
            <div class="ind">
              <span class="sev ${esc(ind.severity)}"></span>
              <div class="ind-body"><strong>${esc(ind.label)}</strong><span>${esc(ind.detail)}</span></div>
            </div>`).join("")}
        </div>
      </div>`;
  }

  function explanationCard(r) {
    if (!r.ai || !r.ai.explanation) return "";
    return `
      <div class="card">
        <div class="card-title">AI explanation <small>${esc(r.ai_model || "")}</small></div>
        <p class="explanation">${esc(r.ai.explanation)}</p>
      </div>`;
  }

  function vtCard(r) {
    const ti = r.threat_intel || {};
    const checked = ti.checked || [];
    if (!checked.length) return "";
    const rows = checked.map((c) => {
      const hasStats = c.status === "malicious" || c.status === "suspicious" || c.status === "clean";
      const stats = hasStats
        ? `<span class="vt-stats"><b class="bad">${c.malicious} malicious</b> · <b class="warn">${c.suspicious} suspicious</b> · ${c.harmless} harmless · ${c.undetected} undetected</span>`
        : "";
      const rep = hasStats && c.reputation !== null && c.reputation !== undefined
        ? `<span class="vt-stats">reputation ${c.reputation}</span>` : "";
      const cats = c.categories && c.categories.length
        ? `<span class="vt-cats">${esc(c.categories.join(", "))}</span>` : "";
      const extra = c.detail ? `<span class="vt-cats">${esc(c.detail)}</span>` : "";
      const src = c.source === "cache" ? '<span class="vt-cats">cached</span>' : "";
      return `
        <div class="vt-row">
          <span class="status-pill ${esc(c.status)}">${esc(c.status)}</span>
          <span class="vt-domain">${esc(c.domain)}</span>
          ${stats}${rep}${cats}${src}${extra}
        </div>`;
    }).join("");
    return `
      <div class="card">
        <div class="card-title">VirusTotal domain reports <small>${esc(ti.note || "")}</small></div>
        <div class="vt-list">${rows}</div>
      </div>`;
  }

  function resultHTML(r) {
    const v = VERDICTS[r.verdict] || VERDICTS.suspicious;
    const subject = r.subject || "(no subject)";
    const sender = r.sender ? ` · ${esc(r.sender)}` : "";
    const seconds = ((r.duration_ms || 0) / 1000).toFixed(1);
    const aiNote = r.ai_skipped
      ? `<div class="info-note">${ICONS.info}<div><b>Fast-path triage.</b> The ML baseline and rule checks found no strong threat signals, so the AI and VirusTotal layers were skipped for this message. The verdict comes from the ML baseline alone.</div></div>`
      : r.ai_error
        ? `<div class="ai-note">${ICONS.alert}<div><b>AI layer unavailable.</b> ${esc(r.ai_error)}. The verdict uses the remaining signals.</div></div>`
        : "";
    return `
      <div class="verdict-card v-${esc(r.verdict)}">
        <div class="verdict-top">
          <span class="verdict-badge">${ICONS.shield} ${v.label}</span>
          <span class="verdict-meta">#${r.id} · ${esc(fmtDate(r.created_at))} · ${seconds}s</span>
        </div>
        <div class="verdict-main">
          ${gaugeSvg(r.risk_score, r.verdict)}
          <div class="verdict-copy">
            <h3>${esc(r.summary)}</h3>
            <p class="mail-id"><b>${esc(subject)}</b>${sender}</p>
            <div class="conf-row">
              <span class="conf-pill">Confidence <b>${pct(r.confidence)}</b></span>
              <span class="conf-pill">Risk <b>${r.risk_score}/100</b></span>
            </div>
          </div>
        </div>
        <div class="action">
          ${ICONS.arrow}
          <div><span>What to do</span><p>${esc(r.recommended_action)}</p></div>
        </div>
      </div>

      <div class="card">
        <div class="card-title">How the verdict was formed</div>
        ${aiNote}
        <div class="signal-grid">${signalCards(r)}</div>
        <div class="formula">${esc(formulaLine(r))}</div>
      </div>

      ${flagsCard(r)}
      ${explanationCard(r)}
      ${indicatorsCard(r)}
      ${vtCard(r)}`;
  }

  function renderResult(r) {
    state.current = r;
    $("emptyState").classList.add("hidden");
    $("loadingState").classList.add("hidden");
    const box = $("resultContent");
    box.innerHTML = resultHTML(r);
    box.classList.remove("hidden");
    try { window.history.replaceState(null, "", `#a${r.id}`); } catch (_) { /* ignore */ }
  }

  function resetResultView() {
    state.current = null;
    $("resultContent").classList.add("hidden");
    $("emptyState").classList.remove("hidden");
    try { window.history.replaceState(null, "", window.location.pathname); } catch (_) { /* ignore */ }
  }

  async function openAnalysis(id) {
    try {
      const r = await api(`/api/history/${id}`);
      renderResult(r);
      return true;
    } catch (_) {
      return false;
    }
  }

  function showError(message) {
    $("emptyState").classList.add("hidden");
    $("loadingState").classList.add("hidden");
    const box = $("resultContent");
    box.innerHTML = `
      <div class="card">
        <div class="card-title">Something went wrong</div>
        <p class="explanation">${esc(message)}</p>
      </div>`;
    box.classList.remove("hidden");
  }

  // ---------- toast ----------
  let toastTimer = null;
  function showToast(message, tone = "info", duration = 4800, action = null) {
    const el = $("toast");
    if (!el) return;
    el.textContent = message;
    if (action) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.textContent = action.label;
      btn.style.cssText = "margin-left:10px;font-weight:700;text-decoration:underline;background:none;border:none;color:inherit;cursor:pointer";
      btn.addEventListener("click", () => { el.className = "toast"; action.fn(); });
      el.appendChild(btn);
    }
    el.className = `toast show ${tone}`;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => { el.className = "toast"; }, duration);
  }

  // ---------- tabs (Manual check / Mailbox monitor) ----------
  function setTab(tab, { updateUrl = true } = {}) {
    const next = tab === "monitor" || tab === "settings" ? tab : "manual";
    state.tab = next;
    $("viewManual").classList.toggle("hidden", next !== "manual");
    $("viewMonitor").classList.toggle("hidden", next !== "monitor");
    $("viewSettings").classList.toggle("hidden", next !== "settings");
    $("tabManual").setAttribute("aria-selected", String(next === "manual"));
    $("tabMonitor").setAttribute("aria-selected", String(next === "monitor"));
    $("tabSettings").setAttribute("aria-selected", String(next === "settings"));
    if (updateUrl) {
      const params = new URLSearchParams(window.location.search);
      params.delete("connected");
      params.delete("error");
      if (next === "manual") params.delete("tab"); else params.set("tab", next);
      const query = params.toString();
      const hash = next === "manual" ? window.location.hash : "";
      try {
        window.history.replaceState(null, "", window.location.pathname + (query ? `?${query}` : "") + hash);
      } catch (_) { /* ignore */ }
    }
    if (next === "monitor") {
      loadMonitor();
      startMonitorPolling();
    } else {
      stopMonitorPolling();
    }
    if (next === "settings") loadSettings();
  }

  // ---------- settings (env keys) ----------
  let settingsLoaded = false;
  async function loadSettings() {
    if (settingsLoaded) return;
    try {
      const res = await fetch("/api/settings");
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const data = await res.json();
      settingsLoaded = true;
      $("envFilePath").textContent = data.env_file;
      renderSettings(data.settings);
    } catch (err) {
      $("settingsFields").innerHTML = `<div class="monitor-empty"><p>Could not load settings: ${err.message}</p></div>`;
    }
  }

  function renderSettings(items) {
    $("settingsFields").innerHTML = items.map((s) => {
      const stateLabel = s.configured ? "saved" : "not set";
      const input = s.kind === "bool"
        ? `<select id="set-${s.key}" data-key="${s.key}"><option value="true" ${s.value === true || s.value === "true" ? "selected" : ""}>Enabled</option><option value="false" ${s.value === false || s.value === "false" ? "selected" : ""}>Disabled</option></select>`
        : `<input id="set-${s.key}" data-key="${s.key}" type="${s.secret ? "password" : (s.kind === "int" || s.kind === "float" ? "number" : "text")}"
             ${s.kind === "float" ? 'step="any"' : ""} autocomplete="off" spellcheck="false"
             placeholder="${s.secret ? (s.configured ? "•••• saved — blank keeps it, - clears it" : "not set") : ""}" ${s.secret ? "" : `value="${s.value ?? ""}"`}>`;
      return `<label class="settings-field"><span class="settings-label">${s.key} <i class="settings-state ${s.configured ? "on" : ""}">${stateLabel}</i></span>${input}</label>`;
    }).join("");
  }

  async function saveSettings(ev) {
    ev.preventDefault();
    const values = {};
    document.querySelectorAll("#settingsFields [data-key]").forEach((el) => {
      const v = el.value.trim();
      if (v !== "") values[el.dataset.key] = v;
    });
    const status = $("settingsStatus");
    status.textContent = "Saving…";
    try {
      const res = await fetch("/api/settings", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ values }) });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(typeof data.detail === "string" ? data.detail : JSON.stringify(data.detail || res.status));
      settingsLoaded = false;
      renderSettings(data.settings);
      settingsLoaded = true;
      status.textContent = `Saved ${data.saved.length} key(s) — applied immediately.`;
      showToast("Settings saved and applied.", "success");
      loadStatus();
    } catch (err) {
      status.textContent = `Save failed: ${err.message}`;
      showToast(`Could not save settings: ${err.message}`, "error");
    }
  }

  function initTabs() {
    $("tabManual").addEventListener("click", () => setTab("manual"));
    $("tabMonitor").addEventListener("click", () => setTab("monitor"));
    $("tabSettings").addEventListener("click", () => setTab("settings"));
    $("settingsForm").addEventListener("submit", saveSettings);
    const params = new URLSearchParams(window.location.search);
    const err = params.get("error");
    const connected = params.get("connected");
    if (err) showToast(err, "error", 8000);
    if (connected) showToast(`Connected ${connected}. Scanning recent mail now…`, "success", 6500);
    const wantsMonitor = params.get("tab") === "monitor" || window.location.hash === "#monitor";
    setTab(wantsMonitor ? "monitor" : "manual", { updateUrl: true });
  }

  // ---------- mailbox monitor ----------
  function stopMonitorPolling() {
    if (state.monitorTimer) clearInterval(state.monitorTimer);
    state.monitorTimer = null;
  }

  function startMonitorPolling() {
    stopMonitorPolling();
    state.monitorTimer = setInterval(() => {
      if (state.tab === "monitor" && !document.hidden) loadMonitor();
    }, 3500);
  }

  async function loadMonitor() {
    if (state.monitorBusy) return;
    state.monitorBusy = true;
    try {
      const query = state.filter === "all" ? "" : `&verdict=${encodeURIComponent(state.filter)}`;
      const [mailboxes, scanned, blocked] = await Promise.all([
        api("/api/mailboxes"),
        api(`/api/scanned?limit=100${query}`),
        api("/api/blocked").catch(() => []),
      ]);
      state.mailboxes = mailboxes || [];
      state.scanned = scanned || [];
      state.blocked = blocked || [];
      // Drop selections for messages no longer listed
      const listed = new Set(state.scanned.map((s) => String(s.id)));
      state.selected.forEach((id) => { if (!listed.has(id)) state.selected.delete(id); });
      renderMailboxes();
      renderScanned();
      renderBlocked();
      updateBulkBar();
      updateMonitorBadge();
    } catch (err) {
      if (!$("mailboxList").querySelector(".mailbox-card")) {
        $("mailboxList").innerHTML = `<div class="monitor-empty"><h3>Monitor unavailable</h3><p>${esc(err.message || "Could not reach the backend.")}</p></div>`;
      }
    } finally {
      state.monitorBusy = false;
    }
  }

  function updateMonitorBadge() {
    const flagged = state.mailboxes.reduce((sum, m) => sum + (m.flagged_count || 0), 0);
    const badge = $("monitorBadge");
    badge.textContent = String(flagged);
    badge.classList.toggle("hidden", flagged === 0);
  }

  function mailboxStatus(mb) {
    if (mb.scanning) return { cls: "scanning", label: "Scanning" };
    if (mb.status === "needs_reauth") return { cls: "needs_reauth", label: "Reconnect" };
    return { cls: "active", label: "Active" };
  }

  function renderMailboxes() {
    const box = $("mailboxList");
    if (!state.mailboxes.length) {
      box.innerHTML = `
        <div class="monitor-empty">
          <h3>No staff mailboxes connected yet</h3>
          <p>Connect a Gmail inbox to start monitoring it. Mantra-X scores every message with the ML baseline and rules, sends only suspicious messages to the AI and VirusTotal layers, and lets you trash, mark spam or block suspicious senders right from the dashboard.</p>
          <a class="btn primary js-connect-gmail" href="/auth/google/start">
            <svg viewBox="0 0 24 24" width="17" height="17" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="5" width="18" height="14" rx="2"/><path d="M3 7l9 6 9-6"/></svg>
            <span>Connect Gmail</span>
          </a>
          <div class="monitor-steps">
            <span>1 · Sign in with Google</span>
            <span>2 · Allow Gmail modify access (for trash / block)</span>
            <span>3 · Recent mail is scanned automatically</span>
          </div>
        </div>`;
      return;
    }
    box.innerHTML = state.mailboxes.map((mb) => {
      const st = mailboxStatus(mb);
      const p = mb.progress || {};
      const scanning = Boolean(mb.scanning);
      const total = Number(p.total || 0);
      const processed = Number(p.processed || 0);
      const width = total ? Math.round((processed / total) * 100) : (scanning ? 8 : 0);
      let progressText = "";
      if (scanning) {
        if (p.phase === "queued") progressText = "Queued — waiting for another scan to finish…";
        else if (total) progressText = `Analysing ${processed} of ${total} new message${total === 1 ? "" : "s"}…`;
        else progressText = "Checking Gmail for new messages…";
      }
      const progress = scanning ? `
        <div class="mb-progress">
          <span class="mb-progress-text"><span class="spinner-sm" aria-hidden="true"></span>${esc(progressText)}</span>
          <div class="bar tone-good"><i style="width:${Math.max(4, Math.min(100, width))}%"></i></div>
        </div>` : "";
      const errorNote = (!scanning && mb.last_error)
        ? `<div class="mb-note error">${esc(mb.last_error)}</div>` : "";
      const initial = (mb.email || "?").charAt(0).toUpperCase();
      return `
        <div class="mailbox-card ${st.cls}" data-mailbox="${mb.id}">
          <div class="mb-top">
            <div class="mb-avatar" aria-hidden="true">${esc(initial)}</div>
            <div class="mb-id">
              <strong title="${esc(mb.email)}">${esc(mb.email)}</strong>
              <span>${esc(mb.name || "Staff mailbox")}</span>
            </div>
            <span class="status-pill ${mb.status === "needs_reauth" ? "suspicious" : "clean"}">${esc(st.label)}</span>
          </div>
          <div class="mb-stats">
            <div class="mb-stat"><b>${mb.scanned_count || 0}</b><span>scanned</span></div>
            <div class="mb-stat flagged"><b>${mb.flagged_count || 0}</b><span>flagged</span></div>
            <div class="mb-stat"><b>${mb.scan_count || 0}</b><span>scans</span></div>
          </div>
          <div class="mb-meta">Last scan: ${mb.last_scan_at ? esc(fmtDate(mb.last_scan_at)) : "not yet"}</div>
          ${progress}
          ${errorNote}
          <div class="mb-actions">
            <button class="btn small" type="button" data-scan="${mb.id}" ${scanning ? "disabled" : ""}>${scanning ? "Scanning…" : "Scan now"}</button>
            <button class="btn ghost small danger" type="button" data-remove="${mb.id}">Remove</button>
          </div>
        </div>`;
    }).join("");
  }

  function renderScanned() {
    const list = $("scannedList");
    const totalScanned = state.mailboxes.reduce((n, m) => n + (m.scanned_count || 0), 0);
    const flagged = state.mailboxes.reduce((n, m) => n + (m.flagged_count || 0), 0);
    $("monitorSub").textContent = state.mailboxes.length
      ? `${totalScanned} e-mail${totalScanned === 1 ? "" : "s"} scanned · ${flagged} flagged for review`
      : "No mailboxes connected yet.";

    if (!state.scanned.length) {
      const hasMailboxes = state.mailboxes.length > 0;
      const anyScanning = state.mailboxes.some((m) => m.scanning);
      let msg;
      if (!hasMailboxes) msg = "Connect a staff Gmail mailbox above to start monitoring its inbox.";
      else if (state.filter !== "all") msg = `No ${state.filter} e-mails found in the monitored inboxes.`;
      else if (anyScanning) msg = "Scanning in progress — analysed messages will appear here as they finish.";
      else msg = "No messages scanned yet. Click “Scan now” on a mailbox, or wait for the next automatic poll.";
      list.innerHTML = `<div class="scanned-empty">${esc(msg)}</div>`;
      return;
    }

    list.innerHTML = state.scanned.map((item) => {
      const v = VERDICTS[item.verdict] || VERDICTS.suspicious;
      const when = item.received_at || item.scanned_at;
      const flagged = item.verdict === "phishing" || item.verdict === "suspicious";
      const acted = Boolean(item.action_status);
      const mb = state.mailboxes.find((m) => m.id === item.mailbox_id);
      const canAct = mb ? Boolean(mb.can_act) : false;
      const actions = flagged ? `
          <div class="si-actions">
            ${acted
              ? `<span class="si-action-state">${esc(item.action_status)}</span>
                 ${item.action_status === "trashed" ? `<button class="btn ghost small" type="button" data-action="untrash" data-scanact="${item.id}" title="Restore from Trash">Undo</button>` : ""}
                 ${item.action_status === "spam" ? `<button class="btn ghost small" type="button" data-action="unspam" data-scanact="${item.id}" title="Move back to Inbox">Undo</button>` : ""}`
              : `<button class="btn small" type="button" data-action="trash" data-scanact="${item.id}" ${canAct ? "" : "disabled title=\"Reconnect this mailbox to enable actions\""}>🗑 Trash</button>
                 <button class="btn small" type="button" data-action="spam" data-scanact="${item.id}" ${canAct ? "" : "disabled title=\"Reconnect this mailbox to enable actions\""}>🚫 Spam</button>
                 <button class="btn small danger" type="button" data-action="block" data-scanact="${item.id}" ${canAct ? "" : "disabled title=\"Reconnect this mailbox to enable actions\""}>⛔ Block</button>`}
          </div>` : "";
      return `
        <div class="scanned-item v-${esc(item.verdict)}${acted ? " is-acted" : ""}" data-id="${item.id}" role="button" tabindex="0" title="Open full analysis">
          ${flagged && !acted ? `<input type="checkbox" class="si-check" data-select="${item.id}" ${state.selected.has(String(item.id)) ? "checked" : ""} aria-label="Select message" />` : ""}
          <span class="verdict-chip">${v.label}</span>
          <div class="si-main">
            <div class="si-subject">${esc(item.subject || "(no subject)")}</div>
            <div class="si-meta">${esc(item.sender || "unknown sender")} · ${esc(item.mailbox_email || "")} · ${esc(fmtDate(when))}</div>
            ${item.snippet ? `<div class="si-snippet">${esc(item.snippet)}</div>` : ""}
          </div>
          ${actions}
          <div class="si-right">
            <span class="si-badge ${item.ai_used ? "ai" : ""}" title="${item.ai_used ? "AI analysis + VirusTotal ran on this message" : "Fast-path triage: ML baseline + rules only"}">${item.ai_used ? "AI + VT" : "Fast path"}</span>
            <div class="si-score"><b>${item.risk_score}</b><span>risk</span></div>
          </div>
        </div>`;
    }).join("");
  }

  function renderBlocked() {
    const panel = $("blockedPanel");
    if (!panel) return;
    panel.classList.toggle("hidden", !state.blocked.length);
    if (!state.blocked.length) return;
    $("blockedList").innerHTML = state.blocked.map((b) => `
      <div class="blocked-item">
        <span aria-hidden="true">⛔</span>
        <div class="b-main">
          <div>${esc(b.sender_name ? `${b.sender_name} <${b.sender_email}>` : b.sender_email)}</div>
          <div class="b-meta">Blocked ${esc(fmtDate(b.created_at))}${b.filter_id ? " · Gmail filter active" : " · Mantra-X blocklist"}</div>
        </div>
        <button class="btn ghost small" type="button" data-unblock="${b.id}">Unblock</button>
      </div>`).join("");
  }

  function updateBulkBar() {
    const bar = $("bulkBar");
    if (!bar) return;
    bar.classList.toggle("show", state.selected.size > 0);
    $("bulkCount").textContent = `${state.selected.size} selected`;
  }

  const ACTION_LABELS = {
    trash: "move to Trash", spam: "mark as spam", block: "BLOCK the sender (future mail is auto-trashed)",
    untrash: "restore from Trash", unspam: "move back to the Inbox",
  };

  async function doScannedAction(id, action) {
    const item = state.scanned.find((s) => String(s.id) === String(id));
    const what = item ? `“${item.subject || "(no subject)"}” from ${item.sender || "this sender"}` : "this message";
    if (!window.confirm(`Confirm: ${ACTION_LABELS[action] || action} for ${what}?`)) return;
    try {
      const res = await api(`/api/scanned/${id}/${action}`, { method: "POST" });
      state.lastAction = res;
      const undo = action === "trash" ? "untrash" : action === "spam" ? "unspam" : null;
      showToast(
        action === "block" ? `Sender blocked — message trashed, future mail auto-trashed.`
          : action === "trash" ? "Moved to Trash."
          : action === "spam" ? "Marked as spam."
          : "Done.",
        "success", undo ? 8000 : 3500,
        undo ? { label: "Undo", fn: () => doScannedAction(id, undo) } : null,
      );
      state.selected.delete(String(id));
      await loadMonitor();
    } catch (err) {
      showToast(err.message || "Action failed.", "error", 6000);
    }
  }

  async function doBulkAction(action) {
    const ids = [...state.selected].map(Number);
    if (!ids.length) return;
    if (!window.confirm(`Confirm: ${ACTION_LABELS[action]} for ${ids.length} selected message${ids.length === 1 ? "" : "s"}?`)) return;
    try {
      const res = await api("/api/scanned/actions/bulk", {
        method: "POST", body: JSON.stringify({ ids, action }),
      });
      const failed = (res.results || []).filter((r) => r.error);
      state.selected.clear();
      showToast(
        failed.length
          ? `${ids.length - failed.length} done, ${failed.length} failed: ${failed[0].error}`
          : `${ids.length} message${ids.length === 1 ? "" : "s"} processed.`,
        failed.length ? "error" : "success", 6000,
      );
      await loadMonitor();
    } catch (err) {
      showToast(err.message || "Bulk action failed.", "error", 6000);
    }
  }

  async function openScannedDetail(id) {
    try {
      const r = await api(`/api/scanned/${id}`);
      openDetail(r);
    } catch (err) {
      showToast(err.message || "Could not load the analysis.", "error");
    }
  }

  function openDetail(r) {
    state.detailOpen = true;
    $("detailBody").innerHTML = resultHTML(r);
    $("detailModal").classList.remove("hidden");
    document.body.classList.add("modal-open");
    const closeBtn = $("detailModal").querySelector(".modal-close");
    if (closeBtn) closeBtn.focus();
  }

  function closeDetail() {
    if (!state.detailOpen) return;
    state.detailOpen = false;
    $("detailModal").classList.add("hidden");
    document.body.classList.remove("modal-open");
  }

  function bindMonitorEvents() {
    $("mailboxList").addEventListener("click", async (e) => {
      const scanBtn = e.target.closest("[data-scan]");
      if (scanBtn) {
        scanBtn.disabled = true;
        try {
          const res = await api(`/api/mailboxes/${scanBtn.dataset.scan}/scan`, { method: "POST" });
          showToast(res.message || "Scan started.", res.started ? "success" : "info");
          await loadMonitor();
        } catch (err) {
          showToast(err.message || "Could not start the scan.", "error");
          scanBtn.disabled = false;
        }
        return;
      }
      const removeBtn = e.target.closest("[data-remove]");
      if (removeBtn) {
        if (!window.confirm("Disconnect this mailbox and remove its monitored e-mails from the dashboard?")) return;
        try {
          await api(`/api/mailboxes/${removeBtn.dataset.remove}`, { method: "DELETE" });
          showToast("Mailbox disconnected.", "success");
          await loadMonitor();
        } catch (err) {
          showToast(err.message || "Could not remove the mailbox.", "error");
        }
      }
    });

    $("verdictFilters").addEventListener("click", (e) => {
      const chip = e.target.closest("[data-filter]");
      if (!chip) return;
      state.filter = chip.dataset.filter;
      $("verdictFilters").querySelectorAll("[data-filter]").forEach((c) => c.classList.toggle("active", c === chip));
      loadMonitor();
    });

    $("refreshMonitorBtn").addEventListener("click", async () => {
      await loadMonitor();
      showToast("Monitor refreshed.", "info", 1800);
    });

    $("scannedList").addEventListener("click", (e) => {
      const act = e.target.closest("[data-scanact]");
      if (act) {
        e.stopPropagation();
        doScannedAction(act.dataset.scanact, act.dataset.action);
        return;
      }
      if (e.target.closest(".si-check")) return; // checkbox toggle handled below
      const item = e.target.closest(".scanned-item");
      if (item) openScannedDetail(item.dataset.id);
    });
    $("scannedList").addEventListener("change", (e) => {
      const box = e.target.closest("[data-select]");
      if (!box) return;
      if (box.checked) state.selected.add(box.dataset.select);
      else state.selected.delete(box.dataset.select);
      updateBulkBar();
    });
    $("bulkBar").addEventListener("click", (e) => {
      const bulk = e.target.closest("[data-bulk]");
      if (bulk) { doBulkAction(bulk.dataset.bulk); return; }
      if (e.target.closest("#bulkClear")) {
        state.selected.clear();
        renderScanned();
        updateBulkBar();
      }
    });
    $("blockedList").addEventListener("click", async (e) => {
      const btn = e.target.closest("[data-unblock]");
      if (!btn) return;
      const entry = state.blocked.find((b) => String(b.id) === btn.dataset.unblock);
      const label = entry ? (entry.sender_name || entry.sender_email) : "this sender";
      if (!window.confirm(`Unblock ${label}? Their future mail will be delivered normally again.`)) return;
      try {
        await api(`/api/blocked/${btn.dataset.unblock}`, { method: "DELETE" });
        showToast("Sender unblocked.", "success");
        await loadMonitor();
      } catch (err) {
        showToast(err.message || "Could not unblock.", "error", 6000);
      }
    });
    $("scannedList").addEventListener("keydown", (e) => {
      if (e.key !== "Enter" && e.key !== " ") return;
      const item = e.target.closest(".scanned-item");
      if (!item) return;
      e.preventDefault();
      openScannedDetail(item.dataset.id);
    });

    $("detailModal").addEventListener("click", (e) => {
      if (e.target.closest("[data-close-modal]")) closeDetail();
    });
    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape") closeDetail();
    });
    document.addEventListener("click", (e) => {
      const connect = e.target.closest(".js-connect-gmail");
      if (!connect) return;
      if (state.googleConfigured === false) {
        e.preventDefault();
        showToast("Google OAuth is not configured. Add GOOGLE_CLIENT_ID, GOOGLE_CLIENT_SECRET and GOOGLE_REDIRECT_URI to .env, then restart the server.", "error", 7000);
      }
    });
  }

  // ---------- loading cycle ----------
  const LOADING_STAGES = [
    { text: "Reading e-mail headers and links…", step: 0 },
    { text: "Running the supervised ML baseline…", step: 0 },
    { text: "Checking domains with VirusTotal…", step: 1 },
    { text: "Consulting the AI model…", step: 2 },
    { text: "Blending the signals into a verdict…", step: 3 },
  ];
  let loadingTimer = null;

  function paintLoading(idx) {
    const stage = LOADING_STAGES[Math.min(idx, LOADING_STAGES.length - 1)];
    $("loadingStage").textContent = stage.text;
    const spans = $("loadingSteps").querySelectorAll("span");
    spans.forEach((span, i) => {
      span.classList.toggle("done", i < stage.step);
      span.classList.toggle("active", i === stage.step);
    });
  }

  function startLoadingCycle() {
    let i = 0;
    paintLoading(0);
    loadingTimer = setInterval(() => {
      i = Math.min(i + 1, LOADING_STAGES.length - 1);
      paintLoading(i);
    }, 2300);
  }

  function stopLoadingCycle() {
    if (loadingTimer) clearInterval(loadingTimer);
    loadingTimer = null;
  }

  // ---------- actions ----------
  async function analyze() {
    const text = $("emailInput").value.trim();
    if (!text) { $("emailInput").focus(); return; }
    if (state.busy) return;
    state.busy = true;
    $("analyzeBtn").disabled = true;
    $("emptyState").classList.add("hidden");
    $("resultContent").classList.add("hidden");
    $("loadingState").classList.remove("hidden");
    startLoadingCycle();
    try {
      const r = await api("/api/analyze", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email_text: text }),
      });
      renderResult(r);
      await refreshHistory();
    } catch (err) {
      showError(err.message || "Unexpected error");
    } finally {
      stopLoadingCycle();
      $("loadingState").classList.add("hidden");
      $("analyzeBtn").disabled = false;
      state.busy = false;
    }
  }

  function updateCharCount() {
    const n = $("emailInput").value.length;
    $("charCount").textContent = `${n.toLocaleString()} character${n === 1 ? "" : "s"}`;
  }

  function bindEvents() {
    $("analyzeBtn").addEventListener("click", analyze);

    $("clearBtn").addEventListener("click", () => {
      $("emailInput").value = "";
      updateCharCount();
      $("emailInput").focus();
    });

    $("emailInput").addEventListener("input", updateCharCount);
    $("emailInput").addEventListener("keydown", (e) => {
      if ((e.ctrlKey || e.metaKey) && e.key === "Enter") analyze();
    });

    $("sampleChips").addEventListener("click", (e) => {
      const chip = e.target.closest(".chip");
      if (!chip) return;
      const sample = state.samples.find((s) => s.id === chip.dataset.id);
      if (!sample) return;
      $("emailInput").value = sample.text;
      updateCharCount();
      $("emailInput").focus();
      $("emailInput").scrollTop = 0;
    });

    $("historyList").addEventListener("click", async (e) => {
      const del = e.target.closest("[data-del]");
      if (del) {
        e.stopPropagation();
        try {
          await api(`/api/history/${del.dataset.del}`, { method: "DELETE" });
          if (state.current && String(state.current.id) === String(del.dataset.del)) resetResultView();
          await refreshHistory();
        } catch (_) { /* ignore */ }
        return;
      }
      const item = e.target.closest(".history-item");
      if (!item) return;
      if (await openAnalysis(item.dataset.id)) window.scrollTo({ top: 0, behavior: "smooth" });
    });

    $("historyList").addEventListener("keydown", (e) => {
      if (e.key !== "Enter" && e.key !== " ") return;
      const item = e.target.closest(".history-item");
      if (!item) return;
      e.preventDefault();
      item.click();
    });

    $("clearHistoryBtn").addEventListener("click", async () => {
      if (!state.history.length) return;
      if (!window.confirm("Delete all saved analyses?")) return;
      try {
        await api("/api/history", { method: "DELETE" });
        resetResultView();
        await refreshHistory();
      } catch (_) { /* ignore */ }
    });
  }

  document.addEventListener("DOMContentLoaded", async () => {
    initTheme();
    bindEvents();
    bindMonitorEvents();
    updateCharCount();
    loadHealth();
    loadSamples();
    await refreshHistory();
    initTabs();
    const match = window.location.hash.match(/^#a(\d+)$/);
    if (match) await openAnalysis(match[1]);
  });
})();
