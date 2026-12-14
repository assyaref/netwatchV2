"use strict";
const $ = (s) => document.querySelector(s);
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const IPV4 = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/;

function fmtBytes(n) {
  const u = ["B", "KB", "MB", "GB", "TB"]; let i = 0;
  while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
  return `${n.toFixed(i ? 1 : 0)} ${u[i]}`;
}
const fmtRate = (n) => fmtBytes(n * 8).replace("B", "b") + "ps";
const fmtTime = (t) => new Date(t * 1000).toLocaleTimeString("en-GB");
const fmtDate = (t) => new Date(t * 1000).toLocaleString("en-GB", { day: "2-digit", month: "short", hour: "2-digit", minute: "2-digit", second: "2-digit" });

async function api(path, opts = {}) {
  const r = await fetch(path, { credentials: "same-origin", headers: { "Content-Type": "application/json" }, ...opts });
  if (r.status === 401 && !path.endsWith("/login")) { showLogin(); throw new Error("unauthorized"); }
  const body = await r.json().catch(() => ({}));
  if (!r.ok) throw Object.assign(new Error(body.error || r.statusText), { status: r.status });
  return body;
}

/* ---------------- typing effect for prompts ---------------- */
function typePrompt(el, text, cls = "") {
  clearInterval(el._t);
  el.className = "prompt " + cls;
  let i = 0;
  el._t = setInterval(() => {
    el.innerHTML = "&gt; " + esc(text.slice(0, ++i)) + ' <span class="cursor">_</span>';
    if (i >= text.length) clearInterval(el._t);
  }, 18);
}

/* ---------------- toasts ---------------- */
const TOAST_META = {
  success: { icon: "✓", title: "Berhasil" },
  error: { icon: "✕", title: "Gagal" },
  warning: { icon: "⚠", title: "Peringatan" },
  info: { icon: "ℹ", title: "Info" },
};
function toast(message, type = "info", opts = {}) {
  const box = $("#toasts");
  if (!box) return () => {};
  const meta = TOAST_META[type] || TOAST_META.info;
  const titleText = opts.title || meta.title;
  // Dedupe: an identical visible toast is refreshed instead of stacking.
  const key = `${type}|${titleText}|${message}`;
  const existing = [...box.children].find((el) => el.dataset.key === key);
  if (existing && existing._restart) { existing._restart(); return existing._dismiss; }
  if (box.children.length >= 4) {
    const first = box.firstElementChild;
    if (first && first._dismiss) first._dismiss(); else if (first) first.remove();
  }
  const el = document.createElement("div");
  el.className = `toast toast-${type}`;
  el.dataset.key = key;
  el.setAttribute("role", type === "error" ? "alert" : "status");
  el.tabIndex = -1;
  el.innerHTML = `<span class="toast-icon">${meta.icon}</span>
    <div class="toast-body"><div class="toast-title">${esc(titleText)}</div>
    <div class="toast-msg">${esc(message)}</div>
    ${opts.actionLabel ? `<button class="toast-action">${esc(opts.actionLabel)}</button>` : ""}</div>
    <button class="toast-close" aria-label="Tutup notifikasi">✕</button>
    <span class="toast-bar"></span>`;
  box.appendChild(el);
  const bar = el.querySelector(".toast-bar");
  const duration = opts.sticky ? 0 : (opts.timeout != null ? opts.timeout : (type === "error" ? 8000 : 4200));
  if (duration > 0) bar.style.animationDuration = duration + "ms"; else bar.style.display = "none";
  let remaining = duration, started = Date.now(), timer = null, gone = false;
  const dismiss = () => {
    if (gone) return; gone = true;
    clearTimeout(timer);
    el.classList.add("toast-out");
    setTimeout(() => el.remove(), 230);
  };
  const arm = () => { started = Date.now(); bar.style.animationPlayState = "running"; timer = setTimeout(dismiss, remaining); };
  const restart = () => {
    if (gone || duration <= 0) return;
    clearTimeout(timer);
    remaining = duration;
    bar.style.animation = "none"; void bar.offsetWidth; bar.style.animation = "";
    arm();
  };
  el._dismiss = dismiss;
  el._restart = duration > 0 ? restart : null;
  el.querySelector(".toast-close").addEventListener("click", dismiss);
  const actBtn = el.querySelector(".toast-action");
  if (actBtn) actBtn.addEventListener("click", () => { dismiss(); if (opts.onAction) opts.onAction(); });
  if (duration > 0) {
    const pause = () => { if (gone) return; clearTimeout(timer); remaining = Math.max(0, remaining - (Date.now() - started)); bar.style.animationPlayState = "paused"; };
    const resume = () => { if (!gone) remaining > 0 ? arm() : dismiss(); };
    el.addEventListener("mouseenter", pause);
    el.addEventListener("mouseleave", resume);
    el.addEventListener("focusin", pause);
    el.addEventListener("focusout", resume);
    arm();
  }
  return dismiss;
}
document.addEventListener("keydown", (e) => {
  if (e.key !== "Escape") return;
  const dialog = $("#app-dialog");
  if (dialog && !dialog.classList.contains("hidden")) return; // dialog handler owns Escape
  const box = $("#toasts");
  const last = box && box.lastElementChild;
  if (last && last._dismiss) last._dismiss();
});
const toastSuccess = (msg, title) => toast(msg, "success", { title });
const toastError = (msg, title) => toast(msg, "error", { title });
const toastWarning = (msg, title) => toast(msg, "warning", { title });

/* ---------------- themed app dialog (replaces native confirm/prompt) ---------------- */
let activeDialog = null;
function _dialogCancelValue() { return activeDialog && activeDialog.kind === "prompt" ? null : false; }
function finishDialog(result) {
  if (!activeDialog) return;
  const cur = activeDialog;
  activeDialog = null;
  const dialog = $("#app-dialog");
  if (dialog) dialog.classList.add("hidden");
  cur.resolve(result);
  if (cur.returnFocus && document.contains(cur.returnFocus)) {
    try { cur.returnFocus.focus({ preventScroll: true }); } catch (e) { /* element gone */ }
  }
}
function bindAppDialog() {
  const dialog = $("#app-dialog");
  if (!dialog || dialog.dataset.bound) return;
  dialog.dataset.bound = "1";
  const input = $("#app-dialog-input");
  $("#app-dialog-confirm").addEventListener("click", () => {
    finishDialog(activeDialog && activeDialog.kind === "prompt" ? input.value : true);
  });
  $("#app-dialog-cancel").addEventListener("click", () => finishDialog(_dialogCancelValue()));
  $("#app-dialog-close").addEventListener("click", () => finishDialog(_dialogCancelValue()));
  dialog.addEventListener("mousedown", (e) => { if (e.target === dialog) finishDialog(_dialogCancelValue()); });
  input.addEventListener("keydown", (e) => {
    if (e.key === "Enter") { e.preventDefault(); $("#app-dialog-confirm").click(); }
  });
  document.addEventListener("keydown", (e) => {
    if (!activeDialog) return;
    if (e.key === "Escape") { e.preventDefault(); e.stopPropagation(); finishDialog(_dialogCancelValue()); return; }
    if (e.key !== "Tab") return;
    const focusable = [...dialog.querySelectorAll("button, input")].filter((el) => !el.classList.contains("hidden") && el.offsetParent !== null);
    if (!focusable.length) return;
    const first = focusable[0], last = focusable[focusable.length - 1];
    if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); }
    else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
  });
}
function openAppDialog(opts = {}) {
  const dialog = $("#app-dialog");
  const isPrompt = opts.kind === "prompt";
  if (!dialog) return Promise.resolve(isPrompt ? null : false);
  bindAppDialog();
  if (activeDialog) finishDialog(isPrompt ? null : false);
  const danger = !!opts.danger;
  dialog.classList.toggle("app-dialog-danger", danger);
  $("#app-dialog-icon").textContent = opts.icon || (danger ? "⚠" : isPrompt ? "✎" : "?");
  $("#app-dialog-title").textContent = opts.title || "Konfirmasi";
  $("#app-dialog-message").textContent = opts.message || "";
  $("#app-dialog-confirm").textContent = opts.confirmLabel || "OK";
  $("#app-dialog-cancel").textContent = opts.cancelLabel || "Batal";
  const field = $("#app-dialog-field");
  const input = $("#app-dialog-input");
  field.classList.toggle("hidden", !isPrompt);
  if (isPrompt) {
    $("#app-dialog-label").textContent = opts.label || "Nilai";
    input.type = opts.inputType || "text";
    input.inputMode = opts.inputMode || "";
    input.placeholder = opts.placeholder || "";
    input.value = opts.value ?? "";
    input.autocomplete = "off";
  }
  const chips = $("#app-dialog-chips");
  const options = Array.isArray(opts.options) ? opts.options : [];
  chips.innerHTML = "";
  chips.classList.toggle("hidden", !options.length);
  for (const opt of options) {
    const b = document.createElement("button");
    b.type = "button";
    b.textContent = opt.label;
    b.addEventListener("click", () => {
      input.value = opt.value;
      if (opts.chipSubmits !== false) finishDialog(input.value);
    });
    chips.appendChild(b);
  }
  dialog.classList.remove("hidden");
  const promise = new Promise((resolve) => {
    activeDialog = { resolve, kind: isPrompt ? "prompt" : "confirm", returnFocus: document.activeElement };
  });
  requestAnimationFrame(() => {
    if (isPrompt) { input.focus(); input.select(); }
    else $("#app-dialog-confirm").focus();
  });
  return promise;
}
function confirmDialog(opts = {}) { return openAppDialog({ ...opts, kind: "confirm" }); }
function promptDialog(opts = {}) { return openAppDialog({ ...opts, kind: "prompt" }); }

/* Toasts for new monitor alerts while the dashboard stays open.
   Baseline is set on the first poll so history is not replayed. */
let lastAlertId = null, alertPollBusy = false;
async function pollAlertToasts() {
  if (alertPollBusy) return;
  alertPollBusy = true;
  try {
    const rows = await api("/api/alerts?limit=5").catch(() => null);
    if (!rows || !rows.length) return;
    const newest = rows[0].id;
    if (lastAlertId === null) { lastAlertId = newest; return; }
    const fresh = rows.filter((a) => a.id > lastAlertId).sort((a, b) => a.id - b.id);
    lastAlertId = newest;
    for (const a of fresh) {
      const type = a.kind === "bandwidth" ? "error" : (a.kind === "new_device" || a.kind === "forbidden") ? "warning" : "info";
      toast(`${a.detail}${a.ip ? " — " + a.ip : ""}`, type, {
        title: `Alert · ${a.kind}`,
        actionLabel: a.ip ? "Lihat device" : "",
        onAction: a.ip ? () => lockTarget(a.ip) : null,
      });
    }
  } finally { alertPollBusy = false; }
}

/* ---------------- login ---------------- */
const loginForm = $("#login-form"), u = $("#u"), p = $("#p"), p2 = $("#p2"), loginBtn = $("#login-btn");
let setupMode = false;
const toggleBtn = () => (loginBtn.disabled = !(u.value.trim() && p.value && (!setupMode || p2.value)));
[u, p, p2].forEach((el) => el.addEventListener("input", toggleBtn));

loginForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  if (setupMode && p.value !== p2.value) return typePrompt($("#login-prompt"), "Passphrases do not match", "err");
  if (setupMode && p.value.length < 6) return typePrompt($("#login-prompt"), "Passphrase must be at least 6 characters", "err");
  loginBtn.disabled = true;
  typePrompt($("#login-prompt"), setupMode ? "Registering operator…" : "Verifying credentials…");
  try {
    await api(setupMode ? "/api/setup" : "/api/login", { method: "POST", body: JSON.stringify({ username: u.value.trim(), password: p.value }) });
    if (setupMode) showLogin(false);
    typePrompt($("#login-prompt"), "ACCESS GRANTED. Establishing secure link…");
    p.value = ""; p2.value = "";
    setTimeout(showApp, 500);
  } catch (err) {
    typePrompt($("#login-prompt"), err.message, "err");
    loginForm.classList.remove("shake"); void loginForm.offsetWidth; loginForm.classList.add("shake");
    p.value = ""; p.focus(); toggleBtn();
  }
});

function showLogin(setup = false) {
  stopPolling();
  closeSettings();
  setupMode = setup;
  $("#setup-extra").classList.toggle("hidden", !setup);
  $("#login-btn-text").textContent = setup ? "INITIALIZE OPERATOR" : "AUTHENTICATE";
  u.placeholder = setup ? "Choose operator username" : "Enter operator username";
  p.placeholder = setup ? "Choose passphrase (min 6 chars)" : "Enter passphrase";
  if (setup) { u.value ||= "admin"; typePrompt($("#login-prompt"), "No operator registered. Create credentials to initialize this terminal"); }
  toggleBtn();
  $("#app").classList.add("hidden");
  $("#login").classList.remove("hidden");
  (setup && u.value ? p : u).focus();
}

/* ---------------- app state ---------------- */
const ASSET_SORTS = ["ip-asc", "ip-desc", "bandwidth", "name", "last-seen"];
const savedSort = (() => { try { return localStorage.getItem("netwatch-asset-sort"); } catch { return null; } })();
const state = { target: null, devices: [], detail: null, lastEvent: 0, tab: "sites", timers: [], sort: ASSET_SORTS.includes(savedSort) ? savedSort : "ip-asc",
  chartRange: "live", chartData: null, chartLabel: "-120s", historyFetchedAt: 0, historyIp: null, blocked: [], ispActive: [],
  ispList: [], speed: null, speedLatest: {}, speedPrevState: "" };

function showApp() {
  $("#login").classList.add("hidden");
  $("#app").classList.remove("hidden");
  state.lastEvent = 0; $("#feed").innerHTML = "";
  const fromHash = decodeURIComponent(location.hash.slice(1));
  if (IPV4.test(fromHash)) lockTarget(fromHash);
  startPolling();
}

function startPolling() {
  stopPolling();
  const tick = () => { refreshStatus(); refreshDevices(); refreshDetail(); refreshFeed(); };
  tick();
  state.timers.push(setInterval(tick, 2000));
  const clockEl = $("#clock");
  const drawClock = () => { clockEl.textContent = new Date().toLocaleString("id-ID", { day: "numeric", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false }); };
  drawClock();
  state.timers.push(setInterval(drawClock, 1000));
  refreshTopTalkers();
  state.timers.push(setInterval(refreshTopTalkers, 60000));
  pollAlertToasts();
  state.timers.push(setInterval(pollAlertToasts, 30000));
  refreshIsp(); refreshIspLog(); refreshSpeedtest();
  state.timers.push(setInterval(() => { refreshIsp(); refreshIspLog(); }, 60000));
  let stTick = 0;
  state.timers.push(setInterval(() => {
    stTick++;
    const running = state.speed && state.speed.state === "running";
    if (running || stTick % 5 === 0) refreshSpeedtest();
  }, 1000));
}
function stopPolling() { state.timers.forEach(clearInterval); state.timers = []; }

$("#logout").addEventListener("click", async () => { await api("/api/logout", { method: "POST" }).catch(() => {}); showLogin(); });

/* ---------------- status ---------------- */
async function refreshStatus() {
  const s = await api("/api/status").catch(() => null); if (!s) return;
  const b = $("#mode-badge");
  b.textContent = s.mode; b.classList.toggle("live", s.mode.startsWith("LIVE") || s.mode.startsWith("TZSP"));
  b.title = s.hint || "";
  $("#engine-alert").classList.toggle("hidden", !s.error);
  $("#pw-alert").classList.toggle("hidden", !s.default_password);
  if (s.error) $("#engine-alert-text").textContent = s.error;
  const up = Math.floor(s.uptime), h = Math.floor(up / 3600), m = Math.floor((up % 3600) / 60);
  const activeIsps = (state.ispActive || []).join("+");
  $("#sysline").textContent = `v${s.version} · SUBNET ${s.subnets.join(", ")} · IFACE ${s.iface} · ${s.devices} ASSETS · ${s.packets.toLocaleString()} PKTS · UPTIME ${h}h${String(m).padStart(2, "0")}m` + (activeIsps ? ` · ISP AKTIF: ${activeIsps}` : "") + ` · ASSYAREF.DEV` + (s.hint ? " · ⚠ CHECK SETTINGS (visibility hint)" : "");
}

/* ---------------- dual ISP monitor ---------------- */
function ispHealth(i) {
  if (i.health) return i.health;
  if (!i.running || i.disabled) return "down";
  return i.default_active ? "active" : "standby";
}
function ispLabel(i) {
  if (i.health_label) return i.health_label;
  return { active: "JALUR AKTIF", standby: "STANDBY", down: "DOWN", degraded: "TERDEGRADASI" }[ispHealth(i)] || "UNKNOWN";
}
function latencyClass(ping) {
  const avg = ping && ping.avg_ms;
  if (avg == null) return "lat-bad";
  if (avg < 10) return "lat-good";
  if (avg < 50) return "lat-warn";
  return "lat-bad";
}
function renderIspIndicators(isps, ok) {
  const el = $("#isp-indicators"); if (!el) return;
  if (!ok || !isps || !isps.length) {
    el.innerHTML = '<span class="isp-pill isp-unknown" title="Monitoring ISP belum aktif"><span class="isp-pill-dot"></span>ISP ?</span>';
    return;
  }
  el.innerHTML = isps.map((i) => {
    const h = ispHealth(i);
    const lat = i.ping && i.ping.avg_ms;
    const tip = `${i.name}: ${ispLabel(i)}${lat != null ? ` · ${lat} ms` : ""}`;
    return `<span class="isp-pill isp-${h}" title="${esc(tip)}"><span class="isp-pill-dot"></span>${esc(i.name)} · ${esc(ispLabel(i))}</span>`;
  }).join("");
}
function sparkSvg(values, color) {
  const vals = (values || []).filter((v) => v != null);
  const w = 120, h = 36;
  if (vals.length < 2) return `<svg class="spark" viewBox="0 0 ${w} ${h}" preserveAspectRatio="none" aria-hidden="true"><line x1="0" y1="${h - 2}" x2="${w}" y2="${h - 2}" stroke="${color}" stroke-width="1.5" opacity=".5"/></svg>`;
  const max = Math.max(...vals, 1);
  const pts = vals.map((v, idx) => [(idx / (vals.length - 1)) * w, h - 2 - (v / max) * (h - 6)]);
  const line = pts.map((p) => `${p[0].toFixed(1)},${p[1].toFixed(1)}`).join(" ");
  return `<svg class="spark" viewBox="0 0 ${w} ${h}" preserveAspectRatio="none" aria-hidden="true"><polygon points="0,${h} ${line} ${w},${h}" fill="${color}" opacity="0.22"/><polyline points="${line}" fill="none" stroke="${color}" stroke-width="1.8"/></svg>`;
}
function dualSparkSvg(rxVals, txVals) {
  const clean = (vals) => (vals || []).filter((v) => v != null);
  const rx = clean(rxVals), tx = clean(txVals);
  const w = 160, h = 34;
  const all = [...rx, ...tx];
  if (all.length < 2) return `<svg class="spark spark-dual" viewBox="0 0 ${w} ${h}" preserveAspectRatio="none" aria-hidden="true"><line x1="0" y1="${h - 2}" x2="${w}" y2="${h - 2}" stroke="#38BDF8" stroke-width="1.5" opacity=".5"/></svg>`;
  const max = Math.max(...all, 1);
  const series = (vals, color, fill) => {
    if (vals.length < 2) return "";
    const pts = vals.map((v, idx) => [(idx / (vals.length - 1)) * w, h - 2 - (v / max) * (h - 6)]);
    const line = pts.map((p) => `${p[0].toFixed(1)},${p[1].toFixed(1)}`).join(" ");
    return `${fill ? `<polygon points="0,${h} ${line} ${w},${h}" fill="${color}" opacity="0.16"/>` : ""}<polyline points="${line}" fill="none" stroke="${color}" stroke-width="1.6"/>`;
  };
  return `<svg class="spark spark-dual" viewBox="0 0 ${w} ${h}" preserveAspectRatio="none" aria-hidden="true">${series(rx, "#38BDF8", true)}${series(tx, "#C084FC", false)}</svg>`;
}
function fmtBps(bps) { return bps == null ? "—" : fmtRate(bps / 8); }
function formatUptime(raw) {
  if (!raw) return "—";
  const parts = [];
  const take = (re, suffix) => { const mm = [...String(raw).matchAll(re)]; if (mm.length) parts.push(mm[0][1] + suffix); };
  take(/(\d+)d/g, "d"); take(/(\d+)h/g, "h"); take(/(\d+)m/g, "m"); take(/(\d+)s/g, "s");
  return parts.length ? parts.join(" ") : String(raw);
}
function ispCard(i, totalTraffic = 0) {
  const health = ispHealth(i);
  const kind = i.kind || "wan";
  const isLan = kind === "lan";
  const badge = { active: "⌃ Aktif", degraded: "⚠ Terdegradasi", standby: "Standby", down: "✕ Down" }[health] || esc(ispLabel(i));
  const ping = i.ping || {};
  const lat = ping.avg_ms != null ? `${ping.avg_ms} ms` : (ping.error ? "ping gagal" : "—");
  const lossCls = ping.loss_pct != null && ping.loss_pct >= 20 ? "lat-bad" : (ping.loss_pct > 0 ? "lat-warn" : "lat-good");
  const loss = ping.loss_pct != null ? ` <small class="${lossCls}">(loss ${ping.loss_pct}%)</small>` : "";
  const hist = i.history || [];
  const totalBytes = (i.rx_bytes || 0) + (i.tx_bytes || 0);
  const share = totalTraffic > 0 ? Math.round((totalBytes / totalTraffic) * 100) : 0;
  const route = i.routing_table || (isLan ? "LAN" : "main");
  const routeLabel = route === "main" ? "Main" : route;
  const connLabel = health === "down" ? "Disconnected" : health === "standby" ? "Standby" : "Connected";
  return `<div class="isp-card isp-${health}">
    <div class="isp-head">
      <span class="isp-avatar ${isLan ? "avatar-lan" : "avatar-wan"}">${isLan ? '<span class="isp-avatar-dot"></span>' : "🌐"}</span>
      <div class="isp-head-text"><div class="isp-name">${esc(i.name)}</div>
      <div class="isp-sub">${esc(isLan ? "Interface Lokal (LAN)" : "Interface Internet (Publik)")}</div></div>
      <span class="isp-badge">${badge}</span>
    </div>
    <div class="isp-stats">
      <div class="isp-stat"><span class="isp-stat-label"><i class="ic-down"></i>Down</span><b>${fmtBps(i.rx_bps)}</b></div>
      <div class="isp-stat"><span class="isp-stat-label"><i class="ic-up"></i>Up</span><b>${fmtBps(i.tx_bps)}</b></div>
      <div class="isp-stat"><span class="isp-stat-label"><i class="ic-total"></i>Total</span><b>${fmtBytes(totalBytes)}</b></div>
    </div>
    ${dualSparkSvg(hist.map((p) => p.rx_bps), hist.map((p) => p.tx_bps))}
    <dl class="isp-meta">
      <div><dt>IP Address</dt><dd>${esc((i.addresses || [])[0] || "—")}</dd></div>
      <div><dt>Routing Table</dt><dd><span class="isp-route-badge${isLan ? " route-lan" : ""}">${esc(routeLabel)}</span></dd></div>
      <div><dt>Gateway</dt><dd>${esc(i.gateway || "—")}</dd></div>
      <div><dt>Uptime</dt><dd>${esc(formatUptime(i.uptime))}</dd></div>
      ${isLan ? "" : `<div><dt>Latency</dt><dd><span class="${latencyClass(ping)}">${esc(lat)}</span>${loss}</dd></div>`}
    </dl>
    <div class="isp-util-row"><div class="isp-util"><span class="isp-util-fill" style="width:${share}%"></span></div><span class="isp-conn isp-conn-${health}"><span class="isp-conn-dot"></span>${connLabel}</span></div>
    ${isLan ? "" : `<div class="isp-testline" data-st-line="${esc(i.name)}">${stLineHtml(i.name)}</div>`}
  </div>`;
}
async function refreshIsp(force = false) {
  const el = $("#isp-body"); if (!el) return;
  try {
    const r = await api("/api/isp" + (force ? "?force=1" : ""));
    if (!r.ok) {
      state.ispActive = [];
      renderIspIndicators([], false);
      el.innerHTML = `<p class="muted">Monitoring ISP belum aktif — ${esc(r.error || "router belum dikonfigurasi")}. Capture TZSP tetap berjalan seperti biasa.</p>`;
      return;
    }
    state.ispActive = (r.isps || []).filter((i) => i.default_active).map((i) => i.name);
    state.ispList = r.isps || [];
    renderIspIndicators(r.isps, true);
    const totalTraffic = (r.isps || []).reduce((s, i) => s + (i.rx_bytes || 0) + (i.tx_bytes || 0), 0);
    const cards = r.isps.length
      ? `<div class="isp-grid">${r.isps.map((i) => ispCard(i, totalTraffic)).join("")}</div>`
      : '<p class="muted">Tidak ada interface WAN/ISP terdeteksi di router.</p>';
    const notes = (r.errors && r.errors.length)
      ? `<p class="muted" style="margin-top:8px">Catatan router: ${esc(r.errors.join(" · "))}</p>` : "";
    el.innerHTML = cards + notes;
    renderSpeedtest();
  } catch (e) {
    state.ispActive = [];
    renderIspIndicators([], false);
    el.innerHTML = `<p class="muted">Gagal memuat status ISP: ${esc(e.message)}</p>`;
  }
}
function fmtDurSec(sec) {
  sec = Math.max(0, Math.round(sec || 0));
  const d = Math.floor(sec / 86400), h = Math.floor((sec % 86400) / 3600), m = Math.floor((sec % 3600) / 60);
  const parts = [];
  if (d) parts.push(`${d}d`);
  if (h) parts.push(`${h}j`);
  if (m) parts.push(`${m}m`);
  if (!parts.length) parts.push(`${sec}s`);
  return parts.join(" ");
}
async function refreshIspLog() {
  const el = $("#isp-log"); if (!el) return;
  try {
    const r = await api("/api/isp/events?days=7&limit=30");
    const s = r.summary || {};
    const downSec = Object.values(s.interfaces || {}).reduce((a, x) => a + (x.downtime_seconds || 0), 0);
    const sumEl = $("#isp-log-summary");
    if (sumEl) sumEl.textContent = `7 hari: down ${fmtDurSec(downSec)} · failover ${s.failovers || 0}×`;
    const clsOf = (kind) => kind === "isp_down" || kind === "router_unreachable" ? "down"
      : kind === "isp_degraded" ? "degraded"
      : kind === "isp_up" || kind === "isp_recovered" || kind === "router_recovered" ? "up" : "failover";
    el.innerHTML = (r.events || []).map((ev) => `
      <li class="isp-log-item log-${clsOf(ev.kind)}"><span class="isp-log-dot"></span>
        <div class="isp-log-body"><div class="isp-log-title">${esc((ev.kind || "").replaceAll("_", " ").toUpperCase())}${ev.interface ? ` <span>${esc(ev.interface)}</span>` : ""}</div>
        <div class="isp-log-detail">${esc(ev.detail || ev.cause || "")}</div></div>
        <time>${fmtTs(ev.ts)}</time></li>`).join("") || '<li class="muted">Belum ada event ISP tercatat.</li>';
  } catch (e) {
    el.innerHTML = `<li class="muted">Log ISP tidak tersedia: ${esc(e.message)}</li>`;
  }
}
/* ---------------- speed test (per ISP) ---------------- */
function fmtMs(v) {
  if (v == null) return "—";
  return v >= 100 ? String(Math.round(v)) : v >= 10 ? v.toFixed(1).replace(/\.0$/, "") : v.toFixed(2).replace(/\.?0+$/, "");
}
function fmtSpeedVal(bps) {
  if (bps == null) return ["—", ""];
  if (bps >= 1e6) return [(bps / 1e6).toFixed(1), "Mbps"];
  if (bps >= 1e3) return [(bps / 1e3).toFixed(1).replace(/\.0$/, ""), "Kbps"];
  return [String(Math.round(bps)), "bps"];
}
function fmtSpeedPair(dl, ul) {
  if (dl == null && ul == null) return "—";
  if (Math.max(dl || 0, ul || 0) >= 1e6)
    return `${dl == null ? "—" : (dl / 1e6).toFixed(1)} / ${ul == null ? "—" : (ul / 1e6).toFixed(1)} Mbps`;
  return `${fmtBps(dl)} / ${fmtBps(ul)}`;
}
function stLineHtml(name) {
  const t = (state.speedLatest || {})[name];
  const test = t
    ? `<span class="st-line-ok">⚡ Speedtest terakhir: ↓${fmtBps(t.download_bps)} ↑${fmtBps(t.upload_bps)}${t.ping_ms != null ? ` · ${fmtMs(t.ping_ms)} ms` : ""}</span> <span class="muted">(${fmtDate(t.ts)})</span>`
    : `<span class="muted">Belum ada speedtest</span>`;
  const running = state.speed && state.speed.state === "running";
  return `${test} <button type="button" class="ghost isp-test-btn" data-st-test="${esc(name)}" title="Ukur kecepatan ${esc(name)} sekarang" ${running ? "disabled" : ""}>⚡ Test ISP ini</button>`;
}
function updateCardSpeedLines() {
  document.querySelectorAll("[data-st-line]").forEach((el) => { el.innerHTML = stLineHtml(el.dataset.stLine); });
}
function speedWans() {
  const fromIsp = (state.ispList || []).filter((i) => i.kind !== "lan");
  if (fromIsp.length) return fromIsp;
  return ((state.speed && state.speed.isps) || []).map((i) => ({ ...i, kind: "wan", addresses: [], rx_bps: null, tx_bps: null }));
}
const ST_PHASE_LABEL = { settle: "Menunggu jalur stabil…", ping: "Mengukur ping…", download: "Menguji download…", upload: "Menguji upload…", done: "Selesai" };
function renderSpeedtest() {
  const el = $("#speedtest-panel"); if (!el) return;
  const S = state.speed || {};
  const L = state.speedLatest || {};
  const running = S.state === "running";
  const wans = speedWans();
  const active = wans.find((i) => i.default_active) || wans.find((i) => i.name === S.active_interface) || null;
  const activeName = (running && S.interface) || (active && active.name) || S.active_interface || "";
  let disp = null;
  if (!running) disp = (activeName && L[activeName]) || S.result || Object.values(L).sort((a, b) => b.ts - a.ts)[0] || null;
  const dl = running ? S.download_bps : (disp && disp.download_bps);
  const ul = running ? S.upload_bps : (disp && disp.upload_bps);
  const ping = running ? S.ping_ms : (disp && disp.ping_ms);
  const jitter = running ? S.jitter_ms : (disp && disp.jitter_ms);
  const cap = Math.max(100e6, dl || 0, ul || 0);
  const barPct = (v) => (v == null ? 0 : Math.min(100, (v / cap) * 100));
  const [dlVal, dlUnit] = fmtSpeedVal(dl);
  const [ulVal, ulUnit] = fmtSpeedVal(ul);
  const phaseLabel = running ? (ST_PHASE_LABEL[S.phase] || "Menguji…") : "";
  const dotColors = ["#38BDF8", "#C084FC", "#00D68F", "#F0B323"];
  const rows = wans.map((i, idx) => {
    const h = ispHealth(i);
    const badge = { active: "Aktif", degraded: "Terdegradasi", standby: "Standby", down: "Down" }[h] || h;
    const addr = ((i.addresses || [])[0] || i.gateway || "").split("/")[0];
    const suffix = (i.name.match(/-(.+)$/) || [])[1] || i.name;
    const t = L[i.name];
    const speedTxt = t ? fmtSpeedPair(t.download_bps, t.upload_bps) : fmtSpeedPair(i.rx_bps, i.tx_bps);
    const speedTitle = t ? `Hasil speedtest ${fmtDate(t.ts)}` : "Live saat ini — belum ada speedtest";
    return `<div class="st-row">
      <span class="st-row-dot" style="background:${dotColors[idx % dotColors.length]}"></span>
      <span class="st-row-name" title="${esc(i.name)}">ISP ${idx + 1} - ${esc(addr || i.name)} (${esc(suffix)})</span>
      <span class="isp-badge st-row-badge isp-${h}">${badge}</span>
      <span class="st-row-speed${t ? "" : " muted"}" title="${esc(speedTitle)}">${esc(speedTxt)}</span>
      <button type="button" class="ghost st-mini-btn" data-st-test="${esc(i.name)}" title="Ukur kecepatan ${esc(i.name)}" ${running ? "disabled" : ""}>⚡ Test</button>
    </div>`;
  }).join("");
  const activeHealth = active ? ispHealth(active) : null;
  const connLine = !wans.length
    ? `<span class="muted">Router belum dikonfigurasi — speedtest tetap bisa dijalankan dari host ini.</span>`
    : activeHealth === "active" ? `<span class="st-ok">✓ Koneksi Internet: Normal</span>`
    : activeHealth === "degraded" ? `<span class="st-warn">⚠ Koneksi Internet: Terdegradasi</span>`
    : activeHealth === "down" ? `<span class="st-bad">✕ Koneksi Internet: DOWN</span>`
    : `<span class="muted">Koneksi Internet: —</span>`;
  const errLine = S.state === "error" && S.error ? `<p class="st-error">${esc(S.error)}</p>`
    : S.state === "cancelled" ? `<p class="muted st-note">Tes dibatalkan.</p>` : "";
  el.innerHTML = `
  <div class="st-main">
    <div class="st-left">
      <span class="st-icon"><svg viewBox="0 0 24 24" width="30" height="30" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 21a9 9 0 1 1 9-9"/><path d="M12 12l4.5-4.5"/><circle cx="12" cy="12" r="1.6" fill="currentColor"/></svg></span>
      <div class="st-left-txt">
        <div class="st-title">Speed Test</div>
        <div class="muted">Kecepatan Internet Saat Ini</div>
        ${activeName ? `<div class="st-active">ISP Aktif: <b>${esc(activeName)}</b>${active && active.gateway ? ` <span class="muted">(${esc(active.gateway)})</span>` : ""}</div>` : ""}
      </div>
      ${running
        ? `<div class="st-btns"><button type="button" id="st-cancel" class="ghost st-cancel-btn">✕ Batal</button></div>`
        : `<button type="button" id="st-run" class="st-run-btn">▶ Mulai Test</button>`}
    </div>
    <div class="st-results">
      <div class="st-metric">
        <span class="st-metric-label"><i class="st-arrow down">↓</i>Download</span>
        <div class="st-value">${dlVal} <small>${dlUnit}</small></div>
        <div class="st-bar"><i class="bar-down" style="width:${barPct(dl)}%"></i></div>
      </div>
      <div class="st-metric">
        <span class="st-metric-label"><i class="st-arrow up">↑</i>Upload</span>
        <div class="st-value">${ulVal} <small>${ulUnit}</small></div>
        <div class="st-bar"><i class="bar-up" style="width:${barPct(ul)}%"></i></div>
      </div>
      <div class="st-pingjitter">
        <div><span class="muted">◷ Ping</span><b>${ping != null ? `${fmtMs(ping)} ms` : "—"}</b></div>
        <div><span class="muted">〰 Jitter</span><b>${jitter != null ? `${fmtMs(jitter)} ms` : "—"}</b></div>
      </div>
      <div class="st-last muted">${running ? esc(phaseLabel) + (S.elapsed_s != null ? ` · ${S.elapsed_s}s` : "")
        : disp ? `Terakhir: ${fmtDate(disp.ts)}${disp.interface ? ` · ${esc(disp.interface)}` : ""}` : "Belum pernah dites"}</div>
      ${errLine}
    </div>
  </div>
  <aside class="st-summary">
    <div class="st-summary-title">▮▮ Ringkasan ISP</div>
    ${rows || '<p class="muted">Tidak ada ISP terdeteksi.</p>'}
    <div class="st-conn">${connLine}</div>
    <p class="muted st-summary-note">Speedtest mengukur ISP aktif dari host ini; ISP standby terukur otomatis saat failover.</p>
  </aside>`;
}
async function refreshSpeedtest() {
  const S = await api("/api/speedtest").catch(() => null); if (!S) return;
  const prev = state.speedPrevState;
  state.speed = S; state.speedLatest = S.latest || {};
  state.speedPrevState = S.state || "";
  if (prev === "running" && S.state === "done" && S.result) {
    toastSuccess(`↓ ${fmtBps(S.result.download_bps)} · ↑ ${fmtBps(S.result.upload_bps)}${S.result.ping_ms != null ? ` · ping ${fmtMs(S.result.ping_ms)} ms` : ""}`,
      `Speedtest ${S.result.interface || ""} selesai`);
  } else if (prev === "running" && S.state === "error" && S.error) {
    toastError(S.error);
  }
  renderSpeedtest();
  updateCardSpeedLines();
}
async function startSpeedtest(iface) {
  try {
    await api("/api/speedtest", { method: "POST", body: JSON.stringify(iface ? { interface: iface } : {}) });
    refreshSpeedtest();
  } catch (e) {
    if (e.status === 409) toast(e.message, "info", { title: "Speedtest" });
    else toastError(e.message);
  }
}
$("#speedtest-panel").addEventListener("click", async (e) => {
  if (e.target.closest("#st-run")) {
    const active = (state.ispList || []).find((i) => i.default_active);
    startSpeedtest(active ? active.name : "");
  } else if (e.target.closest("#st-cancel")) {
    await api("/api/speedtest", { method: "POST", body: JSON.stringify({ cancel: true }) }).catch(() => {});
    refreshSpeedtest();
  } else {
    const b = e.target.closest("[data-st-test]");
    if (b) startSpeedtest(b.dataset.stTest);
  }
});
$("#isp-body").addEventListener("click", (e) => {
  const b = e.target.closest("[data-st-test]");
  if (b) startSpeedtest(b.dataset.stTest);
});
$("#isp-refresh").addEventListener("click", () => { refreshIsp(true); refreshIspLog(); });

/* ---------------- device list ---------------- */
async function refreshDevices() {
  state.devices = await api("/api/devices").catch(() => state.devices);
  renderDevices();
}
function displayName(d) { return d.label || d.hostname || d.device_model || d.device_type || d.vendor || d.mac || "unknown host"; }
function compareIp(a, b) { return String(a).localeCompare(String(b), undefined, { numeric: true }); }
function sortDevices(list) {
  const byIp = (a, b) => compareIp(a.ip, b.ip);
  const arr = [...list];
  switch (state.sort) {
    case "ip-desc": arr.sort((a, b) => byIp(b, a)); break;
    case "bandwidth": arr.sort((a, b) => ((b.rate_down || 0) + (b.rate_up || 0)) - ((a.rate_down || 0) + (a.rate_up || 0)) || byIp(a, b)); break;
    case "name": arr.sort((a, b) => displayName(a).localeCompare(displayName(b), undefined, { sensitivity: "base" }) || byIp(a, b)); break;
    case "last-seen": arr.sort((a, b) => (b.last_seen || 0) - (a.last_seen || 0) || byIp(a, b)); break;
    case "ip-asc": default: arr.sort(byIp); break;
  }
  return arr;
}
function renderDevices() {
  const f = $("#asset-filter").value.trim().toLowerCase();
  const hay = (d) => [d.ip, d.label, d.hostname, d.vendor, d.os_guess, d.device_type, d.device_model, (d.services || []).join(" "), d.user_agent].join(" ").toLowerCase();
  const list = state.devices.filter((d) => !f || hay(d).includes(f));
  $("#asset-count").textContent = state.devices.length;
  $("#asset-list").innerHTML = sortDevices(list).map((d) => `
    <li data-ip="${esc(d.ip)}" class="${d.ip === state.target ? "sel" : ""}">
      <span class="dot ${d.online ? "on" : ""}"></span>
      <span class="ip">${esc(d.ip)}</span>
      <span class="rate">↓${fmtRate(d.rate_down)}</span>
      <span></span><span class="host"><span class="dev-name${d.label ? " labeled" : ""}">${esc(displayName(d))}</span> <button class="rename-btn" data-rename="${esc(d.ip)}" title="Beri nama / ganti nama IP ${esc(d.ip)}">✎ nama</button></span>
    </li>`).join("") || '<li class="muted" style="display:block">No devices observed yet…</li>';
}
$("#asset-filter").addEventListener("input", renderDevices);
const assetSortSel = $("#asset-sort");
if (assetSortSel) {
  assetSortSel.value = state.sort;
  assetSortSel.addEventListener("change", (e) => {
    state.sort = ASSET_SORTS.includes(e.target.value) ? e.target.value : "ip-asc";
    try { localStorage.setItem("netwatch-asset-sort", state.sort); } catch { /* private mode */ }
    renderDevices();
  });
}
$("#asset-list").addEventListener("click", (e) => {
  const rb = e.target.closest("[data-rename]");
  if (rb) { renameIp(rb.dataset.rename); return; }
  const li = e.target.closest("li[data-ip]"); if (li) { $("#target").value = li.dataset.ip; lockTarget(li.dataset.ip); }
});

/* ---------------- target ---------------- */
$("#target-form").addEventListener("submit", (e) => {
  e.preventDefault();
  const ip = $("#target").value.trim();
  if (!IPV4.test(ip)) return typePrompt($("#cmd-prompt"), `INVALID TARGET "${ip}" — expected IPv4 address`, "err");
  lockTarget(ip);
});

function lockTarget(ip) {
  state.target = ip; state.detail = null; state.lastEvent = 0;
  state.chartData = null; state.historyFetchedAt = 0; state.historyIp = null;
  refreshBlocked();
  $("#target").value = ip; history.replaceState(null, "", "#" + ip);
  $("#feed").innerHTML = ""; $("#feed-scope").textContent = ip;
  typePrompt($("#cmd-prompt"), `Locking on ${ip}… acquiring traffic signature`);
  renderDevices(); refreshDetail(true); refreshFeed();
}

async function refreshDetail(first = false) {
  if (!state.target) return;
  try {
    const d = await api("/api/device?ip=" + encodeURIComponent(state.target));
    if (first || !state.detail) { const nm = d.label || d.hostname; typePrompt($("#cmd-prompt"), `TARGET LOCKED: ${d.ip}${nm ? " (" + nm + ")" : ""} — live monitoring active`); }
    state.detail = d; renderDetail();
  } catch (err) {
    if (err.status === 404) {
      if (first) typePrompt($("#cmd-prompt"), `${state.target}: no traffic observed yet — standing by, will lock when it appears`, "err");
      $("#empty").classList.remove("hidden"); $("#dossier").classList.add("hidden");
      $("#empty .big").textContent = "TARGET NOT YET OBSERVED";
    }
  }
}

function renderDetail() {
  const d = state.detail;
  $("#empty").classList.add("hidden"); $("#dossier").classList.remove("hidden");
  $("#d-ip").textContent = d.ip;
  // action bar
  let bar = $("#d-actions"); if (!bar) { bar = document.createElement("div"); bar.id="d-actions"; bar.style.marginTop="8px"; $("#dossier").appendChild(bar); }
  const isBlockedNow = (state.blocked || []).some((b) => (b.address || "").split("/")[0] === d.ip);
  bar.innerHTML = `<button onclick="renameTarget()">${d.label ? "✎ " + esc(d.label) + " (rename)" : "✎ Name this IP"}</button> <button onclick="blockTarget()"${isBlockedNow ? " disabled" : ""}>Block</button> <button onclick="unblockTarget()"${isBlockedNow ? "" : " disabled"}>Unblock</button>`;
  $("#d-host").textContent = d.label ? (d.hostname && d.hostname !== d.label ? `${d.label} (${d.hostname})` : d.label) : (d.hostname || "hostname unresolved");
  $("#d-mac").textContent = d.mac || "—";
  $("#d-first").textContent = fmtDate(d.first_seen);
  $("#d-last").textContent = fmtDate(d.last_seen);
  $("#d-status").innerHTML = d.online ? '<span class="st-on">● ONLINE</span>' : '<span class="st-off">○ IDLE</span>';
  $("#d-vendor").textContent = d.vendor || "—";
  $("#d-os").textContent = d.os_guess ? `${d.os_guess}${d.os_confidence ? ` (${d.os_confidence}%)` : ""}` : "—";
  $("#d-model").textContent = d.device_model || d.device_type || "—";
  const wifi = d.wifi;
  $("#d-wifi").textContent = wifi ? [wifi.signal_strength, wifi.band,
    wifi.rx_rate ? `RX ${wifi.rx_rate}` : null, wifi.tx_rate ? `TX ${wifi.tx_rate}` : null,
    wifi.interface].filter(Boolean).join(" · ") || "terdeteksi" : "— (kabel/tidak terdeteksi)";
  const intel = [];
  if (d.services && d.services.length) intel.push("Layanan: " + d.services.join(", "));
  if (d.mdns_names && d.mdns_names.length) intel.push("mDNS: " + d.mdns_names.join(", "));
  if (d.ssdp_server) intel.push("SSDP: " + d.ssdp_server);
  if (d.user_agent) intel.push("UA: " + d.user_agent);
  if (d.dhcp_vendor_class) intel.push("DHCP: " + d.dhcp_vendor_class);
  if (d.tcp_fingerprint) intel.push("TCP: " + d.tcp_fingerprint);
  if (d.tls_fingerprint) intel.push(d.tls_fingerprint);
  if (d.sources && d.sources.length) intel.push("Sumber: " + d.sources.join(", "));
  const intelEl = $("#d-intel");
  intelEl.textContent = intel.join(" · ");
  intelEl.title = intel.join("\n");
  $("#t-down").textContent = fmtBytes(d.bytes_down);
  $("#t-up").textContent = fmtBytes(d.bytes_up);
  $("#t-rate").textContent = `${fmtRate(d.rate_down)} / ${fmtRate(d.rate_up)}`;
  $("#t-sites").textContent = d.sites.length;
  const blockedNow = state.blocked.find((b) => b.address === d.ip);
  if (blockedNow) {
    const tag = document.createElement("div");
    tag.className = "blocked-tag";
    tag.textContent = "⛔ BLOCKED" + (blockedNow.timeout ? ` · timeout ${blockedNow.timeout}` : "");
    bar.appendChild(tag);
  }
  if (state.chartRange === "live") {
    $("#chart-title").textContent = "BANDWIDTH · LAST 120s";
    drawChart(d.series, "-120s");
  } else {
    drawChart(state.chartData || [], state.chartRange === "24h" ? "-24h" : state.chartRange === "7d" ? "-7d" : "-30d");
    loadHistoryChart();
  }
  renderTables();
}

function renderTables() {
  const d = state.detail; if (!d) return;
  const q = $("#site-filter").value.trim().toLowerCase();
  const sites = d.sites.filter((s) => !q || s.domain.includes(q));
  $("#sites-body").innerHTML = sites.map((s) => `
    <tr><td class="dom" title="${esc(s.domain)}">${esc(s.domain)}${s.paths.length ? `<span class="path">${s.paths.map(esc).join("<br>")}</span>` : ""}</td>
    <td><span class="src src-${esc(s.source)}">${esc(s.source.toUpperCase())}</span></td>
    <td class="r">${s.hits}</td><td class="r">${s.bytes ? fmtBytes(s.bytes) : "—"}</td>
    <td>${fmtTime(s.first)}</td><td>${fmtTime(s.last)}</td></tr>`).join("") ||
    '<tr><td colspan="6" class="muted">No sites intercepted yet.</td></tr>';

  const conns = d.connections.filter((c) => !q || c.remote_ip.includes(q) || (c.domain || "").includes(q) || c.service.toLowerCase().includes(q));
  $("#conns-body").innerHTML = conns.map((c) => `
    <tr><td>${esc(c.remote_ip)}:${c.remote_port}</td><td class="dom">${esc(c.domain || "—")}</td><td>${esc(c.service)}</td>
    <td class="r">${fmtBytes(c.bytes_down)}</td><td class="r">${fmtBytes(c.bytes_up)}</td><td>${fmtTime(c.last)}</td></tr>`).join("") ||
    '<tr><td colspan="6" class="muted">No connections.</td></tr>';

  const max = Math.max(1, ...d.protocols.map((p) => p[1]));
  $("#protos-body").innerHTML = d.protocols.map(([name, b]) => `
    <div class="bar-row"><span>${esc(name)}</span><div class="bar"><i style="width:${(b / max) * 100}%"></i></div><span class="r">${fmtBytes(b)}</span></div>`).join("") ||
    '<p class="muted">No data.</p>';
}
$("#site-filter").addEventListener("input", renderTables);

document.querySelectorAll(".tabs button[data-tab]").forEach((b) => b.addEventListener("click", () => {
  document.querySelectorAll(".tabs button[data-tab]").forEach((x) => x.classList.toggle("active", x === b));
  ["sites", "conns", "protos"].forEach((t) => $("#tab-" + t).classList.toggle("hidden", t !== b.dataset.tab));
}));

$("#export").addEventListener("click", () => {
  const d = state.detail; if (!d) return;
  const rows = [["domain", "source", "hits", "bytes", "first_seen", "last_seen", "http_paths"],
    ...d.sites.map((s) => [s.domain, s.source, s.hits, s.bytes, new Date(s.first * 1000).toISOString(), new Date(s.last * 1000).toISOString(), s.paths.join(" ")])];
  const csv = rows.map((r) => r.map((v) => `"${String(v).replace(/"/g, '""')}"`).join(",")).join("\n");
  const a = Object.assign(document.createElement("a"), { href: URL.createObjectURL(new Blob([csv], { type: "text/csv" })), download: `netwatch_${d.ip}_${Date.now()}.csv` });
  a.click(); URL.revokeObjectURL(a.href);
});

/* ---------------- history chart (24h / 7d / 30d, hourly aggregates) ---------------- */
async function loadHistoryChart() {
  if (!state.target || state.chartRange === "live") return;
  const now = Date.now();
  if (state.historyIp === state.target && state.chartData && now - state.historyFetchedAt < 60000) return;
  const hours = { "24h": 24, "7d": 168, "30d": 720 }[state.chartRange];
  if (!hours) return;
  const ip = state.target;
  try {
    const r = await api(`/api/history/series?ip=${encodeURIComponent(ip)}&hours=${hours}`);
    if (state.target !== ip) return;
    state.chartData = r.points.map((p) => [p.ts, p.bytes_up, p.bytes_down]);
    state.historyIp = ip; state.historyFetchedAt = Date.now();
    const total = state.chartData.reduce((s, p) => s + p[1] + p[2], 0);
    $("#chart-title").textContent = `BANDWIDTH · PER JAM (${state.chartRange.toUpperCase()})` + (total ? "" : " — belum ada data historis, perekaman berjalan");
    drawChart(state.chartData, state.chartRange === "24h" ? "-24h" : state.chartRange === "7d" ? "-7d" : "-30d");
  } catch (e) { /* history API unavailable: keep last chart */ }
}
document.querySelectorAll("[data-range]").forEach((b) => b.addEventListener("click", () => {
  state.chartRange = b.dataset.range;
  document.querySelectorAll("[data-range]").forEach((x) => x.classList.toggle("active", x === b));
  state.chartData = null; state.historyFetchedAt = 0;
  if (state.chartRange === "live" && state.detail) { $("#chart-title").textContent = "BANDWIDTH · LAST 120s"; drawChart(state.detail.series, "-120s"); }
  else loadHistoryChart();
}));

/* ---------------- top talkers (7 days, from persistent history) ---------------- */
async function refreshTopTalkers() {
  const el = $("#top-talkers"); if (!el) return;
  try {
    const rows = await api("/api/history/top-talkers?days=7&limit=10");
    el.innerHTML = rows.map((r, i) => `
      <li data-ip="${esc(r.ip)}"><span class="tt-rank">${i + 1}</span><span class="tt-name">${esc(r.label || r.hostname || r.ip)}<small>${esc(r.ip)}</small></span><span class="tt-bytes">${fmtBytes(r.bytes_up + r.bytes_down)}</span></li>`).join("") ||
      '<li class="muted" style="display:block">Belum ada data historis…</li>';
  } catch (e) { /* keep previous list */ }
}
$("#top-talkers").addEventListener("click", (e) => {
  const li = e.target.closest("li[data-ip]"); if (li) { $("#target").value = li.dataset.ip; lockTarget(li.dataset.ip); }
});

/* ---------------- chart ---------------- */
function drawChart(series, leftLabel) {
  series = series || [];
  state.chartData = series;
  if (leftLabel) state.chartLabel = leftLabel;
  const c = $("#chart"), dpr = window.devicePixelRatio || 1;
  const w = c.clientWidth, h = c.clientHeight;
  if (!w) return;
  c.width = w * dpr; c.height = h * dpr;
  const g = c.getContext("2d"); g.scale(dpr, dpr);
  const css = getComputedStyle(document.documentElement);
  const padL = 70, padB = 18, pw = w - padL - 16, ph = h - padB - 8;
  const max = Math.max(1024, ...series.map((s) => Math.max(s[1], s[2])));
  g.font = "10px " + css.getPropertyValue("--mono"); g.fillStyle = css.getPropertyValue("--dim");
  g.strokeStyle = "rgba(31,122,92,.25)"; g.lineWidth = 1;
  for (let i = 0; i <= 4; i++) {
    const y = 8 + ph - (ph * i) / 4;
    g.beginPath(); g.moveTo(padL, y); g.lineTo(padL + pw, y); g.stroke();
    g.fillText(fmtRate((max * i) / 4), 4, y + 3);
  }
  g.fillText(state.chartLabel || "-120s", padL, h - 4); g.fillText("now", padL + pw - 20, h - 4);
  if (series.length < 2) return;
  const line = (idx, color, fill) => {
    g.beginPath();
    series.forEach((s, i) => { const x = padL + (pw * i) / (series.length - 1); const y = 8 + ph - (ph * s[idx]) / max; i ? g.lineTo(x, y) : g.moveTo(x, y); });
    g.strokeStyle = color; g.lineWidth = 1.6; g.stroke();
    if (fill) { g.lineTo(padL + pw, 8 + ph); g.lineTo(padL, 8 + ph); g.closePath(); g.fillStyle = fill; g.fill(); }
  };
  line(2, css.getPropertyValue("--accent"), "rgba(52,211,153,.12)");
  line(1, css.getPropertyValue("--up"), null);
}
window.addEventListener("resize", () => state.chartData && drawChart(state.chartData, state.chartLabel));

/* ---------------- feed ---------------- */
async function refreshFeed() {
  const qs = `since=${state.lastEvent}` + (state.target ? `&ip=${encodeURIComponent(state.target)}` : "");
  const evs = await api("/api/events?" + qs).catch(() => []);
  if (!evs.length) return;
  state.lastEvent = evs[evs.length - 1].id;
  const feed = $("#feed");
  const html = evs.reverse().map((e) => `<li class="fresh k-${esc(e.kind)}"><span class="ts">${fmtTime(e.ts)}</span> <span class="who">${esc(e.ip)}</span> ${esc(e.msg)}</li>`).join("");
  feed.insertAdjacentHTML("afterbegin", html);
  while (feed.children.length > 300) feed.lastElementChild.remove();
}

/* ---------------- settings ---------------- */
const settings = { mode: "live", subnets: [], ifaces: [] };

function closeSettings() { $("#settings").classList.add("hidden"); }
async function openSettings() {
  $("#settings").classList.remove("hidden");
  ["#capture-prompt", "#cred-prompt", "#purge-prompt"].forEach((id) => ($(id).textContent = ""));
  const c = await api("/api/config").catch(() => null);
  if (!c) return;
  settings.mode = c.active.mode || c.mode;
  settings.subnets = [...(c.subnets.length ? c.subnets : c.active.subnets || [])];
  settings.iface = c.active.iface ?? c.iface;
  $("#c-user").value = c.user; $("#c-cur").value = $("#c-new").value = $("#c-new2").value = "";
  renderMode(); renderChips();
  if (c.error) typePrompt($("#capture-prompt"), c.error, "err");
  else if (c.hint) typePrompt($("#capture-prompt"), c.hint, "err");
  loadIfaces();
  loadAlertSettings();
}
$("#open-settings").addEventListener("click", openSettings);
$("#alert-settings").addEventListener("click", openSettings);
$("#pw-alert-btn").addEventListener("click", async () => {
  await openSettings();
  $("#cred-form").scrollIntoView({ behavior: "smooth" }); $("#c-cur").focus();
});
$("#close-settings").addEventListener("click", closeSettings);
$("#settings").addEventListener("click", (e) => { if (e.target.id === "settings") closeSettings(); });
document.addEventListener("keydown", (e) => { if (e.key === "Escape") closeSettings(); });

function renderMode() {
  document.querySelectorAll("#mode-seg button").forEach((b) => b.classList.toggle("active", b.dataset.mode === settings.mode));
  $("#live-fields").classList.toggle("hidden", settings.mode !== "live");
  $("#tzsp-hint").classList.toggle("hidden", settings.mode !== "tzsp");
}
$("#mode-seg").addEventListener("click", (e) => {
  const b = e.target.closest("button[data-mode]"); if (!b) return;
  settings.mode = b.dataset.mode; renderMode();
});

async function loadIfaces() {
  const sel = $("#iface-select");
  sel.innerHTML = "<option>scanning…</option>";
  const r = await api("/api/interfaces").catch(() => ({ interfaces: [], error: "Interface scan failed" }));
  settings.ifaces = r.interfaces;
  const def = r.default;
  sel.innerHTML = `<option value="">AUTO (system default${def ? ": " + esc(def) : ""})</option>` +
    r.interfaces.map((i) => `<option value="${esc(i.name)}">${esc(i.name)}${i.ip ? " — " + esc(i.ip) : " — no IP"}${i.description && i.description !== i.name ? " · " + esc(i.description) : ""}</option>`).join("");
  if (settings.iface && !r.interfaces.some((i) => i.name === settings.iface))
    sel.insertAdjacentHTML("beforeend", `<option value="${esc(settings.iface)}">${esc(settings.iface)} (not found)</option>`);
  sel.value = settings.iface || "";
  $("#iface-hint").textContent = r.error || "Pick the adapter connected to the office network (the one with an office IP).";
}
$("#refresh-ifaces").addEventListener("click", loadIfaces);
$("#iface-select").addEventListener("change", (e) => { settings.iface = e.target.value; });

function renderChips() {
  $("#subnet-chips").innerHTML = settings.subnets.map((s, i) =>
    `<span class="chip">${esc(s)}<button type="button" data-i="${i}" title="Remove">✕</button></span>`).join("") ||
    '<span class="none">none — will auto-detect</span>';
}
$("#subnet-chips").addEventListener("click", (e) => {
  const b = e.target.closest("button[data-i]"); if (!b) return;
  settings.subnets.splice(+b.dataset.i, 1); renderChips();
});
const CIDR = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}\/(3[0-2]|[12]?\d)$/;
function addSubnet() {
  let v = $("#subnet-input").value.trim();
  if (IPV4.test(v)) v += "/24";
  if (!CIDR.test(v)) return typePrompt($("#capture-prompt"), `Invalid subnet "${v}" — use CIDR, e.g. 192.168.1.0/24`, "err");
  if (!settings.subnets.includes(v)) settings.subnets.push(v);
  $("#subnet-input").value = ""; renderChips(); $("#capture-prompt").textContent = "";
}
$("#add-subnet").addEventListener("click", addSubnet);
$("#subnet-input").addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); addSubnet(); } });
$("#detect-subnet").addEventListener("click", () => {
  const name = settings.iface || null;
  const cands = settings.ifaces.filter((i) => (name ? i.name === name : i.ip && i.subnets.length));
  const nets = [...new Set(cands.flatMap((i) => i.subnets))];
  if (!nets.length) return typePrompt($("#capture-prompt"), "Nothing detected — select an interface with an IP, or type the subnet", "err");
  settings.subnets = name ? nets : nets.slice(0, 1); renderChips();
  typePrompt($("#capture-prompt"), `Detected ${settings.subnets.join(", ")}`, "ok");
});

$("#capture-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  if ($("#subnet-input").value.trim()) addSubnet();
  const btn = $("#apply-capture"); btn.disabled = true;
  typePrompt($("#capture-prompt"), "Reconfiguring capture engine…");
  try {
    const r = await api("/api/config", { method: "POST", body: JSON.stringify({ mode: settings.mode, iface: settings.iface || "", subnets: settings.subnets }) });
    typePrompt($("#capture-prompt"), `ONLINE · ${r.active.mode.toUpperCase()} · ${r.active.subnets.join(", ")}`, "ok");
    toastSuccess(`Capture aktif: ${r.active.mode.toUpperCase()} · ${r.active.subnets.join(", ")}`, "Capture");
    state.lastEvent = 0; state.detail = null; $("#feed").innerHTML = "";
    refreshStatus(); refreshDevices(); refreshDetail(true);
  } catch (err) {
    typePrompt($("#capture-prompt"), err.message, "err");
    toastError(err.message, "Capture gagal");
    refreshStatus();
  } finally { btn.disabled = false; }
});

$("#cred-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  if ($("#c-new").value !== $("#c-new2").value) return typePrompt($("#cred-prompt"), "New passphrases do not match", "err");
  try {
    await api("/api/credentials", { method: "POST", body: JSON.stringify({ current: $("#c-cur").value, username: $("#c-user").value.trim(), password: $("#c-new").value }) });
    typePrompt($("#cred-prompt"), "Credentials updated. Re-authenticate…", "ok");
    toastSuccess("Passphrase diperbarui. Silakan login ulang.", "Keamanan");
    setTimeout(() => { u.value = $("#c-user").value.trim(); showLogin(false); }, 1200);
  } catch (err) { typePrompt($("#cred-prompt"), err.message, "err"); }
});

$("#purge").addEventListener("click", async () => {
  if (!await confirmDialog({ title: "Hapus semua data?", message: "Traffic live dan histori SQLite akan dihapus. Audit log block/unblock tetap disimpan. Tindakan ini tidak dapat dibatalkan.", confirmLabel: "Hapus semua", danger: true, icon: "⚠" })) return;
  await api("/api/purge", { method: "POST" }).catch(() => {});
  state.lastEvent = 0; state.detail = null; $("#feed").innerHTML = "";
  typePrompt($("#purge-prompt"), "All collected data purged", "ok");
  toastWarning("Data traffic live dan histori SQLite dihapus. Audit log block/unblock tetap disimpan.", "Purge selesai");
  refreshDevices(); refreshDetail(true);
});

/* ---------------- boot ---------------- */
api("/api/session").then((s) => {
  if (s.default_password) $("#login-foot").innerHTML = "Default credentials: <b>admin</b> / <b>admin123</b> — change them in SETTINGS after login.";
  s.authenticated ? showApp() : showLogin(s.setup_required);
}).catch(() => showLogin());

async function renameIp(ip, current) {
  const dev = state.devices.find((d) => d.ip === ip);
  const cur = current || (dev ? dev.label : "") || (state.detail && state.detail.ip === ip ? (state.detail.label || "") : "");
  const n = await promptDialog({ title: "Nama IP", message: `Beri nama untuk ${ip}. Kosongkan untuk menghapus nama.`, label: "Nama perangkat", value: cur || "", placeholder: "mis. Kasir-1", confirmLabel: "Simpan nama", icon: "✎" });
  if (n === null) return;
  try {
    await api("/api/label", { method: "POST", body: JSON.stringify({ ip, name: n.trim() }) });
  } catch (err) { toastError("Gagal menyimpan nama: " + err.message, "Nama IP"); return; }
  toastSuccess(n.trim() ? `IP ${ip} sekarang bernama "${n.trim()}"` : `Nama IP ${ip} dihapus`, "Nama IP");
  refreshDevices();
  if (state.target === ip) refreshDetail(true);
}
async function renameTarget() { renameIp(state.target, state.detail ? state.detail.label : ""); }
async function refreshBlocked() {
  try {
    const r = await api("/api/blocked");
    state.blocked = r.blocked || [];
  } catch (e) { state.blocked = []; }
  if (state.detail) renderDetail();
}
async function blockTarget() {
  const ip = state.target; if (!ip) return;
  if ((state.blocked || []).some((b) => (b.address || "").split("/")[0] === ip)) { toastWarning(`${ip} sudah terblokir`, "Block IP"); return; }
  if (!await confirmDialog({ title: "Block perangkat", message: `IP ${ip} akan diblokir di MikroTik dan tidak bisa internet.`, confirmLabel: "Lanjut", danger: true, icon: "⛔" })) return;
  const raw = await promptDialog({ title: "Durasi block", message: `Atur durasi block untuk ${ip}. Nilai 0 berarti permanen.`, label: "Durasi (menit)", value: "60", inputMode: "numeric", confirmLabel: "Block sekarang", danger: true, icon: "⛔", options: [{ label: "Permanen", value: "0" }, { label: "15 mnt", value: "15" }, { label: "1 jam", value: "60" }, { label: "4 jam", value: "240" }, { label: "24 jam", value: "1440" }] });
  if (raw === null) return;
  const mins = parseInt(raw, 10);
  if (isNaN(mins) || mins < 0 || mins > 10080) { toastError("Durasi block tidak valid (0–10080 menit)", "Block IP"); return; }
  const done = toast(`Memproses block ${ip} di MikroTik…`, "info", { sticky: true, title: "Block IP" });
  try {
    const r = await api("/api/block", { method: "POST", body: JSON.stringify({ ip, duration_minutes: mins }) });
    done();
    if (r.ok) toastSuccess(`${ip} ${r.already ? "sudah terblokir sebelumnya" : mins ? `diblokir selama ${mins} menit` : "diblokir permanen"}`, "Block IP");
    else toastError("Block failed: " + (r.error || "unknown error"), "Block IP");
  } catch (err) { done(); toastError("Block failed: " + err.message, "Block IP"); }
  await refreshBlocked(); await refreshDetail(true);
}
async function unblockTarget() {
  const ip = state.target; if (!ip) return;
  if (!await confirmDialog({ title: "Unblock perangkat", message: `IP ${ip} akan dihapus dari daftar block MikroTik agar bisa internet kembali.`, confirmLabel: "Unblock sekarang", icon: "🔓" })) return;
  const done = toast(`Memproses unblock ${ip} di MikroTik…`, "info", { sticky: true, title: "Unblock IP" });
  try {
    const r = await api("/api/block", { method: "POST", body: JSON.stringify({ ip, unblock: true }) });
    done();
    if (r.ok) toastSuccess(r.already ? `${ip} memang sudah bebas — tidak ada entry block di router` : `${ip} berhasil di-unblock dan kembali terhubung`, "Unblock IP");
    else toastError(`Unblock failed: ${r.error || "unknown error"} — perangkat masih terblokir, coba lagi atau cek audit log.`, "Unblock IP");
  } catch (err) { done(); toastError("Unblock failed: " + err.message, "Unblock IP"); }
  await refreshBlocked(); await refreshDetail(true);
}

/* ---------------- alerts settings + audit log ---------------- */
function fmtTs(ts) { return ts ? fmtDate(ts) : "—"; }
async function loadAlertSettings() {
  try {
    const c = await api("/api/alerts/config");
    $("#al-enabled").checked = !!c.enabled;
    $("#al-tg-chat").value = c.telegram_chat_id || "";
    $("#al-tg-token").value = "";
    $("#al-tg-token").placeholder = c.telegram_token_set ? "•••••• (tersimpan, isi untuk mengganti)" : "(belum diatur)";
    $("#al-smtp-host").value = c.smtp_host || "";
    $("#al-smtp-port").value = c.smtp_port || 587;
    $("#al-smtp-user").value = c.smtp_user || "";
    $("#al-smtp-pass").value = "";
    $("#al-smtp-pass").placeholder = c.smtp_password_set ? "•••••• (tersimpan, isi untuk mengganti)" : "(belum diatur)";
    $("#al-smtp-from").value = c.smtp_from || "";
    $("#al-smtp-to").value = c.smtp_to || "";
    $("#al-smtp-ssl").checked = !!c.smtp_ssl;
    $("#al-bw").value = ((c.bandwidth_threshold_bps || 0) / 1e6).toFixed(1);
    $("#al-offline").value = c.offline_minutes || 30;
  } catch (e) { /* settings unavailable */ }
  try {
    const alertsRows = await api("/api/alerts?limit=20");
    $("#alerts-list").innerHTML = alertsRows.map((a) => `<li><span class="al-kind">${esc(a.kind)}</span> <b>${esc(a.ip || "-")}</b> ${esc(a.detail)} <small>${fmtTs(a.ts)}${a.channels ? " · via " + esc(a.channels) : " · (log saja)"}</small></li>`).join("") || '<li class="muted">Belum ada alert.</li>';
  } catch (e) { $("#alerts-list").innerHTML = '<li class="muted">Tidak tersedia.</li>'; }
  try {
    const auditRows = await api("/api/audit?limit=20");
    $("#audit-list").innerHTML = auditRows.map((a) => `<li><span class="al-kind">${esc(a.action)}</span> <b>${esc(a.ip || "-")}</b> ${esc(a.detail)} <small>${fmtTs(a.ts)} · oleh ${esc(a.user || "-")} · ${esc(a.result)}</small></li>`).join("") || '<li class="muted">Belum ada aksi block/unblock.</li>';
  } catch (e) { $("#audit-list").innerHTML = '<li class="muted">Tidak tersedia.</li>'; }
}
function gatherAlertForm() {
  return {
    enabled: $("#al-enabled").checked,
    telegram_token: $("#al-tg-token").value.trim(),
    telegram_chat_id: $("#al-tg-chat").value.trim(),
    smtp_host: $("#al-smtp-host").value.trim(),
    smtp_port: parseInt($("#al-smtp-port").value || "587", 10),
    smtp_user: $("#al-smtp-user").value.trim(),
    smtp_password: $("#al-smtp-pass").value,
    smtp_from: $("#al-smtp-from").value.trim(),
    smtp_to: $("#al-smtp-to").value.trim(),
    smtp_ssl: $("#al-smtp-ssl").checked,
    bandwidth_mbps: parseFloat($("#al-bw").value || "0"),
    offline_minutes: parseInt($("#al-offline").value || "30", 10),
  };
}
$("#alert-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  try {
    await api("/api/alerts/config", { method: "POST", body: JSON.stringify(gatherAlertForm()) });
    typePrompt($("#al-prompt"), "Alert settings saved", "ok");
    toastSuccess("Pengaturan alert berhasil disimpan", "Alerts");
    loadAlertSettings();
  } catch (err) { typePrompt($("#al-prompt"), err.message, "err"); }
});
async function testAlertChannel(channel) {
  const label = channel === "email" ? "email" : "Telegram";
  typePrompt($("#al-prompt"), `Sending test ${label}…`);
  try {
    // current (possibly unsaved) form values are sent as overrides, so a
    // channel can be tested on its own — e.g. email with Telegram left empty
    const r = await api("/api/alerts/test", { method: "POST", body: JSON.stringify({ ...gatherAlertForm(), channel }) });
    const res = (r.results || {})[channel];
    if (res && res[0]) {
      typePrompt($("#al-prompt"), `Test ${label}: OK`, "ok");
      const dest = channel === "email" ? $("#al-smtp-to").value.trim() : "chat " + $("#al-tg-chat").value.trim();
      toastSuccess(`Test ${label} berhasil terkirim ke ${dest}`, "Alerts");
    } else {
      const msg = (res && res[1]) || "channel belum dikonfigurasi";
      typePrompt($("#al-prompt"), `Test ${label} gagal: ${msg}`, "err");
      toastError(`Test ${label} gagal: ${msg}`, "Alerts");
    }
  } catch (err) {
    typePrompt($("#al-prompt"), err.message, "err");
    toastError(err.message, "Alerts");
  }
}
$("#al-test-email").addEventListener("click", () => testAlertChannel("email"));
$("#al-test-telegram").addEventListener("click", () => testAlertChannel("telegram"));
