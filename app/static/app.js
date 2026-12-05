/* loghall web UI — no dependencies */
"use strict";

const SEV = [
  { n: "emerg", c: "--sev0" }, { n: "alert", c: "--sev1" },
  { n: "crit",  c: "--sev2" }, { n: "err",   c: "--sev3" },
  { n: "warn",  c: "--sev4" }, { n: "notice",c: "--sev5" },
  { n: "info",  c: "--sev6" }, { n: "debug", c: "--sev7" },
];
const FAC = ["kern","user","mail","daemon","auth","syslog","lpr","news","uucp","cron",
  "authpriv","ftp","ntp","audit","alert","clock","local0","local1","local2","local3",
  "local4","local5","local6","local7"];

const $ = id => document.getElementById(id);
const css = v => getComputedStyle(document.documentElement).getPropertyValue(v).trim();
const esc = s => String(s ?? "").replace(/[&<>"']/g, m =>
  ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[m]));
let displayCfg = { tz: "", time_format: "24", date_format: "ymd" };
function applyTheme(theme) {
  document.documentElement.dataset.theme = theme === "light" ? "light" : "dark";
}
let dtFmt = null;
function buildTimeFmt() {
  const locale = { ymd: "sv-SE", dmy: "en-GB", mdy: "en-US" }[displayCfg.date_format] || "sv-SE";
  const opts = { year: "numeric", month: "2-digit", day: "2-digit",
                 hour: "2-digit", minute: "2-digit", second: "2-digit",
                 hour12: displayCfg.time_format === "12" };
  if (displayCfg.tz) opts.timeZone = displayCfg.tz;
  try { dtFmt = new Intl.DateTimeFormat(locale, opts); }
  catch { delete opts.timeZone; dtFmt = new Intl.DateTimeFormat(locale, opts); }
}
buildTimeFmt();
const fmtT = t => dtFmt.format(new Date(t * 1000));
const ago = t => {
  const s = Math.max(0, Date.now() / 1000 - t);
  if (s < 60) return Math.floor(s) + "s ago";
  if (s < 3600) return Math.floor(s / 60) + "m ago";
  if (s < 86400) return Math.floor(s / 3600) + "h ago";
  return Math.floor(s / 86400) + "d ago";
};

const MAX_ROWS = 2000;              // rows kept in the DOM
const state = {
  paused: false,
  filters: { q: "", sev: new Set([0,1,2,3,4,5,6,7]), fac: "", host: "", app: "" },
  hist: { range: "900", since: null, until: null, jumpUntil: null,
          oldestId: null, loading: false, done: false, loaded: 0, total: 0 },
  oldestId: null,
  logsById: new Map(),
  secCounts: Array.from({ length: 60 }, () => [0, 0, 0]), // [err, warn, info] per second
  minuteCount: 0,
  lastStats: null,
};

/* ---------------- filters sidebar ---------------- */

function buildSidebar() {
  const sevBox = $("f-sev");
  SEV.forEach((s, i) => {
    const l = document.createElement("label");
    l.className = "sev-row";
    l.innerHTML = `<input type="checkbox" data-sev="${i}" checked>
      <span class="sev-chip" style="background:var(${s.c})"></span> ${s.n}`;
    sevBox.appendChild(l);
  });
  const fac = $("f-fac");
  FAC.forEach((f, i) => fac.insertAdjacentHTML("beforeend", `<option value="${i}">${f}</option>`));
  const rsev = $("r-sev");
  SEV.forEach((s, i) => rsev.insertAdjacentHTML("beforeend",
    `<option value="${i}" ${i === 7 ? "selected" : ""}>severity ≥ ${s.n}</option>`));
}

function readFilters() {
  const f = state.filters;
  f.q = $("f-q").value.trim();
  f.sev = new Set([...document.querySelectorAll("#f-sev input:checked")].map(i => +i.dataset.sev));
  f.fac = $("f-fac").value;
  f.host = $("f-host").value;
  f.app = $("f-app").value;
}

function filterParams(limit) {
  const f = state.filters, p = new URLSearchParams();
  if (f.q) p.set("q", f.q);
  if (f.sev.size < 8) p.set("severity", [...f.sev].join(","));
  if (f.fac !== "") p.set("facility", f.fac);
  if (f.host) p.set("host", f.host);
  if (f.app) p.set("app", f.app);
  if (limit) p.set("limit", limit);
  return p;
}

function matchesFilters(e) {
  const f = state.filters;
  if (!f.sev.has(e.severity)) return false;
  if (f.fac !== "" && e.facility !== +f.fac) return false;
  if (f.host && e.host !== f.host) return false;
  if (f.app && e.app !== f.app) return false;
  if (f.q && !e.message.toLowerCase().includes(f.q.toLowerCase())) return false;
  return true;
}

/* ---------------- log table ---------------- */

let hlRegex = null;
function setHighlight(pattern) {
  if (!pattern) { hlRegex = null; $("hl-input").style.borderColor = ""; return; }
  try {
    hlRegex = new RegExp(pattern, "gi");
    $("hl-input").style.borderColor = "";
  } catch { hlRegex = null; $("hl-input").style.borderColor = "var(--sev1)"; }
}
let hlTimer = null;
function rehighlight() {
  for (const bodyId of ["log-body", "h-body"]) {
    const body = $(bodyId);
    if (!body) continue;
    const rows = Array.from(body.rows);
    for (const tr of rows) {
      try {
        const cell = tr.querySelector(".msg");
        if (!cell) continue;
        const raw = cell.dataset.raw;
        if (raw == null) continue;
        cell.innerHTML = markup(raw);
      } catch {}
    }
  }
}

function markup(text) {
  // escape first, highlight on the raw text, then reassemble escaped pieces
  if (!hlRegex) return esc(text);
  let out = "", last = 0;
  hlRegex.lastIndex = 0;
  let m, guard = 0;
  while ((m = hlRegex.exec(text)) && guard++ < 200) {
    if (m[0] === "") { hlRegex.lastIndex++; continue; }
    out += esc(text.slice(last, m.index)) + "<mark>" + esc(m[0]) + "</mark>";
    last = m.index + m[0].length;
  }
  return out + esc(text.slice(last));
}

function rowHtml(e) {
  const s = SEV[e.severity] || SEV[6];
  return `<tr data-id="${e.id}">
    <td class="rail" style="background:var(${s.c})"></td>
    <td class="t-time">${fmtT(e.received_at)}</td>
    <td><span class="sev-tag clickable-cell" data-cf-sev="${e.severity}" style="background:var(${s.c})">${s.n}</span></td>
    <td class="t-host clickable-cell" data-cf-host="${esc(e.host)}">${esc(e.host)}</td>
    <td class="t-app clickable-cell" data-cf-app="${esc(e.app || "")}">${esc(e.app || "-")}${e.procid ? "[" + esc(e.procid) + "]" : ""}</td>
    <td class="msg" data-raw="${esc(e.message).replace(/"/g, '&quot;')}">${markup(e.message)}</td>
  </tr>`;
}

/* ---- click-to-filter: host/app/severity cells filter instead of opening the drawer ---- */
function cellFilter(t) {
  if (t.dataset.cfHost !== undefined) { $("f-host").value = t.dataset.cfHost; ensureOption("f-host", t.dataset.cfHost); }
  else if (t.dataset.cfApp !== undefined && t.dataset.cfApp) { $("f-app").value = t.dataset.cfApp; ensureOption("f-app", t.dataset.cfApp); }
  else if (t.dataset.cfSev !== undefined) {
    document.querySelectorAll("#f-sev input").forEach(i => i.checked = +i.dataset.sev === +t.dataset.cfSev);
  } else return false;
  readFilters(); stateToHash();
  if (currentView === "history") loadHist(true); else loadHistory(false);
  return true;
}
function ensureOption(id, v) {
  if (v && ![...$(id).options].some(o => o.value === v))
    $(id).insertAdjacentHTML("beforeend", `<option>${esc(v)}</option>`);
  $(id).value = v;
}

function updateCount() {
  $("log-count").textContent = $("log-body").rows.length + " rows";
}

async function loadHistory(older) {
  const p = filterParams(200);
  if (older && state.oldestId) p.set("before_id", state.oldestId);
  const r = await fetch("/api/logs?" + p);
  const { logs } = await r.json();
  const body = $("log-body");
  if (!older) { body.innerHTML = ""; state.logsById.clear(); state.oldestId = null; }
  // newest first, top to bottom
  const html = logs.map(rowHtml).join("");
  if (older) body.insertAdjacentHTML("beforeend", html);
  else body.innerHTML = html;
  logs.forEach(e => state.logsById.set(e.id, e));
  if (logs.length) state.oldestId = Math.min(state.oldestId ?? Infinity, ...logs.map(e => e.id));
  $("log-empty").hidden = body.rows.length > 0;
  $("log-empty").textContent = body.rows.length ? "" :
    (hasActiveFilters() ? "No entries match these filters." :
     "Waiting for messages — point your devices at this server.");
  if (!older) $("log-scroll").scrollTop = 0;
  updateCount();
  $("filter-note").textContent = hasActiveFilters() ? "filters active" : "";
}

function hasActiveFilters() {
  const f = state.filters;
  return !!(f.q || f.sev.size < 8 || f.fac !== "" || f.host || f.app);
}

/* ---------------- detail drawer ---------------- */

function openDrawer(e) {
  const s = SEV[e.severity] || SEV[6];
  let sd = "";
  if (e.structured) {
    try { sd = JSON.stringify(JSON.parse(e.structured), null, 2); } catch { sd = e.structured; }
  }
  $("drawer-body").innerHTML = `
    <div class="kv">
      <span class="k">Received</span><span class="v">${fmtT(e.received_at)}</span>
      <span class="k">Device time</span><span class="v">${esc(e.ts || "—")}</span>
      <span class="k">Severity</span><span class="v"><span class="sev-tag" style="background:var(${s.c})">${s.n}</span> (${e.severity})</span>
      <span class="k">Facility</span><span class="v">${FAC[e.facility] || e.facility} (${e.facility})</span>
      <span class="k">Host</span><span class="v">${esc(e.host)}</span>
      <span class="k">App / PID</span><span class="v">${esc(e.app || "—")}${e.procid ? " / " + esc(e.procid) : ""}</span>
      <span class="k">Msg ID</span><span class="v">${esc(e.msgid || "—")}</span>
      <span class="k">Transport</span><span class="v">${esc(e.proto)} from ${esc(e.src_ip)}</span>
      <span class="k">Entry ID</span><span class="v">${e.id}</span>
    </div>
    <div class="btn-row" style="margin-bottom:12px">
      <button class="btn" id="btn-context" data-ctx-id="${e.id}">Show context (±30 s, same host)</button>
    </div>
    <div id="ctx-box"></div>
    <div class="f-label">Message</div><pre class="raw">${esc(e.message)}</pre>
    ${sd ? `<div class="f-label" style="margin-top:12px">Structured data</div><pre class="raw">${esc(sd)}</pre>` : ""}`;
  $("drawer").classList.add("open");
}

function openAlertDrawer(a) {
  const s = SEV[a.severity] || SEV[6];
  $("drawer-body").innerHTML = `
    <div class="kv">
      <span class="k">Rule</span><span class="v">${esc(a.rule_name)}</span>
      <span class="k">Severity</span><span class="v"><span class="sev-tag" style="background:var(${s.c})">${s.n}</span> (${a.severity})</span>
      <span class="k">Host</span><span class="v">${esc(a.host)}</span>
      <span class="k">Time</span><span class="v">${fmtT(a.created_at)}</span>
      <span class="k">Alert ID</span><span class="v">${a.id}</span>
    </div>
    <div class="btn-row" style="margin-bottom:12px">
      <button class="btn" id="btn-alert-context">Show context (±30 s, same host)</button>
    </div>
    <div id="ctx-box"></div>
    <div class="f-label">Message</div><pre class="raw">${esc(a.message)}</pre>`;
  $("drawer").classList.add("open");
  $("btn-alert-context").addEventListener("click", async () => {
    const p = new URLSearchParams({ host: a.host, limit: 200 });
    const resp = await fetch("/api/logs?" + p);
    const { logs } = await resp.json();
    const around = (Array.isArray(logs) ? logs : []).filter(l =>
      l.host === a.host && Math.abs(l.received_at - a.created_at) <= 30);
    around.sort((x, y) => x.received_at - y.received_at);
    if (!around.length) { $("ctx-box").innerHTML = '<div style="color:var(--muted);padding:8px">No matching logs found.</div>'; return; }
    let html = '<table class="plain"><thead><tr><th>Time</th><th>Sev</th><th>App</th><th>Message</th></tr></thead><tbody>';
    for (const l of around) {
      const ls = SEV[l.severity] || SEV[6];
      const anchor = l.id === a.log_id ? ' class="ctx-anchor"' : '';
      html += `<tr${anchor} data-log-id="${l.id}"><td class="t-time">${fmtT(l.received_at)}</td>
        <td><span class="sev-tag" style="background:var(${ls.c})">${ls.n}</span></td>
        <td class="t-app">${esc(l.app || "-")}</td>
        <td class="msg">${esc(l.message)}</td></tr>`;
    }
    html += '</tbody></table>';
    $("ctx-box").innerHTML = html;
  }, { once: true });
}

/* ---------------- SSE live stream ----------------
   Rendering is decoupled from the stream: incoming messages go into a
   buffer and the DOM is updated at most ~6x/s in one batched insert.
   If messages arrive faster than can be rendered, the oldest in the
   buffer are skipped (they are still stored server-side) and counted. */

const RENDER_INTERVAL_MS = 160;
const RENDER_MAX_PER_FLUSH = 250;
let pending = [];
let skipped = 0;

function connectStream() {
  const es = new EventSource("/api/stream");
  es.onopen = () => $("live-dot").classList.remove("off");
  es.onerror = () => $("live-dot").classList.add("off"); // EventSource auto-reconnects
  es.addEventListener("logs", ev => {
    const entries = JSON.parse(ev.data);
    const counts = state.secCounts[state.secCounts.length - 1];
    for (const e of entries) {
      state.minuteCount++;
      counts[e.severity <= 3 ? 0 : e.severity === 4 ? 1 : 2]++;
      if (!state.paused && matchesFilters(e)) pending.push(e);
    }
    // Never let the buffer grow without bound during a flood.
    if (pending.length > 3 * RENDER_MAX_PER_FLUSH) {
      skipped += pending.length - RENDER_MAX_PER_FLUSH;
      pending = pending.slice(-RENDER_MAX_PER_FLUSH);
    }
  });
  es.addEventListener("alerts", ev => refreshAlertBadge(JSON.parse(ev.data).length));
}

function flushPending() {
  if (!pending.length) return;
  let batch = pending;
  pending = [];
  if (batch.length > RENDER_MAX_PER_FLUSH) {
    skipped += batch.length - RENDER_MAX_PER_FLUSH;
    batch = batch.slice(-RENDER_MAX_PER_FLUSH);
  }
  $("log-empty").hidden = true;
  const body = $("log-body");
  let html = "";
  for (let i = batch.length - 1; i >= 0; i--) {   // newest first
    state.logsById.set(batch[i].id, batch[i]);
    html += rowHtml(batch[i]);
  }
  body.insertAdjacentHTML("afterbegin", html);
  while (body.rows.length > MAX_ROWS) {           // trim oldest from the bottom
    state.logsById.delete(+body.rows[body.rows.length - 1].dataset.id);
    body.deleteRow(body.rows.length - 1);
  }
  if ($("chk-scroll").checked && currentView === "logs") {
    $("log-scroll").scrollTop = 0;                // stay pinned to the newest
  }
  updateCount();
  $("skip-note").textContent = skipped
    ? skipped.toLocaleString() + " not rendered (rate too high — all stored)"
    : "";
}
setInterval(flushPending, RENDER_INTERVAL_MS);

/* ---------------- header pulse strip ---------------- */

function tickPulse(advance = true) {
  if (advance) {
    state.secCounts.push([0, 0, 0]);
    if (state.secCounts.length > 60) state.secCounts.shift();
  }
  const cv = $("pulse-strip"), ctx = cv.getContext("2d");
  ctx.clearRect(0, 0, cv.width, cv.height);
  const w = cv.width / 60;
  const max = Math.max(4, ...state.secCounts.map(s => s[0] + s[1] + s[2]));
  const colors = [css("--sev1"), css("--sev4"), css("--sev6")];
  state.secCounts.forEach((s, i) => {
    let y = cv.height;
    s.forEach((n, b) => {
      if (!n) return;
      const h = Math.max(2, (n / max) * (cv.height - 4));
      ctx.fillStyle = colors[b];
      ctx.fillRect(i * w, y - h, Math.max(1, w - 1.5), h);
      y -= h;
    });
  });
}

/* ---------------- dashboard ---------------- */

async function loadStats() {
  const r = await fetch("/api/stats");
  const s = await r.json();
  state.lastStats = s;
  $("total").textContent = s.total.toLocaleString();
  const tl = s.timeline;
  const lastMin = tl[tl.length - 1];
  $("rate").textContent = (lastMin.err + lastMin.warn + lastMin.info).toLocaleString();
  refreshAlertBadgeCount(s.unacked_alerts);
  if (currentView === "dash") renderDash(s);
}

function card(v, l) {
  return `<div class="card"><div class="big">${v}</div><div class="lbl">${l}</div></div>`;
}

function renderDash(s) {
  const errs24 = [0,1,2,3].reduce((a, i) => a + (s.by_severity[i] || 0), 0);
  $("dash-cards").innerHTML =
    card(s.total.toLocaleString(), "stored messages") +
    card(s.last_hour.toLocaleString(), "last hour") +
    card(errs24.toLocaleString(), "errors · 24 h") +
    card(s.top_hosts.length, "active hosts · 24 h") +
    card(s.dropped, "dropped (overload)") +
    card(s.queue_depth, "ingest queue");

  // timeline chart
  const cv = $("timeline");
  cv.width = cv.clientWidth * devicePixelRatio;
  cv.height = 160 * devicePixelRatio;
  const ctx = cv.getContext("2d");
  ctx.scale(devicePixelRatio, devicePixelRatio);
  const W = cv.clientWidth, H = 160, pad = 4;
  ctx.clearRect(0, 0, W, H);
  const max = Math.max(5, ...s.timeline.map(b => b.err + b.warn + b.info));
  const bw = (W - pad * 2) / 60;
  const colors = { err: css("--sev1"), warn: css("--sev4"), info: css("--sev6") };
  s.timeline.forEach((b, i) => {
    let y = H - pad;
    for (const k of ["info", "warn", "err"]) {
      if (!b[k]) continue;
      const h = (b[k] / max) * (H - 24);
      ctx.fillStyle = colors[k];
      ctx.fillRect(pad + i * bw, y - h, Math.max(1, bw - 1.5), h);
      y -= h;
    }
  });
  ctx.fillStyle = css("--muted");
  ctx.font = "10px " + css("--mono");
  ctx.fillText(max + " msg/min max", pad + 2, 12);

  // severity bars
  const totalSev = Math.max(1, Object.values(s.by_severity).reduce((a, b) => a + b, 0));
  $("dash-sev").innerHTML = SEV.map((sv, i) => {
    const n = s.by_severity[i] || 0;
    return `<div class="bar-row"><span class="nm">${sv.n}</span>
      <div class="bar" style="width:${(n / totalSev * 240).toFixed(1)}px;background:var(${sv.c})"></div>
      <span class="ct">${n.toLocaleString()}</span></div>`;
  }).join("");

  const barList = (items, key) => {
    if (!items || !items.length) return '<div class="bar-row" style="color:var(--muted)">no data yet</div>';
    const mx = Math.max(1, ...items.map(x => x.c));
    return items.map(x => `<div class="bar-row"><span class="nm">${esc(x[key])}</span>
      <div class="bar" style="width:${(x.c / mx * 200).toFixed(1)}px"></div>
      <span class="ct">${x.c.toLocaleString()}</span></div>`).join("") ||
      '<div class="bar-row" style="color:var(--muted)">no data yet</div>';
  };
  $("dash-hosts").innerHTML = barList(s.top_hosts, "host");
  $("dash-apps").innerHTML = barList(s.top_apps, "app");
}

/* ---------------- hosts view ---------------- */

async function loadHosts() {
  const r = await fetch("/api/hosts");
  const hosts = await r.json();
  $("hosts-empty").hidden = hosts.length > 0;
  $("hosts-body").innerHTML = hosts.map(h => {
    const s = SEV[h.worst] || SEV[6];
    return `<tr class="click" data-host="${esc(h.host)}">
      <td class="t-host">${esc(h.host)}</td>
      <td>${h.c.toLocaleString()}</td>
      <td>${h.avg_per_min.toLocaleString()} /min</td>
      <td><span class="sev-tag" style="background:var(${s.c})">${s.n}</span></td>
      <td class="t-time">${ago(h.last_seen)}</td>
      <td><button class="btn danger" data-del-host="${esc(h.host)}">Delete…</button></td></tr>`;
  }).join("");
  // refresh host/app filter dropdowns, preserving selection
  const keep = $("f-host").value;
  $("f-host").innerHTML = '<option value="">any</option>' +
    hosts.map(h => `<option>${esc(h.host)}</option>`).join("");
  $("f-host").value = keep;
  const apps = await (await fetch("/api/apps")).json();
  const keepA = $("f-app").value;
  $("f-app").innerHTML = '<option value="">any</option>' +
    apps.map(a => `<option>${esc(a)}</option>`).join("");
  $("f-app").value = keepA;
}

/* ---------------- alerts & rules ---------------- */

function refreshAlertBadgeCount(n) {
  $("alert-badge").textContent = n + " alert" + (n === 1 ? "" : "s");
  $("alert-badge").classList.toggle("show", n > 0);
  $("tab-alert-n").textContent = n > 0 ? "(" + n + ")" : "";
}
async function refreshAlertBadge(n) {
  if (n && state.lastStats) refreshAlertBadgeCount(state.lastStats.unacked_alerts += n);
  if (currentView === "alerts") loadAlerts();
}

async function loadAlerts() {
  const alerts = await (await fetch("/api/alerts")).json();
  const unacked = (Array.isArray(alerts) ? alerts : []).filter(a => !a.acked);
  $("alerts-empty").hidden = unacked.length > 0;
  // group by host
  const groups = new Map();
  for (const a of unacked) {
    const h = a.host || "(unknown)";
    if (!groups.has(h)) groups.set(h, []);
    groups.get(h).push(a);
  }
  let html = "";
  for (const [host, list] of groups) {
    html += `<div class="alert-host-group">
      <div class="alert-host-header">${esc(host)} <span class="alert-host-count">${list.length}</span></div>
      <div class="alert-host-items" hidden>`;
    for (const a of list) {
      const s = SEV[a.severity] || SEV[6];
      html += `<div class="alert-item" style="border-left-color:var(${s.c})" data-alert='${JSON.stringify({id:a.id,rule_name:a.rule_name,message:a.message,host:a.host,severity:a.severity,created_at:a.created_at}).replace(/'/g,"&#39;")}'>
        <div class="alert-item-head"><b>${esc(a.rule_name)}</b> — ${esc(a.message)}</div>
        <div class="alert-item-foot">
          <span class="meta">${SEV[a.severity]?.n ?? a.severity} · ${fmtT(a.created_at)}</span>
          <button class="btn alert-ack-btn" data-ack-alert="${a.id}">Ack</button>
        </div>
      </div>`;
    }
    html += `</div></div>`;
  }
  $("alerts-list").innerHTML = html;
  const rules = await (await fetch("/api/rules")).json();
  $("rules-body").innerHTML = (Array.isArray(rules) ? rules : []).map(r => `<tr>
      <td>${esc(r.name)}</td>
      <td>${esc(r.pattern) || "<i>any</i>"}${r.is_regex ? " <span class='sev-tag' style='background:var(--sev5)'>re</span>" : ""}</td>
      <td>${SEV[r.max_severity]?.n ?? r.max_severity}</td>
      <td>${esc(r.host) || "any"}</td>
      <td>${esc(r.app) || "any"}</td>
      <td><button class="btn danger" data-del-rule="${r.id}">Delete</button></td>
    </tr>`).join("") ||
    '<tr><td colspan="6" style="color:var(--muted)">No rules yet.</td></tr>';
}

/* ---------------- settings ---------------- */

async function loadSvcLog() {
  const el = $("svc-log");
  if (!el) return;
  try {
    const resp = await fetch("/api/events");
    if (!resp.ok) throw new Error("HTTP " + resp.status);
    const events = await resp.json();
    const list = Array.isArray(events) ? events : [];
    if (!list.length) {
      el.textContent = "No events recorded";
      return;
    }
    let html = "";
    for (const ev of list) {
      const t = fmtT(ev.created_at);
      const src = esc(ev.source);
      const msg = esc(String(ev.message || "").replace(/\n/g, " "));
      const cls = ev.level === "error" ? "svc-err" : "";
      html += '<div class="svc-row ' + cls + '"><span class="t-time">' + t + '</span><span class="svc-src">' + src + '</span><span>' + msg + '</span></div>';
    }
    el.innerHTML = html;
  } catch (e) {
    el.textContent = "Error loading events: " + e;
  }
}

async function loadSettings() {
  const [h, cfg, hr, sr] = await Promise.all([
    fetch("/api/health").then(r => r.json()),
    fetch("/api/settings").then(r => r.json()),
    fetch("/api/retention/hosts").then(r => r.json()),
    fetch("/api/retention/severities").then(r => r.json()),
  ]);
  const s = state.lastStats || {};
  $("settings-kv").innerHTML = `
    <span class="k">Version</span><span class="v">loghall ${esc(h.version)}</span>
    <span class="k">Server time</span><span class="v">${fmtT(h.time)}</span>
    <span class="k">Full-text search</span><span class="v">${cfg.fts ? "FTS5 enabled" : "LIKE fallback"}</span>
    <span class="k">Stored messages</span><span class="v">${(s.total ?? 0).toLocaleString()}</span>
    <span class="k">Dropped</span><span class="v">${s.dropped ?? 0}</span>`;

  const d = cfg.disk, dbB = cfg.db_bytes;
  $("storage-kv").innerHTML = `
    <span class="k">Log database</span><span class="v">${fmtBytes(dbB)}</span>
    <span class="k">Disk free</span><span class="v">${fmtBytes(d.free)} of ${fmtBytes(d.total)}</span>`;
  if (d.total > 0) {
    $("bar-db").style.width = Math.max(0.5, dbB / d.total * 100) + "%";
    $("bar-other").style.width = Math.max(0, (d.used - dbB) / d.total * 100) + "%";
  }

  $("s-days").value = cfg.retention_days;
  $("s-compress").value = cfg.compress_after_days ?? 0;

  // per-severity retention
  if ($("sr-sev").options.length === 0)
    SEV.forEach((s, i) => $("sr-sev").insertAdjacentHTML("beforeend",
      `<option value="${i}">${s.n} (${i})</option>`));
  $("sr-body").innerHTML = (sr || []).map(r => `<tr>
      <td><span class="sev-tag" style="background:var(${SEV[r.severity].c})">${SEV[r.severity].n}</span></td>
      <td>${r.days} day${r.days === 1 ? "" : "s"}</td>
      <td><button class="btn danger" data-del-sr="${r.severity}">Remove</button></td>
    </tr>`).join("") ||
    '<tr><td colspan="3" style="color:var(--muted)">No severity rules — global retention applies.</td></tr>';

  // forwarding
  if ($("fw-sev").options.length === 0)
    SEV.forEach((s, i) => $("fw-sev").insertAdjacentHTML("beforeend",
      `<option value="${i}">${s.n} and worse${i === 7 ? " (everything)" : ""}</option>`));
  const fw = cfg.forward || {};
  $("fw-on").checked = !!fw.enabled;
  $("fw-host").value = fw.host || "";
  $("fw-port").value = fw.port || 514;
  $("fw-proto").value = fw.proto || "udp";
  $("fw-sev").value = fw.min_severity ?? 7;
  $("fw-status").innerHTML = fw.enabled
    ? `<span class="k">Forwarded</span><span class="v">${(fw.sent ?? 0).toLocaleString()} sent · ${(fw.dropped ?? 0).toLocaleString()} dropped${fw.last_error ? ` · <span style="color:var(--sev1)">${esc(fw.last_error)}</span>` : ""}</span>`
    : "";

  // allowlist
  $("s-allow").value = cfg.allow_cidrs || "";
  $("allow-rejected").textContent = (cfg.rejected ?? 0).toLocaleString();

  // service log — independent try/catch so it always loads
  // (moved to loadSvcLog called from switchView)

  // date/time settings
  if ($("s-tz").options.length === 1) {
    let zones = [];
    try { zones = Intl.supportedValuesOf("timeZone"); }
    catch { zones = ["UTC", "Europe/Brussels", "Europe/London", "America/New_York",
                     "America/Los_Angeles", "Asia/Tokyo", "Australia/Sydney"]; }
    $("s-tz").insertAdjacentHTML("beforeend",
      zones.map(z => `<option>${esc(z)}</option>`).join(""));
  }
  $("s-tz").value = cfg.tz || "";
  if ($("s-tz").selectedIndex < 0) $("s-tz").value = "";
  $("s-clock").value = cfg.time_format || "24";
  $("s-date").value = cfg.date_format || "ymd";
  displayCfg = { tz: cfg.tz || "", time_format: cfg.time_format || "24",
                 date_format: cfg.date_format || "ymd" };
  $("hr-body").innerHTML = (hr || []).map(r => `<tr>
      <td class="t-host">${esc(r.host)}</td>
      <td>${r.days} day${r.days === 1 ? "" : "s"}</td>
      <td><button class="btn danger" data-del-hr="${esc(r.host)}">Remove</button></td>
    </tr>`).join("") ||
    '<tr><td colspan="3" style="color:var(--muted)">No per-host rules — the global value applies to every host.</td></tr>';
  $("hr-hosts").innerHTML = [...$("f-host").options].slice(1)
    .map(o => `<option value="${esc(o.value)}">`).join("");
}

/* ---------------- History tab ----------------
   Newest-first browsing of stored logs with a clickable density strip
   and infinite scroll. Range defaults to the last hour. */

const H_PAGE = 200;

function histWindow() {
  const h = state.hist, now = Date.now() / 1000;
  if (h.range === "custom") {
    let s = $("h-since").value ? new Date($("h-since").value).getTime() / 1000 : now - 3600;
    let u = $("h-until").value ? new Date($("h-until").value).getTime() / 1000 : now;
    if (u < s) [s, u] = [u, s];
    return { since: s, until: u };
  }
  return { since: now - (+h.range || 900), until: now };
}

function histParams(extra) {
  const p = filterParams();
  const h = state.hist;
  const rangeSecs = +h.range || 900;
  const now = Date.now() / 1000;
  let since, until;
  if (h.range === "custom") {
    since = $("h-since").value ? new Date($("h-since").value).getTime() / 1000 : now - 3600;
    until = $("h-until").value ? new Date($("h-until").value).getTime() / 1000 : now;
    if (until < since) [since, until] = [until, since];
  } else if (h.jumpUntil != null) {
    // anchor the window around jumpUntil
    until = Math.min(h.jumpUntil, now);
    since = until - rangeSecs;
  } else {
    since = now - rangeSecs;
    until = now;
  }
  p.set("since", since.toFixed(0));
  p.set("until", until.toFixed(0));
  for (const [k, v] of Object.entries(extra || {})) p.set(k, v);
  return p;
}

async function loadHist(reset) {
  const h = state.hist;
  if (h.loading) return;
  h.loading = true;
  $("h-more").hidden = false;
  try {
    if (reset) {
      h.oldestId = null; h.done = false; h.loaded = 0;
      $("h-body").innerHTML = "";
      $("h-end").hidden = true; $("h-empty").hidden = true;
      $("h-scroll").scrollTop = 0;
      loadDensity();
    }
    const p = histParams({ limit: H_PAGE });
    if (h.oldestId) p.set("before_id", h.oldestId);
    const { logs } = await (await fetch("/api/logs?" + p)).json();
    let html = "";
    for (const e of logs) {          // newest first, appended downward
      state.logsById.set(e.id, e);
      html += rowHtml(e);
    }
    $("h-body").insertAdjacentHTML("beforeend", html);
    if (logs.length) h.oldestId = logs[logs.length - 1].id;
    h.loaded += logs.length;
    if (logs.length < H_PAGE) { h.done = true; $("h-end").hidden = h.loaded === 0; }
    $("h-empty").hidden = h.loaded > 0;
    if (h.loaded === 0)
      $("h-empty").textContent = state.filters.q
        ? "No entries match. Note: text search does not cover compressed entries — clear the search text to browse them."
        : "No entries in this range.";
    updateHistCount();
  } finally {
    h.loading = false;
    $("h-more").hidden = true;
  }
}

function updateHistCount() {
  const h = state.hist;
  // loadDensity sets a richer display; only overwrite with a simpler one if density hasn't loaded
  if (!densityData) {
    $("h-count").textContent = h.total
      ? `${h.loaded.toLocaleString()} of ${h.total.toLocaleString()} shown`
      : h.loaded ? `${h.loaded.toLocaleString()} shown` : "";
  }
}

let densityData = null;
async function loadDensity() {
  const p = filterParams();
  const w = histWindow();
  p.set("since", w.since.toFixed(0));
  p.set("until", w.until.toFixed(0));
  p.set("buckets", 120);
  densityData = await (await fetch("/api/histogram?" + p)).json();
  state.hist.total = densityData.total;
  updateHistCount();
  drawDensity();
  $("h-t0").textContent = fmtT(densityData.since);
  $("h-t1").textContent = fmtT(densityData.until);
  // show range duration
  const dur = densityData.until - densityData.since;
  const durStr = dur >= 86400 ? (dur / 86400).toFixed(1) + " days"
    : dur >= 3600 ? (dur / 3600).toFixed(1) + " hours"
    : dur >= 60 ? (dur / 60).toFixed(0) + " min"
    : dur.toFixed(0) + " sec";
  const total = densityData.total || 0;
  $("h-count").textContent = total
    ? `${total.toLocaleString()} messages in ${durStr} (${densityData.buckets.length} buckets)`
    : `no messages in ${durStr}`;
}

function drawDensity(hoverX) {
  const cv = $("h-density");
  if (!densityData || !cv.clientWidth) return;
  cv.width = cv.clientWidth * devicePixelRatio;
  cv.height = 48 * devicePixelRatio;
  const ctx = cv.getContext("2d");
  ctx.scale(devicePixelRatio, devicePixelRatio);
  const W = cv.clientWidth, H = 48;
  ctx.clearRect(0, 0, W, H);
  const bs = densityData.buckets;
  const max = Math.max(1, ...bs.map(b => b.err + b.warn + b.info));
  const bw = W / bs.length;
  const colors = [[css("--sev6"), "info"], [css("--sev4"), "warn"], [css("--sev1"), "err"]];
  bs.forEach((b, i) => {
    let y = H;
    for (const [col, k] of colors) {
      if (!b[k]) continue;
      const hh = Math.max(1, (b[k] / max) * (H - 4));
      ctx.fillStyle = col;
      ctx.fillRect(i * bw, y - hh, Math.max(1, bw - 1), hh);
      y -= hh;
    }
  });
  // marker for the current jump position (centered on the bucket)
  if (state.hist.jumpUntil != null) {
    const numBuckets = bs.length;
    const bi = Math.min(numBuckets - 1, Math.max(0,
      Math.floor((state.hist.jumpUntil - densityData.since) / (densityData.until - densityData.since) * numBuckets)));
    const x = (bi + 0.5) * bw;
    ctx.strokeStyle = css("--accent");
    ctx.lineWidth = 2;
    ctx.beginPath(); ctx.moveTo(x, 0); ctx.lineTo(x, H); ctx.stroke();
    // small diamond at top
    ctx.fillStyle = css("--accent");
    ctx.beginPath(); ctx.moveTo(x, 0); ctx.lineTo(x - 4, 6); ctx.lineTo(x, 12); ctx.lineTo(x + 4, 6); ctx.closePath(); ctx.fill();
  }
  // hover cursor
  if (hoverX != null) {
    ctx.strokeStyle = "rgba(255,255,255,0.35)";
    ctx.lineWidth = 1;
    ctx.setLineDash([3, 3]);
    ctx.beginPath(); ctx.moveTo(hoverX, 0); ctx.lineTo(hoverX, H); ctx.stroke();
    ctx.setLineDash([]);
    // highlight bucket under cursor
    const bi = Math.floor(hoverX / bw);
    if (bi >= 0 && bi < bs.length) {
      const b = bs[bi];
      const total = b.err + b.warn + b.info;
      if (total > 0) {
        ctx.fillStyle = "rgba(255,255,255,0.06)";
        ctx.fillRect(bi * bw, 0, bw, H);
      }
    }
  }
}

$("h-density").addEventListener("click", e => {
  if (!densityData) return;
  const rect = e.currentTarget.getBoundingClientRect();
  const frac = (e.clientX - rect.left) / rect.width;
  const t = densityData.since + frac * (densityData.until - densityData.since);
  state.hist.jumpUntil = Math.min(densityData.until, t);
  drawDensity();
  const h = state.hist;
  h.oldestId = null; h.done = false; h.loaded = 0;
  $("h-body").innerHTML = ""; $("h-end").hidden = true; $("h-empty").hidden = true;
  $("h-scroll").scrollTop = 0;
  loadHist(false);
  updateHistCount();
});

// hover tooltip for density chart
let hoverTooltip = null;
function initHoverTooltip() {
  hoverTooltip = document.createElement("div");
  hoverTooltip.style.cssText = "position:fixed;pointer-events:none;z-index:60;background:var(--panel);border:1px solid var(--border);border-radius:4px;padding:6px 10px;font-family:var(--mono);font-size:11px;color:var(--text);display:none;white-space:nowrap;box-shadow:0 4px 12px rgba(0,0,0,0.4)";
  document.body.appendChild(hoverTooltip);
}
initHoverTooltip();

function histBucketAt(frac) {
  if (!densityData) return null;
  const bs = densityData.buckets;
  const bi = Math.floor(frac * bs.length);
  if (bi < 0 || bi >= bs.length) return null;
  const b = bs[bi];
  const t0 = densityData.since + bi * densityData.width;
  const t1 = t0 + densityData.width;
  return { bucket: b, t0, t1, index: bi };
}

let lastHoverX = null;
$("h-density").addEventListener("mousemove", e => {
  if (!densityData) return;
  const rect = e.currentTarget.getBoundingClientRect();
  const frac = (e.clientX - rect.left) / rect.width;
  const px = frac * rect.width;
  const info = histBucketAt(frac);
  if (!info) { hoverTooltip.style.display = "none"; lastHoverX = null; drawDensity(); return; }
  const b = info.bucket;
  const total = b.err + b.warn + b.info;
  const parts = [];
  if (b.err) parts.push(`<span style="color:var(--sev1)">${b.err.toLocaleString()} err</span>`);
  if (b.warn) parts.push(`<span style="color:var(--sev4)">${b.warn.toLocaleString()} warn</span>`);
  if (b.info) parts.push(`<span style="color:var(--sev6)">${b.info.toLocaleString()} info</span>`);
  hoverTooltip.innerHTML = `<div style="margin-bottom:2px;color:var(--accent)">${fmtT(info.t0)} — ${fmtT(info.t1)}</div>
    <div>${total.toLocaleString()} messages ${parts.length ? "· " + parts.join(" · ") : ""}</div>`;
  const tx = e.clientX + 14;
  const ty = e.clientY - 50;
  hoverTooltip.style.left = Math.min(tx, window.innerWidth - 260) + "px";
  hoverTooltip.style.top = Math.max(4, ty) + "px";
  hoverTooltip.style.display = "block";
  lastHoverX = px;
  drawDensity(px);
});

$("h-density").addEventListener("mouseleave", () => {
  if (hoverTooltip) hoverTooltip.style.display = "none";
  lastHoverX = null;
  drawDensity();
});

// keyboard navigation when history view is active
document.addEventListener("keydown", e => {
  if (currentView !== "history") return;
  if (e.target.tagName === "INPUT" || e.target.tagName === "SELECT" || e.target.tagName === "TEXTAREA") return;
  const step = e.shiftKey ? 10 : 1; // shift = 10 buckets, normal = 1
  if (e.key === "ArrowLeft" || e.key === "ArrowRight") {
    e.preventDefault();
    if (!densityData) return;
    const dir = e.key === "ArrowLeft" ? -1 : 1;
    const now = Date.now() / 1000;
    if (state.hist.jumpUntil == null) state.hist.jumpUntil = now;
    state.hist.jumpUntil += dir * step * densityData.width;
    const w = histWindow();
    if (state.hist.jumpUntil > w.until + densityData.width * 5) state.hist.jumpUntil = w.until;
    if (state.hist.jumpUntil < w.since) state.hist.jumpUntil = w.since;
    drawDensity(lastHoverX);
    state.hist.oldestId = null; state.hist.done = false; state.hist.loaded = 0;
    $("h-body").innerHTML = ""; $("h-end").hidden = true; $("h-empty").hidden = true;
    $("h-scroll").scrollTop = 0;
    loadHist(false);
    updateHistCount();
  }
  if (e.key === "Home") {
    e.preventDefault();
    state.hist.jumpUntil = null;
    drawDensity();
    state.hist.oldestId = null; state.hist.done = false; state.hist.loaded = 0;
    $("h-body").innerHTML = ""; $("h-end").hidden = true; $("h-empty").hidden = true;
    $("h-scroll").scrollTop = 0;
    loadHist(false);
    updateHistCount();
  }
  if (e.key === "End") {
    e.preventDefault();
    state.hist.jumpUntil = Date.now() / 1000;
    drawDensity();
    state.hist.oldestId = null; state.hist.done = false; state.hist.loaded = 0;
    $("h-body").innerHTML = ""; $("h-end").hidden = true; $("h-empty").hidden = true;
    $("h-scroll").scrollTop = 0;
    loadHist(false);
    updateHistCount();
  }
});

$("h-scroll").addEventListener("scroll", () => {
  const el = $("h-scroll");
  if (!state.hist.done && !state.hist.loading &&
      el.scrollTop + el.clientHeight > el.scrollHeight - 400) loadHist(false);
});

function applyHistRange() {
  const h = state.hist;
  h.range = $("h-range").value;
  $("h-custom").hidden = h.range !== "custom";
  h.jumpUntil = null;
  if (h.range !== "custom" || ($("h-since").value || $("h-until").value)) loadHist(true);
  stateToHash();
}
$("h-range").addEventListener("change", applyHistRange);
$("h-apply").addEventListener("click", applyHistRange);
$("h-body").addEventListener("click", e => {
  if (cellFilter(e.target)) return;
  const tr = e.target.closest("tr");
  if (!tr) return;
  const entry = state.logsById.get(+tr.dataset.id);
  if (entry) openDrawer(entry);
});

/* ---------------- URL state ----------------
   The hash mirrors the current view and filters, e.g.
   #logs?q=ssh&sev=0,1,2,3&range=3600 — refresh and share-able. */

function fmtBytes(n) {
  const u = ["B", "KB", "MB", "GB", "TB"];
  let i = 0;
  while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
  return n.toFixed(n >= 100 || i === 0 ? 0 : 1) + " " + u[i];
}

function stateToHash() {
  const f = state.filters, p = new URLSearchParams();
  if (f.q) p.set("q", f.q);
  if (f.sev.size < 8) p.set("sev", [...f.sev].join(","));
  if (f.fac !== "") p.set("fac", f.fac);
  if (f.host) p.set("host", f.host);
  if (f.app) p.set("app", f.app);
  if (currentView === "history") {
    if (state.hist.range !== "900") p.set("range", state.hist.range);
    if (state.hist.range === "custom") {
      if ($("h-since").value) p.set("since", $("h-since").value);
      if ($("h-until").value) p.set("until", $("h-until").value);
    }
  }
  const qs = p.toString();
  history.replaceState(null, "", "#" + currentView + (qs ? "?" + qs : ""));
}

function hashToState() {
  const hash = location.hash.slice(1);
  if (!hash) return "logs";
  const [view, qs] = hash.split("?");
  const p = new URLSearchParams(qs || "");
  $("f-q").value = p.get("q") || "";
  const sev = p.get("sev");
  const set = sev ? new Set(sev.split(",").map(Number)) : new Set([0,1,2,3,4,5,6,7]);
  document.querySelectorAll("#f-sev input").forEach(i => i.checked = set.has(+i.dataset.sev));
  $("f-fac").value = p.get("fac") ?? "";
  // host/app dropdowns may not be populated yet: inject the value so it sticks
  for (const [id, key] of [["f-host", "host"], ["f-app", "app"]]) {
    const v = p.get(key) || "";
    if (v && ![...$(id).options].some(o => o.value === v))
      $(id).insertAdjacentHTML("beforeend", `<option>${esc(v)}</option>`);
    $(id).value = v;
  }
  const range = p.get("range") || "900";
  if ([...$("h-range").options].some(o => o.value === range)) {
    state.hist.range = range;
    $("h-range").value = range;
  }
  $("h-custom").hidden = state.hist.range !== "custom";
  $("h-since").value = p.get("since") || "";
  $("h-until").value = p.get("until") || "";
  readFilters();
  const views = ["logs", "history", "dash", "hosts", "alerts", "settings"];
  return views.includes(view) ? view : "logs";
}

/* ---------------- view switching ---------------- */

let currentView = "logs";
function switchView(v) {
  currentView = v;
  $("drawer").classList.remove("open");
  stateToHash();
  updateRangeDeleteBtn();
  document.querySelectorAll("nav button").forEach(b =>
    b.classList.toggle("active", b.dataset.view === v));
  document.querySelectorAll(".view").forEach(s =>
    s.classList.toggle("active", s.id === "view-" + v));
  if (v === "history") loadHist(true);
  if (v === "dash" && state.lastStats) renderDash(state.lastStats);
  if (v === "dash") loadStats();
  if (v === "hosts") loadHosts();
  if (v === "alerts") loadAlerts();
  if (v === "settings") loadSettings();
  if (v === "settings") loadSvcLog();
}

/* ---------------- wiring ---------------- */

async function seedPulse() {
  try {
    const data = await (await fetch("/api/pulse")).json();
    if (Array.isArray(data) && data.length) state.secCounts = data.slice(-60);
    tickPulse(false);
  } catch { /* chart fills from the live stream instead */ }
}

async function initDisplaySettings() {
  try {
    const cfg = await (await fetch("/api/settings")).json();
    displayCfg = { tz: cfg.tz || "", time_format: cfg.time_format || "24",
                   date_format: cfg.date_format || "ymd" };
    buildTimeFmt();
    applyTheme(cfg.theme);
  } catch { /* fall back to defaults */ }
}

async function loadViews() {
  try {
    const views = await (await fetch("/api/views")).json();
    $("views-list").innerHTML = views.map(v => `
      <div style="display:flex;gap:4px">
        <button class="btn" style="flex:1;text-align:left;overflow:hidden;text-overflow:ellipsis"
                data-view-hash="${esc(v.hash)}" title="${esc(v.hash)}">${esc(v.name)}</button>
        <button class="btn danger" data-view-del="${v.id}" title="Delete saved view">×</button>
      </div>`).join("") ||
      '<div style="font-size:11px;color:var(--muted)">none yet</div>';
  } catch { /* non-fatal */ }
}
$("views-list").addEventListener("click", async e => {
  const hash = e.target.dataset.viewHash;
  if (hash) {
    location.hash = hash;   // hashchange handler applies + reloads
    return;
  }
  const del = e.target.dataset.viewDel;
  if (del) { await fetch("/api/views/" + del, { method: "DELETE" }); loadViews(); }
});
$("btn-save-view").addEventListener("click", async () => {
  readFilters(); stateToHash();
  const name = prompt("Name this view:", "");
  if (!name || !name.trim()) return;
  await fetch("/api/views", { method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ name: name.trim(), hash: location.hash.slice(1) || "logs" }) });
  loadViews();
});

buildSidebar();
loadViews();
currentView = hashToState();
initDisplaySettings().then(() => {
  switchView(currentView);
  loadHistory(false);
  seedPulse();
});
loadHosts();
loadStats();
connectStream();
setInterval(tickPulse, 1000);
setInterval(loadStats, 15000);
setInterval(() => { $("clock").textContent = new Date().toLocaleTimeString([], { hour12: false }); }, 1000);

let resizeTimer = null;
window.addEventListener("resize", () => {
  clearTimeout(resizeTimer);
  resizeTimer = setTimeout(() => drawDensity(lastHoverX), 100);
});
window.addEventListener("hashchange", () => {
  const v = hashToState();
  if (v !== currentView) switchView(v);   // switchView loads history itself
  else if (v === "history") loadHist(true);
  if (v === "logs") loadHistory(false);
});
document.querySelector("nav").addEventListener("click", e => {
  if (e.target.dataset.view) switchView(e.target.dataset.view);
});
$("btn-apply").addEventListener("click", () => {
  readFilters(); pending = []; skipped = 0; $("skip-note").textContent = "";
  updateRangeDeleteBtn();
  if (currentView === "history") { stateToHash(); loadHist(true); }
  else { loadHistory(false); switchView("logs"); }
  $("sidebar").classList.remove("open");
});
$("f-q").addEventListener("keydown", e => { if (e.key === "Enter") $("btn-apply").click(); });
$("btn-reset").addEventListener("click", () => {
  $("f-q").value = ""; $("f-fac").value = ""; $("f-host").value = ""; $("f-app").value = "";
  document.querySelectorAll("#f-sev input").forEach(i => i.checked = true);
  readFilters(); stateToHash();
  if (currentView === "history") loadHist(true); else loadHistory(false);
});
$("btn-pause").addEventListener("click", () => {
  state.paused = !state.paused;
  $("btn-pause").textContent = state.paused ? "Resume" : "Pause";
  $("btn-pause").classList.toggle("primary", state.paused);
});
$("log-body").addEventListener("click", e => {
  const tr = e.target.closest("tr");
  if (!tr) return;
  const entry = state.logsById.get(+tr.dataset.id);
  if (entry) openDrawer(entry);
});
$("hl-input").addEventListener("input", () => {
  setHighlight($("hl-input").value);
  clearTimeout(hlTimer);
  hlTimer = setTimeout(rehighlight, 120);  // debounce: up to 2000 rows x2 tables
});
$("drawer-body").addEventListener("click", async e => {
  if (e.target.id === "btn-context") {
    const anchor = state.logsById.get(+e.target.dataset.ctxId);
    if (!anchor) return;
    e.target.disabled = true;
    e.target.textContent = "Loading context…";
    const p = new URLSearchParams({
      host: anchor.host,
      since: (anchor.received_at - 30).toFixed(3),
      until: (anchor.received_at + 30).toFixed(3),
      limit: 400,
    });
    const { logs } = await (await fetch("/api/logs?" + p)).json();
    logs.reverse(); // oldest first, reads like a log file
    for (const l of logs) state.logsById.set(l.id, l);
    $("ctx-box").innerHTML = `
      <div class="f-label">Context — ${esc(anchor.host)}, ±30 s (${logs.length} entries)</div>
      <div style="max-height:280px;overflow-y:auto;border:1px solid var(--border);border-radius:4px;margin-bottom:12px">
        <table class="logs"><tbody>${logs.map(l => {
          const s = SEV[l.severity] || SEV[6];
          return `<tr data-id="${l.id}" class="${l.id === anchor.id ? "ctx-anchor" : ""}">
            <td class="rail" style="background:var(${s.c})"></td>
            <td class="t-time">${fmtT(l.received_at)}</td>
            <td class="t-app">${esc(l.app || "-")}</td>
            <td class="msg">${esc(l.message)}</td></tr>`;
        }).join("")}</tbody></table>
      </div>`;
    e.target.remove();
    const a = $("ctx-box").querySelector(".ctx-anchor");
    if (a) a.scrollIntoView({ block: "center" });
    return;
  }
  const tr = e.target.closest("#ctx-box tr");
  if (tr) {
    const entry = state.logsById.get(+tr.dataset.id);
    if (entry) openDrawer(entry);
  }
});
/* drawer resize: drag the left edge; width persists in this browser */
(() => {
  const drawer = $("drawer");
  const saved = +localStorage.getItem("drawerWidth");
  if (saved >= 380) drawer.style.width = Math.min(saved, innerWidth * 0.95) + "px";
  let dragging = false;
  $("drawer-grip").addEventListener("mousedown", e => {
    dragging = true;
    e.preventDefault();
    document.body.style.userSelect = "none";
  });
  window.addEventListener("mousemove", e => {
    if (!dragging) return;
    const w = Math.max(380, Math.min(innerWidth * 0.95, innerWidth - e.clientX));
    drawer.style.width = w + "px";
  });
  window.addEventListener("mouseup", () => {
    if (!dragging) return;
    dragging = false;
    document.body.style.userSelect = "";
    localStorage.setItem("drawerWidth", parseInt(drawer.style.width) || 520);
  });
})();
$("btn-drawer-close").addEventListener("click", () => $("drawer").classList.remove("open"));
document.addEventListener("keydown", e => { if (e.key === "Escape") $("drawer").classList.remove("open"); });
$("hosts-body").addEventListener("click", async e => {
  const delHost = e.target.dataset?.delHost;
  if (delHost) {
    if (!confirm(`Delete ALL stored logs for host "${delHost}"?\nThis cannot be undone.`)) return;
    const r = await (await fetch("/api/logs/delete", { method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ host: delHost }) })).json();
    alert(`Deleted ${(r.removed ?? 0).toLocaleString()} entries for ${delHost}.`);
    loadHosts(); loadStats();
    return;
  }
  const tr = e.target.closest("tr");
  if (!tr) return;
  $("f-host").value = tr.dataset.host;
  readFilters(); switchView("history");
});

/* History: delete the visible time range for the filtered host */
function updateRangeDeleteBtn() {
  $("h-del-range").hidden = currentView !== "history" || !state.filters.host;
}
$("h-del-range").addEventListener("click", async () => {
  const host = state.filters.host;
  if (!host) return;
  const w = histWindow();
  if (!confirm(`Delete logs of "${host}" between\n${fmtT(w.since)} and ${fmtT(w.until)}?\nThis cannot be undone.`)) return;
  const r = await (await fetch("/api/logs/delete", { method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ host, since: w.since, until: w.until }) })).json();
  alert(`Deleted ${(r.removed ?? 0).toLocaleString()} entries.`);
  loadHist(true); loadStats();
});
for (const [id, fmt] of [["btn-export-csv", "csv"], ["btn-export-json", "json"], ["btn-export-txt", "txt"]])
  $(id).addEventListener("click", () => {
    readFilters();
    location.href = "/api/export?format=" + fmt + "&" + histParams();
  });
$("btn-ack").addEventListener("click", async () => {
  if (!confirm("Acknowledge all alerts?")) return;
  await fetch("/api/alerts/ack", { method: "POST" });
  if (state.lastStats) state.lastStats.unacked_alerts = 0;
  refreshAlertBadgeCount(0); loadAlerts();
});
$("alerts-list").addEventListener("click", async e => {
  const ackBtn = e.target.closest("[data-ack-alert]");
  if (ackBtn) {
    e.stopPropagation();
    const id = ackBtn.dataset.ackAlert;
    await fetch("/api/alerts/ack/" + id, { method: "POST" });
    if (state.lastStats) state.lastStats.unacked_alerts = Math.max(0, (state.lastStats.unacked_alerts || 1) - 1);
    refreshAlertBadgeCount(state.lastStats?.unacked_alerts || 0);
    const el = ackBtn.closest(".alert-item");
    if (el) {
      const group = el.closest(".alert-host-group");
      el.remove();
      if (group && !group.querySelector(".alert-item")) group.remove();
    }
    if (!$("alerts-list").querySelector(".alert-item")) $("alerts-empty").hidden = false;
    return;
  }
  const hdr = e.target.closest(".alert-host-header");
  if (hdr) {
    const items = hdr.nextElementSibling;
    if (items) { items.hidden = !items.hidden; hdr.classList.toggle("open", !items.hidden); }
    return;
  }
  const alertEl = e.target.closest(".alert-item");
  if (alertEl) {
    try {
      const a = JSON.parse(alertEl.dataset.alert);
      openAlertDrawer(a);
    } catch {}
  }
});
$("btn-rule-add").addEventListener("click", async () => {
  const name = $("r-name").value.trim();
  if (!name) { $("r-name").focus(); return; }
  await fetch("/api/rules", { method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      name, pattern: $("r-pattern").value, is_regex: $("r-regex").checked,
      max_severity: +$("r-sev").value, host: $("r-host").value, app: $("r-app").value,
    }) });
  $("r-name").value = ""; $("r-pattern").value = "";
  loadAlerts();
});
document.addEventListener("click", async e => {
  const id = e.target.dataset?.delRule;
  if (id) { await fetch("/api/rules/" + id, { method: "DELETE" }); loadAlerts(); }
});
$("btn-rebuild").addEventListener("click", async () => {
  if (!confirm("Rebuild all statistics from the stored logs?\nSafe to run any time; may take a while on very large databases.")) return;
  await fetch("/api/maintenance/rebuild-stats", { method: "POST" });
  alert("Rebuild started in the background. Watch the service log for completion.");
});
$("btn-clear").addEventListener("click", async () => {
  if (!confirm("Delete ALL stored logs and alerts? This cannot be undone.")) return;
  await fetch("/api/logs/clear", { method: "POST" });
  $("log-body").innerHTML = ""; state.logsById.clear(); pending = []; skipped = 0; $("skip-note").textContent = "";
  updateCount(); loadStats(); $("log-empty").hidden = false;
});
$("btn-filters").addEventListener("click", () => $("sidebar").classList.toggle("open"));
$("btn-theme").addEventListener("click", async () => {
  const next = document.documentElement.dataset.theme === "light" ? "dark" : "light";
  applyTheme(next);
  fetch("/api/settings", { method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ theme: next }) });
});
$("btn-save-display").addEventListener("click", async () => {
  displayCfg = { tz: $("s-tz").value, time_format: $("s-clock").value,
                 date_format: $("s-date").value };
  await fetch("/api/settings", { method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify(displayCfg) });
  buildTimeFmt();
  loadSettings();          // re-render server-time row in the new format
  loadHistory(false);      // live backlog re-renders with new timestamps
});
$("btn-save-retention").addEventListener("click", async () => {
  await fetch("/api/settings", { method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ retention_days: +$("s-days").value,
                           compress_after_days: +$("s-compress").value }) });
  loadSettings(); loadStats();
});
$("btn-sr-add").addEventListener("click", async () => {
  const days = +$("sr-days").value;
  if (!days) { $("sr-days").focus(); return; }
  await fetch("/api/retention/severities", { method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ severity: +$("sr-sev").value, days }) });
  $("sr-days").value = "";
  loadSettings();
});
$("btn-save-fw").addEventListener("click", async () => {
  await fetch("/api/settings", { method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      forward_enabled: $("fw-on").checked ? "1" : "0",
      forward_host: $("fw-host").value.trim(),
      forward_port: +$("fw-port").value || 514,
      forward_proto: $("fw-proto").value,
      forward_min_severity: +$("fw-sev").value,
    }) });
  loadSettings();
});
$("btn-save-allow").addEventListener("click", async () => {
  await fetch("/api/settings", { method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ allow_cidrs: $("s-allow").value.trim() }) });
  loadSettings();
});
$("btn-hr-add").addEventListener("click", async () => {
  const host = $("hr-host").value.trim(), days = +$("hr-days").value;
  if (!host || !days) { (!host ? $("hr-host") : $("hr-days")).focus(); return; }
  await fetch("/api/retention/hosts", { method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ host, days }) });
  $("hr-host").value = ""; $("hr-days").value = "";
  loadSettings();
});
document.addEventListener("click", async e => {
  const host = e.target.dataset?.delHr;
  if (host) {
    await fetch("/api/retention/hosts?host=" + encodeURIComponent(host), { method: "DELETE" });
    loadSettings();
  }
  const sev = e.target.dataset?.delSr;
  if (sev !== undefined) {
    await fetch("/api/retention/severities?severity=" + sev, { method: "DELETE" });
    loadSettings();
  }
});
