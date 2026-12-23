// Browser tests for the web UI: the real static/ files in headless Chrome,
// with a small stand-in for the API. Run from the project folder:
//
//   docker run --rm -v "$PWD:/w:ro" -e NODE_PATH=/usr/src/app/node_modules \
//     --entrypoint node zenika/alpine-chrome:with-puppeteer /w/scripts/ui_test.js
"use strict";
const http = require("http"), fs = require("fs"), path = require("path");
const puppeteer = require("puppeteer");
const STATIC = path.join(__dirname, "..", "static");
const sleep = ms => new Promise(r => setTimeout(r, ms));

/* ---- stand-in API: one message per second, forever ---- */
const seen = { logs: [], deletes: [] };
let delay = 0;
const EVIL = 'x&quot;,&quot;id&quot;:&quot;<img src=x onerror=window.pwned=1>';
const row = (t, q) => ({ id: t * 1e6, received_at: t, ts: null, host: "web01", app: "app", procid: "",
  msgid: "", facility: 1, severity: 6, proto: "udp", src_ip: "10.0.0.1", message: `${q || "tick"} ${t}`, structured: null });
const api = {
  "/api/logs": p => {
    const now = Math.floor(Date.now() / 1000);
    let t = Math.min(now, Math.floor(+(p.get("until") || now)));
    if (p.get("before_ts")) t = Math.min(t, +p.get("before_ts") - 1);
    const since = +(p.get("since") || 0), logs = [];
    for (; t >= since && logs.length < +(p.get("limit") || 100); t--) logs.push(row(t, p.get("q")));
    return { logs };
  },
  "/api/histogram": p => {
    const since = +p.get("since"), until = +p.get("until"), n = +p.get("buckets") || 120, width = (until - since) / n;
    return { since, until, width, total: until - since,
      buckets: Array.from({ length: n }, () => ({ err: 0, warn: 0, info: Math.round(width) })) };
  },
  "/api/hosts": () => [{ host: "web01", c: 1, avg_per_min: 60, worst: 6, last_seen: Date.now() / 1000 }],
  "/api/apps": () => ["app"], "/api/views": () => [], "/api/rules": () => [], "/api/pulse": () => [],
  "/api/settings": () => ({ theme: "dark" }),
  "/api/stats": () => ({ total: 1, unacked_alerts: 1, by_severity: {}, last_hour: 1, top_hosts: [], top_apps: [],
    dropped: 0, queue_depth: 0, timeline: [] }),
  "/api/alerts": () => [{ id: 5, rule_name: "rule", message: EVIL, host: "web01", app: "app", severity: 3,
    created_at: 1798000000, last_at: 1798000000, count: 1, log_id: 9, acked: 0 }],
};
const server = http.createServer((req, res) => {
  const u = new URL(req.url, "http://x");
  if (u.pathname === "/api/stream") { res.writeHead(200, { "Content-Type": "text/event-stream" }); res.write(":\n\n"); return; }
  if (u.pathname === "/api/logs/delete") {
    let b = ""; req.on("data", d => b += d);
    req.on("end", () => { seen.deletes.push(JSON.parse(b)); res.end('{"ok":true,"deleted":1}'); });
    return;
  }
  if (api[u.pathname]) {
    const body = JSON.stringify(api[u.pathname](u.searchParams));
    if (u.pathname === "/api/logs") seen.logs.push(u.searchParams);
    setTimeout(() => { res.writeHead(200, { "Content-Type": "application/json" }); res.end(body); },
      u.pathname === "/api/logs" ? delay : 0);
    return;
  }
  const f = path.join(STATIC, u.pathname === "/" ? "index.html" : u.pathname.replace(/^\/static\//, ""));
  if (!fs.existsSync(f)) { res.writeHead(404); res.end(); return; }
  res.writeHead(200, { "Content-Type": { ".html": "text/html", ".css": "text/css", ".js": "text/javascript" }[path.extname(f)] });
  res.end(fs.readFileSync(f));
});

/* ---- helpers that run in the page ---- */
const rows = page => page.evaluate(() => [...document.querySelectorAll("#h-body tr[data-id]")]
  .map(r => ({ t: +r.dataset.id / 1e6, msg: r.querySelector(".msg").dataset.raw })));
async function until(what, fn, ms = 5000) {
  for (const end = Date.now() + ms; Date.now() < end; await sleep(25)) if (await fn()) return;
  throw new Error("timed out: " + what);
}
const eq = (what, got, want) => { if (got !== want) throw new Error(`${what}: got ${got}, want ${want}`); };
const near = (what, got, want, tol = 2) => {
  if (!(Math.abs(got - want) <= tol)) throw new Error(`${what}: got ${got}, want about ${want}`); };
async function openHistory(page) {
  await page.click('nav button[data-view="history"]');
  await until("first page of History", async () => (await rows(page)).length === 600);
  await sleep(150);
}
async function jump(page, text) {
  await page.$eval("#h-jump", (e, v) => { e.value = v; }, text);
  await page.focus("#h-jump");
  await page.keyboard.press("Enter");
}
const last = a => a[a.length - 1];

/* ---- tests ---- */
const tests = {
  "Load more keeps the rows already shown": async page => {
    await openHistory(page);
    const before = await rows(page);
    await page.click("#h-more");
    await until("second page", async () => (await rows(page)).length > 600 || last(await rows(page))?.t < last(before).t);
    const after = await rows(page);
    eq("rows", after.length, 1200);
    eq("first row", after[0].t, before[0].t);
    for (let i = 1; i < after.length; i++) eq("row " + i, after[i].t, after[i - 1].t - 1);
  },
  "Delete covers the time range on screen after a jump": async page => {
    await page.select("#f-host", "web01");
    await page.click("#btn-apply");
    await openHistory(page);
    await jump(page, "-30m");
    await until("jump", async () => { const r = await rows(page); return r.length === 600 && r[0].t < Date.now() / 1000 - 1700; });
    let asked = "";
    page.on("dialog", d => { asked = asked || d.message(); d.accept().catch(() => {}); }); // the page may be closing
    const shown = last(seen.logs), newest = (await rows(page))[0].t;
    await page.click("#h-del-range");
    await until("delete request", () => seen.deletes.length === 1);
    near("deleted until", seen.deletes[0].until, +shown.get("until"));
    near("deleted since", seen.deletes[0].since, +shown.get("since"));
    near("newest row shown", newest, seen.deletes[0].until, 5);
    if (!asked.includes("web01")) throw new Error("no confirmation: " + asked);
  },
  "A filter set while History loads is applied": async page => {
    await openHistory(page);
    delay = 700;
    await page.click('.h-pill[data-range="21600"]');
    await sleep(100);
    await page.$eval("#f-q", e => { e.value = "needle"; });
    await page.click("#btn-apply");
    await sleep(2000);
    const r = await rows(page);
    eq("rows", r.length, 600);
    eq("rows without the search text", r.filter(x => !x.msg.startsWith("needle")).length, 0);
  },
  "Jumping works in a custom range": async page => {
    await openHistory(page);
    const now = Math.floor(Date.now() / 1000), local = t => {
      const d = new Date(t * 1000), p = n => String(n).padStart(2, "0");
      return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}T${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
    };
    await page.click("#h-custom-toggle");
    await page.$eval("#h-since", (e, v) => { e.value = v; }, local(now - 4 * 3600));
    await page.$eval("#h-until", (e, v) => { e.value = v; }, local(now - 3600));
    await page.click("#h-apply");
    await until("custom range", async () => { const r = await rows(page); return r.length === 600 && Math.abs(r[0].t - (now - 3600)) < 3; });
    await sleep(150);
    await jump(page, "-2h");
    await sleep(500);
    const r = await rows(page);
    near("newest row after the jump", r[0].t, now - 2 * 3600, 5);
    near("range start", +last(seen.logs).get("since"), now - 4 * 3600);
  },
  "Alert text cannot inject anything": async page => {
    await page.click('nav button[data-view="alerts"]');
    await until("alert", () => page.$(".alert-host-header"));
    await page.click(".alert-host-header");
    await page.click(".alert-item b");
    await until("drawer", () => page.$("#drawer.open"));
    await sleep(300);
    eq("script ran", await page.evaluate(() => window.pwned), undefined);
    eq("injected elements", await page.$$eval("#drawer-body img", a => a.length), 0);
    eq("message shown", await page.$eval("#drawer-body pre.raw", e => e.textContent), EVIL);
    if (!(await page.$eval("#drawer-body", e => e.textContent)).match(/Alert ID\s*5\s/)) throw new Error("alert id is not 5");
  },
};

(async () => {
  await new Promise(r => server.listen(0, "127.0.0.1", r));
  const url = `http://127.0.0.1:${server.address().port}/`;
  const browser = await puppeteer.launch({ executablePath: process.env.CHROME || "/usr/bin/chromium-browser",
    args: ["--no-sandbox", "--disable-dev-shm-usage"] });
  let failed = 0;
  for (const [name, fn] of Object.entries(tests)) {
    seen.logs.length = seen.deletes.length = delay = 0;
    const page = await browser.newPage();
    const errors = [];
    page.on("pageerror", e => errors.push(e.message));
    try {
      await page.setViewport({ width: 1400, height: 800 });
      await page.goto(url, { waitUntil: "load" });
      await until("host list", () => page.$('#f-host option:nth-child(2)'));
      await fn(page);
      if (errors.length) throw new Error("page errors: " + errors.join("; "));
      console.log("ok    " + name);
    } catch (e) { failed++; console.log("FAIL  " + name + "\n      " + e.message); }
    await page.close();
  }
  await browser.close();
  console.log(failed ? `${failed} failed` : "all passed");
  process.exit(failed ? 1 : 0);
})();
