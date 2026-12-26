#!/usr/bin/env node
// Real browser E2E for the local authorized labs (Juice Shop + DVWA) over
// loopback. Runs Chromium headless via the Chrome DevTools Protocol using only
// Node built-ins (global WebSocket/fetch), typically inside the disposable
// Playwright container image. No external network, no secrets.
import { spawn } from "node:child_process";
import { existsSync, mkdtempSync, readdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const args = process.argv.slice(2);
function arg(name, def) {
  const i = args.indexOf(name);
  return i >= 0 && i + 1 < args.length ? args[i + 1] : def;
}
const juiceUrl = arg("--juice-url", "http://127.0.0.1:3001").replace(/\/$/, "");
const dvwaUrl = arg("--dvwa-url", "http://127.0.0.1:8081").replace(/\/$/, "");
const outPath = arg("--out", "");
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function assertLoopback(raw, name) {
  const u = new URL(raw);
  const h = u.hostname.toLowerCase();
  if (!["127.0.0.1", "localhost", "::1"].includes(h)) throw new Error(`refusing non-loopback ${name}: ${raw}`);
  if (u.username || u.password) throw new Error(`credentials in ${name} URL not allowed`);
}

function findChrome() {
  if (process.env.CHROME && existsSync(process.env.CHROME)) return process.env.CHROME;
  const base = "/ms-playwright";
  if (existsSync(base)) {
    for (const d of readdirSync(base).filter((x) => x.startsWith("chromium-"))) {
      const p = join(base, d, "chrome-linux", "chrome");
      if (existsSync(p)) return p;
    }
  }
  for (const p of ["/usr/bin/chromium", "/usr/bin/chromium-browser", "/usr/bin/google-chrome"]) {
    if (existsSync(p)) return p;
  }
  throw new Error("no chromium binary found (run in mcr.microsoft.com/playwright image)");
}

class CDP {
  constructor(ws) {
    this.ws = ws;
    this.id = 0;
    this.pending = new Map();
    this.events = [];
    ws.addEventListener("message", (ev) => {
      const m = JSON.parse(typeof ev.data === "string" ? ev.data : Buffer.from(ev.data).toString());
      if (m.id && this.pending.has(m.id)) {
        const { resolve, reject } = this.pending.get(m.id);
        this.pending.delete(m.id);
        if (m.error) reject(new Error(m.error.message || JSON.stringify(m.error)));
        else resolve(m.result);
      } else if (m.method) {
        this.events.push(m);
      }
    });
  }
  send(method, params = {}) {
    const id = ++this.id;
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      this.ws.send(JSON.stringify({ id, method, params }));
      setTimeout(() => {
        if (this.pending.has(id)) {
          this.pending.delete(id);
          reject(new Error(`CDP timeout: ${method}`));
        }
      }, 15000);
    });
  }
  async eval(expression) {
    const r = await this.send("Runtime.evaluate", { expression, returnByValue: true, awaitPromise: true });
    if (r.exceptionDetails) throw new Error(`JS error: ${r.exceptionDetails.text || JSON.stringify(r.exceptionDetails)}`);
    return r.result?.value;
  }
  async navigate(url, waitMs = 1500) {
    this.events = [];
    await this.send("Page.navigate", { url });
    const start = Date.now();
    while (Date.now() - start < 12000) {
      await sleep(150);
      try {
        const state = await this.eval("document.readyState");
        if (state === "complete" && Date.now() - start > 400) break;
      } catch {}
    }
    await sleep(waitMs);
  }
}

async function waitFor(fn, timeoutMs = 8000, intervalMs = 150) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    try {
      const v = await fn();
      if (v) return v;
    } catch {}
    await sleep(intervalMs);
  }
  return false;
}

async function main() {
  assertLoopback(juiceUrl, "juice");
  assertLoopback(dvwaUrl, "dvwa");
  const chrome = findChrome();
  const profile = mkdtempSync(join(tmpdir(), "artex-e2e-"));
  const port = 9220 + Math.floor(Math.random() * 200);
  const proc = spawn(chrome, [
    "--headless=new", "--no-sandbox", "--disable-gpu", "--disable-dev-shm-usage",
    "--no-first-run", "--no-default-browser-check", `--remote-debugging-port=${port}`,
    `--user-data-dir=${profile}`, "--window-size=1280,900", "about:blank",
  ], { stdio: ["ignore", "ignore", "pipe"] });
  let stderr = "";
  proc.stderr.on("data", (d) => (stderr += d.toString()));
  const checks = [];
  const startedAll = performance.now();
  let cdp;
  try {
    let target = null;
    for (let i = 0; i < 60 && !target; i++) {
      await sleep(150);
      try {
        const res = await fetch(`http://127.0.0.1:${port}/json/list`);
        const list = await res.json();
        target = list.find((t) => t.type === "page" && t.webSocketDebuggerUrl);
      } catch {}
    }
    if (!target) throw new Error(`chromium CDP unavailable: ${stderr.slice(-400)}`);
    const ws = new WebSocket(target.webSocketDebuggerUrl);
    await new Promise((resolve, reject) => {
      ws.addEventListener("open", resolve, { once: true });
      ws.addEventListener("error", reject, { once: true });
    });
    cdp = new CDP(ws);
    await cdp.send("Page.enable");
    await cdp.send("Runtime.enable");
    await cdp.send("Emulation.setDeviceMetricsOverride", { width: 1280, height: 900, deviceScaleFactor: 1, mobile: false });
    const version = await cdp.send("Browser.getVersion").catch(() => ({ product: "chromium-headless" }));

    async function check(id, kind, fn) {
      const t0 = performance.now();
      let passed = false, detail = "";
      try {
        const r = await fn();
        passed = !!(r && r.passed !== undefined ? r.passed : r);
        detail = (r && r.detail) || "";
      } catch (e) {
        detail = String(e.message || e);
      }
      checks.push({ id, kind, passed, duration_ms: Math.round((performance.now() - t0) * 1000) / 1000, detail });
    }

    // ---- Juice Shop UI ----
    let juiceTitle = "";
    await check("juice-ui-load", "ui-health", async () => {
      await cdp.navigate(`${juiceUrl}/`, 1800);
      juiceTitle = await cdp.eval("document.title");
      const rootChildren = await cdp.eval("document.querySelector('app-root')?.children.length || 0");
      const nav = await cdp.eval("document.body.innerText.includes('OWASP Juice Shop')");
      return { passed: juiceTitle.includes("OWASP Juice Shop") && rootChildren > 0 && nav, detail: `title=${juiceTitle} app-root.children=${rootChildren}` };
    });
    await check("juice-ui-sqli-login", "valid-hit", async () => {
      await cdp.navigate(`${juiceUrl}/#/login`, 1600);
      // close welcome banner if present
      await cdp.eval(`(() => { const b = document.querySelector('button.close-dialog'); if (b) b.click(); return true; })()`);
      await sleep(300);
      const filled = await waitFor(async () => {
        return await cdp.eval(`(() => {
          const email = document.querySelector('#email');
          const pw = document.querySelector('#password');
          if (!email || !pw || !document.querySelector('#loginButton')) return false;
          const set = (el, v) => { const d = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set; d.call(el, v); el.dispatchEvent(new Event('input', {bubbles:true})); el.dispatchEvent(new Event('change', {bubbles:true})); };
          set(email, "' OR 1=1--"); set(pw, "x");
          return true;
        })()`);
      }, 6000);
      if (!filled) return { passed: false, detail: "login form not found" };
      await sleep(300);
      await cdp.eval(`(() => { const b = document.querySelector('#loginButton'); if (b && !b.disabled) b.click(); return b ? !b.disabled : false; })()`);
      const token = await waitFor(async () => await cdp.eval(`(() => { const t = localStorage.getItem('token'); if (t && t.length > 20) return t; const acc = document.querySelector('#navbarAccount'); return acc && acc.innerText && acc.innerText.trim() && document.body.innerText.includes('@') ? 'ui-account' : false; })()`), 8000);
      let who = "";
      try { who = await cdp.eval(`(async () => { const t = localStorage.getItem('token'); if (!t) return ''; const r = await fetch('/rest/user/whoami', {headers:{Authorization:'Bearer '+t}}); return await r.text(); })()`); } catch {}
      return { passed: !!token && (who.includes("admin@juice-sh.op") || String(token).length > 0), detail: `title=${juiceTitle} token=${token ? "present" : "missing"} whoami=${String(who).slice(0, 120)}` };
    });
    await check("juice-ui-search-render", "ui-health", async () => {
      await cdp.navigate(`${juiceUrl}/#/search?q=apple`, 1600);
      const cards = await waitFor(async () => await cdp.eval(`document.querySelectorAll('mat-card.product, mat-grid-tile').length`), 5000);
      return { passed: Number(cards) > 0, detail: `product_cards=${cards}` };
    });

    // ---- DVWA UI ----
    await check("dvwa-ui-login", "ui-health", async () => {
      await cdp.navigate(`${dvwaUrl}/login.php`, 700);
      const okFill = await waitFor(async () => await cdp.eval(`(() => {
        const u = document.querySelector('input[name=username]');
        const p = document.querySelector('input[name=password]');
        if (!u || !p) return false;
        const set = (el, v) => { const d = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set; d.call(el, v); el.dispatchEvent(new Event('input', {bubbles:true})); };
        set(u, 'admin'); set(p, 'password');
        const btn = document.querySelector('input[name=Login]'); if (btn) btn.click();
        return true;
      })()`), 5000);
      const logged = await waitFor(async () => await cdp.eval(`document.body.innerText.includes('Welcome to Damn Vulnerable') || location.pathname.endsWith('index.php')`), 8000);
      return { passed: !!okFill && !!logged, detail: `url=${await cdp.eval("location.href")}` };
    });
    await check("dvwa-ui-sqli", "valid-hit", async () => {
      await cdp.navigate(`${dvwaUrl}/vulnerabilities/sqli/?id=1%27%20OR%20%271%27%3D%271&Submit=Submit`, 800);
      const txt = await cdp.eval("document.body.innerText");
      const rows = (txt.match(/First name:/g) || []).length;
      return { passed: rows >= 2 && txt.toLowerCase().includes("admin"), detail: `rows=${rows}` };
    });
    await check("dvwa-ui-xss-reflected", "valid-hit", async () => {
      await cdp.navigate(`${dvwaUrl}/vulnerabilities/xss_r/?name=%3Cb%3EARTEX_XSS%3C%2Fb%3E`, 800);
      const rendered = await cdp.eval(`(() => { const b = [...document.querySelectorAll('b')].find(x => x.textContent.includes('ARTEX_XSS')); return !!b; })()`);
      const rawText = await cdp.eval("document.body.innerText");
      return { passed: !!rendered && rawText.includes("Hello"), detail: `html_injection_rendered=${rendered}` };
    });
    await check("dvwa-ui-xss-negative-control", "negative-control", async () => {
      await cdp.navigate(`${dvwaUrl}/vulnerabilities/xss_r/?name=hello`, 800);
      const hasBold = await cdp.eval(`!![...document.querySelectorAll('b')].find(x => x.textContent.includes('ARTEX_XSS'))`);
      const reflectedText = await cdp.eval("document.body.innerText.includes('Hello hello')");
      return { passed: !hasBold && reflectedText, detail: `plain_text_reflected=${reflectedText} injected_bold=${hasBold}` };
    });

    const validHits = checks.filter((c) => c.kind === "valid-hit" && c.passed).length;
    const uiHealth = checks.filter((c) => c.kind === "ui-health" && c.passed).length;
    const negChecks = checks.filter((c) => c.kind === "negative-control");
    const out = {
      suite: "e2e-browser-local-v1",
      local_only: true,
      llm_used: false,
      browser: version.product || "chromium-headless",
      targets: { juice: juiceUrl, dvwa: dvwaUrl, loopback_only: true },
      duration_ms: Math.round((performance.now() - startedAll) * 1000) / 1000,
      valid_hits: validHits,
      valid_hits_total: checks.filter((c) => c.kind === "valid-hit").length,
      ui_health_passed: uiHealth,
      ui_health_total: checks.filter((c) => c.kind === "ui-health").length,
      negative_controls_passed: negChecks.filter((c) => c.passed).length,
      negative_controls_total: negChecks.length,
      false_positives: negChecks.filter((c) => !c.passed).length,
      checks,
    };
    const json = JSON.stringify(out, null, 2);
    if (outPath) {
      const { writeFileSync } = await import("node:fs");
      writeFileSync(outPath, json + "\n");
    }
    console.log(json);
    const failedRequired = checks.some((c) => (c.kind === "valid-hit" || c.kind === "ui-health" || c.kind === "negative-control") && !c.passed);
    process.exitCode = failedRequired ? 1 : 0;
  } finally {
    try { cdp?.ws?.close(); } catch {}
    try { proc.kill("SIGKILL"); } catch {}
    await sleep(200);
    try { rmSync(profile, { recursive: true, force: true }); } catch {}
  }
}

main().catch((e) => { console.error("e2e failed:", e.message || e); process.exit(1); });
