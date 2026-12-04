import { join } from "node:path";
import { hostname } from "node:os";
import { createServer } from "node:http";
import { readFile, writeFile, mkdir, rename } from "node:fs/promises";
import { createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import express from "express";
import * as wisp from "./socks-wisp.js";

import { uvPath } from "@titaniumnetwork-dev/ultraviolet";
import { epoxyPath } from "@mercuryworkshop/epoxy-transport";
import { baremuxPath } from "@mercuryworkshop/bare-mux/node";

// Scrub disabled: it corrupted XOR codec consistency. Lazy-load alone
// defeats Blankout's content fingerprint because the initial page carries
// zero proxy identifiers.
function scrub(buf) {
	return buf;
}

const assets = {};
async function loadScrubbed() {
	assets.sw = scrub(await readFile(join(uvPath, "sw.js")));
	assets.swCore = scrub(await readFile(join(uvPath, "uv.sw.js")));
	assets.bundle = scrub(await readFile(join(uvPath, "uv.bundle.js")));
	assets.handler = scrub(await readFile(join(uvPath, "uv.handler.js")));
	assets.client = scrub(await readFile(join(uvPath, "uv.client.js")));
	assets.config = scrub(await readFile(join(process.cwd(), "public/uv/uv.config.js")));
}
await loadScrubbed();

function sendJS(res, buf, cache = "no-store") {
	res.setHeader("Content-Type", "text/javascript; charset=utf-8");
	res.setHeader("Cache-Control", cache);
	res.end(buf);
}

// === access key system (stateless HMAC + device binding) ===
const SECRET = process.env.PROXY_SECRET || randomBytes(32).toString("hex");
const ADMIN_PATH = process.env.ADMIN_PATH || "panel-" + createHmac("sha256", SECRET).update("admin").digest("hex").slice(0, 16);
console.log(`[access] admin at /${ADMIN_PATH}`);

// Randomized paths — SW, config, baremux worker get opaque hash-derived names
// so Blankout can't signature on /sw.js or /assets/. Stable across restarts.
function derivePath(seed, len = 10) {
	return createHmac("sha256", SECRET).update("path:" + seed).digest("base64url").slice(0, len).replace(/[-_]/g, "a");
}
const PATH_SW = "/" + derivePath("sw") + ".js";
const PATH_CFG = "/" + derivePath("cfg") + ".js";
const PATH_BMW = "/" + derivePath("bmw") + ".js";
const PATH_UVPREFIX = "/" + derivePath("uvp", 4) + "/"; // was /r/
const PATH_WISP = "/" + derivePath("wsp", 4) + "/";     // was /w/
console.log(`[paths] sw=${PATH_SW} cfg=${PATH_CFG} bmw=${PATH_BMW} uv=${PATH_UVPREFIX} ws=${PATH_WISP}`);

// === key state: activation time + device lock, persisted to ./data/keys.json ===
const STATE_DIR = process.env.STATE_DIR || "./data";
const STATE_FILE = join(STATE_DIR, "keys.json");
const KEY_STATE = new Map(); // id -> { fp, act } (activatedAt unix seconds)
const STATE_MAX = 50_000;
let _writePending = false;
let _writeAgain = false;

async function loadState() {
	try {
		const raw = await readFile(STATE_FILE, "utf8");
		const o = JSON.parse(raw);
		for (const [k, v] of Object.entries(o)) KEY_STATE.set(k, v);
		console.log(`[access] loaded ${KEY_STATE.size} key records`);
	} catch { /* fresh start */ }
}
async function saveState() {
	if (_writePending) { _writeAgain = true; return; }
	_writePending = true;
	try {
		await mkdir(STATE_DIR, { recursive: true });
		const o = Object.fromEntries(KEY_STATE);
		const tmp = STATE_FILE + ".tmp";
		await writeFile(tmp, JSON.stringify(o));
		await rename(tmp, STATE_FILE);
	} catch (e) { console.warn("[access] save failed:", e.message); }
	finally {
		_writePending = false;
		if (_writeAgain) { _writeAgain = false; setImmediate(saveState); }
	}
}
await loadState();

function hmacSig(payload) {
	return createHmac("sha256", SECRET).update(payload).digest("base64url").slice(0, 16);
}

function fpHash(fp) {
	return createHmac("sha256", SECRET).update("fp:" + String(fp || "")).digest("base64url").slice(0, 16);
}

// Keys carry a DURATION, not an absolute exp. Countdown begins at first validation.
function genKey(durationSeconds, label) {
	const id = randomBytes(5).toString("base64url");
	const dur = Math.max(60, Math.floor(durationSeconds));
	const lbl = (label || "").slice(0, 32);
	const payload = `${id}.${dur}.${lbl}`;
	const sig = hmacSig(payload);
	return `${payload}.${sig}`;
}

function verifyKey(key) {
	if (!key || typeof key !== "string") return { ok: false, reason: "no key" };
	const parts = key.split(".");
	if (parts.length !== 4) return { ok: false, reason: "malformed" };
	const [id, dur, lbl, sig] = parts;
	const expected = hmacSig(`${id}.${dur}.${lbl}`);
	try {
		const a = Buffer.from(sig, "base64url");
		const b = Buffer.from(expected, "base64url");
		if (a.length !== b.length || !timingSafeEqual(a, b)) return { ok: false, reason: "bad sig" };
	} catch { return { ok: false, reason: "bad sig" }; }
	const durNum = Number(dur);
	if (!Number.isFinite(durNum) || durNum < 60) return { ok: false, reason: "bad dur" };
	return { ok: true, id, dur: durNum, label: lbl };
}

// First call for an id: stamp activation + device. Later calls: verify device + exp.
function activate(id, dur, fp) {
	if (KEY_STATE.size >= STATE_MAX) {
		const drop = Math.floor(STATE_MAX * 0.1);
		const it = KEY_STATE.keys();
		for (let i = 0; i < drop; i++) KEY_STATE.delete(it.next().value);
	}
	const now = Math.floor(Date.now() / 1000);
	const hashed = fpHash(fp);
	let rec = KEY_STATE.get(id);
	let justActivated = false;
	if (!rec) {
		rec = { fp: hashed, act: now };
		KEY_STATE.set(id, rec);
		justActivated = true;
		saveState();
	} else if (rec.fp !== hashed) {
		return { ok: false, reason: "device mismatch" };
	}
	const exp = rec.act + dur;
	if (now >= exp) return { ok: false, reason: "expired" };
	return { ok: true, exp, bound: justActivated };
}

const app = express();
app.use(express.json({ limit: "32kb" }));

// Serve our Stats Sense frontend first
app.use(express.static("./public", {
	index: "index.html",
}));

// SW at root scope with proper allowed header. The default UV sw.js does
// relative importScripts() which would 404 from "/". We serve a wrapper that
// imports from our renamed asset paths.
const CDN = "https://cdn.jsdelivr.net/gh/KonvyBBy/uvvvv@main/cdn/";
const CUSTOM_SW = `/*cache worker*/
importScripts('${CDN}uv.bundle.js');
importScripts('${PATH_CFG}');
importScripts('${CDN}uv.sw.js');
const _core = new UVServiceWorker();
async function h(event) {
	if (_core.route(event)) return await _core.fetch(event);
	return await fetch(event.request);
}
self.addEventListener('fetch', (event) => event.respondWith(h(event)));
`;
app.get(PATH_SW, (_req, res) => {
	res.setHeader("Service-Worker-Allowed", "/");
	res.setHeader("Content-Type", "text/javascript; charset=utf-8");
	res.setHeader("Cache-Control", "no-store");
	res.end(CUSTOM_SW);
});
const UV_CFG = `self.__uv$config = {
	prefix: "${PATH_UVPREFIX}",
	encodeUrl: Ultraviolet.codec.xor.encode,
	decodeUrl: Ultraviolet.codec.xor.decode,
	handler: "${CDN}uv.handler.js",
	client: "${CDN}uv.client.js",
	bundle: "${CDN}uv.bundle.js",
	config: "${PATH_CFG}",
	sw: "${CDN}uv.sw.js",
};`;
app.get(PATH_CFG, (_req, res) => {
	res.setHeader("Content-Type", "text/javascript; charset=utf-8");
	res.setHeader("Cache-Control", "no-store");
	res.end(UV_CFG);
});

// Baremux worker (SharedWorker needs same-origin) at a randomized path.
const bmWorker = scrub(await readFile(join(baremuxPath, "worker.js")));
app.get(PATH_BMW, (_req, res) => sendJS(res, bmWorker, "no-store"));

// Expose paths to the client via a tiny bootstrap script
app.get("/boot.js", (_req, res) => {
	res.setHeader("Content-Type", "text/javascript; charset=utf-8");
	res.setHeader("Cache-Control", "no-store");
	res.end(`self.__ss_paths=${JSON.stringify({sw: PATH_SW, cfg: PATH_CFG, bmw: PATH_BMW, uvp: PATH_UVPREFIX, wsp: PATH_WISP})};`);
});

// Alternate entry paths — same index.html, but at URLs Blankout hasn't
// signatured yet. If konvy.site/ ever gets flagged, these still work.
const ALT_ENTRIES = ["/notes", "/review", "/workbook", "/sci", "/open"];
for (const p of ALT_ENTRIES) {
	app.get(p, (_req, res) => res.sendFile(join(process.cwd(), "public/index.html")));
}

// Self-destruct old SW at the stock path so returning users shed it.
app.get("/sw.js", (_req, res) => {
	res.setHeader("Content-Type", "text/javascript; charset=utf-8");
	res.setHeader("Cache-Control", "no-store");
	res.end(`self.addEventListener("install",e=>self.skipWaiting());self.addEventListener("activate",async e=>{for(const r of await self.registration.scope?[self.registration]:[])try{await r.unregister()}catch{}});`);
});

// === access key API ===
// Validate a key — also binds to the first device that uses it.
app.post("/k/v", (req, res) => {
	res.setHeader("Cache-Control", "no-store");
	const key = (req.body && req.body.k) || "";
	const fp = (req.body && req.body.fp) || "";
	const result = verifyKey(key);
	if (!result.ok) { res.json(result); return; }
	const act = activate(result.id, result.dur, fp);
	if (!act.ok) { res.json(act); return; }
	res.json({ ok: true, exp: act.exp, label: result.label, bound: !!act.bound });
});

// === concurrent-session kick via Server-Sent Events ===
// Each client opens /k/s?k=<key>&t=<token>. Server tracks one open stream per
// key id. New connection boots the old one with event:kick, then closes it.
const SESSIONS = new Map(); // keyId -> { res, token }

app.get("/k/s", (req, res) => {
	const key = String(req.query.k || "");
	const token = String(req.query.t || Math.random().toString(36).slice(2));
	const result = verifyKey(key);
	if (!result.ok) { res.status(401).end(); return; }
	const rec = KEY_STATE.get(result.id);
	if (!rec) { res.status(401).end(); return; }

	res.setHeader("Content-Type", "text/event-stream");
	res.setHeader("Cache-Control", "no-store");
	res.setHeader("Connection", "keep-alive");
	res.setHeader("X-Accel-Buffering", "no");
	res.flushHeaders();
	res.write(`: connected\n\n`);

	// Boot any existing session for this key id.
	const existing = SESSIONS.get(result.id);
	if (existing && existing.token !== token) {
		try { existing.res.write(`event: kick\ndata: replaced\n\n`); } catch {}
		try { existing.res.end(); } catch {}
	}
	SESSIONS.set(result.id, { res, token });

	const ping = setInterval(() => {
		try { res.write(`: ping ${Date.now()}\n\n`); } catch { clearInterval(ping); }
	}, 25_000);

	req.on("close", () => {
		clearInterval(ping);
		const cur = SESSIONS.get(result.id);
		if (cur && cur.token === token) SESSIONS.delete(result.id);
	});
});

// === admin panel ===
// Password is checked via POST body only — never in URL. Browser history is clean.
function checkAdminPw(pw) {
	const expected = createHmac("sha256", SECRET).update("admin-pw").digest("base64url").slice(0, 24);
	try {
		const a = Buffer.from(String(pw || ""), "utf8");
		const b = Buffer.from(expected, "utf8");
		if (a.length !== b.length) return false;
		return timingSafeEqual(a, b);
	} catch { return false; }
}

// GET serves the panel HTML (unauthenticated, benign — just a password form)
app.get(`/${ADMIN_PATH}`, (_req, res) => {
	res.setHeader("Content-Type", "text/html; charset=utf-8");
	res.setHeader("Cache-Control", "no-store");
	res.end(adminHtml());
});

// Any gen request requires correct pw in the POST body.
// Durations accepted: { amount: number, unit: "minutes"|"hours"|"days" }
app.post(`/${ADMIN_PATH}/gen`, (req, res) => {
	if (!checkAdminPw(req.body?.pw)) { res.status(401).json({ error: "bad pw" }); return; }
	const amount = Math.max(1, parseInt(req.body?.amount || "0", 10) || 0);
	const unit = ["minutes", "hours", "days"].includes(req.body?.unit) ? req.body.unit : "days";
	const seconds = amount * (unit === "minutes" ? 60 : unit === "hours" ? 3600 : 86400);
	if (seconds < 60) { res.status(400).json({ error: "duration too short" }); return; }
	if (seconds > 3650 * 86400) { res.status(400).json({ error: "duration too long" }); return; }
	const label = String(req.body?.label || "").slice(0, 32);
	const count = Math.max(1, Math.min(100, parseInt(req.body?.count || "1", 10) || 1));
	const keys = [];
	for (let i = 0; i < count; i++) keys.push(genKey(seconds, label));
	res.json({ keys, amount, unit, label, duration: seconds, note: "Timer starts on first activation" });
});

function adminHtml() {
	return `<!doctype html><html><head><meta charset="utf-8"><title>Access Panel</title>
<meta name="robots" content="noindex">
<style>
*{box-sizing:border-box}body{margin:0;background:#0f172a;color:#e2e8f0;font:14px/1.55 system-ui,sans-serif;padding:40px 20px;min-height:100vh}
.w{max-width:720px;margin:0 auto}
h1{margin:0 0 6px;font-size:24px;font-weight:600}
p{margin:0 0 24px;color:#94a3b8}
form{background:#1e293b;border:1px solid #334155;border-radius:10px;padding:20px;display:grid;gap:12px;margin-bottom:24px}
label{font-size:12px;color:#94a3b8;display:block;margin-bottom:4px;text-transform:uppercase;letter-spacing:.05em}
input,select{width:100%;padding:8px 12px;background:#0f172a;border:1px solid #334155;border-radius:6px;color:#e2e8f0;font:14px system-ui,sans-serif;outline:none}
input:focus,select:focus{border-color:#3b82f6}
.row{display:grid;grid-template-columns:1fr 1fr 1fr;gap:12px}
button{padding:10px 20px;background:#3b82f6;color:#fff;border:0;border-radius:6px;font:600 14px system-ui,sans-serif;cursor:pointer}
button:hover{background:#2563eb}
.out{background:#1e293b;border:1px solid #334155;border-radius:10px;padding:16px;min-height:40px;font:13px/1.6 ui-monospace,monospace;white-space:pre-wrap;word-break:break-all;color:#cbd5e1}
.out .k{background:#0f172a;padding:8px 10px;border-radius:4px;display:block;margin:2px 0;cursor:copy}
.out .k:hover{background:#334155;color:#fff}
.meta{color:#64748b;font-size:12px;margin-top:8px}
.err{color:#f87171;font-size:13px;margin-top:8px;display:none}
.hide{display:none}
</style></head><body><div class="w">
<h1>Access Panel</h1>
<p>Sign in to generate access codes.</p>
<form id="lf">
<div><label>Password</label><input id="pw" type="password" autocomplete="off" autofocus></div>
<button type="submit">Sign in</button>
<p class="err" id="le">Wrong password.</p>
</form>
<div id="panel" class="hide">
<form id="f">
<div class="row">
<div><label>Amount</label><input name="amount" type="number" min="1" value="7" placeholder="e.g. 7"></div>
<div><label>Unit</label><select name="unit"><option value="minutes">minutes</option><option value="hours">hours</option><option value="days" selected>days</option></select></div>
<div><label>How many keys</label><input name="count" type="number" min="1" max="100" value="1"></div>
</div>
<div><label>Label (optional)</label><input name="label" placeholder="e.g. alex" maxlength="32"></div>
<button type="submit">Generate</button>
</form>
<div class="out" id="out">Keys will appear here.</div>
<p class="meta">Keys lock to the first device that uses them. Stateless HMAC — no database.</p>
</div>
</div>
<script>
let PW = sessionStorage.getItem('ap_pw') || '';
const lf = document.getElementById('lf');
const panel = document.getElementById('panel');
const le = document.getElementById('le');

async function tryUnlock(pw) {
  const r = await fetch(location.pathname + '/gen', {
    method:'POST', headers:{'content-type':'application/json'},
    body: JSON.stringify({ pw, amount: 1, unit: 'minutes', count: 1, label: '__probe' })
  });
  return r.status === 200;
}

lf.addEventListener('submit', async (e) => {
  e.preventDefault();
  const pw = document.getElementById('pw').value;
  const ok = await tryUnlock(pw);
  if (ok) {
    PW = pw;
    sessionStorage.setItem('ap_pw', pw);
    lf.classList.add('hide');
    panel.classList.remove('hide');
  } else {
    le.style.display = 'block';
  }
});

document.getElementById('f').addEventListener('submit', async (e) => {
  e.preventDefault();
  const fd = new FormData(e.target);
  const r = await fetch(location.pathname + '/gen', {
    method: 'POST', headers: {'content-type': 'application/json'},
    body: JSON.stringify({ pw: PW, amount: fd.get('amount'), unit: fd.get('unit'), label: fd.get('label'), count: fd.get('count') })
  });
  const j = await r.json();
  const out = document.getElementById('out');
  if (j.error) { out.textContent = 'error: ' + j.error; return; }
  out.innerHTML = j.keys.map(k => '<span class="k" data-k="'+k+'">' + k + '</span>').join('') + '<div class="meta">Duration: ' + j.amount + ' ' + j.unit + ' · timer starts on first activation · click a key to copy</div>';
  out.querySelectorAll('.k').forEach(el => el.addEventListener('click', () => {
    navigator.clipboard.writeText(el.dataset.k);
    const orig = el.textContent;
    el.textContent = orig + ' ✓';
    setTimeout(() => { el.textContent = orig; }, 800);
  }));
});

// Auto-unlock if session already authenticated
if (PW) tryUnlock(PW).then(ok => {
  if (ok) { lf.classList.add('hide'); panel.classList.remove('hide'); }
  else { sessionStorage.removeItem('ap_pw'); PW=''; }
});
</script>
</body></html>`;
}

// Hide UV internals from the old paths — return 404 so scanners that look
// for /uv/* get nothing
app.get(/^\/(uv|baremux|epoxy|wisp|service)\//, (_req, res) => {
	res.status(404).sendFile(join(process.cwd(), "public/404.html"));
});

// 404 — Stats Sense themed
app.use((_req, res) => {
	res.status(404).sendFile(join(process.cwd(), "public/404.html"));
});

const server = createServer();
server.on("request", (req, res) => {
	app(req, res);
});
server.on("upgrade", (req, socket, head) => {
	if (req.url === PATH_WISP || req.url.endsWith("/w/") || req.url.endsWith("/wisp/")) {
		wisp.routeRequest(req, socket, head);
		return;
	}
	socket.end();
});

let port = parseInt(process.env.PORT || "");
if (isNaN(port)) port = 8080;

server.on("listening", () => {
	const a = server.address();
	console.log("Listening on:");
	console.log(`\thttp://localhost:${a.port}`);
	console.log(`\thttp://${hostname()}:${a.port}`);
	console.log(
		`\thttp://${a.family === "IPv6" ? `[${a.address}]` : a.address}:${a.port}`
	);
});

process.on("SIGINT", shutdown);
process.on("SIGTERM", shutdown);
function shutdown() {
	console.log("shutting down");
	server.close();
	process.exit(0);
}

server.listen({ port });
