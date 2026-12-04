import { join } from "node:path";
import { hostname } from "node:os";
import { createServer } from "node:http";
import { readFile } from "node:fs/promises";
import { createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import express from "express";
import wisp from "wisp-server-node";

import { uvPath } from "@titaniumnetwork-dev/ultraviolet";
import { epoxyPath } from "@mercuryworkshop/epoxy-transport";
import { baremuxPath } from "@mercuryworkshop/bare-mux/node";

// Rename the global "Ultraviolet" symbol → "__ss_core" everywhere it appears in
// the shipped UV assets. Blankout fingerprints on the Ultraviolet global.
function scrub(buf) {
	return Buffer.from(
		buf
			.toString("utf8")
			.replace(/\bUltraviolet\b/g, "__ss_core")
			.replace(/\bUVServiceWorker\b/g, "__ss_SW")
			.replace(/\bUVClient\b/g, "__ss_C")
			.replace(/\bBareMuxConnection\b/g, "__ss_BMC")
			.replace(/\bBareMux\b/g, "__ss_BM"),
		"utf8"
	);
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

// === access key system (stateless HMAC) ===
const SECRET = process.env.PROXY_SECRET || randomBytes(32).toString("hex");
const ADMIN_PATH = process.env.ADMIN_PATH || "panel-" + createHmac("sha256", SECRET).update("admin").digest("hex").slice(0, 16);
console.log(`[access] admin at /${ADMIN_PATH}`);

function hmacSig(payload) {
	return createHmac("sha256", SECRET).update(payload).digest("base64url").slice(0, 16);
}

function genKey(durationDays, label) {
	const id = randomBytes(5).toString("base64url");
	const exp = Math.floor(Date.now() / 1000) + durationDays * 86400;
	const lbl = (label || "").slice(0, 32);
	const payload = `${id}.${exp}.${lbl}`;
	const sig = hmacSig(payload);
	return `${payload}.${sig}`;
}

function verifyKey(key) {
	if (!key || typeof key !== "string") return { ok: false, reason: "no key" };
	const parts = key.split(".");
	if (parts.length !== 4) return { ok: false, reason: "malformed" };
	const [id, exp, lbl, sig] = parts;
	const expected = hmacSig(`${id}.${exp}.${lbl}`);
	try {
		const a = Buffer.from(sig, "base64url");
		const b = Buffer.from(expected, "base64url");
		if (a.length !== b.length || !timingSafeEqual(a, b)) return { ok: false, reason: "bad sig" };
	} catch { return { ok: false, reason: "bad sig" }; }
	const expNum = Number(exp);
	if (!Number.isFinite(expNum)) return { ok: false, reason: "bad exp" };
	if (Math.floor(Date.now() / 1000) > expNum) return { ok: false, reason: "expired" };
	return { ok: true, exp: expNum, label: lbl };
}

const app = express();
app.use(express.json({ limit: "32kb" }));

// Serve our Stats Sense frontend first
app.use(express.static("./public", {
	index: "index.html",
	// skip the raw uv/*.js files from being served stripped-of-rename;
	// explicit routes below serve scrubbed versions
	setHeaders: (res) => {
		res.setHeader("Cross-Origin-Opener-Policy", "same-origin");
		res.setHeader("Cross-Origin-Embedder-Policy", "require-corp");
	},
}));

// SW at root scope with proper allowed header. The default UV sw.js does
// relative importScripts() which would 404 from "/". We serve a wrapper that
// imports from our renamed asset paths.
const CUSTOM_SW = `/*cache worker*/
importScripts('/assets/app.js');
importScripts('/assets/cfg.js');
importScripts('/assets/sw-core.js');
const _core = new __ss_SW();
async function h(event) {
	if (_core.route(event)) return await _core.fetch(event);
	return await fetch(event.request);
}
self.addEventListener('fetch', (event) => event.respondWith(h(event)));
`;
app.get("/sw.js", (_req, res) => {
	res.setHeader("Service-Worker-Allowed", "/");
	res.setHeader("Content-Type", "text/javascript; charset=utf-8");
	res.setHeader("Cache-Control", "no-store");
	res.end(CUSTOM_SW);
});
// UV's uv.sw.js (the UVServiceWorker class file) — scrubbed
app.get("/assets/sw-core.js", (_req, res) => {
	// scrubbed uv.sw.js contents
	sendJS(res, assets.swCore, "public, max-age=3600");
});

// UV internals remapped under /assets/ with scrubbed global name
app.get("/assets/app.js", (_req, res) => sendJS(res, assets.bundle, "public, max-age=3600"));
app.get("/assets/h.js", (_req, res) => sendJS(res, assets.handler, "public, max-age=3600"));
app.get("/assets/c.js", (_req, res) => sendJS(res, assets.client, "public, max-age=3600"));
app.get("/assets/cfg.js", (_req, res) => sendJS(res, assets.config));

// Baremux + Epoxy under short undercover prefixes. Baremux is scrubbed to
// rename the global BareMux → __ss_BM so Blankout can't match on it.
const bmIndex = scrub(await readFile(join(baremuxPath, "index.js")));
const bmWorker = scrub(await readFile(join(baremuxPath, "worker.js")));
app.get("/t/index.js", (_req, res) => sendJS(res, bmIndex, "public, max-age=3600"));
app.get("/t/worker.js", (_req, res) => sendJS(res, bmWorker, "public, max-age=3600"));
// Other baremux files served as-is
app.use("/t/", express.static(baremuxPath));
app.use("/e/", express.static(epoxyPath));

// === access key API ===
// Validate a key (public endpoint, called by frontend)
app.post("/k/v", (req, res) => {
	const key = (req.body && req.body.k) || "";
	const result = verifyKey(key);
	res.setHeader("Cache-Control", "no-store");
	res.json(result);
});

// === admin panel ===
// Access via /ADMIN_PATH?pw=<admin secret>
function checkAdmin(req) {
	const pw = (req.query.pw || req.body?.pw || "");
	const expected = createHmac("sha256", SECRET).update("admin-pw").digest("base64url").slice(0, 24);
	try {
		const a = Buffer.from(String(pw), "utf8");
		const b = Buffer.from(expected, "utf8");
		if (a.length !== b.length) return false;
		return timingSafeEqual(a, b);
	} catch { return false; }
}

app.get(`/${ADMIN_PATH}`, (req, res) => {
	if (!checkAdmin(req)) {
		res.status(404).sendFile(join(process.cwd(), "public/404.html"));
		return;
	}
	res.setHeader("Content-Type", "text/html; charset=utf-8");
	res.setHeader("Cache-Control", "no-store");
	res.end(adminHtml());
});

app.post(`/${ADMIN_PATH}/gen`, (req, res) => {
	if (!checkAdmin(req)) { res.status(404).json({ error: "nope" }); return; }
	const days = Math.max(1, Math.min(3650, parseInt(req.body?.days || "7", 10) || 7));
	const label = String(req.body?.label || "").slice(0, 32);
	const count = Math.max(1, Math.min(100, parseInt(req.body?.count || "1", 10) || 1));
	const keys = [];
	for (let i = 0; i < count; i++) keys.push(genKey(days, label));
	res.json({ keys, days, label, expiresAt: new Date(Date.now() + days * 86400 * 1000).toISOString() });
});

function adminHtml() {
	const pwPlaceholder = "the value you passed as ?pw=";
	return `<!doctype html><html><head><meta charset="utf-8"><title>Access Panel</title>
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
</style></head><body><div class="w">
<h1>Access Panel</h1>
<p>Generate keys. Users paste one at the unlock prompt to activate the service.</p>
<form id="f">
<div><label>Duration (days)</label><select name="days"><option value="1">1 day</option><option value="7" selected>7 days</option><option value="30">30 days</option><option value="90">90 days</option><option value="365">1 year</option><option value="3650">10 years</option></select></div>
<div class="row">
<div><label>Label (optional)</label><input name="label" placeholder="e.g. alex" maxlength="32"></div>
<div><label>How many</label><input name="count" type="number" min="1" max="100" value="1"></div>
<div style="display:flex;align-items:flex-end"><button type="submit">Generate</button></div>
</div>
</form>
<div class="out" id="out">Keys will appear here.</div>
<p class="meta">Admin path: this URL · Keep ?pw secret · Keys are stateless HMAC — no database, survive restarts.</p>
</div>
<script>
const pw = new URLSearchParams(location.search).get('pw');
document.getElementById('f').addEventListener('submit', async (e) => {
  e.preventDefault();
  const fd = new FormData(e.target);
  const r = await fetch(location.pathname + '/gen?pw=' + encodeURIComponent(pw), {
    method: 'POST', headers: {'content-type': 'application/json'},
    body: JSON.stringify({ days: fd.get('days'), label: fd.get('label'), count: fd.get('count'), pw })
  });
  const j = await r.json();
  const out = document.getElementById('out');
  if (j.error) { out.textContent = 'error: ' + j.error; return; }
  out.innerHTML = j.keys.map(k => '<span class="k" onclick="navigator.clipboard.writeText(this.textContent)">' + k + '</span>').join('') + '<div class="meta">Expires ' + new Date(j.expiresAt).toLocaleString() + ' · click to copy</div>';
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
	res.setHeader("Cross-Origin-Opener-Policy", "same-origin");
	res.setHeader("Cross-Origin-Embedder-Policy", "require-corp");
	app(req, res);
});
server.on("upgrade", (req, socket, head) => {
	if (req.url.endsWith("/w/") || req.url.endsWith("/wisp/")) {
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
