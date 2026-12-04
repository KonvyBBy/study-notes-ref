import { join } from "node:path";
import { hostname } from "node:os";
import { createServer } from "node:http";
import { readFile } from "node:fs/promises";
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

const app = express();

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
