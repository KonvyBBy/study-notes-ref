import { join } from "node:path";
import { hostname } from "node:os";
import { createServer } from "node:http";
import { readFile } from "node:fs/promises";
import express from "express";
import wisp from "wisp-server-node";

import { uvPath } from "@titaniumnetwork-dev/ultraviolet";
import { epoxyPath } from "@mercuryworkshop/epoxy-transport";
import { baremuxPath } from "@mercuryworkshop/bare-mux/node";

const app = express();

// Serve our Stats Sense frontend first
app.use(express.static("./public"));

// SW at root scope with proper allowed header so it can control the whole origin
app.get("/sw.js", async (_req, res) => {
	try {
		const buf = await readFile(join(uvPath, "sw.js"));
		res.setHeader("Content-Type", "text/javascript; charset=utf-8");
		res.setHeader("Service-Worker-Allowed", "/");
		res.setHeader("Cache-Control", "no-store");
		res.end(buf);
	} catch (e) {
		res.status(500).send("sw load failed");
	}
});

// Remap UV internals under /assets/ so the fingerprint doesn't leak
app.get("/assets/app.js", async (_req, res) => {
	res.sendFile(join(uvPath, "uv.bundle.js"));
});
app.get("/assets/h.js", async (_req, res) => {
	res.sendFile(join(uvPath, "uv.handler.js"));
});
app.get("/assets/c.js", async (_req, res) => {
	res.sendFile(join(uvPath, "uv.client.js"));
});
app.get("/assets/cfg.js", async (_req, res) => {
	res.sendFile(join(process.cwd(), "public/uv/uv.config.js"));
});

// Baremux remapped from /baremux/ to /t/
app.use("/t/", express.static(baremuxPath));

// Epoxy transport remapped from /epoxy/ to /e/
app.use("/e/", express.static(epoxyPath));

// Still serve UV assets at original paths so internals that reference themselves work
app.use("/uv/", express.static(uvPath));
app.use("/epoxy/", express.static(epoxyPath));
app.use("/baremux/", express.static(baremuxPath));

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
	// Rename wisp endpoint from /wisp/ to /w/ — less distinctive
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
