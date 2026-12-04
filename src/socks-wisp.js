// Wisp request handler that routes outbound TCP through an upstream residential
// proxy (HTTP CONNECT tunnel, or SOCKS5). Falls back to direct net.Socket when
// no PROXY_HOST set. UDP always goes direct.
import net from "node:net";
import http from "node:http";
import dgram from "node:dgram";
import dns from "node:dns/promises";
import { WebSocketServer } from "ws";
import { SocksClient } from "socks";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const Packets = require("wisp-server-node/dist/Packets.js").default;
const Types = require("wisp-server-node/dist/Types.js");

// SOCKS_* vars retained for back-compat; PROXY_TYPE picks the tunnel mode.
const PROXY_HOST = process.env.PROXY_HOST || process.env.SOCKS_HOST || "";
const PROXY_PORT = Number(process.env.PROXY_PORT || process.env.SOCKS_PORT || 0);
const PROXY_USER = process.env.PROXY_USER || process.env.SOCKS_USER || "";
const PROXY_PASS = process.env.PROXY_PASS || process.env.SOCKS_PASS || "";
const PROXY_TYPE = (process.env.PROXY_TYPE || "http").toLowerCase(); // "http" | "socks5"
const PROXY_ON = !!(PROXY_HOST && PROXY_PORT);

if (PROXY_ON) {
	console.log(`[wisp] routing TCP through ${PROXY_TYPE.toUpperCase()} ${PROXY_HOST}:${PROXY_PORT}`);
} else {
	console.log("[wisp] direct TCP (no PROXY_HOST set)");
}

function httpConnectTunnel(targetHost, targetPort) {
	return new Promise((resolve, reject) => {
		const headers = { Host: `${targetHost}:${targetPort}` };
		if (PROXY_USER) {
			headers["Proxy-Authorization"] = "Basic " + Buffer.from(`${PROXY_USER}:${PROXY_PASS}`).toString("base64");
		}
		const req = http.request({
			host: PROXY_HOST,
			port: PROXY_PORT,
			method: "CONNECT",
			path: `${targetHost}:${targetPort}`,
			headers,
			timeout: 20_000,
			agent: false,
		});
		req.once("connect", (res, socket, head) => {
			if (res.statusCode !== 200) {
				socket.destroy();
				reject(new Error(`CONNECT ${res.statusCode} ${res.statusMessage || ""}`));
				return;
			}
			if (head && head.length) socket.unshift(head);
			resolve(socket);
		});
		req.once("error", reject);
		req.once("timeout", () => { req.destroy(new Error("CONNECT timed out")); });
		req.end();
	});
}

async function openTcp(host, port) {
	if (!PROXY_ON) {
		const s = new net.Socket();
		s.connect(port, host);
		return s;
	}
	if (PROXY_TYPE === "socks5") {
		const { socket } = await SocksClient.createConnection({
			proxy: {
				host: PROXY_HOST,
				port: PROXY_PORT,
				type: 5,
				userId: PROXY_USER || undefined,
				password: PROXY_PASS || undefined,
			},
			command: "connect",
			destination: { host, port: Number(port) },
			timeout: 20_000,
		});
		return socket;
	}
	// default: HTTP CONNECT
	return await httpConnectTunnel(host, Number(port));
}

const wss = new WebSocketServer({ noServer: true });

export function routeRequest(req, socket, head) {
	wss.handleUpgrade(req, socket, head, (ws) => handle(ws));
}

function handle(ws) {
	const connections = new Map();
	const pingInterval = setInterval(() => { try { ws.ping(); } catch {} }, 30_000);

	ws.on("message", async (data) => {
		try {
			if (!Buffer.isBuffer(data) && !(data instanceof ArrayBuffer)) return;
			const frame = Packets.wispFrameParser(Buffer.from(data));
			console.log(`[wisp] FRAME type=${frame.type} streamID=${frame.streamID} payloadLen=${frame.payload ? frame.payload.length : 0}`);

			if (frame.type === Types.PACKET_TYPE.CONNECT) {
				const cf = Packets.connectPacketParser(frame.payload);

				if (cf.streamType === Types.STREAM_TYPE.TCP) {
					let client;
					try {
						client = await openTcp(cf.hostname, cf.port);
						console.log(`[wisp] OPEN ${cf.hostname}:${cf.port}`);
					} catch (err) {
						console.error(`[wisp] CONNECT FAIL ${cf.hostname}:${cf.port} -> ${err.message} (code=${err.code || "n/a"})`);
						ws.send(Packets.closePacketMaker(frame, 0x03));
						return;
					}
					let bytesIn = 0, bytesOut = 0, openedAt = Date.now();
					connections.set(frame.streamID, { client, buffer: 127, type: "tcp" });
					client.on("data", (chunk) => {
						bytesIn += chunk.length;
						ws.send(Packets.dataPacketMaker(frame, chunk));
					});
					client.on("error", (err) => {
						console.error(`[wisp] SOCKET ERR ${cf.hostname}:${cf.port} in=${bytesIn} out=${bytesOut} age=${Date.now()-openedAt}ms -> ${err.message}`);
						ws.send(Packets.closePacketMaker(frame, 0x03));
						connections.delete(frame.streamID);
					});
					client.on("close", () => {
						console.log(`[wisp] CLOSE ${cf.hostname}:${cf.port} in=${bytesIn} out=${bytesOut} age=${Date.now()-openedAt}ms`);
						if (connections.get(frame.streamID)) {
							ws.send(Packets.closePacketMaker(frame, 0x02));
							connections.delete(frame.streamID);
						}
					});
					client.on("end", () => console.log(`[wisp] END ${cf.hostname}:${cf.port} in=${bytesIn} out=${bytesOut}`));
				} else if (cf.streamType === Types.STREAM_TYPE.UDP) {
					let host = cf.hostname;
					let iplevel = net.isIP(host);
					if (iplevel === 0) {
						try {
							host = (await dns.resolve(host))[0];
							iplevel = net.isIP(host);
						} catch {
							ws.send(Packets.closePacketMaker(frame, 0x42));
							return;
						}
					}
					if (iplevel !== 4 && iplevel !== 6) return;
					const client = dgram.createSocket(iplevel === 6 ? "udp6" : "udp4");
					client.connect(cf.port, host);
					client.connected = false;
					client.on("connect", () => { client.connected = true; });
					client.on("message", (chunk) => ws.send(Packets.dataPacketMaker(frame, chunk)));
					client.on("error", () => {
						ws.send(Packets.closePacketMaker(frame, 0x03));
						connections.delete(frame.streamID);
						try { client.close(); } catch {}
					});
					client.on("close", () => {
						if (connections.get(frame.streamID)) {
							ws.send(Packets.closePacketMaker(frame, 0x02));
							connections.delete(frame.streamID);
						}
					});
					connections.set(frame.streamID, { client, type: "udp" });
				}
			} else if (frame.type === Types.PACKET_TYPE.DATA) {
				const stream = connections.get(frame.streamID);
				if (!stream) return;
				if (stream.type === "tcp") {
					const ok = stream.client.write(frame.payload);
					stream._bytesOut = (stream._bytesOut || 0) + frame.payload.length;
					if ((stream._bytesOut < 4000) || stream._bytesOut % 50000 < frame.payload.length) {
						console.log(`[wisp] WRITE stream=${frame.streamID} bytes=${frame.payload.length} totalOut=${stream._bytesOut} writable=${stream.client.writable} destroyed=${stream.client.destroyed} ok=${ok}`);
					}
					stream.buffer--;
					if (stream.buffer === 0) {
						stream.buffer = 127;
						ws.send(Packets.continuePacketMaker(frame, stream.buffer));
					}
				} else if (stream.type === "udp") {
					stream.client.send(frame.payload, () => {});
				}
			} else if (frame.type === Types.PACKET_TYPE.CLOSE) {
				const stream = connections.get(frame.streamID);
				if (stream) {
					if (stream.type === "tcp") stream.client.destroy();
					else try { stream.client.close(); } catch {}
					connections.delete(frame.streamID);
				}
			}
		} catch (e) {
			try { ws.close(); } catch {}
			for (const { client, type } of connections.values()) {
				try { type === "tcp" ? client.destroy() : client.close(); } catch {}
			}
			connections.clear();
		}
	});

	ws.on("close", () => {
		for (const { client, type } of connections.values()) {
			try { type === "tcp" ? client.destroy() : client.close(); } catch {}
		}
		connections.clear();
		clearInterval(pingInterval);
	});

	ws.send(Packets.continuePacketMaker({ streamID: 0 }, 127));
}
