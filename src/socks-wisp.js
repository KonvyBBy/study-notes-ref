// Wisp request handler that routes outbound TCP through an upstream residential
// proxy (HTTP CONNECT tunnel, or SOCKS5). Falls back to direct net.Socket when
// no PROXY_HOST set. UDP always goes direct.
import net from "node:net";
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
		const s = new net.Socket();
		let buf = Buffer.alloc(0);
		const timer = setTimeout(() => { s.destroy(new Error("http CONNECT timed out")); }, 20_000);
		s.once("error", (err) => { clearTimeout(timer); reject(err); });
		s.connect(PROXY_PORT, PROXY_HOST, () => {
			const auth = PROXY_USER
				? "Proxy-Authorization: Basic " + Buffer.from(`${PROXY_USER}:${PROXY_PASS}`).toString("base64") + "\r\n"
				: "";
			const req = `CONNECT ${targetHost}:${targetPort} HTTP/1.1\r\nHost: ${targetHost}:${targetPort}\r\n${auth}\r\n`;
			s.write(req);
		});
		const onData = (chunk) => {
			buf = Buffer.concat([buf, chunk]);
			const i = buf.indexOf("\r\n\r\n");
			if (i < 0) { if (buf.length > 8192) { s.destroy(new Error("CONNECT reply too big")); } return; }
			const head = buf.slice(0, i).toString("utf8");
			const m = /^HTTP\/1\.[01] (\d{3})/.exec(head);
			if (!m) { s.destroy(new Error("bad CONNECT reply")); return; }
			const code = Number(m[1]);
			if (code !== 200) { s.destroy(new Error(`CONNECT ${code}: ${head.split("\r\n")[0]}`)); return; }
			s.off("data", onData);
			clearTimeout(timer);
			// If server piggy-backed bytes after headers, push them into the stream
			const rest = buf.slice(i + 4);
			if (rest.length) s.unshift(rest);
			resolve(s);
		};
		s.on("data", onData);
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
					connections.set(frame.streamID, { client, buffer: 127, type: "tcp" });
					client.on("data", (chunk) => ws.send(Packets.dataPacketMaker(frame, chunk)));
					client.on("error", (err) => {
						console.error(`[wisp] SOCKET ERR ${cf.hostname}:${cf.port} -> ${err.message}`);
						ws.send(Packets.closePacketMaker(frame, 0x03));
						connections.delete(frame.streamID);
					});
					client.on("close", () => {
						if (connections.get(frame.streamID)) {
							ws.send(Packets.closePacketMaker(frame, 0x02));
							connections.delete(frame.streamID);
						}
					});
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
					stream.client.write(frame.payload);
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
