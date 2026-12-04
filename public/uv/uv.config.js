const CDN = "https://cdn.jsdelivr.net/gh/KonvyBBy/uvvvv@main/cdn/";
self.__uv$config = {
	prefix: "/r/",
	encodeUrl: Ultraviolet.codec.xor.encode,
	decodeUrl: Ultraviolet.codec.xor.decode,
	handler: CDN + "uv.handler.js",
	client: CDN + "uv.client.js",
	bundle: CDN + "uv.bundle.js",
	config: "/assets/cfg.js",
	sw: CDN + "uv.sw.js",
};
