// Stats Sense cache config
self.__ss_cfg = {
	prefix: "/r/",
	encodeUrl: Ultraviolet.codec.xor.encode,
	decodeUrl: Ultraviolet.codec.xor.decode,
	handler: "/assets/h.js",
	client: "/assets/c.js",
	bundle: "/assets/app.js",
	config: "/assets/cfg.js",
	sw: "/sw.js",
};
// Legacy alias so vendored UV code can still read config
self.__uv$config = self.__ss_cfg;
