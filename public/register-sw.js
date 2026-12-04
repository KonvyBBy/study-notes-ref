"use strict";
const swAllowedHostnames = ["localhost", "127.0.0.1"];

window.registerSW = async function registerSW() {
	if (!navigator.serviceWorker) {
		if (
			location.protocol !== "https:" &&
			!swAllowedHostnames.includes(location.hostname)
		)
			throw new Error("Service workers cannot be registered without https.");
		throw new Error("Your browser doesn't support service workers.");
	}
	const path = (self.__ss_paths && self.__ss_paths.sw) || "/sw.js";
	await navigator.serviceWorker.register(path, { scope: "/" });
};
