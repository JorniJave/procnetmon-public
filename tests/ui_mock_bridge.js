/* Injected before app.js when testing renderer outside Electron */
(function () {
  const API = "http://127.0.0.1:8765";
  async function api(path, opts = {}) {
    const res = await fetch(API + path, {
      method: opts.method || "GET",
      headers: opts.headers || {},
      body: opts.body,
    });
    if (!res.ok) throw new Error(`${path} ${res.status}`);
    const ct = res.headers.get("content-type") || "";
    if (ct.includes("application/json")) return res.json();
    return { text: await res.text() };
  }
  window.pnm = {
    api,
    copyText: async (t) => { try { await navigator.clipboard.writeText(String(t || "")); } catch {} return true; },
    openExternal: async () => true,
    chooseExe: async () => "",
    chooseDirectory: async () => "",
    choosePcapOpen: async () => "",
    choosePcapSave: async () => "",
    chooseSaveFile: async () => "",
    browserProxy: async () => true,
    browserIgnoreCert: async () => true,
    browserGo: async () => true,
    browserBack: async () => true,
    browserForward: async () => true,
    browserReload: async () => true,
    browserDevtools: async () => true,
    guestTool: async () => ({}),
    setBrowserLayout: async () => true,
    onBrowserUrl: () => {},
    onBrowserError: () => {},
    onBrowserCommand: () => {},
    onApiState: () => {},
    onRequestBrowserLayout: () => {},
  };
})();
