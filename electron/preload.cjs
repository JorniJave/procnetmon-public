const { contextBridge, ipcRenderer, webUtils } = require("electron");

function pathForFile(file) {
  if (!file) return "";
  try {
    if (webUtils && typeof webUtils.getPathForFile === "function") {
      return webUtils.getPathForFile(file) || "";
    }
  } catch { /* */ }
  return file.path || "";
}

contextBridge.exposeInMainWorld("pnm", {
  browserGo: (url) => ipcRenderer.invoke("browser-go", url),
  browserBack: () => ipcRenderer.invoke("browser-back"),
  browserForward: () => ipcRenderer.invoke("browser-forward"),
  browserReload: () => ipcRenderer.invoke("browser-reload"),
  browserDevtools: () => ipcRenderer.invoke("browser-devtools"),
  browserProxy: (enabled, port) => ipcRenderer.invoke("browser-proxy", enabled, port),
  browserIgnoreCert: (enabled) => ipcRenderer.invoke("browser-ignore-cert", enabled),
  guestTool: (id, action, value) => ipcRenderer.invoke("guest-tool", id, action, value),
  openExternal: (url) => ipcRenderer.invoke("open-external", url),
  chooseExe: () => ipcRenderer.invoke("choose-exe"),
  chooseDirectory: () => ipcRenderer.invoke("choose-directory"),
  choosePcapOpen: () => ipcRenderer.invoke("choose-pcap-open"),
  choosePcapSave: () => ipcRenderer.invoke("choose-pcap-save"),
  chooseSaveFile: (defaultPath) => ipcRenderer.invoke("choose-save-file", defaultPath),
  copyText: (text) => ipcRenderer.invoke("clipboard-write", String(text || "")),
  pathForFile: (file) => pathForFile(file),
  api: (path, opts) => ipcRenderer.invoke("api-fetch", path, opts),
  openPaneWindow: (paneId) => ipcRenderer.invoke("open-pane-window", paneId),
  closePaneWindow: (paneId) => ipcRenderer.invoke("close-pane-window", paneId),
  minimizePaneWindow: (paneId) => ipcRenderer.invoke("minimize-pane-window", paneId),
  notifyPaneClosed: (paneId) => ipcRenderer.send("pane-window-closed", paneId),
  onPaneClosed: (cb) => ipcRenderer.on("pane-window-closed", (_e, id) => cb(id)),
  onViewCommand: (cb) => ipcRenderer.on("view-command", (_e, cmd) => cb(cmd)),
  onBrowserUrl: (cb) => ipcRenderer.on("browser-url", (_e, url) => cb(url)),
  onBrowserError: (cb) => ipcRenderer.on("browser-error", (_e, message) => cb(message)),
  onBrowserCommand: (cb) => ipcRenderer.on("browser-command", (_e, command) => cb(command)),
  onApiState: (cb) => ipcRenderer.on("api-state", (_e, state) => cb(state)),
  setBrowserLayout: (rect) => ipcRenderer.invoke("browser-layout", rect),
  onRequestBrowserLayout: (cb) => ipcRenderer.on("request-browser-layout", cb),
});
