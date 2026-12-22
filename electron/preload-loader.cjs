const { contextBridge, ipcRenderer } = require("electron");

contextBridge.exposeInMainWorld("pnmLoader", {
  onStatus: (cb) => ipcRenderer.on("loader-status", (_e, state) => cb(state)),
  getSettings: () => ipcRenderer.invoke("loader-get-settings"),
  saveSettings: (ports) => ipcRenderer.invoke("loader-save-settings", ports),
  launch: (ports) => ipcRenderer.invoke("loader-launch", ports || {}),
  openUpdate: () => ipcRenderer.invoke("loader-open-update"),
  installUpdate: () => ipcRenderer.invoke("loader-install-update"),
  minimize: () => ipcRenderer.invoke("loader-minimize"),
  close: () => ipcRenderer.invoke("loader-close"),
});
