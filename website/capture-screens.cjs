/**
 * Full-window 1x captures for marketing (no DPI zoom).
 * Clean generic demo rows — no personal app names.
 * Run: cd electron && npx electron ../website/capture-screens.cjs
 */
const { app, BrowserWindow } = require("electron");
const path = require("node:path");
const fs = require("node:fs");

// Exact 1x — no OS DPI zoom-in on the UI chrome
app.commandLine.appendSwitch("force-device-scale-factor", "1");
app.commandLine.appendSwitch("high-dpi-support", "true");

const root = path.resolve(__dirname, "..");
const renderer = path.join(root, "electron", "renderer", "index.html");
const outDir = path.join(__dirname, "assets", "live");

const shots = [
  "monitor",
  "packets",
  "http",
  "proxy",
  "rules",
  "postman",
  "web",
  "agent",
  "files",
];

fs.mkdirSync(outDir, { recursive: true });

const seedScript = `
(() => {
  const set = (id, html) => {
    const el = document.getElementById(id);
    if (el) el.innerHTML = html;
  };

  // Neutral lab names only — no personal/desktop apps
  set("processRows", \`
    <tr><td>1204</td><td>target.exe</td><td>880</td></tr>
    <tr><td>1210</td><td>target-helper.exe</td><td>1204</td></tr>
    <tr><td>2048</td><td>runtime.exe</td><td>880</td></tr>
  \`);

  set("connectionRows", \`
    <tr><td>1204</td><td>TCP</td><td>10.0.0.12:51244</td><td>203.0.113.10:443</td><td>ESTABLISHED</td><td>https</td></tr>
    <tr><td>1204</td><td>TCP</td><td>10.0.0.12:51245</td><td>203.0.113.20:443</td><td>ESTABLISHED</td><td>https</td></tr>
    <tr><td>1204</td><td>TCP</td><td>127.0.0.1:51300</td><td>127.0.0.1:8888</td><td>ESTABLISHED</td><td>mitm</td></tr>
  \`);

  set("siteRows", \`
    <tr><td>api.example.com</td><td>203.0.113.10</td><td>443</td><td>HTTPS</td><td>https://api.example.com/v1/session</td></tr>
    <tr><td>cdn.example.com</td><td>203.0.113.20</td><td>443</td><td>HTTPS</td><td>https://cdn.example.com/assets</td></tr>
  \`);

  set("packetRows", \`
    <tr><td>12:01:04.010</td><td>TLS</td><td>10.0.0.12</td><td>203.0.113.10</td><td>512</td><td>Client Hello</td></tr>
    <tr><td>12:01:04.028</td><td>TLS</td><td>203.0.113.10</td><td>10.0.0.12</td><td>1400</td><td>Server Hello</td></tr>
    <tr><td>12:01:04.061</td><td>TCP</td><td>10.0.0.12</td><td>203.0.113.10</td><td>842</td><td>Len=842</td></tr>
  \`);

  set("httpRows", \`
    <tr><td>12:01:04.12</td><td>→</td><td>HTTPS</td><td>api.example.com</td><td>POST</td><td>/v1/session</td><td>842</td><td>200 OK</td></tr>
    <tr><td>12:01:04.40</td><td>←</td><td>HTTPS</td><td>api.example.com</td><td>POST</td><td>/v1/session</td><td>1204</td><td>application/json</td></tr>
    <tr><td>12:01:05.02</td><td>→</td><td>HTTPS</td><td>cdn.example.com</td><td>GET</td><td>/assets/main</td><td>0</td><td></td></tr>
    <tr><td>12:01:05.88</td><td>←</td><td>HTTPS</td><td>cdn.example.com</td><td>GET</td><td>/assets/main</td><td>512KB</td><td>200 OK</td></tr>
  \`);

  set("ruleRows", \`
    <tr><td>1</td><td>✓</td><td>rewrite session</td><td>resp</td><td>api.example.com</td><td>/v1/session</td><td>json</td><td>12</td></tr>
    <tr><td>2</td><td>✓</td><td>block telemetry</td><td>req</td><td>telemetry.example.com</td><td>/collect</td><td>drop</td><td>4</td></tr>
  \`);

  set("watchRows", \`
    <tr><td>12:01:08</td><td>FS</td><td>WRITE</td><td>C:\\\\ProgramData\\\\TargetApp\\\\config.json</td></tr>
    <tr><td>12:01:09</td><td>REG</td><td>SET</td><td>HKCU\\\\Software\\\\TargetApp\\\\Session</td></tr>
  \`);

  // Clear any selected / personal path leftovers in inputs
  const pathInput = document.querySelector('input[placeholder*=".exe"], #launchPath, input[type="text"]');
  document.querySelectorAll("input").forEach((inp) => {
    const ph = (inp.placeholder || "").toLowerCase();
    const val = (inp.value || "").toLowerCase();
    if (ph.includes(".exe") || ph.includes("path") || ph.includes("путь") || val.includes(":\\\\users\\\\")) {
      inp.value = "";
      if (!inp.placeholder) inp.placeholder = "C:\\\\path\\\\application.exe";
    }
  });

  document.querySelectorAll("tr.selected").forEach((tr) => tr.classList.remove("selected"));
  return true;
})();
`;

app.whenReady().then(async () => {
  // Large window at 1x density = more pixels for fullscreen, without zooming UI chrome
  const win = new BrowserWindow({
    width: 1680,
    height: 1050,
    show: true,
    useContentSize: true,
    backgroundColor: "#07080d",
    webPreferences: {
      nodeIntegration: false,
      contextIsolation: true,
      webviewTag: true,
      zoomFactor: 1,
    },
  });

  await win.loadFile(renderer);
  await win.webContents.setZoomFactor(1);
  await new Promise((r) => setTimeout(r, 2000));

  for (const page of shots) {
    await win.webContents.executeJavaScript(`
      (function () {
        if (typeof selectPage === "function") selectPage(${JSON.stringify(page)});
        else document.querySelector('#appNav button[data-page="${page}"]')?.click();
        return true;
      })();
    `);
    await new Promise((r) => setTimeout(r, 400));
    await win.webContents.executeJavaScript(seedScript);
    await new Promise((r) => setTimeout(r, 300));
    const img = await win.webContents.capturePage();
    fs.writeFileSync(path.join(outDir, `${page}.png`), img.toPNG());
    console.log("saved", page, img.getSize());
  }

  await win.webContents.executeJavaScript(
    `(function(){ if (typeof selectPage==="function") selectPage("monitor"); return true; })();`
  );
  await win.webContents.executeJavaScript(seedScript);
  await new Promise((r) => setTimeout(r, 300));
  const hero = await win.webContents.capturePage();
  fs.writeFileSync(path.join(outDir, "hero.png"), hero.toPNG());
  console.log("saved hero", hero.getSize());
  app.quit();
});
