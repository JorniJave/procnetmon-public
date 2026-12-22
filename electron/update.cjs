/**
 * Force-update gate + in-app installer download (pinned HTTPS).
 * Site down / timeout / pin fail → fail-open (allow launch).
 * Successful response with outdated+force/min_version → block launch.
 * Update button downloads Setup.exe and runs it — user does not browse manually.
 */
const https = require("https");
const tls = require("tls");
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");
const { spawn } = require("child_process");
const { app, shell } = require("electron");

const LATEST_URL = "https://procnetmon.xyz/api/v1/latest";
const TIMEOUT_MS = 5000;
const SITE = "https://procnetmon.xyz";
const DL_DEFAULT = `${SITE}/api/v1/dl/setup`;

/** Same pins as telemetry.cjs — leaf of procnetmon.xyz */
const CERT_PINS = {
  fp256: "a61edb77ac9ccb6f8017fbd3a568432265e9779e9793c9bccee8d78ac0075825",
  spki: "45990ddaebc92cb3ff55741025b66d19d61f8233372cf2effc727e71a89635ca",
};

function pinCheck(host, cert) {
  const hostErr = tls.checkServerIdentity(host, cert);
  if (hostErr) return hostErr;
  try {
    const der = cert.raw;
    const fp = crypto.createHash("sha256").update(der).digest("hex");
    let spki = "";
    if (typeof crypto.X509Certificate === "function") {
      const x = new crypto.X509Certificate(der);
      spki = crypto
        .createHash("sha256")
        .update(x.publicKey.export({ type: "spki", format: "der" }))
        .digest("hex");
    }
    if (fp === CERT_PINS.fp256 || (spki && spki === CERT_PINS.spki)) return undefined;
    const e = new Error("CERT_PIN_MISMATCH");
    e.reason = "CERT_PIN_MISMATCH";
    return e;
  } catch (e) {
    return e;
  }
}

function parseVer(v) {
  const m = String(v || "0")
    .trim()
    .match(/^(\d+)\.(\d+)\.(\d+)/);
  if (!m) return [0, 0, 0];
  return [Number(m[1]), Number(m[2]), Number(m[3])];
}

function cmpVer(a, b) {
  const pa = parseVer(a);
  const pb = parseVer(b);
  for (let i = 0; i < 3; i++) {
    if (pa[i] !== pb[i]) return pa[i] - pb[i];
  }
  return 0;
}

function assertAllowedUrl(urlStr) {
  const u = String(urlStr || DL_DEFAULT);
  if (!/^https:\/\/procnetmon\.xyz(\/|$)/i.test(u)) {
    return DL_DEFAULT;
  }
  return u;
}

function pinnedGet(urlStr) {
  return new Promise((resolve) => {
    let settled = false;
    const done = (v) => {
      if (settled) return;
      settled = true;
      resolve(v);
    };
    try {
      const u = new URL(urlStr);
      const req = https.request(
        {
          hostname: u.hostname,
          port: 443,
          path: u.pathname + u.search,
          method: "GET",
          headers: { Accept: "application/json", "User-Agent": `ProcNetMon/${app.getVersion()}` },
          timeout: TIMEOUT_MS,
          servername: u.hostname,
          checkServerIdentity: pinCheck,
        },
        (res) => {
          const chunks = [];
          res.on("data", (c) => chunks.push(c));
          res.on("end", () => {
            if (res.statusCode < 200 || res.statusCode >= 300) {
              done(null);
              return;
            }
            try {
              done(JSON.parse(Buffer.concat(chunks).toString("utf8")));
            } catch {
              done(null);
            }
          });
        },
      );
      req.on("timeout", () => {
        req.destroy();
        done(null);
      });
      req.on("error", () => done(null));
      req.end();
    } catch {
      done(null);
    }
  });
}

/**
 * @returns {Promise<{
 *   required: boolean,
 *   checked: boolean,
 *   local: string,
 *   remote: string,
 *   url: string,
 *   notes: string,
 *   message: string
 * }>}
 */
async function checkForUpdate() {
  const local = (app && app.getVersion && app.getVersion()) || "0.0.0";
  const empty = {
    required: false,
    checked: false,
    local,
    remote: "",
    url: DL_DEFAULT,
    notes: "",
    message: "",
  };
  try {
    const data = await pinnedGet(LATEST_URL);
    if (!data || typeof data !== "object") return empty;
    const remote = String(data.version || "").trim();
    const minV = String(data.min_version || data.version || "").trim();
    const force = data.force === true || data.force === 1 || data.force === "1";
    const url = assertAllowedUrl(String(data.url || DL_DEFAULT).trim() || DL_DEFAULT);
    const notes = String(data.notes || "").slice(0, 500);
    if (!remote && !minV) return { ...empty, checked: true };

    const belowMin = minV && cmpVer(local, minV) < 0;
    const behind = remote && cmpVer(local, remote) < 0;
    const required = !!(belowMin || (force && behind));
    return {
      required,
      checked: true,
      local,
      remote: remote || minV,
      url,
      notes,
      message: required
        ? `Требуется обновление ${local} → ${remote || minV}`
        : behind
          ? `Доступна новая версия ${remote}`
          : "Актуальная версия",
    };
  } catch {
    return empty;
  }
}

function openUpdateUrl(url) {
  const u = assertAllowedUrl(url);
  try {
    return shell.openExternal(u);
  } catch {
    return Promise.resolve();
  }
}

/**
 * Download Setup.exe with pin, then launch installer and quit app.
 * @param {string} url
 * @param {{ onProgress?: (p:{percent:number,received:number,total:number,phase:string})=>void }} [opts]
 */
function downloadAndInstall(url, opts = {}) {
  const onProgress = typeof opts.onProgress === "function" ? opts.onProgress : () => {};
  const targetUrl = assertAllowedUrl(url);
  const ver = (app && app.getVersion && app.getVersion()) || "update";
  const dest = path.join(
    app.getPath("temp"),
    `ProcNetMon-Setup-${String(ver).replace(/[^\w.-]/g, "_")}.exe`,
  );

  return new Promise((resolve, reject) => {
    let settled = false;
    const fail = (err) => {
      if (settled) return;
      settled = true;
      try {
        if (fs.existsSync(dest)) fs.unlinkSync(dest);
      } catch {}
      reject(err instanceof Error ? err : new Error(String(err)));
    };
    const ok = (v) => {
      if (settled) return;
      settled = true;
      resolve(v);
    };

    try {
      if (fs.existsSync(dest)) {
        try {
          fs.unlinkSync(dest);
        } catch {}
      }
      const u = new URL(targetUrl);
      onProgress({ percent: 0, received: 0, total: 0, phase: "download" });

      const req = https.request(
        {
          hostname: u.hostname,
          port: 443,
          path: u.pathname + u.search,
          method: "GET",
          headers: {
            Accept: "application/octet-stream,*/*",
            "User-Agent": `ProcNetMon/${app.getVersion()}`,
          },
          timeout: 120000,
          servername: u.hostname,
          checkServerIdentity: pinCheck,
        },
        (res) => {
          // Follow one redirect within procnetmon.xyz
          if (res.statusCode >= 300 && res.statusCode < 400 && res.headers.location) {
            const next = assertAllowedUrl(
              res.headers.location.startsWith("http")
                ? res.headers.location
                : `${SITE}${res.headers.location}`,
            );
            res.resume();
            downloadAndInstall(next, opts).then(ok, fail);
            return;
          }
          if (res.statusCode < 200 || res.statusCode >= 300) {
            fail(new Error(`Скачивание: HTTP ${res.statusCode}`));
            return;
          }
          const total = Number(res.headers["content-length"] || 0) || 0;
          let received = 0;
          const out = fs.createWriteStream(dest);
          res.on("data", (chunk) => {
            received += chunk.length;
            const percent = total > 0 ? Math.min(99, Math.floor((received / total) * 100)) : 0;
            onProgress({ percent, received, total, phase: "download" });
          });
          res.pipe(out);
          out.on("finish", () => {
            out.close(() => {
              try {
                const st = fs.statSync(dest);
                if (!st.size || st.size < 1024 * 1024) {
                  fail(new Error("Файл обновления повреждён или слишком мал"));
                  return;
                }
                onProgress({ percent: 100, received: st.size, total: st.size || total, phase: "install" });
                // Launch NSIS installer (UAC if needed). Prefer silent overlay when already installed.
                const child = spawn(dest, [], {
                  detached: true,
                  stdio: "ignore",
                  windowsHide: false,
                });
                child.unref();
                // Give installer a moment to start, then quit so files unlock
                setTimeout(() => {
                  try {
                    app.quit();
                  } catch {}
                }, 800);
                ok({ ok: true, path: dest, size: st.size });
              } catch (e) {
                fail(e);
              }
            });
          });
          out.on("error", fail);
          res.on("error", fail);
        },
      );
      req.on("timeout", () => {
        req.destroy();
        fail(new Error("Таймаут скачивания обновления"));
      });
      req.on("error", fail);
      req.end();
    } catch (e) {
      fail(e);
    }
  });
}

module.exports = {
  checkForUpdate,
  openUpdateUrl,
  downloadAndInstall,
  cmpVer,
  SITE,
};
