/**
 * Fail-open telemetry: launch / error reports to procnetmon.xyz.
 * Site down / pin fail / timeout → silent skip; app still runs.
 */
const crypto = require("crypto");
const https = require("https");
const tls = require("tls");
const os = require("os");
const { app } = require("electron");

const ENDPOINT = "https://procnetmon.xyz/api/v1/telemetry";
const TIMEOUT_MS = 4500;

function telemetrySecret() {
  return Buffer.from(process.env.PNM_TELEMETRY_SECRET || "change-me-long-random-hex", "utf8");
}

/** Must match live leaf cert of procnetmon.xyz (SHA-256 of DER & SPKI). */
const CERT_PINS = {
  fp256: "a61edb77ac9ccb6f8017fbd3a568432265e9779e9793c9bccee8d78ac0075825",
  spki: "45990ddaebc92cb3ff55741025b66d19d61f8233372cf2effc727e71a89635ca",
};

function hwidHash() {
  try {
    const raw = [os.hostname(), os.userInfo().username, os.cpus()[0]?.model || "", os.arch()].join("|");
    return crypto.createHash("sha256").update(raw).digest("hex");
  } catch {
    return "";
  }
}

function collectPc() {
  let ramMb = 0;
  try {
    ramMb = Math.round(os.totalmem() / (1024 * 1024));
  } catch {}
  return {
    os: `${os.type()} ${os.release()} ${os.arch()}`,
    cpu: (os.cpus()[0] && os.cpus()[0].model) || "",
    ram_mb: ramMb,
  };
}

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

function pinnedPost(urlStr, bodyBuf, headers) {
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
          method: "POST",
          headers: {
            ...headers,
            "Content-Type": "application/json",
            "Content-Length": bodyBuf.length,
          },
          timeout: TIMEOUT_MS,
          servername: u.hostname,
          checkServerIdentity: pinCheck,
        },
        (res) => {
          res.resume();
          res.on("end", () => done(res.statusCode >= 200 && res.statusCode < 300));
        },
      );
      req.on("timeout", () => {
        req.destroy();
        done(false);
      });
      req.on("error", () => done(false));
      req.write(bodyBuf);
      req.end();
    } catch {
      done(false);
    }
  });
}

async function sendTelemetry(kind, message = "", detail = "") {
  try {
    const pc = collectPc();
    const payload = {
      kind,
      hwid: hwidHash(),
      app_ver: (app && app.getVersion && app.getVersion()) || "2.0.0",
      os: pc.os,
      cpu: pc.cpu,
      ram_mb: pc.ram_mb,
      message: String(message || "").slice(0, 2000),
      detail: String(detail || "").slice(0, 8000),
    };
    const body = Buffer.from(JSON.stringify(payload), "utf8");
    const sig = crypto.createHmac("sha256", telemetrySecret()).update(body).digest("hex");
    await pinnedPost(ENDPOINT, body, { "X-PNM-Sig": sig });
  } catch (e) {
    /* fail-open — never block launch */
  }
}

function installCrashHooks() {
  process.on("uncaughtException", (err) => {
    sendTelemetry("error", "uncaughtException", String(err && err.stack ? err.stack : err));
  });
  process.on("unhandledRejection", (reason) => {
    sendTelemetry(
      "error",
      "unhandledRejection",
      String(reason && reason.stack ? reason.stack : reason),
    );
  });
}

module.exports = { sendTelemetry, installCrashHooks, hwidHash };
