/**
 * After electron-builder packs app.asar it often rewrites package.json.
 * Recompute integrity.json INSIDE the asar so the loader gate matches reality.
 *
 *   node scripts/refresh_asar_integrity.mjs <appOutDir>
 */
import crypto from "crypto";
import fs from "fs";
import path from "path";
import { createRequire } from "module";
import { fileURLToPath } from "url";
import { mkdtempSync, rmSync } from "fs";
import os from "os";

const require = createRequire(import.meta.url);
const asarPath = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  "..",
  "electron",
  "node_modules",
  "@electron",
  "asar",
);
const asar = require(asarPath);

const appOutDir = path.resolve(process.argv[2] || "electron/dist-out/win-unpacked");
const asarFile = path.join(appOutDir, "resources", "app.asar");
if (!fs.existsSync(asarFile)) {
  console.warn("no app.asar at", asarFile);
  process.exit(0);
}

const LIST = [
  "main.cjs",
  "telemetry.cjs",
  "update.cjs",
  "preload.cjs",
  "preload-loader.cjs",
  "package.json",
  "renderer/index.html",
  "renderer/loader.html",
  "renderer/app.js",
  "renderer/app-boot.js",
  "renderer/pnm-select.js",
  "renderer/styles.css",
];

const tmp = mkdtempSync(path.join(os.tmpdir(), "pnm-asar-"));
try {
  asar.extractAll(asarFile, tmp);
  const files = {};
  for (const rel of LIST) {
    const full = path.join(tmp, rel);
    if (!fs.existsSync(full)) continue;
    files[rel] = crypto.createHash("sha256").update(fs.readFileSync(full)).digest("hex");
  }
  const manifest = {
    version: 1,
    createdAt: new Date().toISOString(),
    algorithm: "sha256",
    files,
  };
  fs.writeFileSync(path.join(tmp, "integrity.json"), JSON.stringify(manifest, null, 2));
  await asar.createPackage(tmp, asarFile);
  console.log("refreshed asar integrity.json:", Object.keys(files).length, "files");
} finally {
  rmSync(tmp, { recursive: true, force: true });
}
