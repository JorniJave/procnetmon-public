#!/usr/bin/env node
/** Write electron/integrity.json without obfuscating (for normal builds). */
import crypto from "crypto";
import fs from "fs";
import path from "path";
import { fileURLToPath } from "url";

const ELECTRON = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "electron");
const list = [
  "main.cjs", "telemetry.cjs", "update.cjs", "preload.cjs", "preload-loader.cjs", "package.json",
  "renderer/index.html", "renderer/loader.html", "renderer/app.js",
  "renderer/app-boot.js", "renderer/pnm-select.js", "renderer/styles.css",
];
const files = {};
for (const rel of list) {
  const full = path.join(ELECTRON, rel);
  if (!fs.existsSync(full)) continue;
  files[rel] = crypto.createHash("sha256").update(fs.readFileSync(full)).digest("hex");
}
const out = path.join(ELECTRON, "integrity.json");
fs.writeFileSync(out, JSON.stringify({
  version: 1,
  createdAt: new Date().toISOString(),
  algorithm: "sha256",
  files,
}, null, 2));
console.log("wrote", out, Object.keys(files).length, "files");
