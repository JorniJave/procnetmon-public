/**
 * Build protect-integrity.json next to packaged binaries.
 *
 *   node scripts/write_protect_integrity.mjs [dir]
 * Default: electron/dist/win-unpacked
 */
import crypto from "crypto";
import fs from "fs";
import path from "path";
import { fileURLToPath } from "url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(__dirname, "..");
const targetDir = path.resolve(process.argv[2] || path.join(root, "electron", "dist", "win-unpacked"));

const REL_FILES = [
  "ProcNetMon.exe", // loader or Electron (unsealed)
  "ProcNetMonCore.exe",
  "resources/payload.pnm",
  "resources/app.asar", // unsealed fallback
];

function sha256File(p) {
  const h = crypto.createHash("sha256");
  h.update(fs.readFileSync(p));
  return h.digest("hex");
}

const files = {};
for (const rel of REL_FILES) {
  const full = path.join(targetDir, rel);
  if (!fs.existsSync(full)) {
    console.warn("skip missing:", rel);
    continue;
  }
  files[rel.replace(/\//g, "\\")] = sha256File(full);
}

if (!Object.keys(files).length) {
  console.error("No files hashed under", targetDir);
  process.exit(1);
}

const out = {
  version: 1,
  createdAt: new Date().toISOString(),
  algorithm: "sha256",
  files,
};

const outPath = path.join(targetDir, "protect-integrity.json");
fs.writeFileSync(outPath, JSON.stringify(out, null, 2) + "\n", "utf8");
console.log("Wrote", outPath, "(" + Object.keys(files).length + " files)");
