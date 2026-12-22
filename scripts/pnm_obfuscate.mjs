#!/usr/bin/env node
/**
 * ProcNetMon release protector (upgraded)
 *
 * Pass A — javascript-obfuscator (aggressive, per target)
 * Pass B — PNM Lattice wrap on main/preload (.cjs): loader-bound key (PNM_RTK)
 * Pass C — integrity.json + Python compileall
 *
 * Usage:
 *   node scripts/pnm_obfuscate.mjs
 *   node scripts/pnm_obfuscate.mjs --dry-run
 *   node scripts/pnm_obfuscate.mjs --no-lattice
 */
import crypto from "crypto";
import fs from "fs";
import path from "path";
import { fileURLToPath } from "url";
import { createRequire } from "module";
import { spawnSync } from "child_process";
import { latticeWrapFile } from "./pnm_lattice.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");
const ELECTRON = path.join(ROOT, "electron");
const dry = process.argv.includes("--dry-run");
const noLattice = process.argv.includes("--no-lattice");
const require = createRequire(import.meta.url);

function walk(dir, pred, out = []) {
  if (!fs.existsSync(dir)) return out;
  for (const name of fs.readdirSync(dir)) {
    if (name === "node_modules" || name === "dist" || name === "build") continue;
    const full = path.join(dir, name);
    const st = fs.statSync(full);
    if (st.isDirectory()) walk(full, pred, out);
    else if (pred(full)) out.push(full);
  }
  return out;
}

function sha256File(p) {
  return crypto.createHash("sha256").update(fs.readFileSync(p)).digest("hex");
}

function loadObfuscator() {
  try {
    return require(path.join(ELECTRON, "node_modules", "javascript-obfuscator"));
  } catch {
    try {
      return require("javascript-obfuscator");
    } catch {
      console.error("Install: npm i -D javascript-obfuscator --prefix electron");
      process.exit(1);
    }
  }
}

/* ensure seal key exists for lattice + seal */
spawnSync(process.execPath, [path.join(__dirname, "gen_seal_key.mjs")], {
  cwd: ROOT,
  stdio: "inherit",
});
const sealKey = Buffer.from(
  fs.readFileSync(path.join(ROOT, "protect", "embed", "seal_key.hex"), "utf8").trim(),
  "hex",
);

const obfuscator = loadObfuscator();

const TARGETS = walk(ELECTRON, (f) => {
  const rel = path.relative(ELECTRON, f).replace(/\\/g, "/");
  if (rel.startsWith("dist/")) return false;
  if (rel.startsWith("node_modules/")) return false;
  if (/\.(cjs|js)$/i.test(f) && !/\.min\.js$/i.test(f)) return true;
  return false;
});

/** Unusual preset: split identifiers + high CFF + rc4 strings + numbers to expressions */
const OBFUSCATE_OPTS = {
  compact: true,
  controlFlowFlattening: true,
  controlFlowFlatteningThreshold: 1,
  deadCodeInjection: true,
  deadCodeInjectionThreshold: 0.45,
  debugProtection: false,
  disableConsoleOutput: true,
  identifierNamesGenerator: "mangled-shuffled",
  renameGlobals: false,
  selfDefending: true,
  stringArray: true,
  stringArrayCallsTransform: true,
  stringArrayCallsTransformThreshold: 0.9,
  stringArrayEncoding: ["rc4"],
  stringArrayIndexShift: true,
  stringArrayRotate: true,
  stringArrayShuffle: true,
  stringArrayWrappersCount: 3,
  stringArrayWrappersChainedCalls: true,
  stringArrayWrappersParametersMaxCount: 4,
  stringArrayWrappersType: "function",
  stringArrayThreshold: 1,
  splitStrings: true,
  splitStringsChunkLength: 4,
  transformObjectKeys: true,
  unicodeEscapeSequence: true,
  numbersToExpressions: true,
  simplify: false,
  seed: crypto.createHash("sha256").update(sealKey).digest().readUInt32BE(0),
};

console.log(`ProcNetMon obfuscator — Pass A: ${TARGETS.length} JS files${dry ? " (dry-run)" : ""}`);

for (const file of TARGETS) {
  const rel = path.relative(ELECTRON, file);
  const src = fs.readFileSync(file, "utf8");
  if (src.length > 2_000_000) {
    console.log("skip large", rel);
    continue;
  }
  if (src.includes("PNM Lattice") || src.includes("PNM_RTK") && src.includes("lattice")) {
    console.log("skip already-lattice", rel);
    continue;
  }
  try {
    const isRenderer = /renderer[\\/]/.test(rel);
    const isPreload = /preload/.test(rel);
    const result = obfuscator.obfuscate(src, {
      ...OBFUSCATE_OPTS,
      target: isRenderer ? "browser" : "node",
      selfDefending: !isPreload,
      unicodeEscapeSequence: isRenderer,
      /* preload: slightly softer wrappers so Electron bridge survives */
      stringArrayWrappersCount: isPreload ? 1 : 3,
      deadCodeInjectionThreshold: isPreload ? 0.15 : 0.45,
    });
    if (!dry) fs.writeFileSync(file, result.getObfuscatedCode(), "utf8");
    console.log("A ok", rel, `(${src.length} → ${result.getObfuscatedCode().length})`);
  } catch (e) {
    console.warn("A fail", rel, e.message || e);
  }
}

/* Pass B — Lattice wrap Node entrypoints (loader unlocks with PNM_RTK) */
if (!noLattice && !dry) {
  console.log("Pass B: PNM Lattice (loader-bound)");
  const latticeTargets = [
    "main.cjs",
    "preload.cjs",
    "preload-loader.cjs",
  ].map((r) => path.join(ELECTRON, r)).filter((p) => fs.existsSync(p));

  for (const file of latticeTargets) {
    try {
      const info = latticeWrapFile(file, sealKey);
      console.log(
        "B ok",
        path.relative(ELECTRON, file),
        `chunks=${info.chunks} stub=${info.stubBytes} src=${info.srcBytes}`,
      );
    } catch (e) {
      console.warn("B fail", path.relative(ELECTRON, file), e.message || e);
    }
  }
}

const integrityFiles = [
  "main.cjs",
  "preload.cjs",
  "preload-loader.cjs",
  "package.json",
  "renderer/index.html",
  "renderer/loader.html",
  "renderer/app.js",
  "renderer/app-boot.js",
  "renderer/pnm-select.js",
].filter((rel) => fs.existsSync(path.join(ELECTRON, rel)));

const files = {};
for (const rel of integrityFiles) {
  files[rel.replace(/\\/g, "/")] = sha256File(path.join(ELECTRON, rel));
}
const manifest = {
  version: 1,
  createdAt: new Date().toISOString(),
  algorithm: "sha256",
  lattice: !noLattice,
  files,
};
const manifestPath = path.join(ELECTRON, "integrity.json");
if (!dry) fs.writeFileSync(manifestPath, JSON.stringify(manifest, null, 2), "utf8");
console.log("integrity.json", Object.keys(files).length, "entries");

const py = process.platform === "win32" ? "python" : "python3";
const pnm = path.join(ROOT, "pnm");
if (fs.existsSync(pnm)) {
  const r = spawnSync(py, ["-m", "compileall", "-q", pnm], { cwd: ROOT, encoding: "utf8" });
  console.log("compileall", r.status === 0 ? "ok" : (r.stderr || r.stdout || r.status));
}

console.log(dry ? "Dry run complete." : "Done. Use dist:protected / build_release -Protected; run ONLY via loader (PNM_RTK).");
