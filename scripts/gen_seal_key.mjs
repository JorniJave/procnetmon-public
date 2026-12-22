/**
 * Generate shared AES-256 seal key for loader (C header) + Node seal scripts.
 * Run once per release (or reuse for rebuilds of same channel).
 *
 *   node scripts/gen_seal_key.mjs [--force]
 */
import crypto from "crypto";
import fs from "fs";
import path from "path";
import { fileURLToPath } from "url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");
const EMBED = path.join(ROOT, "protect", "embed");
const force = process.argv.includes("--force");

fs.mkdirSync(EMBED, { recursive: true });
const hexPath = path.join(EMBED, "seal_key.hex");
const hPath = path.join(EMBED, "seal_key.h");

let key;
if (!force && fs.existsSync(hexPath)) {
  key = Buffer.from(fs.readFileSync(hexPath, "utf8").trim(), "hex");
  if (key.length !== 32) key = crypto.randomBytes(32);
} else {
  key = crypto.randomBytes(32);
}

fs.writeFileSync(hexPath, key.toString("hex") + "\n", "utf8");

const bytes = [...key].map((b) => `0x${b.toString(16).padStart(2, "0")}`).join(", ");
const hdr = `/* auto-generated — do not edit; node scripts/gen_seal_key.mjs */
#pragma once
static const unsigned char PNM_SEAL_KEY[32] = { ${bytes} };
static const unsigned PNM_SEAL_KEY_LEN = 32;
`;
fs.writeFileSync(hPath, hdr, "utf8");
console.log("seal key →", hexPath, "+", hPath);
