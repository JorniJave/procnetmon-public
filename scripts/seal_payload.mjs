/**
 * Seal Electron resources into resources/payload.pnm (AES-256-GCM).
 * Removes plaintext app.asar + resources/app (pnm) from the install tree.
 *
 * Format PNM2 (native loader compatible, flags=0 raw bundle):
 *   magic[4]="PNM2" | ver u32 | flags u32 | nonce[12] | tag[16] | ctLen u64 | ciphertext
 * Bundle entries: pathLen u32 | fileLen u64 | path utf8 | file bytes
 *
 *   node scripts/seal_payload.mjs <appOutDir>
 */
import crypto from "crypto";
import fs from "fs";
import path from "path";
import { fileURLToPath } from "url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");
const appOutDir = path.resolve(process.argv[2] || path.join(ROOT, "electron", "dist", "win-unpacked"));
const resDir = path.join(appOutDir, "resources");
const keyHex = fs.readFileSync(path.join(ROOT, "protect", "embed", "seal_key.hex"), "utf8").trim();
const key = Buffer.from(keyHex, "hex");
if (key.length !== 32) throw new Error("bad seal_key.hex");

function walkFiles(dir, base = dir, out = []) {
  if (!fs.existsSync(dir)) return out;
  for (const name of fs.readdirSync(dir)) {
    const full = path.join(dir, name);
    const st = fs.statSync(full);
    if (st.isDirectory()) walkFiles(full, base, out);
    else out.push({ full, rel: path.relative(base, full).replace(/\\/g, "/") });
  }
  return out;
}

function packBundleRaw() {
  const parts = [];
  const asar = path.join(resDir, "app.asar");
  if (fs.existsSync(asar)) {
    const data = fs.readFileSync(asar);
    const rel = Buffer.from("app.asar", "utf8");
    const hdr = Buffer.alloc(12);
    hdr.writeUInt32LE(rel.length, 0);
    hdr.writeBigUInt64LE(BigInt(data.length), 4);
    parts.push(hdr, rel, data);
  }
  const appDir = path.join(resDir, "app");
  for (const f of walkFiles(appDir)) {
    const data = fs.readFileSync(f.full);
    const rel = Buffer.from("app/" + f.rel, "utf8");
    const hdr = Buffer.alloc(12);
    hdr.writeUInt32LE(rel.length, 0);
    hdr.writeBigUInt64LE(BigInt(data.length), 4);
    parts.push(hdr, rel, data);
  }
  if (!parts.length) throw new Error("nothing to seal under " + resDir);
  return Buffer.concat(parts);
}

function rmrf(p) {
  if (!fs.existsSync(p)) return;
  fs.rmSync(p, { recursive: true, force: true });
}

const plainRaw = packBundleRaw();
const nonce = crypto.randomBytes(12);
const cipher = crypto.createCipheriv("aes-256-gcm", key, nonce);
const ciphertext = Buffer.concat([cipher.update(plainRaw), cipher.final()]);
const tag = cipher.getAuthTag();

const out = Buffer.alloc(48 + ciphertext.length);
out.write("PNM2", 0, 4, "ascii");
out.writeUInt32LE(1, 4);
out.writeUInt32LE(0, 8); // flags=0 raw
nonce.copy(out, 12);
tag.copy(out, 24);
out.writeBigUInt64LE(BigInt(ciphertext.length), 40);
ciphertext.copy(out, 48);

const outPath = path.join(resDir, "payload.pnm");
fs.writeFileSync(outPath, out);

rmrf(path.join(resDir, "app.asar"));
rmrf(path.join(resDir, "app.asar.unpacked"));
rmrf(path.join(resDir, "app"));

console.log("sealed", outPath, `(${out.length} bytes, plain ${plainRaw.length})`);
