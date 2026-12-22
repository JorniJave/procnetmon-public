/**
 * PNM Lattice — non-ordinary second-pass obfuscation.
 *
 * Not another javascript-obfuscator preset. Source is shredded into rotating
 * XOR/lattice chunks, then wrapped in a tiny stub that only reconstitutes
 * when process.env.PNM_RTK matches the seal key (injected by native loader).
 *
 * Without the loader key the module is opaque noise — no readable strings,
 * no ASTs worth decompiling until runtime unlock.
 *
 * Applied to Electron main/preload (.cjs) only (Node Module._compile path).
 * Renderer stays on javascript-obfuscator (CSP / no Module._compile).
 */
import crypto from "crypto";
import fs from "fs";
import path from "path";

const CHUNK = 48;

function latticeScramble(buf, key) {
  const out = Buffer.alloc(buf.length);
  for (let i = 0; i < buf.length; i++) {
    const k = key[i % key.length];
    const rot = (k + (i * 13) + (i >> 3)) & 0xff;
    out[i] = buf[i] ^ k ^ rot ^ ((i * 31) & 0xff);
  }
  return out;
}

function emitStub(chunksB64, keyHexExpectedPrefix) {
  /* Stub intentionally weird: lattice walk + keyed decode. No plaintext paths. */
  return `"use strict";
(function(){
  var R = process.env.PNM_RTK || "";
  if (!R || R.length < 32) { process.exit(0xC0000001); }
  var key = Buffer.from(R.slice(0, 64), "hex");
  if (key.length !== 32) process.exit(0xC0000001);
  var expect = "${keyHexExpectedPrefix}";
  if (key.toString("hex").slice(0, 8) !== expect) process.exit(0xC0000001);
  var parts = ${JSON.stringify(chunksB64)};
  var raw = Buffer.alloc(0);
  for (var i = 0; i < parts.length; i++) {
    var chunk = Buffer.from(parts[i], "base64");
    var out = Buffer.alloc(chunk.length);
    for (var j = 0; j < chunk.length; j++) {
      var ix = raw.length + j;
      var k = key[ix % 32];
      var rot = (k + (ix * 13) + (ix >> 3)) & 255;
      out[j] = chunk[j] ^ k ^ rot ^ ((ix * 31) & 255);
    }
    raw = Buffer.concat([raw, out]);
  }
  var Module = require("module");
  var m = new Module(module.filename, module.parent);
  m.filename = module.filename;
  m.paths = module.paths;
  m._compile(raw.toString("utf8"), module.filename);
  module.exports = m.exports;
})();
`;
}

/**
 * @param {string} filePath
 * @param {Buffer} sealKey 32 bytes
 */
export function latticeWrapFile(filePath, sealKey) {
  const src = fs.readFileSync(filePath);
  const scrambled = latticeScramble(src, sealKey);
  const chunks = [];
  for (let i = 0; i < scrambled.length; i += CHUNK) {
    chunks.push(scrambled.subarray(i, i + CHUNK).toString("base64"));
  }
  const stub = emitStub(chunks, sealKey.toString("hex").slice(0, 8));
  fs.writeFileSync(filePath, stub, "utf8");
  return { chunks: chunks.length, stubBytes: stub.length, srcBytes: src.length };
}
