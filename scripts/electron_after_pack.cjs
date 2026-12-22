/**
 * electron-builder afterPack:
 *  1) Strip junk (Chromium licenses, unused locales)
 *  2) Refresh integrity.json inside app.asar (builder rewrites package.json)
 *  3) Optional seal + native loader
 */
const fs = require("fs");
const path = require("path");
const { spawnSync } = require("child_process");

exports.default = async function afterPack(context) {
  const appOutDir = context.appOutDir;
  const root = path.resolve(__dirname, "..");
  console.log("[afterPack]", appOutDir);

  const pnmApi = path.join(appOutDir, "resources", "pnm-api", "pnm-api.exe");
  if (!fs.existsSync(pnmApi)) {
    throw new Error(
      `Missing bundled backend ${pnmApi} — run scripts/build_pnm_api.ps1 before electron-builder`,
    );
  }
  console.log("[afterPack] pnm-api.exe OK");

  const junkFiles = ["LICENSE.electron.txt", "LICENSES.chromium.html", "version"];
  for (const j of junkFiles) {
    const p = path.join(appOutDir, j);
    if (fs.existsSync(p)) {
      fs.unlinkSync(p);
      console.log("removed", j);
    }
  }

  const localesDir = path.join(appOutDir, "locales");
  const keepLocales = new Set(["en-US.pak", "ru.pak"]);
  if (fs.existsSync(localesDir)) {
    for (const name of fs.readdirSync(localesDir)) {
      if (!keepLocales.has(name)) fs.unlinkSync(path.join(localesDir, name));
    }
    console.log("locales kept:", [...keepLocales].join(", "));
  }

  /* Critical: rebuild integrity inside asar after electron-builder mutates package.json */
  let r = spawnSync(
    process.execPath,
    [path.join(root, "scripts", "refresh_asar_integrity.mjs"), appOutDir],
    { cwd: root, encoding: "utf8" },
  );
  console.log(r.stdout || "");
  if (r.status !== 0) {
    console.error(r.stderr || "");
    throw new Error("refresh_asar_integrity failed");
  }

  const loaderCandidates = [
    path.join(root, "protect", "build", "Release", "ProcNetMonLoader.exe"),
    path.join(root, "protect", "build", "ProcNetMonLoader.exe"),
    path.join(root, "protect", "dist", "ProcNetMonLoader.exe"),
  ];
  const loaderSrc = loaderCandidates.find((p) => fs.existsSync(p));

  if (!loaderSrc) {
    console.warn("[afterPack] No ProcNetMonLoader.exe — skip seal.");
    spawnSync(
      process.execPath,
      [path.join(root, "scripts", "write_protect_integrity.mjs"), appOutDir],
      { cwd: root, encoding: "utf8", stdio: "inherit" },
    );
    return;
  }

  r = spawnSync(process.execPath, [path.join(root, "scripts", "gen_seal_key.mjs")], {
    cwd: root,
    encoding: "utf8",
  });
  if (r.status !== 0) throw new Error("gen_seal_key failed");

  r = spawnSync(process.execPath, [path.join(root, "scripts", "seal_payload.mjs"), appOutDir], {
    cwd: root,
    encoding: "utf8",
  });
  console.log(r.stdout || "");
  if (r.status !== 0) throw new Error("seal_payload failed");

  const electronExe = path.join(appOutDir, "ProcNetMon.exe");
  const coreExe = path.join(appOutDir, "ProcNetMonCore.exe");
  if (fs.existsSync(electronExe) && !fs.existsSync(coreExe)) {
    fs.renameSync(electronExe, coreExe);
    console.log("renamed ProcNetMon.exe → ProcNetMonCore.exe");
  }
  fs.copyFileSync(loaderSrc, path.join(appOutDir, "ProcNetMon.exe"));
  console.log("installed loader as ProcNetMon.exe from", loaderSrc);

  spawnSync(
    process.execPath,
    [path.join(root, "scripts", "write_protect_integrity.mjs"), appOutDir],
    { cwd: root, encoding: "utf8", stdio: "inherit" },
  );
};
