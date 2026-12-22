# ProcNetMon release: deps -> electron-builder NSIS+portable (afterPack cleans/seals)
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
$Electron = Join-Path $Root "electron"
$Protected = $args -contains "-Protected" -or $args -contains "-protected"

Write-Host "=== ProcNetMon release build ===" -ForegroundColor Cyan
Write-Host "Root: $Root  Protected: $Protected"

# Optional Authenticode: load CSC_* from electron/build/signing.env
$SigningEnv = Join-Path $Electron "build\signing.env"
if (Test-Path $SigningEnv) {
  Write-Host "=== loading signing.env ===" -ForegroundColor Cyan
  Get-Content $SigningEnv | ForEach-Object {
    $line = $_.Trim()
    if (-not $line -or $line.StartsWith("#") -or $line -notmatch "=") { return }
    $k, $v = $line.Split("=", 2)
    Set-Item -Path "Env:$($k.Trim())" -Value $v.Trim()
  }
} else {
  Write-Host "No signing.env — unsigned build (SmartScreen may warn). See electron/build/signing.env.example" -ForegroundColor Yellow
}

$Ico = Join-Path $Electron "build\icon.ico"
if (-not (Test-Path $Ico)) {
  Write-Host "Icon missing - running scripts\make_icon.py..." -ForegroundColor Yellow
  python (Join-Path $Root "scripts\make_icon.py")
  if (-not (Test-Path $Ico)) { throw "No icon at $Ico" }
}

Write-Host "=== seal key ==="
node (Join-Path $Root "scripts\gen_seal_key.mjs")
if ($LASTEXITCODE -ne 0) { throw "gen_seal_key failed" }

Write-Host "=== portable API backend (pnm-api.exe) ===" -ForegroundColor Cyan
& powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $Root "scripts\build_pnm_api.ps1")
if ($LASTEXITCODE -ne 0) { throw "build_pnm_api failed" }
$PnmApi = Join-Path $Root "packaging\dist\pnm-api\pnm-api.exe"
if (-not (Test-Path $PnmApi)) { throw "Missing $PnmApi — API will not start on clean PCs" }

Write-Host "=== Npcap installer (NSIS bundle) ==="
python (Join-Path $Root "scripts\ensure_npcap.py")
if ($LASTEXITCODE -ne 0) { throw "ensure_npcap failed" }

Write-Host "=== bundled Nmap check ==="
$NmapExe = Join-Path $Root "tools\nmap\nmap.exe"
if (-not (Test-Path $NmapExe)) {
  python (Join-Path $Root "scripts\ensure_nmap.py")
  if (-not (Test-Path $NmapExe)) {
    Write-Host "WARN: tools\nmap\nmap.exe missing" -ForegroundColor Yellow
  }
}

$LoaderOut = Join-Path $Root "protect\dist\ProcNetMonLoader.exe"
$ProtectBuild = Join-Path $Root "protect\build"
Write-Host "=== native loader (optional) ==="
$cmake = Get-Command cmake -ErrorAction SilentlyContinue
if ($cmake) {
  New-Item -ItemType Directory -Force -Path (Join-Path $Root "protect\dist") | Out-Null
  & cmake -S (Join-Path $Root "protect") -B $ProtectBuild -A x64
  if ($LASTEXITCODE -eq 0) {
    & cmake --build $ProtectBuild --config Release
    $built = @(
      (Join-Path $ProtectBuild "Release\ProcNetMonLoader.exe"),
      (Join-Path $ProtectBuild "ProcNetMonLoader.exe")
    ) | Where-Object { Test-Path $_ } | Select-Object -First 1
    if ($built) {
      Copy-Item $built $LoaderOut -Force
      Write-Host "Loader OK: $LoaderOut" -ForegroundColor Green
    }
  } else {
    Write-Host "cmake configure failed - afterPack will skip seal" -ForegroundColor Yellow
  }
} else {
  Write-Host "cmake not found - afterPack will skip seal without loader" -ForegroundColor Yellow
}

Push-Location $Electron
try {
  Write-Host "=== npm install ==="
  npm install
  if ($LASTEXITCODE -ne 0) { throw "npm install failed" }

  if ($Protected) {
    Write-Host "=== obfuscate + lattice ===" -ForegroundColor Cyan
    node ..\scripts\pnm_obfuscate.mjs
    if ($LASTEXITCODE -ne 0) { throw "obfuscate failed" }
  } else {
    Write-Host "=== integrity.json ==="
    node ..\scripts\write_integrity.mjs
    if ($LASTEXITCODE -ne 0) { throw "integrity failed" }
  }

  Write-Host "=== electron-builder (NSIS + portable) ==="
  $env:CSC_IDENTITY_AUTO_DISCOVERY = "false"
  npx electron-builder --win nsis portable
  if ($LASTEXITCODE -ne 0) { throw "electron-builder failed" }

  Write-Host ""
  Write-Host "OK - artifacts in electron\dist\" -ForegroundColor Green
  Get-ChildItem (Join-Path $Electron "dist") -File | ForEach-Object {
    "{0,12:N0}  {1}" -f $_.Length, $_.Name
  }
}
finally {
  Pop-Location
}
