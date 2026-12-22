# Build portable FastAPI backend: packaging/dist/pnm-api/pnm-api.exe
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
Set-Location $Root

Write-Host "=== pip: PyInstaller + runtime deps ===" -ForegroundColor Cyan
python -m pip install -U pip wheel
python -m pip install -r requirements.txt
python -m pip install "pyinstaller>=6.3"

$Dist = Join-Path $Root "packaging\dist\pnm-api"
$Work = Join-Path $Root "packaging\build\pnm-api"
New-Item -ItemType Directory -Force -Path (Join-Path $Root "packaging\dist") | Out-Null
if (Test-Path $Dist) { Remove-Item $Dist -Recurse -Force }
if (Test-Path $Work) { Remove-Item $Work -Recurse -Force }

Write-Host "=== PyInstaller pnm-api (onedir) ===" -ForegroundColor Cyan
python -m PyInstaller `
  --noconfirm `
  --clean `
  --distpath (Join-Path $Root "packaging\dist") `
  --workpath $Work `
  (Join-Path $Root "packaging\pnm-api.spec")

$Exe = Join-Path $Dist "pnm-api.exe"
if (-not (Test-Path $Exe)) { throw "pnm-api.exe missing at $Exe" }

# Stage next to electron resources expectation: electron/../packaging/dist/pnm-api
# Also copy flat alias at packaging/dist/pnm-api.exe for resolvePythonCmd in unpackaged tests
Copy-Item $Exe (Join-Path $Root "packaging\dist\pnm-api.exe") -Force

Write-Host "OK $Exe" -ForegroundColor Green
Get-ChildItem $Dist | Select-Object -First 15 Name, Length
