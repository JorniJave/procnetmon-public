@echo off
setlocal EnableExtensions
set PYTHONUTF8=1
set PYTHONIOENCODING=utf-8
title ProcNetMon
cd /d "%~dp0"

set "PNM_LOG=%TEMP%\ProcNetMon-bat.log"
echo ==== %DATE% %TIME% ==== > "%PNM_LOG%"
echo cwd=%CD%>> "%PNM_LOG%"

if /I "%~1"=="/admin" (
  net session >nul 2>&1
  if errorlevel 1 (
    echo Requesting UAC...
    echo elevating>> "%PNM_LOG%"
    powershell -NoProfile -ExecutionPolicy Bypass -Command "Start-Process -FilePath '%~f0' -ArgumentList '/admin' -Verb RunAs"
    exit /b
  )
)

if exist "%ProgramData%\ProcNetMon" (
  echo acl-check>> "%PNM_LOG%"
  powershell -NoProfile -ExecutionPolicy Bypass -Command "try { $p='%ProgramData%\ProcNetMon'; $t=Join-Path $p '.acltest'; [IO.File]::WriteAllText($t,'1'); Remove-Item $t -Force -EA SilentlyContinue } catch { icacls $p /grant '*S-1-5-32-545:(OI)(CI)M' /T /C /Q 2>$null }" >> "%PNM_LOG%" 2>&1
)

where python >nul 2>&1
if errorlevel 1 (
  echo Python not found. Install Python 3.10+ and tick Add to PATH.
  echo FAIL python>> "%PNM_LOG%"
  pause
  exit /b 1
)

echo === ProcNetMon: free ports 8765 / 8888 ===
echo ports>> "%PNM_LOG%"
powershell -NoProfile -ExecutionPolicy Bypass -Command "foreach($p in 8765,8888){ Get-NetTCPConnection -LocalPort $p -State Listen -EA SilentlyContinue | ForEach-Object { Stop-Process -Id $_.OwningProcess -Force -EA SilentlyContinue } }" >> "%PNM_LOG%" 2>&1

echo === ProcNetMon: Python deps ===
echo deps>> "%PNM_LOG%"
python "%~dp0scripts\ensure_deps.py"
if errorlevel 1 (
  echo Dependency check FAILED. Log: %PNM_LOG%
  echo FAIL deps>> "%PNM_LOG%"
  pause
  exit /b 1
)

echo === ProcNetMon: bundled Nmap ===
echo nmap>> "%PNM_LOG%"
python "%~dp0scripts\ensure_nmap.py" >> "%PNM_LOG%" 2>&1

if not exist "%ProgramData%\ProcNetMon" mkdir "%ProgramData%\ProcNetMon" 2>nul

where node >nul 2>&1
if errorlevel 1 (
  echo Node.js not found. Install LTS from https://nodejs.org/
  echo FAIL node>> "%PNM_LOG%"
  pause
  exit /b 1
)

echo === ProcNetMon: Electron deps ===
echo electron-deps>> "%PNM_LOG%"
cd /d "%~dp0electron"
if not exist "node_modules\electron\package.json" (
  echo npm install...
  call npm install
  if errorlevel 1 (
    echo FAIL npm install>> "%PNM_LOG%"
    goto FAIL
  )
)

cd /d "%~dp0"
echo === Closing old ProcNetMon Electron ===
echo kill-old>> "%PNM_LOG%"
powershell -NoProfile -ExecutionPolicy Bypass -Command "Get-CimInstance Win32_Process -Filter \"Name='electron.exe'\" -EA SilentlyContinue | Where-Object { $_.CommandLine -match 'ProcNetMon|tools\\\\ProcNetMon\\\\electron' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -EA SilentlyContinue }; Get-Process ProcNetMon -EA SilentlyContinue | Stop-Process -Force -EA SilentlyContinue" >> "%PNM_LOG%" 2>&1

echo === Starting ProcNetMon UI ===
echo starting electron>> "%PNM_LOG%"
cd /d "%~dp0electron"
if not exist "node_modules\electron\package.json" (
  echo Electron package missing.
  echo FAIL electron package>> "%PNM_LOG%"
  goto FAIL
)

set "PNM_RUN=%TEMP%\ProcNetMon-run.cmd"
> "%PNM_RUN%" (
  echo @echo off
  echo cd /d "%~dp0electron"
  echo call npm start ^>^> "%PNM_LOG%" 2^>^&1
)
start "ProcNetMon" "%PNM_RUN%"
echo started-ok>> "%PNM_LOG%"

echo.
echo Waiting for loader window...
REM ping delay works even when stdin is redirected (unlike timeout)
ping -n 8 127.0.0.1 >nul

set "PNM_OK=0"
powershell -NoProfile -ExecutionPolicy Bypass -Command "Get-CimInstance Win32_Process -Filter \"Name='electron.exe'\" -EA SilentlyContinue | Where-Object { $_.CommandLine -match 'ProcNetMon|tools\\\\ProcNetMon\\\\electron' } | Select-Object -First 1 | ForEach-Object { exit 0 }; exit 2" >> "%PNM_LOG%" 2>&1
if not errorlevel 1 set "PNM_OK=1"

if "%PNM_OK%"=="0" (
  echo retry wait...
  ping -n 6 127.0.0.1 >nul
  powershell -NoProfile -ExecutionPolicy Bypass -Command "Get-CimInstance Win32_Process -Filter \"Name='electron.exe'\" -EA SilentlyContinue | Where-Object { $_.CommandLine -match 'ProcNetMon|tools\\\\ProcNetMon\\\\electron' } | Select-Object -First 1 | ForEach-Object { exit 0 }; exit 2" >> "%PNM_LOG%" 2>&1
  if not errorlevel 1 set "PNM_OK=1"
)

if "%PNM_OK%"=="0" (
  echo.
  echo Electron did not stay up. See log:
  echo %PNM_LOG%
  echo -----
  type "%PNM_LOG%"
  echo -----
  pause
  exit /b 1
)

echo.
echo OK - ProcNetMon should be on screen.
echo In the loader press Start / Zapustit.
echo Log: %PNM_LOG%
echo You can close this console; the app keeps running.
ping -n 4 127.0.0.1 >nul
exit /b 0

:FAIL
echo.
echo Electron failed. Log: %PNM_LOG%
echo ----- log -----
type "%PNM_LOG%"
echo ---------------
pause
exit /b 1
