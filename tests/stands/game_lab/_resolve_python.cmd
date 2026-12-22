@echo off
REM Sets PNM_PY (+ optional PNM_PY_OPTS) to a usable Python 3 interpreter.
set "PNM_PY="
set "PNM_PY_OPTS="
if defined PNM_PYTHON if exist "%PNM_PYTHON%" (
  set "PNM_PY=%PNM_PYTHON%"
  exit /b 0
)
where py >nul 2>&1 && (
  set "PNM_PY=py"
  set "PNM_PY_OPTS=-3"
  exit /b 0
)
where python >nul 2>&1 || goto :nopy
for /f "delims=" %%i in ('where python 2^>nul') do (
  echo %%i | findstr /i "WindowsApps" >nul
  if errorlevel 1 (
    set "PNM_PY=%%i"
    exit /b 0
  )
)
:nopy
echo [Coin Forge] Python 3 not found.
echo Install from https://www.python.org/downloads/ ^(check "Add to PATH"^)
echo or set PNM_PYTHON=C:\Path\to\python.exe
echo Packaged ProcNetMon API ^(pnm-api.exe^) cannot run these stands alone.
exit /b 1
