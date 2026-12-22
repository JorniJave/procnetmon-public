@echo off
setlocal EnableExtensions
cd /d "%~dp0"
echo === ProcNetMon: freeze to one EXE ===
python -m pip install -q -r requirements.txt pyinstaller
if errorlevel 1 (
  echo pip failed
  exit /b 1
)
python -m PyInstaller --noconfirm --clean packaging\ProcNetMon.spec
if errorlevel 1 (
  echo PyInstaller failed
  exit /b 1
)
echo.
echo OK: "%~dp0dist\ProcNetMon.exe"
dir "%~dp0dist\ProcNetMon.exe"
