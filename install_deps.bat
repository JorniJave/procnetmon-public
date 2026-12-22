@echo off
setlocal EnableExtensions
cd /d "%~dp0"
python "%~dp0scripts\ensure_deps.py"
if errorlevel 1 pause
exit /b %errorlevel%
