@echo off
setlocal
cd /d "%~dp0"
call "%~dp0_resolve_python.cmd" || exit /b 1
"%PNM_PY%" %PNM_PY_OPTS% server_protected.py
