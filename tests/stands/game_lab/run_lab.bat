@echo off
cd /d "%~dp0"
call "%~dp0_resolve_python.cmd" || exit /b 1
start "coin-clicker-site" cmd /k %PNM_PY% %PNM_PY_OPTS% server.py
timeout /t 1 /nobreak >nul
start "coin-clicker-desktop" cmd /k %PNM_PY% %PNM_PY_OPTS% mini_game.py
echo Site: http://127.0.0.1:18100/
echo Desktop: auto-starts site if needed. Scoreboard inside the window.
pause
