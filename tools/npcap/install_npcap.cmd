@echo off
setlocal EnableExtensions
REM Free Npcap does NOT support /S (OEM only). Run interactive setup so install can finish.
if exist "%SystemRoot%\System32\Npcap\wpcap.dll" exit /b 0
if exist "%SystemRoot%\System32\wpcap.dll" exit /b 0

cd /d "%~dp0"
set "FOUND="
for %%F in (npcap-*.exe) do (
  set "FOUND=%%~fF"
  goto :run
)
echo Npcap installer not found in %~dp0
exit /b 2

:run
echo Installing "%FOUND%" (interactive — free Npcap has no silent mode)...
start /wait "" "%FOUND%"
exit /b %ERRORLEVEL%
