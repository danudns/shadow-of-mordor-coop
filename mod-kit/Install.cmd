@echo off
rem Shadow of Mordor co-op mod: double-click to install (or update).
rem Runs install.ps1 with PowerShell's script policy bypassed for this window only (no setting is changed)
rem and keeps the window open so you can read the result.
setlocal
if not exist "%~dp0install.ps1" goto missing
if not exist "%~dp0bink2w64.dll" goto missing
if not exist "%~dp0somguard.ini" goto missing
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0install.ps1" -NoPause %*
echo.
pause
exit /b
:missing
echo The mod's files are not next to Install.cmd.
echo Extract (unzip) the whole folder first, then double-click Install.cmd inside the extracted folder.
echo.
pause
