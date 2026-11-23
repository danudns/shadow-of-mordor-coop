@echo off
rem Shadow of Mordor co-op mod: double-click to uninstall (after install it lives in <game>\x64\somcoop).
setlocal
if not exist "%~dp0uninstall.ps1" (
  echo uninstall.ps1 is not next to Uninstall.cmd.
  pause
  exit /b
)
rem One line on purpose: uninstall may delete this folder, and cmd reads batch files line by line.
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0uninstall.ps1" -NoPause & echo. & pause & exit /b
