@echo off
REM NetWatch launcher - PowerShell backend (no dependencies, richest data on Windows)
REM Double-click this file to start the monitor and open the dashboard.
cd /d "%~dp0"
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0netwatch.ps1" %*
pause
