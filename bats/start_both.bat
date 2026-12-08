@echo off
title AEGIS-NIDS - Starting Backend and Frontend
echo ========================================================
echo   Launching AEGIS-NIDS (Backend API + Frontend UI)
echo ========================================================
echo.
cd /d "%~dp0.."
python run.py --both
if errorlevel 1 (
    echo [!] An error occurred while running the system.
    pause
)
