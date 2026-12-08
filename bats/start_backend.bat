@echo off
title AEGIS-NIDS - Backend REST API Service
echo ========================================================
echo   Launching AEGIS-NIDS Backend REST API Engine
echo ========================================================
cd /d "%~dp0.."
python backend\backend.py --mode api
if errorlevel 1 (
    echo [!] An error occurred while running backend.
    pause
)
