@echo off
title AEGIS-NIDS - Frontend Dashboard
echo ========================================================
echo   Launching AEGIS-NIDS Security Operations Dashboard
echo ========================================================
cd /d "%~dp0.."
python frontend\frontend.py
if errorlevel 1 (
    echo [!] An error occurred while running frontend.
    pause
)
