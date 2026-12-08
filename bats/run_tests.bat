@echo off
title AEGIS-NIDS - Self-Diagnostics and Test Suite
echo ========================================================
echo   Running AEGIS-NIDS Automated Diagnostics (17 Tests)
echo ========================================================
cd /d "%~dp0.."
python run.py --test
pause
