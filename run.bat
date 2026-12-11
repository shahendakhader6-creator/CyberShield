@echo off
title CyberShield V4 Launcher
cd /d "%~dp0"
echo Checking Python 3...
python --version
if errorlevel 1 (echo Python 3.10+ was not found.& pause & exit /b 1)
if not exist .venv\Scripts\python.exe (python -m venv .venv)
.venv\Scripts\python.exe -m pip install --upgrade pip
.venv\Scripts\python.exe -m pip install -r requirements.txt
if errorlevel 1 (echo Dependency installation failed.& pause & exit /b 1)
echo Starting CyberShield V4 on http://127.0.0.1:5001
start "" http://127.0.0.1:5001
.venv\Scripts\python.exe app.py
pause
