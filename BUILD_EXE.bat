@echo off
setlocal
cd /d "%~dp0"
where py >nul 2>nul || (echo Python launcher is required. Install Python 3.10+ and retry.& pause & exit /b 1)
py -3 -m pip install --upgrade pip
py -3 -m pip install -r requirements.txt pyinstaller
if errorlevel 1 (echo Dependency installation failed.& pause& exit /b 1)
py -3 -m PyInstaller --noconfirm --clean --onedir --windowed --name CyberShield --add-data "templates;templates" --add-data "static;static" desktop_launcher.py
if errorlevel 1 (echo EXE build failed.& pause& exit /b 1)
echo.
echo Build complete: dist\CyberShield\CyberShield.exe
echo Copy the entire dist\CyberShield folder to the target PC, not just the EXE.
pause
