@echo off
setlocal
cd /d "%~dp0"
where python >nul 2>nul
if errorlevel 1 (
  echo Python 3.10 or newer is required. Install Python and enable Add Python to PATH.
  pause
  exit /b 1
)
if not exist ".venv\Scripts\python.exe" (
  python -m venv .venv
  if errorlevel 1 goto failed
)
.venv\Scripts\python.exe -m pip install -r requirements.txt --quiet
if errorlevel 1 goto failed
REM This release uses port 5001 so an older CyberShield server on port 5000 cannot be reused.
powershell -NoProfile -ExecutionPolicy Bypass -Command "try { Invoke-WebRequest 'http://127.0.0.1:5001' -TimeoutSec 2 -UseBasicParsing | Out-Null; exit 0 } catch { exit 1 }"
if not errorlevel 1 (
  start "" "http://127.0.0.1:5001"
  exit /b 0
)
start "CyberShield V4 Server" /min ".venv\Scripts\python.exe" app.py
for /L %%i in (1,1,30) do (
  powershell -NoProfile -ExecutionPolicy Bypass -Command "try { Invoke-WebRequest 'http://127.0.0.1:5001' -TimeoutSec 1 -UseBasicParsing | Out-Null; exit 0 } catch { exit 1 }"
  if not errorlevel 1 goto opened
  timeout /t 1 /nobreak >nul
)
echo CyberShield did not start. Run run.bat to see diagnostic messages.
pause
exit /b 1
:opened
start "" "http://127.0.0.1:5001"
exit /b 0
:failed
echo Setup failed. Check your internet connection, then run run.bat.
pause
exit /b 1
