@echo off
setlocal
cd /d "%~dp0"
echo ============================================
echo  ADAPTIVE CYBER DEFENSE - FIRST TIME SETUP
echo ============================================
where py >nul 2>nul
if errorlevel 1 (
  echo Python launcher was not found. Install Python 3.10 or newer and retry.
  pause
  exit /b 1
)
if not exist .venv\Scripts\python.exe (
  echo Creating virtual environment...
  py -m venv .venv
  if errorlevel 1 goto failed
)
echo Installing required dashboard packages...
.venv\Scripts\python.exe -m pip install --upgrade pip
if errorlevel 1 goto failed
.venv\Scripts\python.exe -m pip install -r requirements.txt
if errorlevel 1 goto failed
echo.
echo Starting dashboard at http://127.0.0.1:5001
.venv\Scripts\python.exe dashboard.py
pause
exit /b 0
:failed
echo Setup failed. Check the Python installation and internet connection.
pause
exit /b 1
