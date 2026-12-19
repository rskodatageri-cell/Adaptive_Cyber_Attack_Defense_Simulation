@echo off
setlocal
cd /d "%~dp0"
if not exist .venv\Scripts\python.exe (
  echo Run setup_and_run.bat once first to create the virtual environment.
  pause
  exit /b 1
)
echo Installing optional PyTorch deep-learning dependency...
.venv\Scripts\python.exe -m pip install -r requirements-ml.txt
if errorlevel 1 (
  echo WARNING: PyTorch could not be installed for this Python version.
  echo The dashboard will still work; the deep-learning button will report the dependency status.
)
echo.
echo Installing optional post-quantum cryptography dependency...
.venv\Scripts\python.exe -m pip install -r requirements-pqc.txt
if errorlevel 1 (
  echo WARNING: pqcrypto could not be installed for this Python version.
  echo The dashboard will still work; the PQC demo will report the dependency status.
)
echo.
echo Optional dependency installation attempt completed.
pause
