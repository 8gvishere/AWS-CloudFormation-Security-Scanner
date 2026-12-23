@echo off
setlocal
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  echo Creating Python virtual environment...
  py -m venv .venv 2>nul
  if errorlevel 1 python -m venv .venv
)
if not exist ".venv\Scripts\python.exe" (
  echo ERROR: Python 3.10+ not found. Install Python and try again.
  pause
  exit /b 1
)
echo Installing/updating project requirements...
".venv\Scripts\python.exe" -m pip install -e ".[dev]"
if errorlevel 1 (
  echo ERROR: Dependency installation failed.
  pause
  exit /b 1
)
echo.
echo Opening http://127.0.0.1:8000 in your browser is the next step.
echo To stop the application, press Ctrl+C.
".venv\Scripts\python.exe" -m scanner serve
pause
