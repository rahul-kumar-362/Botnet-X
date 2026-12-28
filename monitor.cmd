@echo off
setlocal
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  echo Run start.cmd once to install dependencies, then stop the server.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -m scripts.monitor
if errorlevel 1 (
  echo This launch did not complete. Review the message above.
  pause
  exit /b 1
)
