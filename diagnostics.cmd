@echo off
setlocal
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  echo Python environment missing. Complete setup with start.cmd first.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -m scripts.diagnostics
set "result=%errorlevel%"
pause
exit /b %result%
