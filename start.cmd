@echo off
setlocal
cd /d "%~dp0"
where py >nul 2>nul || (echo Install Python 3.12 with the Windows Python launcher. & goto fail)
if not exist ".venv\Scripts\python.exe" py -3.12 -m venv .venv || goto fail
".venv\Scripts\python.exe" bootstrap.py %*
if errorlevel 1 goto fail
exit /b 0
:fail
echo Startup failed. Review the message above and the README.
pause
exit /b 1
