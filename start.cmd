@echo off
setlocal
cd /d "%~dp0"
if exist ".venv\Scripts\python.exe" goto launch
where py >nul 2>nul && (
    py -3.12 -m venv .venv || goto fail
    goto launch
)
if exist "%LOCALAPPDATA%\Programs\Python\Python312\python.exe" (
    "%LOCALAPPDATA%\Programs\Python\Python312\python.exe" -m venv .venv || goto fail
    goto launch
)
echo Install Python 3.12 with the Windows Python launcher.
goto fail
:launch
".venv\Scripts\python.exe" bootstrap.py %*
if errorlevel 1 goto fail
exit /b 0
:fail
echo Startup failed. Review the message above and the README.
pause
exit /b 1
