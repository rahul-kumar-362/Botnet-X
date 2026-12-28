@echo off
setlocal DisableDelayedExpansion
set "root=%~1"
if not defined root if exist "%~dp0.venv\Scripts\python.exe" set "root=%~dp0."
if not defined root if exist "%~dp0..\Botnet-X\.venv\Scripts\python.exe" set "root=%~dp0..\Botnet-X"
if not defined root if exist "%~dp0..\..\Botnet-X\.venv\Scripts\python.exe" set "root=%~dp0..\..\Botnet-X"
if not defined root goto missing
if not exist "%root%\monitor.cmd" goto missing
if not exist "%root%\.venv\Scripts\python.exe" goto missing
if not exist "%~dp0scripts\monitor.py" goto missing
pushd "%root%" || goto missing
echo Botnet-X 0.11.0 - launch
echo Stop the old collector and server before launching.
echo Existing installation:
cd
echo Only continue if you recognize and trust this installation.
choice /C YN /M "Use this installation"
if not "%errorlevel%"=="1" (
 popd
 exit /b 0
)
".venv\Scripts\python.exe" -B -I -c "import runpy,sys; sys.path.insert(0,sys.argv.pop(1)); runpy.run_module('scripts.preflight08',run_name='__main__')" "%~dp0."
set "result=%errorlevel%"
popd
pause
exit /b %result%
:missing
echo Extract the entire update to a separate folder.
echo Drag the original installation folder containing monitor.cmd and .venv onto launch-v11.cmd.
echo No files were replaced or processes stopped.
pause
exit /b 1
