@echo off
setlocal DisableDelayedExpansion
rem Use the extracted 0.6 analysis code with an existing local installation.
rem No server, collector or network adapter is started or stopped.
set "root=%~1"
if not defined root if exist "%~dp0.venv\Scripts\python.exe" set "root=%~dp0."
if not defined root if exist "%~dp0..\Botnet-X\.venv\Scripts\python.exe" set "root=%~dp0..\Botnet-X"
if not defined root goto missing
if not exist "%root%\monitor.cmd" goto missing
if not exist "%root%\.venv\Scripts\python.exe" goto missing

if not exist "%~dp0training\run.py" goto missing
pushd "%root%" || goto missing
echo Botnet-X 0.6 - optional CPU training on the packaged CIC sample
echo Your collector and dashboard can stay open.
echo Existing installation:
cd
".venv\Scripts\python.exe" -B -I -c "import runpy,sys; sys.path.insert(0,sys.argv.pop(1)); runpy.run_module('training.run', run_name='__main__')" "%~dp0." --device cpu --dataset "%~dp0colab\CIC2017-v06.npz"
set "result=%errorlevel%"
popd
pause
exit /b %result%
:missing
echo Extract the full update to a new folder.
echo Drag your trusted, existing Botnet-X folder onto train-v06.cmd.
echo Choose the folder containing monitor.cmd, .venv, data and models.
echo No files were replaced or processes stopped.
pause
exit /b 1
