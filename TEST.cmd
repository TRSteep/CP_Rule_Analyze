@echo off
setlocal
pushd "%~dp0"
call "%~dp0RUN_PYTHON.cmd" -m unittest discover -s "%~dp0." -v
set "cp_exit=%errorlevel%"
popd
if not defined CP_NO_PAUSE pause
exit /b %cp_exit%
