@echo off
setlocal
pushd "%~dp0"
call "%~dp0RUN_PYTHON.cmd" "%~dp0collect_checkpoint.py" %*
set "cp_exit=%errorlevel%"
echo.
if "%cp_exit%"=="0" (echo Collection finished.) else (echo Collection failed or incomplete. See messages above.)
popd
if not defined CP_NO_PAUSE pause
exit /b %cp_exit%
