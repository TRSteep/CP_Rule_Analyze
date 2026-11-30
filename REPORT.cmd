@echo off
setlocal
pushd "%~dp0"
call "%~dp0RUN_PYTHON.cmd" "%~dp0build_report.py" %*
set "cp_exit=%errorlevel%"
popd
exit /b %cp_exit%
