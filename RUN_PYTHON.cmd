@echo off
setlocal
if not exist "%~dp0runtime\python.exe" (
  echo Portable Python not found. Extract the complete v9.1.4 archive with its runtime directory.
  exit /b 2
)
"%~dp0runtime\python.exe" %*
exit /b %errorlevel%
