@echo off
cd /d "%~dp0"
if not exist node_modules\electron\dist\electron.exe (
  call npm ci || (pause & exit /b 1)
  node node_modules\electron\install.js || (pause & exit /b 1)
)
start "" node_modules\electron\dist\electron.exe .
