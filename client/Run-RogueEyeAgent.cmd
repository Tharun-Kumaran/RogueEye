@echo off
setlocal
set "CONTROLLER_URL=%~1"
if "%CONTROLLER_URL%"=="" (
    set /p CONTROLLER_URL="Enter RogueEye Controller URL (e.g. http://10.117.120.184:8080): "
)
if "%CONTROLLER_URL%"=="" set "CONTROLLER_URL=http://10.117.120.184:8080"

powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0RogueEyeClientAgent.ps1" "%CONTROLLER_URL%"
pause
