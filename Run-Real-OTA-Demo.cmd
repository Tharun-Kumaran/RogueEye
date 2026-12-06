@echo off
cd /d "%~dp0"
echo Launching RogueEye Real Over-the-Air 2.4 GHz Evil Twin Demo...
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0demo\Real-OTA-EvilTwin-Demo.ps1" %*
pause
