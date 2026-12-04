@echo off
setlocal EnableDelayedExpansion
cd /d "C:\Users\tharu\eclipse-workspace\RogueEye"

set "NO_PAUSE=0"
if /i "%~1"=="--no-pause" set "NO_PAUSE=1"

echo ============================================================
echo   ROGUEEYE ANDROID MOCK PORTAL PREPARATION
echo ============================================================

set "PORTAL_SRC=demo\termux_mock_portal.py"
if not exist "%PORTAL_SRC%" (
    echo [ERROR] Missing %PORTAL_SRC%. Cannot prepare Android portal.
    goto :finish
)

set "ADB_BIN="
where adb >nul 2>&1
if %errorlevel%==0 (
    for /f "delims=" %%A in ('where adb') do if not defined ADB_BIN set "ADB_BIN=%%A"
)
if not defined ADB_BIN if exist "%LOCALAPPDATA%\Android\Sdk\platform-tools\adb.exe" (
    set "ADB_BIN=%LOCALAPPDATA%\Android\Sdk\platform-tools\adb.exe"
)

if not defined ADB_BIN (
    echo [ADB] Not installed or not found on PATH.
    echo       (ADB is optional - you can copy the file manually over USB MTP.)
    goto :manual_steps
)

echo [ADB] Found: %ADB_BIN%
echo [ADB] Checking connected Android devices...
set "DEVICE_FOUND=0"
set "DEVICE_UNAUTH=0"
for /f "skip=1 tokens=1,2" %%D in ('"%ADB_BIN%" devices 2^>nul') do (
    if /i "%%E"=="device" (
        set "DEVICE_FOUND=1"
        set "DEVICE_SERIAL=%%D"
    )
    if /i "%%E"=="unauthorized" (
        set "DEVICE_UNAUTH=1"
    )
)

if "!DEVICE_UNAUTH!"=="1" (
    echo [ADB] Phone detected but UNAUTHORIZED.
    echo       Unlock your phone and tap "Allow USB debugging", then re-run.
    goto :manual_steps
)

if "!DEVICE_FOUND!"=="0" (
    echo [ADB] No Android device connected via USB debugging.
    echo       Connect phone via USB with USB Debugging enabled, or use manual copy below.
    goto :manual_steps
)

for /f "delims=" %%M in ('"%ADB_BIN%" -s !DEVICE_SERIAL! shell getprop ro.product.model 2^>nul') do set "PHONE_MODEL=%%M"
for /f "delims=" %%V in ('"%ADB_BIN%" -s !DEVICE_SERIAL! shell getprop ro.build.version.release 2^>nul') do set "ANDROID_VER=%%V"
echo [ADB] Connected Device : !PHONE_MODEL! (Android !ANDROID_VER!, Serial: !DEVICE_SERIAL!)

echo [ADB] Transferring %PORTAL_SRC% to /sdcard/Download/termux_mock_portal.py ...
"%ADB_BIN%" -s !DEVICE_SERIAL! push "%PORTAL_SRC%" /sdcard/Download/termux_mock_portal.py
if %errorlevel%==0 (
    echo [OK] File transferred safely to phone Downloads folder.
) else (
    echo [WARN] adb push failed. Use manual USB MTP copy below.
)

set "TERMUX_INSTALLED=0"
for /f "delims=" %%P in ('"%ADB_BIN%" -s !DEVICE_SERIAL! shell pm list packages com.termux 2^>nul') do (
    echo %%P | findstr /i "package:com.termux" >nul && set "TERMUX_INSTALLED=1"
)

if "!TERMUX_INSTALLED!"=="1" (
    echo [OK] Termux (com.termux) IS installed on this phone.
) else (
    echo [ACTION REQUIRED] Termux is NOT installed on this phone.
    echo   Install Termux safely from F-Droid or GitHub Releases.
)
goto :termux_commands

:manual_steps
echo.
echo --- MANUAL FILE TRANSFER (NO ADB NEEDED) ---
echo   1. Connect your Android phone via USB (File Transfer / MTP mode).
echo   2. Copy: C:\Users\tharu\eclipse-workspace\RogueEye\demo\termux_mock_portal.py
echo      into your phone's internal storage "Download" folder.
echo   3. Install Termux from F-Droid / GitHub if not already installed.

:termux_commands
echo.
echo --- EXACT COMMANDS TO RUN IN TERMUX ON THE ANDROID PHONE ---
echo   1. Grant Termux storage access (one-time, tap Allow on phone):
echo        termux-setup-storage
echo   2. Install Python 3 (one-time):
echo        pkg update ^&^& pkg install python -y
echo   3. Start the Classroom Mock HTTP Portal:
echo        python ~/storage/downloads/termux_mock_portal.py --port 8090
echo.
echo   (Portal automatically validates http://^<LAPTOP_IP^>:8080/status before sending
echo    callback events, and continues working locally even if Firewall blocks 8080.)

:finish
if "%NO_PAUSE%"=="0" pause
endlocal
