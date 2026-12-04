@echo off
setlocal
cd /d "C:\Users\tharu\eclipse-workspace\RogueEye"

set "JAVA_BIN=C:\Users\tharu\.p2\pool\plugins\org.eclipse.justj.openjdk.hotspot.jre.full.win32.x86_64_25.0.5.v20261030-0959\jre\bin\java.exe"
powershell -NoProfile -Command "$cp = (Get-Content 'target\cp.txt' -Raw).Trim(); & '%JAVA_BIN%' --enable-native-access=ALL-UNNAMED -cp \"target\classes;$cp\" 'RogueEye-Demo-Preflight.java'"

echo.
call Prepare-RogueEye-Android.cmd --no-pause

echo.
echo ============================================================
echo   REMAINING PHYSICAL SETUP STEPS (PERFORM MANUALLY)
echo ============================================================
echo   1. LEGITIMATE ROUTER : Keep ON, SSID = ROGUEEYE_LAB (WPA2, 2.4 GHz).
echo   2. ROGUEEYE LAUNCH   : Double-click Launch-RogueEye.cmd (if not running).
echo   3. ESP32-S3 USB      : Select detected COM port in RogueEye ^& click Connect.
echo   4. TRUST ROUTER      : Connect laptop to router ROGUEEYE_LAB ^& click "Trust current Wi-Fi"
echo                          (ensure Android hotspot is OFF while trusting).
echo   5. ANDROID HOTSPOT   : Configure Hotspot SSID = ROGUEEYE_LAB, Band = 2.4 GHz, turn ON.
echo   6. TERMUX PORTAL     : Run the python command shown above in Termux on the phone.
echo   7. LIVE DEMO         :
echo        - Watch ESP32 detect ROGUEEYE_LAB collision in RogueEye Monitor.
echo        - (Optional portal demo) Toggle Auto-disconnect OFF, join Android hotspot,
echo          open http://^<PHONE_GATEWAY_IP^>:8090/ and submit dummy credentials.
echo        - Toggle Auto-disconnect ON to observe instant Windows Wi-Fi disconnect
echo          and MySQL THREAT_PREVENTED_DISCONNECT event.
echo ============================================================
echo.
if /i not "%~1"=="--no-pause" pause
endlocal
