@echo off
cd /d "C:\Users\tharu\eclipse-workspace\RogueEye"
set /p DEPS=<target\cp.txt
start "" "C:\Users\tharu\.p2\pool\plugins\org.eclipse.justj.openjdk.hotspot.jre.full.win32.x86_64_25.0.5.v20261030-0959\jre\bin\javaw.exe" --enable-native-access=ALL-UNNAMED -cp "target\classes;%DEPS%" com.rogueeye.RogueEyeLauncher
