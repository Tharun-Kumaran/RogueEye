@echo off
setlocal
cd /d "C:\Users\tharu\eclipse-workspace\RogueEye"
set /p DEPS=<target\cp.txt
"C:\Users\tharu\.p2\pool\plugins\org.eclipse.justj.openjdk.hotspot.jre.full.win32.x86_64_25.0.5.v20261030-0959\jre\bin\java.exe" -cp "target\classes;%DEPS%" com.rogueeye.dnslab.RogueEyeDnsLab %*
pause
