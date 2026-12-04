# RogueEye — Wi-Fi Evil Twin Detection & Endpoint Guard

RogueEye is a Java 25 + ESP32-S3 + MySQL wireless security control center that detects Evil Twin Wi-Fi access points (same SSID, untrusted BSSID / encryption downgrade) and automatically disconnects protected Windows endpoints.

**Live Web Control Center:** https://tharun-kumaran.github.io/RogueEye/

## Architecture
- **Java Backend & HTTP Server (`src/com/rogueeye/RogueEyeServer.java`):** Port `8080` server hosting `/connect`, `/agent.ps1`, `/download/windows`, `/scan`, `/api/policy`, `/api/agent/heartbeat`, `/api/agents`, `/api/stats`, `/api/observations`, `/api/events`.
- **JavaFX Desktop Control Center (`src/com/rogueeye/RogueEyeApp.java`):** 5-view native desktop UI (`Monitor`, `Devices`, `Trusted Networks`, `Analytics`, `ESP32 Serial`) with local Windows `netsh` auto-disconnect protection.
- **ESP32-S3 Firmware (`firmware/rogueeye_esp32s3_trusted_ap/`):** 2.4 GHz Trusted SoftAP & OTA airspace scanner reporting over USB Serial (`115200` baud).
- **Windows Endpoint Agents (`client/`):** Zero-Java PowerShell (`RogueEyeClientAgent.ps1`) and Pure Java (`RogueEyeClientAgent.java`) endpoint guards with offline policy caching and remote disconnect support.
- **MySQL Persistence (`docker/schema.sql`):** Stores `access_points`, `observations`, and `detection_events`.

## Quick Start with Docker Compose (Server + MySQL)
```bash
docker compose up --build -d
```
- RogueEye HTTP Server & Onboarding Portal: `http://localhost:8080/connect`
- MySQL Database: `localhost:3306` (`rogueeye` schema auto-initialized from `docker/schema.sql`)

> **Windows Host Note:** Docker runs the RogueEye HTTP Server and MySQL database cleanly anywhere. For local Windows `netsh` auto-disconnect, JavaFX desktop UI, and direct ESP32-S3 USB `COM5` serial scanning, run `Launch-RogueEye.cmd` natively on Windows (set `ROGUEEYE_DB_URL`, `ROGUEEYE_DB_USER`, `ROGUEEYE_DB_PASSWORD` if connecting to a custom MySQL instance).
