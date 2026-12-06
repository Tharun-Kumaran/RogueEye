# RogueEye — Zero-Trust ESP32-S3 Wi-Fi Gateway, AI Firewall & 16×2 I²C LCD Control Center

RogueEye is a portable **Client–Server–Gateway** Wi-Fi security platform built on **ESP32-S3 + 16×2 I²C LCD (PCF8574) + Java 25 + MySQL 8.4 + Docker**:

1. **Zero-Trust Wi-Fi Gateway (`firmware/rogueeye_esp32s3_trusted_ap/`)**:
   - Instead of connecting laptops or mobile phones directly to unknown surrounding Wi-Fi, clients connect to the ESP32-S3 SoftAP **`RogueEye-Gateway`** (`192.168.4.1`).
   - The ESP32-S3 scans 2.4 GHz airspace, evaluates every AP against its **Persistent NVS Rule Book** and **On-Device 6-Signal Edge AI Threat Scorer (0–100)**, and only enables upstream **LWIP NAPT** (`WiFi.AP.enableNAPT(true)`) when an AP is verified `SAFE_TRUSTED`.
   - Any Evil Twin BSSID mismatch, lookalike SSID, security downgrade, or rule revocation immediately cuts NAPT (`WiFi.AP.enableNAPT(false)`) and triggers a blinking **16×2 I²C LCD Threat Interrupt**.
2. **16×2 Character LCD HUD (PCF8574 I²C @ `0x27`/`0x3F`, `SDA=GPIO8`, `SCL=GPIO9`)**:
   - Displays 4 rotating telemetry screens (Gateway Uplink, Airspace & Clients, Edge AI & Rule Book, Client AP/IP) plus live Threat Interrupt alerts and custom dashboard messages (`CMD:LCD_MSG`).
3. **Explainable 6-Signal AI Security Engine (`src/com/rogueeye/AiThreatEngine.java`)**:
   - Scores every surrounding AP (`0–100`) using Evil Twin BSSID mismatch, Encryption Downgrade/Open lure, Levenshtein SSID lookalike detection, Welford RSSI Z-Score anomaly tracking, Channel collision, and IEEE 802.3 U/L MAC spoofing, plus an interactive **AI Security Advisor** (`/api/ai/ask`).
4. **Java 25 Backend, Desktop Control Center & Web Dashboard**:
   - Web Control Center served on `http://localhost:8080/` and `/dashboard` (plus standalone interactive mode at **https://tharun-kumaran.github.io/RogueEye/**).
   - Multi-device endpoint onboarding at `/connect` and native JavaFX Desktop UI (`Launch-RogueEye.cmd`).

## Quick Start with Docker Compose (Portable Anywhere)
```bash
# Pull prebuilt image from GitHub Container Registry or build locally:
docker pull ghcr.io/tharun-kumaran/rogueeye:latest
docker compose up -d
```
- **Web Control Center & AI Dashboard:** `http://localhost:8080/`
- **Device Onboarding Portal:** `http://localhost:8080/connect`
- **MySQL 8.4 Database:** `localhost:3306` (auto-initialized from `docker/schema.sql`)

## Easy 8-Client Onboarding
- Connect up to **8 laptops and phones** to **`RogueEye-Gateway`** (password **`RogueEye123`**).
- Scan the offline **Wi-Fi Auto-Join QR** or open **`http://192.168.4.1/join`** to register a friendly device name (persisted in ESP32 NVS), or download **`/download/wifi-join`** (`Join-RogueEye-WiFi.cmd`) on Windows.

## Real Over-the-Air (OTA) 2.4 GHz Evil Twin Demo
To broadcast **real 2.4 GHz fake endpoints** from your Windows laptop's Wi-Fi adapter (using standard Windows Mobile Hotspot API — zero packet injection) so the ESP32-S3 genuinely detects, scores, and dodges them over the air:
```powershell
.\Run-Real-OTA-Demo.cmd
```
(Automatically restores your original Windows Mobile Hotspot SSID and band on exit.)

> **Hardware Note (Windows Host):** Plug your ESP32-S3 + 16×2 I²C LCD into USB (`COM5` CH343) and run `Launch-RogueEye.cmd` or `java -cp "target/classes;..." com.rogueeye.RogueEyeServer` natively on Windows to bridge USB Serial telemetry + NVS rule sync alongside Docker or local MySQL (`MySQL80`). If MySQL is temporarily unreachable, `DatabaseStorage` automatically falls back to in-memory storage without failing requests.
