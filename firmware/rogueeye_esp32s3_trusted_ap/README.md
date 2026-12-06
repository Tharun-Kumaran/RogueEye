# RogueEye ESP32-S3 Zero-Trust Wi-Fi Gateway, Edge AI & 16x2 LCD Firmware

## Role in the Client-Server-Gateway Architecture
Instead of connecting laptops or mobile phones directly to untrusted surrounding Wi-Fi networks:
1. Client devices connect to the ESP32-S3 SoftAP (`RogueEye-Gateway` / password `RogueEye123`, gateway IP `192.168.4.1`).
2. The ESP32-S3 scans surrounding 2.4 GHz access points and runs an **On-Device 6-Signal Edge AI Threat Scorer (0-100)** against its **NVS Persistent Rule Book** (`Preferences` namespace `"re_rules"`).
3. Only when an AP matches an approved rule (`SAFE_TRUSTED`, BSSID/security verified, AI risk <= threshold) and has valid credentials/OPEN policy does the ESP32 connect upstream STA pinned to that exact BSSID/channel and enable LWIP **NAPT** (`WiFi.AP.enableNAPT(true)`).
4. Any Evil Twin, lookalike SSID, security downgrade, or rule removal immediately disables NAPT (`WiFi.AP.enableNAPT(false)`) and triggers a priority **16x2 I2C LCD Threat Interrupt**.

## 16x2 I2C Character LCD Wiring (PCF8574 Backpack)
| LCD Pin | ESP32-S3 Pin |
| --- | --- |
| `GND` | `GND` |
| `VCC` | `5V` (or `3.3V` depending on backpack) |
| `SDA` | `GPIO 8` |
| `SCL` | `GPIO 9` |

- Auto-detects I2C address (`0x27` / `0x3F`).
- Displays 4 rotating telemetry screens every 3.5s (Gateway Uplink, Airspace & Clients, Edge AI & Rule Book, Client Connect Info) plus a priority 6s blinking Threat Interrupt on Evil Twin / high-risk detection.

## Flashing with Arduino CLI (`esp32:esp32:esp32s3`)
```powershell
$acli = "$env:LOCALAPPDATA\Programs\Arduino IDE\resources\app\lib\backend\resources\arduino-cli.exe"
& $acli compile --fqbn esp32:esp32:esp32s3 firmware/rogueeye_esp32s3_trusted_ap
& $acli upload -p COM5 --fqbn esp32:esp32:esp32s3 firmware/rogueeye_esp32s3_trusted_ap
```

## Bidirectional Serial Protocol (`115200` baud)
- **Outbound telemetry:** `SCAN N`, `[ESP32-LOCAL-SOFTAP-META]`, `[ESP32-LOCAL-SOFTAP]`, `[ESP32-OTA-SCAN]` (5-line `SSID/BSSID/RSSI/Channel/Encryption`), `[ESP32-AI-SCORE]`, `[ESP32-GW-STATUS]`, `[ESP32-RULE-ACK]`.
- **Inbound commands:** `CMD:STATUS`, `CMD:SCAN_NOW`, `CMD:CONNECT_NOW`, `CMD:DISCONNECT_UPLINK`, `CMD:RULE_CLEAR`, `CMD:RULE_ADD|ssid|bssid|enc|mesh|maxRisk|pass`, `CMD:RULE_DEL|ssid|bssid`, `CMD:STRICT|0|1`, `CMD:LCD_MSG|line1|line2`.
