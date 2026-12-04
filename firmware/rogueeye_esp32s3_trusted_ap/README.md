# RogueEye ESP32-S3 Trusted AP & 2.4 GHz Scanner Firmware

## Purpose
Used for the **Routerless Physical Evil Twin Demonstration** where:
- **ESP32-S3 N16R8** broadcasts the legitimate trusted AP (`ROGUEEYE_LAB`, WPA2-PSK, real factory-burned Espressif SoftAP MAC) at reduced TX power (`8.5 dBm`).
- **Android phone** broadcasts the Rogue Evil Twin AP (`ROGUEEYE_LAB`, WPA2-PSK, 2.4 GHz, same password, different BSSID) at full power near the Windows laptop.
- **Windows laptop** runs RogueEye Controller + MySQL and connects to the Android hotspot.

## Arduino IDE Flashing Instructions (ESP32-S3 N16R8)
1. Install **ESP32 by Espressif Systems** (v2.0.14+ or v3.x) via **Tools → Board → Boards Manager**.
2. Open `rogueeye_esp32s3_trusted_ap.ino` in Arduino IDE.
3. Configure **Tools**:
   - **Board:** `ESP32S3 Dev Module`
   - **Port:** Select your ESP32-S3 USB-UART port (e.g., `COM5` CH343)
   - **Upload Speed:** `921600` (or `460800` if flaky)
   - **Flash Size:** `16MB (128Mb)`
   - **PSRAM:** `OPI PSRAM`
   - **USB CDC On Boot:** `Disabled` when using the dedicated CH343 UART USB port (`COM5`), or `Enabled` if using the native USB-OTG port.
4. Click **Upload**.
5. **Close Arduino Serial Monitor** after verifying output so `COM5` is free for RogueEye!

## Serial Output Distinction
- **`[ESP32-LOCAL-SOFTAP]`** — The ESP32-S3's own real transmitting SoftAP (`WiFi.softAPmacAddress()`), reported locally with reference RSSI `-35 dBm`.
- **`[ESP32-OTA-SCAN]`** — Genuine over-the-air 2.4 GHz scan results from `WiFi.scanNetworks()` (includes the Android phone's `ROGUEEYE_LAB` hotspot and any nearby 2.4 GHz APs).
- **`[ESP32-LOCAL-SOFTAP-META]`** — Machine-readable identity line allowing RogueEye's **ESP32 Serial** tab to register the ESP32 SoftAP BSSID as trusted in 1 click without connecting Windows to the ESP32 AP.

## Known Radio Limitations
- **2.4 GHz only:** ESP32-S3 cannot scan 5 GHz hotspots; ensure the Android hotspot is set to **2.4 GHz**.
- **Single-radio `WIFI_AP_STA` jitter:** During each 6-second scan (~1.5s channel sweep), SoftAP beacons pause briefly. This does not affect the demonstration because the Windows laptop connects to the Android hotspot rather than the ESP32 SoftAP.
- **Channel matching happens at boot:** Turn ON the Android hotspot *before* pressing Reset on the ESP32-S3 if you want the SoftAP to auto-match the Android hotspot's exact channel.
