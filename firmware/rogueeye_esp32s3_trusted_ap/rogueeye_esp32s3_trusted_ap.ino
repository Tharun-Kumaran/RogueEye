/*
 * RogueEye ESP32-S3 N16R8 — Routerless Trusted AP & Airspace Scanner Firmware
 *
 * Role in Routerless Evil Twin Demonstration:
 *   - Acts as the LEGITIMATE TRUSTED 2.4 GHz Access Point (SSID: ROGUEEYE_LAB)
 *     using the ESP32-S3's real factory-burned SoftAP hardware MAC address.
 *   - Scans 2.4 GHz airspace before activating SoftAP (clean scan-before-SoftAP)
 *     to discover the Android rogue hotspot's channel, BSSID, RSSI, and encryption.
 *   - Starts SoftAP on the matching channel (when feasible) at reduced TX power
 *     so the Android phone hotspot naturally presents a stronger signal to Windows.
 *   - Periodically scans in WIFI_AP_STA mode and emits BOTH:
 *       1. Locally hosted SoftAP self-identity (clearly tagged [ESP32-LOCAL-SOFTAP])
 *       2. Genuine over-the-air scanned APs (clearly tagged [ESP32-OTA-SCAN])
 *     using the exact 5-line RogueEye USB serial protocol at 115200 baud:
 *       SSID:
 *       BSSID:
 *       RSSI:
 *       Channel:
 *       Encryption:
 *
 * SAFETY:
 *   - Educational classroom lab ONLY.
 *   - No deauthentication frames, no packet injection, no fabricated BSSIDs.
 */

#include <WiFi.h>
#include "esp_wifi.h"

// ==================== CONFIGURABLE LAB SETTINGS ====================
static const char* LAB_SSID       = "ROGUEEYE_LAB";
static const char* LAB_WPA2_PASS  = "RogueEyeLab123";  // >= 8 chars; match Android hotspot WPA2 password
static const int   DEFAULT_CH     = 6;                 // Fallback 2.4 GHz channel if phone hotspot not yet active
static const unsigned long SCAN_INTERVAL_MS = 6000;    // Periodic scan interval in WIFI_AP_STA mode
// ===================================================================

static int activeSoftApChannel = DEFAULT_CH;
static String softApBssid = "";
static unsigned long scanCounter = 0;
static unsigned long lastScanMs = 0;

String authModeToString(wifi_auth_mode_t mode) {
    switch (mode) {
        case WIFI_AUTH_OPEN:            return "OPEN";
        case WIFI_AUTH_WEP:             return "WEP";
        case WIFI_AUTH_WPA_PSK:         return "WPA";
        case WIFI_AUTH_WPA2_PSK:        return "WPA2";
        case WIFI_AUTH_WPA_WPA2_PSK:    return "WPA/WPA2";
        case WIFI_AUTH_WPA2_ENTERPRISE: return "WPA2-ENT";
        case WIFI_AUTH_WPA3_PSK:        return "WPA3";
        case WIFI_AUTH_WPA2_WPA3_PSK:   return "WPA2/WPA3";
        default:                        return "SECURED";
    }
}

void emitFiveLineObservation(
        const String& tag,
        const String& ssid,
        const String& bssid,
        int rssi,
        int channel,
        const String& encryption) {
    Serial.println(tag);
    Serial.println("SSID: " + ssid);
    Serial.println("BSSID: " + bssid);
    Serial.println("RSSI: " + String(rssi) + " dBm");
    Serial.println("Channel: " + String(channel));
    Serial.println("Encryption: " + encryption);
    Serial.println("---");
}

void emitLocalSoftApMetadataAndObservation() {
    if (softApBssid.length() == 0) {
        return;
    }
    // Machine-readable self-identity line for RogueEyeApp 1-click "Register ESP32 SoftAP as Trusted"
    Serial.println("[ESP32-LOCAL-SOFTAP-META] SSID=" + String(LAB_SSID)
            + " BSSID=" + softApBssid
            + " CH=" + String(activeSoftApChannel)
            + " ENC=WPA2");

    // Report the real transmitting ESP32-S3 SoftAP hardware BSSID (marked as local self-AP, not OTA scan)
    // RSSI -35 dBm represents local co-located transmitter reference level.
    emitFiveLineObservation(
            "[ESP32-LOCAL-SOFTAP]",
            String(LAB_SSID),
            softApBssid,
            -35,
            activeSoftApChannel,
            "WPA2");
}

int performAirspaceScan(bool selectTargetChannel) {
    scanCounter++;
    Serial.println("SCAN " + String(scanCounter));

    // Active 2.4 GHz scan (non-async, do not show hidden SSIDs with blank names)
    int n = WiFi.scanNetworks(false, false);
    int detectedTargetChannel = -1;

    if (n < 0) {
        Serial.println("[ESP32-WARN] WiFi.scanNetworks returned error: " + String(n));
        return -1;
    }

    Serial.println("[ESP32-INFO] Over-the-air 2.4 GHz scan found " + String(n) + " AP(s).");

    for (int i = 0; i < n; i++) {
        String ssid = WiFi.SSID(i);
        String bssid = WiFi.BSSIDstr(i);
        bssid.toUpperCase();
        int rssi = WiFi.RSSI(i);
        int ch = WiFi.channel(i);
        String enc = authModeToString(WiFi.encryptionType(i));

        if (ssid.length() == 0 || bssid.length() == 0) {
            continue;
        }

        // Skip our own SoftAP if somehow echoed in scan results
        if (softApBssid.length() > 0 && bssid.equalsIgnoreCase(softApBssid)) {
            continue;
        }

        if (selectTargetChannel && ssid.equals(LAB_SSID) && ch >= 1 && ch <= 13) {
            detectedTargetChannel = ch;
            Serial.println("[ESP32-INFO] Detected peer '" + String(LAB_SSID)
                    + "' on Channel " + String(ch) + " (BSSID " + bssid + ", " + String(rssi) + " dBm)");
        }

        emitFiveLineObservation("[ESP32-OTA-SCAN]", ssid, bssid, rssi, ch, enc);
    }

    WiFi.scanDelete();
    return detectedTargetChannel;
}

void setup() {
    Serial.begin(115200);
    delay(1200);

    Serial.println("====================================================");
    Serial.println("  ROGUEEYE ESP32-S3 TRUSTED AP + 2.4 GHz SCANNER");
    Serial.println("  Lab SSID : " + String(LAB_SSID));
    Serial.println("====================================================");

    // PHASE 1: Clean Scan-Before-SoftAP (WIFI_STA only)
    // Discovers the Android hotspot's real channel & BSSID before activating SoftAP.
    WiFi.persistent(false);
    WiFi.disconnect(true, true);
    WiFi.mode(WIFI_STA);
    delay(250);

    Serial.println("[ESP32-BOOT] Phase 1: Running initial 2.4 GHz scan before SoftAP...");
    int peerChannel = performAirspaceScan(true);
    if (peerChannel >= 1 && peerChannel <= 13) {
        activeSoftApChannel = peerChannel;
        Serial.println("[ESP32-BOOT] Matching SoftAP channel to detected peer: Ch " + String(activeSoftApChannel));
    } else {
        activeSoftApChannel = DEFAULT_CH;
        Serial.println("[ESP32-BOOT] Peer '" + String(LAB_SSID)
                + "' not detected yet; using default Channel " + String(activeSoftApChannel));
    }

    // PHASE 2: Activate Legitimate Trusted SoftAP in WIFI_AP_STA mode
    WiFi.mode(WIFI_AP_STA);
    delay(200);

    // Lower ESP32 TX power so the Android hotspot placed near the Windows laptop
    // naturally has a stronger RSSI during the routerless Evil Twin test.
    WiFi.setTxPower(WIFI_POWER_8_5dBm);

    bool apStarted = WiFi.softAP(LAB_SSID, LAB_WPA2_PASS, activeSoftApChannel, 0 /* visible */, 4 /* max conn */);
    delay(250);

    softApBssid = WiFi.softAPmacAddress();
    softApBssid.toUpperCase();

    if (apStarted) {
        Serial.println("[ESP32-BOOT] Trusted SoftAP ACTIVE!");
        Serial.println("[ESP32-BOOT] SoftAP SSID    : " + String(LAB_SSID));
        Serial.println("[ESP32-BOOT] SoftAP BSSID   : " + softApBssid);
        Serial.println("[ESP32-BOOT] SoftAP Channel : " + String(activeSoftApChannel));
        Serial.println("[ESP32-BOOT] SoftAP IP      : " + WiFi.softAPIP().toString());
        emitLocalSoftApMetadataAndObservation();
    } else {
        Serial.println("[ESP32-ERROR] Failed to start SoftAP!");
    }

    lastScanMs = millis();
}

void loop() {
    unsigned long now = millis();
    if (now - lastScanMs >= SCAN_INTERVAL_MS) {
        lastScanMs = now;

        // Emit local SoftAP real hardware identity, then perform genuine OTA 2.4 GHz scan
        emitLocalSoftApMetadataAndObservation();
        performAirspaceScan(false);
    }
    delay(50);
}
