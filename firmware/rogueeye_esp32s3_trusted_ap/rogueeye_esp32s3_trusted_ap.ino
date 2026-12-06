/*
 * RogueEye ESP32-S3 N16R8 — Zero-Trust Wi-Fi Gateway, Edge AI & 16x2 I2C LCD HUD
 *
 * Client-Server-Gateway Architecture:
 *   1. Laptop / Phone connects to the ESP32-S3 SoftAP ("RogueEye-Gateway" @ 192.168.4.1)
 *      instead of connecting directly to raw surrounding Wi-Fi.
 *   2. ESP32-S3 continuously scans 2.4 GHz airspace and evaluates every AP against the
 *      persistent NVS Rule Book + On-Device 6-Signal Edge AI Threat Scorer (0-100).
 *   3. Only if an AP is verified SAFE_TRUSTED (BSSID + security + AI risk <= threshold)
 *      AND has valid credentials (or OPEN rule) does the ESP32 connect upstream STA pinned
 *      to the exact BSSID/channel and enable LWIP NAPT routing (WiFi.AP.enableNAPT(true)).
 *   4. Any Evil Twin, lookalike typosquat, encryption downgrade, or rule revocation
 *      immediately cuts NAPT (WiFi.AP.enableNAPT(false)) and triggers a priority
 *      16x2 I2C LCD Threat Interrupt + USB Serial / HTTP alerts.
 *
 * Hardware:
 *   - ESP32-S3 N16R8 (CH343 USB-UART @ 115200 baud)
 *   - 16x2 Character LCD with PCF8574 I2C backpack (SDA = GPIO 8, SCL = GPIO 9, 0x27/0x3F)
 *
 * SAFETY:
 *   - Educational & defensive gateway ONLY. No deauthentication frames, no packet injection.
 */

#include <Arduino.h>
#include <WiFi.h>
#include <WebServer.h>
#include <Wire.h>
#include <Preferences.h>
#include <LiquidCrystal_I2C.h>
#include "esp_wifi.h"
#include "esp_netif.h"

// ==================== HARDWARE & GATEWAY SETTINGS ====================
static const char* GW_AP_SSID        = "RogueEye-Gateway";
static const char* GW_AP_PASS        = "RogueEye123";
static const int   GW_DEFAULT_CH     = 6;
static const int   LCD_SDA_PIN       = 8;
static const int   LCD_SCL_PIN       = 9;
static const int   MAX_RULES         = 12;
static const int   MAX_CLIENTS       = 8;
static const int   MAX_SCAN_CACHE    = 32;
static const unsigned long SCAN_INTERVAL_IDLE_MS   = 8000;
static const unsigned long SCAN_INTERVAL_UPLINK_MS = 45000;
static const unsigned long LCD_ROTATE_MS           = 3500;
static const unsigned long LCD_ALERT_MS            = 6000;
static const unsigned long LCD_REINIT_MS           = 45000;
// =====================================================================

static IPAddress apIp(192, 168, 4, 1);
static IPAddress apMask(255, 255, 255, 0);
static IPAddress apLeaseStart(192, 168, 4, 2);
static IPAddress apDns(8, 8, 8, 8);

struct TrustedRule {
    String ssid;
    String bssid;
    String expectedEnc; // SECURED, OPEN, ANY
    bool allowMesh;
    int maxAiRisk;
    String passphrase;
    bool enabled;
};

struct ScannedApInfo {
    String ssid;
    String bssid;
    int rssi;
    int channel;
    String encryption;
    int aiRisk;
    String classification; // SAFE_TRUSTED, BLOCKED_EVIL_TWIN, BLOCKED_AI_RISK, BLOCKED_UNLISTED
    String reason;
    int matchedRuleIdx;
    bool isDemo;
};

struct ConnectedClient {
    String mac;
    String ip;
    String name;
    int rssi;
    unsigned long joinedMs;
};

struct ClientNameEntry {
    String mac;
    String name;
};
static const int MAX_CLIENT_NAMES = 16;

// Custom 5x8 LCD characters (slots 0..3)
static uint8_t GLYPH_LOCK[8] = {
    0b01110, 0b10001, 0b10001, 0b11111, 0b11011, 0b11011, 0b11111, 0b00000
};
static uint8_t GLYPH_ALERT[8] = {
    0b00100, 0b01110, 0b01110, 0b01110, 0b01110, 0b00000, 0b00100, 0b00000
};
static uint8_t GLYPH_WIFI[8] = {
    0b00000, 0b01110, 0b10001, 0b00100, 0b01010, 0b00000, 0b00100, 0b00000
};
static uint8_t GLYPH_AI[8] = {
    0b00100, 0b01010, 0b10101, 0b01110, 0b10101, 0b01010, 0b00100, 0b00000
};

static Preferences prefs;
static WebServer portalServer(80);
static LiquidCrystal_I2C* lcd = nullptr;
static uint8_t lcdAddr = 0;

static TrustedRule rules[MAX_RULES];
static int ruleCount = 0;
static bool strictZeroTrust = true;

static ScannedApInfo scanCache[MAX_SCAN_CACHE];
static int scanCacheCount = 0;

static String softApBssid = "";
static int activeApChannel = GW_DEFAULT_CH;
static unsigned long scanCounter = 0;
static unsigned long lastScanMs = 0;
static bool scanRequestedNow = false;
static bool connectRequestedNow = false;

// Uplink / NAPT state
static volatile bool staConnecting = false;
static volatile bool staConnected = false;
static volatile bool staApprovedByRule = false;
static volatile bool naptActive = false;
static String uplinkState = "GUARD_LOCKED"; // GUARD_LOCKED, CONNECTING, SAFE_UPLINK, BLOCKED
static String targetUplinkSsid = "";
static String targetUplinkBssid = "";
static int targetUplinkChannel = 0;
static int targetUplinkRssi = -99;
static String upstreamIpStr = "0.0.0.0";
static unsigned long staConnectStartedMs = 0;

// Telemetry counters for latest scan
static int lastSafeCount = 0;
static int lastBlockedCount = 0;
static int lastThreatCount = 0;
static int lastMaxAiRisk = 0;
static String lastThreatSsid = "";
static String lastThreatReason = "";
static String lastAlertSignature = "";

// LCD state (single-threaded I2C ownership on loop() task)
static portMUX_TYPE lcdMux = portMUX_INITIALIZER_UNLOCKED;
static volatile bool pendingBannerFlag = false;
static uint8_t pendingBannerIcon = 0;
static String pendingBannerL0 = "";
static String pendingBannerL1 = "";
static bool pendingBannerBlink = false;
static unsigned long lastLcdReinitMs = 0;
static int lcdPage = 0;
static unsigned long lastLcdRotateMs = 0;
static unsigned long lcdAlertUntilMs = 0;
static String lcdAlertLine0 = "";
static String lcdAlertLine1 = "";
static uint8_t lcdAlertIcon = 1;
static String lastRenderedLine0 = "";
static String lastRenderedLine1 = "";
static uint8_t lastRenderedIcon = 255;
static String currentLcdLine0 = "RogueEye Booting";
static String currentLcdLine1 = "Init Gateway...";
static String serialCmdBuf = "";

// Multi-device client monitor + Consent-based demo mode
static ConnectedClient connectedClients[MAX_CLIENTS];
static int connectedClientCount = 0;
static ClientNameEntry clientNames[MAX_CLIENT_NAMES];
static int clientNameCount = 0;
static unsigned long lastClientRefreshMs = 0;
static bool demoThreatActive = false;

// Forward declarations
void updateLcdDisplay(bool force);
void emitGatewayStatus();
void evaluateAndControlUplink();
void refreshConnectedClients();

// ==================== UTILITY HELPERS ====================
String normalizeMac(String mac) {
    mac.trim();
    mac.toUpperCase();
    mac.replace('-', ':');
    return mac;
}

bool parseMacBytes(const String& macStr, uint8_t out[6]) {
    String clean = normalizeMac(macStr);
    if (clean.length() != 17) return false;
    int vals[6];
    if (sscanf(clean.c_str(), "%x:%x:%x:%x:%x:%x",
               &vals[0], &vals[1], &vals[2], &vals[3], &vals[4], &vals[5]) != 6) {
        return false;
    }
    for (int i = 0; i < 6; i++) out[i] = (uint8_t)vals[i];
    return true;
}

bool isLocallyAdministeredMac(const String& bssid) {
    uint8_t mac[6];
    if (!parseMacBytes(bssid, mac)) return false;
    return (mac[0] & 0x02) != 0;
}

bool isSameDeviceDualBand(const String& a, const String& b) {
    String ca = normalizeMac(a);
    String cb = normalizeMac(b);
    if (ca.length() != 17 || cb.length() != 17) return false;
    return ca.substring(0, 14).equalsIgnoreCase(cb.substring(0, 14));
}

String extractOui(const String& bssid) {
    String c = normalizeMac(bssid);
    if (c.length() < 8) return "";
    return c.substring(0, 8);
}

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

bool isEncryptionMismatched(const String& expected, const String& observed) {
    if (expected.length() == 0 || expected.equalsIgnoreCase("ANY") || observed.length() == 0) {
        return false;
    }
    bool expOpen = expected.equalsIgnoreCase("OPEN");
    bool obsOpen = observed.indexOf("OPEN") >= 0;
    return expOpen != obsOpen;
}

int levenshteinDistance(const String& s1, const String& s2) {
    int n = s1.length();
    int m = s2.length();
    if (n == 0) return m;
    if (m == 0) return n;
    if (n > 32) n = 32;
    if (m > 32) m = 32;
    int prev[33];
    int curr[33];
    for (int j = 0; j <= m; j++) prev[j] = j;
    for (int i = 1; i <= n; i++) {
        curr[0] = i;
        char c1 = tolower(s1[i - 1]);
        for (int j = 1; j <= m; j++) {
            char c2 = tolower(s2[j - 1]);
            int cost = (c1 == c2) ? 0 : 1;
            int delCost = prev[j] + 1;
            int insCost = curr[j - 1] + 1;
            int subCost = prev[j - 1] + cost;
            int best = delCost < insCost ? delCost : insCost;
            if (subCost < best) best = subCost;
            curr[j] = best;
        }
        for (int j = 0; j <= m; j++) prev[j] = curr[j];
    }
    return prev[m];
}

String sanitizeLcdAscii(const String& s) {
    String out;
    out.reserve(s.length());
    for (size_t i = 0; i < s.length(); i++) {
        uint8_t c = (uint8_t)s[i];
        out += (c >= 0x20 && c <= 0x7E) ? (char)c : ' ';
    }
    return out;
}

String pad16(const String& s, int width = 16) {
    String out = sanitizeLcdAscii(s);
    if ((int)out.length() > width) {
        out = out.substring(0, width);
    }
    while ((int)out.length() < width) {
        out += ' ';
    }
    return out;
}

String sanitizeToken(String s) {
    s.replace('|', '/');
    s.replace('\r', ' ');
    s.replace('\n', ' ');
    return s;
}

String jsonEscape(const String& s) {
    String out;
    out.reserve(s.length() + 8);
    for (size_t i = 0; i < s.length(); i++) {
        char c = s[i];
        if (c == '"') out += "\\\"";
        else if (c == '\\') out += "\\\\";
        else if (c == '\n') out += "\\n";
        else if (c == '\r') out += "";
        else out += c;
    }
    return out;
}

// ==================== 16x2 I2C LCD HUD ====================
void initLcd() {
    Wire.begin(LCD_SDA_PIN, LCD_SCL_PIN);
    Wire.setClock(50000);
    Wire.setTimeOut(50);
    Serial.println("[LCD] Scanning I2C bus (SDA=GPIO" + String(LCD_SDA_PIN) + ", SCL=GPIO" + String(LCD_SCL_PIN) + " @ 50kHz)...");
    uint8_t candidates[2] = {0x27, 0x3F};
    for (uint8_t addr : candidates) {
        Wire.beginTransmission(addr);
        if (Wire.endTransmission() == 0) {
            lcdAddr = addr;
            break;
        }
    }
    if (lcdAddr == 0) {
        for (uint8_t addr = 0x20; addr <= 0x3F; addr++) {
            Wire.beginTransmission(addr);
            if (Wire.endTransmission() == 0) {
                lcdAddr = addr;
                break;
            }
        }
    }
    if (lcdAddr == 0) {
        Serial.println("[LCD] No PCF8574 I2C backpack detected; running headless.");
        return;
    }

    Serial.println("[LCD] I2C device found at 0x" + String(lcdAddr, HEX));
    Serial.println("[LCD] Initializing 16x2 LCD at 0x" + String(lcdAddr, HEX) + "...");
    lcd = new LiquidCrystal_I2C(lcdAddr, 16, 2);
    lcd->init();
    Wire.begin(LCD_SDA_PIN, LCD_SCL_PIN);
    Wire.setClock(50000);
    Wire.setTimeOut(50);
    lcd->backlight();
    lcd->createChar(0, GLYPH_LOCK);
    lcd->createChar(1, GLYPH_ALERT);
    lcd->createChar(2, GLYPH_WIFI);
    lcd->createChar(3, GLYPH_AI);
    lcd->clear();
    lastLcdReinitMs = millis();
    Serial.println("[LCD] Display initialized!");
}

void reinitLcdHardware(bool logMsg) {
    if (lcd == nullptr || lcdAddr == 0) return;
    Wire.begin(LCD_SDA_PIN, LCD_SCL_PIN);
    Wire.setClock(50000);
    Wire.setTimeOut(50);
    Wire.beginTransmission(lcdAddr);
    if (Wire.endTransmission() != 0) {
        if (logMsg) Serial.println("[LCD] I2C NACK during reinit check.");
        return;
    }
    lcd->init();
    Wire.begin(LCD_SDA_PIN, LCD_SCL_PIN);
    Wire.setClock(50000);
    Wire.setTimeOut(50);
    lcd->backlight();
    lcd->createChar(0, GLYPH_LOCK);
    lcd->createChar(1, GLYPH_ALERT);
    lcd->createChar(2, GLYPH_WIFI);
    lcd->createChar(3, GLYPH_AI);
    lastRenderedIcon = 255;
    lastRenderedLine0 = "";
    lastRenderedLine1 = "";
    lastLcdReinitMs = millis();
    if (logMsg) Serial.println("[LCD] 4-bit HD44780 re-sync complete.");
    updateLcdDisplay(true);
}

void writeLcdLines(uint8_t icon0, const String& rawLine0, const String& rawLine1, bool force) {
    currentLcdLine0 = sanitizeLcdAscii(rawLine0);
    currentLcdLine1 = sanitizeLcdAscii(rawLine1);
    if (lcd == nullptr) return;

    String f0 = (icon0 <= 3) ? pad16(currentLcdLine0, 14) : pad16(currentLcdLine0, 16);
    String f1 = pad16(currentLcdLine1, 16);

    if (!force && icon0 == lastRenderedIcon && f0 == lastRenderedLine0 && f1 == lastRenderedLine1) {
        return;
    }

    lcd->setCursor(0, 0);
    if (icon0 <= 3) {
        lcd->write(icon0);
        lcd->print(" ");
        lcd->print(f0);
    } else {
        lcd->print(f0);
    }

    lcd->setCursor(0, 1);
    lcd->print(f1);

    lastRenderedIcon = icon0;
    lastRenderedLine0 = f0;
    lastRenderedLine1 = f1;
}

// Thread-safe queue so RTOS network callbacks never touch I2C directly
void queueLcdBanner(uint8_t icon0, const String& l0, const String& l1, bool blinkAlert) {
    portENTER_CRITICAL(&lcdMux);
    pendingBannerIcon = icon0;
    pendingBannerL0 = sanitizeLcdAscii(l0);
    pendingBannerL1 = sanitizeLcdAscii(l1);
    pendingBannerBlink = blinkAlert;
    pendingBannerFlag = true;
    portEXIT_CRITICAL(&lcdMux);
}

void triggerLcdBanner(uint8_t icon0, const String& l0, const String& l1, bool blinkAlert) {
    lcdAlertIcon = icon0;
    lcdAlertLine0 = sanitizeLcdAscii(l0);
    lcdAlertLine1 = sanitizeLcdAscii(l1);
    lcdAlertUntilMs = millis() + LCD_ALERT_MS;
    if (lcd != nullptr && blinkAlert) {
        for (int i = 0; i < 2; i++) {
            lcd->noBacklight();
            delay(75);
            lcd->backlight();
            delay(75);
        }
    }
    writeLcdLines(lcdAlertIcon, lcdAlertLine0, lcdAlertLine1, true);
}

void drainPendingLcdBanner() {
    bool hasPending = false;
    uint8_t icon = 0;
    String l0, l1;
    bool blink = false;
    portENTER_CRITICAL(&lcdMux);
    if (pendingBannerFlag) {
        hasPending = true;
        icon = pendingBannerIcon;
        l0 = pendingBannerL0;
        l1 = pendingBannerL1;
        blink = pendingBannerBlink;
        pendingBannerFlag = false;
    }
    portEXIT_CRITICAL(&lcdMux);
    if (hasPending) {
        triggerLcdBanner(icon, l0, l1, blink);
    }
}

void updateLcdDisplay(bool force) {
    drainPendingLcdBanner();
    unsigned long now = millis();
    if (lastLcdReinitMs > 0 && (now - lastLcdReinitMs >= LCD_REINIT_MS)) {
        lastLcdReinitMs = now;
        reinitLcdHardware(false);
        return;
    }
    if (lcdAlertUntilMs > now) {
        writeLcdLines(lcdAlertIcon, lcdAlertLine0, lcdAlertLine1, force);
        return;
    }

    if (now - lastLcdRotateMs >= LCD_ROTATE_MS) {
        lastLcdRotateMs = now;
        lcdPage = (lcdPage + 1) % 4;
    }

    uint8_t icon = 0;
    String l0 = "";
    String l1 = "";

    if (lcdPage == 0) {
        icon = 0; // Lock
        if (naptActive && staConnected) {
            l0 = demoThreatActive ? "DODGED! NAPT OK" : "SAFE UPLINK";
            String shortSsid = targetUplinkSsid;
            if (shortSsid.length() > 11) shortSsid = shortSsid.substring(0, 11);
            l1 = shortSsid + " " + String(targetUplinkRssi) + "d";
        } else if (staConnecting) {
            l0 = "CHECKING RULE";
            l1 = targetUplinkSsid.substring(0, 16);
        } else {
            l0 = "GUARD LOCKED";
            l1 = "Safe:" + String(lastSafeCount) + " Blk:" + String(lastBlockedCount);
        }
    } else if (lcdPage == 1) {
        icon = 2; // Wi-Fi
        int clients = WiFi.AP.stationCount();
        l0 = "APs:" + String(scanCacheCount) + " SAFE:" + String(lastSafeCount);
        l1 = "BLK:" + String(lastBlockedCount) + " CLI:" + String(clients);
    } else if (lcdPage == 2) {
        icon = 3; // AI
        String lvl = lastMaxAiRisk >= 60 ? "HIGH" : (lastMaxAiRisk >= 35 ? "MED" : "LOW");
        l0 = "AI:" + lvl + " (" + String(lastMaxAiRisk) + ")";
        l1 = "RULE:" + String(ruleCount) + " NAPT:" + (naptActive ? "ON" : "OF");
    } else {
        icon = 2;
        l0 = "AP:RogueEye-GW";
        l1 = "IP:192.168.4.1";
    }

    writeLcdLines(icon, l0, l1, force);
}

// ==================== NVS PERSISTENT RULE BOOK ====================
void saveRulesToNvs() {
    prefs.begin("re_rules", false);
    prefs.clear();
    prefs.putInt("count", ruleCount);
    prefs.putBool("strict", strictZeroTrust);
    for (int i = 0; i < ruleCount; i++) {
        String p = "r" + String(i) + "_";
        prefs.putString((p + "s").c_str(), rules[i].ssid);
        prefs.putString((p + "b").c_str(), rules[i].bssid);
        prefs.putString((p + "e").c_str(), rules[i].expectedEnc);
        prefs.putBool((p + "m").c_str(), rules[i].allowMesh);
        prefs.putInt((p + "r").c_str(), rules[i].maxAiRisk);
        prefs.putString((p + "p").c_str(), rules[i].passphrase);
        prefs.putBool((p + "en").c_str(), rules[i].enabled);
    }
    prefs.end();
}

void seedDefaultRules() {
    ruleCount = 1;
    rules[0].ssid = "Tharun's F16";
    rules[0].bssid = "D6:28:EB:E8:C5:0D";
    rules[0].expectedEnc = "SECURED";
    rules[0].allowMesh = false;
    rules[0].maxAiRisk = 45;
    rules[0].passphrase = "";
    rules[0].enabled = true;
    saveRulesToNvs();
}

void loadRulesFromNvs() {
    prefs.begin("re_rules", true);
    int cnt = prefs.getInt("count", -1);
    strictZeroTrust = prefs.getBool("strict", true);
    if (cnt <= 0) {
        prefs.end();
        seedDefaultRules();
        return;
    }
    if (cnt > MAX_RULES) cnt = MAX_RULES;
    ruleCount = 0;
    for (int i = 0; i < cnt; i++) {
        String p = "r" + String(i) + "_";
        String ssid = prefs.getString((p + "s").c_str(), "");
        String bssid = normalizeMac(prefs.getString((p + "b").c_str(), ""));
        if (ssid.length() == 0) continue;
        rules[ruleCount].ssid = ssid;
        rules[ruleCount].bssid = bssid;
        rules[ruleCount].expectedEnc = prefs.getString((p + "e").c_str(), "SECURED");
        rules[ruleCount].allowMesh = prefs.getBool((p + "m").c_str(), false);
        rules[ruleCount].maxAiRisk = prefs.getInt((p + "r").c_str(), 45);
        rules[ruleCount].passphrase = prefs.getString((p + "p").c_str(), "");
        rules[ruleCount].enabled = prefs.getBool((p + "en").c_str(), true);
        ruleCount++;
    }
    prefs.end();
    if (ruleCount == 0) {
        seedDefaultRules();
    }
}

bool upsertRule(const String& ssid, const String& bssid, const String& enc,
                bool allowMesh, int maxRisk, const String& pass, bool enabled) {
    String cleanSsid = ssid;
    cleanSsid.trim();
    if (cleanSsid.length() == 0) return false;
    String cleanBssid = normalizeMac(bssid);
    String cleanEnc = enc;
    cleanEnc.trim();
    cleanEnc.toUpperCase();
    if (cleanEnc.length() == 0) cleanEnc = "SECURED";
    if (maxRisk <= 0 || maxRisk > 100) maxRisk = 45;

    for (int i = 0; i < ruleCount; i++) {
        if (rules[i].ssid == cleanSsid &&
            (cleanBssid.length() == 0 || rules[i].bssid == cleanBssid || !allowMesh)) {
            if (cleanBssid.length() > 0) rules[i].bssid = cleanBssid;
            rules[i].expectedEnc = cleanEnc;
            rules[i].allowMesh = allowMesh;
            rules[i].maxAiRisk = maxRisk;
            if (pass.length() > 0) rules[i].passphrase = pass;
            rules[i].enabled = enabled;
            saveRulesToNvs();
            return true;
        }
    }
    if (ruleCount >= MAX_RULES) return false;
    rules[ruleCount].ssid = cleanSsid;
    rules[ruleCount].bssid = cleanBssid;
    rules[ruleCount].expectedEnc = cleanEnc;
    rules[ruleCount].allowMesh = allowMesh;
    rules[ruleCount].maxAiRisk = maxRisk;
    rules[ruleCount].passphrase = pass;
    rules[ruleCount].enabled = enabled;
    ruleCount++;
    saveRulesToNvs();
    return true;
}

bool deleteRule(const String& ssid, const String& bssid) {
    String cleanBssid = normalizeMac(bssid);
    int newCount = 0;
    bool removed = false;
    for (int i = 0; i < ruleCount; i++) {
        bool matchSsid = rules[i].ssid == ssid;
        bool matchBssid = cleanBssid.length() == 0 || rules[i].bssid == cleanBssid;
        if (matchSsid && matchBssid) {
            removed = true;
            continue;
        }
        rules[newCount++] = rules[i];
    }
    ruleCount = newCount;
    if (removed) saveRulesToNvs();
    return removed;
}

bool isBssidCurrentlyAuthorized(const String& ssid, const String& bssid) {
    String nb = normalizeMac(bssid);
    for (int i = 0; i < ruleCount; i++) {
        if (!rules[i].enabled) continue;
        if (rules[i].ssid != ssid) continue;
        if (rules[i].bssid.length() == 0 || rules[i].bssid == "ANY") return true;
        if (rules[i].bssid.equalsIgnoreCase(nb)) return true;
        if (isSameDeviceDualBand(rules[i].bssid, nb)) return true;
        if (rules[i].allowMesh && !isLocallyAdministeredMac(nb) &&
            extractOui(rules[i].bssid) == extractOui(nb)) {
            return true;
        }
    }
    return false;
}

// ==================== ON-DEVICE EDGE AI SCORER ====================
void evaluateApWithEdgeAi(ScannedApInfo& ap, const String allSsids[], const int allCh[], int totalAps) {
    int risk = 0;
    String reasons = "";
    int matchedIdx = -1;
    bool sameSsidInRules = false;
    bool exactOrTwinBssidMatch = false;
    bool encMismatch = false;
    bool meshAuthorized = false;

    for (int i = 0; i < ruleCount; i++) {
        if (!rules[i].enabled) continue;
        if (rules[i].ssid == ap.ssid) {
            sameSsidInRules = true;
            matchedIdx = i;
            bool bssidMatch = (rules[i].bssid.length() == 0 || rules[i].bssid == "ANY" ||
                               rules[i].bssid.equalsIgnoreCase(ap.bssid) ||
                               isSameDeviceDualBand(rules[i].bssid, ap.bssid));
            bool meshOk = rules[i].allowMesh && !isLocallyAdministeredMac(ap.bssid) &&
                          extractOui(rules[i].bssid) == extractOui(ap.bssid);
            bool eMis = isEncryptionMismatched(rules[i].expectedEnc, ap.encryption);
            if (bssidMatch) exactOrTwinBssidMatch = true;
            if (meshOk) meshAuthorized = true;
            if (eMis) encMismatch = true;
            if ((bssidMatch || meshOk) && !eMis) {
                matchedIdx = i;
                break;
            }
        }
    }

    // Signal 1: Evil Twin BSSID Mismatch on a protected SSID (+45)
    if (sameSsidInRules && !exactOrTwinBssidMatch && !meshAuthorized) {
        risk += 45;
        reasons += "EvilTwin BSSID mismatch; ";
    }

    // Signal 2: Encryption Downgrade or Unlisted Open Wi-Fi (+30 / +20)
    if (sameSsidInRules && encMismatch) {
        risk += 30;
        reasons += "Security downgrade; ";
    } else if (!sameSsidInRules && ap.encryption == "OPEN") {
        risk += 20;
        reasons += "Unencrypted OPEN AP; ";
    }

    // Signal 3: Locally-Administered / Randomized MAC Spoof (+20 if impersonating/untrusted)
    if (isLocallyAdministeredMac(ap.bssid) && !exactOrTwinBssidMatch) {
        risk += sameSsidInRules ? 20 : 12;
        reasons += "Local-admin MAC; ";
    }

    // Signal 4: Levenshtein SSID Lookalike / Phishing Lure against trusted SSIDs (+25)
    if (!sameSsidInRules) {
        auto normalizeBrand = [](const String& raw) {
            String lo = raw;
            lo.toLowerCase();
            lo.replace("'s", "");
            String alnum = "";
            for (size_t k = 0; k < lo.length(); k++) {
                char ch = lo[k];
                if ((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9')) alnum += ch;
            }
            return alnum;
        };
        String lowerSsid = ap.ssid;
        lowerSsid.toLowerCase();
        String normSsid = normalizeBrand(ap.ssid);
        for (int i = 0; i < ruleCount; i++) {
            String tr = rules[i].ssid;
            String normTr = normalizeBrand(tr);
            int dist = levenshteinDistance(ap.ssid, tr);
            int normDist = levenshteinDistance(normSsid, normTr);
            bool containsBrand = normTr.length() >= 3 && normSsid.indexOf(normTr) >= 0;
            bool lureSuffix = containsBrand &&
                              (lowerSsid.indexOf("free") >= 0 || lowerSsid.indexOf("guest") >= 0 ||
                               lowerSsid.indexOf("login") >= 0 || lowerSsid.indexOf("5g") >= 0 ||
                               lowerSsid.indexOf("wifi") >= 0 || normSsid.length() <= normTr.length() + 5);
            if ((dist > 0 && dist <= 2) || (normDist > 0 && normDist <= 2) || lureSuffix) {
                risk += 25;
                reasons += "Lookalike of '" + tr + "'; ";
                break;
            }
        }
    }

    // Signal 5: RSSI Proximity Lure Anomaly (+15)
    if (!exactOrTwinBssidMatch && !meshAuthorized && ap.rssi >= -44 &&
        (sameSsidInRules || ap.encryption == "OPEN")) {
        risk += 15;
        reasons += "Strong proximity lure (" + String(ap.rssi) + "dBm); ";
    }

    // Signal 6: Co-Channel Collision on Protected SSID (+10)
    if (sameSsidInRules) {
        int sameSsidChCount = 0;
        for (int k = 0; k < totalAps; k++) {
            if (allSsids[k] == ap.ssid && allCh[k] == ap.channel) {
                sameSsidChCount++;
            }
        }
        if (sameSsidChCount > 1) {
            risk += 10;
            reasons += "Co-channel collision Ch" + String(ap.channel) + "; ";
        }
    }

    if (risk > 100) risk = 100;
    ap.aiRisk = risk;
    ap.matchedRuleIdx = matchedIdx;

    if (sameSsidInRules && (exactOrTwinBssidMatch || meshAuthorized) && !encMismatch) {
        int threshold = (matchedIdx >= 0) ? rules[matchedIdx].maxAiRisk : 45;
        if (risk <= threshold) {
            ap.classification = "SAFE_TRUSTED";
            ap.reason = reasons.length() > 0 ? reasons : "Verified Rule-Book BSSID & Security";
        } else {
            ap.classification = "BLOCKED_AI_RISK";
            ap.reason = reasons;
        }
    } else if (sameSsidInRules) {
        ap.classification = "BLOCKED_EVIL_TWIN";
        ap.reason = reasons;
    } else if (risk >= 45) {
        ap.classification = "BLOCKED_AI_RISK";
        ap.reason = reasons;
    } else {
        ap.classification = "BLOCKED_UNLISTED";
        ap.reason = reasons.length() > 0 ? reasons : "Not in Trusted Rule Book (Zero-Trust Deny)";
    }
}

// ==================== NETWORK EVENT & NAPT GUARD ====================
void onNetworkEvent(arduino_event_id_t event, arduino_event_info_t info) {
    switch (event) {
        case ARDUINO_EVENT_WIFI_STA_CONNECTED:
            Serial.println("[GW-NET] STA associated to '" + WiFi.SSID() + "' [" + WiFi.BSSIDstr() + "]");
            break;

        case ARDUINO_EVENT_WIFI_STA_GOT_IP: {
            String curSsid = WiFi.SSID();
            String curBssid = normalizeMac(WiFi.BSSIDstr());
            upstreamIpStr = WiFi.localIP().toString();
            if (isBssidCurrentlyAuthorized(curSsid, curBssid)) {
                staConnected = true;
                staConnecting = false;
                staApprovedByRule = true;
                if (WiFi.AP.enableNAPT(true)) {
                    naptActive = true;
                    uplinkState = "SAFE_UPLINK";
                    Serial.println("[GW-NAPT] NAPT ENABLED -> Safe Uplink " + curSsid +
                                   " [" + curBssid + "] IP=" + upstreamIpStr +
                                   " DNS=" + WiFi.dnsIP().toString());
                    queueLcdBanner(0, "SAFE UPLINK ON", curSsid.substring(0, 16), false);
                } else {
                    naptActive = false;
                    uplinkState = "NAPT_ERR";
                    Serial.println("[GW-WARN] WiFi.AP.enableNAPT(true) returned false!");
                }
            } else {
                Serial.println("[GW-BLOCK] Connected BSSID " + curBssid + " failed Zero-Trust check! Disconnecting.");
                WiFi.AP.enableNAPT(false);
                naptActive = false;
                staConnected = false;
                staConnecting = false;
                staApprovedByRule = false;
                uplinkState = "BLOCKED";
                WiFi.disconnect(false);
            }
            emitGatewayStatus();
            break;
        }

        case ARDUINO_EVENT_WIFI_STA_LOST_IP:
        case ARDUINO_EVENT_WIFI_STA_DISCONNECTED:
            WiFi.AP.enableNAPT(false);
            naptActive = false;
            staConnected = false;
            staApprovedByRule = false;
            upstreamIpStr = "0.0.0.0";
            if (!staConnecting) {
                uplinkState = "GUARD_LOCKED";
            }
            Serial.println("[GW-NET] Upstream STA disconnected; NAPT disabled (Zero-Trust Guard Locked).");
            emitGatewayStatus();
            break;

        case ARDUINO_EVENT_WIFI_AP_STACONNECTED:
            Serial.println("[GW-CLIENT] Client device joined RogueEye-Gateway (Total=" +
                           String(WiFi.AP.stationCount()) + ")");
            emitGatewayStatus();
            break;

        case ARDUINO_EVENT_WIFI_AP_STADISCONNECTED:
            Serial.println("[GW-CLIENT] Client device left RogueEye-Gateway (Total=" +
                           String(WiFi.AP.stationCount()) + ")");
            emitGatewayStatus();
            break;

        default:
            break;
    }
}

void cutUplink(const String& reason) {
    WiFi.AP.enableNAPT(false);
    naptActive = false;
    staConnected = false;
    staConnecting = false;
    staApprovedByRule = false;
    targetUplinkSsid = "";
    targetUplinkBssid = "";
    upstreamIpStr = "0.0.0.0";
    uplinkState = "GUARD_LOCKED";
    WiFi.disconnect(false);
    Serial.println("[GW-CUT] Uplink cut (" + reason + ") -> NAPT OFF");
    emitGatewayStatus();
    updateLcdDisplay(true);
}

void evaluateAndControlUplink() {
    // 1. Verify active uplink is still authorized & safe
    if (staConnected || naptActive) {
        String curSsid = WiFi.SSID();
        String curBssid = normalizeMac(WiFi.BSSIDstr());
        if (!isBssidCurrentlyAuthorized(curSsid, curBssid)) {
            cutUplink("Rule revoked or unauthorized BSSID");
            return;
        }
        // Check if an Evil Twin attack was spotted on our active SSID -> alert LCD, keep safe BSSID only if valid
        for (int i = 0; i < scanCacheCount; i++) {
            if (scanCache[i].ssid == curSsid && scanCache[i].classification == "BLOCKED_EVIL_TWIN") {
                Serial.println("[GW-ALERT] Evil Twin detected alongside active safe uplink: " +
                               scanCache[i].bssid + " (AI=" + String(scanCache[i].aiRisk) + ")");
            }
        }
        return;
    }

    // Timeout stale connecting attempt after 14s
    if (staConnecting && (millis() - staConnectStartedMs > 14000)) {
        staConnecting = false;
        uplinkState = "GUARD_LOCKED";
        WiFi.disconnect(false);
        Serial.println("[GW-WARN] STA uplink attempt timed out.");
    }
    if (staConnecting) return;

    // 2. Find strongest SAFE_TRUSTED AP with valid credentials (or OPEN rule)
    int bestIdx = -1;
    int bestRssi = -999;
    for (int i = 0; i < scanCacheCount; i++) {
        if (scanCache[i].classification != "SAFE_TRUSTED") continue;
        int rIdx = scanCache[i].matchedRuleIdx;
        if (rIdx < 0 || rIdx >= ruleCount || !rules[rIdx].enabled) continue;
        bool isOpen = scanCache[i].encryption == "OPEN";
        bool hasPass = rules[rIdx].passphrase.length() >= 8;
        if (!isOpen && !hasPass) continue;

        if (scanCache[i].rssi > bestRssi) {
            bestRssi = scanCache[i].rssi;
            bestIdx = i;
        }
    }

    if (bestIdx >= 0) {
        ScannedApInfo& chosen = scanCache[bestIdx];
        TrustedRule& rule = rules[chosen.matchedRuleIdx];
        uint8_t bssidBytes[6];
        bool hasMac = parseMacBytes(chosen.bssid, bssidBytes);

        targetUplinkSsid = chosen.ssid;
        targetUplinkBssid = chosen.bssid;
        targetUplinkChannel = chosen.channel;
        targetUplinkRssi = chosen.rssi;
        staConnecting = true;
        staConnectStartedMs = millis();
        uplinkState = "CONNECTING";

        Serial.println("[GW-CONNECT] Connecting STA pinned to SAFE_TRUSTED '" + chosen.ssid +
                       "' [" + chosen.bssid + "] Ch=" + String(chosen.channel) +
                       " AI=" + String(chosen.aiRisk));
        if (chosen.encryption == "OPEN") {
            WiFi.begin(chosen.ssid.c_str(), nullptr, chosen.channel, hasMac ? bssidBytes : nullptr, true);
        } else {
            WiFi.begin(chosen.ssid.c_str(), rule.passphrase.c_str(), chosen.channel, hasMac ? bssidBytes : nullptr, true);
        }
        updateLcdDisplay(true);
    }
}

// ==================== AIRSPACE SCANNER + SERIAL TELEMETRY ====================
void emitLocalSoftApObservation() {
    if (softApBssid.length() == 0) return;
    Serial.println("[ESP32-LOCAL-SOFTAP-META] SSID=" + String(GW_AP_SSID)
            + " BSSID=" + softApBssid
            + " CH=" + String(activeApChannel)
            + " ENC=WPA2");
    Serial.println("[ESP32-LOCAL-SOFTAP]");
    Serial.println("SSID: " + String(GW_AP_SSID));
    Serial.println("BSSID: " + softApBssid);
    Serial.println("RSSI: -35 dBm");
    Serial.println("Channel: " + String(activeApChannel));
    Serial.println("Encryption: WPA2");
    Serial.println("---");
}

void loadClientNamesFromNvs() {
    prefs.begin("re_names", true);
    int cnt = prefs.getInt("cnt", 0);
    if (cnt > MAX_CLIENT_NAMES) cnt = MAX_CLIENT_NAMES;
    clientNameCount = 0;
    for (int i = 0; i < cnt; i++) {
        String p = "n" + String(i) + "_";
        String m = normalizeMac(prefs.getString((p + "m").c_str(), ""));
        String nm = prefs.getString((p + "v").c_str(), "");
        if (m.length() == 17 && nm.length() > 0) {
            clientNames[clientNameCount].mac = m;
            clientNames[clientNameCount].name = nm;
            clientNameCount++;
        }
    }
    prefs.end();
}

void saveClientName(const String& mac, const String& rawName) {
    String cleanMac = normalizeMac(mac);
    String cleanName = sanitizeToken(rawName);
    cleanName.replace("@", " ");
    cleanName.replace(";", " ");
    cleanName.trim();
    if (cleanName.length() > 24) cleanName = cleanName.substring(0, 24);
    if (cleanMac.length() != 17 || cleanName.length() == 0) return;

    int idx = -1;
    for (int i = 0; i < clientNameCount; i++) {
        if (clientNames[i].mac == cleanMac) { idx = i; break; }
    }
    if (idx < 0) {
        if (clientNameCount < MAX_CLIENT_NAMES) idx = clientNameCount++;
        else idx = 0;
    }
    clientNames[idx].mac = cleanMac;
    clientNames[idx].name = cleanName;

    prefs.begin("re_names", false);
    prefs.clear();
    prefs.putInt("cnt", clientNameCount);
    for (int i = 0; i < clientNameCount; i++) {
        String p = "n" + String(i) + "_";
        prefs.putString((p + "m").c_str(), clientNames[i].mac);
        prefs.putString((p + "v").c_str(), clientNames[i].name);
    }
    prefs.end();
}

String lookupClientName(const String& mac, int slotIndex) {
    String cm = normalizeMac(mac);
    for (int i = 0; i < clientNameCount; i++) {
        if (clientNames[i].mac == cm) return clientNames[i].name;
    }
    return "Device-" + String(slotIndex + 1);
}

void refreshConnectedClients() {
    wifi_sta_list_t staList;
    memset(&staList, 0, sizeof(staList));
    if (esp_wifi_ap_get_sta_list(&staList) != ESP_OK) {
        return;
    }

    int count = staList.num;
    if (count > MAX_CLIENTS) count = MAX_CLIENTS;

    esp_netif_pair_mac_ip_t pairs[MAX_CLIENTS];
    memset(pairs, 0, sizeof(pairs));
    for (int i = 0; i < count; i++) {
        memcpy(pairs[i].mac, staList.sta[i].mac, 6);
    }
    esp_netif_t* apNetif = WiFi.AP.netif();
    if (apNetif != nullptr && count > 0) {
        esp_netif_dhcps_get_clients_by_mac(apNetif, count, pairs);
    }

    ConnectedClient prev[MAX_CLIENTS];
    int prevCount = connectedClientCount;
    for (int i = 0; i < prevCount; i++) prev[i] = connectedClients[i];

    unsigned long now = millis();
    connectedClientCount = count;
    for (int i = 0; i < count; i++) {
        char macBuf[18];
        snprintf(macBuf, sizeof(macBuf), "%02X:%02X:%02X:%02X:%02X:%02X",
                 staList.sta[i].mac[0], staList.sta[i].mac[1], staList.sta[i].mac[2],
                 staList.sta[i].mac[3], staList.sta[i].mac[4], staList.sta[i].mac[5]);
        String macStr = String(macBuf);
        IPAddress clientIp(pairs[i].ip.addr);
        unsigned long joined = now;
        for (int p = 0; p < prevCount; p++) {
            if (prev[p].mac == macStr) {
                joined = prev[p].joinedMs;
                break;
            }
        }
        connectedClients[i].mac = macStr;
        connectedClients[i].ip = (pairs[i].ip.addr != 0) ? clientIp.toString() : "DHCP-Pending";
        connectedClients[i].name = lookupClientName(macStr, i);
        connectedClients[i].rssi = staList.sta[i].rssi;
        connectedClients[i].joinedMs = joined;
    }
}

void emitGatewayStatus() {
    refreshConnectedClients();
    String line = "[ESP32-GW-STATUS]"
        " AP_SSID=" + sanitizeToken(String(GW_AP_SSID)) +
        " AP_IP=" + apIp.toString() +
        " CLIENTS=" + String(connectedClientCount) +
        " UPLINK=" + uplinkState +
        " UP_SSID=" + sanitizeToken(targetUplinkSsid.length() ? targetUplinkSsid : "NONE") +
        " UP_BSSID=" + (targetUplinkBssid.length() ? targetUplinkBssid : "NONE") +
        " UP_IP=" + upstreamIpStr +
        " NAPT=" + String(naptActive ? 1 : 0) +
        " RULES=" + String(ruleCount) +
        " SAFE=" + String(lastSafeCount) +
        " BLOCKED=" + String(lastBlockedCount) +
        " THREATS=" + String(lastThreatCount) +
        " MAX_AI=" + String(lastMaxAiRisk) +
        " STRICT=" + String(strictZeroTrust ? 1 : 0) +
        " DEMO=" + String(demoThreatActive ? 1 : 0) +
        " LCD1=" + sanitizeToken(currentLcdLine0) +
        " LCD2=" + sanitizeToken(currentLcdLine1);
    Serial.println(line);

    String clLine = "[ESP32-GW-CLIENTS] ";
    for (int i = 0; i < connectedClientCount; i++) {
        if (i > 0) clLine += ";";
        String nm = sanitizeToken(connectedClients[i].name);
        nm.replace("@", " ");
        nm.replace(";", " ");
        clLine += connectedClients[i].mac + "@" + connectedClients[i].ip + "@" + String(connectedClients[i].rssi) + "@" + nm;
    }
    Serial.println(clLine);
}

void performAirspaceScan() {
    scanCounter++;
    Serial.println("SCAN " + String(scanCounter));
    emitLocalSoftApObservation();

    int n = WiFi.scanNetworks(false, false);
    if (n < 0) {
        Serial.println("[ESP32-WARN] WiFi.scanNetworks returned error: " + String(n));
        return;
    }

    Serial.println("[ESP32-INFO] Over-the-air 2.4 GHz scan found " + String(n) + " AP(s).");

    String tmpSsids[MAX_SCAN_CACHE];
    int tmpCh[MAX_SCAN_CACHE];
    int count = 0;

    for (int i = 0; i < n && count < MAX_SCAN_CACHE; i++) {
        String ssid = WiFi.SSID(i);
        String bssid = normalizeMac(WiFi.BSSIDstr(i));
        int rssi = WiFi.RSSI(i);
        int ch = WiFi.channel(i);
        String enc = authModeToString(WiFi.encryptionType(i));
        if (ssid.length() == 0 || bssid.length() == 0) continue;
        if (softApBssid.length() > 0 && bssid.equalsIgnoreCase(softApBssid)) continue;

        scanCache[count].ssid = ssid;
        scanCache[count].bssid = bssid;
        scanCache[count].rssi = rssi;
        scanCache[count].channel = ch;
        scanCache[count].encryption = enc;
        scanCache[count].isDemo = false;
        tmpSsids[count] = ssid;
        tmpCh[count] = ch;
        count++;
    }
    WiFi.scanDelete();

    if (demoThreatActive) {
        String targetSsid = (ruleCount > 0) ? rules[0].ssid : "Tharun's F16";
        String baseNoQuote = targetSsid;
        baseNoQuote.replace("'", "");
        baseNoQuote.replace(" ", "_");
        struct DemoSeed { String s; String b; int r; int c; String e; };
        DemoSeed seeds[4] = {
            { targetSsid, "DE:AD:BE:EF:11:01", -30, 6, "OPEN" },
            { targetSsid, "02:FA:CE:22:02:99", -28, 6, "WPA2" },
            { baseNoQuote + "_Free", "AA:11:22:33:44:03", -36, 11, "OPEN" },
            { "Campus_Free_5G", "06:99:88:77:66:04", -40, 1, "OPEN" }
        };
        for (int d = 0; d < 4 && count < MAX_SCAN_CACHE; d++) {
            scanCache[count].ssid = seeds[d].s;
            scanCache[count].bssid = seeds[d].b;
            scanCache[count].rssi = seeds[d].r;
            scanCache[count].channel = seeds[d].c;
            scanCache[count].encryption = seeds[d].e;
            scanCache[count].isDemo = true;
            tmpSsids[count] = seeds[d].s;
            tmpCh[count] = seeds[d].c;
            count++;
        }
    }
    scanCacheCount = count;

    lastSafeCount = 0;
    lastBlockedCount = 0;
    lastThreatCount = 0;
    lastMaxAiRisk = 0;
    lastThreatSsid = "";
    lastThreatReason = "";
    String topThreatSig = "";

    for (int i = 0; i < scanCacheCount; i++) {
        evaluateApWithEdgeAi(scanCache[i], tmpSsids, tmpCh, scanCacheCount);
        ScannedApInfo& ap = scanCache[i];

        if (ap.classification == "SAFE_TRUSTED") {
            lastSafeCount++;
            if (staConnected && ap.bssid == targetUplinkBssid) {
                targetUplinkRssi = ap.rssi;
            }
        } else {
            lastBlockedCount++;
            if (ap.classification == "BLOCKED_EVIL_TWIN" || ap.classification == "BLOCKED_AI_RISK") {
                lastThreatCount++;
                if (ap.aiRisk >= lastMaxAiRisk) {
                    lastThreatSsid = ap.ssid;
                    lastThreatReason = ap.reason;
                    topThreatSig = ap.ssid + "|" + ap.bssid + "|" + ap.classification;
                }
            }
        }
        if (ap.aiRisk > lastMaxAiRisk) {
            lastMaxAiRisk = ap.aiRisk;
        }

        // Standard 5-line RogueEye serial observation block
        Serial.println(ap.isDemo ? "[ESP32-DEMO-THREAT]" : "[ESP32-OTA-SCAN]");
        Serial.println("SSID: " + ap.ssid);
        Serial.println("BSSID: " + ap.bssid);
        Serial.println("RSSI: " + String(ap.rssi) + " dBm");
        Serial.println("Channel: " + String(ap.channel));
        Serial.println("Encryption: " + ap.encryption);
        Serial.println("---");

        // Edge AI verdict telemetry line
        Serial.println("[ESP32-AI-SCORE] SSID=" + sanitizeToken(ap.ssid)
                + " BSSID=" + ap.bssid
                + " RISK=" + String(ap.aiRisk)
                + " CLASS=" + ap.classification
                + " REASON=" + sanitizeToken(ap.reason));
    }

    if (lastThreatCount > 0 && topThreatSig.length() > 0 && topThreatSig != lastAlertSignature) {
        lastAlertSignature = topThreatSig;
        if (demoThreatActive) {
            triggerLcdBanner(1, String(lastThreatCount) + " THREATS BLK!", "DODGED! NAPT:" + String(naptActive ? "ON" : "OF"), true);
        } else {
            triggerLcdBanner(1, "ROGUE BLOCKED!",
                             lastThreatSsid.substring(0, 10) + " AI:" + String(lastMaxAiRisk), true);
        }
    }

    evaluateAndControlUplink();
    updateLcdDisplay(false);
    emitGatewayStatus();
}

// ==================== SERIAL COMMAND PROCESSOR ====================
void handleSerialCommand(String cmd) {
    cmd.trim();
    if (cmd.length() == 0) return;
    Serial.println("[ESP32-CMD-RX] " + cmd);

    if (cmd == "CMD:STATUS") {
        emitGatewayStatus();
    } else if (cmd == "CMD:SCAN_NOW") {
        scanRequestedNow = true;
    } else if (cmd == "CMD:CONNECT_NOW") {
        connectRequestedNow = true;
    } else if (cmd == "CMD:DISCONNECT_UPLINK") {
        cutUplink("Dashboard command");
    } else if (cmd == "CMD:LCD_RESET") {
        reinitLcdHardware(true);
        emitGatewayStatus();
    } else if (cmd == "CMD:DEMO_START") {
        demoThreatActive = true;
        lastAlertSignature = "";
        scanRequestedNow = true;
        Serial.println("[DEMO] Multi-Fake-Endpoint Evil Twin Demo STARTED (4 simulated threats).");
    } else if (cmd == "CMD:DEMO_STOP") {
        demoThreatActive = false;
        lastAlertSignature = "";
        scanRequestedNow = true;
        Serial.println("[DEMO] Multi-Fake-Endpoint Evil Twin Demo STOPPED.");
    } else if (cmd == "CMD:RULE_CLEAR") {
        ruleCount = 0;
        saveRulesToNvs();
        cutUplink("Rules cleared");
        Serial.println("[ESP32-RULE-ACK] CLEARED");
    } else if (cmd.startsWith("CMD:STRICT|")) {
        int val = cmd.substring(11).toInt();
        strictZeroTrust = (val != 0);
        saveRulesToNvs();
        Serial.println("[ESP32-RULE-ACK] STRICT=" + String(strictZeroTrust ? 1 : 0));
        emitGatewayStatus();
    } else if (cmd.startsWith("CMD:LCD_MSG|")) {
        String rest = cmd.substring(12);
        int sep = rest.indexOf('|');
        String l0 = sep >= 0 ? rest.substring(0, sep) : rest;
        String l1 = sep >= 0 ? rest.substring(sep + 1) : "";
        triggerLcdBanner(3, l0, l1, false);
        emitGatewayStatus();
    } else if (cmd.startsWith("CMD:RULE_ADD|")) {
        // Format: CMD:RULE_ADD|ssid|bssid|enc|mesh|maxRisk|pass
        String parts[6];
        String rest = cmd.substring(13);
        int pIdx = 0;
        int start = 0;
        while (pIdx < 5) {
            int sep = rest.indexOf('|', start);
            if (sep < 0) break;
            parts[pIdx++] = rest.substring(start, sep);
            start = sep + 1;
        }
        parts[pIdx] = rest.substring(start);
        bool ok = upsertRule(
            parts[0],
            parts[1],
            parts[2].length() ? parts[2] : "SECURED",
            parts[3].toInt() != 0,
            parts[4].length() ? parts[4].toInt() : 45,
            parts[5],
            true
        );
        Serial.println("[ESP32-RULE-ACK] ADD=" + String(ok ? "OK" : "FAIL") + " SSID=" + parts[0]);
        emitGatewayStatus();
        scanRequestedNow = true;
    } else if (cmd.startsWith("CMD:RULE_DEL|")) {
        String rest = cmd.substring(13);
        int sep = rest.indexOf('|');
        String ssid = sep >= 0 ? rest.substring(0, sep) : rest;
        String bssid = sep >= 0 ? rest.substring(sep + 1) : "";
        bool ok = deleteRule(ssid, bssid);
        if (staConnected && !isBssidCurrentlyAuthorized(WiFi.SSID(), WiFi.BSSIDstr())) {
            cutUplink("Active uplink rule deleted");
        }
        Serial.println("[ESP32-RULE-ACK] DEL=" + String(ok ? "OK" : "MISS") + " SSID=" + ssid);
        emitGatewayStatus();
    }
}

void pollSerialCommands() {
    while (Serial.available() > 0) {
        char c = (char)Serial.read();
        if (c == '\r') continue;
        if (c == '\n') {
            if (serialCmdBuf.length() > 0) {
                handleSerialCommand(serialCmdBuf);
                serialCmdBuf = "";
            }
        } else if (serialCmdBuf.length() < 320) {
            serialCmdBuf += c;
        }
    }
}

// ==================== EMBEDDED GATEWAY WEB PORTAL (192.168.4.1) ====================
void sendCorsHeaders() {
    portalServer.sendHeader("Access-Control-Allow-Origin", "*");
    portalServer.sendHeader("Access-Control-Allow-Methods", "GET,POST,DELETE,OPTIONS");
    portalServer.sendHeader("Access-Control-Allow-Headers", "Content-Type");
}

String buildStatusJson() {
    String j = "{";
    j += "\"apSsid\":\"" + jsonEscape(GW_AP_SSID) + "\",";
    j += "\"apBssid\":\"" + jsonEscape(softApBssid) + "\",";
    j += "\"apIp\":\"" + apIp.toString() + "\",";
    j += "\"clients\":" + String(WiFi.AP.stationCount()) + ",";
    j += "\"uplinkState\":\"" + jsonEscape(uplinkState) + "\",";
    j += "\"upstreamSsid\":\"" + jsonEscape(targetUplinkSsid) + "\",";
    j += "\"upstreamBssid\":\"" + jsonEscape(targetUplinkBssid) + "\",";
    j += "\"upstreamIp\":\"" + jsonEscape(upstreamIpStr) + "\",";
    j += "\"naptActive\":" + String(naptActive ? "true" : "false") + ",";
    j += "\"strictZeroTrust\":" + String(strictZeroTrust ? "true" : "false") + ",";
    j += "\"demoThreatActive\":" + String(demoThreatActive ? "true" : "false") + ",";
    j += "\"ruleCount\":" + String(ruleCount) + ",";
    j += "\"safeCount\":" + String(lastSafeCount) + ",";
    j += "\"blockedCount\":" + String(lastBlockedCount) + ",";
    j += "\"threatCount\":" + String(lastThreatCount) + ",";
    j += "\"maxAiRisk\":" + String(lastMaxAiRisk) + ",";
    j += "\"lcdLine1\":\"" + jsonEscape(currentLcdLine0) + "\",";
    j += "\"lcdLine2\":\"" + jsonEscape(currentLcdLine1) + "\"";
    j += "}";
    return j;
}

String buildScanJson() {
    String j = "[";
    for (int i = 0; i < scanCacheCount; i++) {
        if (i > 0) j += ",";
        j += "{";
        j += "\"ssid\":\"" + jsonEscape(scanCache[i].ssid) + "\",";
        j += "\"bssid\":\"" + jsonEscape(scanCache[i].bssid) + "\",";
        j += "\"rssi\":" + String(scanCache[i].rssi) + ",";
        j += "\"channel\":" + String(scanCache[i].channel) + ",";
        j += "\"encryption\":\"" + jsonEscape(scanCache[i].encryption) + "\",";
        j += "\"aiRisk\":" + String(scanCache[i].aiRisk) + ",";
        j += "\"classification\":\"" + jsonEscape(scanCache[i].classification) + "\",";
        j += "\"reason\":\"" + jsonEscape(scanCache[i].reason) + "\"";
        j += "}";
    }
    j += "]";
    return j;
}

String buildClientsJson() {
    refreshConnectedClients();
    unsigned long now = millis();
    String j = "[";
    for (int i = 0; i < connectedClientCount; i++) {
        if (i > 0) j += ",";
        unsigned long sec = (now >= connectedClients[i].joinedMs) ? ((now - connectedClients[i].joinedMs) / 1000) : 0;
        j += "{";
        j += "\"mac\":\"" + jsonEscape(connectedClients[i].mac) + "\",";
        j += "\"ip\":\"" + jsonEscape(connectedClients[i].ip) + "\",";
        j += "\"name\":\"" + jsonEscape(connectedClients[i].name) + "\",";
        j += "\"rssi\":" + String(connectedClients[i].rssi) + ",";
        j += "\"connectedSec\":" + String(sec);
        j += "}";
    }
    j += "]";
    return j;
}

String buildRulesJson() {
    String j = "[";
    for (int i = 0; i < ruleCount; i++) {
        if (i > 0) j += ",";
        j += "{";
        j += "\"ssid\":\"" + jsonEscape(rules[i].ssid) + "\",";
        j += "\"bssid\":\"" + jsonEscape(rules[i].bssid) + "\",";
        j += "\"expectedEnc\":\"" + jsonEscape(rules[i].expectedEnc) + "\",";
        j += "\"allowMesh\":" + String(rules[i].allowMesh ? "true" : "false") + ",";
        j += "\"maxAiRisk\":" + String(rules[i].maxAiRisk) + ",";
        j += "\"hasPassphrase\":" + String(rules[i].passphrase.length() >= 8 ? "true" : "false") + ",";
        j += "\"enabled\":" + String(rules[i].enabled ? "true" : "false");
        j += "}";
    }
    j += "]";
    return j;
}

const char WIFI_QR_SVG[] PROGMEM = R"rawliteral(<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 33 33" width="136" height="136" style="background:#fff;border-radius:8px;shape-rendering:crispEdges"><path fill="#000" d="M2,2h1v1h-1zM3,2h1v1h-1zM4,2h1v1h-1zM5,2h1v1h-1zM6,2h1v1h-1zM7,2h1v1h-1zM8,2h1v1h-1zM10,2h1v1h-1zM15,2h1v1h-1zM16,2h1v1h-1zM17,2h1v1h-1zM18,2h1v1h-1zM20,2h1v1h-1zM21,2h1v1h-1zM24,2h1v1h-1zM25,2h1v1h-1zM26,2h1v1h-1zM27,2h1v1h-1zM28,2h1v1h-1zM29,2h1v1h-1zM30,2h1v1h-1zM2,3h1v1h-1zM8,3h1v1h-1zM10,3h1v1h-1zM13,3h1v1h-1zM14,3h1v1h-1zM15,3h1v1h-1zM18,3h1v1h-1zM19,3h1v1h-1zM21,3h1v1h-1zM24,3h1v1h-1zM30,3h1v1h-1zM2,4h1v1h-1zM4,4h1v1h-1zM5,4h1v1h-1zM6,4h1v1h-1zM8,4h1v1h-1zM10,4h1v1h-1zM11,4h1v1h-1zM14,4h1v1h-1zM16,4h1v1h-1zM17,4h1v1h-1zM19,4h1v1h-1zM20,4h1v1h-1zM22,4h1v1h-1zM24,4h1v1h-1zM26,4h1v1h-1zM27,4h1v1h-1zM28,4h1v1h-1zM30,4h1v1h-1zM2,5h1v1h-1zM4,5h1v1h-1zM5,5h1v1h-1zM6,5h1v1h-1zM8,5h1v1h-1zM10,5h1v1h-1zM11,5h1v1h-1zM12,5h1v1h-1zM14,5h1v1h-1zM16,5h1v1h-1zM17,5h1v1h-1zM20,5h1v1h-1zM21,5h1v1h-1zM24,5h1v1h-1zM26,5h1v1h-1zM27,5h1v1h-1zM28,5h1v1h-1zM30,5h1v1h-1zM2,6h1v1h-1zM4,6h1v1h-1zM5,6h1v1h-1zM6,6h1v1h-1zM8,6h1v1h-1zM11,6h1v1h-1zM12,6h1v1h-1zM14,6h1v1h-1zM15,6h1v1h-1zM16,6h1v1h-1zM17,6h1v1h-1zM18,6h1v1h-1zM20,6h1v1h-1zM22,6h1v1h-1zM24,6h1v1h-1zM26,6h1v1h-1zM27,6h1v1h-1zM28,6h1v1h-1zM30,6h1v1h-1zM2,7h1v1h-1zM8,7h1v1h-1zM10,7h1v1h-1zM11,7h1v1h-1zM12,7h1v1h-1zM15,7h1v1h-1zM18,7h1v1h-1zM20,7h1v1h-1zM21,7h1v1h-1zM24,7h1v1h-1zM30,7h1v1h-1zM2,8h1v1h-1zM3,8h1v1h-1zM4,8h1v1h-1zM5,8h1v1h-1zM6,8h1v1h-1zM7,8h1v1h-1zM8,8h1v1h-1zM10,8h1v1h-1zM12,8h1v1h-1zM14,8h1v1h-1zM16,8h1v1h-1zM18,8h1v1h-1zM20,8h1v1h-1zM22,8h1v1h-1zM24,8h1v1h-1zM25,8h1v1h-1zM26,8h1v1h-1zM27,8h1v1h-1zM28,8h1v1h-1zM29,8h1v1h-1zM30,8h1v1h-1zM12,9h1v1h-1zM13,9h1v1h-1zM16,9h1v1h-1zM19,9h1v1h-1zM20,9h1v1h-1zM22,9h1v1h-1zM2,10h1v1h-1zM3,10h1v1h-1zM6,10h1v1h-1zM7,10h1v1h-1zM8,10h1v1h-1zM12,10h1v1h-1zM14,10h1v1h-1zM19,10h1v1h-1zM21,10h1v1h-1zM22,10h1v1h-1zM25,10h1v1h-1zM27,10h1v1h-1zM28,10h1v1h-1zM29,10h1v1h-1zM30,10h1v1h-1zM2,11h1v1h-1zM4,11h1v1h-1zM5,11h1v1h-1zM6,11h1v1h-1zM7,11h1v1h-1zM10,11h1v1h-1zM17,11h1v1h-1zM18,11h1v1h-1zM23,11h1v1h-1zM24,11h1v1h-1zM26,11h1v1h-1zM27,11h1v1h-1zM3,12h1v1h-1zM7,12h1v1h-1zM8,12h1v1h-1zM10,12h1v1h-1zM11,12h1v1h-1zM12,12h1v1h-1zM17,12h1v1h-1zM19,12h1v1h-1zM20,12h1v1h-1zM22,12h1v1h-1zM23,12h1v1h-1zM26,12h1v1h-1zM27,12h1v1h-1zM30,12h1v1h-1zM2,13h1v1h-1zM5,13h1v1h-1zM6,13h1v1h-1zM7,13h1v1h-1zM11,13h1v1h-1zM14,13h1v1h-1zM16,13h1v1h-1zM19,13h1v1h-1zM23,13h1v1h-1zM25,13h1v1h-1zM29,13h1v1h-1zM2,14h1v1h-1zM6,14h1v1h-1zM7,14h1v1h-1zM8,14h1v1h-1zM9,14h1v1h-1zM13,14h1v1h-1zM17,14h1v1h-1zM19,14h1v1h-1zM23,14h1v1h-1zM25,14h1v1h-1zM26,14h1v1h-1zM29,14h1v1h-1zM2,15h1v1h-1zM3,15h1v1h-1zM4,15h1v1h-1zM5,15h1v1h-1zM9,15h1v1h-1zM10,15h1v1h-1zM12,15h1v1h-1zM14,15h1v1h-1zM15,15h1v1h-1zM16,15h1v1h-1zM17,15h1v1h-1zM18,15h1v1h-1zM20,15h1v1h-1zM23,15h1v1h-1zM25,15h1v1h-1zM26,15h1v1h-1zM27,15h1v1h-1zM3,16h1v1h-1zM6,16h1v1h-1zM8,16h1v1h-1zM11,16h1v1h-1zM12,16h1v1h-1zM13,16h1v1h-1zM14,16h1v1h-1zM16,16h1v1h-1zM17,16h1v1h-1zM18,16h1v1h-1zM19,16h1v1h-1zM20,16h1v1h-1zM22,16h1v1h-1zM23,16h1v1h-1zM24,16h1v1h-1zM26,16h1v1h-1zM28,16h1v1h-1zM30,16h1v1h-1zM3,17h1v1h-1zM4,17h1v1h-1zM6,17h1v1h-1zM7,17h1v1h-1zM10,17h1v1h-1zM13,17h1v1h-1zM16,17h1v1h-1zM18,17h1v1h-1zM19,17h1v1h-1zM20,17h1v1h-1zM22,17h1v1h-1zM23,17h1v1h-1zM25,17h1v1h-1zM26,17h1v1h-1zM27,17h1v1h-1zM30,17h1v1h-1zM2,18h1v1h-1zM4,18h1v1h-1zM6,18h1v1h-1zM7,18h1v1h-1zM8,18h1v1h-1zM10,18h1v1h-1zM11,18h1v1h-1zM12,18h1v1h-1zM14,18h1v1h-1zM16,18h1v1h-1zM18,18h1v1h-1zM19,18h1v1h-1zM21,18h1v1h-1zM22,18h1v1h-1zM23,18h1v1h-1zM25,18h1v1h-1zM28,18h1v1h-1zM30,18h1v1h-1zM2,19h1v1h-1zM7,19h1v1h-1zM9,19h1v1h-1zM10,19h1v1h-1zM11,19h1v1h-1zM15,19h1v1h-1zM18,19h1v1h-1zM21,19h1v1h-1zM24,19h1v1h-1zM26,19h1v1h-1zM28,19h1v1h-1zM4,20h1v1h-1zM7,20h1v1h-1zM8,20h1v1h-1zM11,20h1v1h-1zM12,20h1v1h-1zM17,20h1v1h-1zM18,20h1v1h-1zM20,20h1v1h-1zM22,20h1v1h-1zM30,20h1v1h-1zM4,21h1v1h-1zM5,21h1v1h-1zM7,21h1v1h-1zM9,21h1v1h-1zM10,21h1v1h-1zM12,21h1v1h-1zM14,21h1v1h-1zM16,21h1v1h-1zM18,21h1v1h-1zM19,21h1v1h-1zM20,21h1v1h-1zM22,21h1v1h-1zM25,21h1v1h-1zM2,22h1v1h-1zM3,22h1v1h-1zM6,22h1v1h-1zM7,22h1v1h-1zM8,22h1v1h-1zM9,22h1v1h-1zM10,22h1v1h-1zM12,22h1v1h-1zM13,22h1v1h-1zM14,22h1v1h-1zM16,22h1v1h-1zM17,22h1v1h-1zM18,22h1v1h-1zM19,22h1v1h-1zM21,22h1v1h-1zM22,22h1v1h-1zM23,22h1v1h-1zM24,22h1v1h-1zM25,22h1v1h-1zM26,22h1v1h-1zM29,22h1v1h-1zM10,23h1v1h-1zM12,23h1v1h-1zM14,23h1v1h-1zM15,23h1v1h-1zM17,23h1v1h-1zM20,23h1v1h-1zM21,23h1v1h-1zM22,23h1v1h-1zM26,23h1v1h-1zM27,23h1v1h-1zM29,23h1v1h-1zM2,24h1v1h-1zM3,24h1v1h-1zM4,24h1v1h-1zM5,24h1v1h-1zM6,24h1v1h-1zM7,24h1v1h-1zM8,24h1v1h-1zM13,24h1v1h-1zM14,24h1v1h-1zM15,24h1v1h-1zM17,24h1v1h-1zM18,24h1v1h-1zM19,24h1v1h-1zM21,24h1v1h-1zM22,24h1v1h-1zM24,24h1v1h-1zM26,24h1v1h-1zM28,24h1v1h-1zM30,24h1v1h-1zM2,25h1v1h-1zM8,25h1v1h-1zM10,25h1v1h-1zM11,25h1v1h-1zM17,25h1v1h-1zM18,25h1v1h-1zM19,25h1v1h-1zM20,25h1v1h-1zM21,25h1v1h-1zM22,25h1v1h-1zM26,25h1v1h-1zM27,25h1v1h-1zM30,25h1v1h-1zM2,26h1v1h-1zM4,26h1v1h-1zM5,26h1v1h-1zM6,26h1v1h-1zM8,26h1v1h-1zM10,26h1v1h-1zM12,26h1v1h-1zM13,26h1v1h-1zM16,26h1v1h-1zM18,26h1v1h-1zM19,26h1v1h-1zM21,26h1v1h-1zM22,26h1v1h-1zM23,26h1v1h-1zM24,26h1v1h-1zM25,26h1v1h-1zM26,26h1v1h-1zM28,26h1v1h-1zM29,26h1v1h-1zM30,26h1v1h-1zM2,27h1v1h-1zM4,27h1v1h-1zM5,27h1v1h-1zM6,27h1v1h-1zM8,27h1v1h-1zM13,27h1v1h-1zM14,27h1v1h-1zM15,27h1v1h-1zM18,27h1v1h-1zM19,27h1v1h-1zM22,27h1v1h-1zM23,27h1v1h-1zM26,27h1v1h-1zM28,27h1v1h-1zM30,27h1v1h-1zM2,28h1v1h-1zM4,28h1v1h-1zM5,28h1v1h-1zM6,28h1v1h-1zM8,28h1v1h-1zM11,28h1v1h-1zM12,28h1v1h-1zM13,28h1v1h-1zM14,28h1v1h-1zM15,28h1v1h-1zM17,28h1v1h-1zM19,28h1v1h-1zM21,28h1v1h-1zM23,28h1v1h-1zM27,28h1v1h-1zM28,28h1v1h-1zM29,28h1v1h-1zM30,28h1v1h-1zM2,29h1v1h-1zM8,29h1v1h-1zM10,29h1v1h-1zM16,29h1v1h-1zM18,29h1v1h-1zM19,29h1v1h-1zM20,29h1v1h-1zM21,29h1v1h-1zM22,29h1v1h-1zM24,29h1v1h-1zM25,29h1v1h-1zM27,29h1v1h-1zM29,29h1v1h-1zM30,29h1v1h-1zM2,30h1v1h-1zM3,30h1v1h-1zM4,30h1v1h-1zM5,30h1v1h-1zM6,30h1v1h-1zM7,30h1v1h-1zM8,30h1v1h-1zM10,30h1v1h-1zM11,30h1v1h-1zM12,30h1v1h-1zM13,30h1v1h-1zM16,30h1v1h-1zM17,30h1v1h-1zM18,30h1v1h-1zM19,30h1v1h-1zM20,30h1v1h-1zM22,30h1v1h-1zM23,30h1v1h-1zM24,30h1v1h-1zM26,30h1v1h-1zM28,30h1v1h-1zM29,30h1v1h-1z"/></svg>)rawliteral";

const char JOIN_QR_SVG[] PROGMEM = R"rawliteral(<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 29 29" width="136" height="136" style="background:#fff;border-radius:8px;shape-rendering:crispEdges"><path fill="#000" d="M2,2h1v1h-1zM3,2h1v1h-1zM4,2h1v1h-1zM5,2h1v1h-1zM6,2h1v1h-1zM7,2h1v1h-1zM8,2h1v1h-1zM13,2h1v1h-1zM14,2h1v1h-1zM15,2h1v1h-1zM18,2h1v1h-1zM20,2h1v1h-1zM21,2h1v1h-1zM22,2h1v1h-1zM23,2h1v1h-1zM24,2h1v1h-1zM25,2h1v1h-1zM26,2h1v1h-1zM2,3h1v1h-1zM8,3h1v1h-1zM11,3h1v1h-1zM12,3h1v1h-1zM20,3h1v1h-1zM26,3h1v1h-1zM2,4h1v1h-1zM4,4h1v1h-1zM5,4h1v1h-1zM6,4h1v1h-1zM8,4h1v1h-1zM14,4h1v1h-1zM16,4h1v1h-1zM18,4h1v1h-1zM20,4h1v1h-1zM22,4h1v1h-1zM23,4h1v1h-1zM24,4h1v1h-1zM26,4h1v1h-1zM2,5h1v1h-1zM4,5h1v1h-1zM5,5h1v1h-1zM6,5h1v1h-1zM8,5h1v1h-1zM10,5h1v1h-1zM14,5h1v1h-1zM15,5h1v1h-1zM16,5h1v1h-1zM17,5h1v1h-1zM18,5h1v1h-1zM20,5h1v1h-1zM22,5h1v1h-1zM23,5h1v1h-1zM24,5h1v1h-1zM26,5h1v1h-1zM2,6h1v1h-1zM4,6h1v1h-1zM5,6h1v1h-1zM6,6h1v1h-1zM8,6h1v1h-1zM10,6h1v1h-1zM11,6h1v1h-1zM15,6h1v1h-1zM20,6h1v1h-1zM22,6h1v1h-1zM23,6h1v1h-1zM24,6h1v1h-1zM26,6h1v1h-1zM2,7h1v1h-1zM8,7h1v1h-1zM13,7h1v1h-1zM14,7h1v1h-1zM15,7h1v1h-1zM16,7h1v1h-1zM20,7h1v1h-1zM26,7h1v1h-1zM2,8h1v1h-1zM3,8h1v1h-1zM4,8h1v1h-1zM5,8h1v1h-1zM6,8h1v1h-1zM7,8h1v1h-1zM8,8h1v1h-1zM10,8h1v1h-1zM12,8h1v1h-1zM14,8h1v1h-1zM16,8h1v1h-1zM18,8h1v1h-1zM20,8h1v1h-1zM21,8h1v1h-1zM22,8h1v1h-1zM23,8h1v1h-1zM24,8h1v1h-1zM25,8h1v1h-1zM26,8h1v1h-1zM12,9h1v1h-1zM13,9h1v1h-1zM16,9h1v1h-1zM18,9h1v1h-1zM2,10h1v1h-1zM3,10h1v1h-1zM7,10h1v1h-1zM8,10h1v1h-1zM9,10h1v1h-1zM11,10h1v1h-1zM13,10h1v1h-1zM15,10h1v1h-1zM16,10h1v1h-1zM17,10h1v1h-1zM18,10h1v1h-1zM22,10h1v1h-1zM23,10h1v1h-1zM2,11h1v1h-1zM4,11h1v1h-1zM6,11h1v1h-1zM9,11h1v1h-1zM11,11h1v1h-1zM14,11h1v1h-1zM15,11h1v1h-1zM16,11h1v1h-1zM17,11h1v1h-1zM18,11h1v1h-1zM19,11h1v1h-1zM22,11h1v1h-1zM23,11h1v1h-1zM24,11h1v1h-1zM25,11h1v1h-1zM3,12h1v1h-1zM6,12h1v1h-1zM8,12h1v1h-1zM10,12h1v1h-1zM12,12h1v1h-1zM15,12h1v1h-1zM17,12h1v1h-1zM20,12h1v1h-1zM21,12h1v1h-1zM23,12h1v1h-1zM25,12h1v1h-1zM26,12h1v1h-1zM2,13h1v1h-1zM4,13h1v1h-1zM5,13h1v1h-1zM7,13h1v1h-1zM9,13h1v1h-1zM10,13h1v1h-1zM11,13h1v1h-1zM14,13h1v1h-1zM17,13h1v1h-1zM18,13h1v1h-1zM22,13h1v1h-1zM23,13h1v1h-1zM26,13h1v1h-1zM2,14h1v1h-1zM8,14h1v1h-1zM11,14h1v1h-1zM13,14h1v1h-1zM14,14h1v1h-1zM18,14h1v1h-1zM19,14h1v1h-1zM20,14h1v1h-1zM26,14h1v1h-1zM2,15h1v1h-1zM3,15h1v1h-1zM6,15h1v1h-1zM7,15h1v1h-1zM10,15h1v1h-1zM11,15h1v1h-1zM15,15h1v1h-1zM17,15h1v1h-1zM25,15h1v1h-1zM2,16h1v1h-1zM6,16h1v1h-1zM7,16h1v1h-1zM8,16h1v1h-1zM9,16h1v1h-1zM13,16h1v1h-1zM14,16h1v1h-1zM15,16h1v1h-1zM16,16h1v1h-1zM17,16h1v1h-1zM19,16h1v1h-1zM21,16h1v1h-1zM23,16h1v1h-1zM25,16h1v1h-1zM26,16h1v1h-1zM2,17h1v1h-1zM4,17h1v1h-1zM9,17h1v1h-1zM10,17h1v1h-1zM11,17h1v1h-1zM12,17h1v1h-1zM13,17h1v1h-1zM18,17h1v1h-1zM22,17h1v1h-1zM24,17h1v1h-1zM26,17h1v1h-1zM2,18h1v1h-1zM4,18h1v1h-1zM7,18h1v1h-1zM8,18h1v1h-1zM10,18h1v1h-1zM11,18h1v1h-1zM13,18h1v1h-1zM15,18h1v1h-1zM16,18h1v1h-1zM18,18h1v1h-1zM19,18h1v1h-1zM20,18h1v1h-1zM21,18h1v1h-1zM22,18h1v1h-1zM24,18h1v1h-1zM10,19h1v1h-1zM14,19h1v1h-1zM15,19h1v1h-1zM17,19h1v1h-1zM18,19h1v1h-1zM22,19h1v1h-1zM24,19h1v1h-1zM2,20h1v1h-1zM3,20h1v1h-1zM4,20h1v1h-1zM5,20h1v1h-1zM6,20h1v1h-1zM7,20h1v1h-1zM8,20h1v1h-1zM10,20h1v1h-1zM13,20h1v1h-1zM15,20h1v1h-1zM16,20h1v1h-1zM18,20h1v1h-1zM20,20h1v1h-1zM22,20h1v1h-1zM23,20h1v1h-1zM26,20h1v1h-1zM2,21h1v1h-1zM8,21h1v1h-1zM10,21h1v1h-1zM14,21h1v1h-1zM16,21h1v1h-1zM18,21h1v1h-1zM22,21h1v1h-1zM25,21h1v1h-1zM2,22h1v1h-1zM4,22h1v1h-1zM5,22h1v1h-1zM6,22h1v1h-1zM8,22h1v1h-1zM12,22h1v1h-1zM14,22h1v1h-1zM15,22h1v1h-1zM16,22h1v1h-1zM17,22h1v1h-1zM18,22h1v1h-1zM19,22h1v1h-1zM20,22h1v1h-1zM21,22h1v1h-1zM22,22h1v1h-1zM23,22h1v1h-1zM24,22h1v1h-1zM25,22h1v1h-1zM26,22h1v1h-1zM2,23h1v1h-1zM4,23h1v1h-1zM5,23h1v1h-1zM6,23h1v1h-1zM8,23h1v1h-1zM15,23h1v1h-1zM16,23h1v1h-1zM20,23h1v1h-1zM21,23h1v1h-1zM23,23h1v1h-1zM25,23h1v1h-1zM26,23h1v1h-1zM2,24h1v1h-1zM4,24h1v1h-1zM5,24h1v1h-1zM6,24h1v1h-1zM8,24h1v1h-1zM11,24h1v1h-1zM13,24h1v1h-1zM14,24h1v1h-1zM15,24h1v1h-1zM16,24h1v1h-1zM19,24h1v1h-1zM24,24h1v1h-1zM26,24h1v1h-1zM2,25h1v1h-1zM8,25h1v1h-1zM10,25h1v1h-1zM13,25h1v1h-1zM17,25h1v1h-1zM18,25h1v1h-1zM20,25h1v1h-1zM21,25h1v1h-1zM22,25h1v1h-1zM26,25h1v1h-1zM2,26h1v1h-1zM3,26h1v1h-1zM4,26h1v1h-1zM5,26h1v1h-1zM6,26h1v1h-1zM7,26h1v1h-1zM8,26h1v1h-1zM10,26h1v1h-1zM11,26h1v1h-1zM14,26h1v1h-1zM15,26h1v1h-1zM16,26h1v1h-1zM17,26h1v1h-1zM18,26h1v1h-1zM20,26h1v1h-1zM23,26h1v1h-1zM26,26h1v1h-1z"/></svg>)rawliteral";

const char JOIN_PAGE_HTML[] PROGMEM = R"rawliteral(
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Join RogueEye Gateway</title>
<style>
body{font-family:system-ui,-apple-system,sans-serif;background:#0b1120;color:#e2e8f0;margin:0;padding:18px}
.wrap{max-width:540px;margin:0 auto}
.card{background:#111827;border:1px solid #1f2937;border-radius:14px;padding:18px;margin-bottom:14px}
h1{font-size:21px;margin:0 0 6px} h2{font-size:15px;margin:0 0 8px;color:#93c5fd}
.pill{display:inline-block;padding:4px 10px;border-radius:999px;font-size:12px;font-weight:700;background:#1e293b;color:#38bdf8}
input,button{width:100%;padding:11px 12px;border-radius:10px;border:1px solid #334155;background:#020617;color:#f8fafc;font-size:15px;box-sizing:border-box;margin-top:8px}
button{background:#10b981;border-color:#10b981;color:#052e16;font-weight:700;cursor:pointer}
.qrbox{display:flex;gap:14px;align-items:center;flex-wrap:wrap;margin-top:10px}
</style>
</head>
<body>
<div class="wrap">
  <div class="card">
    <div class="pill" id="slotPill">Checking 8-client gateway...</div>
    <h1 style="margin-top:8px">Welcome to RogueEye</h1>
    <div id="gwInfo" style="color:#94a3b8;font-size:13px">Loading protection status...</div>
  </div>
  <div class="card">
    <h2>1. Register This Device Name</h2>
    <div style="font-size:13px;color:#94a3b8">Give your laptop or phone a friendly name so it appears clearly on the RogueEye Monitor (saved for future visits).</div>
    <input id="devName" placeholder="e.g. Tharun's Pixel / Lab Laptop-2">
    <button onclick="saveMyName()">Register This Device</button>
    <div id="saveMsg" style="font-size:13px;color:#34d399;margin-top:8px"></div>
  </div>
  <div class="card">
    <h2>2. Share With Up to 8 Devices (Scan QR)</h2>
    <div class="qrbox">
      <div id="wifiQr">__WIFI_QR__</div>
      <div style="flex:1;min-width:170px;font-size:13px;color:#cbd5e1">
        <b>Scan to Auto-Join Wi-Fi</b><br>
        SSID: <code>RogueEye-Gateway</code><br>
        Pass: <code>RogueEye123</code><br>
        Portal: <a href="/" style="color:#38bdf8">http://192.168.4.1/</a>
      </div>
    </div>
  </div>
</div>
<script>
const loadJoin = async () => {
  const st = await fetch('/api/status').then(r=>r.json());
  document.getElementById('slotPill').innerText = `${st.clients || 0} / 8 Devices Connected · ${st.naptActive ? 'NAPT SAFE ON' : 'GUARD LOCKED'}`;
  document.getElementById('gwInfo').innerText = st.naptActive
    ? `Protected internet active via ${st.upstreamSsid} [${st.upstreamBssid}].`
    : 'Connected safely to gateway. Internet unlocks when a trusted Rule-Book AP is verified.';
};
window.saveMyName = async () => {
  const nm = document.getElementById('devName').value.trim();
  if (!nm) return;
  const r = await fetch('/api/client-name?name=' + encodeURIComponent(nm), { method: 'POST' });
  const d = await r.json();
  document.getElementById('saveMsg').innerText = d.status === 'OK'
    ? `Registered as "${d.name}" (${d.mac} @ ${d.ip})`
    : (d.error || 'Could not match client IP');
  loadJoin();
};
loadJoin(); setInterval(loadJoin, 4000);
</script>
</body>
</html>
)rawliteral";

const char GATEWAY_PORTAL_HTML[] PROGMEM = R"rawliteral(
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>RogueEye ESP32-S3 Gateway</title>
<style>
body{font-family:system-ui,-apple-system,sans-serif;background:#0b1120;color:#e2e8f0;margin:0;padding:16px}
.wrap{max-width:960px;margin:0 auto}
.card{background:#111827;border:1px solid #1f2937;border-radius:12px;padding:16px;margin-bottom:14px}
h1{font-size:20px;margin:0 0 6px} h2{font-size:15px;margin:0 0 10px;color:#93c5fd}
.lcd{background:#0b3b1e;border:3px solid #334155;border-radius:8px;padding:10px 14px;font-family:monospace;font-size:17px;letter-spacing:2px;color:#86efac;display:inline-block;min-width:250px}
.row{display:flex;gap:8px;flex-wrap:wrap;margin-top:10px}
input,select,button{padding:8px 10px;border-radius:8px;border:1px solid #334155;background:#020617;color:#f8fafc;font-size:13px}
button{background:#2563eb;border-color:#2563eb;cursor:pointer;font-weight:600}
button.danger{background:#dc2626;border-color:#dc2626}
table{width:100%;border-collapse:collapse;font-size:13px;margin-top:8px}
th,td{padding:7px 8px;border-bottom:1px solid #1f2937;text-align:left}
.ok{color:#34d399;font-weight:700} .bad{color:#f87171;font-weight:700}
</style>
</head>
<body>
<div class="wrap">
  <div class="card">
    <h1>RogueEye Zero-Trust ESP32-S3 Gateway</h1>
    <div id="gwMeta" style="color:#94a3b8;font-size:13px">Loading live gateway state...</div>
    <div id="naptBanner" style="display:none;margin-top:8px;padding:9px 12px;border-radius:8px;background:#451a03;border:1px solid #d97706;color:#fde68a;font-size:13px">
      <strong>Internet Locked (NAPT OFF):</strong> Click <b>Trust / Set Password</b> on a SAFE_TRUSTED network below (or add a rule with its Wi-Fi password) to turn internet ON.
    </div>
    <div class="row" style="align-items:center">
      <div class="lcd"><div id="l0">LOADING...</div><div id="l1">192.168.4.1</div></div>
      <button onclick="act('scan')">Scan Airspace</button>
      <button onclick="act('connect')">Connect Safe AP</button>
      <button onclick="act('lcd_reset')">Reset LCD</button>
      <button class="danger" onclick="act('disconnect')">Cut Uplink</button>
    </div>
    <div class="row" style="align-items:center;border-top:1px solid #1f2937;padding-top:10px">
      <span style="font-size:13px;color:#cbd5e1"><b>Consent Evil Twin Demo:</b></span>
      <button id="btnDemoStart" style="background:#7c3aed;border-color:#7c3aed" onclick="demoMode('start')">Launch 4 Fake Endpoints</button>
      <button id="btnDemoStop" onclick="demoMode('stop')">Stop Demo</button>
      <span id="demoStatus" style="font-size:12px;color:#94a3b8"></span>
    </div>
  </div>
  <div class="card">
    <h2>Connected Devices on RogueEye-Gateway (Up to 8 Laptops &amp; Phones)</h2>
    <div style="display:flex;gap:14px;flex-wrap:wrap;align-items:center;margin-bottom:8px">
      <div style="display:flex;gap:10px;align-items:center;background:#020617;border:1px solid #1f2937;border-radius:10px;padding:8px">
        __WIFI_QR__
        <div style="font-size:12px;color:#cbd5e1"><b>1. Wi-Fi Auto-Join QR</b><br>SSID: <code>RogueEye-Gateway</code><br>Pass: <code>RogueEye123</code></div>
      </div>
      <div style="display:flex;gap:10px;align-items:center;background:#020617;border:1px solid #1f2937;border-radius:10px;padding:8px">
        __JOIN_QR__
        <div style="font-size:12px;color:#cbd5e1"><b>2. 1-Tap Name &amp; Join</b><br>Open <a href="/join" style="color:#38bdf8">192.168.4.1/join</a><br>Auto-registers client</div>
      </div>
    </div>
    <table><thead><tr><th>#</th><th>Device Name</th><th>MAC</th><th>Assigned IP</th><th>RSSI</th><th>Session</th><th>Protection</th></tr></thead>
    <tbody id="clientTbl"></tbody></table>
  </div>
  <div class="card">
    <h2>Airspace &amp; Edge AI Verdict</h2>
    <table><thead><tr><th>SSID</th><th>BSSID</th><th>RSSI</th><th>Ch</th><th>AI Risk</th><th>Status</th><th>Action</th></tr></thead>
    <tbody id="scanTbl"></tbody></table>
  </div>
  <div class="card">
    <h2>Trusted Rule Book (Saved on ESP32 NVS)</h2>
    <div class="row">
      <input id="rSsid" placeholder="SSID">
      <input id="rBssid" placeholder="BSSID (AA:BB:CC:DD:EE:FF)">
      <select id="rEnc"><option>SECURED</option><option>OPEN</option><option>ANY</option></select>
      <input id="rPass" type="password" placeholder="Wi-Fi Password (for uplink)">
      <button onclick="addRule()">Save Rule</button>
    </div>
    <table><thead><tr><th>SSID</th><th>BSSID</th><th>Security</th><th>Max AI</th><th>Creds</th><th>Remove</th></tr></thead>
    <tbody id="ruleTbl"></tbody></table>
  </div>
</div>
<script>
const esc = s => String(s==null?'':s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const refresh = async () => {
  const [st,sc,rl,cl]=await Promise.all([
    fetch('/api/status').then(r=>r.json()),
    fetch('/api/scan').then(r=>r.json()),
    fetch('/api/rules').then(r=>r.json()),
    fetch('/api/clients').then(r=>r.json())
  ]);
  window._sc=sc; window._rl=rl;
  document.getElementById('gwMeta').innerText=`AP: ${st.apSsid} (${st.apIp}) | Uplink: ${st.uplinkState} ${st.upstreamSsid||''} | NAPT: ${st.naptActive?'ON':'OFF'} | Clients: ${st.clients}/8 | Max AI Risk: ${st.maxAiRisk}`;
  document.getElementById('naptBanner').style.display=st.naptActive?'none':'block';
  document.getElementById('demoStatus').innerText=st.demoThreatActive?'DEMO ACTIVE: 4 simulated Evil Twin/rogue endpoints injected & dodged!':'Demo idle';
  document.getElementById('l0').innerText=st.lcdLine1||'';
  document.getElementById('l1').innerText=st.lcdLine2||'';
  document.getElementById('clientTbl').innerHTML=cl.length?cl.map((c,i)=>`<tr><td>${i+1}</td><td><b>${esc(c.name||('Device-'+(i+1)))}</b></td><td><code>${esc(c.mac)}</code></td><td><code>${esc(c.ip)}</code></td><td>${c.rssi} dBm</td><td>${c.connectedSec}s</td><td class="${st.naptActive?'ok':'bad'}">${st.naptActive?'NAPT Protected':'Locked Safe'}</td></tr>`).join(''):'<tr><td colspan="7" style="color:#94a3b8">No clients detected yet.</td></tr>';
  document.getElementById('scanTbl').innerHTML=sc.map((a,i)=>`<tr><td><b>${esc(a.ssid)}</b></td><td><code>${esc(a.bssid)}</code></td><td>${a.rssi} dBm</td><td>${a.channel}</td><td>${a.aiRisk}/100</td><td class="${a.classification==='SAFE_TRUSTED'?'ok':'bad'}">${esc(a.classification)}</td><td><button onclick="trustAp(${i})">${a.classification==='SAFE_TRUSTED'?'Set Password':'Trust'}</button></td></tr>`).join('');
  document.getElementById('ruleTbl').innerHTML=rl.map((r,i)=>`<tr><td><b>${esc(r.ssid)}</b></td><td><code>${esc(r.bssid)}</code></td><td>${esc(r.expectedEnc)}</td><td>${r.maxAiRisk}</td><td>${r.hasPassphrase?'Saved':'None'}</td><td><button class="danger" onclick="delRule(${i})">Del</button></td></tr>`).join('');
};
window.trustAp = i => {
  const a=window._sc&&window._sc[i]; if(!a)return;
  document.getElementById('rSsid').value=a.ssid;
  document.getElementById('rBssid').value=a.bssid;
  document.getElementById('rEnc').value=a.encryption==='OPEN'?'OPEN':'SECURED';
  document.getElementById('rPass').focus();
};
window.act = async a => {await fetch('/api/action?cmd='+encodeURIComponent(a),{method:'POST'});setTimeout(refresh,600);};
window.demoMode = async m => {await fetch('/api/demo?mode='+encodeURIComponent(m),{method:'POST'});setTimeout(refresh,1200);};
window.addRule = async () => {
  const p=new URLSearchParams({ssid:rSsid.value,bssid:rBssid.value,enc:rEnc.value,pass:rPass.value});
  await fetch('/api/rules?'+p.toString(),{method:'POST'});
  document.getElementById('rPass').value='';
  setTimeout(refresh,1200);
};
window.delRule = async i => {
  const r=window._rl&&window._rl[i]; if(!r)return;
  await fetch('/api/rules?ssid='+encodeURIComponent(r.ssid)+'&bssid='+encodeURIComponent(r.bssid),{method:'DELETE'});
  refresh();
};
refresh();setInterval(refresh,3500);
</script>
</body>
</html>
)rawliteral";

void setupPortalWebServer() {
    portalServer.on("/", HTTP_GET, []() {
        String html = FPSTR(GATEWAY_PORTAL_HTML);
        html.replace("__WIFI_QR__", FPSTR(WIFI_QR_SVG));
        html.replace("__JOIN_QR__", FPSTR(JOIN_QR_SVG));
        portalServer.send(200, "text/html", html);
    });
    portalServer.on("/join", HTTP_GET, []() {
        String html = FPSTR(JOIN_PAGE_HTML);
        html.replace("__WIFI_QR__", FPSTR(WIFI_QR_SVG));
        portalServer.send(200, "text/html", html);
    });
    portalServer.on("/api/client-name", HTTP_POST, []() {
        sendCorsHeaders();
        refreshConnectedClients();
        String name = portalServer.arg("name");
        String mac = normalizeMac(portalServer.arg("mac"));
        String remoteIp = portalServer.client().remoteIP().toString();
        if (mac.length() != 17) {
            for (int i = 0; i < connectedClientCount; i++) {
                if (connectedClients[i].ip == remoteIp) {
                    mac = connectedClients[i].mac;
                    break;
                }
            }
        }
        if (mac.length() != 17 || name.length() == 0) {
            portalServer.send(400, "application/json", "{\"error\":\"Name required (or connect directly to 192.168.4.1)\"}");
            return;
        }
        saveClientName(mac, name);
        emitGatewayStatus();
        portalServer.send(200, "application/json",
                "{\"status\":\"OK\",\"mac\":\"" + jsonEscape(mac) + "\",\"ip\":\"" + jsonEscape(remoteIp) + "\",\"name\":\"" + jsonEscape(lookupClientName(mac, 0)) + "\"}");
    });
    portalServer.on("/api/status", HTTP_GET, []() {
        sendCorsHeaders();
        portalServer.send(200, "application/json", buildStatusJson());
    });
    portalServer.on("/api/scan", HTTP_GET, []() {
        sendCorsHeaders();
        portalServer.send(200, "application/json", buildScanJson());
    });
    portalServer.on("/api/rules", HTTP_GET, []() {
        sendCorsHeaders();
        portalServer.send(200, "application/json", buildRulesJson());
    });
    portalServer.on("/api/clients", HTTP_GET, []() {
        sendCorsHeaders();
        portalServer.send(200, "application/json", buildClientsJson());
    });
    portalServer.on("/api/demo", HTTP_POST, []() {
        sendCorsHeaders();
        String mode = portalServer.arg("mode");
        if (mode == "stop") {
            demoThreatActive = false;
            lastAlertSignature = "";
        } else {
            demoThreatActive = true;
            lastAlertSignature = "";
        }
        scanRequestedNow = true;
        portalServer.send(200, "application/json", String("{\"demoThreatActive\":") + (demoThreatActive ? "true}" : "false}"));
    });
    portalServer.on("/api/rules", HTTP_POST, []() {
        sendCorsHeaders();
        String ssid = portalServer.arg("ssid");
        String bssid = portalServer.arg("bssid");
        String enc = portalServer.hasArg("enc") ? portalServer.arg("enc") : "SECURED";
        bool mesh = portalServer.hasArg("mesh") && portalServer.arg("mesh") == "true";
        int maxRisk = portalServer.hasArg("maxAiRisk") ? portalServer.arg("maxAiRisk").toInt() : 45;
        String pass = portalServer.arg("pass");
        bool ok = upsertRule(ssid, bssid, enc, mesh, maxRisk, pass, true);
        scanRequestedNow = true;
        connectRequestedNow = true;
        portalServer.send(ok ? 200 : 400, "application/json", ok ? "{\"status\":\"OK\"}" : "{\"error\":\"Invalid rule\"}");
    });
    portalServer.on("/api/rules", HTTP_DELETE, []() {
        sendCorsHeaders();
        bool ok = deleteRule(portalServer.arg("ssid"), portalServer.arg("bssid"));
        if (staConnected && !isBssidCurrentlyAuthorized(WiFi.SSID(), WiFi.BSSIDstr())) {
            cutUplink("Rule deleted from web portal");
        }
        portalServer.send(200, "application/json", ok ? "{\"status\":\"DELETED\"}" : "{\"status\":\"NOT_FOUND\"}");
    });
    portalServer.on("/api/action", HTTP_POST, []() {
        sendCorsHeaders();
        String cmd = portalServer.arg("cmd");
        if (cmd == "scan") {
            scanRequestedNow = true;
        } else if (cmd == "connect") {
            connectRequestedNow = true;
        } else if (cmd == "disconnect") {
            cutUplink("Web portal action");
        } else if (cmd == "lcd_reset") {
            reinitLcdHardware(true);
        } else if (cmd == "strict") {
            strictZeroTrust = !strictZeroTrust;
            saveRulesToNvs();
        }
        portalServer.send(200, "application/json", "{\"status\":\"OK\"}");
    });
    portalServer.onNotFound([]() {
        if (portalServer.method() == HTTP_OPTIONS) {
            sendCorsHeaders();
            portalServer.send(204);
        } else {
            portalServer.send(404, "text/plain", "Not found");
        }
    });
    portalServer.begin();
    Serial.println("[GW-HTTP] Embedded Gateway Portal listening on http://" + apIp.toString());
}

// ==================== SETUP & LOOP ====================
void setup() {
    Serial.begin(115200);
    delay(900);

    Serial.println("====================================================");
    Serial.println("  ROGUEEYE ESP32-S3 ZERO-TRUST WI-FI GATEWAY + AI");
    Serial.println("  SoftAP : " + String(GW_AP_SSID) + " (192.168.4.1)");
    Serial.println("====================================================");

    initLcd();
    writeLcdLines(0, "RogueEye GW", "Loading Rules...", true);

    loadRulesFromNvs();
    loadClientNamesFromNvs();
    Serial.println("[RULES] Loaded " + String(ruleCount) + " trusted rule(s) from NVS.");

    WiFi.persistent(false);
    WiFi.mode(WIFI_AP_STA);
    Network.onEvent(onNetworkEvent);

    WiFi.AP.begin();
    WiFi.AP.config(apIp, apIp, apMask, apLeaseStart, apDns);
    bool apStarted = WiFi.AP.create(GW_AP_SSID, GW_AP_PASS, activeApChannel, 0, MAX_CLIENTS);
    delay(250);

    softApBssid = normalizeMac(WiFi.softAPmacAddress());
    if (apStarted) {
        Serial.println("[ESP32-BOOT] Zero-Trust SoftAP ACTIVE!");
        Serial.println("[ESP32-BOOT] SoftAP SSID    : " + String(GW_AP_SSID));
        Serial.println("[ESP32-BOOT] SoftAP BSSID   : " + softApBssid);
        Serial.println("[ESP32-BOOT] SoftAP IP      : " + apIp.toString());
    } else {
        Serial.println("[ESP32-ERROR] Failed to start Zero-Trust SoftAP!");
    }

    setupPortalWebServer();
    performAirspaceScan();
    lastScanMs = millis();
    updateLcdDisplay(true);
}

void loop() {
    portalServer.handleClient();
    pollSerialCommands();

    unsigned long now = millis();
    unsigned long interval = (staConnected || staConnecting) ? SCAN_INTERVAL_UPLINK_MS : SCAN_INTERVAL_IDLE_MS;

    if (scanRequestedNow || (now - lastScanMs >= interval)) {
        scanRequestedNow = false;
        lastScanMs = now;
        performAirspaceScan();
    }

    if (connectRequestedNow) {
        connectRequestedNow = false;
        evaluateAndControlUplink();
    }

    if (now - lastClientRefreshMs >= 2000) {
        lastClientRefreshMs = now;
        refreshConnectedClients();
    }

    updateLcdDisplay(false);
    delay(20);
}
