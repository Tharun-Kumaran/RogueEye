import java.awt.Toolkit;
import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.net.InetAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.LocalTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * RogueEye Endpoint Guard Agent (Standalone Pure Java — Zero External Dependencies).
 *
 * Run on ANY Windows laptop in 1 command:
 *   java RogueEyeClientAgent.java http://<CONTROLLER_IP>:8080
 *
 * Automatically syncs Trusted Network rules from your main RogueEye Controller,
 * caches them locally for offline protection, monitors this laptop's Windows Wi-Fi BSSID,
 * and immediately disconnects Wi-Fi + locks auto-roam if an Evil Twin is detected.
 */
public class RogueEyeClientAgent {

    private static final DateTimeFormatter TIME_FMT = DateTimeFormatter.ofPattern("HH:mm:ss");
    private static final Path CACHE_FILE = Path.of("rogueeye_cached_policy.json");

    private static final HttpClient HTTP = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(3))
            .build();

    private static volatile long syncedPolicyVersion = 0;
    private static volatile boolean activeGuardEnabled = true;
    private static volatile List<PolicyRule> rules = new ArrayList<>();

    private static volatile long lastDisconnectMs = 0;
    private static volatile String lastAction = "Synced with RogueEye Controller";
    private static volatile boolean pendingPreventionReport = false;
    private static volatile String pendingRogueSsid = "";
    private static volatile String pendingRogueBssid = "";
    private static volatile int pendingRogueChannel = 0;
    private static volatile int pendingRogueRssi = 0;

    public static void main(String[] args) throws Exception {
        String controllerUrl = args.length > 0 ? args[0].trim() : "http://10.117.120.184:8080";
        if (controllerUrl.endsWith("/")) {
            controllerUrl = controllerUrl.substring(0, controllerUrl.length() - 1);
        }

        String hostName = detectHostName();
        String osName = System.getProperty("os.name", "Windows");

        System.out.println("===================================================");
        System.out.println("  ROGUEEYE ENDPOINT GUARD AGENT (Pure Java)");
        System.out.println("===================================================");
        System.out.println("Device Name : " + hostName);
        System.out.println("Controller  : " + controllerUrl);
        System.out.println("Press Ctrl+C to stop.");
        System.out.println("---------------------------------------------------");

        loadCachedPolicy();

        int loopCount = 0;
        while (true) {
            try {
                if (loopCount % 2 == 0) {
                    syncPolicyFromController(controllerUrl);
                }

                WifiState wifi = queryWindowsWifi();
                String verdict = evaluateAndEnforce(wifi);
                sendHeartbeat(controllerUrl, hostName, osName, wifi, verdict);

                if (loopCount % 4 == 0) {
                    System.out.printf("[%s] Wi-Fi: %-16s | BSSID: %-17s | Verdict: %s | Policy v%d (%d rules)%n",
                            LocalTime.now().format(TIME_FMT),
                            wifi.connected ? wifi.ssid : "DISCONNECTED",
                            wifi.connected ? wifi.bssid : "—",
                            verdict,
                            syncedPolicyVersion,
                            rules.size());
                }
            } catch (Exception e) {
                System.out.println("[" + LocalTime.now().format(TIME_FMT) + "] Loop notice: " + e.getMessage());
            }

            loopCount++;
            Thread.sleep(1500);
        }
    }

    private static void syncPolicyFromController(String controllerUrl) {
        try {
            HttpRequest req = HttpRequest.newBuilder()
                    .uri(URI.create(controllerUrl + "/api/policy"))
                    .timeout(Duration.ofSeconds(3))
                    .GET()
                    .build();

            HttpResponse<String> resp = HTTP.send(req, HttpResponse.BodyHandlers.ofString());
            if (resp.statusCode() == 200 && resp.body() != null && !resp.body().isBlank()) {
                parseAndApplyPolicyJson(resp.body(), true);
            }
        } catch (Exception ignored) {
            // Continue enforcing locally cached rules if controller is temporarily unreachable
        }
    }

    private static void loadCachedPolicy() {
        try {
            if (Files.exists(CACHE_FILE)) {
                String json = Files.readString(CACHE_FILE, StandardCharsets.UTF_8);
                parseAndApplyPolicyJson(json, false);
                System.out.println("[CACHE] Loaded " + rules.size() + " cached policy rule(s) (v" + syncedPolicyVersion + ").");
            }
        } catch (Exception ignored) {
        }
    }

    private static void parseAndApplyPolicyJson(String json, boolean saveCache) {
        long ver = extractLong(json, "\"policyVersion\"\\s*:\\s*(\\d+)", syncedPolicyVersion);
        boolean guard = extractBoolean(json, "\"activeGuardEnabled\"\\s*:\\s*(true|false)", activeGuardEnabled);

        List<PolicyRule> parsedRules = new ArrayList<>();
        int arrStart = json.indexOf("\"trustedProfiles\"");
        if (arrStart >= 0) {
            int openBracket = json.indexOf('[', arrStart);
            if (openBracket >= 0) {
                int i = openBracket + 1;
                while (i < json.length()) {
                    int objStart = json.indexOf('{', i);
                    if (objStart < 0) break;
                    int objEnd = findMatchingBrace(json, objStart);
                    if (objEnd < 0) break;

                    String obj = json.substring(objStart, objEnd + 1);
                    String ssid = extractString(obj, "\"ssid\"\\s*:\\s*\"((?:\\\\.|[^\"])*)\"");
                    String bssid = normalizeBssid(extractString(obj, "\"bssid\"\\s*:\\s*\"((?:\\\\.|[^\"])*)\""));
                    String enc = extractString(obj, "\"expectedEncryption\"\\s*:\\s*\"((?:\\\\.|[^\"])*)\"");
                    boolean mesh = extractBoolean(obj, "\"allowMeshSiblings\"\\s*:\\s*(true|false)", false);
                    Set<String> ouis = extractStringArray(obj, "trustedOuis");

                    if (!ssid.isBlank() && !bssid.isBlank()) {
                        parsedRules.add(new PolicyRule(ssid, bssid, enc.isBlank() ? "ANY" : enc, mesh, ouis));
                    }
                    i = objEnd + 1;
                }
            }
        }

        if (ver != syncedPolicyVersion || parsedRules.size() != rules.size()) {
            System.out.println("[" + LocalTime.now().format(TIME_FMT)
                    + "] [POLICY SYNC] Updated to v" + ver
                    + " | Guard=" + (guard ? "ON" : "OFF")
                    + " | Trusted rules=" + parsedRules.size());
        }

        syncedPolicyVersion = ver;
        activeGuardEnabled = guard;
        rules = parsedRules;

        if (saveCache) {
            try {
                Files.writeString(CACHE_FILE, json, StandardCharsets.UTF_8);
            } catch (Exception ignored) {
            }
        }
    }

    private static String evaluateAndEnforce(WifiState wifi) {
        if (!wifi.connected) {
            return pendingPreventionReport ? "THREAT_PREVENTED" : "DISCONNECTED";
        }

        List<PolicyRule> ssidRules = new ArrayList<>();
        for (PolicyRule r : rules) {
            if (r.ssid.equals(wifi.ssid)) {
                ssidRules.add(r);
            }
        }

        if (ssidRules.isEmpty()) {
            return "UNPROTECTED_NORMAL";
        }

        if (isAuthorized(ssidRules, wifi.bssid, wifi.authentication)) {
            return "VERIFIED_SAFE";
        }

        // EVIL TWIN DETECTED ON THIS CLIENT LAPTOP!
        if (!activeGuardEnabled) {
            lastAction = "Untrusted BSSID " + wifi.bssid + " on " + wifi.ssid + " (Guard paused by controller)";
            return "ROGUE_DETECTED";
        }

        long now = System.currentTimeMillis();
        if ((now - lastDisconnectMs) >= 10_000L) {
            lastDisconnectMs = now;
            runCommand("netsh", "wlan", "disconnect", "interface=" + wifi.interfaceName);
            runCommand("netsh", "wlan", "set", "profileparameter",
                    "name=" + wifi.ssid, "connectionmode=manual");
            try {
                Toolkit.getDefaultToolkit().beep();
            } catch (Exception ignored) {
            }

            lastAction = "AUTO-DISCONNECTED from Evil Twin '" + wifi.ssid + "' [Rogue BSSID " + wifi.bssid + "]";
            pendingPreventionReport = true;
            pendingRogueSsid = wifi.ssid;
            pendingRogueBssid = wifi.bssid;
            pendingRogueChannel = wifi.channel;
            pendingRogueRssi = wifi.rssiDbm;

            System.out.println("\n!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!");
            System.out.println("  [ROGUEEYE] EVIL TWIN BLOCKED LIVE!");
            System.out.println("  " + lastAction);
            System.out.println("  Windows Wi-Fi disconnected & profile locked manual.");
            System.out.println("!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!\n");
        }
        return "THREAT_PREVENTED";
    }

    private static boolean isAuthorized(List<PolicyRule> ssidRules, String candidateBssid, String auth) {
        String bssid = normalizeBssid(candidateBssid);
        for (PolicyRule r : ssidRules) {
            boolean encConflict = isEncryptionMismatched(r.expectedEncryption, auth);
            if (r.bssid.equalsIgnoreCase(bssid)) {
                return !encConflict;
            }
            if (isSameDeviceDualBand(r.bssid, bssid) && !encConflict) {
                return true;
            }
            if (r.allowMeshSiblings && !encConflict && !isLocallyAdministeredMac(bssid)) {
                String oui = extractOui(bssid);
                if (!oui.isEmpty() && r.trustedOuis.contains(oui)) {
                    return true;
                }
            }
        }
        return false;
    }

    private static void sendHeartbeat(
            String controllerUrl,
            String hostName,
            String osName,
            WifiState wifi,
            String verdict) {
        try {
            boolean reportPrevention = pendingPreventionReport;
            String ssid = reportPrevention ? pendingRogueSsid : wifi.ssid;
            String bssid = reportPrevention ? pendingRogueBssid : wifi.bssid;
            int ch = reportPrevention ? pendingRogueChannel : wifi.channel;
            int rssi = reportPrevention ? pendingRogueRssi : wifi.rssiDbm;

            String json = "{"
                    + "\"deviceId\":\"" + escapeJson(hostName) + "\","
                    + "\"deviceName\":\"" + escapeJson(hostName) + "\","
                    + "\"osName\":\"" + escapeJson(osName) + "\","
                    + "\"connected\":" + wifi.connected + ","
                    + "\"ssid\":\"" + escapeJson(ssid) + "\","
                    + "\"bssid\":\"" + escapeJson(bssid) + "\","
                    + "\"channel\":" + ch + ","
                    + "\"rssiDbm\":" + rssi + ","
                    + "\"verdict\":\"" + escapeJson(verdict) + "\","
                    + "\"lastAction\":\"" + escapeJson(lastAction) + "\","
                    + "\"policyVersion\":" + syncedPolicyVersion + ","
                    + "\"newPreventionEvent\":" + reportPrevention
                    + "}";

            HttpRequest req = HttpRequest.newBuilder()
                    .uri(URI.create(controllerUrl + "/api/agent/heartbeat"))
                    .timeout(Duration.ofSeconds(3))
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString(json, StandardCharsets.UTF_8))
                    .build();

            HttpResponse<String> resp = HTTP.send(req, HttpResponse.BodyHandlers.ofString());
            if (resp.statusCode() == 200) {
                if (reportPrevention) {
                    pendingPreventionReport = false;
                }
                String body = resp.body() == null ? "" : resp.body();
                String remoteCmd = extractString(body, "\"command\"\\s*:\\s*\"((?:\\\\.|[^\"])*)\"");
                if ("DISCONNECT_WIFI".equalsIgnoreCase(remoteCmd)) {
                    runCommand("netsh", "wlan", "disconnect", "interface=" + wifi.interfaceName);
                    if (wifi.ssid != null && !wifi.ssid.isBlank()) {
                        runCommand("netsh", "wlan", "set", "profileparameter",
                                "name=" + wifi.ssid, "connectionmode=manual");
                    }
                    try {
                        Toolkit.getDefaultToolkit().beep();
                    } catch (Exception ignored) {
                    }
                    lastAction = "Remotely disconnected from '" + wifi.ssid + "' by RogueEye Controller";
                    System.out.println("\n!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!");
                    System.out.println("  [ROGUEEYE] REMOTE DISCONNECT COMMAND EXECUTED!");
                    System.out.println("  " + lastAction);
                    System.out.println("!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!\n");
                }
            }
        } catch (Exception ignored) {
            // Will retry automatically on reconnect
        }
    }

    private static WifiState queryWindowsWifi() {
        List<String> lines = runCommand("netsh", "wlan", "show", "interfaces");
        String iface = "Wi-Fi";
        boolean connected = false;
        String ssid = "";
        String bssid = "";
        int channel = 0;
        int signalPct = 0;
        Integer explicitRssi = null;
        String auth = "";

        for (String raw : lines) {
            String line = raw.trim();
            int colon = line.indexOf(':');
            if (colon < 0) continue;
            String key = line.substring(0, colon).trim();
            String val = line.substring(colon + 1).trim();

            switch (key) {
                case "Name" -> iface = val;
                case "State" -> connected = "connected".equalsIgnoreCase(val);
                case "SSID" -> ssid = val;
                case "AP BSSID", "BSSID" -> bssid = normalizeBssid(val);
                case "Channel" -> channel = parseIntSafe(val, 0);
                case "Signal" -> signalPct = parseIntSafe(val.replace("%", "").trim(), 0);
                case "Rssi", "RSSI" -> explicitRssi = parseIntSafe(val, -60);
                case "Authentication" -> auth = val;
                default -> {}
            }
        }
        int rssi = explicitRssi != null ? explicitRssi : ((signalPct / 2) - 100);
        return new WifiState(iface, connected, ssid, bssid, channel, rssi, auth);
    }

    private static List<String> runCommand(String... cmd) {
        List<String> out = new ArrayList<>();
        try {
            ProcessBuilder pb = new ProcessBuilder(cmd);
            pb.redirectErrorStream(true);
            Process p = pb.start();
            try (BufferedReader br = new BufferedReader(
                    new InputStreamReader(p.getInputStream(), StandardCharsets.UTF_8))) {
                String l;
                while ((l = br.readLine()) != null) out.add(l);
            }
            p.waitFor(4, java.util.concurrent.TimeUnit.SECONDS);
        } catch (Exception ignored) {
        }
        return out;
    }

    private static boolean isEncryptionMismatched(String expected, String observed) {
        if (expected == null || expected.isBlank() || "ANY".equalsIgnoreCase(expected)
                || observed == null || observed.isBlank()) {
            return false;
        }
        boolean expectsOpen = "OPEN".equalsIgnoreCase(expected);
        boolean observedOpen = observed.toUpperCase(Locale.ROOT).contains("OPEN");
        return expectsOpen != observedOpen;
    }

    private static boolean isLocallyAdministeredMac(String bssid) {
        String clean = normalizeBssid(bssid);
        int colon = clean.indexOf(':');
        String first = colon > 0 ? clean.substring(0, colon) : clean;
        if (first.length() != 2) return false;
        try {
            return (Integer.parseInt(first, 16) & 0x02) != 0;
        } catch (NumberFormatException e) {
            return false;
        }
    }

    private static boolean isSameDeviceDualBand(String a, String b) {
        String[] pa = normalizeBssid(a).split(":");
        String[] pb = normalizeBssid(b).split(":");
        if (pa.length != 6 || pb.length != 6) return false;
        for (int i = 0; i < 5; i++) {
            if (!pa[i].equalsIgnoreCase(pb[i])) return false;
        }
        return true;
    }

    private static String extractOui(String bssid) {
        String[] p = normalizeBssid(bssid).split(":");
        return p.length >= 3 ? p[0] + ":" + p[1] + ":" + p[2] : "";
    }

    private static String normalizeBssid(String bssid) {
        return bssid == null ? "" : bssid.trim().toUpperCase(Locale.ROOT).replace('-', ':');
    }

    private static String detectHostName() {
        try {
            return InetAddress.getLocalHost().getHostName();
        } catch (Exception e) {
            return System.getenv().getOrDefault("COMPUTERNAME", "Windows-Client");
        }
    }

    private static int parseIntSafe(String s, int def) {
        try {
            return Integer.parseInt(s);
        } catch (Exception e) {
            return def;
        }
    }

    private static int findMatchingBrace(String s, int start) {
        int depth = 0;
        boolean inQuotes = false;
        for (int i = start; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '"' && (i == 0 || s.charAt(i - 1) != '\\')) inQuotes = !inQuotes;
            if (!inQuotes) {
                if (c == '{') depth++;
                else if (c == '}') {
                    depth--;
                    if (depth == 0) return i;
                }
            }
        }
        return -1;
    }

    private static String extractString(String json, String regex) {
        Matcher m = Pattern.compile(regex).matcher(json);
        return m.find() ? m.group(1).replace("\\\"", "\"").replace("\\\\", "\\") : "";
    }

    private static long extractLong(String json, String regex, long def) {
        Matcher m = Pattern.compile(regex).matcher(json);
        return m.find() ? Long.parseLong(m.group(1)) : def;
    }

    private static boolean extractBoolean(String json, String regex, boolean def) {
        Matcher m = Pattern.compile(regex).matcher(json);
        return m.find() ? Boolean.parseBoolean(m.group(1)) : def;
    }

    private static Set<String> extractStringArray(String json, String key) {
        Set<String> set = new LinkedHashSet<>();
        int idx = json.indexOf("\"" + key + "\"");
        if (idx < 0) return set;
        int open = json.indexOf('[', idx);
        int close = json.indexOf(']', open);
        if (open < 0 || close < 0) return set;
        Matcher m = Pattern.compile("\"([^\"]+)\"").matcher(json.substring(open, close));
        while (m.find()) set.add(m.group(1).trim().toUpperCase(Locale.ROOT));
        return set;
    }

    private static String escapeJson(String s) {
        if (s == null) return "";
        return s.replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", " ").replace("\r", " ");
    }

    private record PolicyRule(
            String ssid,
            String bssid,
            String expectedEncryption,
            boolean allowMeshSiblings,
            Set<String> trustedOuis
    ) {}

    private record WifiState(
            String interfaceName,
            boolean connected,
            String ssid,
            String bssid,
            int channel,
            int rssiDbm,
            String authentication
    ) {}
}
