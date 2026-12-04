import com.fazecast.jSerialComm.SerialPort;
import com.rogueeye.DatabaseConnection;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.net.Inet4Address;
import java.net.InetSocketAddress;
import java.net.InterfaceAddress;
import java.net.NetworkInterface;
import java.net.Socket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.Statement;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Enumeration;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.TimeUnit;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Read-only preflight diagnostic for the RogueEye Physical Evil Twin Demonstration.
 * Run via: java -cp "target\classes;%DEPS%" RogueEye-Demo-Preflight.java
 *
 * Strictly read-only: never modifies trusted_profiles.json, Wi-Fi profiles,
 * firewall rules, or network settings.
 */
class RogueEyeDemoPreflight {

    private static final Pattern IPV4_PATTERN =
            Pattern.compile("\\b((?:\\d{1,3}\\.){3}\\d{1,3})\\b");

    public static void main(String[] args) {
        System.out.println("============================================================");
        System.out.println("  ROGUEEYE PHYSICAL EVIL TWIN DEMO — PREFLIGHT CHECK");
        System.out.println("============================================================");

        List<String> warnings = new ArrayList<>();

        // 1. Active Wi-Fi interface (netsh wlan) + IPv4 / Gateway (NetworkInterface + netsh ipv4)
        System.out.println("\n[1/5] ACTIVE WI-FI & NETWORK DISCOVERY");
        WifiInfo wifi = queryWindowsWifi();
        NetIpInfo net = queryPrimaryIpv4(wifi.interfaceName);

        System.out.println("  Wi-Fi Adapter   : " + nonEmpty(wifi.interfaceName, "(not detected)")
                + (wifi.description.isBlank() ? "" : " — " + wifi.description));
        System.out.println("  Wi-Fi State     : " + (wifi.connected ? "CONNECTED" : "DISCONNECTED"));
        System.out.println("  Current SSID    : " + (wifi.connected ? wifi.ssid : "(none)"));
        System.out.println("  Associated BSSID: " + (wifi.connected ? wifi.bssid : "(none)"));
        if (wifi.connected) {
            System.out.println("  Band / Channel  : " + nonEmpty(wifi.band, "?") + " | Ch " + wifi.channel
                    + " | Signal: " + nonEmpty(wifi.signal, "?") + " | Auth: " + nonEmpty(wifi.auth, "?"));
        }
        System.out.println("  IPv4 Address    : " + nonEmpty(net.ipv4, "(none)")
                + (net.prefix > 0 ? "/" + net.prefix : ""));
        System.out.println("  Default Gateway : " + nonEmpty(net.gateway, "(none)"));
        System.out.println("  DNS Servers     : " + (net.dnsServers.isEmpty()
                ? "(none)" : String.join(", ", net.dnsServers)));

        if (!wifi.connected) {
            warnings.add("Laptop Wi-Fi is currently disconnected. Connect to your legitimate router (ROGUEEYE_LAB) before registering it as trusted.");
        }

        // 2. ESP32-S3 USB Serial COM Port detection
        System.out.println("\n[2/5] ESP32-S3 USB SERIAL PORT DETECTION");
        SerialPort[] ports = SerialPort.getCommPorts();
        String detectedEspPort = null;
        if (ports.length == 0) {
            System.out.println("  COM Ports Found : NONE");
            warnings.add("No USB Serial COM port detected. Connect ESP32-S3 N16R8 via USB data cable.");
        } else {
            for (SerialPort p : ports) {
                String desc = (p.getDescriptivePortName() + " " + p.getPortDescription()).toUpperCase(Locale.ROOT);
                boolean looksLikeEsp = desc.contains("CH343") || desc.contains("CH340")
                        || desc.contains("CP210") || desc.contains("ESP32")
                        || desc.contains("USB-ENHANCED-SERIAL") || desc.contains("USB SERIAL");
                if (looksLikeEsp && detectedEspPort == null) {
                    detectedEspPort = p.getSystemPortName();
                }
                System.out.println("  - " + p.getSystemPortName() + " : " + p.getDescriptivePortName()
                        + (looksLikeEsp ? "  [LIKELY ESP32-S3]" : ""));
            }
            if (detectedEspPort == null) {
                warnings.add("COM port(s) found, but none matched known ESP32 USB-Serial bridges (CH343/CH340/CP210/ESP32).");
            }
        }

        // 3. RogueEye Java HTTP Server status (port 8080)
        System.out.println("\n[3/5] ROGUEEYE JAVA HTTP SERVER (PORT 8080)");
        boolean port8080Open = isLocalPortOpen(8080);
        String serverStatus = probeLocalServerStatus();
        System.out.println("  TCP 127.0.0.1:8080 : " + (port8080Open ? "LISTENING" : "NOT RUNNING"));
        if (serverStatus != null) {
            System.out.println("  GET /status        : OK -> " + serverStatus);
        } else {
            System.out.println("  GET /status        : Not reachable (launch RogueEye via Launch-RogueEye.cmd)");
            warnings.add("RogueEye controller is not currently running on port 8080. Launch Launch-RogueEye.cmd when ready.");
        }

        // 4. MySQL Database availability (port 3306)
        System.out.println("\n[4/5] MYSQL DATABASE AVAILABILITY (PORT 3306)");
        boolean port3306Open = isLocalPortOpen(3306);
        System.out.println("  TCP 127.0.0.1:3306 : " + (port3306Open ? "LISTENING" : "NOT REACHABLE"));
        try (Connection conn = DatabaseConnection.getConnection();
             Statement st = conn.createStatement()) {
            long aps = queryCount(st, "access_points");
            long obs = queryCount(st, "observations");
            long evts = queryCount(st, "detection_events");
            System.out.println("  JDBC Connection    : OK (database: " + conn.getCatalog() + ")");
            System.out.printf("  Table Row Counts   : access_points=%d | observations=%d | detection_events=%d%n",
                    aps, obs, evts);
        } catch (Exception ex) {
            System.out.println("  JDBC Connection    : FAILED (" + ex.getMessage() + ")");
            warnings.add("MySQL connection failed. Start the MySQL service before launching RogueEye.");
        }

        // 5. Required local project files (read-only check)
        System.out.println("\n[5/5] REQUIRED DEMO FILES & CONFIG (READ-ONLY)");
        checkFile("Launch-RogueEye.cmd", warnings);
        checkFile("trusted_profiles.json", warnings);
        checkFile("demo\\termux_mock_portal.py", warnings);

        Path profiles = Path.of("trusted_profiles.json");
        if (Files.exists(profiles)) {
            try {
                String content = Files.readString(profiles, StandardCharsets.UTF_8);
                boolean hasLab = content.contains("ROGUEEYE_LAB");
                System.out.println("  ROGUEEYE_LAB in trusted_profiles.json : "
                        + (hasLab ? "YES (registered)" : "NOT YET (connect to router & click 'Trust current Wi-Fi')"));
            } catch (Exception ignored) {
            }
        }

        // Summary
        System.out.println("\n============================================================");
        if (warnings.isEmpty()) {
            System.out.println("  PREFLIGHT RESULT: ALL LOCAL CHECKS READY!");
        } else {
            System.out.println("  PREFLIGHT RESULT: " + warnings.size() + " ITEM(S) NEED ATTENTION:");
            for (int i = 0; i < warnings.size(); i++) {
                System.out.println("   " + (i + 1) + ". " + warnings.get(i));
            }
        }
        System.out.println("============================================================");
    }

    private static void checkFile(String relativePath, List<String> warnings) {
        boolean exists = Files.exists(Path.of(relativePath));
        System.out.println("  File " + relativePath + " : " + (exists ? "PRESENT" : "MISSING"));
        if (!exists) {
            warnings.add("Missing required file: " + relativePath);
        }
    }

    private static long queryCount(Statement st, String table) {
        try (ResultSet rs = st.executeQuery("SELECT COUNT(*) FROM `" + table + "`")) {
            return rs.next() ? rs.getLong(1) : -1;
        } catch (Exception e) {
            return -1;
        }
    }

    private static boolean isLocalPortOpen(int port) {
        try (Socket s = new Socket()) {
            s.connect(new InetSocketAddress("127.0.0.1", port), 800);
            return true;
        } catch (Exception e) {
            return false;
        }
    }

    private static String probeLocalServerStatus() {
        try {
            HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofMillis(1200)).build();
            HttpRequest req = HttpRequest.newBuilder()
                    .uri(URI.create("http://127.0.0.1:8080/status"))
                    .timeout(Duration.ofMillis(1500))
                    .GET().build();
            HttpResponse<String> resp = http.send(req, HttpResponse.BodyHandlers.ofString());
            return resp.statusCode() == 200 ? resp.body().trim() : null;
        } catch (Exception e) {
            return null;
        }
    }

    private static WifiInfo queryWindowsWifi() {
        List<String> lines = runCommand("netsh", "wlan", "show", "interfaces");
        String iface = "", desc = "", ssid = "", bssid = "", band = "", signal = "", auth = "";
        boolean connected = false;
        int channel = 0;

        for (String raw : lines) {
            String line = raw.trim();
            int colon = line.indexOf(':');
            if (colon < 0) continue;
            String k = line.substring(0, colon).trim();
            String v = line.substring(colon + 1).trim();
            switch (k) {
                case "Name" -> iface = v;
                case "Description" -> desc = v;
                case "State" -> connected = "connected".equalsIgnoreCase(v);
                case "SSID" -> ssid = v;
                case "AP BSSID", "BSSID" -> bssid = v.toUpperCase(Locale.ROOT).replace('-', ':');
                case "Band" -> band = v;
                case "Channel" -> {
                    try { channel = Integer.parseInt(v); } catch (NumberFormatException ignored) {}
                }
                case "Signal" -> signal = v;
                case "Authentication" -> auth = v;
                default -> {}
            }
        }
        return new WifiInfo(iface, desc, connected, ssid, bssid, band, channel, signal, auth);
    }

    private static NetIpInfo queryPrimaryIpv4(String preferredAlias) {
        String ip = "";
        int prefix = 0;
        try {
            Enumeration<NetworkInterface> ifaces = NetworkInterface.getNetworkInterfaces();
            if (ifaces != null) {
                for (NetworkInterface nif : Collections.list(ifaces)) {
                    if (!nif.isUp() || nif.isLoopback() || nif.isVirtual()) continue;
                    String display = nif.getDisplayName() == null ? "" : nif.getDisplayName().toLowerCase(Locale.ROOT);
                    if (display.contains("tailscale") || display.contains("vmware")
                            || display.contains("virtualbox") || display.contains("wsl")) {
                        continue;
                    }
                    for (InterfaceAddress ia : nif.getInterfaceAddresses()) {
                        if (ia.getAddress() instanceof Inet4Address v4) {
                            String addr = v4.getHostAddress();
                            if (!addr.startsWith("127.") && !addr.startsWith("169.254.")) {
                                ip = addr;
                                prefix = ia.getNetworkPrefixLength();
                                if (display.contains("wi-fi") || display.contains("wifi") || display.contains("wireless")) {
                                    break;
                                }
                            }
                        }
                    }
                    if (!ip.isEmpty() && (display.contains("wi-fi") || display.contains("wifi") || display.contains("wireless"))) {
                        break;
                    }
                }
            }
        } catch (Exception ignored) {
        }

        String gateway = "";
        List<String> dns = new ArrayList<>();
        String aliasArg = (preferredAlias != null && !preferredAlias.isBlank()) ? preferredAlias : "Wi-Fi";
        List<String> cfgLines = runCommand("netsh", "interface", "ipv4", "show", "config", "name=" + aliasArg);
        boolean readingDns = false;
        for (String raw : cfgLines) {
            String t = raw.trim();
            if (t.isEmpty()) { readingDns = false; continue; }
            if (readingDns && !t.contains(":")) {
                Matcher m = IPV4_PATTERN.matcher(t);
                if (m.find()) dns.add(m.group(1));
                continue;
            }
            readingDns = false;
            int colon = t.indexOf(':');
            if (colon < 0) continue;
            String k = t.substring(0, colon).trim().toLowerCase(Locale.ROOT);
            String v = t.substring(colon + 1).trim();
            if (k.equals("ip address") && ip.isEmpty()) {
                Matcher m = IPV4_PATTERN.matcher(v);
                if (m.find()) ip = m.group(1);
            } else if (k.equals("default gateway")) {
                Matcher m = IPV4_PATTERN.matcher(v);
                if (m.find()) gateway = m.group(1);
            } else if (k.contains("dns servers")) {
                readingDns = true;
                Matcher m = IPV4_PATTERN.matcher(v);
                if (m.find()) dns.add(m.group(1));
            }
        }
        return new NetIpInfo(ip, prefix, gateway, dns);
    }

    private static List<String> runCommand(String... cmd) {
        List<String> out = new ArrayList<>();
        try {
            ProcessBuilder pb = new ProcessBuilder(cmd);
            pb.redirectErrorStream(true);
            Process p = pb.start();
            try (BufferedReader br = new BufferedReader(
                    new InputStreamReader(p.getInputStream(), StandardCharsets.UTF_8))) {
                String line;
                while ((line = br.readLine()) != null) out.add(line);
            }
            p.waitFor(4, TimeUnit.SECONDS);
        } catch (Exception ignored) {
        }
        return out;
    }

    private static String nonEmpty(String s, String def) {
        return (s == null || s.isBlank()) ? def : s;
    }

    private record WifiInfo(
            String interfaceName, String description, boolean connected,
            String ssid, String bssid, String band, int channel, String signal, String auth
    ) {}

    private record NetIpInfo(String ipv4, int prefix, String gateway, List<String> dnsServers) {}
}
