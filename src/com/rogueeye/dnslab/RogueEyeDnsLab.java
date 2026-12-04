package com.rogueeye.dnslab;

import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.io.InputStreamReader;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.Socket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;

/**
 * Main controller and interactive CLI launcher for the isolated RogueEye DNS Lab.
 *
 * Defaults to a safe local-only loopback lab (127.0.0.1:5353 + 127.0.0.10:8088 + 127.0.0.20:8088)
 * requiring ZERO Windows system DNS modifications and ZERO Administrator privileges.
 * An explicit, opt-in, backed-up, auto-restoring system DNS override is also supported.
 */
public class RogueEyeDnsLab {

    private static final DateTimeFormatter TIME_FMT = DateTimeFormatter.ofPattern("HH:mm:ss");

    private final NetworkDiscoveryService discoveryService = new NetworkDiscoveryService();
    private final CopyOnWriteArrayList<DnsLabEventListener> eventListeners = new CopyOnWriteArrayList<>();
    private final CopyOnWriteArrayList<DnsLabEvent> eventHistory = new CopyOnWriteArrayList<>();

    private NetworkDiscoveryService.AdapterNetworkInfo selectedAdapter;
    private LabDnsServer dnsServer;
    private LabWebServer webServer;
    private volatile boolean labRunning = false;
    private volatile boolean systemDnsOverridden = false;

    public RogueEyeDnsLab() {
        addEventListener(evt -> {
            eventHistory.add(evt);
            if (eventHistory.size() > 500) {
                eventHistory.remove(0);
            }
        });
    }

    public void addEventListener(DnsLabEventListener listener) {
        if (listener != null) {
            eventListeners.add(listener);
        }
    }

    public List<DnsLabEvent> getEventHistory() {
        return new ArrayList<>(eventHistory);
    }

    public NetworkDiscoveryService getDiscoveryService() {
        return discoveryService;
    }

    public NetworkDiscoveryService.AdapterNetworkInfo getSelectedAdapter() {
        return selectedAdapter;
    }

    public LabDnsServer getDnsServer() {
        return dnsServer;
    }

    public LabWebServer getWebServer() {
        return webServer;
    }

    public boolean isLabRunning() {
        return labRunning;
    }

    public synchronized void startLab(
            NetworkDiscoveryService.AdapterNetworkInfo adapter,
            int dnsPort,
            int httpPort) throws IOException {
        if (labRunning) {
            return;
        }
        this.selectedAdapter = adapter;

        // Always save a clean backup snapshot of discovered settings before starting
        if (adapter != null) {
            discoveryService.saveBackup(adapter, false);
        }

        String upstream = discoveryService.resolveSafeUpstreamDns(adapter);
        dnsServer = new LabDnsServer("127.0.0.1", dnsPort, upstream);
        webServer = new LabWebServer(httpPort);

        DnsLabEventListener relay = this::emitEvent;
        dnsServer.addEventListener(relay);
        webServer.addEventListener(relay);

        webServer.start();
        dnsServer.start();
        labRunning = true;

        Map<String, Object> details = new LinkedHashMap<>();
        details.put("dnsBind", dnsServer.getBindAddress() + ":" + dnsServer.getPort());
        details.put("trustedWeb", LabDnsServer.TRUSTED_DEMO_IP + ":" + httpPort);
        details.put("redirectWeb", LabDnsServer.REDIRECT_DEMO_IP + ":" + httpPort);
        details.put("upstreamDns", upstream.isBlank() ? "(none)" : upstream);
        details.put("adapter", adapter == null ? "(none)" : adapter.windowsAlias());
        emitEvent(DnsLabEvent.of(DnsLabEvent.DnsLabEventType.LAB_STARTED,
                "RogueEye DNS Lab started (local-only loopback mode)", details));
    }

    public synchronized void stopLab() {
        if (dnsServer != null) {
            dnsServer.stop();
        }
        if (webServer != null) {
            webServer.stop();
        }
        if (systemDnsOverridden) {
            restoreConfiguration();
        }
        if (labRunning) {
            labRunning = false;
            emitEvent(DnsLabEvent.of(DnsLabEvent.DnsLabEventType.LAB_STOPPED,
                    "RogueEye DNS Lab stopped cleanly", Map.of()));
        }
    }

    public synchronized NetworkDiscoveryService.OperationResult restoreConfiguration() {
        NetworkDiscoveryService.OperationResult res = discoveryService.restoreFromBackup();
        if (res.success()) {
            systemDnsOverridden = false;
            emitEvent(DnsLabEvent.of(DnsLabEvent.DnsLabEventType.CONFIG_RESTORED,
                    res.message(), Map.of()));
        }
        return res;
    }

    public synchronized void setRedirectionMode(boolean redirect) throws IOException {
        if (dnsServer == null) {
            throw new IllegalStateException("Lab DNS server is not running.");
        }
        dnsServer.setActiveDemoIpv4(redirect ? LabDnsServer.REDIRECT_DEMO_IP : LabDnsServer.TRUSTED_DEMO_IP);
    }

    public synchronized NetworkDiscoveryService.OperationResult enableOptInSystemDnsOverride() throws IOException {
        if (selectedAdapter == null) {
            return new NetworkDiscoveryService.OperationResult(false, "No active network adapter selected.");
        }
        NetworkDiscoveryService.OperationResult res = discoveryService.applySystemDnsOverride(selectedAdapter);
        if (res.success()) {
            systemDnsOverridden = true;
        }
        return res;
    }

    private void emitEvent(DnsLabEvent event) {
        for (DnsLabEventListener l : eventListeners) {
            try {
                l.onEvent(event);
            } catch (Exception ignored) {
            }
        }
    }

    // =====================================================
    // INTERACTIVE CONSOLE LAUNCHER
    // =====================================================

    public static void main(String[] args) throws Exception {
        RogueEyeDnsLab lab = new RogueEyeDnsLab();

        // Safety net: ensure clean shutdown & DNS restoration on Ctrl+C / JVM exit
        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            if (lab.isLabRunning() || lab.systemDnsOverridden) {
                System.out.println("\n[SHUTDOWN HOOK] Stopping RogueEye DNS Lab & verifying DNS restoration...");
                lab.stopLab();
            }
        }, "RogueEye-DnsLab-Shutdown"));

        BufferedReader reader = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8));

        System.out.println("============================================================");
        System.out.println("  ROGUEEYE DNS LAB (Isolated Educational Simulation)");
        System.out.println("  Reserved Domain : " + LabDnsServer.RESERVED_LAB_DOMAIN);
        System.out.println("  Safety Mode     : Loopback-only (no public domain changes)");
        System.out.println("============================================================");

        // Check for leftover backup from an unexpected previous crash
        NetworkDiscoveryService.DnsBackupRecord prevBackup = lab.discoveryService.loadBackup();
        if (prevBackup != null && prevBackup.systemDnsModified()) {
            System.out.println("\n[RECOVERY NOTICE] Detected an unrestored system DNS backup from "
                    + prevBackup.savedAt() + " for adapter '" + prevBackup.windowsAlias() + "'.");
            System.out.println("Run Option 5 (RESTORE CONFIGURATION) or run as Administrator:");
            System.out.println("  " + lab.discoveryService.buildManualRecoveryCommand(prevBackup));
        }

        // Discover active adapters and let user confirm if multiple exist
        List<NetworkDiscoveryService.AdapterNetworkInfo> adapters = lab.discoveryService.discoverActiveAdapters();
        lab.selectedAdapter = selectAdapterInteractive(adapters, reader);

        boolean exit = false;
        while (!exit) {
            printMenu(lab);
            System.out.print("Select option [1-8, 0=Exit]: ");
            String choice = reader.readLine();
            if (choice == null) break;
            choice = choice.trim();

            switch (choice) {
                case "1" -> {
                    if (lab.isLabRunning()) {
                        System.out.println("Lab is already running on "
                                + lab.dnsServer.getBindAddress() + ":" + lab.dnsServer.getPort());
                    } else {
                        lab.startLab(lab.selectedAdapter, LabDnsServer.DEFAULT_PORT, LabWebServer.DEFAULT_HTTP_PORT);
                        System.out.println("\n[STARTED] RogueEye DNS Lab is running!");
                        System.out.println("  DNS Server (UDP+TCP) : 127.0.0.1:" + lab.dnsServer.getPort());
                        System.out.println("  Trusted Demo Page    : http://" + LabDnsServer.TRUSTED_DEMO_IP
                                + ":" + lab.webServer.getHttpPort() + "/");
                        System.out.println("  Simulated Redirect   : http://" + LabDnsServer.REDIRECT_DEMO_IP
                                + ":" + lab.webServer.getHttpPort() + "/");
                        System.out.println("  Active DNS Answer    : " + LabDnsServer.RESERVED_LAB_DOMAIN
                                + " -> " + lab.dnsServer.getActiveDemoIpv4());
                        System.out.println("  Upstream Forwarder   : "
                                + (lab.dnsServer.getUpstreamResolverIp().isBlank()
                                ? "(none — fails safely with SERVFAIL)"
                                : lab.dnsServer.getUpstreamResolverIp()));
                        System.out.println("  Test via PowerShell  : Resolve-DnsName -Name trusted.lab.test -Server 127.0.0.1");
                    }
                }
                case "2" -> {
                    lab.stopLab();
                    System.out.println("[STOPPED] DNS Lab servers stopped and configuration verified.");
                }
                case "3" -> {
                    adapters = lab.discoveryService.discoverActiveAdapters();
                    System.out.println("\n--- ACTIVE NETWORK DETAILS ---");
                    if (adapters.isEmpty()) {
                        System.out.println("No active non-loopback IPv4 adapters detected.");
                    } else {
                        for (int i = 0; i < adapters.size(); i++) {
                            boolean isSel = lab.selectedAdapter != null
                                    && adapters.get(i).windowsAlias().equals(lab.selectedAdapter.windowsAlias());
                            System.out.println("[" + (i + 1) + "] " + (isSel ? "(SELECTED)" : ""));
                            System.out.println(adapters.get(i).toMultilineSummary());
                        }
                        if (adapters.size() > 1 && !lab.isLabRunning()) {
                            System.out.print("Change selected adapter? Enter number (or Enter to keep current): ");
                            String pick = reader.readLine();
                            if (pick != null && !pick.isBlank()) {
                                try {
                                    int idx = Integer.parseInt(pick.trim()) - 1;
                                    if (idx >= 0 && idx < adapters.size()) {
                                        lab.selectedAdapter = adapters.get(idx);
                                        System.out.println("Selected: " + lab.selectedAdapter.windowsAlias());
                                    }
                                } catch (NumberFormatException ignored) {
                                }
                            }
                        }
                    }
                }
                case "4" -> printDnsQueryLog(lab);
                case "5" -> {
                    NetworkDiscoveryService.OperationResult res = lab.restoreConfiguration();
                    System.out.println((res.success() ? "[OK] " : "[NOTICE] ") + res.message());
                }
                case "6" -> {
                    if (!lab.isLabRunning()) {
                        System.out.println("Start the lab first (Option 1).");
                    } else {
                        boolean nextRedirect = !lab.dnsServer.isRedirectionModeActive();
                        lab.setRedirectionMode(nextRedirect);
                        System.out.println("[MODE UPDATED] " + LabDnsServer.RESERVED_LAB_DOMAIN + " -> "
                                + lab.dnsServer.getActiveDemoIpv4()
                                + (nextRedirect ? " (SIMULATED REDIRECTION)" : " (TRUSTED DEMO)"));
                    }
                }
                case "7" -> runLiveProbe(lab);
                case "8" -> {
                    System.out.println("\n[OPT-IN SYSTEM DNS OVERRIDE]");
                    System.out.println("Local-only mode (127.0.0.1:5353) does NOT require changing Windows DNS.");
                    System.out.println("Only opt in if you need port-53 OS-wide resolution of trusted.lab.test.");
                    System.out.println("Android hotspot settings are NEVER modified.");
                    System.out.print("Type YES to apply temporary Windows DNS override (requires Admin): ");
                    String confirm = reader.readLine();
                    if ("YES".equalsIgnoreCase(confirm == null ? "" : confirm.trim())) {
                        NetworkDiscoveryService.OperationResult res = lab.enableOptInSystemDnsOverride();
                        System.out.println((res.success() ? "[OK] " : "[BLOCKED] ") + res.message());
                    } else {
                        System.out.println("Cancelled. System DNS remains untouched.");
                    }
                }
                case "0" -> {
                    lab.stopLab();
                    exit = true;
                }
                default -> System.out.println("Invalid option.");
            }
        }
        System.out.println("Goodbye.");
    }

    private static NetworkDiscoveryService.AdapterNetworkInfo selectAdapterInteractive(
            List<NetworkDiscoveryService.AdapterNetworkInfo> adapters,
            BufferedReader reader) throws IOException {
        if (adapters.isEmpty()) {
            System.out.println("[WARN] No active non-loopback IPv4 adapter found. Running in offline loopback mode.");
            return null;
        }
        NetworkDiscoveryService.AdapterNetworkInfo primary = adapters.getFirst();
        System.out.println("\nAuto-detected primary network interface:");
        System.out.println(primary.toMultilineSummary());

        if (adapters.size() > 1) {
            System.out.println("\nAdditional active adapters detected (" + (adapters.size() - 1) + "):");
            for (int i = 1; i < adapters.size(); i++) {
                var a = adapters.get(i);
                System.out.printf("  [%d] %s — %s (%s/%d)%n",
                        i + 1, a.windowsAlias(), a.displayName(), a.ipv4Address(), a.subnetPrefixLength());
            }
            System.out.print("Press Enter to confirm [" + primary.windowsAlias()
                    + "], or enter adapter number [1-" + adapters.size() + "]: ");
            String line = reader.readLine();
            if (line != null && !line.isBlank()) {
                try {
                    int idx = Integer.parseInt(line.trim()) - 1;
                    if (idx >= 0 && idx < adapters.size()) {
                        return adapters.get(idx);
                    }
                } catch (NumberFormatException ignored) {
                }
            }
        }
        return primary;
    }

    private static void printMenu(RogueEyeDnsLab lab) {
        String status = lab.isLabRunning()
                ? "RUNNING (" + lab.dnsServer.getBindAddress() + ":" + lab.dnsServer.getPort()
                + " | " + LabDnsServer.RESERVED_LAB_DOMAIN + " -> " + lab.dnsServer.getActiveDemoIpv4() + ")"
                : "STOPPED";
        System.out.println("\n------------------------------------------------------------");
        System.out.println("Status : " + status);
        System.out.println("  1. START LAB");
        System.out.println("  2. STOP LAB");
        System.out.println("  3. SHOW NETWORK DETAILS");
        System.out.println("  4. SHOW DNS QUERY LOG");
        System.out.println("  5. RESTORE CONFIGURATION");
        System.out.println("  6. TOGGLE REDIRECTION MODE (Trusted <-> Simulated Redirect)");
        System.out.println("  7. RUN LIVE DEMO PROBE (DNS Query + Fetch Lab Web Page)");
        System.out.println("  8. OPTIONAL SYSTEM DNS OVERRIDE (Opt-in, Admin Only)");
        System.out.println("  0. EXIT");
        System.out.println("------------------------------------------------------------");
    }

    private static void printDnsQueryLog(RogueEyeDnsLab lab) {
        System.out.println("\n--- DNS QUERY LOG ---");
        if (lab.dnsServer == null || lab.dnsServer.getQueryLog().isEmpty()) {
            System.out.println("(No DNS queries logged yet.)");
            return;
        }
        System.out.printf("%-10s %-5s %-15s %-22s %-6s %-20s %s%n",
                "Time", "Proto", "Client", "Query Name", "Type", "Action", "Answer");
        for (LabDnsServer.DnsQueryLogEntry e : lab.dnsServer.getQueryLog()) {
            System.out.printf("%-10s %-5s %-15s %-22s %-6s %-20s %s%n",
                    e.timestamp().format(TIME_FMT),
                    e.protocol(), e.clientAddress(), e.queryName(), e.queryType(), e.action(), e.answer());
        }
    }

    private static void runLiveProbe(RogueEyeDnsLab lab) {
        if (!lab.isLabRunning()) {
            System.out.println("Start the lab first (Option 1).");
            return;
        }
        try {
            String ip = queryLocalDnsA("127.0.0.1", lab.dnsServer.getPort(), LabDnsServer.RESERVED_LAB_DOMAIN, false);
            System.out.println("[PROBE] UDP DNS " + LabDnsServer.RESERVED_LAB_DOMAIN + " -> " + ip);
            if (ip != null) {
                HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(3)).build();
                HttpRequest req = HttpRequest.newBuilder()
                        .uri(URI.create("http://" + ip + ":" + lab.webServer.getHttpPort() + "/"))
                        .header("X-Lab-Domain", LabDnsServer.RESERVED_LAB_DOMAIN)
                        .GET()
                        .build();
                HttpResponse<String> resp = http.send(req, HttpResponse.BodyHandlers.ofString());
                String title = extractTitle(resp.body());
                System.out.println("[PROBE] HTTP " + resp.statusCode() + " from " + ip + ":"
                        + lab.webServer.getHttpPort() + " | Page Title: " + title);
            }
        } catch (Exception e) {
            System.out.println("[PROBE ERROR] " + e.getMessage());
        }
    }

    // --- Minimal RFC 1035 test client helpers (used by probe & self-test) ---

    public static byte[] buildDnsAQuery(int txId, String domain) {
        ByteArrayOutputStream out = new ByteArrayOutputStream(64);
        out.write((txId >>> 8) & 0xFF);
        out.write(txId & 0xFF);
        out.write(0x01); // RD=1
        out.write(0x00);
        out.write(0x00); out.write(0x01); // QDCOUNT=1
        out.write(0x00); out.write(0x00); // ANCOUNT=0
        out.write(0x00); out.write(0x00); // NSCOUNT=0
        out.write(0x00); out.write(0x00); // ARCOUNT=0
        for (String label : domain.split("\\.")) {
            byte[] b = label.getBytes(StandardCharsets.US_ASCII);
            out.write(b.length & 0xFF);
            out.write(b, 0, b.length);
        }
        out.write(0x00); // root terminator
        out.write(0x00); out.write(0x01); // QTYPE=A
        out.write(0x00); out.write(0x01); // QCLASS=IN
        return out.toByteArray();
    }

    public static String queryLocalDnsA(String serverIp, int port, String domain, boolean tcp) throws IOException {
        byte[] query = buildDnsAQuery(0x1234, domain);
        byte[] resp;
        if (tcp) {
            try (Socket s = new Socket(serverIp, port)) {
                s.setSoTimeout(3000);
                DataOutputStream out = new DataOutputStream(s.getOutputStream());
                DataInputStream in = new DataInputStream(s.getInputStream());
                out.writeShort(query.length);
                out.write(query);
                out.flush();
                int len = in.readUnsignedShort();
                resp = new byte[len];
                in.readFully(resp);
            }
        } else {
            try (DatagramSocket s = new DatagramSocket()) {
                s.setSoTimeout(3000);
                s.send(new DatagramPacket(query, query.length, InetAddress.getByName(serverIp), port));
                byte[] buf = new byte[1024];
                DatagramPacket p = new DatagramPacket(buf, buf.length);
                s.receive(p);
                resp = new byte[p.getLength()];
                System.arraycopy(p.getData(), p.getOffset(), resp, 0, p.getLength());
            }
        }
        return extractFirstARecordIp(resp);
    }

    public static String extractFirstARecordIp(byte[] resp) {
        if (resp == null || resp.length < 12) return null;
        int anCount = ((resp[6] & 0xFF) << 8) | (resp[7] & 0xFF);
        if (anCount < 1) return null;
        int pos = 12;
        // Skip question
        while (pos < resp.length) {
            int len = resp[pos] & 0xFF;
            if (len == 0) { pos++; break; }
            pos += 1 + len;
        }
        pos += 4; // QTYPE + QCLASS
        // Read first answer
        if (pos >= resp.length) return null;
        if ((resp[pos] & 0xC0) == 0xC0) {
            pos += 2;
        } else {
            while (pos < resp.length) {
                int len = resp[pos] & 0xFF;
                if (len == 0) { pos++; break; }
                pos += 1 + len;
            }
        }
        if (pos + 10 > resp.length) return null;
        int type = ((resp[pos] & 0xFF) << 8) | (resp[pos + 1] & 0xFF);
        int rdlen = ((resp[pos + 8] & 0xFF) << 8) | (resp[pos + 9] & 0xFF);
        pos += 10;
        if (type == 1 && rdlen == 4 && pos + 4 <= resp.length) {
            return (resp[pos] & 0xFF) + "." + (resp[pos + 1] & 0xFF) + "."
                    + (resp[pos + 2] & 0xFF) + "." + (resp[pos + 3] & 0xFF);
        }
        return null;
    }

    public static String extractTitle(String html) {
        if (html == null) return "";
        int s = html.indexOf("<title>");
        int e = html.indexOf("</title>");
        return (s >= 0 && e > s) ? html.substring(s + 7, e).trim() : "";
    }
}
