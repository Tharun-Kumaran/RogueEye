package com.rogueeye;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.SQLException;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.Executors;

public class RogueEyeServer {

    public static final int PORT = 8080;

    private static final ObjectMapper mapper = new ObjectMapper();

    private final ObservationCoordinator coordinator;
    private final EndpointFleetManager fleetManager;
    private final AiThreatEngine aiThreatEngine = new AiThreatEngine();
    private volatile WifiProtectionService protectionService;
    private volatile Esp32SerialService serialService;
    private volatile DemoPortalEvent latestPortalEvent;
    private HttpServer httpServer;

    public void setSerialService(Esp32SerialService serialService) {
        this.serialService = serialService;
    }

    public AiThreatEngine getAiThreatEngine() {
        return aiThreatEngine;
    }

    public record DemoPortalEvent(
            String source,
            String dummyUser,
            String clientIp,
            String timestamp,
            String message
    ) {}

    public DemoPortalEvent getLatestPortalEvent() {
        return latestPortalEvent;
    }

    public RogueEyeServer(ObservationCoordinator coordinator) {
        this(coordinator, new EndpointFleetManager(), null);
    }

    public RogueEyeServer(
            ObservationCoordinator coordinator,
            EndpointFleetManager fleetManager,
            WifiProtectionService protectionService) {
        this.coordinator = coordinator;
        this.fleetManager = fleetManager;
        this.protectionService = protectionService;
    }

    public EndpointFleetManager getFleetManager() {
        return fleetManager;
    }

    public synchronized void start() throws IOException {
        if (httpServer != null) {
            return;
        }

        DetectionEngine detectionEngine = coordinator.getDetectionEngine();
        APHistory apHistory = coordinator.getApHistory();
        DatabaseStorage databaseStorage = coordinator.getDatabaseStorage();

        coordinator.addListener(obs -> aiThreatEngine.recordTelemetry(obs.accessPoint()));

        HttpServer server = HttpServer.create(
                new InetSocketAddress("0.0.0.0", PORT), 0);

        // STATUS ENDPOINT
        server.createContext("/status", exchange -> {
            if (handleCorsPreflight(exchange)) return;
            if (!exchange.getRequestMethod().equalsIgnoreCase("GET")) {
                sendResponse(exchange, 405, "GET required");
                return;
            }
            sendResponse(exchange, 200, "RogueEye Java Server is running!");
        });

        // ESP32 SCAN ENDPOINT
        server.createContext("/scan", exchange -> {
            if (handleCorsPreflight(exchange)) return;
            if (!exchange.getRequestMethod().equalsIgnoreCase("POST")) {
                sendResponse(exchange, 405, "POST required");
                return;
            }

            try {
                byte[] requestData = exchange.getRequestBody().readNBytes(8193);
                if (requestData.length > 8192) {
                    sendResponse(exchange, 413, "Request too large");
                    return;
                }

                AccessPoint ap = mapper.readValue(requestData, AccessPoint.class);

                if (ap.getSsid() == null || ap.getSsid().isBlank()
                        || ap.getBssid() == null || ap.getBssid().isBlank()
                        || ap.getSource() == null || ap.getSource().isBlank()) {
                    sendResponse(exchange, 400, "SSID, BSSID and source are required");
                    return;
                }

                try {
                    ObservationCoordinator.ProcessedObservation processed =
                            coordinator.processObservation(ap, "HTTP");
                    sendResponse(exchange, 200, processed.detectionResult());
                } catch (SQLException e) {
                    e.printStackTrace();
                    sendResponse(exchange, 500, "Database storage failed");
                }
            } catch (Exception e) {
                e.printStackTrace();
                sendResponse(exchange, 400, "Invalid Wi-Fi observation");
            }
        });

        // RAM HISTORY ENDPOINT
        server.createContext("/history", exchange -> {
            if (!exchange.getRequestMethod().equalsIgnoreCase("GET")) {
                sendResponse(exchange, 405, "GET required");
                return;
            }
            try {
                List<APHistory.AccessPointRecord> history = apHistory.getLatestAccessPoints();
                sendJson(exchange, 200, history);
            } catch (Exception e) {
                e.printStackTrace();
                sendResponse(exchange, 500, "Could not retrieve history");
            }
        });

        // API: STATISTICS
        server.createContext("/api/stats", exchange -> {
            if (handleCorsPreflight(exchange)) return;
            if (!exchange.getRequestMethod().equalsIgnoreCase("GET")) {
                sendResponse(exchange, 405, "GET required");
                return;
            }
            try {
                Map<String, Object> stats = databaseStorage.getDashboardStats();
                stats.put("storageMode", databaseStorage.getStorageMode());
                Esp32SerialService serial = this.serialService;
                stats.put("esp32Connected", serial != null && serial.isConnected());
                stats.put("gatewayNaptActive", serial != null && Boolean.TRUE.equals(serial.getGatewayStatus().get("naptActive")));
                sendJson(exchange, 200, stats);
            } catch (SQLException e) {
                e.printStackTrace();
                sendResponse(exchange, 500, "Could not retrieve dashboard statistics");
            }
        });

        // API: RECENT OBSERVATIONS
        server.createContext("/api/observations", exchange -> {
            if (handleCorsPreflight(exchange)) return;
            if (!exchange.getRequestMethod().equalsIgnoreCase("GET")) {
                sendResponse(exchange, 405, "GET required");
                return;
            }
            try {
                int limit = getLimit(exchange, 50);
                List<Map<String, Object>> observations = databaseStorage.getRecentObservations(limit);
                List<DetectionEngine.TrustedProfile> rules = detectionEngine.getTrustedProfiles();
                List<APHistory.AccessPointRecord> liveAir = coordinator.getLiveAirspaceRecords();
                for (Map<String, Object> obs : observations) {
                    AccessPoint ap = new AccessPoint();
                    ap.setSsid(String.valueOf(obs.getOrDefault("ssid", "")));
                    ap.setBssid(String.valueOf(obs.getOrDefault("bssid", "")));
                    ap.setRssi(((Number) obs.getOrDefault("rssi", -70)).intValue());
                    ap.setChannel(((Number) obs.getOrDefault("channel", 1)).intValue());
                    ap.setEncryption(String.valueOf(obs.getOrDefault("encryption", "SECURED")));
                    ap.setSource(String.valueOf(obs.getOrDefault("source", "REAL")));
                    AiThreatEngine.AiAssessment ai = aiThreatEngine.assess(ap, rules, liveAir);
                    obs.put("aiRiskScore", ai.riskScore());
                    obs.put("aiVerdict", ai.verdict());
                    obs.put("aiReason", ai.topReason());
                }
                sendJson(exchange, 200, observations);
            } catch (SQLException e) {
                e.printStackTrace();
                sendResponse(exchange, 500, "Could not retrieve observations");
            } catch (IllegalArgumentException e) {
                sendResponse(exchange, 400, "Invalid limit parameter");
            }
        });

        // API: DETECTION EVENTS
        server.createContext("/api/events", exchange -> {
            if (handleCorsPreflight(exchange)) return;
            if (!exchange.getRequestMethod().equalsIgnoreCase("GET")) {
                sendResponse(exchange, 405, "GET required");
                return;
            }
            try {
                int limit = getLimit(exchange, 50);
                List<Map<String, Object>> events = databaseStorage.getDetectionEvents(limit);
                sendJson(exchange, 200, events);
            } catch (SQLException e) {
                e.printStackTrace();
                sendResponse(exchange, 500, "Could not retrieve detection events");
            } catch (IllegalArgumentException e) {
                sendResponse(exchange, 400, "Invalid limit parameter");
            }
        });

        // API: TRUSTED RULE BOOK (GET / POST / DELETE)
        server.createContext("/api/trusted", exchange -> {
            if (handleCorsPreflight(exchange)) return;
            String method = exchange.getRequestMethod().toUpperCase(Locale.ROOT);
            if ("GET".equals(method)) {
                sendJson(exchange, 200, detectionEngine.getPublicProfilesAsMaps());
                return;
            }
            if ("POST".equals(method)) {
                try {
                    byte[] body = exchange.getRequestBody().readNBytes(8193);
                    @SuppressWarnings("unchecked")
                    Map<String, Object> req = mapper.readValue(body, Map.class);
                    String ssid = String.valueOf(req.getOrDefault("ssid", "")).trim();
                    String bssid = String.valueOf(req.getOrDefault("bssid", "")).trim();
                    String enc = String.valueOf(req.getOrDefault("expectedEncryption", "SECURED")).trim();
                    boolean allowMesh = Boolean.parseBoolean(String.valueOf(req.getOrDefault("allowMeshSiblings", false)));
                    String passphrase = String.valueOf(req.getOrDefault("passphrase", ""));
                    boolean autoConnect = !req.containsKey("autoConnect") || Boolean.parseBoolean(String.valueOf(req.get("autoConnect")));
                    int maxAiRisk = req.containsKey("maxAiRisk") ? ((Number) req.get("maxAiRisk")).intValue() : 45;
                    boolean enabled = !req.containsKey("enabled") || Boolean.parseBoolean(String.valueOf(req.get("enabled")));

                    detectionEngine.upsertGatewayRule(ssid, bssid, enc, allowMesh, passphrase, autoConnect, maxAiRisk, enabled);
                    fleetManager.incrementPolicyVersion();

                    int synced = 0;
                    Esp32SerialService serial = this.serialService;
                    if (serial != null && serial.isConnected()) {
                        synced = serial.syncRulesToEsp32(detectionEngine.getTrustedProfiles());
                    }
                    sendJson(exchange, 200, Map.of(
                            "status", "SAVED",
                            "syncedToEsp32", synced > 0,
                            "rules", detectionEngine.getPublicProfilesAsMaps()
                    ));
                } catch (Exception e) {
                    sendJson(exchange, 400, Map.of("error", e.getMessage() == null ? "Invalid rule payload" : e.getMessage()));
                }
                return;
            }
            if ("DELETE".equals(method)) {
                try {
                    Map<String, String> params = parseQueryParams(exchange.getRequestURI().getRawQuery());
                    String ssid = params.getOrDefault("ssid", "");
                    String bssid = params.getOrDefault("bssid", "");
                    if (ssid.isBlank()) {
                        byte[] body = exchange.getRequestBody().readNBytes(4096);
                        if (body.length > 0) {
                            @SuppressWarnings("unchecked")
                            Map<String, Object> req = mapper.readValue(body, Map.class);
                            ssid = String.valueOf(req.getOrDefault("ssid", "")).trim();
                            bssid = String.valueOf(req.getOrDefault("bssid", "")).trim();
                        }
                    }
                    boolean removed = detectionEngine.removeTrustedProfile(ssid, bssid);
                    if (removed) {
                        fleetManager.incrementPolicyVersion();
                        Esp32SerialService serial = this.serialService;
                        if (serial != null && serial.isConnected()) {
                            serial.sendCommand("CMD:RULE_DEL|" + ssid + "|" + DetectionEngine.normalizeBssid(bssid));
                        }
                    }
                    sendJson(exchange, 200, Map.of("status", removed ? "DELETED" : "NOT_FOUND"));
                } catch (Exception e) {
                    sendJson(exchange, 400, Map.of("error", "Invalid delete request"));
                }
                return;
            }
            sendResponse(exchange, 405, "GET, POST, or DELETE required");
        });

        // API: ESP32-S3 ZERO-TRUST GATEWAY & 16x2 LCD STATUS
        server.createContext("/api/gateway/status", exchange -> {
            if (handleCorsPreflight(exchange)) return;
            if (!"GET".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendResponse(exchange, 405, "GET required");
                return;
            }
            Esp32SerialService serial = this.serialService;
            Map<String, Object> payload = new LinkedHashMap<>();
            if (serial != null) {
                payload.putAll(serial.getGatewayStatus());
                payload.put("recentLogs", serial.getRecentLogs());
                payload.put("edgeAiScores", serial.getLatestAiScores());
                payload.put("availablePorts", serial.getAvailablePorts());
            } else {
                payload.put("connected", false);
                payload.put("apSsid", "RogueEye-Gateway");
                payload.put("apIp", "192.168.4.1");
                payload.put("uplinkState", "SERVER_ONLY");
                payload.put("naptActive", false);
                payload.put("lcdLine1", "Docker / Headless");
                payload.put("lcdLine2", "No Local COM Port");
                payload.put("recentLogs", List.of());
            }
            payload.put("storageMode", databaseStorage.getStorageMode());
            payload.put("policyVersion", fleetManager.getPolicyVersion());
            sendJson(exchange, 200, payload);
        });

        // API: ESP32-S3 GATEWAY & 16x2 LCD COMMANDS
        server.createContext("/api/gateway/command", exchange -> {
            if (handleCorsPreflight(exchange)) return;
            if (!"POST".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendResponse(exchange, 405, "POST required");
                return;
            }
            try {
                byte[] body = exchange.getRequestBody().readNBytes(4097);
                @SuppressWarnings("unchecked")
                Map<String, Object> req = mapper.readValue(body, Map.class);
                String cmd = String.valueOf(req.getOrDefault("command", "")).trim().toUpperCase(Locale.ROOT);
                Esp32SerialService serial = this.serialService;
                if (serial == null || !serial.isConnected()) {
                    sendJson(exchange, 200, Map.of("ok", false, "message", "ESP32-S3 serial port is not connected."));
                    return;
                }
                boolean ok = false;
                String msg = "";
                switch (cmd) {
                    case "SCAN_NOW" -> { ok = serial.sendCommand("CMD:SCAN_NOW"); msg = "Triggered immediate 2.4 GHz airspace scan."; }
                    case "CONNECT_NOW" -> { ok = serial.sendCommand("CMD:CONNECT_NOW"); msg = "Triggered rule-verified uplink evaluation."; }
                    case "DISCONNECT_UPLINK" -> { ok = serial.sendCommand("CMD:DISCONNECT_UPLINK"); msg = "Cut upstream NAPT uplink."; }
                    case "STATUS" -> { ok = serial.sendCommand("CMD:STATUS"); msg = "Requested live gateway status."; }
                    case "SYNC_RULES" -> {
                        int count = serial.syncRulesToEsp32(detectionEngine.getTrustedProfiles());
                        ok = true;
                        msg = "Synced " + count + " trusted rule(s) to ESP32 NVS.";
                    }
                    case "STRICT_ON" -> { ok = serial.sendCommand("CMD:STRICT|1"); msg = "Zero-Trust Strict mode enabled."; }
                    case "STRICT_OFF" -> { ok = serial.sendCommand("CMD:STRICT|0"); msg = "Zero-Trust Strict mode paused."; }
                    case "LCD_RESET" -> { ok = serial.sendCommand("CMD:LCD_RESET"); msg = "Re-synced 16x2 I2C LCD hardware."; }
                    case "DEMO_START" -> { ok = serial.sendCommand("CMD:DEMO_START"); msg = "Launched 4-endpoint Evil Twin threat demo on ESP32."; }
                    case "DEMO_STOP" -> { ok = serial.sendCommand("CMD:DEMO_STOP"); msg = "Stopped Evil Twin threat demo on ESP32."; }
                    case "LCD_MSG" -> {
                        String l1 = String.valueOf(req.getOrDefault("line1", "RogueEye AI")).replace("|", "/");
                        String l2 = String.valueOf(req.getOrDefault("line2", "Gateway Active")).replace("|", "/");
                        ok = serial.sendCommand("CMD:LCD_MSG|" + l1 + "|" + l2);
                        msg = "Sent message to 16x2 I2C LCD.";
                    }
                    default -> msg = "Unknown command: " + cmd;
                }
                sendJson(exchange, 200, Map.of("ok", ok, "message", msg, "gatewayStatus", serial.getGatewayStatus()));
            } catch (Exception e) {
                sendJson(exchange, 400, Map.of("ok", false, "message", "Invalid gateway command payload"));
            }
        });

        // API: EXPLAINABLE AI AIRSPACE ANALYSIS
        server.createContext("/api/ai/analysis", exchange -> {
            if (handleCorsPreflight(exchange)) return;
            if (!"GET".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendResponse(exchange, 405, "GET required");
                return;
            }
            Esp32SerialService serial = this.serialService;
            Map<String, Object> gw = serial != null ? serial.getGatewayStatus() : Map.of("naptActive", false);
            Map<String, Object> report = aiThreatEngine.analyzeAirspace(
                    coordinator.getLiveAirspaceRecords(),
                    detectionEngine.getTrustedProfiles(),
                    gw
            );
            sendJson(exchange, 200, report);
        });

        // API: INTERACTIVE AI SECURITY ADVISOR
        server.createContext("/api/ai/ask", exchange -> {
            if (handleCorsPreflight(exchange)) return;
            if (!"POST".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendResponse(exchange, 405, "POST required");
                return;
            }
            try {
                byte[] body = exchange.getRequestBody().readNBytes(4097);
                @SuppressWarnings("unchecked")
                Map<String, Object> req = mapper.readValue(body, Map.class);
                String question = String.valueOf(req.getOrDefault("question", "")).trim();
                Esp32SerialService serial = this.serialService;
                Map<String, Object> gw = serial != null ? serial.getGatewayStatus() : Map.of("naptActive", false);
                List<DetectionEngine.TrustedProfile> rules = detectionEngine.getTrustedProfiles();
                Map<String, Object> report = aiThreatEngine.analyzeAirspace(
                        coordinator.getLiveAirspaceRecords(), rules, gw);
                String answer = aiThreatEngine.answerQuestion(question, report, rules, gw);
                sendJson(exchange, 200, Map.of("answer", answer, "report", report));
            } catch (Exception e) {
                sendJson(exchange, 400, Map.of("error", "Invalid AI query payload"));
            }
        });

        // API: CENTRAL POLICY FOR MULTI-DEVICE CLIENT AGENTS
        server.createContext("/api/policy", exchange -> {
            if (handleCorsPreflight(exchange)) return;
            if (!exchange.getRequestMethod().equalsIgnoreCase("GET")) {
                sendResponse(exchange, 405, "GET required");
                return;
            }
            boolean guardOn = protectionService == null || protectionService.isActiveGuardEnabled();
            Map<String, Object> policy = new LinkedHashMap<>();
            policy.put("policyVersion", fleetManager.getPolicyVersion());
            policy.put("activeGuardEnabled", guardOn);
            policy.put("trustedProfiles", detectionEngine.getPublicProfilesAsMaps());
            sendJson(exchange, 200, policy);
        });

        // API: CLIENT AGENT HEARTBEAT & REMOTE PREVENTION REPORTING
        server.createContext("/api/agent/heartbeat", exchange -> {
            if (!exchange.getRequestMethod().equalsIgnoreCase("POST")) {
                sendResponse(exchange, 405, "POST required");
                return;
            }
            try {
                byte[] body = exchange.getRequestBody().readNBytes(8193);
                if (body.length > 8192) {
                    sendResponse(exchange, 413, "Payload too large");
                    return;
                }
                EndpointFleetManager.ClientHeartbeatPayload hb =
                        mapper.readValue(body, EndpointFleetManager.ClientHeartbeatPayload.class);
                String remoteIp = exchange.getRemoteAddress().getAddress().getHostAddress();
                EndpointFleetManager.ClientDeviceState saved =
                        fleetManager.recordHeartbeat(hb, remoteIp);

                // If a client laptop just blocked an Evil Twin, record it centrally in MySQL!
                if (hb.newPreventionEvent() && hb.ssid() != null && !hb.ssid().isBlank()
                        && hb.bssid() != null && !hb.bssid().isBlank()) {
                    try {
                        AccessPoint rogue = new AccessPoint();
                        rogue.setSsid(hb.ssid());
                        rogue.setBssid(hb.bssid());
                        rogue.setRssi(hb.rssiDbm() == 0 ? -50 : hb.rssiDbm());
                        rogue.setChannel(hb.channel() == 0 ? 1 : hb.channel());
                        rogue.setEncryption("SECURED");
                        rogue.setSource("HOST_GUARD");

                        String res = "WARNING - Potential Evil Twin (Blocked on " + saved.deviceName() + ")";
                        long obsId = databaseStorage.saveObservationAndReturnId(rogue, res);
                        databaseStorage.savePreventionEvent(
                                obsId,
                                "CLIENT_THREAT_PREVENTED",
                                "CRITICAL",
                                "[" + saved.deviceName() + "] " + saved.lastAction()
                        );
                    } catch (SQLException dbEx) {
                        System.err.println("Could not persist client prevention event: " + dbEx.getMessage());
                    }
                }

                String pendingCmd = fleetManager.pollCommand(saved.deviceId());

                Map<String, Object> ack = new LinkedHashMap<>();
                ack.put("status", "OK");
                ack.put("policyVersion", fleetManager.getPolicyVersion());
                ack.put("command", pendingCmd);
                sendJson(exchange, 200, ack);
            } catch (Exception e) {
                sendResponse(exchange, 400, "Invalid heartbeat payload");
            }
        });

        // API: FLEET DEVICES LIST (AGENT FLEET + DIRECT ESP32-S3 GATEWAY CLIENTS)
        server.createContext("/api/agents", exchange -> {
            if (handleCorsPreflight(exchange)) return;
            if (!exchange.getRequestMethod().equalsIgnoreCase("GET")) {
                sendResponse(exchange, 405, "GET required");
                return;
            }
            List<Map<String, Object>> devices = new java.util.ArrayList<>(fleetManager.getAllDevicesAsMaps());
            Esp32SerialService serial = this.serialService;
            if (serial != null && serial.isConnected()) {
                Map<String, Object> gw = serial.getGatewayStatus();
                boolean napt = Boolean.TRUE.equals(gw.get("naptActive"));
                String upSsid = String.valueOf(gw.getOrDefault("upstreamSsid", ""));
                String upBssid = String.valueOf(gw.getOrDefault("upstreamBssid", ""));
                int idx = 1;
                for (Map<String, Object> c : serial.getConnectedClients()) {
                    Map<String, Object> row = new LinkedHashMap<>();
                    String mac = String.valueOf(c.getOrDefault("mac", ""));
                    String ip = String.valueOf(c.getOrDefault("ip", ""));
                    String clientName = String.valueOf(c.getOrDefault("name", "Gateway Client #" + idx));
                    Object rssi = c.getOrDefault("rssi", -50);
                    row.put("deviceId", "GW-STA-" + mac);
                    row.put("deviceName", clientName + " (" + mac + ")");
                    row.put("ipAddress", ip);
                    row.put("verdict", napt ? "VERIFIED_SAFE" : "GUARD_LOCKED");
                    row.put("ssid", napt && !upSsid.isBlank() ? ("RogueEye-Gateway -> " + upSsid) : "RogueEye-Gateway");
                    row.put("bssid", upBssid.isBlank() ? mac : upBssid);
                    row.put("policyVersion", fleetManager.getPolicyVersion());
                    row.put("lastAction", "Connected via ESP32 SoftAP (" + rssi + " dBm)");
                    devices.add(row);
                    idx++;
                }
            }
            sendJson(exchange, 200, devices);
        });

        // API: CONSENT-BASED MULTI-FAKE-ENDPOINT EVIL TWIN DEMO SIMULATOR
        server.createContext("/api/demo/threats", exchange -> {
            if (handleCorsPreflight(exchange)) return;
            if (!"POST".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendResponse(exchange, 405, "POST required");
                return;
            }
            try {
                byte[] body = exchange.getRequestBody().readNBytes(4097);
                @SuppressWarnings("unchecked")
                Map<String, Object> req = body.length > 0 ? mapper.readValue(body, Map.class) : Map.of();
                String action = String.valueOf(req.getOrDefault("action", "start")).trim().toLowerCase(Locale.ROOT);
                boolean start = !"stop".equals(action);

                Esp32SerialService serial = this.serialService;
                boolean espSynced = false;
                if (serial != null && serial.isConnected()) {
                    espSynced = serial.sendCommand(start ? "CMD:DEMO_START" : "CMD:DEMO_STOP");
                }

                if (start) {
                    List<DetectionEngine.TrustedProfile> rules = detectionEngine.getTrustedProfiles();
                    String targetSsid = rules.isEmpty() ? "Tharun's F16" : rules.get(0).getSsid();
                    String baseNoQuote = targetSsid.replace("'", "").replace(" ", "_");
                    String[][] fakes = new String[][]{
                            {targetSsid, "DE:AD:BE:EF:11:01", "-30", "6", "OPEN"},
                            {targetSsid, "02:FA:CE:22:02:99", "-28", "6", "WPA2"},
                            {baseNoQuote + "_Free", "AA:11:22:33:44:03", "-36", "11", "OPEN"},
                            {"Campus_Free_5G", "06:99:88:77:66:04", "-40", "1", "OPEN"}
                    };
                    for (String[] f : fakes) {
                        AccessPoint ap = new AccessPoint();
                        ap.setSsid(f[0]);
                        ap.setBssid(f[1]);
                        ap.setRssi(Integer.parseInt(f[2]));
                        ap.setChannel(Integer.parseInt(f[3]));
                        ap.setEncryption(f[4]);
                        ap.setSource("DEMO_THREAT");
                        coordinator.processObservation(ap, "HTTP");
                    }
                }
                sendJson(exchange, 200, Map.of(
                        "ok", true,
                        "action", start ? "started" : "stopped",
                        "esp32DemoSynced", espSynced,
                        "message", start
                                ? "Injected 4 consent-based fake endpoints; RogueEye AI & ESP32 Gateway blocked and dodged all 4."
                                : "Stopped simulated multi-threat demo."
                ));
            } catch (Exception e) {
                sendJson(exchange, 400, Map.of("ok", false, "message", "Demo toggle failed: " + e.getMessage()));
            }
        });

        // API: ISOLATED CLASSROOM MOCK PORTAL TEST EVENT (SEPARATE FROM ESP32 DETECTIONS)
        server.createContext("/api/demo/portal-event", exchange -> {
            String method = exchange.getRequestMethod();
            if ("GET".equalsIgnoreCase(method)) {
                if (latestPortalEvent == null) {
                    sendJson(exchange, 200, Map.of("recorded", false));
                } else {
                    sendJson(exchange, 200, latestPortalEvent);
                }
                return;
            }
            if (!"POST".equalsIgnoreCase(method)) {
                sendResponse(exchange, 405, "GET or POST required");
                return;
            }
            try {
                byte[] body = exchange.getRequestBody().readNBytes(4097);
                if (body.length > 4096) {
                    sendResponse(exchange, 413, "Payload too large");
                    return;
                }
                @SuppressWarnings("unchecked")
                Map<String, Object> map = mapper.readValue(body, Map.class);
                String dummyUser = String.valueOf(map.getOrDefault("dummyUser", "demo_user")).trim();
                String clientIp = String.valueOf(map.getOrDefault("clientIp",
                        exchange.getRemoteAddress().getAddress().getHostAddress())).trim();
                String ts = String.valueOf(map.getOrDefault("timestamp",
                        java.time.LocalDateTime.now().toString())).trim();
                String msg = String.valueOf(map.getOrDefault("message",
                        "User-submitted mock portal form ('" + dummyUser + "')")).trim();

                latestPortalEvent = new DemoPortalEvent(
                        "USER_DEMO_PORTAL",
                        dummyUser,
                        clientIp,
                        ts,
                        msg
                );
                sendJson(exchange, 200, Map.of("status", "OK", "label", "USER_SUBMITTED_TEST_EVENT"));
            } catch (Exception e) {
                sendResponse(exchange, 400, "Invalid portal event payload");
            }
        });

        // EASY ONBOARDING PORTAL (WINDOWS + MOBILE) ON / AND /connect
        server.createContext("/connect", exchange -> {
            if (!exchange.getRequestMethod().equalsIgnoreCase("GET")) {
                sendResponse(exchange, 405, "GET required");
                return;
            }
            String baseUrl = resolveBaseUrl(exchange);
            sendHtml(exchange, 200, buildConnectPortalHtml(baseUrl));
        });

        server.createContext("/", exchange -> {
            String path = exchange.getRequestURI().getPath();
            if ("/".equals(path) || path.isEmpty()) {
                serveWebDashboard(exchange);
            } else {
                sendResponse(exchange, 404, "Not found");
            }
        });

        // SERVE POWERSHELL CLIENT AGENT WITH AUTO-CONFIGURED CONTROLLER URL
        server.createContext("/agent.ps1", exchange -> {
            if (!exchange.getRequestMethod().equalsIgnoreCase("GET")) {
                sendResponse(exchange, 405, "GET required");
                return;
            }
            try {
                Path scriptPath = Path.of("client", "RogueEyeClientAgent.ps1");
                if (!Files.exists(scriptPath)) {
                    sendResponse(exchange, 404, "RogueEyeClientAgent.ps1 not found on controller");
                    return;
                }
                String baseUrl = resolveBaseUrl(exchange);
                String script = Files.readString(scriptPath, StandardCharsets.UTF_8);
                script = script.replaceFirst(
                        "\\[string\\]\\$ControllerUrl\\s*=\\s*\"[^\"]*\"",
                        "[string]\\$ControllerUrl = \"" + baseUrl + "\"");
                sendResponse(exchange, 200, script);
            } catch (Exception e) {
                sendResponse(exchange, 500, "Failed to serve PowerShell agent: " + e.getMessage());
            }
        });

        // 1-CLICK WINDOWS LAUNCHER DOWNLOAD (.cmd)
        server.createContext("/download/windows", exchange -> {
            if (!exchange.getRequestMethod().equalsIgnoreCase("GET")) {
                sendResponse(exchange, 405, "GET required");
                return;
            }
            String baseUrl = resolveBaseUrl(exchange);
            String cmd = "@echo off\r\n"
                    + "title RogueEye Endpoint Guard\r\n"
                    + "echo Connecting to RogueEye Controller at " + baseUrl + " ...\r\n"
                    + "powershell -NoProfile -ExecutionPolicy Bypass -Command \"irm '" + baseUrl + "/agent.ps1' | iex\"\r\n"
                    + "pause\r\n";
            byte[] bytes = cmd.getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().set("Content-Type", "application/octet-stream");
            exchange.getResponseHeaders().set("Content-Disposition", "attachment; filename=\"Join-RogueEye.cmd\"");
            exchange.getResponseHeaders().set("Cache-Control", "no-store");
            exchange.sendResponseHeaders(200, bytes.length);
            try (var output = exchange.getResponseBody()) {
                output.write(bytes);
            }
        });

        // 1-CLICK WINDOWS WI-FI PROFILE INSTALLER FOR ROGUEEYE-GATEWAY (.cmd)
        server.createContext("/download/wifi-join", exchange -> {
            if (!exchange.getRequestMethod().equalsIgnoreCase("GET")) {
                sendResponse(exchange, 405, "GET required");
                return;
            }
            String cmd = "@echo off\r\n"
                    + "title Join RogueEye-Gateway Wi-Fi\r\n"
                    + "set \"XML=%TEMP%\\rogueeye_gw.xml\"\r\n"
                    + "> \"%XML%\" echo ^<?xml version=\"1.0\"?^>\r\n"
                    + ">> \"%XML%\" echo ^<WLANProfile xmlns=\"http://www.microsoft.com/networking/WLAN/profile/v1\"^>\r\n"
                    + ">> \"%XML%\" echo   ^<name^>RogueEye-Gateway^</name^>\r\n"
                    + ">> \"%XML%\" echo   ^<SSIDConfig^>^<SSID^>^<name^>RogueEye-Gateway^</name^>^</SSID^>^</SSIDConfig^>\r\n"
                    + ">> \"%XML%\" echo   ^<connectionType^>ESS^</connectionType^>\r\n"
                    + ">> \"%XML%\" echo   ^<connectionMode^>auto^</connectionMode^>\r\n"
                    + ">> \"%XML%\" echo   ^<MSM^>^<security^>^<authEncryption^>^<authentication^>WPA2PSK^</authentication^>^<encryption^>AES^</encryption^>^<useOneX^>false^</useOneX^>^</authEncryption^>^<sharedKey^>^<keyType^>passPhrase^</keyType^>^<protected^>false^</protected^>^<keyMaterial^>RogueEye123^</keyMaterial^>^</sharedKey^>^</security^>^</MSM^>\r\n"
                    + ">> \"%XML%\" echo ^</WLANProfile^>\r\n"
                    + "netsh wlan add profile filename=\"%XML%\" user=current\r\n"
                    + "netsh wlan connect name=\"RogueEye-Gateway\"\r\n"
                    + "del \"%XML%\" 2>nul\r\n"
                    + "echo Connected to RogueEye-Gateway! Opening http://192.168.4.1/join ...\r\n"
                    + "start \"\" http://192.168.4.1/join\r\n"
                    + "pause\r\n";
            byte[] bytes = cmd.getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().set("Content-Type", "application/octet-stream");
            exchange.getResponseHeaders().set("Content-Disposition", "attachment; filename=\"Join-RogueEye-WiFi.cmd\"");
            exchange.getResponseHeaders().set("Cache-Control", "no-store");
            exchange.sendResponseHeaders(200, bytes.length);
            try (var output = exchange.getResponseBody()) {
                output.write(bytes);
            }
        });

        // SERVE WEB CONTROL CENTER ON /dashboard
        server.createContext("/dashboard", exchange -> {
            if (!exchange.getRequestMethod().equalsIgnoreCase("GET")) {
                sendResponse(exchange, 405, "GET required");
                return;
            }
            serveWebDashboard(exchange);
        });

        server.setExecutor(Executors.newVirtualThreadPerTaskExecutor());
        server.start();
        this.httpServer = server;
    }

    public synchronized void stop() {
        if (httpServer != null) {
            httpServer.stop(0);
            httpServer = null;
        }
    }

    public synchronized boolean isRunning() {
        return httpServer != null;
    }

    public static void main(String[] args) {
        try {
            DetectionEngine engine = new DetectionEngine();
            APHistory history = new APHistory();
            DatabaseStorage storage = new DatabaseStorage();
            ObservationCoordinator coordinator = new ObservationCoordinator(engine, history, storage);
            EndpointFleetManager fleet = new EndpointFleetManager();
            WifiProtectionService protection = new WifiProtectionService(coordinator);
            coordinator.setProtectionService(protection);

            Esp32SerialService serial = new Esp32SerialService(coordinator);
            serial.setRuleSupplier(engine::getTrustedProfiles);

            String autoSerial = System.getenv("ROGUEEYE_SERIAL_AUTO");
            if (autoSerial == null || !"false".equalsIgnoreCase(autoSerial.trim())) {
                String port = System.getenv("ROGUEEYE_SERIAL_PORT");
                if (port == null || port.isBlank()) {
                    port = serial.autoDetectEsp32Port();
                }
                if (port != null && !port.isBlank()) {
                    boolean opened = serial.connect(port);
                    System.out.println("ESP32-S3 Serial Auto-Connect (" + port + "): " + (opened ? "CONNECTED" : "UNAVAILABLE"));
                }
            }

            RogueEyeServer server = new RogueEyeServer(coordinator, fleet, protection);
            server.setSerialService(serial);
            server.start();
            System.out.println("RogueEye HTTP Server started on port " + PORT + " (Storage=" + storage.getStorageMode() + ")");
        } catch (IOException e) {
            System.out.println("Server failed to start.");
            e.printStackTrace();
        }
    }

    private static void serveWebDashboard(HttpExchange exchange) throws IOException {
        Path dashPath = Path.of("docs", "index.html");
        if (Files.exists(dashPath)) {
            sendHtml(exchange, 200, Files.readString(dashPath, StandardCharsets.UTF_8));
        } else {
            sendHtml(exchange, 200, buildConnectPortalHtml(resolveBaseUrl(exchange)));
        }
    }

    private static void addCorsHeaders(HttpExchange exchange) {
        exchange.getResponseHeaders().set("Access-Control-Allow-Origin", "*");
        exchange.getResponseHeaders().set("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS");
        exchange.getResponseHeaders().set("Access-Control-Allow-Headers", "Content-Type");
    }

    private static boolean handleCorsPreflight(HttpExchange exchange) throws IOException {
        addCorsHeaders(exchange);
        if ("OPTIONS".equalsIgnoreCase(exchange.getRequestMethod())) {
            exchange.sendResponseHeaders(204, -1);
            exchange.close();
            return true;
        }
        return false;
    }

    private static Map<String, String> parseQueryParams(String query) {
        Map<String, String> map = new LinkedHashMap<>();
        if (query == null || query.isBlank()) {
            return map;
        }
        for (String param : query.split("&")) {
            String[] kv = param.split("=", 2);
            if (kv.length >= 1 && !kv[0].isBlank()) {
                String k = URLDecoder.decode(kv[0], StandardCharsets.UTF_8);
                String v = kv.length == 2 ? URLDecoder.decode(kv[1], StandardCharsets.UTF_8) : "";
                map.put(k, v);
            }
        }
        return map;
    }

    private static int getLimit(HttpExchange exchange, int defaultLimit) {
        String query = exchange.getRequestURI().getRawQuery();
        if (query == null || query.isBlank()) {
            return defaultLimit;
        }
        for (String parameter : query.split("&")) {
            String[] parts = parameter.split("=", 2);
            if (parts.length == 2 && parts[0].equals("limit")) {
                try {
                    return Integer.parseInt(parts[1]);
                } catch (NumberFormatException e) {
                    throw new IllegalArgumentException("Invalid limit");
                }
            }
        }
        return defaultLimit;
    }

    private static void sendJson(HttpExchange exchange, int status, Object data)
            throws IOException {
        addCorsHeaders(exchange);
        byte[] response = mapper.writeValueAsBytes(data);
        exchange.getResponseHeaders().set("Content-Type", "application/json; charset=UTF-8");
        exchange.getResponseHeaders().set("Cache-Control", "no-store");
        exchange.sendResponseHeaders(status, response.length);
        try (var output = exchange.getResponseBody()) {
            output.write(response);
        }
    }

    private static String resolveBaseUrl(HttpExchange exchange) {
        String host = exchange.getRequestHeaders().getFirst("Host");
        if (host == null || host.isBlank()) {
            host = "localhost:" + PORT;
        }
        String proto = exchange.getRequestHeaders().getFirst("X-Forwarded-Proto");
        String scheme = (proto != null && proto.equalsIgnoreCase("https")) ? "https" : "http";
        return scheme + "://" + host.trim();
    }

    private static void sendHtml(HttpExchange exchange, int status, String html)
            throws IOException {
        byte[] response = html.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "text/html; charset=UTF-8");
        exchange.getResponseHeaders().set("Cache-Control", "no-store");
        exchange.sendResponseHeaders(status, response.length);
        try (var output = exchange.getResponseBody()) {
            output.write(response);
        }
    }

    private static String buildConnectPortalHtml(String baseUrl) {
        String psCmd = "irm " + baseUrl + "/agent.ps1 | iex";
        return """
                <!DOCTYPE html>
                <html lang="en">
                <head>
                <meta charset="UTF-8">
                <meta name="viewport" content="width=device-width, initial-scale=1.0">
                <title>RogueEye — Connect Device</title>
                <style>
                  *{box-sizing:border-box;margin:0;padding:0}
                  body{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;background:#0b1120;color:#e2e8f0;min-height:100vh;padding:20px;line-height:1.5}
                  .wrap{max-width:680px;margin:0 auto}
                  .hdr{text-align:center;margin-bottom:22px}
                  .badge{display:inline-block;background:#1e293b;color:#38bdf8;border:1px solid #334155;padding:4px 12px;border-radius:999px;font-size:12px;font-weight:600;letter-spacing:.06em;margin-bottom:8px}
                  h1{font-size:26px;font-weight:700;color:#f8fafc}
                  .sub{color:#94a3b8;font-size:14px;margin-top:4px}
                  .card{background:#111827;border:1px solid #1f2937;border-radius:14px;padding:20px;margin-bottom:16px}
                  .card h2{font-size:17px;color:#f8fafc;margin-bottom:6px;display:flex;align-items:center;gap:8px}
                  .muted{color:#94a3b8;font-size:13px;margin-bottom:14px}
                  .btn{display:inline-block;width:100%;text-align:center;padding:12px 16px;border-radius:10px;border:none;font-size:15px;font-weight:600;cursor:pointer;text-decoration:none;transition:opacity .15s}
                  .btn:active{opacity:.85}
                  .btn-primary{background:#2563eb;color:#fff}
                  .btn-green{background:#059669;color:#fff}
                  .btn-red{background:#dc2626;color:#fff}
                  .btn-secondary{background:#1e293b;color:#e2e8f0;border:1px solid #334155;margin-top:8px}
                  .codebox{background:#020617;border:1px solid #1e293b;border-radius:8px;padding:10px 12px;font-family:Consolas,monospace;font-size:13px;color:#38bdf8;word-break:break-all;margin-top:10px}
                  input[type=text]{width:100%;padding:11px 12px;border-radius:10px;border:1px solid #334155;background:#020617;color:#f8fafc;font-size:15px;margin-bottom:10px}
                  .status-pill{display:inline-block;padding:4px 10px;border-radius:999px;font-size:12px;font-weight:700;margin-top:10px}
                  .pill-off{background:#1e293b;color:#94a3b8}
                  .pill-on{background:#064e3b;color:#34d399}
                  .trust-list{margin-top:12px;border-top:1px solid #1f2937;padding-top:12px}
                  .trust-item{background:#0f172a;border:1px solid #1e293b;border-radius:8px;padding:8px 10px;margin-top:6px;font-size:13px}
                  .mono{font-family:Consolas,monospace;color:#94a3b8;font-size:12px}
                  #alertOverlay{display:none;position:fixed;inset:0;background:rgba(153,27,27,.97);z-index:9999;padding:28px;flex-direction:column;justify-content:center;align-items:center;text-align:center}
                  #alertOverlay h2{font-size:28px;color:#fff;margin-bottom:12px}
                  #alertOverlay p{font-size:16px;color:#fecaca;max-width:420px;margin-bottom:24px}
                </style>
                </head>
                <body>
                <div class="wrap">
                  <div class="hdr">
                    <div class="badge">ROGUEEYE CONTROLLER</div>
                    <h1>Connect Your Device</h1>
                    <p class="sub">Zero-install onboarding for Windows laptops &amp; mobile phones &middot; <a href="/dashboard" style="color:#38bdf8">Open Web Control Center</a></p>
                  </div>

                  <div class="card">
                    <h2>Easy 8-Client Onboarding (Scan QR to Join Gateway)</h2>
                    <p class="muted">Scan with any phone camera to join <strong>RogueEye-Gateway</strong> automatically (supports up to 8 laptops &amp; phones), or use the 1-click Windows Wi-Fi installer.</p>
                    <div style="display:flex;gap:14px;align-items:center;flex-wrap:wrap;margin-bottom:12px">
                      <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 33 33" width="128" height="128" style="background:#fff;border-radius:8px;shape-rendering:crispEdges"><path fill="#000" d="M2,2h1v1h-1zM3,2h1v1h-1zM4,2h1v1h-1zM5,2h1v1h-1zM6,2h1v1h-1zM7,2h1v1h-1zM8,2h1v1h-1zM10,2h1v1h-1zM15,2h1v1h-1zM16,2h1v1h-1zM17,2h1v1h-1zM18,2h1v1h-1zM20,2h1v1h-1zM21,2h1v1h-1zM24,2h1v1h-1zM25,2h1v1h-1zM26,2h1v1h-1zM27,2h1v1h-1zM28,2h1v1h-1zM29,2h1v1h-1zM30,2h1v1h-1zM2,3h1v1h-1zM8,3h1v1h-1zM10,3h1v1h-1zM13,3h1v1h-1zM14,3h1v1h-1zM15,3h1v1h-1zM18,3h1v1h-1zM19,3h1v1h-1zM21,3h1v1h-1zM24,3h1v1h-1zM30,3h1v1h-1zM2,4h1v1h-1zM4,4h1v1h-1zM5,4h1v1h-1zM6,4h1v1h-1zM8,4h1v1h-1zM10,4h1v1h-1zM11,4h1v1h-1zM14,4h1v1h-1zM16,4h1v1h-1zM17,4h1v1h-1zM19,4h1v1h-1zM20,4h1v1h-1zM22,4h1v1h-1zM24,4h1v1h-1zM26,4h1v1h-1zM27,4h1v1h-1zM28,4h1v1h-1zM30,4h1v1h-1zM2,5h1v1h-1zM4,5h1v1h-1zM5,5h1v1h-1zM6,5h1v1h-1zM8,5h1v1h-1zM10,5h1v1h-1zM11,5h1v1h-1zM12,5h1v1h-1zM14,5h1v1h-1zM16,5h1v1h-1zM17,5h1v1h-1zM20,5h1v1h-1zM21,5h1v1h-1zM24,5h1v1h-1zM26,5h1v1h-1zM27,5h1v1h-1zM28,5h1v1h-1zM30,5h1v1h-1zM2,6h1v1h-1zM4,6h1v1h-1zM5,6h1v1h-1zM6,6h1v1h-1zM8,6h1v1h-1zM11,6h1v1h-1zM12,6h1v1h-1zM14,6h1v1h-1zM15,6h1v1h-1zM16,6h1v1h-1zM17,6h1v1h-1zM18,6h1v1h-1zM20,6h1v1h-1zM22,6h1v1h-1zM24,6h1v1h-1zM26,6h1v1h-1zM27,6h1v1h-1zM28,6h1v1h-1zM30,6h1v1h-1zM2,7h1v1h-1zM8,7h1v1h-1zM10,7h1v1h-1zM11,7h1v1h-1zM12,7h1v1h-1zM15,7h1v1h-1zM18,7h1v1h-1zM20,7h1v1h-1zM21,7h1v1h-1zM24,7h1v1h-1zM30,7h1v1h-1zM2,8h1v1h-1zM3,8h1v1h-1zM4,8h1v1h-1zM5,8h1v1h-1zM6,8h1v1h-1zM7,8h1v1h-1zM8,8h1v1h-1zM10,8h1v1h-1zM12,8h1v1h-1zM14,8h1v1h-1zM16,8h1v1h-1zM18,8h1v1h-1zM20,8h1v1h-1zM22,8h1v1h-1zM24,8h1v1h-1zM25,8h1v1h-1zM26,8h1v1h-1zM27,8h1v1h-1zM28,8h1v1h-1zM29,8h1v1h-1zM30,8h1v1h-1zM12,9h1v1h-1zM13,9h1v1h-1zM16,9h1v1h-1zM19,9h1v1h-1zM20,9h1v1h-1zM22,9h1v1h-1zM2,10h1v1h-1zM3,10h1v1h-1zM6,10h1v1h-1zM7,10h1v1h-1zM8,10h1v1h-1zM12,10h1v1h-1zM14,10h1v1h-1zM19,10h1v1h-1zM21,10h1v1h-1zM22,10h1v1h-1zM25,10h1v1h-1zM27,10h1v1h-1zM28,10h1v1h-1zM29,10h1v1h-1zM30,10h1v1h-1zM2,11h1v1h-1zM4,11h1v1h-1zM5,11h1v1h-1zM6,11h1v1h-1zM7,11h1v1h-1zM10,11h1v1h-1zM17,11h1v1h-1zM18,11h1v1h-1zM23,11h1v1h-1zM24,11h1v1h-1zM26,11h1v1h-1zM27,11h1v1h-1zM3,12h1v1h-1zM7,12h1v1h-1zM8,12h1v1h-1zM10,12h1v1h-1zM11,12h1v1h-1zM12,12h1v1h-1zM17,12h1v1h-1zM19,12h1v1h-1zM20,12h1v1h-1zM22,12h1v1h-1zM23,12h1v1h-1zM26,12h1v1h-1zM27,12h1v1h-1zM30,12h1v1h-1zM2,13h1v1h-1zM5,13h1v1h-1zM6,13h1v1h-1zM7,13h1v1h-1zM11,13h1v1h-1zM14,13h1v1h-1zM16,13h1v1h-1zM19,13h1v1h-1zM23,13h1v1h-1zM25,13h1v1h-1zM29,13h1v1h-1zM2,14h1v1h-1zM6,14h1v1h-1zM7,14h1v1h-1zM8,14h1v1h-1zM9,14h1v1h-1zM13,14h1v1h-1zM17,14h1v1h-1zM19,14h1v1h-1zM23,14h1v1h-1zM25,14h1v1h-1zM26,14h1v1h-1zM29,14h1v1h-1zM2,15h1v1h-1zM3,15h1v1h-1zM4,15h1v1h-1zM5,15h1v1h-1zM9,15h1v1h-1zM10,15h1v1h-1zM12,15h1v1h-1zM14,15h1v1h-1zM15,15h1v1h-1zM16,15h1v1h-1zM17,15h1v1h-1zM18,15h1v1h-1zM20,15h1v1h-1zM23,15h1v1h-1zM25,15h1v1h-1zM26,15h1v1h-1zM27,15h1v1h-1zM3,16h1v1h-1zM6,16h1v1h-1zM8,16h1v1h-1zM11,16h1v1h-1zM12,16h1v1h-1zM13,16h1v1h-1zM14,16h1v1h-1zM16,16h1v1h-1zM17,16h1v1h-1zM18,16h1v1h-1zM19,16h1v1h-1zM20,16h1v1h-1zM22,16h1v1h-1zM23,16h1v1h-1zM24,16h1v1h-1zM26,16h1v1h-1zM28,16h1v1h-1zM30,16h1v1h-1zM3,17h1v1h-1zM4,17h1v1h-1zM6,17h1v1h-1zM7,17h1v1h-1zM10,17h1v1h-1zM13,17h1v1h-1zM16,17h1v1h-1zM18,17h1v1h-1zM19,17h1v1h-1zM20,17h1v1h-1zM22,17h1v1h-1zM23,17h1v1h-1zM25,17h1v1h-1zM26,17h1v1h-1zM27,17h1v1h-1zM30,17h1v1h-1zM2,18h1v1h-1zM4,18h1v1h-1zM6,18h1v1h-1zM7,18h1v1h-1zM8,18h1v1h-1zM10,18h1v1h-1zM11,18h1v1h-1zM12,18h1v1h-1zM14,18h1v1h-1zM16,18h1v1h-1zM18,18h1v1h-1zM19,18h1v1h-1zM21,18h1v1h-1zM22,18h1v1h-1zM23,18h1v1h-1zM25,18h1v1h-1zM28,18h1v1h-1zM30,18h1v1h-1zM2,19h1v1h-1zM7,19h1v1h-1zM9,19h1v1h-1zM10,19h1v1h-1zM11,19h1v1h-1zM15,19h1v1h-1zM18,19h1v1h-1zM21,19h1v1h-1zM24,19h1v1h-1zM26,19h1v1h-1zM28,19h1v1h-1zM4,20h1v1h-1zM7,20h1v1h-1zM8,20h1v1h-1zM11,20h1v1h-1zM12,20h1v1h-1zM17,20h1v1h-1zM18,20h1v1h-1zM20,20h1v1h-1zM22,20h1v1h-1zM30,20h1v1h-1zM4,21h1v1h-1zM5,21h1v1h-1zM7,21h1v1h-1zM9,21h1v1h-1zM10,21h1v1h-1zM12,21h1v1h-1zM14,21h1v1h-1zM16,21h1v1h-1zM18,21h1v1h-1zM19,21h1v1h-1zM20,21h1v1h-1zM22,21h1v1h-1zM25,21h1v1h-1zM2,22h1v1h-1zM3,22h1v1h-1zM6,22h1v1h-1zM7,22h1v1h-1zM8,22h1v1h-1zM9,22h1v1h-1zM10,22h1v1h-1zM12,22h1v1h-1zM13,22h1v1h-1zM14,22h1v1h-1zM16,22h1v1h-1zM17,22h1v1h-1zM18,22h1v1h-1zM19,22h1v1h-1zM21,22h1v1h-1zM22,22h1v1h-1zM23,22h1v1h-1zM24,22h1v1h-1zM25,22h1v1h-1zM26,22h1v1h-1zM29,22h1v1h-1zM10,23h1v1h-1zM12,23h1v1h-1zM14,23h1v1h-1zM15,23h1v1h-1zM17,23h1v1h-1zM20,23h1v1h-1zM21,23h1v1h-1zM22,23h1v1h-1zM26,23h1v1h-1zM27,23h1v1h-1zM29,23h1v1h-1zM2,24h1v1h-1zM3,24h1v1h-1zM4,24h1v1h-1zM5,24h1v1h-1zM6,24h1v1h-1zM7,24h1v1h-1zM8,24h1v1h-1zM13,24h1v1h-1zM14,24h1v1h-1zM15,24h1v1h-1zM17,24h1v1h-1zM18,24h1v1h-1zM19,24h1v1h-1zM21,24h1v1h-1zM22,24h1v1h-1zM24,24h1v1h-1zM26,24h1v1h-1zM28,24h1v1h-1zM30,24h1v1h-1zM2,25h1v1h-1zM8,25h1v1h-1zM10,25h1v1h-1zM11,25h1v1h-1zM17,25h1v1h-1zM18,25h1v1h-1zM19,25h1v1h-1zM20,25h1v1h-1zM21,25h1v1h-1zM22,25h1v1h-1zM26,25h1v1h-1zM27,25h1v1h-1zM30,25h1v1h-1zM2,26h1v1h-1zM4,26h1v1h-1zM5,26h1v1h-1zM6,26h1v1h-1zM8,26h1v1h-1zM10,26h1v1h-1zM12,26h1v1h-1zM13,26h1v1h-1zM16,26h1v1h-1zM18,26h1v1h-1zM19,26h1v1h-1zM21,26h1v1h-1zM22,26h1v1h-1zM23,26h1v1h-1zM24,26h1v1h-1zM25,26h1v1h-1zM26,26h1v1h-1zM28,26h1v1h-1zM29,26h1v1h-1zM30,26h1v1h-1zM2,27h1v1h-1zM4,27h1v1h-1zM5,27h1v1h-1zM6,27h1v1h-1zM8,27h1v1h-1zM13,27h1v1h-1zM14,27h1v1h-1zM15,27h1v1h-1zM18,27h1v1h-1zM19,27h1v1h-1zM22,27h1v1h-1zM23,27h1v1h-1zM26,27h1v1h-1zM28,27h1v1h-1zM30,27h1v1h-1zM2,28h1v1h-1zM4,28h1v1h-1zM5,28h1v1h-1zM6,28h1v1h-1zM8,28h1v1h-1zM11,28h1v1h-1zM12,28h1v1h-1zM13,28h1v1h-1zM14,28h1v1h-1zM15,28h1v1h-1zM17,28h1v1h-1zM19,28h1v1h-1zM21,28h1v1h-1zM23,28h1v1h-1zM27,28h1v1h-1zM28,28h1v1h-1zM29,28h1v1h-1zM30,28h1v1h-1zM2,29h1v1h-1zM8,29h1v1h-1zM10,29h1v1h-1zM16,29h1v1h-1zM18,29h1v1h-1zM19,29h1v1h-1zM20,29h1v1h-1zM21,29h1v1h-1zM22,29h1v1h-1zM24,29h1v1h-1zM25,29h1v1h-1zM27,29h1v1h-1zM29,29h1v1h-1zM30,29h1v1h-1zM2,30h1v1h-1zM3,30h1v1h-1zM4,30h1v1h-1zM5,30h1v1h-1zM6,30h1v1h-1zM7,30h1v1h-1zM8,30h1v1h-1zM10,30h1v1h-1zM11,30h1v1h-1zM12,30h1v1h-1zM13,30h1v1h-1zM16,30h1v1h-1zM17,30h1v1h-1zM18,30h1v1h-1zM19,30h1v1h-1zM20,30h1v1h-1zM22,30h1v1h-1zM23,30h1v1h-1zM24,30h1v1h-1zM26,30h1v1h-1zM28,30h1v1h-1zM29,30h1v1h-1z"/></svg>
                      <div style="font-size:13px;color:#cbd5e1">
                        <div><strong>SSID:</strong> <code class="mono">RogueEye-Gateway</code></div>
                        <div><strong>Pass:</strong> <code class="mono">RogueEye123</code></div>
                        <div><strong>1-Tap Name Page:</strong> <a href="http://192.168.4.1/join" style="color:#38bdf8">http://192.168.4.1/join</a></div>
                      </div>
                    </div>
                    <a class="btn btn-primary" href="/download/wifi-join">Download Join-RogueEye-WiFi.cmd (1-Click Windows Wi-Fi Setup)</a>
                  </div>

                  <div class="card">
                    <h2>Mobile Phone (Android &amp; iPhone)</h2>
                    <p class="muted">No app install required. Tap Connect to register this phone with the RogueEye Controller, view Trusted Wi-Fi networks, and receive instant disconnect alarms.</p>
                    <input id="devName" type="text" placeholder="Enter phone name (e.g. Tharun's Phone)" />
                    <button id="btnMobileToggle" class="btn btn-green" onclick="toggleMobileAgent()">Connect This Phone</button>
                    <div><span id="mobStatus" class="status-pill pill-off">Not connected</span></div>
                    <div id="trustedBox" class="trust-list" style="display:none">
                      <div style="font-size:13px;font-weight:600;color:#cbd5e1">Approved Trusted Wi-Fi Networks</div>
                      <div id="trustedItems"></div>
                    </div>
                  </div>

                  <div class="card">
                    <h2>Windows Laptop (No Java Needed)</h2>
                    <p class="muted">Automatically monitors Wi-Fi BSSID, blocks Evil Twin hotspots, and supports remote Disconnect from the Controller.</p>
                    <a class="btn btn-primary" href="/download/windows">Download Join-RogueEye.cmd (1-Click)</a>
                    <div class="codebox" id="psCmd">""" + psCmd + """
                </div>
                    <button class="btn btn-secondary" onclick="copyPs()">Copy 1-Line PowerShell Command</button>
                  </div>
                </div>

                <div id="alertOverlay">
                  <h2>DISCONNECT WI-FI NOW!</h2>
                  <p>Your RogueEye Controller sent an emergency remote disconnect alert for this device. Turn off Wi-Fi in your phone settings immediately.</p>
                  <button class="btn btn-secondary" style="max-width:260px;background:#fff;color:#991b1b;border:none" onclick="dismissAlert()">I Turned Off Wi-Fi</button>
                </div>

                <script>
                  const isIOS = /iPhone|iPad|iPod/i.test(navigator.userAgent);
                  const isAndroid = /Android/i.test(navigator.userAgent);
                  const osLabel = isAndroid ? 'Android (Mobile Web)' : (isIOS ? 'iOS (Mobile Web)' : 'Web Client');
                  const nameInput = document.getElementById('devName');
                  const saved = localStorage.getItem('rogueeye_dev_name');
                  nameInput.value = saved || (isAndroid ? 'Android-Phone' : (isIOS ? 'iPhone' : 'Mobile-Device'));

                  let running = false;
                  let timer = null;
                  let policyVer = 0;
                  let lastAct = 'Connected via Mobile Web Portal';

                  function copyPs() {
                    const txt = document.getElementById('psCmd').innerText.trim();
                    navigator.clipboard.writeText(txt).then(() => alert('Copied! Paste into PowerShell on any Windows laptop.'));
                  }

                  function playAlarm() {
                    try { if (navigator.vibrate) navigator.vibrate([400, 150, 400, 150, 600]); } catch(e) {}
                    try {
                      const ctx = new (window.AudioContext || window.webkitAudioContext)();
                      const osc = ctx.createOscillator();
                      const gain = ctx.createGain();
                      osc.type = 'square';
                      osc.frequency.value = 880;
                      gain.gain.value = 0.25;
                      osc.connect(gain);
                      gain.connect(ctx.destination);
                      osc.start();
                      setTimeout(() => { osc.stop(); ctx.close(); }, 900);
                    } catch(e) {}
                  }

                  function triggerRemoteAlert() {
                    document.getElementById('alertOverlay').style.display = 'flex';
                    playAlarm();
                    lastAct = 'Remote disconnect alert received on phone';
                  }

                  function dismissAlert() {
                    document.getElementById('alertOverlay').style.display = 'none';
                    lastAct = 'User acknowledged disconnect alert';
                  }

                  async function syncPolicy() {
                    try {
                      const r = await fetch('/api/policy');
                      if (!r.ok) return;
                      const p = await r.json();
                      policyVer = p.policyVersion || 0;
                      const list = p.trustedProfiles || [];
                      const box = document.getElementById('trustedBox');
                      const items = document.getElementById('trustedItems');
                      box.style.display = 'block';
                      if (list.length === 0) {
                        items.innerHTML = '<div class="trust-item muted">No trusted networks configured yet.</div>';
                      } else {
                        items.innerHTML = list.map(t =>
                          '<div class="trust-item"><strong>' + (t.ssid || '') + '</strong><div class="mono">BSSID: ' + (t.bssid || '') + ' &middot; ' + (t.expectedEncryption || 'ANY') + '</div></div>'
                        ).join('');
                      }
                    } catch(e) {}
                  }

                  async function sendBeat() {
                    const name = (nameInput.value || 'Mobile-Device').trim();
                    localStorage.setItem('rogueeye_dev_name', name);
                    try {
                      const r = await fetch('/api/agent/heartbeat', {
                        method: 'POST',
                        headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify({
                          deviceId: 'MOB-' + name,
                          deviceName: name,
                          osName: osLabel,
                          connected: true,
                          ssid: 'Mobile Portal',
                          bssid: 'MOBILE-WEB',
                          channel: 0,
                          rssiDbm: -50,
                          verdict: 'VERIFIED_SAFE',
                          lastAction: lastAct,
                          policyVersion: policyVer,
                          newPreventionEvent: false
                        })
                      });
                      if (r.ok) {
                        const ack = await r.json();
                        if (ack.command === 'DISCONNECT_WIFI') {
                          triggerRemoteAlert();
                        }
                      }
                    } catch(e) {}
                  }

                  function toggleMobileAgent() {
                    const btn = document.getElementById('btnMobileToggle');
                    const pill = document.getElementById('mobStatus');
                    if (!running) {
                      running = true;
                      btn.innerText = 'Stop Connection';
                      btn.className = 'btn btn-red';
                      pill.innerText = 'Connected to RogueEye Controller';
                      pill.className = 'status-pill pill-on';
                      syncPolicy();
                      sendBeat();
                      timer = setInterval(() => { sendBeat(); syncPolicy(); }, 2000);
                    } else {
                      running = false;
                      if (timer) clearInterval(timer);
                      btn.innerText = 'Connect This Phone';
                      btn.className = 'btn btn-green';
                      pill.innerText = 'Not connected';
                      pill.className = 'status-pill pill-off';
                    }
                  }
                </script>
                </body>
                </html>
                """;
    }

    private static void sendResponse(HttpExchange exchange, int status, String message)
            throws IOException {
        byte[] response = message.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "text/plain; charset=UTF-8");
        exchange.sendResponseHeaders(status, response.length);
        try (var output = exchange.getResponseBody()) {
            output.write(response);
        }
    }
}
