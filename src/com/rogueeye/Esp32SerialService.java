package com.rogueeye;

import com.fazecast.jSerialComm.SerialPort;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.time.LocalDateTime;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.Consumer;
import java.util.function.Supplier;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public class Esp32SerialService {

    private static final int BAUD_RATE = 115200;

    private static final Pattern SCAN_HEADER =
            Pattern.compile("^\\s*SCAN\\s+(\\d+)\\s*$");

    private final ObservationCoordinator coordinator;
    private final CopyOnWriteArrayList<Consumer<String>> logListeners =
            new CopyOnWriteArrayList<>();
    private final CopyOnWriteArrayList<Runnable> statusListeners =
            new CopyOnWriteArrayList<>();

    private volatile SerialPort activePort;
    private volatile boolean running;
    private Thread readerThread;

    private volatile String connectedPortName = "DISCONNECTED";
    private volatile boolean connected = false;
    private volatile int lastScanNumber = 0;
    private volatile LocalDateTime lastActivityTime;
    private volatile String statusMessage = "Not connected";
    private volatile String localSoftApSsid = "";
    private volatile String localSoftApBssid = "";
    private volatile String localSoftApEncryption = "SECURED";

    private volatile Supplier<List<DetectionEngine.TrustedProfile>> ruleSupplier;
    private final Deque<String> recentLogs = new ArrayDeque<>(128);
    private final Map<String, Object> gatewayStatus = new ConcurrentHashMap<>();
    private final Map<String, Map<String, Object>> latestAiScores = new ConcurrentHashMap<>();
    private final List<Map<String, Object>> connectedClients = new CopyOnWriteArrayList<>();

    public Esp32SerialService(ObservationCoordinator coordinator) {
        this.coordinator = coordinator;
        resetGatewayDefaults();
    }

    private void resetGatewayDefaults() {
        gatewayStatus.put("apSsid", "RogueEye-Gateway");
        gatewayStatus.put("apIp", "192.168.4.1");
        gatewayStatus.put("clients", 0);
        gatewayStatus.put("uplinkState", "DISCONNECTED");
        gatewayStatus.put("upstreamSsid", "");
        gatewayStatus.put("upstreamBssid", "");
        gatewayStatus.put("upstreamIp", "0.0.0.0");
        gatewayStatus.put("naptActive", false);
        gatewayStatus.put("rulesCount", 0);
        gatewayStatus.put("safeCount", 0);
        gatewayStatus.put("blockedCount", 0);
        gatewayStatus.put("threatsCount", 0);
        gatewayStatus.put("maxAiRisk", 0);
        gatewayStatus.put("strictMode", true);
        gatewayStatus.put("lcdLine1", "ESP32 Waiting...");
        gatewayStatus.put("lcdLine2", "Connect COM Port");
    }

    public void setRuleSupplier(Supplier<List<DetectionEngine.TrustedProfile>> supplier) {
        this.ruleSupplier = supplier;
    }

    public void addLogListener(Consumer<String> listener) {
        if (listener != null) {
            logListeners.add(listener);
        }
    }

    public void addStatusListener(Runnable listener) {
        if (listener != null) {
            statusListeners.add(listener);
        }
    }

    public List<String> getAvailablePorts() {
        List<String> names = new ArrayList<>();
        for (SerialPort port : SerialPort.getCommPorts()) {
            names.add(port.getSystemPortName() + " — " + port.getDescriptivePortName());
        }
        return names;
    }

    public String autoDetectEsp32Port() {
        SerialPort[] ports = SerialPort.getCommPorts();
        for (SerialPort port : ports) {
            String desc = (port.getDescriptivePortName() + " " + port.getPortDescription())
                    .toUpperCase(Locale.ROOT);
            if (desc.contains("CH343") || desc.contains("CH340")
                    || desc.contains("CP210") || desc.contains("ESP32")
                    || desc.contains("USB-ENHANCED-SERIAL")
                    || desc.contains("USB SERIAL")) {
                return port.getSystemPortName();
            }
        }
        if (ports.length > 0) {
            return ports[0].getSystemPortName();
        }
        return null;
    }

    public synchronized boolean connect(String portDescriptorOrName) {
        disconnect();

        if (portDescriptorOrName == null || portDescriptorOrName.isBlank()) {
            statusMessage = "No COM port selected";
            notifyStatus();
            return false;
        }

        String portName = portDescriptorOrName.split("\\s+—\\s+")[0].trim();
        SerialPort port = SerialPort.getCommPort(portName);
        port.setComPortParameters(BAUD_RATE, 8, SerialPort.ONE_STOP_BIT, SerialPort.NO_PARITY);
        port.setComPortTimeouts(SerialPort.TIMEOUT_READ_SEMI_BLOCKING, 500, 0);
        port.clearDTR();
        port.clearRTS();

        if (!port.openPort()) {
            connected = false;
            connectedPortName = portName;
            statusMessage = "Port busy or unavailable (" + portName + ")";
            emitLog("[SERIAL] Could not open " + portName + " (close Arduino Serial Monitor if open).");
            notifyStatus();
            return false;
        }

        this.activePort = port;
        this.running = true;
        this.connected = true;
        this.connectedPortName = portName;
        this.lastActivityTime = LocalDateTime.now();
        this.statusMessage = "Connected on " + portName + " @ " + BAUD_RATE + " baud";
        emitLog("[SERIAL] Connected to ESP32-S3 on " + portName + " (" + port.getDescriptivePortName() + ")");
        notifyStatus();

        readerThread = new Thread(() -> readLoop(port), "ESP32-Serial-Reader");
        readerThread.setDaemon(true);
        readerThread.start();

        Supplier<List<DetectionEngine.TrustedProfile>> supplier = this.ruleSupplier;
        if (supplier != null) {
            Thread syncThread = new Thread(() -> {
                try {
                    Thread.sleep(1600);
                    if (isConnected()) {
                        syncRulesToEsp32(supplier.get());
                        sendCommand("CMD:STATUS");
                    }
                } catch (InterruptedException ignored) {
                }
            }, "ESP32-Rule-Sync");
            syncThread.setDaemon(true);
            syncThread.start();
        }
        return true;
    }

    public synchronized boolean sendCommand(String command) {
        if (!connected || activePort == null || !activePort.isOpen() || command == null || command.isBlank()) {
            return false;
        }
        try {
            String line = command.trim() + "\n";
            byte[] bytes = line.getBytes(StandardCharsets.UTF_8);
            OutputStream out = activePort.getOutputStream();
            if (out == null) {
                return false;
            }
            out.write(bytes);
            out.flush();
            emitLog("[SERIAL-TX] " + command.trim());
            return true;
        } catch (Exception e) {
            emitLog("[SERIAL-TX-ERR] " + e.getMessage());
            return false;
        }
    }

    public synchronized int syncRulesToEsp32(List<DetectionEngine.TrustedProfile> rules) {
        if (!isConnected() || rules == null) {
            return 0;
        }
        int sent = 0;
        for (DetectionEngine.TrustedProfile rule : rules) {
            if (!rule.isEnabled()) {
                continue;
            }
            String ssid = sanitizeSerialToken(rule.getSsid());
            String bssid = sanitizeSerialToken(rule.getBssid());
            String enc = sanitizeSerialToken(rule.getExpectedEncryption() == null ? "SECURED" : rule.getExpectedEncryption());
            String mesh = rule.isAllowMeshSiblings() ? "1" : "0";
            String maxRisk = String.valueOf(rule.getMaxAiRisk() > 0 ? rule.getMaxAiRisk() : 45);
            String pass = sanitizeSerialToken(rule.getPassphrase());
            if (sendCommand("CMD:RULE_ADD|" + ssid + "|" + bssid + "|" + enc + "|" + mesh + "|" + maxRisk + "|" + pass)) {
                sent++;
            }
        }
        return sent;
    }

    private static String sanitizeSerialToken(String s) {
        if (s == null) return "";
        return s.replace("|", "/").replace("\r", "").replace("\n", "").trim();
    }

    public synchronized void disconnect() {
        running = false;
        SerialPort port = activePort;
        activePort = null;
        if (port != null && port.isOpen()) {
            try {
                port.closePort();
            } catch (Exception ignored) {
            }
        }
        connected = false;
        statusMessage = "Disconnected";
        notifyStatus();
    }

    private void readLoop(SerialPort port) {
        String pendingSsid = null;
        String pendingBssid = null;
        Integer pendingRssi = null;
        Integer pendingChannel = null;
        String pendingEncryption = null;
        String pendingSource = "REAL";
        boolean inSimulationBlock = false;

        try (BufferedReader reader = new BufferedReader(
                new InputStreamReader(port.getInputStream(), StandardCharsets.UTF_8))) {

            StringBuilder lineBuf = new StringBuilder();
            while (running && port.isOpen()) {
                try {
                    int ch = reader.read();
                    if (ch == -1) {
                        Thread.sleep(25);
                        continue;
                    }
                    if (ch == '\r') {
                        continue;
                    }
                    if (ch != '\n') {
                        if (lineBuf.length() < 512) {
                            lineBuf.append((char) ch);
                        }
                        continue;
                    }
                } catch (Exception timeoutIgnore) {
                    continue;
                }

                String line = lineBuf.toString().trim();
                lineBuf.setLength(0);
                if (line.isEmpty()) {
                    continue;
                }

                lastActivityTime = LocalDateTime.now();
                emitLog(line);

                Matcher scanMatcher = SCAN_HEADER.matcher(line);
                if (scanMatcher.matches()) {
                    lastScanNumber = Integer.parseInt(scanMatcher.group(1));
                    statusMessage = "Scanning live (Scan #" + lastScanNumber + ") on " + connectedPortName;
                    inSimulationBlock = false;
                    notifyStatus();
                    continue;
                }

                if (line.contains("ROGUEEYE SIMULATION")) {
                    inSimulationBlock = true;
                    continue;
                }
                if (inSimulationBlock && line.startsWith("====")) {
                    inSimulationBlock = false;
                    continue;
                }
                if (inSimulationBlock) {
                    continue;
                }

                // Do not parse AP HISTORY summary blocks at the end of a scan
                if (line.contains("AP HISTORY DATABASE")) {
                    pendingSsid = null;
                    pendingBssid = null;
                    pendingRssi = null;
                    pendingChannel = null;
                    pendingEncryption = null;
                    continue;
                }

                if (line.startsWith("[ESP32-LOCAL-SOFTAP-META]")) {
                    parseSoftApMetaLine(line);
                    continue;
                }
                if (line.startsWith("[ESP32-GW-STATUS]")) {
                    parseGatewayStatusLine(line);
                    continue;
                }
                if (line.startsWith("[ESP32-GW-CLIENTS]")) {
                    parseClientsLine(line);
                    continue;
                }
                if (line.startsWith("[ESP32-AI-SCORE]")) {
                    parseAiScoreLine(line);
                    continue;
                }
                if (line.equals("[ESP32-LOCAL-SOFTAP]")) {
                    pendingSource = "ESP32_AP";
                    continue;
                }
                if (line.equals("[ESP32-DEMO-THREAT]")) {
                    pendingSource = "DEMO_THREAT";
                    continue;
                }
                if (line.equals("[ESP32-OTA-SCAN]")) {
                    pendingSource = "REAL";
                    continue;
                }

                if (line.startsWith("SSID: ")) {
                    pendingSsid = line.substring("SSID: ".length()).trim();
                    pendingBssid = null;
                    pendingRssi = null;
                    pendingChannel = null;
                    pendingEncryption = null;
                } else if (line.startsWith("BSSID: ") && pendingSsid != null) {
                    pendingBssid = line.substring("BSSID: ".length()).trim();
                } else if (line.startsWith("RSSI: ") && pendingBssid != null) {
                    String raw = line.substring("RSSI: ".length()).replace("dBm", "").trim();
                    try {
                        pendingRssi = Integer.parseInt(raw);
                    } catch (NumberFormatException ignored) {
                        pendingRssi = -75;
                    }
                } else if (line.startsWith("Channel: ") && pendingRssi != null) {
                    String raw = line.substring("Channel: ".length()).trim();
                    try {
                        pendingChannel = Integer.parseInt(raw);
                    } catch (NumberFormatException ignored) {
                        pendingChannel = 1;
                    }
                } else if (line.startsWith("Encryption: ") && pendingChannel != null) {
                    pendingEncryption = line.substring("Encryption: ".length()).trim();

                    // Complete real AP block captured directly from ESP32-S3 hardware!
                    if (!pendingSsid.isBlank() && !pendingBssid.isBlank()) {
                        AccessPoint ap = new AccessPoint();
                        ap.setSsid(pendingSsid);
                        ap.setBssid(pendingBssid);
                        ap.setRssi(pendingRssi);
                        ap.setChannel(pendingChannel);
                        ap.setEncryption(pendingEncryption);
                        ap.setSource(pendingSource);

                        try {
                            coordinator.processObservation(ap, "SERIAL");
                        } catch (Exception ex) {
                            emitLog("[JAVA-DB] Failed saving serial observation: " + ex.getMessage());
                        }
                    }

                    pendingSsid = null;
                    pendingBssid = null;
                    pendingRssi = null;
                    pendingChannel = null;
                    pendingEncryption = null;
                    pendingSource = "REAL";
                }
            }
        } catch (Exception e) {
            if (running) {
                emitLog("[SERIAL] Connection interrupted: " + e.getMessage());
            }
        } finally {
            connected = false;
            statusMessage = "Disconnected (" + connectedPortName + ")";
            notifyStatus();
        }
    }

    private void emitLog(String message) {
        synchronized (recentLogs) {
            if (recentLogs.size() >= 120) {
                recentLogs.removeFirst();
            }
            recentLogs.addLast(message);
        }
        for (Consumer<String> listener : logListeners) {
            try {
                listener.accept(message);
            } catch (Exception ignored) {
            }
        }
    }

    public List<String> getRecentLogs() {
        synchronized (recentLogs) {
            return new ArrayList<>(recentLogs);
        }
    }

    private void parseGatewayStatusLine(String line) {
        String body = line.substring("[ESP32-GW-STATUS]".length()).trim();
        Map<String, String> kv = parseKeyValues(body, new String[]{
                "AP_SSID", "AP_IP", "CLIENTS", "UPLINK", "UP_SSID", "UP_BSSID",
                "UP_IP", "NAPT", "RULES", "SAFE", "BLOCKED", "THREATS",
                "MAX_AI", "STRICT", "DEMO", "LCD1", "LCD2"
        });
        if (kv.containsKey("AP_SSID")) gatewayStatus.put("apSsid", kv.get("AP_SSID"));
        if (kv.containsKey("AP_IP")) gatewayStatus.put("apIp", kv.get("AP_IP"));
        if (kv.containsKey("CLIENTS")) gatewayStatus.put("clients", parseIntSafe(kv.get("CLIENTS"), 0));
        if (kv.containsKey("UPLINK")) gatewayStatus.put("uplinkState", kv.get("UPLINK"));
        if (kv.containsKey("UP_SSID")) {
            String u = kv.get("UP_SSID");
            gatewayStatus.put("upstreamSsid", "NONE".equals(u) ? "" : u);
        }
        if (kv.containsKey("UP_BSSID")) {
            String b = kv.get("UP_BSSID");
            gatewayStatus.put("upstreamBssid", "NONE".equals(b) ? "" : b);
        }
        if (kv.containsKey("UP_IP")) gatewayStatus.put("upstreamIp", kv.get("UP_IP"));
        if (kv.containsKey("NAPT")) gatewayStatus.put("naptActive", "1".equals(kv.get("NAPT")));
        if (kv.containsKey("RULES")) gatewayStatus.put("rulesCount", parseIntSafe(kv.get("RULES"), 0));
        if (kv.containsKey("SAFE")) gatewayStatus.put("safeCount", parseIntSafe(kv.get("SAFE"), 0));
        if (kv.containsKey("BLOCKED")) gatewayStatus.put("blockedCount", parseIntSafe(kv.get("BLOCKED"), 0));
        if (kv.containsKey("THREATS")) gatewayStatus.put("threatsCount", parseIntSafe(kv.get("THREATS"), 0));
        if (kv.containsKey("MAX_AI")) gatewayStatus.put("maxAiRisk", parseIntSafe(kv.get("MAX_AI"), 0));
        if (kv.containsKey("STRICT")) gatewayStatus.put("strictMode", "1".equals(kv.get("STRICT")));
        if (kv.containsKey("DEMO")) gatewayStatus.put("demoThreatActive", "1".equals(kv.get("DEMO")));
        if (kv.containsKey("LCD1")) gatewayStatus.put("lcdLine1", kv.get("LCD1"));
        if (kv.containsKey("LCD2")) gatewayStatus.put("lcdLine2", kv.get("LCD2"));
        notifyStatus();
    }

    private void parseClientsLine(String line) {
        String body = line.substring("[ESP32-GW-CLIENTS]".length()).trim();
        List<Map<String, Object>> list = new ArrayList<>();
        if (!body.isEmpty()) {
            for (String item : body.split(";")) {
                String[] parts = item.split("@");
                if (parts.length >= 3) {
                    Map<String, Object> row = new LinkedHashMap<>();
                    row.put("mac", parts[0].trim());
                    row.put("ip", parts[1].trim());
                    row.put("rssi", parseIntSafe(parts[2], -50));
                    row.put("name", parts.length >= 4 && !parts[3].isBlank() ? parts[3].trim() : ("Device-" + (list.size() + 1)));
                    list.add(row);
                }
            }
        }
        connectedClients.clear();
        connectedClients.addAll(list);
        notifyStatus();
    }

    private void parseAiScoreLine(String line) {
        String body = line.substring("[ESP32-AI-SCORE]".length()).trim();
        Map<String, String> kv = parseKeyValues(body, new String[]{"SSID", "BSSID", "RISK", "CLASS", "REASON"});
        String bssid = DetectionEngine.normalizeBssid(kv.getOrDefault("BSSID", ""));
        if (!bssid.isBlank()) {
            Map<String, Object> entry = new LinkedHashMap<>();
            entry.put("ssid", kv.getOrDefault("SSID", ""));
            entry.put("bssid", bssid);
            entry.put("edgeAiRisk", parseIntSafe(kv.get("RISK"), 0));
            entry.put("edgeClass", kv.getOrDefault("CLASS", ""));
            entry.put("edgeReason", kv.getOrDefault("REASON", ""));
            latestAiScores.put(bssid, entry);
        }
    }

    private static Map<String, String> parseKeyValues(String body, String[] orderedKeys) {
        Map<String, String> result = new LinkedHashMap<>();
        List<int[]> spans = new ArrayList<>();
        List<String> foundKeys = new ArrayList<>();
        for (String key : orderedKeys) {
            String marker = key + "=";
            int idx = body.indexOf(marker);
            if (idx >= 0 && (idx == 0 || body.charAt(idx - 1) == ' ')) {
                spans.add(new int[]{idx, idx + marker.length()});
                foundKeys.add(key);
            }
        }
        // Sort by index position
        List<Integer> order = new ArrayList<>();
        for (int i = 0; i < spans.size(); i++) order.add(i);
        order.sort((a, b) -> Integer.compare(spans.get(a)[0], spans.get(b)[0]));

        for (int k = 0; k < order.size(); k++) {
            int idx = order.get(k);
            int valStart = spans.get(idx)[1];
            int valEnd = (k + 1 < order.size()) ? spans.get(order.get(k + 1))[0] : body.length();
            result.put(foundKeys.get(idx), body.substring(valStart, valEnd).trim());
        }
        return result;
    }

    private static int parseIntSafe(String raw, int fallback) {
        if (raw == null || raw.isBlank()) return fallback;
        try {
            return Integer.parseInt(raw.trim());
        } catch (NumberFormatException e) {
            return fallback;
        }
    }

    public Map<String, Object> getGatewayStatus() {
        Map<String, Object> snapshot = new LinkedHashMap<>(gatewayStatus);
        snapshot.put("connected", connected);
        snapshot.put("portName", connectedPortName);
        snapshot.put("lastScanNumber", lastScanNumber);
        snapshot.put("statusMessage", statusMessage);
        snapshot.put("connectedClients", new ArrayList<>(connectedClients));
        snapshot.put("lastActivityTime", lastActivityTime == null ? null : lastActivityTime.toString());
        return snapshot;
    }

    public List<Map<String, Object>> getConnectedClients() {
        return new ArrayList<>(connectedClients);
    }

    public Map<String, Map<String, Object>> getLatestAiScores() {
        return new LinkedHashMap<>(latestAiScores);
    }

    private void notifyStatus() {
        for (Runnable listener : statusListeners) {
            try {
                listener.run();
            } catch (Exception ignored) {
            }
        }
    }

    public boolean isConnected() {
        return connected;
    }

    public String getConnectedPortName() {
        return connectedPortName;
    }

    public int getLastScanNumber() {
        return lastScanNumber;
    }

    public LocalDateTime getLastActivityTime() {
        return lastActivityTime;
    }

    private void parseSoftApMetaLine(String line) {
        for (String token : line.split("\\s+")) {
            if (token.startsWith("SSID=")) {
                localSoftApSsid = token.substring("SSID=".length()).trim();
            } else if (token.startsWith("BSSID=")) {
                localSoftApBssid = DetectionEngine.normalizeBssid(token.substring("BSSID=".length()));
            } else if (token.startsWith("ENC=")) {
                String enc = token.substring("ENC=".length()).trim().toUpperCase(Locale.ROOT);
                localSoftApEncryption = enc.contains("OPEN") ? "OPEN" : "SECURED";
            }
        }
        notifyStatus();
    }

    public String getLocalSoftApSsid() {
        return localSoftApSsid;
    }

    public String getLocalSoftApBssid() {
        return localSoftApBssid;
    }

    public String getLocalSoftApEncryption() {
        return localSoftApEncryption;
    }

    public String getStatusMessage() {
        return statusMessage;
    }
}
