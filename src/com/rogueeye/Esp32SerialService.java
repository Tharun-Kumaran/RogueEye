package com.rogueeye;

import com.fazecast.jSerialComm.SerialPort;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.Consumer;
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

    public Esp32SerialService(ObservationCoordinator coordinator) {
        this.coordinator = coordinator;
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
        return true;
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
                if (line.equals("[ESP32-LOCAL-SOFTAP]")) {
                    pendingSource = "ESP32_AP";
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
        for (Consumer<String> listener : logListeners) {
            try {
                listener.accept(message);
            } catch (Exception ignored) {
            }
        }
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
