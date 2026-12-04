package com.rogueeye;

import java.awt.Toolkit;
import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Consumer;

public class WifiProtectionService {

    public enum SafetyVerdict {
        DISCONNECTED,
        UNPROTECTED_NORMAL,
        VERIFIED_SAFE,
        ROGUE_DETECTED_UNPROTECTED,
        THREAT_PREVENTED
    }

    private static final long PROACTIVE_LOCK_COOLDOWN_MS = 60_000L;
    private static final long DISCONNECT_COOLDOWN_MS = 12_000L;

    private final ObservationCoordinator coordinator;
    private final DetectionEngine detectionEngine;
    private final DatabaseStorage databaseStorage;

    private final ScheduledExecutorService scheduler =
            Executors.newScheduledThreadPool(2, r -> {
                Thread t = new Thread(r, "RogueEye-WifiGuard");
                t.setDaemon(true);
                return t;
            });

    private final CopyOnWriteArrayList<Consumer<HostWifiStatus>> statusListeners =
            new CopyOnWriteArrayList<>();
    private final CopyOnWriteArrayList<Consumer<PreventionAlert>> preventionListeners =
            new CopyOnWriteArrayList<>();

    private final ConcurrentHashMap<String, Long> proactiveLockTimestamps =
            new ConcurrentHashMap<>();
    private final AtomicBoolean pollRunning = new AtomicBoolean(false);

    private volatile boolean activeGuardEnabled = true;
    private volatile boolean dualBandHostScanEnabled = false;
    private volatile HostWifiStatus latestStatus = HostWifiStatus.disconnected("Initializing Wi-Fi Guard...");
    private volatile String lastActionSummary = "Auto-disconnect armed — monitoring connected BSSID";
    private volatile int preventedCountSession = 0;
    private volatile long lastDisconnectMs = 0L;

    public WifiProtectionService(ObservationCoordinator coordinator) {
        this.coordinator = coordinator;
        this.detectionEngine = coordinator.getDetectionEngine();
        this.databaseStorage = coordinator.getDatabaseStorage();
    }

    public void start() {
        scheduler.scheduleWithFixedDelay(this::pollAndEnforceHostWifi, 0, 2500, TimeUnit.MILLISECONDS);
        scheduler.scheduleWithFixedDelay(this::optionalDualBandScanTick, 6, 15, TimeUnit.SECONDS);
    }

    public void stop() {
        scheduler.shutdownNow();
    }

    public boolean isActiveGuardEnabled() {
        return activeGuardEnabled;
    }

    public void setActiveGuardEnabled(boolean enabled) {
        this.activeGuardEnabled = enabled;
        this.lastActionSummary = enabled
                ? "Active Guard ARMED — Instant Evil Twin disconnect enabled"
                : "Active Guard PAUSED — Monitoring only (auto-disconnect disabled)";
        pollAndEnforceHostWifi();
    }

    public boolean isDualBandHostScanEnabled() {
        return dualBandHostScanEnabled;
    }

    public void setDualBandHostScanEnabled(boolean enabled) {
        this.dualBandHostScanEnabled = enabled;
        if (enabled) {
            scheduler.execute(this::scanNearbyViaWindowsAdapter);
        }
    }

    public HostWifiStatus getLatestStatus() {
        return latestStatus;
    }

    public String getLastActionSummary() {
        return lastActionSummary;
    }

    public int getPreventedCountSession() {
        return preventedCountSession;
    }

    public void addStatusListener(Consumer<HostWifiStatus> listener) {
        if (listener != null) {
            statusListeners.add(listener);
        }
    }

    public void addPreventionListener(Consumer<PreventionAlert> listener) {
        if (listener != null) {
            preventionListeners.add(listener);
        }
    }

    // Called immediately whenever ESP32-S3 or Host Scanner observes an AP in the airspace
    public void onAirspaceObservation(ObservationCoordinator.ProcessedObservation obs) {
        if (obs == null || obs.detectionResult() == null) {
            return;
        }
        if (!obs.detectionResult().startsWith("WARNING - Potential Evil Twin")) {
            return;
        }

        AccessPoint rogueAp = obs.accessPoint();
        // Immediately verify whether the laptop is currently associated with this rogue AP
        scheduler.execute(this::pollAndEnforceHostWifi);

        if (!activeGuardEnabled) {
            return;
        }

        String lockKey = rogueAp.getSsid() + "|" + rogueAp.getBssid();
        long now = System.currentTimeMillis();
        Long prev = proactiveLockTimestamps.put(lockKey, now);
        if (prev != null && (now - prev) < PROACTIVE_LOCK_COOLDOWN_MS) {
            return;
        }

        // Proactively lock Windows Wi-Fi profile to manual so Windows will NOT auto-roam to a stronger Evil Twin
        boolean locked = setWindowsProfileConnectionMode(rogueAp.getSsid(), false);
        if (locked && obs.observationId() > 0) {
            String msg = "PROACTIVE LOCKDOWN: Set Windows profile '" + rogueAp.getSsid()
                    + "' to manual connect after detecting rogue BSSID " + rogueAp.getBssid();
            lastActionSummary = msg;
            try {
                databaseStorage.savePreventionEvent(
                        obs.observationId(),
                        "PROACTIVE_ROAM_LOCKDOWN",
                        "HIGH",
                        msg
                );
            } catch (Exception ignored) {
            }
        }
    }

    public void pollAndEnforceHostWifi() {
        if (!pollRunning.compareAndSet(false, true)) {
            return;
        }
        try {
            HostWifiStatus current = queryWindowsWifiInterface();
            if (!current.connected()) {
                latestStatus = current;
                notifyStatus(current);
                return;
            }

            String ssid = current.ssid();
            String bssid = DetectionEngine.normalizeBssid(current.bssid());

            if (!detectionEngine.isProtectedSsid(ssid)) {
                HostWifiStatus normalStatus = current.withVerdict(
                        SafetyVerdict.UNPROTECTED_NORMAL,
                        "Connected to unlisted SSID"
                );
                latestStatus = normalStatus;
                notifyStatus(normalStatus);
                return;
            }

            if (detectionEngine.isTrustedBssidForSsid(ssid, bssid, current.authentication())) {
                HostWifiStatus safeStatus = current.withVerdict(
                        SafetyVerdict.VERIFIED_SAFE,
                        "Verified hardware BSSID [" + bssid + "]"
                );
                latestStatus = safeStatus;
                notifyStatus(safeStatus);
                return;
            }

            // HOST IS ASSOCIATED WITH AN UNTRUSTED / EVIL TWIN BSSID FOR A PROTECTED SSID!
            List<String> expectedBssids = detectionEngine.getTrustedBssidsForSsid(ssid);

            if (!activeGuardEnabled) {
                HostWifiStatus dangerStatus = current.withVerdict(
                        SafetyVerdict.ROGUE_DETECTED_UNPROTECTED,
                        "Untrusted BSSID " + bssid + " (Expected " + expectedBssids + ")"
                );
                latestStatus = dangerStatus;
                notifyStatus(dangerStatus);
                return;
            }

            long nowMs = System.currentTimeMillis();
            if ((nowMs - lastDisconnectMs) < DISCONNECT_COOLDOWN_MS) {
                return;
            }
            lastDisconnectMs = nowMs;

            // LIVE ACTIVE PREVENTION: Immediately sever connection & lock profile to manual!
            boolean disconnected = executeNetshDisconnect(current.interfaceName());
            setWindowsProfileConnectionMode(ssid, false);
            preventedCountSession++;

            try {
                Toolkit.getDefaultToolkit().beep();
            } catch (Exception ignored) {
            }

            String actionMsg = "PREVENTED LIVE: Disconnected Windows Wi-Fi from Evil Twin '"
                    + ssid + "' [Rogue BSSID " + bssid + ", Expected " + expectedBssids + "]";
            lastActionSummary = actionMsg;

            // Record real rogue observation & CRITICAL prevention event in MySQL
            try {
                AccessPoint hostRogueAp = new AccessPoint();
                hostRogueAp.setSsid(ssid);
                hostRogueAp.setBssid(bssid);
                hostRogueAp.setRssi(current.rssiDbm());
                hostRogueAp.setChannel(current.channel());
                hostRogueAp.setEncryption(current.authentication().toUpperCase(Locale.ROOT).contains("OPEN")
                        ? "OPEN" : "SECURED");
                hostRogueAp.setSource("HOST_GUARD");

                String result = "WARNING - Potential Evil Twin (Host Association Blocked)!";
                long obsId = databaseStorage.saveObservationAndReturnId(hostRogueAp, result);
                coordinator.getApHistory().addObservation(hostRogueAp, result);

                databaseStorage.savePreventionEvent(
                        obsId,
                        "THREAT_PREVENTED_DISCONNECT",
                        "CRITICAL",
                        actionMsg
                );
            } catch (Exception dbEx) {
                System.err.println("Failed logging prevention event: " + dbEx.getMessage());
            }

            HostWifiStatus preventedStatus = new HostWifiStatus(
                    current.interfaceName(),
                    current.adapterDescription(),
                    false,
                    ssid,
                    bssid,
                    current.band(),
                    current.channel(),
                    current.signalPercent(),
                    current.rssiDbm(),
                    current.authentication(),
                    SafetyVerdict.THREAT_PREVENTED,
                    disconnected ? actionMsg : "Attempted disconnect on rogue BSSID " + bssid
            );
            latestStatus = preventedStatus;
            notifyStatus(preventedStatus);

            PreventionAlert alert = new PreventionAlert(
                    ssid,
                    bssid,
                    String.join(", ", expectedBssids),
                    actionMsg,
                    LocalDateTime.now()
            );
            for (Consumer<PreventionAlert> listener : preventionListeners) {
                try {
                    listener.accept(alert);
                } catch (Exception ignored) {
                }
            }

        } catch (Exception e) {
            // Keep running cleanly on transient netsh errors
        } finally {
            pollRunning.set(false);
        }
    }

    public boolean disconnectHostWifiNow(String reason) {
        HostWifiStatus status = latestStatus;
        boolean ok = executeNetshDisconnect(status.interfaceName());
        if (ok) {
            lastActionSummary = "Manual Emergency Disconnect executed: " + reason;
            pollAndEnforceHostWifi();
        }
        return ok;
    }

    public boolean setWindowsProfileConnectionMode(String profileName, boolean autoConnect) {
        if (profileName == null || profileName.isBlank()) {
            return false;
        }
        String mode = autoConnect ? "auto" : "manual";
        List<String> lines = runCommand(
                "netsh", "wlan", "set", "profileparameter",
                "name=" + profileName,
                "connectionmode=" + mode
        );
        boolean success = lines.stream().anyMatch(l ->
                l.toLowerCase(Locale.ROOT).contains("updated successfully"));
        if (success) {
            lastActionSummary = "Windows Wi-Fi profile '" + profileName
                    + "' set to connectionmode=" + mode;
        }
        return success;
    }

    private void optionalDualBandScanTick() {
        if (dualBandHostScanEnabled) {
            scanNearbyViaWindowsAdapter();
        }
    }

    public int scanNearbyViaWindowsAdapter() {
        List<String> lines = runCommand("netsh", "wlan", "show", "networks", "mode=bssid");
        String currentSsid = null;
        String currentAuth = "SECURED";
        String currentBssid = null;
        Integer currentSignalPct = null;
        Integer currentChannel = null;
        int count = 0;

        for (String rawLine : lines) {
            String line = rawLine.trim();
            if (line.startsWith("SSID ") && line.contains(":")) {
                flushHostScannedAp(currentSsid, currentBssid, currentSignalPct, currentChannel, currentAuth);
                currentBssid = null;
                currentSignalPct = null;
                currentChannel = null;
                currentSsid = valueAfterColon(line);
            } else if (line.startsWith("Authentication") && line.contains(":")) {
                String auth = valueAfterColon(line);
                currentAuth = auth.toUpperCase(Locale.ROOT).contains("OPEN") ? "OPEN" : "SECURED";
            } else if (line.startsWith("BSSID ") && line.contains(":")) {
                if (currentSsid != null && currentBssid != null) {
                    if (flushHostScannedAp(currentSsid, currentBssid, currentSignalPct, currentChannel, currentAuth)) {
                        count++;
                    }
                }
                currentBssid = valueAfterColon(line);
                currentSignalPct = null;
                currentChannel = null;
            } else if (line.startsWith("Signal") && line.contains(":") && currentBssid != null) {
                String sig = valueAfterColon(line).replace("%", "").trim();
                try {
                    currentSignalPct = Integer.parseInt(sig);
                } catch (NumberFormatException ignored) {
                    currentSignalPct = 50;
                }
            } else if (line.startsWith("Channel") && line.contains(":") && currentBssid != null) {
                String ch = valueAfterColon(line);
                try {
                    currentChannel = Integer.parseInt(ch);
                } catch (NumberFormatException ignored) {
                    currentChannel = 1;
                }
            }
        }

        if (flushHostScannedAp(currentSsid, currentBssid, currentSignalPct, currentChannel, currentAuth)) {
            count++;
        }
        return count;
    }

    private boolean flushHostScannedAp(
            String ssid,
            String bssid,
            Integer signalPct,
            Integer channel,
            String encryption) {

        if (ssid == null || ssid.isBlank() || bssid == null || bssid.isBlank()) {
            return false;
        }
        int pct = signalPct == null ? 50 : signalPct;
        int approxRssi = Math.max(-95, Math.min(-25, (pct / 2) - 100));

        AccessPoint ap = new AccessPoint();
        ap.setSsid(ssid);
        ap.setBssid(bssid);
        ap.setRssi(approxRssi);
        ap.setChannel(channel == null ? 1 : channel);
        ap.setEncryption(encryption);
        ap.setSource("REAL");

        try {
            coordinator.processObservation(ap, "WINDOWS_WIFI6");
            return true;
        } catch (Exception ignored) {
            return false;
        }
    }

    private boolean executeNetshDisconnect(String interfaceName) {
        List<String> out;
        if (interfaceName != null && !interfaceName.isBlank()) {
            out = runCommand("netsh", "wlan", "disconnect", "interface=" + interfaceName);
        } else {
            out = runCommand("netsh", "wlan", "disconnect");
        }
        return out.stream().anyMatch(l ->
                l.toLowerCase(Locale.ROOT).contains("completed successfully")
                        || l.toLowerCase(Locale.ROOT).contains("disconnected"));
    }

    private HostWifiStatus queryWindowsWifiInterface() {
        List<String> lines = runCommand("netsh", "wlan", "show", "interfaces");

        String name = "Wi-Fi";
        String description = "Windows Wi-Fi Adapter";
        boolean connected = false;
        String ssid = "";
        String bssid = "";
        String band = "";
        int channel = 0;
        int signalPct = 0;
        Integer explicitRssi = null;
        String auth = "";

        for (String raw : lines) {
            String line = raw.trim();
            if (!line.contains(":")) {
                continue;
            }
            String key = line.substring(0, line.indexOf(':')).trim();
            String val = valueAfterColon(line);

            switch (key) {
                case "Name" -> name = val;
                case "Description" -> description = val;
                case "State" -> connected = "connected".equalsIgnoreCase(val);
                case "SSID" -> ssid = val;
                case "AP BSSID", "BSSID" -> bssid = DetectionEngine.normalizeBssid(val);
                case "Band" -> band = val;
                case "Channel" -> {
                    try {
                        channel = Integer.parseInt(val);
                    } catch (NumberFormatException ignored) {
                    }
                }
                case "Signal" -> {
                    try {
                        signalPct = Integer.parseInt(val.replace("%", "").trim());
                    } catch (NumberFormatException ignored) {
                    }
                }
                case "Rssi", "RSSI" -> {
                    try {
                        explicitRssi = Integer.parseInt(val);
                    } catch (NumberFormatException ignored) {
                    }
                }
                case "Authentication" -> auth = val;
                default -> {
                }
            }
        }

        int rssi = explicitRssi != null ? explicitRssi : ((signalPct / 2) - 100);
        if (!connected) {
            return new HostWifiStatus(
                    name, description, false, "", "", "", 0, 0, -100, "",
                    SafetyVerdict.DISCONNECTED,
                    lastActionSummary
            );
        }

        return new HostWifiStatus(
                name, description, true, ssid, bssid, band, channel, signalPct, rssi, auth,
                SafetyVerdict.UNPROTECTED_NORMAL,
                "Connected"
        );
    }

    private static String valueAfterColon(String line) {
        int idx = line.indexOf(':');
        return idx < 0 ? "" : line.substring(idx + 1).trim();
    }

    private static List<String> runCommand(String... command) {
        List<String> lines = new ArrayList<>();
        try {
            ProcessBuilder pb = new ProcessBuilder(command);
            pb.redirectErrorStream(true);
            Process process = pb.start();
            try (BufferedReader reader = new BufferedReader(
                    new InputStreamReader(process.getInputStream(), StandardCharsets.UTF_8))) {
                String line;
                while ((line = reader.readLine()) != null) {
                    lines.add(line);
                }
            }
            process.waitFor(4, TimeUnit.SECONDS);
        } catch (Exception ignored) {
        }
        return lines;
    }

    private void notifyStatus(HostWifiStatus status) {
        for (Consumer<HostWifiStatus> listener : statusListeners) {
            try {
                listener.accept(status);
            } catch (Exception ignored) {
            }
        }
    }

    public record HostWifiStatus(
            String interfaceName,
            String adapterDescription,
            boolean connected,
            String ssid,
            String bssid,
            String band,
            int channel,
            int signalPercent,
            int rssiDbm,
            String authentication,
            SafetyVerdict safetyVerdict,
            String detailMessage
    ) {
        public static HostWifiStatus disconnected(String msg) {
            return new HostWifiStatus("Wi-Fi", "Windows Wi-Fi Adapter", false,
                    "", "", "", 0, 0, -100, "", SafetyVerdict.DISCONNECTED, msg);
        }

        public HostWifiStatus withVerdict(SafetyVerdict verdict, String msg) {
            return new HostWifiStatus(interfaceName, adapterDescription, connected,
                    ssid, bssid, band, channel, signalPercent, rssiDbm, authentication,
                    verdict, msg);
        }
    }

    public record PreventionAlert(
            String ssid,
            String rogueBssid,
            String expectedBssid,
            String actionTaken,
            LocalDateTime timestamp
    ) {}
}
