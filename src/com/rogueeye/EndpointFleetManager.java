package com.rogueeye;

import java.time.Duration;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;

public class EndpointFleetManager {

    private static final long OFFLINE_TIMEOUT_SECONDS = 20L;

    private final ConcurrentHashMap<String, ClientDeviceState> devices =
            new ConcurrentHashMap<>();
    private final ConcurrentHashMap<String, String> pendingCommands =
            new ConcurrentHashMap<>();
    private final AtomicLong policyVersion = new AtomicLong(1);

    public long getPolicyVersion() {
        return policyVersion.get();
    }

    public long incrementPolicyVersion() {
        return policyVersion.incrementAndGet();
    }

    public void queueCommand(String deviceId, String command) {
        if (deviceId == null || deviceId.isBlank() || command == null || command.isBlank()) {
            return;
        }
        String id = deviceId.trim();
        String cmd = command.trim().toUpperCase(Locale.ROOT);
        pendingCommands.put(id, cmd);
        devices.computeIfPresent(id, (k, existing) -> new ClientDeviceState(
                existing.deviceId(),
                existing.deviceName(),
                existing.ipAddress(),
                existing.osName(),
                existing.connected(),
                existing.ssid(),
                existing.bssid(),
                existing.channel(),
                existing.rssiDbm(),
                existing.verdict(),
                "Remote command queued: " + cmd,
                existing.policyVersion(),
                existing.lastSeen()
        ));
    }

    public String pollCommand(String deviceId) {
        if (deviceId == null || deviceId.isBlank()) {
            return "";
        }
        String cmd = pendingCommands.remove(deviceId.trim());
        return cmd == null ? "" : cmd;
    }

    public boolean hasPendingCommand(String deviceId) {
        return deviceId != null && pendingCommands.containsKey(deviceId.trim());
    }

    public ClientDeviceState recordHeartbeat(ClientHeartbeatPayload payload, String remoteIp) {
        String id = (payload.deviceId() == null || payload.deviceId().isBlank())
                ? (payload.deviceName() == null || payload.deviceName().isBlank() ? remoteIp : payload.deviceName())
                : payload.deviceId().trim();

        String name = (payload.deviceName() == null || payload.deviceName().isBlank())
                ? id
                : payload.deviceName().trim();

        String os = (payload.osName() == null || payload.osName().isBlank())
                ? "Windows"
                : payload.osName().trim();

        String ssid = payload.ssid() == null ? "" : payload.ssid().trim();
        String bssid = DetectionEngine.normalizeBssid(payload.bssid());
        String verdict = (payload.verdict() == null || payload.verdict().isBlank())
                ? "DISCONNECTED"
                : payload.verdict().trim().toUpperCase(Locale.ROOT);
        String lastAction = payload.lastAction() == null ? "" : payload.lastAction().trim();

        ClientDeviceState state = new ClientDeviceState(
                id,
                name,
                remoteIp == null ? "local" : remoteIp,
                os,
                payload.connected(),
                ssid,
                bssid,
                payload.channel(),
                payload.rssiDbm(),
                verdict,
                lastAction,
                payload.policyVersion(),
                LocalDateTime.now()
        );
        devices.put(id, state);
        return state;
    }

    public List<ClientDeviceState> getAllDevices() {
        List<ClientDeviceState> list = new ArrayList<>(devices.values());
        list.sort(Comparator.comparing(ClientDeviceState::deviceName, String.CASE_INSENSITIVE_ORDER));
        return list;
    }

    public List<Map<String, Object>> getAllDevicesAsMaps() {
        LocalDateTime now = LocalDateTime.now();
        List<Map<String, Object>> out = new ArrayList<>();
        for (ClientDeviceState d : getAllDevices()) {
            boolean online = Duration.between(d.lastSeen(), now).getSeconds() <= OFFLINE_TIMEOUT_SECONDS;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("deviceId", d.deviceId());
            m.put("deviceName", d.deviceName());
            m.put("ipAddress", d.ipAddress());
            m.put("osName", d.osName());
            m.put("online", online);
            m.put("connected", d.connected());
            m.put("ssid", d.ssid());
            m.put("bssid", d.bssid());
            m.put("channel", d.channel());
            m.put("rssiDbm", d.rssiDbm());
            m.put("verdict", online ? d.verdict() : "OFFLINE");
            m.put("lastAction", d.lastAction());
            m.put("policyVersion", d.policyVersion());
            m.put("lastSeen", d.lastSeen().toString());
            out.add(m);
        }
        return out;
    }

    public static boolean isOnline(ClientDeviceState d) {
        if (d == null || d.lastSeen() == null) {
            return false;
        }
        return Duration.between(d.lastSeen(), LocalDateTime.now()).getSeconds() <= OFFLINE_TIMEOUT_SECONDS;
    }

    public record ClientHeartbeatPayload(
            String deviceId,
            String deviceName,
            String osName,
            boolean connected,
            String ssid,
            String bssid,
            int channel,
            int rssiDbm,
            String verdict,
            String lastAction,
            long policyVersion,
            boolean newPreventionEvent
    ) {}

    public record ClientDeviceState(
            String deviceId,
            String deviceName,
            String ipAddress,
            String osName,
            boolean connected,
            String ssid,
            String bssid,
            int channel,
            int rssiDbm,
            String verdict,
            String lastAction,
            long policyVersion,
            LocalDateTime lastSeen
    ) {}
}
