package com.rogueeye;

import java.sql.SQLException;
import java.time.LocalDateTime;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.Consumer;

public class ObservationCoordinator {

    private static final long DEDUP_WINDOW_MS = 2500L;

    private final DetectionEngine detectionEngine;
    private final APHistory apHistory;
    private final DatabaseStorage databaseStorage;

    private final ConcurrentHashMap<String, Long> recentBeaconTimestamps =
            new ConcurrentHashMap<>();

    private final CopyOnWriteArrayList<Consumer<ProcessedObservation>> listeners =
            new CopyOnWriteArrayList<>();

    private volatile WifiProtectionService protectionService;
    private volatile LocalDateTime lastHttpScanTime;
    private volatile LocalDateTime lastSerialScanTime;

    public ObservationCoordinator(
            DetectionEngine detectionEngine,
            APHistory apHistory,
            DatabaseStorage databaseStorage) {
        this.detectionEngine = detectionEngine;
        this.apHistory = apHistory;
        this.databaseStorage = databaseStorage;
    }

    public void setProtectionService(WifiProtectionService protectionService) {
        this.protectionService = protectionService;
    }

    public DetectionEngine getDetectionEngine() {
        return detectionEngine;
    }

    public APHistory getApHistory() {
        return apHistory;
    }

    public DatabaseStorage getDatabaseStorage() {
        return databaseStorage;
    }

    public LocalDateTime getLastHttpScanTime() {
        return lastHttpScanTime;
    }

    public LocalDateTime getLastSerialScanTime() {
        return lastSerialScanTime;
    }

    public void addListener(Consumer<ProcessedObservation> listener) {
        if (listener != null) {
            listeners.add(listener);
        }
    }

    public ProcessedObservation processObservation(AccessPoint ap, String transportChannel)
            throws SQLException {

        if (ap.getSsid() == null || ap.getSsid().isBlank()
                || ap.getBssid() == null || ap.getBssid().isBlank()) {
            throw new IllegalArgumentException("SSID and BSSID are required");
        }

        ap.setSsid(ap.getSsid().trim());
        ap.setBssid(DetectionEngine.normalizeBssid(ap.getBssid()));

        if (ap.getSource() == null || ap.getSource().isBlank()) {
            ap.setSource("REAL");
        } else {
            ap.setSource(ap.getSource().trim().toUpperCase(Locale.ROOT));
        }

        if (ap.getEncryption() == null || ap.getEncryption().isBlank()) {
            ap.setEncryption("SECURED");
        }

        if ("HTTP".equalsIgnoreCase(transportChannel)) {
            lastHttpScanTime = LocalDateTime.now();
        } else if ("SERIAL".equalsIgnoreCase(transportChannel)) {
            lastSerialScanTime = LocalDateTime.now();
        }

        // Prevent duplicate insert if ESP32 reports the exact same AP via both USB Serial & HTTP simultaneously
        String dedupKey = ap.getSsid() + "|" + ap.getBssid() + "|" + ap.getSource();
        long nowMs = System.currentTimeMillis();
        Long lastMs = recentBeaconTimestamps.put(dedupKey, nowMs);
        if (lastMs != null && (nowMs - lastMs) < DEDUP_WINDOW_MS
                && !"HOST_GUARD".equalsIgnoreCase(ap.getSource())) {
            String cachedResult = detectionEngine.analyze(ap);
            return new ProcessedObservation(-1L, ap, cachedResult, transportChannel, LocalDateTime.now());
        }

        String result = detectionEngine.analyze(ap);
        long observationId = databaseStorage.saveObservationAndReturnId(ap, result);
        apHistory.addObservation(ap, result);

        ProcessedObservation processed = new ProcessedObservation(
                observationId,
                ap,
                result,
                transportChannel,
                LocalDateTime.now()
        );

        WifiProtectionService guard = this.protectionService;
        if (guard != null) {
            guard.onAirspaceObservation(processed);
        }

        for (Consumer<ProcessedObservation> listener : listeners) {
            try {
                listener.accept(processed);
            } catch (Exception ignored) {
            }
        }

        return processed;
    }

    public List<APHistory.AccessPointRecord> getLiveAirspaceRecords() {
        return apHistory.getLatestAccessPoints();
    }

    public record ProcessedObservation(
            long observationId,
            AccessPoint accessPoint,
            String detectionResult,
            String transportChannel,
            LocalDateTime timestamp
    ) {}
}
