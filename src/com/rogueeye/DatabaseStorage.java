package com.rogueeye;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.LocalDateTime;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;

public class DatabaseStorage {

    private static final long EVENT_DEDUP_COOLDOWN_MS = 60_000L;
    private final ConcurrentHashMap<String, Long> recentWarningEvents =
            new ConcurrentHashMap<>();

    private volatile String storageMode = "MYSQL";
    private final AtomicLong memoryObsSeq = new AtomicLong(1);
    private final AtomicLong memoryEvtSeq = new AtomicLong(1);
    private final Set<String> memoryUniqueAps = ConcurrentHashMap.newKeySet();
    private final Deque<Map<String, Object>> memoryObservations = new ArrayDeque<>(512);
    private final Deque<Map<String, Object>> memoryEvents = new ArrayDeque<>(256);
    private final AtomicLong memTotalObs = new AtomicLong(0);
    private final AtomicLong memRealObs = new AtomicLong(0);
    private final AtomicLong memTestObs = new AtomicLong(0);
    private final AtomicLong memTrustedObs = new AtomicLong(0);
    private final AtomicLong memNormalObs = new AtomicLong(0);
    private final AtomicLong memSuspiciousObs = new AtomicLong(0);
    private final AtomicLong memPreventedEvents = new AtomicLong(0);

    public String getStorageMode() {
        return storageMode;
    }

    // ==========================================
    // SAVE WIFI OBSERVATION
    // ==========================================

    public void saveObservation(
            AccessPoint ap,
            String detectionResult) throws SQLException {
        saveObservationAndReturnId(ap, detectionResult);
    }

    public long saveObservationAndReturnId(
            AccessPoint ap,
            String detectionResult) throws SQLException {

        String insertAP = """
            INSERT INTO access_points
            (ssid, bssid, channel, encryption)
            VALUES (?, ?, ?, ?)
            ON DUPLICATE KEY UPDATE
            channel = VALUES(channel),
            encryption = VALUES(encryption),
            last_seen = CURRENT_TIMESTAMP
            """;

        String findAP = """
            SELECT id FROM access_points
            WHERE bssid = ? AND ssid = ?
            """;

        String insertObservation = """
            INSERT INTO observations
            (access_point_id, rssi, detection_result, observation_source)
            VALUES (?, ?, ?, ?)
            """;

        String insertEvent = """
            INSERT INTO detection_events
            (observation_id, event_type, severity, message)
            VALUES (?, ?, ?, ?)
            """;

        String cleanSsid = truncate(ap.getSsid(), 32);
        String cleanBssid = truncate(ap.getBssid().trim().toUpperCase(Locale.ROOT), 17);
        String cleanEnc = truncate(ap.getEncryption() == null ? "UNKNOWN" : ap.getEncryption(), 32);
        String cleanResult = truncate(detectionResult, 150);
        String cleanSource = truncate(ap.getSource() == null ? "REAL" : ap.getSource(), 30);

        try (Connection connection = DatabaseConnection.getConnection()) {

            connection.setAutoCommit(false);

            try {
                // Step 1: Insert or update access point
                try (PreparedStatement ps = connection.prepareStatement(insertAP)) {
                    ps.setString(1, cleanSsid);
                    ps.setString(2, cleanBssid);
                    ps.setInt(3, ap.getChannel());
                    ps.setString(4, cleanEnc);
                    ps.executeUpdate();
                }

                // Step 2: Retrieve access point ID
                long accessPointId;
                try (PreparedStatement ps = connection.prepareStatement(findAP)) {
                    ps.setString(1, cleanBssid);
                    ps.setString(2, cleanSsid);
                    try (ResultSet rs = ps.executeQuery()) {
                        if (!rs.next()) {
                            throw new SQLException("Access point ID not found");
                        }
                        accessPointId = rs.getLong("id");
                    }
                }

                // Step 3: Insert observation
                long observationId;
                try (PreparedStatement ps = connection.prepareStatement(
                        insertObservation,
                        PreparedStatement.RETURN_GENERATED_KEYS)) {

                    ps.setLong(1, accessPointId);
                    ps.setInt(2, ap.getRssi());
                    ps.setString(3, cleanResult);
                    ps.setString(4, cleanSource);
                    ps.executeUpdate();

                    try (ResultSet keys = ps.getGeneratedKeys()) {
                        if (!keys.next()) {
                            throw new SQLException("Observation ID not generated");
                        }
                        observationId = keys.getLong(1);
                    }
                }

                // Step 4: Store potential Evil Twin event (deduplicated per SSID+BSSID for 60s)
                if (cleanResult != null &&
                        cleanResult.startsWith("WARNING - Potential Evil Twin")) {

                    String eventKey = cleanSsid + "|" + cleanBssid;
                    long nowMs = System.currentTimeMillis();
                    Long prevMs = recentWarningEvents.get(eventKey);
                    if (prevMs == null || (nowMs - prevMs) >= EVENT_DEDUP_COOLDOWN_MS) {
                        recentWarningEvents.put(eventKey, nowMs);
                        try (PreparedStatement ps = connection.prepareStatement(insertEvent)) {
                            ps.setLong(1, observationId);
                            ps.setString(2, "POTENTIAL_EVIL_TWIN");
                            ps.setString(3, "HIGH");
                            ps.setString(4, truncate(cleanResult, 255));
                            ps.executeUpdate();
                        }
                    }
                }

                // Step 5: Commit transaction
                connection.commit();
                storageMode = "MYSQL";
                recordMemoryObservation(ap, cleanSsid, cleanBssid, cleanEnc, cleanResult, cleanSource, false);
                return observationId;

            } catch (SQLException e) {
                connection.rollback();
                throw e;
            } finally {
                connection.setAutoCommit(true);
            }
        } catch (SQLException dbUnavailable) {
            storageMode = "MEMORY_FALLBACK";
            return recordMemoryObservation(ap, cleanSsid, cleanBssid, cleanEnc, cleanResult, cleanSource, true);
        }
    }

    private long recordMemoryObservation(
            AccessPoint ap,
            String cleanSsid,
            String cleanBssid,
            String cleanEnc,
            String cleanResult,
            String cleanSource,
            boolean generateEvent) {
        long obsId = memoryObsSeq.getAndIncrement();
        memoryUniqueAps.add(cleanBssid + "|" + cleanSsid);
        memTotalObs.incrementAndGet();
        if ("REAL".equalsIgnoreCase(cleanSource) || "HOST_GUARD".equalsIgnoreCase(cleanSource) || "ESP32_AP".equalsIgnoreCase(cleanSource)) {
            memRealObs.incrementAndGet();
        } else {
            memTestObs.incrementAndGet();
        }
        if (cleanResult != null) {
            if (cleanResult.startsWith("TRUSTED")) memTrustedObs.incrementAndGet();
            else if (cleanResult.startsWith("WARNING")) memSuspiciousObs.incrementAndGet();
            else memNormalObs.incrementAndGet();
        }

        Map<String, Object> row = new LinkedHashMap<>();
        row.put("observationId", obsId);
        row.put("ssid", cleanSsid);
        row.put("bssid", cleanBssid);
        row.put("rssi", ap.getRssi());
        row.put("channel", ap.getChannel());
        row.put("encryption", cleanEnc);
        row.put("detectionResult", cleanResult);
        row.put("source", cleanSource);
        row.put("observedAt", LocalDateTime.now().toString());
        synchronized (memoryObservations) {
            if (memoryObservations.size() >= 300) {
                memoryObservations.removeLast();
            }
            memoryObservations.addFirst(row);
        }

        if (generateEvent && cleanResult != null && cleanResult.startsWith("WARNING - Potential Evil Twin")) {
            String eventKey = cleanSsid + "|" + cleanBssid;
            long nowMs = System.currentTimeMillis();
            Long prevMs = recentWarningEvents.get(eventKey);
            if (prevMs == null || (nowMs - prevMs) >= EVENT_DEDUP_COOLDOWN_MS) {
                recentWarningEvents.put(eventKey, nowMs);
                recordMemoryEvent(cleanSsid, cleanBssid, "POTENTIAL_EVIL_TWIN", "HIGH", cleanResult);
            }
        }
        return obsId;
    }

    private void recordMemoryEvent(String ssid, String bssid, String eventType, String severity, String message) {
        if (eventType != null && (eventType.contains("PREVENTED") || eventType.contains("LOCKDOWN"))) {
            memPreventedEvents.incrementAndGet();
        }
        Map<String, Object> ev = new LinkedHashMap<>();
        ev.put("eventId", memoryEvtSeq.getAndIncrement());
        ev.put("eventType", eventType);
        ev.put("severity", severity);
        ev.put("message", message);
        ev.put("ssid", ssid);
        ev.put("bssid", bssid);
        ev.put("createdAt", LocalDateTime.now().toString());
        synchronized (memoryEvents) {
            if (memoryEvents.size() >= 150) {
                memoryEvents.removeLast();
            }
            memoryEvents.addFirst(ev);
        }
    }

    // ==========================================
    // RECORD LIVE PREVENTION ACTION
    // ==========================================

    public void savePreventionEvent(
            long observationId,
            String eventType,
            String severity,
            String message) throws SQLException {

        String sql = """
            INSERT INTO detection_events
            (observation_id, event_type, severity, message)
            VALUES (?, ?, ?, ?)
            """;

        try (Connection connection = DatabaseConnection.getConnection();
             PreparedStatement ps = connection.prepareStatement(sql)) {

            ps.setLong(1, observationId);
            ps.setString(2, truncate(eventType, 100));
            ps.setString(3, truncate(severity, 30));
            ps.setString(4, truncate(message, 255));
            ps.executeUpdate();
            storageMode = "MYSQL";
        } catch (SQLException dbUnavailable) {
            storageMode = "MEMORY_FALLBACK";
            recordMemoryEvent("ROGUEEYE", "LOCAL", eventType, severity, message);
        }
    }

    // ==========================================
    // DASHBOARD STATISTICS
    // ==========================================

    public Map<String, Object> getDashboardStats() throws SQLException {

        String sql = """
            SELECT
                COUNT(*) AS total_observations,
                COALESCE(SUM(CASE
                    WHEN observation_source IN ('REAL', 'HOST_GUARD')
                    THEN 1 ELSE 0
                END), 0) AS real_observations,
                COALESCE(SUM(CASE
                    WHEN observation_source IN ('TEST', 'SIMULATION')
                    THEN 1 ELSE 0
                END), 0) AS test_observations,
                COALESCE(SUM(CASE
                    WHEN detection_result LIKE 'TRUSTED%'
                    THEN 1 ELSE 0
                END), 0) AS trusted_observations,
                COALESCE(SUM(CASE
                    WHEN detection_result LIKE 'NORMAL%'
                    THEN 1 ELSE 0
                END), 0) AS normal_observations,
                COALESCE(SUM(CASE
                    WHEN detection_result LIKE 'WARNING%'
                    THEN 1 ELSE 0
                END), 0) AS suspicious_observations
            FROM observations
            """;

        String apCountSql = """
            SELECT COUNT(*) AS total_access_points
            FROM access_points
            """;

        String preventedCountSql = """
            SELECT COUNT(*) AS prevented_events
            FROM detection_events
            WHERE event_type LIKE '%PREVENTED%'
               OR event_type LIKE '%LOCKDOWN%'
            """;

        Map<String, Object> stats = new LinkedHashMap<>();

        try (Connection connection = DatabaseConnection.getConnection()) {

            try (PreparedStatement ps = connection.prepareStatement(sql);
                 ResultSet rs = ps.executeQuery()) {

                if (rs.next()) {
                    stats.put("totalObservations", rs.getLong("total_observations"));
                    stats.put("realObservations", rs.getLong("real_observations"));
                    stats.put("testObservations", rs.getLong("test_observations"));
                    stats.put("trustedObservations", rs.getLong("trusted_observations"));
                    stats.put("normalObservations", rs.getLong("normal_observations"));
                    stats.put("suspiciousObservations", rs.getLong("suspicious_observations"));
                }
            }

            try (PreparedStatement ps = connection.prepareStatement(apCountSql);
                 ResultSet rs = ps.executeQuery()) {

                if (rs.next()) {
                    stats.put("totalAccessPoints", rs.getLong("total_access_points"));
                }
            }

            try (PreparedStatement ps = connection.prepareStatement(preventedCountSql);
                 ResultSet rs = ps.executeQuery()) {

                if (rs.next()) {
                    stats.put("preventedEvents", rs.getLong("prevented_events"));
                }
            }
            storageMode = "MYSQL";
        } catch (SQLException dbUnavailable) {
            storageMode = "MEMORY_FALLBACK";
            stats.put("totalObservations", memTotalObs.get());
            stats.put("realObservations", memRealObs.get());
            stats.put("testObservations", memTestObs.get());
            stats.put("trustedObservations", memTrustedObs.get());
            stats.put("normalObservations", memNormalObs.get());
            stats.put("suspiciousObservations", memSuspiciousObs.get());
            stats.put("totalAccessPoints", (long) memoryUniqueAps.size());
            stats.put("preventedEvents", memPreventedEvents.get());
        }

        return stats;
    }

    // ==========================================
    // RECENT WIFI OBSERVATIONS
    // ==========================================

    public List<Map<String, Object>> getRecentObservations(int limit) throws SQLException {

        limit = Math.max(1, Math.min(limit, 200));

        String sql = """
            SELECT
                o.id AS observation_id,
                ap.ssid,
                ap.bssid,
                o.rssi,
                ap.channel,
                ap.encryption,
                o.detection_result,
                o.observation_source,
                o.observed_at
            FROM observations o
            JOIN access_points ap
                ON o.access_point_id = ap.id
            ORDER BY o.id DESC
            LIMIT ?
            """;

        List<Map<String, Object>> observations = new ArrayList<>();

        try (Connection connection = DatabaseConnection.getConnection();
             PreparedStatement ps = connection.prepareStatement(sql)) {

            ps.setInt(1, limit);

            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    Map<String, Object> row = new LinkedHashMap<>();
                    row.put("observationId", rs.getLong("observation_id"));
                    row.put("ssid", rs.getString("ssid"));
                    row.put("bssid", rs.getString("bssid"));
                    row.put("rssi", rs.getInt("rssi"));
                    row.put("channel", rs.getInt("channel"));
                    row.put("encryption", rs.getString("encryption"));
                    row.put("detectionResult", rs.getString("detection_result"));
                    row.put("source", rs.getString("observation_source"));

                    Timestamp timestamp = rs.getTimestamp("observed_at");
                    row.put("observedAt", timestamp == null ? null : timestamp.toString());

                    observations.add(row);
                }
            }
            storageMode = "MYSQL";
        } catch (SQLException dbUnavailable) {
            storageMode = "MEMORY_FALLBACK";
            synchronized (memoryObservations) {
                int i = 0;
                for (Map<String, Object> row : memoryObservations) {
                    if (i++ >= limit) break;
                    observations.add(row);
                }
            }
        }

        return observations;
    }

    // ==========================================
    // DETECTION & PREVENTION EVENT HISTORY
    // ==========================================

    public List<Map<String, Object>> getDetectionEvents(int limit) throws SQLException {

        limit = Math.max(1, Math.min(limit, 200));

        String sql = """
            SELECT
                de.id AS event_id,
                de.event_type,
                de.severity,
                de.message,
                de.created_at,
                ap.ssid,
                ap.bssid
            FROM detection_events de
            JOIN observations o
                ON de.observation_id = o.id
            JOIN access_points ap
                ON o.access_point_id = ap.id
            ORDER BY de.id DESC
            LIMIT ?
            """;

        List<Map<String, Object>> events = new ArrayList<>();

        try (Connection connection = DatabaseConnection.getConnection();
             PreparedStatement ps = connection.prepareStatement(sql)) {

            ps.setInt(1, limit);

            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    Map<String, Object> row = new LinkedHashMap<>();
                    row.put("eventId", rs.getLong("event_id"));
                    row.put("eventType", rs.getString("event_type"));
                    row.put("severity", rs.getString("severity"));
                    row.put("message", rs.getString("message"));
                    row.put("ssid", rs.getString("ssid"));
                    row.put("bssid", rs.getString("bssid"));

                    Timestamp timestamp = rs.getTimestamp("created_at");
                    row.put("createdAt", timestamp == null ? null : timestamp.toString());

                    events.add(row);
                }
            }
            storageMode = "MYSQL";
        } catch (SQLException dbUnavailable) {
            storageMode = "MEMORY_FALLBACK";
            synchronized (memoryEvents) {
                int i = 0;
                for (Map<String, Object> row : memoryEvents) {
                    if (i++ >= limit) break;
                    events.add(row);
                }
            }
        }

        return events;
    }

    // ==========================================
    // CHANNEL DISTRIBUTION FOR CHARTS
    // ==========================================

    public Map<Integer, Long> getChannelDistribution() throws SQLException {
        String sql = """
            SELECT channel, COUNT(*) AS ap_count
            FROM access_points
            WHERE channel IS NOT NULL AND channel > 0
            GROUP BY channel
            ORDER BY channel ASC
            """;

        Map<Integer, Long> distribution = new LinkedHashMap<>();
        try (Connection connection = DatabaseConnection.getConnection();
             PreparedStatement ps = connection.prepareStatement(sql);
             ResultSet rs = ps.executeQuery()) {

            while (rs.next()) {
                distribution.put(rs.getInt("channel"), rs.getLong("ap_count"));
            }
            storageMode = "MYSQL";
        } catch (SQLException dbUnavailable) {
            storageMode = "MEMORY_FALLBACK";
            synchronized (memoryObservations) {
                for (Map<String, Object> row : memoryObservations) {
                    Object chObj = row.get("channel");
                    if (chObj instanceof Number n && n.intValue() > 0) {
                        distribution.merge(n.intValue(), 1L, Long::sum);
                    }
                }
            }
        }
        return distribution;
    }

    private static String truncate(String value, int maxLen) {
        if (value == null) {
            return null;
        }
        return value.length() <= maxLen ? value : value.substring(0, maxLen);
    }
}
