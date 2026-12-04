
package com.rogueeye;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;

public class APHistory {

    private final HashMap<String, AccessPointRecord> accessPoints =
            new HashMap<>();

    private final ArrayList<AccessPointRecord> observations =
            new ArrayList<>();

    public synchronized void addObservation(
            AccessPoint ap, String detectionResult) {

        String bssid = ap.getBssid().toUpperCase();
        LocalDateTime now = LocalDateTime.now();

        AccessPointRecord existing = accessPoints.get(bssid);

        int seenCount = 1;
        LocalDateTime firstSeen = now;

        if (existing != null) {
            seenCount = existing.getSeenCount() + 1;
            firstSeen = LocalDateTime.parse(existing.getFirstSeen());
        }

        AccessPointRecord record = new AccessPointRecord(
                ap.getSsid(),
                bssid,
                ap.getRssi(),
                ap.getChannel(),
                ap.getEncryption(),
                ap.getSource(),
                detectionResult,
                seenCount,
                firstSeen.toString(),
                now.toString()
        );

        accessPoints.put(bssid, record);
        observations.add(record);
        if (observations.size() > 500) {
            observations.removeFirst();
        }
    }

    public synchronized List<AccessPointRecord> getLatestAccessPoints() {
        return new ArrayList<>(accessPoints.values());
    }

    public synchronized List<AccessPointRecord> getObservations() {
        return new ArrayList<>(observations);
    }

    public synchronized int getUniqueAccessPointCount() {
        return accessPoints.size();
    }

    public synchronized int getTotalObservationCount() {
        return observations.size();
    }

    public static class AccessPointRecord {

        private String ssid;
        private String bssid;
        private int rssi;
        private int channel;
        private String encryption;
        private String source;
        private String detectionResult;
        private int seenCount;
        private String firstSeen;
        private String lastSeen;

        public AccessPointRecord() {
        }

        public AccessPointRecord(
                String ssid,
                String bssid,
                int rssi,
                int channel,
                String encryption,
                String source,
                String detectionResult,
                int seenCount,
                String firstSeen,
                String lastSeen) {

            this.ssid = ssid;
            this.bssid = bssid;
            this.rssi = rssi;
            this.channel = channel;
            this.encryption = encryption;
            this.source = source;
            this.detectionResult = detectionResult;
            this.seenCount = seenCount;
            this.firstSeen = firstSeen;
            this.lastSeen = lastSeen;
        }

        public String getSsid() { return ssid; }
        public String getBssid() { return bssid; }
        public int getRssi() { return rssi; }
        public int getChannel() { return channel; }
        public String getEncryption() { return encryption; }
        public String getSource() { return source; }
        public String getDetectionResult() { return detectionResult; }
        public int getSeenCount() { return seenCount; }
        public String getFirstSeen() { return firstSeen; }
        public String getLastSeen() { return lastSeen; }
    }
}
