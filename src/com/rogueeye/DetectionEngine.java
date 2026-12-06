package com.rogueeye;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;

public class DetectionEngine {

    private static final Path PROFILES_FILE = Path.of("trusted_profiles.json");

    private static final String DEFAULT_TRUSTED_SSID = "Tharun's F16";
    private static final String DEFAULT_TRUSTED_BSSID = "D6:28:EB:E8:C5:0D";

    private final ObjectMapper mapper = new ObjectMapper()
            .enable(SerializationFeature.INDENT_OUTPUT);

    private final CopyOnWriteArrayList<TrustedProfile> trustedProfiles =
            new CopyOnWriteArrayList<>();

    public DetectionEngine() {
        loadProfiles();
        if (trustedProfiles.isEmpty()) {
            trustedProfiles.add(new TrustedProfile(
                    DEFAULT_TRUSTED_SSID,
                    DEFAULT_TRUSTED_BSSID,
                    "SECURED",
                    false,
                    Set.of()
            ));
            saveProfiles();
        }
    }

    public String analyze(AccessPoint ap) {
        if (ap == null) {
            return "NORMAL - Unrelated access point";
        }

        if ("SIMULATION".equalsIgnoreCase(ap.getSource())) {
            return "SIMULATION - Test observation received";
        }

        String ssid = ap.getSsid() == null ? "" : ap.getSsid().trim();
        String bssid = normalizeBssid(ap.getBssid());
        String encryption = ap.getEncryption() == null ? "" : ap.getEncryption().trim();

        List<TrustedProfile> matchingSsidProfiles = getProfilesForSsid(ssid);
        if (matchingSsidProfiles.isEmpty()) {
            return "NORMAL - Unrelated access point";
        }

        if (isAuthorizedForProfiles(matchingSsidProfiles, bssid, encryption)) {
            boolean exactBssid = matchingSsidProfiles.stream()
                    .anyMatch(p -> p.getBssid().equalsIgnoreCase(bssid));
            return exactBssid
                    ? "TRUSTED - Original access point verified"
                    : "TRUSTED - Verified mesh / dual-band twin AP";
        }

        // Determine specific reason why this same-SSID AP failed verification
        boolean encMismatch = matchingSsidProfiles.stream()
                .anyMatch(p -> isEncryptionMismatched(p.getExpectedEncryption(), encryption));
        if (encMismatch) {
            return "WARNING - Potential Evil Twin (Security Mismatch)!";
        }

        if (isLocallyAdministeredMac(bssid) && matchingSsidProfiles.stream().anyMatch(TrustedProfile::isAllowMeshSiblings)) {
            return "WARNING - Potential Evil Twin (Unauthorized Hotspot MAC)!";
        }

        return "WARNING - Potential Evil Twin. Investigate!";
    }

    public boolean isTrustedBssidForSsid(String ssid, String bssid) {
        return isTrustedBssidForSsid(ssid, bssid, null);
    }

    public boolean isTrustedBssidForSsid(String ssid, String bssid, String observedEncryption) {
        if (ssid == null || bssid == null) {
            return false;
        }
        List<TrustedProfile> profiles = getProfilesForSsid(ssid.trim());
        if (profiles.isEmpty()) {
            return false;
        }
        return isAuthorizedForProfiles(profiles, normalizeBssid(bssid), observedEncryption);
    }

    private boolean isAuthorizedForProfiles(
            List<TrustedProfile> profiles,
            String candidateBssid,
            String observedEncryption) {

        if (candidateBssid == null || candidateBssid.isBlank()) {
            return false;
        }

        for (TrustedProfile profile : profiles) {
            boolean encConflict = observedEncryption != null
                    && !observedEncryption.isBlank()
                    && isEncryptionMismatched(profile.getExpectedEncryption(), observedEncryption);

            // 1. Exact BSSID match
            if (profile.getBssid().equalsIgnoreCase(candidateBssid)) {
                return !encConflict;
            }

            // 2. Dual-band radio twin on the exact same physical router/phone (shares first 5 octets XX:XX:XX:XX:XX:??)
            if (isSameDeviceDualBandRadio(profile.getBssid(), candidateBssid) && !encConflict) {
                return true;
            }

            // 3. Enterprise / Campus Multi-AP Mesh Sibling:
            // Allowed ONLY when allowMeshSiblings=true, candidate has a globally unique burned-in hardware MAC
            // (not a locally-administered phone/software hotspot MAC!), matches an enrolled vendor OUI prefix,
            // and has no encryption conflict.
            if (profile.isAllowMeshSiblings()
                    && !encConflict
                    && !isLocallyAdministeredMac(candidateBssid)) {
                String candOui = extractOuiPrefix(candidateBssid);
                if (!candOui.isEmpty() && profile.getTrustedOuis().contains(candOui)) {
                    return true;
                }
            }
        }
        return false;
    }

    private boolean isEncryptionMismatched(String expected, String observed) {
        if (expected == null || expected.isBlank() || "ANY".equalsIgnoreCase(expected)
                || observed == null || observed.isBlank()) {
            return false;
        }
        boolean expectsOpen = "OPEN".equalsIgnoreCase(expected);
        boolean observedOpen = observed.toUpperCase(Locale.ROOT).contains("OPEN");
        return expectsOpen != observedOpen;
    }

    /**
     * IEEE 802.3 U/L bit check:
     * Bit 1 (0x02) of the first MAC octet is 1 for locally-administered addresses
     * (used by Android/iOS mobile hotspots and software rogue APs) and 0 for globally
     * unique burned-in enterprise/router hardware OUIs.
     */
    public static boolean isLocallyAdministeredMac(String bssid) {
        String clean = normalizeBssid(bssid);
        int colon = clean.indexOf(':');
        String firstHex = colon > 0 ? clean.substring(0, colon) : clean;
        if (firstHex.length() != 2) {
            return false;
        }
        try {
            int firstByte = Integer.parseInt(firstHex, 16);
            return (firstByte & 0x02) != 0;
        } catch (NumberFormatException e) {
            return false;
        }
    }

    public static String extractOuiPrefix(String bssid) {
        String clean = normalizeBssid(bssid);
        String[] parts = clean.split(":");
        if (parts.length >= 3) {
            return parts[0] + ":" + parts[1] + ":" + parts[2];
        }
        return "";
    }

    /**
     * Dual-band APs on the same physical device typically share octets 1..5 (e.g. AA:BB:CC:DD:EE:50 & :51).
     */
    public static boolean isSameDeviceDualBandRadio(String bssidA, String bssidB) {
        String[] a = normalizeBssid(bssidA).split(":");
        String[] b = normalizeBssid(bssidB).split(":");
        if (a.length != 6 || b.length != 6) {
            return false;
        }
        for (int i = 0; i < 5; i++) {
            if (!a[i].equalsIgnoreCase(b[i])) {
                return false;
            }
        }
        return true;
    }

    /**
     * Smart enrollment used by "Trust current Wi-Fi":
     * - If the AP uses a burned-in enterprise/router OUI (U/L bit == 0), automatically enables mesh sibling
     *   recognition and enrolls any visible burned-in hardware OUIs currently broadcasting that same SSID & security.
     * - If the AP uses a locally-administered MAC (e.g. a phone hotspot), uses strict single-device BSSID lock!
     */
    public synchronized void trustNetworkSmart(
            String ssid,
            String primaryBssid,
            String expectedEncryption,
            List<APHistory.AccessPointRecord> visibleAirspace) {

        if (ssid == null || ssid.isBlank() || primaryBssid == null || primaryBssid.isBlank()) {
            throw new IllegalArgumentException("SSID and BSSID are required");
        }

        String cleanSsid = ssid.trim();
        String cleanBssid = normalizeBssid(primaryBssid);
        String cleanEnc = (expectedEncryption == null || expectedEncryption.isBlank())
                ? "SECURED"
                : expectedEncryption.trim().toUpperCase(Locale.ROOT);

        boolean burnedInHardware = !isLocallyAdministeredMac(cleanBssid);
        Set<String> ouis = new LinkedHashSet<>();
        if (burnedInHardware) {
            String primaryOui = extractOuiPrefix(cleanBssid);
            if (!primaryOui.isEmpty()) {
                ouis.add(primaryOui);
            }
            if (visibleAirspace != null) {
                for (APHistory.AccessPointRecord rec : visibleAirspace) {
                    if (cleanSsid.equals(rec.getSsid())
                            && !isLocallyAdministeredMac(rec.getBssid())
                            && !isEncryptionMismatched(cleanEnc, rec.getEncryption())) {
                        String siblingOui = extractOuiPrefix(rec.getBssid());
                        if (!siblingOui.isEmpty()) {
                            ouis.add(siblingOui);
                        }
                    }
                }
            }
        }

        trustedProfiles.removeIf(p -> p.getSsid().equals(cleanSsid));
        trustedProfiles.add(new TrustedProfile(cleanSsid, cleanBssid, cleanEnc, burnedInHardware, ouis));
        saveProfiles();
    }

    public synchronized void replaceTrustedBssidForSsid(
            String ssid,
            String bssid,
            String expectedEncryption) {
        replaceTrustedBssidForSsid(ssid, bssid, expectedEncryption, false);
    }

    public synchronized void replaceTrustedBssidForSsid(
            String ssid,
            String bssid,
            String expectedEncryption,
            boolean allowMeshOui) {

        if (ssid == null || ssid.isBlank() || bssid == null || bssid.isBlank()) {
            throw new IllegalArgumentException("SSID and BSSID are required");
        }

        String cleanSsid = ssid.trim();
        String cleanBssid = normalizeBssid(bssid);
        String cleanEnc = (expectedEncryption == null || expectedEncryption.isBlank())
                ? "SECURED"
                : expectedEncryption.trim().toUpperCase(Locale.ROOT);

        Set<String> ouis = new LinkedHashSet<>();
        if (allowMeshOui && !isLocallyAdministeredMac(cleanBssid)) {
            String oui = extractOuiPrefix(cleanBssid);
            if (!oui.isEmpty()) {
                ouis.add(oui);
            }
        }

        trustedProfiles.removeIf(p -> p.getSsid().equals(cleanSsid));
        trustedProfiles.add(new TrustedProfile(cleanSsid, cleanBssid, cleanEnc, allowMeshOui && !ouis.isEmpty(), ouis));
        saveProfiles();
    }

    public synchronized void addOrUpdateTrustedProfile(
            String ssid,
            String bssid,
            String expectedEncryption) {

        if (ssid == null || ssid.isBlank() || bssid == null || bssid.isBlank()) {
            throw new IllegalArgumentException("SSID and BSSID are required");
        }

        String cleanSsid = ssid.trim();
        String cleanBssid = normalizeBssid(bssid);
        String cleanEnc = (expectedEncryption == null || expectedEncryption.isBlank())
                ? "SECURED"
                : expectedEncryption.trim().toUpperCase(Locale.ROOT);

        for (TrustedProfile existing : trustedProfiles) {
            if (existing.getSsid().equals(cleanSsid)
                    && existing.isAllowMeshSiblings()
                    && !isLocallyAdministeredMac(cleanBssid)) {
                existing.getTrustedOuis().add(extractOuiPrefix(cleanBssid));
                saveProfiles();
                return;
            }
            if (existing.getSsid().equals(cleanSsid)
                    && existing.getBssid().equalsIgnoreCase(cleanBssid)) {
                existing.setExpectedEncryption(cleanEnc);
                saveProfiles();
                return;
            }
        }

        boolean meshDefault = !isLocallyAdministeredMac(cleanBssid);
        Set<String> ouis = new LinkedHashSet<>();
        if (meshDefault) {
            ouis.add(extractOuiPrefix(cleanBssid));
        }
        trustedProfiles.add(new TrustedProfile(cleanSsid, cleanBssid, cleanEnc, meshDefault, ouis));
        saveProfiles();
    }

    public synchronized TrustedProfile upsertGatewayRule(
            String ssid,
            String bssid,
            String expectedEncryption,
            boolean allowMeshSiblings,
            String passphrase,
            boolean autoConnect,
            int maxAiRisk,
            boolean enabled) {

        if (ssid == null || ssid.isBlank()) {
            throw new IllegalArgumentException("SSID is required");
        }
        String cleanSsid = ssid.trim();
        String cleanBssid = (bssid == null || bssid.isBlank()) ? "ANY" : normalizeBssid(bssid);
        String cleanEnc = (expectedEncryption == null || expectedEncryption.isBlank())
                ? "SECURED"
                : expectedEncryption.trim().toUpperCase(Locale.ROOT);
        int clampedRisk = (maxAiRisk <= 0 || maxAiRisk > 100) ? 45 : maxAiRisk;

        Set<String> ouis = new LinkedHashSet<>();
        if (allowMeshSiblings && !"ANY".equalsIgnoreCase(cleanBssid) && !isLocallyAdministeredMac(cleanBssid)) {
            String oui = extractOuiPrefix(cleanBssid);
            if (!oui.isEmpty()) {
                ouis.add(oui);
            }
        }

        TrustedProfile existingMatch = null;
        for (TrustedProfile p : trustedProfiles) {
            if (p.getSsid().equals(cleanSsid) && (p.getBssid().equalsIgnoreCase(cleanBssid) || !allowMeshSiblings)) {
                existingMatch = p;
                break;
            }
        }

        if (existingMatch != null) {
            existingMatch.setBssid(cleanBssid);
            existingMatch.setExpectedEncryption(cleanEnc);
            existingMatch.setAllowMeshSiblings(allowMeshSiblings && !ouis.isEmpty());
            if (!ouis.isEmpty()) {
                existingMatch.getTrustedOuis().addAll(ouis);
            }
            if (passphrase != null && !passphrase.isEmpty()) {
                existingMatch.setPassphrase(passphrase);
            }
            existingMatch.setAutoConnect(autoConnect);
            existingMatch.setMaxAiRisk(clampedRisk);
            existingMatch.setEnabled(enabled);
            saveProfiles();
            return existingMatch;
        }

        TrustedProfile created = new TrustedProfile(
                cleanSsid, cleanBssid, cleanEnc, allowMeshSiblings && !ouis.isEmpty(), ouis);
        created.setPassphrase(passphrase == null ? "" : passphrase);
        created.setAutoConnect(autoConnect);
        created.setMaxAiRisk(clampedRisk);
        created.setEnabled(enabled);
        trustedProfiles.add(created);
        saveProfiles();
        return created;
    }

    public List<Map<String, Object>> getPublicProfilesAsMaps() {
        List<Map<String, Object>> list = new ArrayList<>();
        for (TrustedProfile p : trustedProfiles) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("ssid", p.getSsid());
            m.put("bssid", p.getBssid());
            m.put("expectedEncryption", p.getExpectedEncryption());
            m.put("allowMeshSiblings", p.isAllowMeshSiblings());
            m.put("trustedOuis", p.getTrustedOuis());
            m.put("autoConnect", p.isAutoConnect());
            m.put("maxAiRisk", p.getMaxAiRisk());
            m.put("enabled", p.isEnabled());
            m.put("hasPassphrase", p.getPassphrase() != null && p.getPassphrase().length() >= 8);
            m.put("scope", p.describePolicyMode());
            list.add(m);
        }
        return list;
    }

    public synchronized boolean removeTrustedProfile(String ssid, String bssid) {
        String cleanBssid = normalizeBssid(bssid);
        boolean removed = trustedProfiles.removeIf(p ->
                Objects.equals(p.getSsid(), ssid) && p.getBssid().equalsIgnoreCase(cleanBssid));
        if (removed) {
            saveProfiles();
        }
        return removed;
    }

    private List<TrustedProfile> getProfilesForSsid(String ssid) {
        List<TrustedProfile> list = new ArrayList<>();
        if (ssid == null || ssid.isBlank()) {
            return list;
        }
        for (TrustedProfile p : trustedProfiles) {
            if (p.isEnabled() && p.getSsid().equals(ssid)) {
                list.add(p);
            }
        }
        return list;
    }

    public List<TrustedProfile> getTrustedProfiles() {
        return new ArrayList<>(trustedProfiles);
    }

    public boolean isProtectedSsid(String ssid) {
        if (ssid == null || ssid.isBlank()) {
            return false;
        }
        String trimmed = ssid.trim();
        return trustedProfiles.stream().anyMatch(p -> p.getSsid().equals(trimmed));
    }

    public List<String> getTrustedBssidsForSsid(String ssid) {
        List<String> list = new ArrayList<>();
        for (TrustedProfile p : getProfilesForSsid(ssid == null ? "" : ssid.trim())) {
            if (p.isAllowMeshSiblings() && !p.getTrustedOuis().isEmpty()) {
                list.add(p.getBssid() + " (Mesh OUIs: " + String.join(", ", p.getTrustedOuis()) + ")");
            } else {
                list.add(p.getBssid());
            }
        }
        return list;
    }

    public static String normalizeBssid(String bssid) {
        if (bssid == null) {
            return "";
        }
        return bssid.trim().toUpperCase(Locale.ROOT).replace('-', ':');
    }

    private void loadProfiles() {
        if (!Files.exists(PROFILES_FILE)) {
            return;
        }
        try {
            List<TrustedProfile> loaded = mapper.readValue(
                    PROFILES_FILE.toFile(),
                    new TypeReference<List<TrustedProfile>>() {}
            );
            if (loaded != null) {
                trustedProfiles.clear();
                for (TrustedProfile p : loaded) {
                    if (p.getTrustedOuis() == null) {
                        p.setTrustedOuis(new LinkedHashSet<>());
                    }
                    trustedProfiles.add(p);
                }
            }
        } catch (IOException e) {
            System.err.println("Could not load trusted_profiles.json: " + e.getMessage());
        }
    }

    private void saveProfiles() {
        try {
            mapper.writeValue(PROFILES_FILE.toFile(), new ArrayList<>(trustedProfiles));
        } catch (IOException e) {
            System.err.println("Could not save trusted_profiles.json: " + e.getMessage());
        }
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    public static class TrustedProfile {
        private String ssid;
        private String bssid;
        private String expectedEncryption;
        private boolean allowMeshSiblings;
        private Set<String> trustedOuis = new LinkedHashSet<>();
        private String passphrase = "";
        private boolean autoConnect = true;
        private int maxAiRisk = 45;
        private boolean enabled = true;

        public TrustedProfile() {
        }

        public TrustedProfile(
                String ssid,
                String bssid,
                String expectedEncryption,
                boolean allowMeshSiblings,
                Set<String> trustedOuis) {
            this.ssid = ssid;
            this.bssid = normalizeBssid(bssid);
            this.expectedEncryption = expectedEncryption;
            this.allowMeshSiblings = allowMeshSiblings;
            if (trustedOuis != null) {
                this.trustedOuis.addAll(trustedOuis);
            }
        }

        public String getSsid() { return ssid; }
        public void setSsid(String ssid) { this.ssid = ssid; }

        public String getBssid() { return bssid; }
        public void setBssid(String bssid) { this.bssid = normalizeBssid(bssid); }

        public String getExpectedEncryption() { return expectedEncryption; }
        public void setExpectedEncryption(String expectedEncryption) { this.expectedEncryption = expectedEncryption; }

        public boolean isAllowMeshSiblings() { return allowMeshSiblings; }
        public void setAllowMeshSiblings(boolean allowMeshSiblings) { this.allowMeshSiblings = allowMeshSiblings; }

        public Set<String> getTrustedOuis() { return trustedOuis; }
        public void setTrustedOuis(Set<String> trustedOuis) {
            this.trustedOuis = trustedOuis == null ? new LinkedHashSet<>() : new LinkedHashSet<>(trustedOuis);
        }

        public String getPassphrase() { return passphrase == null ? "" : passphrase; }
        public void setPassphrase(String passphrase) { this.passphrase = passphrase == null ? "" : passphrase; }

        public boolean isAutoConnect() { return autoConnect; }
        public void setAutoConnect(boolean autoConnect) { this.autoConnect = autoConnect; }

        public int getMaxAiRisk() { return maxAiRisk <= 0 ? 45 : maxAiRisk; }
        public void setMaxAiRisk(int maxAiRisk) { this.maxAiRisk = (maxAiRisk <= 0 || maxAiRisk > 100) ? 45 : maxAiRisk; }

        public boolean isEnabled() { return enabled; }
        public void setEnabled(boolean enabled) { this.enabled = enabled; }

        public String describePolicyMode() {
            if (allowMeshSiblings && !trustedOuis.isEmpty()) {
                return "Mesh OUIs (" + String.join(", ", trustedOuis) + ")";
            }
            return "Strict BSSID + 5GHz twin";
        }
    }
}
