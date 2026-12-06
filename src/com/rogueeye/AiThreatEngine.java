package com.rogueeye;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Explainable 6-Signal Edge/Backend AI Threat Engine for RogueEye.
 * Combines online Welford RSSI anomaly tracking, Levenshtein SSID lookalike detection,
 * IEEE 802.3 U/L MAC spoofing analysis, encryption downgrade detection, and channel
 * collision scoring to produce deterministic 0-100 risk scores and natural-language advice.
 */
public class AiThreatEngine {

    private static final class BssidTelemetryStats {
        long count = 0;
        double meanRssi = 0.0;
        double m2Rssi = 0.0;
        final Set<Integer> seenChannels = new LinkedHashSet<>();

        synchronized void record(int rssi, int channel) {
            count++;
            double delta = rssi - meanRssi;
            meanRssi += delta / count;
            double delta2 = rssi - meanRssi;
            m2Rssi += delta * delta2;
            if (channel > 0) {
                seenChannels.add(channel);
            }
        }

        synchronized double zScore(int rssi) {
            if (count < 4) {
                return 0.0;
            }
            double variance = m2Rssi / Math.max(1, count - 1);
            double stdDev = Math.max(2.5, Math.sqrt(variance));
            return Math.abs(rssi - meanRssi) / stdDev;
        }

        synchronized int channelCount() {
            return seenChannels.size();
        }

        synchronized long observationCount() {
            return count;
        }
    }

    public record AiAssessment(
            String ssid,
            String bssid,
            int rssi,
            int channel,
            String encryption,
            int riskScore,
            int confidence,
            String verdict,
            String recommendedAction,
            String topReason,
            Map<String, Integer> signals,
            String lookalikeOf
    ) {}

    private final ConcurrentHashMap<String, BssidTelemetryStats> telemetryByBssid =
            new ConcurrentHashMap<>();

    public void recordTelemetry(AccessPoint ap) {
        if (ap == null || ap.getBssid() == null || ap.getBssid().isBlank()) {
            return;
        }
        String key = DetectionEngine.normalizeBssid(ap.getBssid());
        telemetryByBssid.computeIfAbsent(key, k -> new BssidTelemetryStats())
                .record(ap.getRssi(), ap.getChannel());
    }

    public AiAssessment assess(
            AccessPoint ap,
            List<DetectionEngine.TrustedProfile> rules,
            List<APHistory.AccessPointRecord> visibleAirspace) {

        String ssid = ap.getSsid() == null ? "" : ap.getSsid().trim();
        String bssid = DetectionEngine.normalizeBssid(ap.getBssid());
        String enc = ap.getEncryption() == null ? "SECURED" : ap.getEncryption().trim();
        int rssi = ap.getRssi();
        int channel = ap.getChannel();

        BssidTelemetryStats stats = telemetryByBssid.get(bssid);

        List<DetectionEngine.TrustedProfile> sameSsidRules = new ArrayList<>();
        for (DetectionEngine.TrustedProfile rule : rules) {
            if (rule.isEnabled() && ssid.equals(rule.getSsid())) {
                sameSsidRules.add(rule);
            }
        }

        boolean sameSsidProtected = !sameSsidRules.isEmpty();
        boolean exactOrTwinMatch = false;
        boolean meshAuthorized = false;
        boolean encMismatch = false;
        int ruleMaxRisk = 45;

        for (DetectionEngine.TrustedProfile rule : sameSsidRules) {
            ruleMaxRisk = rule.getMaxAiRisk() > 0 ? rule.getMaxAiRisk() : 45;
            boolean bssidMatch = rule.getBssid().equalsIgnoreCase(bssid)
                    || "ANY".equalsIgnoreCase(rule.getBssid())
                    || DetectionEngine.isSameDeviceDualBandRadio(rule.getBssid(), bssid);
            boolean meshOk = rule.isAllowMeshSiblings()
                    && !DetectionEngine.isLocallyAdministeredMac(bssid)
                    && rule.getTrustedOuis().contains(DetectionEngine.extractOuiPrefix(bssid));
            boolean eMis = isEncryptionMismatched(rule.getExpectedEncryption(), enc);
            if (bssidMatch) exactOrTwinMatch = true;
            if (meshOk) meshAuthorized = true;
            if (eMis) encMismatch = true;
        }

        // Signal 1: Evil Twin / Unauthorized BSSID on protected SSID (0-45)
        int sigEvilTwin = 0;
        if (sameSsidProtected && !exactOrTwinMatch && !meshAuthorized) {
            sigEvilTwin = 45;
        }

        // Signal 2: Encryption Downgrade / Open Lure (0-30)
        int sigEncryption = 0;
        boolean isOpen = enc.toUpperCase(Locale.ROOT).contains("OPEN");
        if (sameSsidProtected && encMismatch) {
            sigEncryption = 30;
        } else if (!sameSsidProtected && isOpen) {
            sigEncryption = 18;
        }

        // Signal 3: SSID Lookalike / Typosquatting via Levenshtein + phishing keywords (0-25)
        int sigLookalike = 0;
        String lookalikeTarget = "";
        if (!sameSsidProtected && !ssid.isEmpty()) {
            String lowerSsid = ssid.toLowerCase(Locale.ROOT);
            String normSsid = lowerSsid.replace("'s", "").replaceAll("[^a-z0-9]", "");
            for (DetectionEngine.TrustedProfile rule : rules) {
                if (rule.getSsid() == null || rule.getSsid().isBlank()) continue;
                String tr = rule.getSsid().trim();
                String lowerTr = tr.toLowerCase(Locale.ROOT);
                String normTr = lowerTr.replace("'s", "").replaceAll("[^a-z0-9]", "");
                int dist = levenshteinDistance(ssid, tr);
                int normDist = levenshteinDistance(normSsid, normTr);
                boolean containsBrand = normTr.length() >= 3 && normSsid.contains(normTr);
                boolean hasPhishingSuffix = containsBrand
                        && (lowerSsid.contains("free") || lowerSsid.contains("guest")
                        || lowerSsid.contains("login") || lowerSsid.contains("5g")
                        || lowerSsid.contains("wifi") || lowerSsid.contains("portal")
                        || normSsid.length() <= normTr.length() + 5);
                if ((dist > 0 && dist <= 2) || (normDist > 0 && normDist <= 2) || hasPhishingSuffix) {
                    sigLookalike = 25;
                    lookalikeTarget = tr;
                    break;
                }
            }
        }

        // Signal 4: RSSI Z-Score / Proximity Lure Anomaly (0-20)
        int sigRssiAnomaly = 0;
        double z = stats != null ? stats.zScore(rssi) : 0.0;
        if (z >= 2.2) {
            sigRssiAnomaly += 12;
        }
        if (!exactOrTwinMatch && !meshAuthorized && rssi >= -45 && (sameSsidProtected || isOpen || !lookalikeTarget.isEmpty())) {
            sigRssiAnomaly += 12;
        }
        sigRssiAnomaly = Math.min(20, sigRssiAnomaly);

        // Signal 5: Channel Collision / Hopping (0-15)
        int sigChannel = 0;
        if (sameSsidProtected && visibleAirspace != null) {
            long coChannelSameSsid = visibleAirspace.stream()
                    .filter(r -> ssid.equals(r.getSsid()) && r.getChannel() == channel)
                    .count();
            if (coChannelSameSsid > 1 && !exactOrTwinMatch) {
                sigChannel += 10;
            }
        }
        if (stats != null && stats.channelCount() > 1 && !exactOrTwinMatch) {
            sigChannel += 5;
        }
        sigChannel = Math.min(15, sigChannel);

        // Signal 6: Beacon Ephemerality / Locally-Administered MAC Spoof (0-15)
        int sigMacSpoof = 0;
        if (DetectionEngine.isLocallyAdministeredMac(bssid) && !exactOrTwinMatch) {
            sigMacSpoof = sameSsidProtected ? 15 : 10;
            if (stats != null && stats.observationCount() <= 2) {
                sigMacSpoof = 15;
            }
        } else if (stats != null && stats.observationCount() == 1 && !exactOrTwinMatch && !meshAuthorized) {
            sigMacSpoof = 5;
        }

        int totalRisk = Math.min(100,
                sigEvilTwin + sigEncryption + sigLookalike + sigRssiAnomaly + sigChannel + sigMacSpoof);

        Map<String, Integer> signals = new LinkedHashMap<>();
        signals.put("evilTwinBssid", sigEvilTwin);
        signals.put("encryptionDowngrade", sigEncryption);
        signals.put("ssidLookalike", sigLookalike);
        signals.put("rssiAnomaly", sigRssiAnomaly);
        signals.put("channelCollision", sigChannel);
        signals.put("macSpoofEphemeral", sigMacSpoof);

        String verdict;
        String recommendedAction;
        if (sameSsidProtected && (exactOrTwinMatch || meshAuthorized) && !encMismatch && totalRisk <= ruleMaxRisk) {
            verdict = "SAFE_TRUSTED";
            recommendedAction = "ALLOW_GATEWAY_UPLINK";
        } else if (sameSsidProtected && totalRisk >= 40) {
            verdict = "CRITICAL_EVIL_TWIN";
            recommendedAction = "BLOCK_AND_CUT_NAPT";
        } else if (totalRisk >= 45 || !lookalikeTarget.isEmpty()) {
            verdict = "HIGH_RISK_ROGUE";
            recommendedAction = "BLOCK_AND_ALERT_LCD";
        } else {
            verdict = "UNLISTED_ZERO_TRUST";
            recommendedAction = "DENY_BY_DEFAULT";
        }

        String topReason = buildTopReason(
                verdict, sigEvilTwin, sigEncryption, sigLookalike, lookalikeTarget,
                sigRssiAnomaly, sigChannel, sigMacSpoof, rssi, channel, enc);

        long obsCount = stats != null ? stats.observationCount() : 1;
        int confidence = (int) Math.min(99, 68 + Math.min(20, obsCount * 3) + (totalRisk >= 45 ? 10 : 0));

        return new AiAssessment(
                ssid,
                bssid,
                rssi,
                channel,
                enc,
                totalRisk,
                confidence,
                verdict,
                recommendedAction,
                topReason,
                signals,
                lookalikeTarget
        );
    }

    public Map<String, Object> analyzeAirspace(
            List<APHistory.AccessPointRecord> visibleAirspace,
            List<DetectionEngine.TrustedProfile> rules,
            Map<String, Object> gatewayStatus) {

        List<AiAssessment> assessments = new ArrayList<>();
        int safeCount = 0;
        int suspiciousCount = 0;
        int criticalCount = 0;
        int lookalikeCount = 0;
        int highestRisk = 0;

        if (visibleAirspace != null) {
            for (APHistory.AccessPointRecord rec : visibleAirspace) {
                AccessPoint ap = new AccessPoint();
                ap.setSsid(rec.getSsid());
                ap.setBssid(rec.getBssid());
                ap.setRssi(rec.getRssi());
                ap.setChannel(rec.getChannel());
                ap.setEncryption(rec.getEncryption());
                ap.setSource(rec.getSource());

                AiAssessment a = assess(ap, rules, visibleAirspace);
                assessments.add(a);

                if (a.riskScore() > highestRisk) {
                    highestRisk = a.riskScore();
                }
                if ("SAFE_TRUSTED".equals(a.verdict())) {
                    safeCount++;
                } else if ("CRITICAL_EVIL_TWIN".equals(a.verdict())) {
                    criticalCount++;
                } else if ("HIGH_RISK_ROGUE".equals(a.verdict())) {
                    suspiciousCount++;
                }
                if (!a.lookalikeOf().isEmpty()) {
                    lookalikeCount++;
                }
            }
        }

        assessments.sort(Comparator.comparingInt(AiAssessment::riskScore).reversed()
                .thenComparing(Comparator.comparingInt(AiAssessment::rssi).reversed()));

        int postureScore = Math.max(5, 100 - (criticalCount * 28) - (suspiciousCount * 14) - (lookalikeCount * 10));
        if (Boolean.TRUE.equals(gatewayStatus.get("naptActive"))) {
            postureScore = Math.min(100, postureScore + 5);
        }
        String postureLabel = postureScore >= 85 ? "HARDENED"
                : (postureScore >= 60 ? "ELEVATED_ALERT" : "UNDER_ATTACK");

        List<String> recommendations = buildRecommendations(
                assessments, rules, gatewayStatus, safeCount, criticalCount, lookalikeCount);

        Map<String, Object> report = new LinkedHashMap<>();
        report.put("postureScore", postureScore);
        report.put("postureLabel", postureLabel);
        report.put("highestRisk", highestRisk);
        report.put("totalAssessed", assessments.size());
        report.put("trustedSafeCount", safeCount);
        report.put("suspiciousCount", suspiciousCount);
        report.put("criticalCount", criticalCount);
        report.put("lookalikeCount", lookalikeCount);
        report.put("assessments", assessments);
        report.put("recommendations", recommendations);
        return report;
    }

    @SuppressWarnings("unchecked")
    public String answerQuestion(
            String question,
            Map<String, Object> airspaceReport,
            List<DetectionEngine.TrustedProfile> rules,
            Map<String, Object> gatewayStatus) {

        String q = question == null ? "" : question.trim().toLowerCase(Locale.ROOT);
        List<AiAssessment> list = (List<AiAssessment>) airspaceReport.getOrDefault("assessments", List.of());
        int posture = ((Number) airspaceReport.getOrDefault("postureScore", 100)).intValue();
        int critical = ((Number) airspaceReport.getOrDefault("criticalCount", 0)).intValue();
        int safe = ((Number) airspaceReport.getOrDefault("trustedSafeCount", 0)).intValue();

        boolean napt = Boolean.TRUE.equals(gatewayStatus.get("naptActive"));
        String upSsid = String.valueOf(gatewayStatus.getOrDefault("upstreamSsid", ""));
        String apSsid = String.valueOf(gatewayStatus.getOrDefault("apSsid", "RogueEye-Gateway"));

        if (q.contains("safe") || q.contains("connect") || q.contains("uplink") || q.contains("which")) {
            if (napt && !upSsid.isBlank()) {
                return "Gateway is currently bridging traffic safely via '" + upSsid + "' (NAPT ON). "
                        + safe + " trusted AP(s) verified in airspace. Clients should stay connected to '"
                        + apSsid + "' rather than joining raw surrounding Wi-Fi directly.";
            }
            if (safe > 0) {
                AiAssessment bestSafe = list.stream()
                        .filter(a -> "SAFE_TRUSTED".equals(a.verdict()))
                        .findFirst().orElse(null);
                if (bestSafe != null) {
                    return "Recommended safe uplink: '" + bestSafe.ssid() + "' [" + bestSafe.bssid()
                            + "] (AI Risk " + bestSafe.riskScore() + "/100, " + bestSafe.rssi()
                            + " dBm). Add its Wi-Fi password in the Rule Book tab so the ESP32-S3 gateway can activate NAPT.";
                }
            }
            return "Zero-Trust Guard is currently LOCKED (NAPT OFF). No surrounding Wi-Fi network matches an enabled Trusted Rule Book entry with credentials.";
        }

        if (q.contains("attack") || q.contains("evil") || q.contains("threat") || q.contains("rogue") || q.contains("risk")) {
            AiAssessment topThreat = list.stream()
                    .filter(a -> a.riskScore() >= 40)
                    .findFirst().orElse(null);
            if (topThreat != null) {
                return "Top AI Threat: '" + topThreat.ssid() + "' [" + topThreat.bssid() + "] scored "
                        + topThreat.riskScore() + "/100 (" + topThreat.verdict() + ", "
                        + topThreat.confidence() + "% confidence). Reason: " + topThreat.topReason()
                        + ". Action: " + topThreat.recommendedAction() + ".";
            }
            return "No active Evil Twin or high-risk rogue APs detected right now. Airspace posture is "
                    + posture + "/100 (" + airspaceReport.get("postureLabel") + ").";
        }

        if (q.contains("rule") || q.contains("recommend") || q.contains("lcd")) {
            List<String> recs = (List<String>) airspaceReport.getOrDefault("recommendations", List.of());
            String recText = recs.isEmpty() ? "Rule book looks healthy." : String.join(" ", recs);
            return "Active Rule Book has " + rules.size() + " rule(s). LCD shows ["
                    + gatewayStatus.getOrDefault("lcdLine1", "—") + " | "
                    + gatewayStatus.getOrDefault("lcdLine2", "—") + "]. " + recText;
        }

        return "RogueEye AI Summary: Posture " + posture + "/100 (" + airspaceReport.get("postureLabel")
                + "), " + list.size() + " APs assessed (" + safe + " safe, " + critical + " critical Evil Twins). "
                + (napt ? "ESP32 Gateway NAPT is ACTIVE via '" + upSsid + "'." : "ESP32 Gateway NAPT is LOCKED (Zero-Trust mode).");
    }

    private static List<String> buildRecommendations(
            List<AiAssessment> assessments,
            List<DetectionEngine.TrustedProfile> rules,
            Map<String, Object> gatewayStatus,
            int safeCount,
            int criticalCount,
            int lookalikeCount) {

        List<String> recs = new ArrayList<>();
        if (criticalCount > 0) {
            recs.add("Evil Twin collision active: keep Zero-Trust Strict mode ON and avoid direct laptop association outside RogueEye-Gateway.");
        }
        if (lookalikeCount > 0) {
            recs.add("Lookalike / typosquatting SSID detected nearby: verify exact BSSID before trusting any similarly named hotspot.");
        }
        if (rules.isEmpty()) {
            recs.add("Rule Book is empty: add at least one trusted SSID + BSSID rule to allow gateway uplink.");
        } else if (safeCount == 0) {
            recs.add("No trusted AP currently in range: ESP32-S3 Gateway keeps NAPT locked until a verified trusted AP appears.");
        } else if (!Boolean.TRUE.equals(gatewayStatus.get("naptActive"))) {
            recs.add("Trusted AP is visible in range: save its Wi-Fi passphrase in the Rule Book to enable automatic NAPT uplink.");
        }
        boolean hasOpenRule = rules.stream().anyMatch(r -> "OPEN".equalsIgnoreCase(r.getExpectedEncryption()));
        if (hasOpenRule) {
            recs.add("An OPEN encryption rule exists; consider enforcing strict single-BSSID lock and max AI risk <= 35.");
        }
        if (recs.isEmpty()) {
            recs.add("All signals nominal. Continue monitoring 2.4 GHz airspace through the ESP32-S3 Gateway.");
        }
        return recs;
    }

    private static String buildTopReason(
            String verdict,
            int sigEvilTwin,
            int sigEncryption,
            int sigLookalike,
            String lookalikeTarget,
            int sigRssiAnomaly,
            int sigChannel,
            int sigMacSpoof,
            int rssi,
            int channel,
            String enc) {

        if ("SAFE_TRUSTED".equals(verdict)) {
            return "Verified Rule-Book BSSID & " + enc + " security (" + rssi + " dBm, Ch " + channel + ")";
        }
        List<String> parts = new ArrayList<>();
        if (sigEvilTwin > 0) parts.add("Unauthorized BSSID on protected SSID");
        if (sigEncryption > 0) parts.add(enc.toUpperCase(Locale.ROOT).contains("OPEN") ? "Unencrypted OPEN security" : "Encryption mismatch");
        if (sigLookalike > 0) parts.add("Lookalike of '" + lookalikeTarget + "'");
        if (sigRssiAnomaly > 0) parts.add("Strong proximity lure (" + rssi + " dBm)");
        if (sigChannel > 0) parts.add("Co-channel / hopping anomaly (Ch " + channel + ")");
        if (sigMacSpoof > 0) parts.add("Locally-administered / ephemeral MAC");
        if (parts.isEmpty()) {
            return "Not listed in Trusted Rule Book (Zero-Trust default deny)";
        }
        return String.join(" + ", parts);
    }

    private static boolean isEncryptionMismatched(String expected, String observed) {
        if (expected == null || expected.isBlank() || "ANY".equalsIgnoreCase(expected)
                || observed == null || observed.isBlank()) {
            return false;
        }
        boolean expectsOpen = "OPEN".equalsIgnoreCase(expected);
        boolean observedOpen = observed.toUpperCase(Locale.ROOT).contains("OPEN");
        return expectsOpen != observedOpen;
    }

    public static int levenshteinDistance(String a, String b) {
        String s1 = a == null ? "" : a.toLowerCase(Locale.ROOT);
        String s2 = b == null ? "" : b.toLowerCase(Locale.ROOT);
        int n = s1.length();
        int m = s2.length();
        if (n == 0) return m;
        if (m == 0) return n;
        int[] prev = new int[m + 1];
        int[] curr = new int[m + 1];
        for (int j = 0; j <= m; j++) prev[j] = j;
        for (int i = 1; i <= n; i++) {
            curr[0] = i;
            for (int j = 1; j <= m; j++) {
                int cost = s1.charAt(i - 1) == s2.charAt(j - 1) ? 0 : 1;
                curr[j] = Math.min(Math.min(prev[j] + 1, curr[j - 1] + 1), prev[j - 1] + cost);
            }
            int[] tmp = prev;
            prev = curr;
            curr = tmp;
        }
        return prev[m];
    }
}
