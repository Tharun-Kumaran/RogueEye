package com.rogueeye.dnslab;

import java.time.LocalDateTime;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Isolated educational event model for RogueEye DNS Lab.
 * Always tagged with source "DNS_LAB" so it remains strictly separated from
 * ESP32 Evil Twin detection events in the main RogueEye application.
 */
public record DnsLabEvent(
        LocalDateTime timestamp,
        DnsLabEventType type,
        String source,
        String summary,
        Map<String, Object> details
) {
    public static final String LAB_SOURCE = "DNS_LAB";

    public enum DnsLabEventType {
        LAB_STARTED,
        DNS_QUERY,
        DNS_REDIRECTION_SIMULATED,
        TEST_DESTINATION_REACHED,
        LAB_STOPPED,
        CONFIG_RESTORED
    }

    public static DnsLabEvent of(DnsLabEventType type, String summary, Map<String, Object> details) {
        Map<String, Object> safeDetails = details == null
                ? Collections.emptyMap()
                : Collections.unmodifiableMap(new LinkedHashMap<>(details));
        return new DnsLabEvent(LocalDateTime.now(), type, LAB_SOURCE, summary, safeDetails);
    }
}
