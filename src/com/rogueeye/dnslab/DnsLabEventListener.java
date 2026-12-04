package com.rogueeye.dnslab;

/**
 * Event listener interface allowing the JavaFX RogueEye application to
 * subscribe to isolated DNS Lab events without coupling to ESP32 detection pipelines.
 */
@FunctionalInterface
public interface DnsLabEventListener {
    void onEvent(DnsLabEvent event);
}
