package com.rogueeye.dnslab;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.net.Inet4Address;
import java.net.InterfaceAddress;
import java.net.NetworkInterface;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Enumeration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Discovers active Windows network interfaces (preferring active Wi-Fi)
 * using Java NetworkInterface + Windows netsh commands, and provides safe
 * backup/restore of adapter DNS settings without assuming fixed adapter names or IPs.
 */
public class NetworkDiscoveryService {

    public static final Path BACKUP_FILE = Path.of("dns_lab_network_backup.json");

    private static final Pattern IPV4_PATTERN =
            Pattern.compile("\\b((?:\\d{1,3}\\.){3}\\d{1,3})\\b");

    private final ObjectMapper mapper = new ObjectMapper()
            .enable(SerializationFeature.INDENT_OUTPUT);

    public record AdapterNetworkInfo(
            String javaName,
            String windowsAlias,
            String displayName,
            boolean wifi,
            boolean operationalUp,
            String ipv4Address,
            int subnetPrefixLength,
            String subnetMask,
            String defaultGateway,
            boolean dnsDhcpEnabled,
            List<String> dnsServers,
            String connectedWifiSsid
    ) {
        public String toMultilineSummary() {
            return String.format(
                    "  Interface Alias : %s (%s)%n"
                            + "  Adapter Name    : %s%n"
                            + "  Type / State    : %s | %s%s%n"
                            + "  IPv4 / Subnet   : %s/%d (Mask: %s)%n"
                            + "  Default Gateway : %s%n"
                            + "  DNS Mode        : %s%n"
                            + "  DNS Servers     : %s",
                    windowsAlias, javaName,
                    displayName,
                    wifi ? "Wi-Fi" : "Ethernet / Other",
                    operationalUp ? "UP" : "DOWN",
                    (connectedWifiSsid != null && !connectedWifiSsid.isBlank())
                            ? " (SSID: " + connectedWifiSsid + ")" : "",
                    ipv4Address, subnetPrefixLength, subnetMask,
                    defaultGateway.isBlank() ? "(none)" : defaultGateway,
                    dnsDhcpEnabled ? "DHCP (Automatic)" : "Static",
                    dnsServers.isEmpty() ? "(none detected)" : String.join(", ", dnsServers)
            );
        }
    }

    public record DnsBackupRecord(
            String savedAt,
            String windowsAlias,
            String ipv4Address,
            boolean dnsDhcpEnabled,
            List<String> originalDnsServers,
            boolean systemDnsModified
    ) {}

    /**
     * Discovers all active non-loopback IPv4 interfaces on Windows,
     * sorted so the active Wi-Fi interface appears first.
     */
    public List<AdapterNetworkInfo> discoverActiveAdapters() {
        WifiAssociation wifiAssoc = queryActiveWifiAssociation();
        Map<String, NetshConfig> netshConfigs = queryAllNetshIpv4Configs();

        List<AdapterNetworkInfo> result = new ArrayList<>();
        try {
            Enumeration<NetworkInterface> ifaces = NetworkInterface.getNetworkInterfaces();
            if (ifaces == null) {
                return result;
            }
            for (NetworkInterface nif : Collections.list(ifaces)) {
                if (!nif.isUp() || nif.isLoopback() || nif.isVirtual()) {
                    continue;
                }

                String display = nif.getDisplayName() == null ? nif.getName() : nif.getDisplayName();
                String lowerDisplay = display.toLowerCase(Locale.ROOT);
                // Skip common virtual/tunnel adapters unless no physical adapter is found
                if (lowerDisplay.contains("loopback") || lowerDisplay.contains("pseudo")) {
                    continue;
                }

                for (InterfaceAddress ia : nif.getInterfaceAddresses()) {
                    if (!(ia.getAddress() instanceof Inet4Address ipv4)) {
                        continue;
                    }
                    String ip = ipv4.getHostAddress();
                    if (ip.startsWith("127.") || ip.startsWith("169.254.")) {
                        continue;
                    }

                    int prefix = ia.getNetworkPrefixLength();
                    String mask = prefixToSubnetMask(prefix);

                    NetshConfig matchedCfg = findNetshConfigByIp(netshConfigs, ip);
                    String alias = matchedCfg != null ? matchedCfg.alias : nif.getName();
                    boolean isWifi = isWifiAdapter(alias, display, wifiAssoc);
                    String gw = matchedCfg != null ? matchedCfg.defaultGateway : "";
                    boolean dhcpDns = matchedCfg == null || matchedCfg.dnsDhcp;
                    List<String> dnsList = matchedCfg != null
                            ? List.copyOf(matchedCfg.dnsServers)
                            : List.of();
                    String ssid = (isWifi && wifiAssoc != null && wifiAssoc.connected)
                            ? wifiAssoc.ssid : "";

                    result.add(new AdapterNetworkInfo(
                            nif.getName(),
                            alias,
                            display,
                            isWifi,
                            nif.isUp(),
                            ip,
                            prefix,
                            mask,
                            gw,
                            dhcpDns,
                            dnsList,
                            ssid
                    ));
                    break; // Primary IPv4 per interface
                }
            }
        } catch (Exception e) {
            System.err.println("[NetworkDiscovery] Error enumerating interfaces: " + e.getMessage());
        }

        // Prefer: 1) Active Wi-Fi with gateway, 2) Any Wi-Fi, 3) Any adapter with gateway
        result.sort((a, b) -> {
            int scoreA = scoreAdapter(a);
            int scoreB = scoreAdapter(b);
            return Integer.compare(scoreB, scoreA);
        });
        return result;
    }

    public AdapterNetworkInfo selectPrimaryAdapter(List<AdapterNetworkInfo> adapters) {
        if (adapters == null || adapters.isEmpty()) {
            return null;
        }
        return adapters.getFirst();
    }

    /**
     * Picks a safe non-loopback upstream DNS server from the selected adapter.
     */
    public String resolveSafeUpstreamDns(AdapterNetworkInfo adapter) {
        if (adapter != null && adapter.dnsServers() != null) {
            for (String dns : adapter.dnsServers()) {
                if (dns != null && !dns.isBlank() && !dns.startsWith("127.") && !dns.equals("::1")) {
                    return dns.trim();
                }
            }
            if (adapter.defaultGateway() != null && !adapter.defaultGateway().isBlank()
                    && !adapter.defaultGateway().startsWith("127.")) {
                return adapter.defaultGateway().trim();
            }
        }
        return "";
    }

    /**
     * Saves a backup snapshot of the adapter's current DNS settings before any lab action.
     */
    public DnsBackupRecord saveBackup(AdapterNetworkInfo adapter, boolean systemDnsModified) throws IOException {
        DnsBackupRecord record = new DnsBackupRecord(
                LocalDateTime.now().toString(),
                adapter.windowsAlias(),
                adapter.ipv4Address(),
                adapter.dnsDhcpEnabled(),
                new ArrayList<>(adapter.dnsServers()),
                systemDnsModified
        );
        mapper.writeValue(BACKUP_FILE.toFile(), record);
        return record;
    }

    public DnsBackupRecord loadBackup() {
        if (!Files.exists(BACKUP_FILE)) {
            return null;
        }
        try {
            return mapper.readValue(BACKUP_FILE.toFile(), DnsBackupRecord.class);
        } catch (IOException e) {
            return null;
        }
    }

    /**
     * Checks whether the current process has Windows Administrator privileges.
     */
    public boolean isRunningAsAdministrator() {
        try {
            ProcessBuilder pb = new ProcessBuilder("net", "session");
            pb.redirectErrorStream(true);
            Process p = pb.start();
            boolean finished = p.waitFor(3, TimeUnit.SECONDS);
            return finished && p.exitValue() == 0;
        } catch (Exception e) {
            return false;
        }
    }

    /**
     * Explicitly opt-in: points the selected Windows adapter's DNS to 127.0.0.1.
     * Requires Administrator privileges and saves an exact backup first.
     */
    public OperationResult applySystemDnsOverride(AdapterNetworkInfo adapter) throws IOException {
        if (adapter == null) {
            return new OperationResult(false, "No network adapter selected.");
        }
        if (!isRunningAsAdministrator()) {
            return new OperationResult(false,
                    "Administrator privileges are required to modify Windows adapter DNS. "
                            + "Run in local-only mode (no admin needed), or re-launch as Administrator.");
        }
        saveBackup(adapter, true);
        List<String> out = runCommand(
                "netsh", "interface", "ipv4", "set", "dnsservers",
                "name=" + adapter.windowsAlias(),
                "source=static", "address=127.0.0.1", "register=primary", "validate=no"
        );
        String combined = String.join(" ", out).trim();
        boolean ok = combined.isEmpty() || combined.toLowerCase(Locale.ROOT).contains("ok");
        if (!ok) {
            return new OperationResult(false, "netsh failed: " + combined);
        }
        return new OperationResult(true,
                "System DNS on '" + adapter.windowsAlias() + "' temporarily set to 127.0.0.1 (backup saved to "
                        + BACKUP_FILE.getFileName() + ").");
    }

    /**
     * Restores the exact original DNS settings from the saved backup record.
     */
    public OperationResult restoreFromBackup() {
        DnsBackupRecord backup = loadBackup();
        if (backup == null) {
            return new OperationResult(true, "No backup file found — no system DNS changes to restore.");
        }
        if (!backup.systemDnsModified()) {
            return new OperationResult(true,
                    "Lab ran in safe local-only mode (system DNS on '" + backup.windowsAlias()
                            + "' was never modified).");
        }
        if (!isRunningAsAdministrator()) {
            return new OperationResult(false,
                    "Administrator privileges required to restore system DNS on '" + backup.windowsAlias()
                            + "'. Run manual recovery command as Administrator:\n  "
                            + buildManualRecoveryCommand(backup));
        }

        List<String> out;
        if (backup.dnsDhcpEnabled() || backup.originalDnsServers() == null || backup.originalDnsServers().isEmpty()) {
            out = runCommand(
                    "netsh", "interface", "ipv4", "set", "dnsservers",
                    "name=" + backup.windowsAlias(),
                    "source=dhcp"
            );
        } else {
            String primary = backup.originalDnsServers().getFirst();
            out = runCommand(
                    "netsh", "interface", "ipv4", "set", "dnsservers",
                    "name=" + backup.windowsAlias(),
                    "source=static", "address=" + primary, "register=primary", "validate=no"
            );
            for (int i = 1; i < backup.originalDnsServers().size(); i++) {
                runCommand(
                        "netsh", "interface", "ipv4", "add", "dnsservers",
                        "name=" + backup.windowsAlias(),
                        "address=" + backup.originalDnsServers().get(i),
                        "index=" + (i + 1), "validate=no"
                );
            }
        }

        String combined = String.join(" ", out).trim();
        boolean ok = combined.isEmpty() || combined.toLowerCase(Locale.ROOT).contains("ok");
        if (ok) {
            try {
                DnsBackupRecord cleared = new DnsBackupRecord(
                        backup.savedAt(), backup.windowsAlias(), backup.ipv4Address(),
                        backup.dnsDhcpEnabled(), backup.originalDnsServers(), false
                );
                mapper.writeValue(BACKUP_FILE.toFile(), cleared);
            } catch (IOException ignored) {
            }
            return new OperationResult(true,
                    "Restored exact original DNS configuration on '" + backup.windowsAlias() + "'.");
        }
        return new OperationResult(false, "Restore command returned: " + combined);
    }

    public String buildManualRecoveryCommand(DnsBackupRecord backup) {
        String alias = backup != null ? backup.windowsAlias() : "Wi-Fi";
        if (backup == null || backup.dnsDhcpEnabled()
                || backup.originalDnsServers() == null || backup.originalDnsServers().isEmpty()) {
            return "netsh interface ipv4 set dnsservers name=\"" + alias + "\" source=dhcp";
        }
        return "netsh interface ipv4 set dnsservers name=\"" + alias
                + "\" source=static address=" + backup.originalDnsServers().getFirst();
    }

    public record OperationResult(boolean success, String message) {}

    // --- Internal Windows parsing helpers ---

    private static int scoreAdapter(AdapterNetworkInfo a) {
        int score = 0;
        if (a.wifi()) score += 100;
        if (a.defaultGateway() != null && !a.defaultGateway().isBlank()) score += 50;
        if (a.connectedWifiSsid() != null && !a.connectedWifiSsid().isBlank()) score += 40;
        if (!a.dnsServers().isEmpty()) score += 20;
        String lower = a.displayName().toLowerCase(Locale.ROOT);
        if (lower.contains("tailscale") || lower.contains("vmware") || lower.contains("virtualbox")
                || lower.contains("hyper-v") || lower.contains("wsl")) {
            score -= 80;
        }
        return score;
    }

    private static boolean isWifiAdapter(String alias, String display, WifiAssociation wifiAssoc) {
        if (wifiAssoc != null && wifiAssoc.interfaceName != null
                && !wifiAssoc.interfaceName.isBlank()
                && wifiAssoc.interfaceName.equalsIgnoreCase(alias)) {
            return true;
        }
        String combo = (alias + " " + display).toLowerCase(Locale.ROOT);
        return combo.contains("wi-fi") || combo.contains("wifi")
                || combo.contains("wireless") || combo.contains("wlan") || combo.contains("802.11");
    }

    private static NetshConfig findNetshConfigByIp(Map<String, NetshConfig> configs, String ip) {
        for (NetshConfig cfg : configs.values()) {
            if (cfg.ipAddresses.contains(ip)) {
                return cfg;
            }
        }
        return null;
    }

    private WifiAssociation queryActiveWifiAssociation() {
        List<String> lines = runCommand("netsh", "wlan", "show", "interfaces");
        String name = "";
        boolean connected = false;
        String ssid = "";
        for (String raw : lines) {
            String line = raw.trim();
            int colon = line.indexOf(':');
            if (colon < 0) continue;
            String k = line.substring(0, colon).trim();
            String v = line.substring(colon + 1).trim();
            switch (k) {
                case "Name" -> name = v;
                case "State" -> connected = "connected".equalsIgnoreCase(v);
                case "SSID" -> ssid = v;
                default -> {}
            }
        }
        return new WifiAssociation(name, connected, ssid);
    }

    private Map<String, NetshConfig> queryAllNetshIpv4Configs() {
        Map<String, NetshConfig> map = new LinkedHashMap<>();
        List<String> lines = runCommand("netsh", "interface", "ipv4", "show", "config");

        NetshConfig current = null;
        boolean readingDnsContinuation = false;

        for (String raw : lines) {
            String trimmed = raw.trim();
            if (trimmed.isEmpty()) {
                readingDnsContinuation = false;
                continue;
            }

            // Header: Configuration for interface "Wi-Fi"
            if (trimmed.startsWith("Configuration for interface")) {
                readingDnsContinuation = false;
                int q1 = trimmed.indexOf('"');
                int q2 = trimmed.lastIndexOf('"');
                if (q1 >= 0 && q2 > q1) {
                    String alias = trimmed.substring(q1 + 1, q2).trim();
                    current = new NetshConfig(alias);
                    map.put(alias, current);
                }
                continue;
            }
            if (current == null) continue;

            if (readingDnsContinuation && !trimmed.contains(":")) {
                Matcher m = IPV4_PATTERN.matcher(trimmed);
                if (m.find()) {
                    current.dnsServers.add(m.group(1));
                }
                continue;
            } else {
                readingDnsContinuation = false;
            }

            int colon = trimmed.indexOf(':');
            if (colon < 0) continue;
            String key = trimmed.substring(0, colon).trim().toLowerCase(Locale.ROOT);
            String val = trimmed.substring(colon + 1).trim();

            if (key.equals("ip address")) {
                Matcher m = IPV4_PATTERN.matcher(val);
                if (m.find()) current.ipAddresses.add(m.group(1));
            } else if (key.equals("default gateway")) {
                Matcher m = IPV4_PATTERN.matcher(val);
                if (m.find()) current.defaultGateway = m.group(1);
            } else if (key.contains("dns servers configured through dhcp")) {
                current.dnsDhcp = true;
                readingDnsContinuation = true;
                Matcher m = IPV4_PATTERN.matcher(val);
                if (m.find()) current.dnsServers.add(m.group(1));
            } else if (key.contains("statically configured dns servers")) {
                current.dnsDhcp = false;
                readingDnsContinuation = true;
                Matcher m = IPV4_PATTERN.matcher(val);
                if (m.find()) current.dnsServers.add(m.group(1));
            }
        }
        return map;
    }

    public static String prefixToSubnetMask(int prefix) {
        if (prefix < 0 || prefix > 32) return "255.255.255.0";
        int mask = prefix == 0 ? 0 : (0xFFFFFFFF << (32 - prefix));
        return String.format("%d.%d.%d.%d",
                (mask >>> 24) & 0xFF,
                (mask >>> 16) & 0xFF,
                (mask >>> 8) & 0xFF,
                mask & 0xFF);
    }

    private static List<String> runCommand(String... cmd) {
        List<String> out = new ArrayList<>();
        try {
            ProcessBuilder pb = new ProcessBuilder(cmd);
            pb.redirectErrorStream(true);
            Process p = pb.start();
            try (BufferedReader br = new BufferedReader(
                    new InputStreamReader(p.getInputStream(), StandardCharsets.UTF_8))) {
                String line;
                while ((line = br.readLine()) != null) {
                    out.add(line);
                }
            }
            p.waitFor(5, TimeUnit.SECONDS);
        } catch (Exception ignored) {
        }
        return out;
    }

    private record WifiAssociation(String interfaceName, boolean connected, String ssid) {}

    private static class NetshConfig {
        final String alias;
        final List<String> ipAddresses = new ArrayList<>();
        String defaultGateway = "";
        boolean dnsDhcp = true;
        final List<String> dnsServers = new ArrayList<>();

        NetshConfig(String alias) {
            this.alias = alias;
        }
    }
}
