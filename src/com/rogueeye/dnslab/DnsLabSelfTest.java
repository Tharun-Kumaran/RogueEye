package com.rogueeye.dnslab;

import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.List;

/**
 * Automated end-to-end verification suite for RogueEyeDnsLab.
 * Uses only local loopback sockets, reserved test domains (trusted.lab.test),
 * and safe non-destructive checks (never modifies Windows system DNS).
 */
public class DnsLabSelfTest {

    public static void main(String[] args) throws Exception {
        int testDnsPort = 15353;
        int testHttpPort = 18088;

        RogueEyeDnsLab lab = new RogueEyeDnsLab();
        HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(3)).build();

        try {
            // 1. Network discovery
            List<NetworkDiscoveryService.AdapterNetworkInfo> adapters =
                    lab.getDiscoveryService().discoverActiveAdapters();
            NetworkDiscoveryService.AdapterNetworkInfo primary =
                    lab.getDiscoveryService().selectPrimaryAdapter(adapters);
            System.out.println("[TEST 1] Network Discovery: FOUND " + adapters.size() + " active adapter(s).");
            if (primary != null) {
                System.out.println(primary.toMultilineSummary());
            }

            // 2. DNS + Web service startup (loopback-only)
            lab.startLab(primary, testDnsPort, testHttpPort);
            assertTrue(lab.isLabRunning(), "Lab failed to start");
            assertTrue(lab.getDnsServer().isRunning(), "DNS server not running");
            assertTrue(lab.getWebServer().isRunning(), "Web server not running");
            System.out.println("[TEST 2] DNS & Web Service Startup: PASS (127.0.0.1:" + testDnsPort + ")");

            // 3. Query for trusted.lab.test (both UDP and TCP) + verify Trusted Demo page
            String udpIp = RogueEyeDnsLab.queryLocalDnsA("127.0.0.1", testDnsPort, "trusted.lab.test", false);
            String tcpIp = RogueEyeDnsLab.queryLocalDnsA("127.0.0.1", testDnsPort, "trusted.lab.test", true);
            assertEquals(LabDnsServer.TRUSTED_DEMO_IP, udpIp, "UDP trusted.lab.test IP mismatch");
            assertEquals(LabDnsServer.TRUSTED_DEMO_IP, tcpIp, "TCP trusted.lab.test IP mismatch");

            HttpResponse<String> trustedResp = http.send(
                    HttpRequest.newBuilder()
                            .uri(URI.create("http://" + udpIp + ":" + testHttpPort + "/"))
                            .header("X-Lab-Domain", "trusted.lab.test")
                            .GET().build(),
                    HttpResponse.BodyHandlers.ofString());
            assertTrue(trustedResp.statusCode() == 200
                    && trustedResp.body().contains("Trusted Lab Destination Reached"),
                    "Trusted demo page content mismatch");
            System.out.println("[TEST 3] Query trusted.lab.test (UDP+TCP -> " + udpIp
                    + ") + Trusted Page: PASS");

            // 4. Controlled redirection mode -> 127.0.0.20 + verify Simulated Redirection page
            lab.setRedirectionMode(true);
            String redirUdpIp = RogueEyeDnsLab.queryLocalDnsA("127.0.0.1", testDnsPort, "trusted.lab.test", false);
            String redirTcpIp = RogueEyeDnsLab.queryLocalDnsA("127.0.0.1", testDnsPort, "trusted.lab.test", true);
            assertEquals(LabDnsServer.REDIRECT_DEMO_IP, redirUdpIp, "UDP redirected IP mismatch");
            assertEquals(LabDnsServer.REDIRECT_DEMO_IP, redirTcpIp, "TCP redirected IP mismatch");

            HttpResponse<String> redirResp = http.send(
                    HttpRequest.newBuilder()
                            .uri(URI.create("http://" + redirUdpIp + ":" + testHttpPort + "/"))
                            .header("X-Lab-Domain", "trusted.lab.test")
                            .GET().build(),
                    HttpResponse.BodyHandlers.ofString());
            assertTrue(redirResp.statusCode() == 200
                    && redirResp.body().contains("Simulated DNS Redirection Destination"),
                    "Simulated redirect page content mismatch");
            System.out.println("[TEST 4] Controlled Redirection (UDP+TCP -> " + redirUdpIp
                    + ") + Redirect Page: PASS");

            // 5. Unrelated DNS query handling (must NOT return 127.0.0.10 or 127.0.0.20) + malformed packet rejection
            String unrelatedIp = RogueEyeDnsLab.queryLocalDnsA("127.0.0.1", testDnsPort, "example.com", false);
            assertTrue(unrelatedIp == null
                    || (!LabDnsServer.TRUSTED_DEMO_IP.equals(unrelatedIp)
                    && !LabDnsServer.REDIRECT_DEMO_IP.equals(unrelatedIp)),
                    "Unrelated domain was improperly redirected!");

            // Malformed packet test (truncated question -> expect FORMERR RCODE=1)
            byte[] malformed = new byte[] {
                    0x55, 0x55, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                    0x20, 0x41, 0x42 // claims 32-byte label, only 2 bytes follow
            };
            int rcode;
            try (DatagramSocket ds = new DatagramSocket()) {
                ds.setSoTimeout(2000);
                ds.send(new DatagramPacket(malformed, malformed.length,
                        InetAddress.getByName("127.0.0.1"), testDnsPort));
                byte[] buf = new byte[256];
                DatagramPacket rp = new DatagramPacket(buf, buf.length);
                ds.receive(rp);
                rcode = rp.getData()[3] & 0x0F;
            }
            assertTrue(rcode == 1, "Expected FORMERR (RCODE 1) for malformed packet, got " + rcode);
            System.out.println("[TEST 5] Unrelated Query (" + (unrelatedIp == null ? "safe SERVFAIL/no-upstream" : "forwarded -> " + unrelatedIp)
                    + ") + Malformed Packet Rejection (FORMERR): PASS");

            // 6. Shutdown + Event verification
            lab.stopLab();
            assertTrue(!lab.isLabRunning(), "Lab still running after stop");
            boolean sawQuery = lab.getEventHistory().stream()
                    .anyMatch(e -> e.type() == DnsLabEvent.DnsLabEventType.DNS_QUERY);
            boolean sawRedir = lab.getEventHistory().stream()
                    .anyMatch(e -> e.type() == DnsLabEvent.DnsLabEventType.DNS_REDIRECTION_SIMULATED);
            boolean sawDest = lab.getEventHistory().stream()
                    .anyMatch(e -> e.type() == DnsLabEvent.DnsLabEventType.TEST_DESTINATION_REACHED);
            boolean sawStop = lab.getEventHistory().stream()
                    .anyMatch(e -> e.type() == DnsLabEvent.DnsLabEventType.LAB_STOPPED);
            assertTrue(sawQuery && sawRedir && sawDest && sawStop, "Missing expected DnsLabEvent types");
            System.out.println("[TEST 6] Clean Shutdown & Event Interface (DNS_QUERY, DNS_REDIRECTION_SIMULATED, TEST_DESTINATION_REACHED, LAB_STOPPED): PASS");

            // 7. Restoration of original settings
            NetworkDiscoveryService.OperationResult restoreRes = lab.restoreConfiguration();
            assertTrue(restoreRes.success(), "Restore failed: " + restoreRes.message());
            System.out.println("[TEST 7] Restoration Verification: PASS (" + restoreRes.message() + ")");

            System.out.println("\n============================================================");
            System.out.println("  ALL 7 ROGUEEYE DNS LAB TESTS PASSED!");
            System.out.println("============================================================");
        } finally {
            lab.stopLab();
        }
    }

    private static void assertTrue(boolean cond, String msg) {
        if (!cond) throw new AssertionError(msg);
    }

    private static void assertEquals(String expected, String actual, String msg) {
        if (expected == null ? actual != null : !expected.equals(actual)) {
            throw new AssertionError(msg + " (expected=" + expected + ", actual=" + actual + ")");
        }
    }
}
