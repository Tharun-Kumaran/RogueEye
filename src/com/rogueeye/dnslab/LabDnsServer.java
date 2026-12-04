package com.rogueeye.dnslab;

import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketException;
import java.nio.charset.StandardCharsets;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Controlled RFC 1035 educational DNS server supporting both UDP and TCP.
 *
 * Strict safety guarantees:
 * 1. Binds ONLY to loopback addresses (127.0.0.0/8).
 * 2. Synthesizes answers ONLY for the reserved test domain "trusted.lab.test".
 * 3. Only returns loopback demonstration IPv4 addresses (e.g. 127.0.0.10 or 127.0.0.20).
 * 4. Forwards unrelated queries unmodified to the discovered upstream resolver,
 *    or fails safely with SERVFAIL without ever altering public domain responses.
 * 5. Rejects malformed DNS packets safely with FORMERR.
 */
public class LabDnsServer {

    public static final String RESERVED_LAB_DOMAIN = "trusted.lab.test";
    public static final String TRUSTED_DEMO_IP = "127.0.0.10";
    public static final String REDIRECT_DEMO_IP = "127.0.0.20";
    public static final int DEFAULT_PORT = 5353;

    private static final int MAX_UDP_SIZE = 512;
    private static final int MAX_TCP_DNS_SIZE = 4096;
    private static final int UPSTREAM_TIMEOUT_MS = 2500;
    private static final int LAB_TTL_SECONDS = 5;

    private final InetAddress bindAddress;
    private final int port;
    private final String upstreamResolverIp;

    private volatile String activeDemoIpv4 = TRUSTED_DEMO_IP;
    private volatile boolean running = false;

    private DatagramSocket udpSocket;
    private ServerSocket tcpServerSocket;
    private ExecutorService workerPool;

    private final CopyOnWriteArrayList<DnsQueryLogEntry> queryLog = new CopyOnWriteArrayList<>();
    private final CopyOnWriteArrayList<DnsLabEventListener> listeners = new CopyOnWriteArrayList<>();

    public record DnsQueryLogEntry(
            LocalDateTime timestamp,
            String protocol,
            String clientAddress,
            String queryName,
            String queryType,
            String action,
            String answer
    ) {}

    public LabDnsServer(String loopbackBindIp, int port, String upstreamResolverIp) throws IOException {
        InetAddress addr = InetAddress.getByName(loopbackBindIp == null || loopbackBindIp.isBlank()
                ? "127.0.0.1" : loopbackBindIp.trim());
        if (!addr.isLoopbackAddress()) {
            throw new IllegalArgumentException(
                    "LabDnsServer must bind only to a loopback address (got " + addr.getHostAddress() + ")");
        }
        this.bindAddress = addr;
        this.port = port;

        // Prevent forwarding loops to loopback
        if (upstreamResolverIp != null && !upstreamResolverIp.isBlank()
                && !upstreamResolverIp.trim().startsWith("127.")
                && !upstreamResolverIp.trim().equals("::1")) {
            this.upstreamResolverIp = upstreamResolverIp.trim();
        } else {
            this.upstreamResolverIp = "";
        }
    }

    public void addEventListener(DnsLabEventListener listener) {
        if (listener != null) {
            listeners.add(listener);
        }
    }

    public void setActiveDemoIpv4(String loopbackIpv4) throws IOException {
        InetAddress addr = InetAddress.getByName(loopbackIpv4);
        if (!(addr instanceof Inet4Address) || !addr.isLoopbackAddress()) {
            throw new IllegalArgumentException(
                    "Demo answer must be a local IPv4 loopback address (127.x.x.x), got: " + loopbackIpv4);
        }
        this.activeDemoIpv4 = addr.getHostAddress();
    }

    public String getActiveDemoIpv4() {
        return activeDemoIpv4;
    }

    public boolean isRedirectionModeActive() {
        return REDIRECT_DEMO_IP.equals(activeDemoIpv4);
    }

    public String getBindAddress() {
        return bindAddress.getHostAddress();
    }

    public int getPort() {
        return port;
    }

    public String getUpstreamResolverIp() {
        return upstreamResolverIp;
    }

    public boolean isRunning() {
        return running;
    }

    public List<DnsQueryLogEntry> getQueryLog() {
        return new ArrayList<>(queryLog);
    }

    public synchronized void start() throws IOException {
        if (running) {
            return;
        }
        udpSocket = new DatagramSocket(new InetSocketAddress(bindAddress, port));
        tcpServerSocket = new ServerSocket();
        tcpServerSocket.setReuseAddress(true);
        tcpServerSocket.bind(new InetSocketAddress(bindAddress, port));

        workerPool = Executors.newVirtualThreadPerTaskExecutor();
        running = true;

        Thread udpThread = new Thread(this::udpAcceptLoop, "RogueEye-LabDNS-UDP");
        udpThread.setDaemon(true);
        udpThread.start();

        Thread tcpThread = new Thread(this::tcpAcceptLoop, "RogueEye-LabDNS-TCP");
        tcpThread.setDaemon(true);
        tcpThread.start();
    }

    public synchronized void stop() {
        running = false;
        if (udpSocket != null && !udpSocket.isClosed()) {
            udpSocket.close();
        }
        if (tcpServerSocket != null && !tcpServerSocket.isClosed()) {
            try {
                tcpServerSocket.close();
            } catch (IOException ignored) {
            }
        }
        if (workerPool != null) {
            workerPool.shutdownNow();
        }
    }

    private void udpAcceptLoop() {
        byte[] buf = new byte[1024];
        while (running && udpSocket != null && !udpSocket.isClosed()) {
            try {
                DatagramPacket packet = new DatagramPacket(buf, buf.length);
                udpSocket.receive(packet);
                byte[] requestCopy = Arrays.copyOfRange(packet.getData(), packet.getOffset(), packet.getLength());
                InetAddress clientAddr = packet.getAddress();
                int clientPort = packet.getPort();

                workerPool.submit(() -> {
                    byte[] response = handleDnsRequest(requestCopy, "UDP", clientAddr.getHostAddress());
                    if (response != null && udpSocket != null && !udpSocket.isClosed()) {
                        try {
                            DatagramPacket respPacket = new DatagramPacket(
                                    response, response.length, clientAddr, clientPort);
                            udpSocket.send(respPacket);
                        } catch (IOException ignored) {
                        }
                    }
                });
            } catch (SocketException se) {
                if (!running) break;
            } catch (IOException ignored) {
            }
        }
    }

    private void tcpAcceptLoop() {
        while (running && tcpServerSocket != null && !tcpServerSocket.isClosed()) {
            try {
                Socket client = tcpServerSocket.accept();
                workerPool.submit(() -> handleTcpClient(client));
            } catch (SocketException se) {
                if (!running) break;
            } catch (IOException ignored) {
            }
        }
    }

    private void handleTcpClient(Socket client) {
        try (client) {
            client.setSoTimeout(3000);
            DataInputStream in = new DataInputStream(client.getInputStream());
            DataOutputStream out = new DataOutputStream(client.getOutputStream());

            int len = in.readUnsignedShort();
            if (len < 12 || len > MAX_TCP_DNS_SIZE) {
                recordLog("TCP", client.getInetAddress().getHostAddress(),
                        "<malformed>", "UNKNOWN", "REJECTED_MALFORMED", "Invalid TCP length: " + len);
                return;
            }
            byte[] req = new byte[len];
            in.readFully(req);

            byte[] resp = handleDnsRequest(req, "TCP", client.getInetAddress().getHostAddress());
            if (resp != null && resp.length > 0 && resp.length <= MAX_TCP_DNS_SIZE) {
                out.writeShort(resp.length);
                out.write(resp);
                out.flush();
            }
        } catch (IOException ignored) {
        }
    }

    /**
     * Core RFC 1035 DNS packet processor (shared by UDP & TCP).
     */
    byte[] handleDnsRequest(byte[] request, String protocol, String clientAddr) {
        if (request == null || request.length < 12 || request.length > MAX_TCP_DNS_SIZE) {
            recordLog(protocol, clientAddr, "<malformed>", "UNKNOWN",
                    "REJECTED_MALFORMED", "Packet too short/large");
            return null;
        }

        int txId = ((request[0] & 0xFF) << 8) | (request[1] & 0xFF);
        int flags = ((request[2] & 0xFF) << 8) | (request[3] & 0xFF);
        boolean isResponse = (flags & 0x8000) != 0;
        int qdCount = ((request[4] & 0xFF) << 8) | (request[5] & 0xFF);

        if (isResponse || qdCount < 1) {
            recordLog(protocol, clientAddr, "<malformed>", "UNKNOWN",
                    "REJECTED_MALFORMED", "FORMERR (not a valid query)");
            return buildErrorResponse(txId, flags, 1); // RCODE 1 = FORMERR
        }

        ParsedQuestion q = parseFirstQuestion(request);
        if (q == null) {
            recordLog(protocol, clientAddr, "<malformed>", "UNKNOWN",
                    "REJECTED_MALFORMED", "FORMERR (corrupt QNAME/question)");
            return buildErrorResponse(txId, flags, 1); // FORMERR
        }

        String normalizedDomain = q.qname.toLowerCase(Locale.ROOT);
        if (normalizedDomain.endsWith(".")) {
            normalizedDomain = normalizedDomain.substring(0, normalizedDomain.length() - 1);
        }
        String qTypeName = qtypeToString(q.qtype);

        // STRICT SCOPE CHECK: Only handle reserved lab domain "trusted.lab.test"
        if (RESERVED_LAB_DOMAIN.equals(normalizedDomain)) {
            if (q.qtype == 1 && q.qclass == 1) { // A / IN
                String targetIp = this.activeDemoIpv4;
                boolean simulatedRedirect = REDIRECT_DEMO_IP.equals(targetIp);
                byte[] resp = buildLabAResponse(txId, flags, request, q.questionEndOffset, targetIp);

                String action = simulatedRedirect ? "REDIRECT_SIMULATED" : "TRUSTED_ANSWER";
                recordLog(protocol, clientAddr, normalizedDomain, qTypeName, action, targetIp);

                Map<String, Object> details = new LinkedHashMap<>();
                details.put("protocol", protocol);
                details.put("client", clientAddr);
                details.put("qname", normalizedDomain);
                details.put("qtype", qTypeName);
                details.put("answer", targetIp);
                details.put("mode", action);
                emitEvent(DnsLabEvent.DnsLabEventType.DNS_QUERY,
                        "DNS " + protocol + " query for " + normalizedDomain + " (" + qTypeName + ") -> " + targetIp,
                        details);

                if (simulatedRedirect) {
                    emitEvent(DnsLabEvent.DnsLabEventType.DNS_REDIRECTION_SIMULATED,
                            "Simulated lab DNS redirection: " + normalizedDomain + " -> " + targetIp,
                            details);
                }
                return resp;
            } else {
                // For AAAA or other record types on trusted.lab.test, return NOERROR with 0 answers
                byte[] resp = buildEmptyNoErrorResponse(txId, flags, request, q.questionEndOffset);
                recordLog(protocol, clientAddr, normalizedDomain, qTypeName, "NO_DATA", "(0 answers)");
                return resp;
            }
        }

        // UNRELATED DOMAIN: Forward unmodified to upstream resolver or fail safely with SERVFAIL
        if (upstreamResolverIp.isEmpty()) {
            recordLog(protocol, clientAddr, normalizedDomain, qTypeName,
                    "UPSTREAM_UNAVAILABLE", "SERVFAIL (no upstream configured)");
            return buildErrorResponse(txId, flags, 2); // RCODE 2 = SERVFAIL
        }

        byte[] forwarded = "TCP".equals(protocol)
                ? forwardOverTcp(request)
                : forwardOverUdp(request);

        if (forwarded == null) {
            recordLog(protocol, clientAddr, normalizedDomain, qTypeName,
                    "UPSTREAM_ERROR", "SERVFAIL (upstream timeout/unreachable)");
            return buildErrorResponse(txId, flags, 2); // SERVFAIL
        }

        recordLog(protocol, clientAddr, normalizedDomain, qTypeName,
                "FORWARDED", "Relayed unmodified from " + upstreamResolverIp);
        Map<String, Object> details = new LinkedHashMap<>();
        details.put("protocol", protocol);
        details.put("client", clientAddr);
        details.put("qname", normalizedDomain);
        details.put("qtype", qTypeName);
        details.put("upstream", upstreamResolverIp);
        emitEvent(DnsLabEvent.DnsLabEventType.DNS_QUERY,
                "Forwarded unrelated DNS query " + normalizedDomain + " (" + qTypeName + ") to " + upstreamResolverIp,
                details);
        return forwarded;
    }

    private byte[] forwardOverUdp(byte[] query) {
        try (DatagramSocket s = new DatagramSocket()) {
            s.setSoTimeout(UPSTREAM_TIMEOUT_MS);
            InetAddress upstream = InetAddress.getByName(upstreamResolverIp);
            s.send(new DatagramPacket(query, query.length, upstream, 53));
            byte[] buf = new byte[MAX_UDP_SIZE * 2];
            DatagramPacket resp = new DatagramPacket(buf, buf.length);
            s.receive(resp);
            return Arrays.copyOfRange(resp.getData(), resp.getOffset(), resp.getLength());
        } catch (IOException e) {
            return null;
        }
    }

    private byte[] forwardOverTcp(byte[] query) {
        try (Socket s = new Socket()) {
            s.connect(new InetSocketAddress(upstreamResolverIp, 53), UPSTREAM_TIMEOUT_MS);
            s.setSoTimeout(UPSTREAM_TIMEOUT_MS);
            DataOutputStream out = new DataOutputStream(s.getOutputStream());
            DataInputStream in = new DataInputStream(s.getInputStream());
            out.writeShort(query.length);
            out.write(query);
            out.flush();
            int len = in.readUnsignedShort();
            if (len < 12 || len > MAX_TCP_DNS_SIZE) return null;
            byte[] resp = new byte[len];
            in.readFully(resp);
            return resp;
        } catch (IOException e) {
            return null;
        }
    }

    private static byte[] buildLabAResponse(
            int txId, int reqFlags, byte[] reqBytes, int questionEndOffset, String ipv4) {
        try {
            byte[] ipBytes = InetAddress.getByName(ipv4).getAddress();
            ByteArrayOutputStream out = new ByteArrayOutputStream(64);
            // Header (12 bytes)
            int rd = reqFlags & 0x0100;
            int respFlags = 0x8400 | rd | 0x0080; // QR=1, AA=1, RA=1, RCODE=0
            writeShort(out, txId);
            writeShort(out, respFlags);
            writeShort(out, 1); // QDCOUNT = 1
            writeShort(out, 1); // ANCOUNT = 1
            writeShort(out, 0); // NSCOUNT
            writeShort(out, 0); // ARCOUNT

            // Echo Question section verbatim
            out.write(reqBytes, 12, questionEndOffset - 12);

            // Answer section: pointer to QNAME at offset 12 (0xC00C)
            writeShort(out, 0xC00C);
            writeShort(out, 1); // TYPE A
            writeShort(out, 1); // CLASS IN
            writeInt(out, LAB_TTL_SECONDS);
            writeShort(out, 4); // RDLENGTH = 4
            out.write(ipBytes);
            return out.toByteArray();
        } catch (IOException e) {
            return buildErrorResponse(txId, reqFlags, 2);
        }
    }

    private static byte[] buildEmptyNoErrorResponse(
            int txId, int reqFlags, byte[] reqBytes, int questionEndOffset) {
        ByteArrayOutputStream out = new ByteArrayOutputStream(64);
        int rd = reqFlags & 0x0100;
        int respFlags = 0x8400 | rd | 0x0080; // QR=1, AA=1, RA=1, NOERROR
        writeShort(out, txId);
        writeShort(out, respFlags);
        writeShort(out, 1); // QDCOUNT
        writeShort(out, 0); // ANCOUNT
        writeShort(out, 0);
        writeShort(out, 0);
        out.write(reqBytes, 12, questionEndOffset - 12);
        return out.toByteArray();
    }

    private static byte[] buildErrorResponse(int txId, int reqFlags, int rcode) {
        ByteArrayOutputStream out = new ByteArrayOutputStream(12);
        int rd = reqFlags & 0x0100;
        int respFlags = 0x8000 | rd | (rcode & 0x0F);
        writeShort(out, txId);
        writeShort(out, respFlags);
        writeShort(out, 0);
        writeShort(out, 0);
        writeShort(out, 0);
        writeShort(out, 0);
        return out.toByteArray();
    }

    private static ParsedQuestion parseFirstQuestion(byte[] data) {
        int pos = 12;
        StringBuilder name = new StringBuilder();
        int labels = 0;
        while (pos < data.length) {
            int len = data[pos] & 0xFF;
            if (len == 0) {
                pos++;
                break;
            }
            // Reject compression pointers in question QNAME or oversized labels
            if ((len & 0xC0) != 0 || len > 63) {
                return null;
            }
            pos++;
            if (pos + len > data.length) {
                return null;
            }
            if (name.length() > 0) {
                name.append('.');
            }
            name.append(new String(data, pos, len, StandardCharsets.US_ASCII));
            pos += len;
            labels++;
            if (labels > 127 || name.length() > 253) {
                return null;
            }
        }
        if (name.isEmpty() || pos + 4 > data.length) {
            return null;
        }
        int qtype = ((data[pos] & 0xFF) << 8) | (data[pos + 1] & 0xFF);
        int qclass = ((data[pos + 2] & 0xFF) << 8) | (data[pos + 3] & 0xFF);
        return new ParsedQuestion(name.toString(), qtype, qclass, pos + 4);
    }

    private static void writeShort(ByteArrayOutputStream out, int v) {
        out.write((v >>> 8) & 0xFF);
        out.write(v & 0xFF);
    }

    private static void writeInt(ByteArrayOutputStream out, int v) {
        out.write((v >>> 24) & 0xFF);
        out.write((v >>> 16) & 0xFF);
        out.write((v >>> 8) & 0xFF);
        out.write(v & 0xFF);
    }

    private static String qtypeToString(int qtype) {
        return switch (qtype) {
            case 1 -> "A";
            case 2 -> "NS";
            case 5 -> "CNAME";
            case 12 -> "PTR";
            case 15 -> "MX";
            case 16 -> "TXT";
            case 28 -> "AAAA";
            case 33 -> "SRV";
            case 65 -> "HTTPS";
            default -> "TYPE" + qtype;
        };
    }

    private void recordLog(
            String protocol, String client, String qname, String qtype, String action, String answer) {
        queryLog.add(new DnsQueryLogEntry(
                LocalDateTime.now(), protocol, client, qname, qtype, action, answer));
        if (queryLog.size() > 500) {
            queryLog.remove(0);
        }
    }

    private void emitEvent(DnsLabEvent.DnsLabEventType type, String summary, Map<String, Object> details) {
        DnsLabEvent evt = DnsLabEvent.of(type, summary, details);
        for (DnsLabEventListener l : listeners) {
            try {
                l.onEvent(evt);
            } catch (Exception ignored) {
            }
        }
    }

    private record ParsedQuestion(String qname, int qtype, int qclass, int questionEndOffset) {}
}
