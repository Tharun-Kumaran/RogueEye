package com.rogueeye.dnslab;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.Executors;

/**
 * Hosts two isolated local loopback HTTP demonstration servers:
 * - 127.0.0.10:<port> -> Trusted educational destination
 * - 127.0.0.20:<port> -> Simulated DNS redirection educational destination
 *
 * Strictly educational: no commercial branding, no login forms, no password inputs,
 * and no credential capture.
 */
public class LabWebServer {

    public static final int DEFAULT_HTTP_PORT = 8088;

    private final int httpPort;
    private HttpServer trustedServer;
    private HttpServer redirectedServer;
    private volatile boolean running = false;

    private final CopyOnWriteArrayList<DnsLabEventListener> listeners = new CopyOnWriteArrayList<>();

    public LabWebServer() {
        this(DEFAULT_HTTP_PORT);
    }

    public LabWebServer(int httpPort) {
        this.httpPort = httpPort;
    }

    public void addEventListener(DnsLabEventListener listener) {
        if (listener != null) {
            listeners.add(listener);
        }
    }

    public int getHttpPort() {
        return httpPort;
    }

    public boolean isRunning() {
        return running;
    }

    public synchronized void start() throws IOException {
        if (running) {
            return;
        }
        trustedServer = HttpServer.create(
                new InetSocketAddress(LabDnsServer.TRUSTED_DEMO_IP, httpPort), 0);
        trustedServer.createContext("/", exchange -> handlePage(exchange, false));
        trustedServer.setExecutor(Executors.newVirtualThreadPerTaskExecutor());

        redirectedServer = HttpServer.create(
                new InetSocketAddress(LabDnsServer.REDIRECT_DEMO_IP, httpPort), 0);
        redirectedServer.createContext("/", exchange -> handlePage(exchange, true));
        redirectedServer.setExecutor(Executors.newVirtualThreadPerTaskExecutor());

        trustedServer.start();
        redirectedServer.start();
        running = true;
    }

    public synchronized void stop() {
        running = false;
        if (trustedServer != null) {
            trustedServer.stop(0);
            trustedServer = null;
        }
        if (redirectedServer != null) {
            redirectedServer.stop(0);
            redirectedServer = null;
        }
    }

    private void handlePage(HttpExchange exchange, boolean isSimulatedRedirect) throws IOException {
        String destinationType = isSimulatedRedirect ? "SIMULATED_REDIRECT" : "TRUSTED_DEMO";
        String boundIp = isSimulatedRedirect ? LabDnsServer.REDIRECT_DEMO_IP : LabDnsServer.TRUSTED_DEMO_IP;
        String hostHeader = exchange.getRequestHeaders().getFirst("Host");
        String remoteIp = exchange.getRemoteAddress().getAddress().getHostAddress();

        Map<String, Object> details = new LinkedHashMap<>();
        details.put("destinationType", destinationType);
        details.put("boundIp", boundIp);
        details.put("port", httpPort);
        details.put("hostHeader", hostHeader == null ? "" : hostHeader);
        details.put("path", exchange.getRequestURI().getPath());
        details.put("client", remoteIp);

        emitEvent(DnsLabEvent.DnsLabEventType.TEST_DESTINATION_REACHED,
                "Reached " + destinationType + " page at " + boundIp + ":" + httpPort,
                details);

        String html = isSimulatedRedirect ? buildRedirectHtml(boundIp) : buildTrustedHtml(boundIp);
        byte[] bytes = html.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "text/html; charset=UTF-8");
        exchange.getResponseHeaders().set("Cache-Control", "no-store");
        exchange.sendResponseHeaders(200, bytes.length);
        try (var out = exchange.getResponseBody()) {
            out.write(bytes);
        }
    }

    private String buildTrustedHtml(String ip) {
        return """
                <!DOCTYPE html>
                <html lang="en">
                <head>
                  <meta charset="UTF-8">
                  <title>RogueEye DNS Lab — Trusted Demonstration Page</title>
                  <style>
                    body{font-family:Segoe UI,Arial,sans-serif;background:#071912;color:#e2f8ee;margin:0;padding:40px}
                    .card{max-width:680px;margin:0 auto;background:#0d2b1f;border:2px solid #10b981;border-radius:14px;padding:28px}
                    .badge{display:inline-block;background:#065f46;color:#6ee7b7;padding:5px 12px;border-radius:999px;font-size:12px;font-weight:700;letter-spacing:.05em}
                    h1{margin:14px 0 8px;font-size:26px;color:#ecfdf5}
                    p{line-height:1.6;color:#a7f3d0}
                    .meta{background:#052e16;border:1px solid #047857;border-radius:8px;padding:12px 14px;font-family:Consolas,monospace;font-size:13px;margin-top:16px}
                  </style>
                </head>
                <body>
                  <div class="card">
                    <div class="badge">EDUCATIONAL SIMULATION — TRUSTED DESTINATION</div>
                    <h1>Trusted Lab Destination Reached</h1>
                    <p>This is an isolated <strong>RogueEye DNS Lab</strong> demonstration page. The reserved test domain <code>trusted.lab.test</code> resolved normally to the trusted local loopback endpoint.</p>
                    <p>No real services are imitated and no credentials or personal inputs are collected.</p>
                    <div class="meta">
                      Domain      : trusted.lab.test<br>
                      Endpoint IP : """ + ip + ":" + httpPort + """
                      <br>Mode        : TRUSTED (Normal Lab Resolution)
                    </div>
                  </div>
                </body>
                </html>
                """;
    }

    private String buildRedirectHtml(String ip) {
        return """
                <!DOCTYPE html>
                <html lang="en">
                <head>
                  <meta charset="UTF-8">
                  <title>RogueEye DNS Lab — Simulated Redirection Destination</title>
                  <style>
                    body{font-family:Segoe UI,Arial,sans-serif;background:#1f0b0b;color:#fee2e2;margin:0;padding:40px}
                    .card{max-width:680px;margin:0 auto;background:#2f1111;border:2px solid #ef4444;border-radius:14px;padding:28px}
                    .badge{display:inline-block;background:#7f1d1d;color:#fca5a5;padding:5px 12px;border-radius:999px;font-size:12px;font-weight:700;letter-spacing:.05em}
                    h1{margin:14px 0 8px;font-size:26px;color:#fef2f2}
                    p{line-height:1.6;color:#fecaca}
                    .meta{background:#450a0a;border:1px solid #b91c1c;border-radius:8px;padding:12px 14px;font-family:Consolas,monospace;font-size:13px;margin-top:16px}
                  </style>
                </head>
                <body>
                  <div class="card">
                    <div class="badge">EDUCATIONAL SIMULATION — SIMULATED DNS REDIRECTION</div>
                    <h1>Simulated DNS Redirection Destination</h1>
                    <p>This page demonstrates how a rogue or altered DNS answer for the reserved test domain <code>trusted.lab.test</code> directs traffic to a different server address while keeping the same domain name.</p>
                    <p><strong>Educational notice:</strong> This is a safe, loopback-only simulation. No passwords, forms, or real domains are involved.</p>
                    <div class="meta">
                      Domain      : trusted.lab.test<br>
                      Endpoint IP : """ + ip + ":" + httpPort + """
                      <br>Mode        : SIMULATED REDIRECTION (Lab Demonstration)
                    </div>
                  </div>
                </body>
                </html>
                """;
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
}
