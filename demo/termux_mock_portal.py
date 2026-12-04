#!/usr/bin/env python3
"""
RogueEye Classroom Security Demonstration — Educational Mock HTTP Portal
Intended to run on an Android phone inside Termux during a controlled Evil Twin lab.

SAFETY RULES:
- Clearly labelled educational simulation ONLY.
- Never imitates real brands, banks, or university portals.
- Use DUMMY credentials only (e.g., student_demo / dummy123).
- No keylogger, no hidden capture, no HTTPS bypass.

Usage in Termux:
  python termux_mock_portal.py --port 8090
  python termux_mock_portal.py --port 8090 --controller auto
  python termux_mock_portal.py --port 8090 --controller http://<LAPTOP_IP>:8080
  python termux_mock_portal.py --port 8090 --controller off
"""

import argparse
import datetime
import html
import json
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer

CONTROLLER_MODE = "auto"
CONTROLLER_PORT = 8080


def build_portal_page(submitted_info=None):
    banner = ""
    if submitted_info:
        banner = f"""
        <div class="received">
          <h3>HTTP Request Reached the Rogue Phone!</h3>
          <p><strong>Submitted Dummy Username:</strong> <code>{html.escape(submitted_info['user'])}</code></p>
          <p><strong>Submitted Dummy Passphrase:</strong> <code>{html.escape(submitted_info['pass'])}</code></p>
          <p><strong>Client IP:</strong> <code>{html.escape(submitted_info['client_ip'])}</code> &middot;
             <strong>Time:</strong> <code>{html.escape(submitted_info['time'])}</code></p>
          <p class="note">This demonstrates that any information voluntarily submitted over plaintext HTTP to a rogue access point's portal goes directly to the rogue operator.</p>
        </div>
        """

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>RogueEye Classroom Demo — Mock Wi-Fi Portal</title>
  <style>
    *{{box-sizing:border-box;margin:0;padding:0}}
    body{{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;background:#1a0b0b;color:#fef2f2;padding:24px;line-height:1.5}}
    .wrap{{max-width:520px;margin:20px auto;background:#291111;border:2px solid #ef4444;border-radius:14px;padding:24px}}
    .warn{{background:#7f1d1d;color:#fecaca;border:1px solid #f87171;border-radius:10px;padding:12px 14px;font-size:13px;font-weight:700;margin-bottom:18px}}
    h1{{font-size:22px;margin-bottom:6px;color:#fff}}
    .sub{{color:#fca5a5;font-size:13px;margin-bottom:18px}}
    label{{display:block;font-size:13px;font-weight:600;margin:10px 0 4px;color:#fecaca}}
    input{{width:100%;padding:10px 12px;border-radius:8px;border:1px solid #7f1d1d;background:#140707;color:#fff;font-size:15px}}
    button{{margin-top:16px;width:100%;padding:12px;border:none;border-radius:10px;background:#dc2626;color:#fff;font-size:15px;font-weight:700;cursor:pointer}}
    .received{{margin-top:18px;background:#1e1b4b;border:1px solid #818cf8;border-radius:10px;padding:14px;color:#e0e7ff;font-size:13px}}
    .received h3{{color:#a5b4fc;margin-bottom:8px;font-size:15px}}
    .note{{margin-top:8px;color:#c7d2fe;font-size:12px}}
    code{{background:#0f172a;padding:2px 6px;border-radius:4px;font-family:Consolas,monospace}}
  </style>
</head>
<body>
  <div class="wrap">
    <div class="warn">
      CLASSROOM SECURITY DEMONSTRATION ONLY — MOCK ROGUE PORTAL.<br>
      DO NOT ENTER REAL PASSWORDS. Use dummy test values only (e.g., demo_user / test123).
    </div>
    <h1>RogueEye Lab — Simulated Captive Portal</h1>
    <p class="sub">Educational demonstration hosted on the test Android hotspot phone (HTTP). No real service or organization is imitated.</p>

    <form method="POST" action="/submit">
      <label for="dummy_user">Dummy Test Username</label>
      <input id="dummy_user" name="dummy_user" type="text" placeholder="e.g. student_demo" required>

      <label for="dummy_pass">Dummy Test Value (NOT a real password)</label>
      <input id="dummy_pass" name="dummy_pass" type="text" placeholder="e.g. dummy_pass_123" required>

      <button type="submit">Submit Dummy Test Form</button>
    </form>
    {banner}
  </div>
</body>
</html>
"""


def resolve_and_validate_controller(client_ip):
    """
    Resolves the candidate RogueEye controller URL and validates connectivity
    via GET /status before attempting to post a demo portal event.
    """
    mode = (CONTROLLER_MODE or "").strip()
    if not mode or mode.lower() == "off":
        return None, "Callback disabled (--controller off)"

    if mode.lower() == "auto":
        candidate = f"http://{client_ip}:{CONTROLLER_PORT}"
    else:
        candidate = mode.rstrip("/")

    status_url = candidate + "/status"
    try:
        req = urllib.request.Request(status_url, method="GET")
        with urllib.request.urlopen(req, timeout=1.5) as resp:
            if resp.status == 200:
                return candidate, "validated"
            return None, f"Unexpected HTTP {resp.status} from {status_url}"
    except Exception as exc:
        return None, (
            f"Could not reach controller at {status_url} ({exc}). "
            "Local Termux portal demonstration still works normally; "
            "Windows Firewall on a Public hotspot profile may be blocking inbound port 8080."
        )


def notify_controller(client_ip, dummy_user, timestamp):
    target_url, reason = resolve_and_validate_controller(client_ip)
    if not target_url:
        print(f"[PORTAL] Controller callback skipped: {reason}", flush=True)
        return False

    try:
        payload = json.dumps({
            "source": "USER_DEMO_PORTAL",
            "dummyUser": dummy_user,
            "clientIp": client_ip,
            "timestamp": timestamp,
            "message": f"User submitted dummy form ('{dummy_user}') to Android mock HTTP portal"
        }).encode("utf-8")
        req = urllib.request.Request(
            target_url + "/api/demo/portal-event",
            data=payload,
            headers={"Content-Type": "application/json; charset=UTF-8"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=2) as resp:
            resp.read()
        print(f"[PORTAL] Controller event delivered to {target_url}/api/demo/portal-event", flush=True)
        return True
    except Exception as exc:
        print(f"[PORTAL] Controller event POST failed ({exc}) — local portal unaffected.", flush=True)
        return False


class MockPortalHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        body = build_portal_page().encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        length = min(int(self.headers.get("Content-Length", "0")), 4096)
        raw = self.rfile.read(length).decode("utf-8", errors="replace")
        form = urllib.parse.parse_qs(raw)
        dummy_user = form.get("dummy_user", ["(empty)"])[0][:64]
        dummy_pass = form.get("dummy_pass", ["(empty)"])[0][:64]
        client_ip = self.client_address[0]
        ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        print("\n====================================================")
        print("  [CLASSROOM DEMO] HTTP FORM RECEIVED ON PHONE!")
        print(f"  Timestamp       : {ts}")
        print(f"  Client IP       : {client_ip}")
        print(f"  Dummy Username  : {dummy_user}")
        print(f"  Dummy Value     : {dummy_pass}")
        print("====================================================\n", flush=True)

        notify_controller(client_ip, dummy_user, ts)

        body = build_portal_page({
            "user": dummy_user,
            "pass": dummy_pass,
            "client_ip": client_ip,
            "time": ts,
        }).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):
        print(f"[HTTP] {self.client_address[0]} - {fmt % args}", flush=True)


def main():
    global CONTROLLER_MODE, CONTROLLER_PORT
    parser = argparse.ArgumentParser(description="RogueEye Classroom Mock HTTP Portal (Termux)")
    parser.add_argument("--bind", default="0.0.0.0", help="Bind address (default: 0.0.0.0)")
    parser.add_argument("--port", type=int, default=8090, help="HTTP port (default: 8090)")
    parser.add_argument(
        "--controller",
        default="auto",
        help="Controller URL: 'auto' (probe client IP:8080), explicit 'http://<IP>:8080', or 'off'",
    )
    parser.add_argument("--controller-port", type=int, default=8080, help="Controller port for auto mode (default: 8080)")
    args = parser.parse_args()
    CONTROLLER_MODE = args.controller.strip()
    CONTROLLER_PORT = args.controller_port

    server = HTTPServer((args.bind, args.port), MockPortalHandler)
    print("====================================================")
    print("  ROGUEEYE CLASSROOM MOCK HTTP PORTAL (Termux)")
    print(f"  Listening on : http://{args.bind}:{args.port}/")
    print(f"  Callback     : {CONTROLLER_MODE} (validates /status on port {CONTROLLER_PORT} before POST)")
    print("  Use DUMMY credentials only. Press Ctrl+C to stop.")
    print("====================================================", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[PORTAL] Stopped cleanly.")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
