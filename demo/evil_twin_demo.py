#!/usr/bin/env python3
"""
RogueEye Consent-Based Multi-Fake-Endpoint Evil Twin Demo Script
================================================================
Runs with ZERO external pip dependencies on:
  - Windows / macOS / Linux laptops (Python 3)
  - Android phones (Termux or Pydroid 3) connected to RogueEye-Gateway

Demonstrates RogueEye dodging 4 simultaneous fake endpoints (Evil Twin OPEN lure,
stronger-signal Evil Twin WPA2 clone, Lookalike phishing SSID, and Unlisted Open AP)
while keeping connected laptops & phones safely bridged through the verified uplink.
"""

import argparse
import json
import sys
import time
import urllib.error
import urllib.request


def http_json(url: str, method: str = "GET", payload: dict | None = None, timeout: float = 5.0):
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {"Content-Type": "application/json"} if data is not None else {}
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read().decode("utf-8", errors="replace")
        return json.loads(raw) if raw.strip() else {}


def detect_target_kind(base_url: str) -> str:
    base = base_url.rstrip("/")
    try:
        st = http_json(base + "/api/status", timeout=2.5)
        if "apIp" in st and "naptActive" in st:
            return "esp32"
    except Exception:
        pass
    try:
        gw = http_json(base + "/api/gateway/status", timeout=2.5)
        if "apSsid" in gw:
            return "java"
    except Exception:
        pass
    return "unknown"


def print_status(base_url: str, kind: str):
    base = base_url.rstrip("/")
    print("\n" + "=" * 68)
    if kind == "esp32":
        st = http_json(base + "/api/status")
        clients = http_json(base + "/api/clients")
        scan = http_json(base + "/api/scan")
        print(f"Target       : ESP32-S3 Gateway ({base})")
        print(f"SoftAP       : {st.get('apSsid')} ({st.get('apIp')}) | NAPT={'ON' if st.get('naptActive') else 'OFF'}")
        print(f"Uplink       : {st.get('uplinkState')} -> {st.get('upstreamSsid') or 'NONE'} [{st.get('upstreamBssid') or '—'}]")
        print(f"16x2 LCD     : [{st.get('lcdLine1', '')}] | [{st.get('lcdLine2', '')}]")
        print(f"Clients ({len(clients)}/8):")
        for idx, c in enumerate(clients, 1):
            print(f"  {idx}. MAC={c.get('mac')}  IP={c.get('ip')}  RSSI={c.get('rssi')} dBm  ({c.get('connectedSec')}s)")
        print(f"Airspace ({len(scan)} APs):")
        for ap in scan:
            print(f"  - {ap.get('ssid'):<20} {ap.get('bssid')}  {ap.get('rssi'):>4} dBm  Ch{ap.get('channel'):<2}  AI={ap.get('aiRisk'):>3}/100  {ap.get('classification')}")
    else:
        gw = http_json(base + "/api/gateway/status")
        ai = http_json(base + "/api/ai/analysis")
        agents = http_json(base + "/api/agents")
        print(f"Target       : RogueEye Java/Docker Server ({base})")
        print(f"ESP32 Serial : connected={gw.get('connected')} port={gw.get('portName')} | NAPT={'ON' if gw.get('naptActive') else 'OFF'}")
        print(f"Uplink       : {gw.get('uplinkState')} -> {gw.get('upstreamSsid') or 'NONE'} [{gw.get('upstreamBssid') or '—'}]")
        print(f"16x2 LCD     : [{gw.get('lcdLine1', '')}] | [{gw.get('lcdLine2', '')}]")
        print(f"AI Posture   : {ai.get('postureScore')}/100 ({ai.get('postureLabel')}) | Critical={ai.get('criticalCount')} | Lookalikes={ai.get('lookalikeCount')}")
        print(f"Connected Fleet ({len(agents)} devices):")
        for idx, d in enumerate(agents, 1):
            print(f"  {idx}. {d.get('deviceName')}  IP={d.get('ipAddress')}  Status={d.get('verdict')}")
        print("Top AI Assessments:")
        for a in (ai.get("assessments") or [])[:8]:
            print(f"  - {a.get('ssid'):<20} {a.get('bssid')}  {a.get('rssi'):>4} dBm  AI={a.get('riskScore'):>3}/100  {a.get('verdict')}")
    print("=" * 68)


def toggle_demo(base_url: str, kind: str, start: bool):
    base = base_url.rstrip("/")
    mode = "start" if start else "stop"
    if kind == "esp32":
        res = http_json(f"{base}/api/demo?mode={mode}", method="POST")
        print(f"[ESP32-DEMO] mode={mode} -> {res}")
    else:
        res = http_json(f"{base}/api/demo/threats", method="POST", payload={"action": mode})
        print(f"[SERVER-DEMO] {res.get('message', res)}")
    time.sleep(1.5)
    print_status(base_url, kind)


def main():
    parser = argparse.ArgumentParser(
        description="RogueEye Consent-Based Multi-Fake-Endpoint Evil Twin Demo (Laptop & Phone)"
    )
    parser.add_argument(
        "--target",
        default="http://192.168.4.1",
        help="ESP32 Gateway (http://192.168.4.1) or Java/Docker Server (http://localhost:8080)",
    )
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--start", action="store_true", help="Launch 4 simulated Evil Twin/rogue endpoints")
    group.add_argument("--stop", action="store_true", help="Stop simulated Evil Twin/rogue endpoints")
    group.add_argument("--status", action="store_true", help="Print live gateway, client, LCD, and AI status")
    args = parser.parse_args()

    kind = detect_target_kind(args.target)
    if kind == "unknown" and args.target == "http://192.168.4.1":
        # Fallback check localhost:8080 if running locally on USB without being on SoftAP
        alt = "http://localhost:8080"
        alt_kind = detect_target_kind(alt)
        if alt_kind != "unknown":
            args.target = alt
            kind = alt_kind

    if kind == "unknown":
        print(f"ERROR: Could not reach RogueEye at {args.target}.")
        print("Connect your laptop or phone to Wi-Fi 'RogueEye-Gateway' (pass: RogueEye123) or pass --target http://localhost:8080")
        sys.exit(1)

    if args.start:
        toggle_demo(args.target, kind, True)
        return
    if args.stop:
        toggle_demo(args.target, kind, False)
        return
    if args.status:
        print_status(args.target, kind)
        return

    # Interactive mode
    print(f"Connected to RogueEye ({kind.upper()}) at {args.target}")
    print_status(args.target, kind)
    while True:
        print("\nChoose an action:")
        print("  1) Launch 4 Fake Evil Twin Endpoints (Consent Demo)")
        print("  2) Stop Fake Endpoints Demo")
        print("  3) Refresh Live Gateway + Connected Clients + AI Status")
        print("  4) Quit")
        choice = input("> ").strip()
        if choice == "1":
            toggle_demo(args.target, kind, True)
        elif choice == "2":
            toggle_demo(args.target, kind, False)
        elif choice == "3":
            print_status(args.target, kind)
        elif choice == "4" or choice.lower() in ("q", "exit"):
            break


if __name__ == "__main__":
    main()
