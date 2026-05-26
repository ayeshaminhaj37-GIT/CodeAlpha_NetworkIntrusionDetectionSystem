#!/usr/bin/env python3
# ============================================================
# dashboard.py
# CodeAlpha Internship — Task 4: NIDS Dashboard
# Reads alerts.json and displays a visual dashboard
# Run: python3 dashboard.py
# ============================================================

import json
import os
from collections import Counter
from datetime import datetime

# ── COLOURS ────────────────────────────────────────────────
RED     = "\033[91m"
GREEN   = "\033[92m"
YELLOW  = "\033[93m"
CYAN    = "\033[96m"
MAGENTA = "\033[95m"
WHITE   = "\033[97m"
BLUE    = "\033[94m"
RESET   = "\033[0m"
BOLD    = "\033[1m"

ALERT_LOG = "alerts.json"

def load_alerts():
    if not os.path.exists(ALERT_LOG):
        print(f"{RED}[!] No alerts.json found. Run network_ids.py first.{RESET}")
        return []
    with open(ALERT_LOG) as f:
        return json.load(f)

def bar(value, max_val, width=30, color=CYAN):
    filled = int((value / max_val) * width) if max_val > 0 else 0
    empty  = width - filled
    return f"{color}{'█' * filled}{'░' * empty}{RESET}"

def severity_color(sev):
    return {
        "CRITICAL": RED,
        "HIGH"    : YELLOW,
        "MEDIUM"  : MAGENTA,
        "LOW"     : GREEN,
    }.get(sev, WHITE)

def print_dashboard(alerts):
    os.system("cls" if os.name == "nt" else "clear")

    print(f"{CYAN}{BOLD}")
    print("╔══════════════════════════════════════════════════════════╗")
    print("║          NIDS ALERT DASHBOARD — CodeAlpha Task 4        ║")
    print("╚══════════════════════════════════════════════════════════╝")
    print(f"{RESET}")

    if not alerts:
        print(f"{GREEN}  ✓ No alerts detected. Network is clean!{RESET}")
        return

    total = len(alerts)

    # ── STATS ROW ──────────────────────────────────────────
    sev_counts = Counter(a["severity"] for a in alerts)
    type_counts = Counter(a["type"] for a in alerts)
    ip_counts   = Counter(a["src_ip"] for a in alerts)

    print(f"{BOLD}  SUMMARY{RESET}")
    print(f"  {'─'*56}")
    print(f"  Total Alerts  : {BOLD}{total}{RESET}")
    print(f"  🔴 Critical   : {RED}{sev_counts.get('CRITICAL', 0)}{RESET}")
    print(f"  🟡 High       : {YELLOW}{sev_counts.get('HIGH', 0)}{RESET}")
    print(f"  🟣 Medium     : {MAGENTA}{sev_counts.get('MEDIUM', 0)}{RESET}")
    print(f"  🟢 Low        : {GREEN}{sev_counts.get('LOW', 0)}{RESET}")
    print()

    # ── ALERT TYPE BREAKDOWN ────────────────────────────────
    print(f"{BOLD}  ALERT TYPES{RESET}")
    print(f"  {'─'*56}")
    max_type = max(type_counts.values()) if type_counts else 1
    for t, count in type_counts.most_common():
        b = bar(count, max_type, width=25)
        print(f"  {t:<22} {b} {count}")
    print()

    # ── TOP OFFENDING IPs ───────────────────────────────────
    print(f"{BOLD}  TOP OFFENDING IPs{RESET}")
    print(f"  {'─'*56}")
    max_ip = max(ip_counts.values()) if ip_counts else 1
    for ip, count in ip_counts.most_common(5):
        b = bar(count, max_ip, width=25, color=RED)
        print(f"  {ip:<22} {b} {count} alert(s)")
    print()

    # ── RECENT ALERTS ───────────────────────────────────────
    print(f"{BOLD}  RECENT ALERTS (Last 10){RESET}")
    print(f"  {'─'*56}")
    print(f"  {'#':<4} {'Time':<22} {'Type':<20} {'Severity':<10} {'Src IP'}")
    print(f"  {'─'*56}")

    for a in alerts[-10:]:
        sc  = severity_color(a["severity"])
        num = str(a["id"])
        ts  = a["timestamp"][11:]  # just time part
        t   = a["type"][:18]
        sev = a["severity"]
        src = a["src_ip"]
        print(f"  {num:<4} {ts:<22} {t:<20} {sc}{sev:<10}{RESET} {src}")

    print()

    # ── ALERT DETAILS ───────────────────────────────────────
    print(f"{BOLD}  ALERT DETAILS{RESET}")
    print(f"  {'─'*56}")
    for a in alerts[-5:]:
        sc = severity_color(a["severity"])
        print(f"\n  {sc}{BOLD}[{a['type']}] #{a['id']}{RESET}")
        print(f"  Time   : {a['timestamp']}")
        print(f"  Src    : {a['src_ip']} → {a['dst_ip']}")
        print(f"  Detail : {a['detail']}")

    print(f"\n{CYAN}{'═'*60}{RESET}")
    print(f"  Dashboard generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"  Log file: {ALERT_LOG}")
    print(f"{CYAN}{'═'*60}{RESET}\n")

def main():
    alerts = load_alerts()
    print_dashboard(alerts)

if __name__ == "__main__":
    main()
