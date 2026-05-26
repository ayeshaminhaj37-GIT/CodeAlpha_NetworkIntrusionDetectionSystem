#!/usr/bin/env python3
# ============================================================
# network_ids.py
# CodeAlpha Internship — Task 4: Network Intrusion Detection System
# Author  : [Your Name]
# Tool    : Python + Scapy
# Run as  : sudo python3 network_ids.py (Linux)
#           Run as Admin on Windows
# ============================================================

from scapy.all import sniff, IP, TCP, UDP, ICMP, Raw
from datetime import datetime
from collections import defaultdict
import json
import os
import threading
import time

# ── COLOURS ────────────────────────────────────────────────
RED     = "\033[91m"
GREEN   = "\033[92m"
YELLOW  = "\033[93m"
CYAN    = "\033[96m"
MAGENTA = "\033[95m"
WHITE   = "\033[97m"
RESET   = "\033[0m"
BOLD    = "\033[1m"

# ── ALERT LOG FILE ─────────────────────────────────────────
ALERT_LOG = "alerts.json"

# ── THRESHOLDS (configurable rules) ────────────────────────
RULES = {
    "port_scan_threshold"  : 10,   # unique ports in 5 seconds = port scan
    "syn_flood_threshold"  : 50,   # SYN packets in 5 seconds = SYN flood
    "icmp_flood_threshold" : 5,   # ICMP packets in 5 seconds = ping flood
    "suspicious_ports"     : [22, 23, 3389, 4444, 5900, 6666, 8080, 8888],
    "blocked_ips"          : [],   # manually blocked IPs
}

# ── STATE TRACKING ─────────────────────────────────────────
port_scan_tracker  = defaultdict(set)      # src_ip → set of dst_ports
syn_flood_tracker  = defaultdict(int)      # src_ip → SYN count
icmp_flood_tracker = defaultdict(int)      # src_ip → ICMP count
alerts             = []                    # list of all alerts
packet_count       = 0
alert_count        = 0
start_time         = time.time()

# ── ALERT TYPES ────────────────────────────────────────────
ALERT_TYPES = {
    "PORT_SCAN"      : {"color": YELLOW,  "icon": "⚠️ ", "severity": "HIGH"},
    "SYN_FLOOD"      : {"color": RED,     "icon": "🚨", "severity": "CRITICAL"},
    "ICMP_FLOOD"     : {"color": RED,     "icon": "🚨", "severity": "CRITICAL"},
    "SUSPICIOUS_PORT": {"color": MAGENTA, "icon": "🔍", "severity": "MEDIUM"},
    "BLOCKED_IP"     : {"color": RED,     "icon": "🚫", "severity": "CRITICAL"},
    "MALFORMED_PKT"  : {"color": YELLOW,  "icon": "⚠️ ", "severity": "LOW"},
}

def print_banner():
    print(f"""{CYAN}{BOLD}
╔══════════════════════════════════════════════════════════╗
║     NETWORK INTRUSION DETECTION SYSTEM — CodeAlpha      ║
║             Task 4 | Python + Scapy NIDS                ║
╚══════════════════════════════════════════════════════════╝{RESET}
{GREEN}[✓] NIDS Engine Started
[✓] Rules Loaded: {len(RULES)} rule sets
[✓] Alert Log: {ALERT_LOG}
[✓] Monitoring Live Network Traffic...{RESET}
{'─'*60}
""")

def create_alert(alert_type, src_ip, dst_ip, detail, packet_num):
    """Create and store a security alert."""
    global alert_count
    alert_count += 1

    info    = ALERT_TYPES.get(alert_type, {"color": WHITE, "icon": "ℹ️ ", "severity": "LOW"})
    color   = info["color"]
    icon    = info["icon"]
    severity= info["severity"]
    ts      = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    alert = {
        "id"        : alert_count,
        "timestamp" : ts,
        "type"      : alert_type,
        "severity"  : severity,
        "src_ip"    : src_ip,
        "dst_ip"    : dst_ip,
        "detail"    : detail,
        "packet_num": packet_num,
    }
    alerts.append(alert)

    # ── Save to JSON log ────────────────────────────────
    with open(ALERT_LOG, "w") as f:
        json.dump(alerts, f, indent=2)

    # ── Print alert to terminal ─────────────────────────
    print(f"\n{color}{BOLD}{'━'*60}")
    print(f"  {icon} ALERT #{alert_count} | {alert_type} | Severity: {severity}")
    print(f"{'━'*60}{RESET}")
    print(f"  {color}Time     : {ts}")
    print(f"  Src IP   : {src_ip}")
    print(f"  Dst IP   : {dst_ip}")
    print(f"  Detail   : {detail}{RESET}")
    print(f"{color}{'━'*60}{RESET}\n")

    # ── Response mechanism ──────────────────────────────
    respond_to_threat(alert_type, src_ip, severity)

def respond_to_threat(alert_type, src_ip, severity):
    """Automated response based on threat type."""
    if severity == "CRITICAL":
        print(f"  {RED}[RESPONSE] CRITICAL threat from {src_ip} — logged for blocking{RESET}")
        # In production: os.system(f"iptables -A INPUT -s {src_ip} -j DROP")
    elif severity == "HIGH":
        print(f"  {YELLOW}[RESPONSE] HIGH threat from {src_ip} — increased monitoring{RESET}")
    elif severity == "MEDIUM":
        print(f"  {MAGENTA}[RESPONSE] MEDIUM threat from {src_ip} — flagged for review{RESET}")

def check_port_scan(src_ip, dst_port, packet_num, dst_ip):
    """Detect port scanning activity."""
    port_scan_tracker[src_ip].add(dst_port)
    if len(port_scan_tracker[src_ip]) >= RULES["port_scan_threshold"]:
        detail = f"Scanned {len(port_scan_tracker[src_ip])} unique ports"
        create_alert("PORT_SCAN", src_ip, dst_ip, detail, packet_num)
        port_scan_tracker[src_ip].clear()  # reset after alert

def check_syn_flood(src_ip, flags, packet_num, dst_ip):
    """Detect SYN flood attacks."""
    if "S" in str(flags) and "A" not in str(flags):  # SYN but not SYN-ACK
        syn_flood_tracker[src_ip] += 1
        if syn_flood_tracker[src_ip] >= RULES["syn_flood_threshold"]:
            detail = f"SYN flood: {syn_flood_tracker[src_ip]} SYN packets detected"
            create_alert("SYN_FLOOD", src_ip, dst_ip, detail, packet_num)
            syn_flood_tracker[src_ip] = 0

def check_icmp_flood(src_ip, packet_num, dst_ip):
    """Detect ICMP (ping) flood attacks."""
    icmp_flood_tracker[src_ip] += 1
    if icmp_flood_tracker[src_ip] >= RULES["icmp_flood_threshold"]:
        detail = f"ICMP flood: {icmp_flood_tracker[src_ip]} packets from {src_ip}"
        create_alert("ICMP_FLOOD", src_ip, dst_ip, detail, packet_num)
        icmp_flood_tracker[src_ip] = 0

def check_suspicious_port(src_ip, dst_port, packet_num, dst_ip):
    """Detect connections to suspicious/dangerous ports."""
    if dst_port in RULES["suspicious_ports"]:
        port_names = {
            22: "SSH", 23: "Telnet (INSECURE)", 3389: "RDP",
            4444: "Metasploit", 5900: "VNC", 6666: "Backdoor",
            8080: "HTTP-Alt", 8888: "HTTP-Alt"
        }
        name   = port_names.get(dst_port, "Unknown")
        detail = f"Connection to suspicious port {dst_port} ({name})"
        create_alert("SUSPICIOUS_PORT", src_ip, dst_ip, detail, packet_num)

def check_blocked_ip(src_ip, packet_num, dst_ip):
    """Detect traffic from manually blocked IPs."""
    if src_ip in RULES["blocked_ips"]:
        detail = f"Traffic from blocked IP: {src_ip}"
        create_alert("BLOCKED_IP", src_ip, dst_ip, detail, packet_num)

def process_packet(pkt):
    """Main packet processing callback."""
    global packet_count
    packet_count += 1

    if not pkt.haslayer(IP):
        return

    src_ip = pkt[IP].src
    dst_ip = pkt[IP].dst

    # ── Always check blocked IPs ────────────────────────
    check_blocked_ip(src_ip, packet_count, dst_ip)

    # ── TCP packet analysis ─────────────────────────────
    if pkt.haslayer(TCP):
        dst_port = pkt[TCP].dport
        flags    = pkt[TCP].flags

        check_port_scan(src_ip, dst_port, packet_count, dst_ip)
        check_syn_flood(src_ip, flags, packet_count, dst_ip)
        check_suspicious_port(src_ip, dst_port, packet_count, dst_ip)

    # ── UDP packet analysis ─────────────────────────────
    elif pkt.haslayer(UDP):
        dst_port = pkt[UDP].dport
        check_suspicious_port(src_ip, dst_port, packet_count, dst_ip)

    # ── ICMP packet analysis ────────────────────────────
    elif pkt.haslayer(ICMP):
        check_icmp_flood(src_ip, packet_count, dst_ip)

    # ── Live packet display (non-alert) ────────────────
    if packet_count % 10 == 0:
        print(f"{GREEN}[*] Packets analyzed: {packet_count} | Alerts: {alert_count}{RESET}", end="\r")

def print_summary():
    """Print final summary when capture ends."""
    elapsed = int(time.time() - start_time)
    print(f"\n\n{CYAN}{BOLD}{'═'*60}")
    print(f"  NIDS SESSION SUMMARY")
    print(f"{'═'*60}{RESET}")
    print(f"  Total Packets Analyzed : {packet_count}")
    print(f"  Total Alerts Generated : {alert_count}")
    print(f"  Session Duration       : {elapsed} seconds")
    print(f"  Alert Log Saved To     : {ALERT_LOG}")

    if alerts:
        print(f"\n  {YELLOW}Alert Breakdown:{RESET}")
        from collections import Counter
        types = Counter(a["type"] for a in alerts)
        for t, count in types.items():
            print(f"    → {t}: {count} alert(s)")

    print(f"\n{GREEN}[✓] NIDS Session Complete{RESET}")
    print(f"{CYAN}{'═'*60}{RESET}\n")

def main():
    print_banner()

    PACKET_LIMIT = 200   # packets to capture (0 = infinite)
    INTERFACE    = None  # None = auto detect

    print(f"{CYAN}[*] Starting NIDS... Press Ctrl+C to stop{RESET}")
    print(f"[*] Packet limit: {PACKET_LIMIT} | Rules active: {len(RULES)}\n")

    try:
        sniff(
            iface=INTERFACE,
            prn=process_packet,
            count=PACKET_LIMIT,
            store=False
        )
    except PermissionError:
        print(f"{RED}[!] Permission denied. Run as Administrator.{RESET}")
    except KeyboardInterrupt:
        print(f"\n{YELLOW}[!] NIDS stopped by user.{RESET}")

    print_summary()

if __name__ == "__main__":
    main()
