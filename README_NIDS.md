# Network Intrusion Detection System — CodeAlpha Task 4

## What it does
A Python-based Network Intrusion Detection System (NIDS) that monitors live network traffic, detects threats in real time, generates alerts, and displays a visual dashboard.

## Features
- Real-time packet capture and analysis
- Detects Port Scanning attacks
- Detects SYN Flood attacks
- Detects ICMP (Ping) Flood attacks
- Detects connections to suspicious ports
- Blocks traffic from manually blacklisted IPs
- Automated response mechanism per threat severity
- Saves all alerts to alerts.json log file
- Visual terminal dashboard with graphs and stats

## Detection Rules
| Rule | Threshold | Severity |
|------|-----------|----------|
| Port Scan | 10 unique ports in session | HIGH |
| SYN Flood | 50 SYN packets from one IP | CRITICAL |
| ICMP Flood | 20 ICMP packets from one IP | CRITICAL |
| Suspicious Port | Port 22,23,3389,4444,5900 | MEDIUM |
| Blocked IP | Manual blacklist | CRITICAL |

## Technologies Used
- Python 3.13
- Scapy — packet capture and analysis
- Npcap — Windows network driver
- JSON — alert logging

## How to Install
pip install scapy

Also install Npcap from: https://npcap.com/#download

## How to Run

### Step 1 — Start NIDS (Run as Administrator)
python network_ids.py

### Step 2 — View Dashboard (after capture)
python dashboard.py

## Files
- network_ids.py — Main NIDS engine
- dashboard.py — Alert dashboard visualization
- alerts.json — Auto-generated alert log (created on first run)
- requirements.txt — Dependencies

## Sample Output
The NIDS captures packets and displays real-time alerts:
- Port scan detected from suspicious IP
- SYN flood attack identified and logged
- Connections to backdoor ports flagged

## Author
[Your Name] — CodeAlpha Cybersecurity Internship
