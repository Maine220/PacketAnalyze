# PacketAnalyze

A Python-based network packet sniffer that captures and logs IP traffic, highlighting known and unknown IP connections for basic network analysis.

## Features
- Captures a specified number of network packets using **Scapy**.
- Logs packet details (timestamp, source IP, destination IP, protocol) to a CSV file.
- Marks connections as **Known** or **Unknown** based on a configurable list of trusted IP ranges.
- Supports TCP, UDP, and ICMP packets.

## Getting Started

### Prerequisites
- Python 3.x
- Scapy library

Install Scapy using pip:

```bash
pip install scapy

Usage:
Run the sniffer with admin privleges to capture packets

```bash
sudo python3 packet_sniffer.py

Known IPs:
By default, the script considers the following IP prefixes as known:

142. Google
52. AWS
172. Google (YouTube, Gmail)
13. AWS
10. Private IPs (local network)
17. Apple
239. SSDP
224. mDNS
(I know theres a lot more that are known, adding later)

### Example Output
2025-09-13 20:10:45 | 10.xx.xx.xx -> 142.251.32.106 | UDP | Src: Known | Dst: Known
