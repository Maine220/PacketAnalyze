from scapy.all import sniff, IP, TCP, UDP
import csv
from datetime import datetime


PACKET_COUNT = 50

OUTPUT_FILE = "captured_packets.csv"

# list of known connections
KNOWN_IPS = ["142.", # Google
            "52.", # AWS
            "172.", # Google (Youtube, Gmail)
            "13.", # AWS
            "10.", # Private IPs - my mac + wifi connections
            "17.", # Apple
            "239.", # SSDP
            "224." #mDNS
            ]

def process_packet(packet):
    # Only handles IP Packets
    if IP in packet:
        pkt_time = datetime.fromtimestamp(packet.time).strftime('%Y-%m-%d %H:%M:%S')
        src = packet[IP].src            # gets source IP
        dst = packet[IP].dst            # gets destination IP
        proto_num = packet[IP].proto    # gets protocol number
        if proto_num == 6:
            proto = "TCP"
        elif proto_num == 17:
            proto = "UDP"
        elif proto_num == 1:
            proto = "ICMP"
        else:
            proto = str(proto_num)

    if proto == "TCP":
        src_port = packet[TCP].sport
        dst_port = packet[TCP].dport
    elif proto == "UDP":
        src_port = packet[UDP].sport
        dst_port = packet[UDP].dport
    else:
        src_port = dst_port = "N/A"

    src_status = "Known" if any(src.startswith(prefix) for prefix in KNOWN_IPS) else "Unknown"
    dst_status = "Known" if any(dst.startswith(prefix) for prefix in KNOWN_IPS) else "Unknown"

    print(f"{pkt_time} | {src}:{src_port} -> {dst}:{dst_port} | {proto} | Src: {src_status} | Dst: {dst_status}")

    # Save to CSV
    with open(OUTPUT_FILE, 'a', newline='') as csvfile:
        writer = csv.writer(csvfile)
        writer.writerow([pkt_time, src, dst, proto])

# Initialize CSV file with headers
with open(OUTPUT_FILE, 'w', newline='') as csvfile:
    writer = csv.writer(csvfile)
    writer.writerow(["Time", "Source IP", "Destination IP", "Protocol"])

# Start sniffing
print(f"Sniffing {PACKET_COUNT} packets...")
sniff(prn=process_packet, count=PACKET_COUNT, filter="ip")
print(f"Packets saved to {OUTPUT_FILE}")