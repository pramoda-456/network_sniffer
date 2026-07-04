"""
CodeAlpha Cybersecurity Internship - Task 1
Basic Network Sniffer

This program captures live network packets on a chosen interface and
analyzes them to display useful information such as:
    - Source and Destination IP addresses
    - Protocol (TCP / UDP / ICMP / Other)
    - Source and Destination Ports (for TCP/UDP)
    - Payload data (raw bytes, printable form)

Library used: scapy (built on top of raw sockets)

IMPORTANT / ETHICAL NOTE:
    Only run this on a network you own or have explicit permission to
    monitor (e.g. your own home network, a lab/VM, or a network where
    you have authorization). Capturing traffic on networks you don't
    own or don't have permission to monitor may be illegal.

Requirements:
    pip install scapy
    Run with administrator/root privileges (packet sniffing needs raw
    socket access):
        Windows -> run terminal "as Administrator"
        Linux/Mac -> sudo python3 network_sniffer.py
"""

import scapy.all
from datetime import datetime

# Simple counter to number the packets as they arrive
packet_count = 0


def get_protocol_name(packet):
    """Return a human-readable protocol name for the packet."""
    if packet.haslayer(scapy.all.TCP):
        return "TCP"
    elif packet.haslayer(scapy.all.UDP):
        return "UDP"
    elif packet.haslayer(scapy.all.ICMP):
        return "ICMP"
    else:
        return "OTHER"


def process_packet(packet):
    """
    Callback function executed for every captured packet.
    Extracts and prints the IP layer info, transport layer info,
    and a preview of the payload if present.
    """
    global packet_count

    # We only care about packets that have an IP layer
    if packet.haslayer(scapy.all.IP):
        packet_count += 1

        ip_layer = packet[scapy.all.IP]
        src_ip = ip_layer.src
        dst_ip = ip_layer.dst
        protocol = get_protocol_name(packet)
        timestamp = datetime.now().strftime("%H:%M:%S")

        print("=" * 70)
        print(f"[{packet_count}] Time: {timestamp}")
        print(f"    Source IP      : {src_ip}")
        print(f"    Destination IP : {dst_ip}")
        print(f"    Protocol       : {protocol}")

        # Extract port info if TCP or UDP
        if packet.haslayer(scapy.all.TCP):
            tcp_layer = packet[scapy.all.TCP]
            print(f"    Source Port    : {tcp_layer.sport}")
            print(f"    Dest Port      : {tcp_layer.dport}")
            print(f"    TCP Flags      : {tcp_layer.flags}")
        elif packet.haslayer(scapy.all.UDP):
            udp_layer = packet[scapy.all.UDP]
            print(f"    Source Port    : {udp_layer.sport}")
            print(f"    Dest Port      : {udp_layer.dport}")
        elif packet.haslayer(scapy.all.ICMP):
            icmp_layer = packet[scapy.all.ICMP]
            print(f"    ICMP Type      : {icmp_layer.type}")
            print(f"    ICMP Code      : {icmp_layer.code}")

        # Show a preview of the raw payload, if any
        if packet.haslayer(scapy.all.Raw):
            raw_bytes = bytes(packet[scapy.all.Raw].load)
            # Try to decode as text; fall back to showing raw bytes
            try:
                text_preview = raw_bytes.decode("utf-8", errors="replace")
            except Exception:
                text_preview = str(raw_bytes)

            # Trim long payloads for readability
            preview = text_preview[:100]
            print(f"    Payload Preview: {preview}")

        print(f"    Packet Size    : {len(packet)} bytes")


def start_sniffing(interface=None, packet_count_limit=0, bpf_filter=None):
    """
    Start capturing packets.

    Parameters:
        interface (str)   : Network interface to sniff on (e.g. 'eth0',
                             'Wi-Fi'). If None, scapy picks the default.
        packet_count_limit (int): Number of packets to capture. 0 = infinite
                             (stop manually with Ctrl+C).
        bpf_filter (str)   : Optional BPF filter string, e.g. "tcp",
                             "udp", "icmp", "port 80", "host 192.168.1.5"
    """
    print("Starting Network Sniffer...")
    print("Press Ctrl+C to stop capturing.\n")

    scapy.all.sniff(
        iface=interface,
        prn=process_packet,
        count=packet_count_limit,
        filter=bpf_filter,
        store=False,  # don't keep packets in memory, just process them
    )


if __name__ == "__main__":
    # ---- CONFIGURATION (edit as needed) ----
    INTERFACE = None        # e.g. "Wi-Fi", "eth0" or None for default
    COUNT = 0                # 0 = capture forever until Ctrl+C, or set e.g. 50
    FILTER = None            # e.g. "tcp", "udp", "icmp", "port 80"
    # -----------------------------------------

    try:
        start_sniffing(interface=INTERFACE, packet_count_limit=COUNT, bpf_filter=FILTER)
    except KeyboardInterrupt:
        print("\n\nSniffing stopped by user.")
    except PermissionError:
        print("\nPermission denied. Try running this script as Administrator/root.")
    except Exception as e:
        print(f"\nAn error occurred: {e}")
