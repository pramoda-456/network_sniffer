# Task 1: Basic Network Sniffer

## Description
A Python-based network sniffer that captures live packets on a network
interface and analyzes them, displaying:
- Source and Destination IP address
- Protocol (TCP / UDP / ICMP)
- Source and Destination port (for TCP/UDP)
- A preview of the payload data
- Packet size

## Tech Used
- Python 3
- Scapy (for packet capturing/parsing)

## How It Works
1. `sniff()` from Scapy captures packets on the network interface in real time.
2. Every captured packet is passed to `process_packet()`.
3. The function checks which layers exist in the packet (IP, TCP, UDP, ICMP)
   and extracts relevant fields such as IP addresses, ports, and flags.
4. If the packet carries a `Raw` payload layer, a decoded preview of the
   payload bytes is printed.
5. Everything is printed to the console in a readable, labeled format.

## How to Run

### 1. Install dependency
```bash
pip install scapy
```

### 2. Run with admin/root privileges
Packet sniffing requires raw socket access, so it needs elevated permissions.

**Windows** (also install [Npcap](https://npcap.com/) first):
```bash
# Run Command Prompt / PowerShell as Administrator
python network_sniffer.py
```

**Linux / macOS:**
```bash
sudo python3 network_sniffer.py
```

### 3. Stop capturing
Press `Ctrl + C` to stop.

## Configuration
Inside the `if __name__ == "__main__":` block you can edit:
- `INTERFACE` — set to your network interface name (e.g. `"eth0"`, `"Wi-Fi"`), or leave `None` for the default.
- `COUNT` — number of packets to capture (`0` = unlimited).
- `FILTER` — a BPF filter string, e.g. `"tcp"`, `"udp"`, `"icmp"`, `"port 80"`.

## Example Output
```
======================================================================
[1] Time: 14:32:10
    Source IP      : 192.168.1.5
    Destination IP : 142.250.183.14
    Protocol       : TCP
    Source Port    : 51422
    Dest Port      : 443
    TCP Flags      : S
    Packet Size    : 66 bytes
```

## Ethical Note
This tool is built strictly for educational purposes as part of the
CodeAlpha Cybersecurity Internship. It should only be used on networks
you own or have explicit permission to monitor. Unauthorized packet
capture on networks you don't control may violate laws and policies.
