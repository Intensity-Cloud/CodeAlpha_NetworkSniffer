# CodeAlpha Cyber Security Internship — Task 1
## Network Sniffer

**Author:** Qasim Saeed  
**Student ID:** CA/DF1/325852  
**Domain:** Cyber Security  
**Repository:** `CodeAlpha_NetworkSniffer`

---

## Overview
A professional Python network packet sniffer that captures live network traffic, performs deep protocol analysis, and exports results to CSV, text log, and PCAP format for forensic analysis.

## Features
| Feature | Details |
|---|---|
| Protocol Support | Ethernet, IP, TCP, UDP, ICMP, ARP, DNS, HTTP/HTTPS |
| Output Formats | CSV (structured), .log (readable), .pcap (Wireshark-compatible) |
| Port Identification | 30+ well-known services labelled automatically |
| Risk Highlighting | High-risk ports (Telnet, RDP, SMB, MySQL…) flagged in red |
| BPF Filtering | Any valid Berkeley Packet Filter expression |
| Coloured Terminal | Protocol-based colour coding for instant visual parsing |
| Payload Preview | Printable ASCII preview + optional hex dump |
| Live Statistics | Per-protocol packet count, top-5 talkers, pkt/s rate |
| Graceful Shutdown | Ctrl+C saves everything and prints full summary |

## Requirements
```
Python 3.8+
Root / Administrator privileges (raw socket access)
```

## Installation
```bash
pip install -r requirements.txt
```

## Usage
```bash
# Capture all IP + ARP traffic (default)
sudo python network_sniffer.py

# Specific interface, 500 packets, verbose (show payloads)
sudo python network_sniffer.py -i eth0 -c 500 -v

# BPF filter — HTTP only, with hex dump
sudo python network_sniffer.py -f "tcp port 80" -x

# 60-second capture on wlan0, custom output prefix
sudo python network_sniffer.py -i wlan0 --timeout 60 -o wifi_capture

# List available network interfaces
sudo python network_sniffer.py --list-interfaces
```

## Output Files
| File | Description |
|---|---|
| `capture.csv` | Structured table: No, Timestamp, Protocol, IPs, Ports, Flags, Service, Payload |
| `capture.log` | Human-readable timestamped log |
| `capture.pcap` | Binary PCAP — open in Wireshark for deep inspection |

## Example Terminal Output
```
[12:34:01.456] #1     TCP     192.168.1.5:54312/HTTP  →  93.184.216.34:80/HTTP  [SYN]
  Payload: GET / HTTP/1.1\r\nHost: example.com
[12:34:01.460] #2     DNS     192.168.1.5:53112       →  8.8.8.8:53/DNS  [Query: google.com.]
[12:34:01.462] #3     ARP     192.168.1.1              →  192.168.1.5     (WHO-HAS)
```

## Security & Ethics Notice
> This tool is intended for **authorised network monitoring only**.  
> Capturing traffic on networks you do not own or lack explicit permission  
> to monitor is **illegal** and unethical. Use responsibly in lab / test environments.

## How It Works
1. `scapy.sniff()` puts the NIC in promiscuous mode and captures raw frames.
2. Each frame is dispatched to `handle_packet()` which peels Ethernet → IP → Transport layers.
3. Protocol, ports, flags, and payload are extracted and colour-coded.
4. All data is simultaneously written to CSV + log + held in memory for final PCAP dump.
5. On Ctrl+C (SIGINT) a summary with protocol distribution and top-talkers is printed.

## References
- [Scapy Documentation](https://scapy.readthedocs.io/)
- [IANA Protocol Numbers](https://www.iana.org/assignments/protocol-numbers/)
- [Wireshark BPF Filter Reference](https://www.wireshark.org/docs/man-pages/pcap-filter.html)
