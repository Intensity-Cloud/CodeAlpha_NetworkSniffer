#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════════════╗
║  CodeAlpha Cyber Security Internship  —  Task 1              ║
║  NETWORK SNIFFER                                             ║
║  Author     : Qasim Saeed                                    ║
║  Student ID : CA/DF1/325852                                  ║
║  Domain     : Cyber Security                                 ║
╚══════════════════════════════════════════════════════════════╝

Captures live network packets, analyzes protocol structure,
displays source/destination IPs, ports, services and payloads,
then saves everything to CSV, text log, and PCAP file.

Usage (requires root/admin):
  sudo python network_sniffer.py                       # all traffic
  sudo python network_sniffer.py -i eth0 -c 200        # 200 packets on eth0
  sudo python network_sniffer.py -f "tcp port 80"      # HTTP only
  sudo python network_sniffer.py -i wlan0 -v           # verbose mode
  sudo python network_sniffer.py --list-interfaces     # show interfaces
"""

import os
import sys
import csv
import time
import struct
import signal
import argparse
import textwrap
from datetime import datetime
from collections import defaultdict

# ── Dependency checks ──────────────────────────────────────────
try:
    from scapy.all import (
        sniff, IP, IPv6, TCP, UDP, ICMP, ARP, DNS,
        DNSQR, Raw, Ether, wrpcap, get_if_list
    )
    from scapy.layers.http import HTTPRequest, HTTPResponse
    SCAPY_OK = True
except ImportError:
    SCAPY_OK = False
    print("[!] scapy not found. Install: pip install scapy")
    sys.exit(1)

try:
    from colorama import Fore, Back, Style, init
    init(autoreset=True)
    C = True
except ImportError:
    class _C:
        def __getattr__(self, _): return ""
    Fore = Back = Style = _C()
    C = False

# ── Constants ──────────────────────────────────────────────────
VERSION    = "2.0.0"
AUTHOR     = "Qasim Saeed"
STUDENT_ID = "CA/DF1/325852"

PROTO_MAP = {
    1: "ICMP", 6: "TCP", 17: "UDP", 2: "IGMP",
    47: "GRE", 50: "ESP", 51: "AH", 89: "OSPF"
}
SERVICE_MAP = {
    20: "FTP-Data",    21: "FTP",         22: "SSH",
    23: "Telnet",      25: "SMTP",        53: "DNS",
    67: "DHCP-S",      68: "DHCP-C",      80: "HTTP",
    110: "POP3",       143: "IMAP",       161: "SNMP",
    443: "HTTPS",      445: "SMB",        465: "SMTPS",
    514: "Syslog",     587: "SMTP-Sub",   993: "IMAPS",
    995: "POP3S",      1433: "MSSQL",     1521: "Oracle",
    3306: "MySQL",     3389: "RDP",       5432: "PostgreSQL",
    5900: "VNC",       6379: "Redis",     8080: "HTTP-Alt",
    8443: "HTTPS-Alt", 9200: "Elastic",   27017: "MongoDB"
}
RISKY_PORTS = {21, 23, 25, 445, 1433, 3306, 3389, 5900, 27017}

PROTO_COLOR = {
    "TCP":  Fore.GREEN,
    "UDP":  Fore.YELLOW,
    "ICMP": Fore.CYAN,
    "ARP":  Fore.MAGENTA,
    "DNS":  Fore.BLUE,
    "HTTP": Fore.WHITE,
    "HTTPS":Fore.WHITE,
}

# ── Globals ────────────────────────────────────────────────────
pkt_store   = []
records     = []
stats       = defaultdict(int)
top_talkers = defaultdict(int)
t_start     = None
csv_writer  = None
csv_fh      = None
log_fh      = None
pkt_num     = 0


# ══════════════════ UTILITY FUNCTIONS ══════════════════════════

def banner():
    art = """
 ███╗   ██╗███████╗████████╗    ███████╗███╗   ██╗██╗███████╗███████╗███████╗██████╗
 ████╗  ██║██╔════╝╚══██╔══╝    ██╔════╝████╗  ██║██║██╔════╝██╔════╝██╔════╝██╔══██╗
 ██╔██╗ ██║█████╗     ██║       ███████╗██╔██╗ ██║██║█████╗  █████╗  █████╗  ██████╔╝
 ██║╚██╗██║██╔══╝     ██║       ╚════██║██║╚██╗██║██║██╔══╝  ██╔══╝  ██╔══╝  ██╔══██╗
 ██║ ╚████║███████╗   ██║       ███████║██║ ╚████║██║██║     ██║     ███████╗██║  ██║
 ╚═╝  ╚═══╝╚══════╝   ╚═╝       ╚══════╝╚═╝  ╚═══╝╚═╝╚═╝     ╚═╝     ╚══════╝╚═╝  ╚═╝"""
    print(Fore.CYAN + art)
    print(Fore.YELLOW + f"\n  {'─'*74}")
    print(Fore.WHITE + f"  CodeAlpha Internship  |  Cyber Security  |  Task 1 — Network Sniffer")
    print(Fore.WHITE + f"  Author: {AUTHOR}  |  ID: {STUDENT_ID}  |  Version {VERSION}")
    print(Fore.YELLOW + f"  {'─'*74}\n")


def get_color(proto: str) -> str:
    return PROTO_COLOR.get(proto, Fore.WHITE)


def service_label(port: int) -> str:
    svc = SERVICE_MAP.get(port, "")
    if svc:
        risk_mark = "⚠" if port in RISKY_PORTS else ""
        return f"/{svc}{risk_mark}"
    return ""


def printable_payload(raw_bytes: bytes, max_len: int = 80) -> str:
    """Return printable ASCII preview of payload bytes."""
    if not raw_bytes:
        return ""
    preview = "".join(
        chr(b) if 32 <= b < 127 else "."
        for b in raw_bytes[:max_len]
    )
    return preview.strip()


def hex_dump(raw_bytes: bytes, max_bytes: int = 48) -> str:
    """Short hex dump string."""
    chunk = raw_bytes[:max_bytes]
    return " ".join(f"{b:02x}" for b in chunk)


def format_port(port: int) -> str:
    svc = service_label(port)
    color = Fore.RED if port in RISKY_PORTS else ""
    return f"{color}{port}{svc}{Style.RESET_ALL}"


# ══════════════════ PACKET HANDLER ═════════════════════════════

def handle_packet(packet):
    global pkt_num, csv_writer, log_fh

    pkt_num += 1
    pkt_store.append(packet)
    ts   = datetime.now().strftime("%H:%M:%S.%f")[:-3]
    args = args_global

    # ── Layer extraction ──────────────────────────────────────
    src_ip = dst_ip = "-"
    src_port = dst_port = "-"
    proto = "OTHER"
    flags = ""
    payload_ascii = ""
    payload_hex   = ""
    service       = ""

    # ── ARP ───────────────────────────────────────────────────
    if ARP in packet:
        proto  = "ARP"
        src_ip = packet[ARP].psrc
        dst_ip = packet[ARP].pdst
        op     = "WHO-HAS" if packet[ARP].op == 1 else "IS-AT"
        line   = (f"[{ts}] {get_color(proto)}{proto}{Style.RESET_ALL}"
                  f"  {src_ip} → {dst_ip}  ({op})")
        stats["ARP"] += 1

    # ── IP Layer ──────────────────────────────────────────────
    elif IP in packet:
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
        p_num  = packet[IP].proto
        proto  = PROTO_MAP.get(p_num, f"PROTO-{p_num}")
        top_talkers[src_ip] += 1
        stats[proto] += 1

        # ── TCP ───────────────────────────────────────────────
        if TCP in packet:
            sp = packet[TCP].sport
            dp = packet[TCP].dport
            src_port = str(sp)
            dst_port = str(dp)
            f_val    = packet[TCP].flags
            flag_str = ""
            if f_val & 0x02: flag_str += "SYN "
            if f_val & 0x10: flag_str += "ACK "
            if f_val & 0x01: flag_str += "FIN "
            if f_val & 0x04: flag_str += "RST "
            if f_val & 0x08: flag_str += "PSH "
            if f_val & 0x20: flag_str += "URG "
            flags = flag_str.strip()

            # HTTP detection
            if dp in (80, 8080) or sp in (80, 8080):
                if HTTPRequest in packet:
                    proto = "HTTP"
                    method = packet[HTTPRequest].Method.decode() if packet[HTTPRequest].Method else ""
                    path   = packet[HTTPRequest].Path.decode()   if packet[HTTPRequest].Path   else ""
                    host   = packet[HTTPRequest].Host.decode()   if packet[HTTPRequest].Host   else ""
                    service = f" [{method} {host}{path}]"
                elif HTTPResponse in packet:
                    proto = "HTTP"
                    code  = packet[HTTPResponse].Status_Code.decode() if packet[HTTPResponse].Status_Code else ""
                    service = f" [HTTP {code}]"

            if Raw in packet:
                raw = bytes(packet[Raw].load)
                payload_ascii = printable_payload(raw, 80)
                if args and args.hex:
                    payload_hex = hex_dump(raw, 32)

        # ── UDP ───────────────────────────────────────────────
        elif UDP in packet:
            sp = packet[UDP].sport
            dp = packet[UDP].dport
            src_port = str(sp)
            dst_port = str(dp)

            if DNS in packet and packet[DNS].qr == 0 and DNSQR in packet:
                proto   = "DNS"
                qname   = packet[DNSQR].qname.decode() if packet[DNSQR].qname else "?"
                service = f" [Query: {qname}]"
            elif DNS in packet and packet[DNS].qr == 1:
                proto   = "DNS"
                service = f" [Response]"

            if Raw in packet:
                raw = bytes(packet[Raw].load)
                payload_ascii = printable_payload(raw, 60)

        # ── ICMP ──────────────────────────────────────────────
        elif ICMP in packet:
            t_map = {0: "Echo-Reply", 3: "Dest-Unreachable", 8: "Echo-Req",
                     11: "TTL-Exceeded", 5: "Redirect"}
            icmp_t  = packet[ICMP].type
            service = f" [{t_map.get(icmp_t, f'Type-{icmp_t}')}]"

        # ── Build output line ─────────────────────────────────
        c     = get_color(proto)
        s_lbl = service_label(int(src_port)) if src_port.isdigit() else ""
        d_lbl = service_label(int(dst_port)) if dst_port.isdigit() else ""
        s_col = Fore.RED if src_port.isdigit() and int(src_port) in RISKY_PORTS else ""
        d_col = Fore.RED if dst_port.isdigit() and int(dst_port) in RISKY_PORTS else ""

        src_str = f"{src_ip}:{s_col}{src_port}{s_lbl}{Style.RESET_ALL}" if src_port != "-" else src_ip
        dst_str = f"{dst_ip}:{d_col}{dst_port}{d_lbl}{Style.RESET_ALL}" if dst_port != "-" else dst_ip

        flag_disp = f"  [{Fore.YELLOW}{flags}{Style.RESET_ALL}]" if flags else ""
        svc_disp  = f"{Fore.BLUE}{service}{Style.RESET_ALL}" if service else ""

        line = (f"[{ts}] #{pkt_num:<5} {c}{proto:<6}{Style.RESET_ALL}"
                f"  {src_str:<35} → {dst_str:<35}{flag_disp}{svc_disp}")
    else:
        return   # skip non-IP/ARP frames silently

    # ── Print ─────────────────────────────────────────────────
    print(line)
    if payload_ascii and args and args.verbose:
        print(f"  {Fore.WHITE}Payload: {payload_ascii}{Style.RESET_ALL}")
    if payload_hex and args and args.hex:
        print(f"  {Fore.WHITE}  Hex  : {payload_hex}{Style.RESET_ALL}")

    # ── Write CSV ─────────────────────────────────────────────
    row = {
        "No":          pkt_num,
        "Timestamp":   ts,
        "Protocol":    proto,
        "Src IP":      src_ip,
        "Src Port":    src_port,
        "Dst IP":      dst_ip,
        "Dst Port":    dst_port,
        "Flags":       flags,
        "Service":     service.strip("[] "),
        "Payload":     payload_ascii[:120]
    }
    records.append(row)
    if csv_writer:
        csv_writer.writerow(row)
    if log_fh:
        log_fh.write(line.replace("\033[", "ESC[") + "\n")
        if payload_ascii and args and args.verbose:
            log_fh.write(f"  Payload: {payload_ascii}\n")
        log_fh.flush()

    stats["TOTAL"] += 1


# ══════════════════ SUMMARY ════════════════════════════════════

def print_summary():
    elapsed = time.time() - t_start if t_start else 0
    total   = stats.get("TOTAL", 0)
    pps     = total / elapsed if elapsed > 0 else 0

    print(Fore.CYAN + "\n" + "═"*60)
    print(Fore.CYAN + "  CAPTURE SUMMARY")
    print(Fore.CYAN + "═"*60)
    print(Fore.WHITE + f"  Duration  : {elapsed:.1f} s")
    print(Fore.WHITE + f"  Packets   : {total}")
    print(Fore.WHITE + f"  Rate      : {pps:.1f} pkt/s")
    print()

    if total:
        print(Fore.YELLOW + "  Protocol Breakdown:")
        for proto in ["TCP","UDP","ICMP","ARP","DNS","OTHER"]:
            cnt = stats.get(proto, 0)
            if not cnt: continue
            pct = cnt / total * 100
            bar = "█" * int(pct / 2)
            print(f"  {proto:<6} {cnt:>6} ({pct:5.1f}%)  {Fore.GREEN}{bar}{Style.RESET_ALL}")

    if top_talkers:
        print(Fore.YELLOW + "\n  Top 5 Talkers (by src IP):")
        for ip, cnt in sorted(top_talkers.items(), key=lambda x: -x[1])[:5]:
            print(f"  {ip:<18} {cnt:>6} packets")

    print(Fore.CYAN + "═"*60)


def save_pcap(path):
    if pkt_store:
        wrpcap(path, pkt_store)
        print(Fore.GREEN + f"  [+] PCAP  → {path}")


# ══════════════════ SIGNAL HANDLER ═════════════════════════════

def on_sigint(sig, frame):
    print(Fore.RED + "\n\n[!] Interrupted — finalising capture …")
    cleanup()
    sys.exit(0)


def cleanup():
    global csv_fh, log_fh
    if csv_fh:
        csv_fh.close()
    if log_fh:
        log_fh.close()
    print_summary()

    if args_global:
        save_pcap(args_global.output + ".pcap")
        print(Fore.GREEN + f"  [+] CSV   → {args_global.output}.csv")
        print(Fore.GREEN + f"  [+] Log   → {args_global.output}.log")


# ══════════════════ MAIN ═══════════════════════════════════════

def parse_args():
    p = argparse.ArgumentParser(
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description=textwrap.dedent(__doc__)
    )
    p.add_argument("-i", "--iface",   default=None,     help="Network interface (e.g. eth0, wlan0)")
    p.add_argument("-c", "--count",   type=int, default=0, help="Packets to capture; 0 = unlimited")
    p.add_argument("-f", "--filter",  default="ip or arp", help='BPF filter (default: "ip or arp")')
    p.add_argument("-o", "--output",  default="capture", help="Output file prefix (default: capture)")
    p.add_argument("-v", "--verbose", action="store_true", help="Show payload preview")
    p.add_argument("-x", "--hex",     action="store_true", help="Show hex dump of payload")
    p.add_argument("--list-interfaces", action="store_true", help="List available interfaces and exit")
    p.add_argument("--timeout",       type=int, default=0, help="Stop after N seconds (0 = forever)")
    return p.parse_args()


def main():
    global args_global, t_start, csv_writer, csv_fh, log_fh

    args = parse_args()
    args_global = args

    banner()

    if args.list_interfaces:
        ifaces = get_if_list()
        print(Fore.CYAN + "Available interfaces:")
        for i in ifaces:
            print(f"  • {i}")
        sys.exit(0)

    # ── Root check ────────────────────────────────────────────
    if os.name != "nt" and os.geteuid() != 0:
        print(Fore.RED + "[!] Error: Run as root → sudo python network_sniffer.py")
        sys.exit(1)

    # ── Open output files ────────────────────────────────────
    csv_path  = args.output + ".csv"
    log_path  = args.output + ".log"
    pcap_path = args.output + ".pcap"

    csv_fh = open(csv_path, "w", newline="", encoding="utf-8")
    log_fh = open(log_path, "w", encoding="utf-8")

    fieldnames = ["No","Timestamp","Protocol","Src IP","Src Port",
                  "Dst IP","Dst Port","Flags","Service","Payload"]
    csv_writer = csv.DictWriter(csv_fh, fieldnames=fieldnames)
    csv_writer.writeheader()

    # ── Info ──────────────────────────────────────────────────
    print(Fore.GREEN  + f"  [*] Interface : {args.iface or 'default (all)'}")
    print(Fore.GREEN  + f"  [*] BPF Filter: {args.filter}")
    print(Fore.GREEN  + f"  [*] Count     : {'Unlimited' if args.count == 0 else args.count}")
    print(Fore.GREEN  + f"  [*] Timeout   : {'None' if args.timeout == 0 else str(args.timeout)+' s'}")
    print(Fore.GREEN  + f"  [*] Verbose   : {args.verbose}")
    print(Fore.GREEN  + f"  [*] Output    : {csv_path} | {log_path} | {pcap_path}")
    print(Fore.YELLOW + f"\n  {'─'*74}")
    print(Fore.WHITE  + "  Time        #Pkt  Proto   Source                              Destination")
    print(Fore.YELLOW + f"  {'─'*74}\n")
    print(Fore.MAGENTA+ "  [Press Ctrl+C to stop]\n")

    signal.signal(signal.SIGINT, on_sigint)
    t_start = time.time()

    sniff(
        iface   = args.iface  or None,
        filter  = args.filter,
        count   = args.count  or 0,
        prn     = handle_packet,
        store   = False,
        timeout = args.timeout or None
    )

    # ── Normal exit (count reached / timeout) ────────────────
    cleanup()


if __name__ == "__main__":
    main()
