#!/usr/bin/env python3
"""
Simple Network Traffic Sniffer using Scapy.
Usage: python sniffer.py --iface <index> [--filter "BPF"] [--save file.pcap]
"""

import argparse
import sys
from scapy.all import sniff, get_if_list, wrpcap, IP, TCP, UDP, ICMP

def packet_callback(packet, save_writer=None):
    if IP in packet:
        summary = f"{packet[IP].src} > {packet[IP].dst} | Proto: {packet[IP].proto} | Len: {len(packet)}"
        if TCP in packet:
            summary += f" | {packet[TCP].sport} > {packet[TCP].dport}"
        elif UDP in packet:
            summary += f" | {packet[UDP].sport} > {packet[UDP].dport}"
        elif ICMP in packet:
            summary += " | ICMP"
        print(summary)
        if save_writer:
            save_writer.write(packet)

def list_interfaces():
    ifs = get_if_list()
    print("Available interfaces:")
    for i, iface in enumerate(ifs):
        print(f"{i}: {iface}")
    sys.exit(0)

def main():
    parser = argparse.ArgumentParser(description="Network Traffic Sniffer")
    parser.add_argument("--iface", type=int, required=True, help="Interface index (use --list)")
    parser.add_argument("--filter", type=str, default="", help="BPF filter (e.g. 'tcp port 80')")
    parser.add_argument("--save", type=str, help="Save to PCAP file")
    parser.add_argument("--list", action="store_true", help="List interfaces")
    args = parser.parse_args()

    if args.list:
        list_interfaces()

    ifs = get_if_list()
    if args.iface >= len(ifs):
        print(f"Invalid iface index. Available: 0-{len(ifs)-1}")
        sys.exit(1)

    iface = ifs[args.iface]
    print(f"Sniffing on {iface} (Ctrl+C to stop)...")
    print("Filter:", args.filter or "none")

    save_writer = None
    if args.save:
        save_writer = PcapWriter(args.save, append=False)

    try:
        sniff(iface=iface, filter=args.filter, prn=lambda p: packet_callback(p, save_writer), store=0)
    except KeyboardInterrupt:
        print("\\nStopped.")
    finally:
        if save_writer:
            save_writer.close()

if __name__ == "__main__":
    main()

