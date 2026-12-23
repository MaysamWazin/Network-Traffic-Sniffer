#!/usr/bin/env python3
"""
Network Traffic Sniffer (Scapy)

Live capture or offline PCAP analysis with BPF filtering, readable per-packet
summaries (TCP flags, DNS queries, ICMP types), optional PCAP export and an
end-of-session statistics report (protocols, top talkers, top destination ports).

Examples
    python sniffer.py --list
    python sniffer.py --iface 0 --filter "tcp port 443" --save capture.pcap
    python sniffer.py --iface "Wi-Fi" --count 200 --quiet
    python sniffer.py --read capture.pcap --filter "udp port 53"

Live capture needs administrator/root rights (and Npcap on Windows).
Only capture traffic on networks you own or are authorised to monitor.
"""

from __future__ import annotations

import argparse
import sys
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime

from scapy.all import (  # type: ignore
    ARP,
    DNS,
    DNSQR,
    ICMP,
    IP,
    TCP,
    UDP,
    IPv6,
    PcapReader,
    PcapWriter,
    get_if_list,
    sniff,
)

# Scapy TCP flag letters -> readable names
TCP_FLAG_NAMES = {"F": "FIN", "S": "SYN", "R": "RST", "P": "PSH", "A": "ACK", "U": "URG", "E": "ECE", "C": "CWR"}
ICMP_TYPES = {0: "echo-reply", 3: "dest-unreachable", 5: "redirect", 8: "echo-request", 11: "time-exceeded"}


@dataclass
class Stats:
    """Running statistics for one capture session."""

    packets: int = 0
    bytes: int = 0
    protocols: Counter = field(default_factory=Counter)
    talkers: Counter = field(default_factory=Counter)      # source IP -> packets
    dst_ports: Counter = field(default_factory=Counter)    # "tcp/443" -> packets
    dns_queries: Counter = field(default_factory=Counter)  # query name -> count
    started: datetime = field(default_factory=datetime.now)

    def report(self) -> str:
        secs = max((datetime.now() - self.started).total_seconds(), 1e-9)
        lines = [
            "",
            "=" * 56,
            " Capture summary",
            "=" * 56,
            f" Packets : {self.packets}   Bytes : {self.bytes}   Duration : {secs:.1f}s",
            f" Rate    : {self.packets / secs:.1f} pkt/s",
            "",
            " Protocols      : " + (", ".join(f"{p}={n}" for p, n in self.protocols.most_common()) or "-"),
        ]
        lines.append(" Top talkers    :")
        lines += [f"   {ip:<40} {n}" for ip, n in self.talkers.most_common(5)] or ["   -"]
        lines.append(" Top dst ports  :")
        lines += [f"   {port:<40} {n}" for port, n in self.dst_ports.most_common(5)] or ["   -"]
        if self.dns_queries:
            lines.append(" Top DNS queries:")
            lines += [f"   {q:<40} {n}" for q, n in self.dns_queries.most_common(5)]
        return "\n".join(lines)


def tcp_flags(pkt) -> str:
    return "|".join(TCP_FLAG_NAMES.get(ch, ch) for ch in str(pkt[TCP].flags))


def summarize(pkt, stats: Stats | None = None) -> str | None:
    """Return a one-line description of a packet and update stats. None for non-IP/ARP."""
    if stats is not None:
        stats.packets += 1
        stats.bytes += len(pkt)

    if ARP in pkt:
        if stats is not None:
            stats.protocols["ARP"] += 1
        op = "who-has" if pkt[ARP].op == 1 else "is-at"
        return f"ARP {op} {pkt[ARP].pdst} (from {pkt[ARP].psrc} / {pkt[ARP].hwsrc})"

    if IP in pkt:
        src, dst = pkt[IP].src, pkt[IP].dst
    elif IPv6 in pkt:
        src, dst = pkt[IPv6].src, pkt[IPv6].dst
    else:
        if stats is not None:
            stats.protocols["other"] += 1
        return None

    if stats is not None:
        stats.talkers[src] += 1

    line = f"{src} -> {dst}"
    if TCP in pkt:
        proto, sport, dport = "TCP", pkt[TCP].sport, pkt[TCP].dport
        line += f" | TCP {sport} -> {dport} [{tcp_flags(pkt)}]"
    elif UDP in pkt:
        proto, sport, dport = "UDP", pkt[UDP].sport, pkt[UDP].dport
        line += f" | UDP {sport} -> {dport}"
    elif ICMP in pkt:
        proto, dport = "ICMP", None
        line += f" | ICMP {ICMP_TYPES.get(pkt[ICMP].type, pkt[ICMP].type)}"
    else:
        proto, dport = "IP-other", None

    if DNS in pkt and pkt[DNS].qd is not None and DNSQR in pkt:
        qname = pkt[DNSQR].qname.decode(errors="ignore").rstrip(".")
        line += f" | DNS {'response' if pkt[DNS].qr else 'query'} {qname}"
        if stats is not None and not pkt[DNS].qr:
            stats.dns_queries[qname] += 1

    line += f" | {len(pkt)} B"
    if stats is not None:
        stats.protocols[proto] += 1
        if dport is not None:
            stats.dst_ports[f"{proto.lower()}/{dport}"] += 1
    return line


def resolve_iface(value: str | None) -> str | None:
    """Accept an interface index (from --list) or a name. None -> Scapy default."""
    if value is None:
        return None
    ifaces = get_if_list()
    if value.isdigit():
        idx = int(value)
        if idx >= len(ifaces):
            raise SystemExit(f"Invalid interface index {idx}. Use --list (0-{len(ifaces) - 1}).")
        return ifaces[idx]
    return value


def list_interfaces() -> None:
    print("Available interfaces:")
    for i, iface in enumerate(get_if_list()):
        print(f"  {i}: {iface}")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Network traffic sniffer (Scapy)")
    p.add_argument("--list", action="store_true", help="list interfaces and exit")
    p.add_argument("--iface", help="interface index from --list, or its name (default: Scapy default)")
    p.add_argument("--read", metavar="PCAP", help="analyse an existing PCAP file instead of live capture")
    p.add_argument("--filter", default="", help='BPF filter, e.g. "tcp port 80" or "udp port 53"')
    p.add_argument("--count", type=int, default=0, help="stop after N packets (0 = until Ctrl+C)")
    p.add_argument("--save", metavar="PCAP", help="write captured packets to a PCAP file")
    p.add_argument("--quiet", action="store_true", help="do not print each packet, only the summary")
    return p


def run(args: argparse.Namespace) -> Stats:
    stats = Stats()
    writer = PcapWriter(args.save, append=False, sync=True) if args.save else None

    def handle(pkt) -> None:
        line = summarize(pkt, stats)
        if line and not args.quiet:
            print(line)
        if writer is not None:
            writer.write(pkt)

    try:
        if args.read:
            print(f"Reading {args.read} (filter: {args.filter or 'none'})")
            # Offline BPF filtering needs tcpdump/libpcap; fall back to no filter if unavailable.
            try:
                sniff(offline=args.read, filter=args.filter or None, prn=handle, store=False, count=args.count)
            except Exception as exc:  # pragma: no cover - depends on local tooling
                if not args.filter:
                    raise
                print(f"[!] Offline filter not available ({exc}); reading without filter.")
                with PcapReader(args.read) as reader:
                    for n, pkt in enumerate(reader, 1):
                        handle(pkt)
                        if args.count and n >= args.count:
                            break
        else:
            iface = resolve_iface(args.iface)
            print(f"Sniffing on {iface or 'default interface'} (filter: {args.filter or 'none'}) - Ctrl+C to stop")
            sniff(iface=iface, filter=args.filter or None, prn=handle, store=False, count=args.count)
    except KeyboardInterrupt:
        print("\nStopped by user.")
    except PermissionError:
        raise SystemExit("Permission denied: run as administrator/root (Windows also needs Npcap).")
    finally:
        if writer is not None:
            writer.close()
            print(f"Saved packets to {args.save}")
    return stats


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.list:
        list_interfaces()
        return 0
    stats = run(args)
    print(stats.report())
    return 0


if __name__ == "__main__":
    sys.exit(main())
