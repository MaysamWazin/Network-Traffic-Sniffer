# Network Traffic Sniffer

![CI](https://github.com/MaysamWazin/Network-Traffic-Sniffer/actions/workflows/ci.yml/badge.svg)

A command-line packet sniffer built with **Python + Scapy**. It captures live traffic (or reads an existing PCAP),
prints a readable one-line summary for every packet and finishes with a statistics report.

> ⚠️ Only capture traffic on networks you own or are explicitly authorised to monitor.

## Features
| Feature | Details |
|---|---|
| Live capture | Choose an interface by index (`--list`) or by name |
| Offline analysis | `--read capture.pcap` analyses an existing capture |
| BPF filtering | Kernel-level filters such as `tcp port 443`, `udp port 53`, `host 10.0.0.5` |
| Readable summaries | IPv4/IPv6, TCP ports + flags (`SYN`, `ACK`, `RST`…), UDP, ICMP types, ARP, DNS query names |
| PCAP export | `--save out.pcap` → open in Wireshark for deeper analysis |
| Session statistics | Packet/byte counts, rate, protocol mix, top talkers, top destination ports, top DNS queries |
| Tests + CI | Offline pytest suite (no root needed) and Bandit security lint on every push |

## Example output
```
10.0.0.12 -> 142.250.187.14 | TCP 51544 -> 443 [SYN] | 66 B
10.0.0.12 -> 1.1.1.1 | UDP 61213 -> 53 | DNS query github.com | 71 B
10.0.0.1 -> 10.0.0.12 | ICMP echo-reply | 98 B

========================================================
 Capture summary
========================================================
 Packets : 412   Bytes : 288190   Duration : 20.3s
 Rate    : 20.3 pkt/s
 Protocols      : TCP=301, UDP=97, ICMP=8, ARP=6
 Top talkers    : ...
```

## Setup
```bash
cd network_sniffer
python -m venv venv
venv\Scripts\activate          # Linux/macOS: source venv/bin/activate
pip install -r requirements.txt
```
**Windows:** install [Npcap](https://npcap.com/#download) (keep *WinPcap API-compatible mode* ticked) and run the
terminal **as Administrator**. **Linux/macOS:** run with `sudo`.

## Usage
```bash
python sniffer.py --list                                   # list interfaces
python sniffer.py --iface 1                                # capture on interface #1
python sniffer.py --iface "Wi-Fi" --filter "tcp port 443"  # HTTPS only
python sniffer.py --iface 1 --count 500 --save cap.pcap    # 500 packets, save to PCAP
python sniffer.py --iface 1 --quiet                        # statistics only
python sniffer.py --read cap.pcap --filter "udp port 53"   # analyse DNS traffic in a capture
```

## How it works
1. `sniff()` captures packets; the **BPF filter** is compiled and applied by libpcap/Npcap before packets reach Python,
   which keeps overhead low.
2. Each packet goes through `summarize()`, which walks the protocol layers (Ethernet → IP → TCP/UDP/ICMP → DNS)
   and updates the running `Stats` counters.
3. With `--save`, a `PcapWriter` streams packets to disk as they arrive (no need to hold them in memory).

## Tests
```bash
cd network_sniffer
pytest -q
```
Tests build packets in memory with Scapy, so they run without network access or admin rights.

## Limitations / ideas
- Python per-packet processing is fine for analysis and learning, but not for multi-gigabit links (use tcpdump/Zeek there).
- Encrypted payloads (TLS) are not decoded — only metadata (IPs, ports, flags, sizes) is visible.
- Possible next steps: TLS SNI extraction, simple port-scan detection, JSON output for SIEM ingestion.
