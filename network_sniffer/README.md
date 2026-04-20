# Network Traffic Sniffer

## Overview
A simple Python CLI tool to sniff and display network packets using Scapy. Captures live traffic, shows summary (src/dst IP/port, protocol, len), supports BPF filters, optional save to PCAP.

**Legal/Ethical Note:** Use only on networks you own/control. Packet sniffing may be illegal otherwise.

## Setup (Windows)
1. Install Npcap (required for packet capture): Download from https://npcap.com/#download (choose WinPcap API-compatible mode during install).
2. Create & activate virtual env:
   ```

   python -m venv venv
   venv\\Scripts\\activate
   pip install -r requirements.txt
   ```
3. List interfaces: `python sniffer.py --list`
4. Run: `python sniffer.py --iface <index> [--filter "tcp port 80"] [--save output.pcap]`
   - Ctrl+C to stop.

## Usage Examples
```
python sniffer.py --list
python sniffer.py --iface 1
python sniffer.py --iface 1 --filter "udp" --save capture.pcap


## Features
- Live packet display.
- BPF filters (e.g., "tcp port 80", "host 8.8.8.8").
- Save to PCAP (open with Wireshark).
- Multi-interface support.

Built with Scapy.
