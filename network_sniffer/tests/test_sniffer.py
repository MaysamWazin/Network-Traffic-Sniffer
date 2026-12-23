"""Offline tests: build packets in memory, no network or root needed."""
from scapy.all import ARP, DNS, DNSQR, ICMP, IP, TCP, UDP, Ether, wrpcap

import sniffer


def test_tcp_summary_shows_ports_and_flags():
    pkt = Ether() / IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=51000, dport=443, flags="S")
    stats = sniffer.Stats()
    line = sniffer.summarize(pkt, stats)
    assert "10.0.0.1 -> 10.0.0.2" in line
    assert "TCP 51000 -> 443" in line
    assert "[SYN]" in line
    assert stats.protocols["TCP"] == 1
    assert stats.dst_ports["tcp/443"] == 1


def test_dns_query_is_counted():
    pkt = Ether() / IP(src="10.0.0.5", dst="8.8.8.8") / UDP(sport=5353, dport=53) / DNS(rd=1, qd=DNSQR(qname="example.com"))
    stats = sniffer.Stats()
    line = sniffer.summarize(pkt, stats)
    assert "DNS query example.com" in line
    assert stats.dns_queries["example.com"] == 1


def test_icmp_and_arp():
    stats = sniffer.Stats()
    assert "echo-request" in sniffer.summarize(Ether() / IP() / ICMP(type=8), stats)
    assert "ARP who-has 10.0.0.9" in sniffer.summarize(Ether() / ARP(op=1, pdst="10.0.0.9"), stats)
    assert stats.packets == 2


def test_read_pcap_and_save_roundtrip(tmp_path, capsys):
    src = tmp_path / "in.pcap"
    out = tmp_path / "out.pcap"
    pkts = [Ether() / IP(src="1.1.1.1", dst="2.2.2.2") / TCP(dport=80) for _ in range(5)]
    wrpcap(str(src), pkts)
    assert sniffer.main(["--read", str(src), "--save", str(out), "--quiet"]) == 0
    report = capsys.readouterr().out
    assert "Packets : 5" in report
    assert "1.1.1.1" in report
    assert out.exists() and out.stat().st_size > 0


def test_list_does_not_require_iface(capsys):
    assert sniffer.main(["--list"]) == 0
    assert "Available interfaces" in capsys.readouterr().out
