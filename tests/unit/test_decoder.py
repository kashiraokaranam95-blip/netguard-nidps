from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import ARP, Ether
from scapy.packet import Raw

from netguard.capture.decoder import decode


def _t(p, t=5.0):
    p = p.__class__(bytes(p))  # serialise + parse again, exactly like a captured packet
    p.time = t
    return p


def test_tcp_syn():
    s = decode(_t(Ether(src="AA:BB:CC:00:00:01") / IP(src="1.2.3.4", dst="5.6.7.8", ttl=63) / TCP(sport=1234, dport=80, flags="S")))
    assert (s.proto, s.src_ip, s.dst_ip, s.sport, s.dport, s.tcp_flags, s.ttl) == ("TCP", "1.2.3.4", "5.6.7.8", 1234, 80, "S", 63)
    assert s.src_mac == "aa:bb:cc:00:00:01"
    assert s.ts == 5.0


def test_tcp_flag_strings_match_rules():
    flags = {"S": "S", "SA": "SA", "FPU": "FPU", "": "", "F": "F", "A": "A"}
    for given, expected in flags.items():
        s = decode(_t(Ether() / IP() / TCP(flags=given)))
        assert s.tcp_flags == expected


def test_http_payload_kept():
    s = decode(_t(Ether() / IP() / TCP(dport=80, flags="PA") / Raw(b"GET /?id=1 HTTP/1.1\r\n\r\n")))
    assert s.payload.startswith(b"GET /?id=1")


def test_payload_truncated():
    s = decode(_t(Ether() / IP() / TCP() / Raw(b"x" * 5000)), payload_bytes=100)
    assert len(s.payload) == 100


def test_arp():
    s = decode(_t(Ether() / ARP(op=2, psrc="172.16.0.1", hwsrc="02:42:AC:10:00:14", pdst="172.16.0.10")))
    assert (s.proto, s.arp_op, s.arp_psrc, s.arp_hwsrc, s.arp_pdst) == ("ARP", 2, "172.16.0.1", "02:42:ac:10:00:14", "172.16.0.10")


def test_icmp():
    s = decode(_t(Ether() / IP() / ICMP(type=8)))
    assert (s.proto, s.icmp_type) == ("ICMP", 8)


def test_dns_query_name():
    s = decode(_t(Ether() / IP() / UDP(dport=53) / DNS(rd=1, qd=DNSQR(qname="www.netguard.lab"))))
    assert s.proto == "UDP" and s.dns_qname == "www.netguard.lab"


def test_ipv6_ignored():
    assert decode(_t(Ether() / IPv6() / TCP())) is None
