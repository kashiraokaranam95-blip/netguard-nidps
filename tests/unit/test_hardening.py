"""Regression tests for the capture / decoding / detection hardening pass.

Each test reproduces one weakness found in the review and proves it is fixed.
"""

import time

import pytest
from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import ARP, Ether

from netguard.capture.decoder import decode
from netguard.config import InterfaceConfig, config_from_dict
from netguard.detect.rules.arp_spoof import ArpSpoofRule
from netguard.detect.rules.dns_tunnel import DnsTunnelRule
from netguard.detect.rules.icmp import IcmpFloodRule
from netguard.detect.rules.portscan import PortScanRule
from netguard.detect.rules.synflood import SynFloodRule
from netguard.detect.rules.web_attack import match
from netguard.detect.window import DistinctCounter, SlidingCounter
from netguard.respond.firewall import DryRunBackend, Firewall
from netguard.runtime import NetGuard
from tests.conftest import pkt


def _t(p, t=5.0):
    p = p.__class__(bytes(p))
    p.time = t
    return p


def run(rule, packets):
    out = []
    for p in packets:
        out += rule.process(p)
    return out


# ---- decoding --------------------------------------------------------------------------------
def test_ns_bit_does_not_hide_a_syn(cfg):
    """TCP flags 0x102 (SYN + NS) decode as "SN"; rules must still see a SYN."""
    s = decode(_t(Ether() / IP() / TCP(flags=0x102)))
    assert s.flags == "S"
    rule = PortScanRule(cfg.rule("portscan"))
    assert run(rule, [pkt(ts=i * 0.01, dport=i + 1, tcp_flags="SN") for i in range(30)])


def test_malformed_arp_ignored():
    raw = bytearray(bytes(Ether() / ARP(op=2, psrc="10.0.0.1", hwsrc="02:00:00:00:00:01")))
    raw[18] = 8  # hwlen = 8: not Ethernet ARP
    assert decode(_t(Ether(bytes(raw)))) is None


def test_ipv6_arp_ignored():
    assert decode(_t(Ether() / ARP(ptype=0x86DD, plen=16, psrc="::1", pdst="::2"))) is None


def test_dns_longest_question_kept():
    q = DNS(qd=[DNSQR(qname="www.com"), DNSQR(qname="a9x7q2kz8m4p1v6t3r5y0w8e2u4i7o9j.evil.net")])
    s = decode(_t(Ether() / IP() / UDP(sport=5000, dport=53) / q))
    assert s.dns_qname == "a9x7q2kz8m4p1v6t3r5y0w8e2u4i7o9j.evil.net"


def test_ip_id_decoded():
    assert decode(_t(Ether() / IP(id=4242) / TCP())).ip_id == 4242


# ---- capture: config and ingress ---------------------------------------------------------------
def test_bad_subnet_fails_loudly():
    with pytest.raises(ValueError, match="bad subnet"):
        config_from_dict({"capture": {"interfaces": [{"name": "x", "subnet": "1.2.3.0/33"}]}})


def _two_bridges(cfg):
    cfg.interfaces = [InterfaceConfig("ng-inet", "198.51.100.0/24"), InterfaceConfig("ng-dmz", "172.16.0.64/28")]
    return NetGuard(cfg, Firewall(DryRunBackend()), db=None, print_alerts=False)


def test_spoofed_source_analysed_once(cfg):
    """A source in no lab subnet used to be skipped on every bridge."""
    ng = _two_bridges(cfg)
    ng.handle_packet(pkt(iface="ng-inet", src_ip="10.9.9.9", ip_id=7))
    ng.handle_packet(pkt(iface="ng-dmz", src_ip="10.9.9.9", ip_id=7))  # same packet after routing
    assert ng.traffic.total_packets == 1 and ng.ingress_skipped == 1


def test_random_source_syn_flood_detected(cfg):
    ng = _two_bridges(cfg)
    alerts = []
    for i in range(1500):
        src = f"10.{(i >> 16) & 255}.{(i >> 8) & 255}.{i & 255}"
        alerts += ng.handle_packet(pkt(ts=1000 + i * 0.0005, iface="ng-inet", src_ip=src, ip_id=i,
                                       sport=1024 + i, dport=80))
    assert any(a.attack == "SYN Flood (distributed)" for a in alerts)


def test_foreign_source_repeated_on_same_bridge_counts(cfg):
    ng = _two_bridges(cfg)
    for _ in range(3):
        ng.handle_packet(pkt(iface="ng-inet", src_ip="10.9.9.9", ip_id=7))
    assert ng.traffic.total_packets == 3


# ---- detection -------------------------------------------------------------------------------
def test_window_caps_live_keys():
    c = SlidingCounter(10, max_keys=10)
    for i in range(100):
        c.add(i, 0.0)
    assert len(c._events) <= 10
    d = DistinctCounter(10, max_keys=10)
    for i in range(100):
        d.add(i, "v", 0.0)
    assert len(d._events) <= 10


def _arp(ip, mac, ts):
    return pkt(proto="ARP", arp_op=2, arp_psrc=ip, arp_hwsrc=mac, arp_pdst="172.16.0.10", ts=ts,
               src_ip=ip, dst_ip="172.16.0.10", sport=None, dport=None, tcp_flags=None)


def _random_arp_flood(n):
    """n ARP claims, each with a new IP and a new MAC (e.g. a flood from a spoofing tool)."""
    return [_arp(f"10.{i >> 16 & 255}.{i >> 8 & 255}.{i & 255}",
                 "02:00:" + ":".join(f"{i >> s & 255:02x}" for s in (24, 16, 8, 0)), i / 1000)
            for i in range(n)]


def test_arp_flood_stays_fast(cfg):
    """Every new IP used to scan the whole ARP table: 20,000 fake claims took ~10 s and 40,000
    took ~65 s, long enough to stall the detector and miss other attacks."""
    rule = ArpSpoofRule(cfg.rule("arp_spoof"))
    flood = _random_arp_flood(20_000)
    start = time.perf_counter()
    run(rule, flood)
    assert time.perf_counter() - start < 2.0  # about 0.05 s after the fix


def test_arp_table_is_capped_and_keeps_static_bindings(cfg):
    gw, gw_mac = "172.16.0.1", "02:00:00:00:00:01"
    rule = ArpSpoofRule(cfg.rule("arp_spoof"), extra_static={gw: gw_mac}, max_bindings=100)
    assert run(rule, _random_arp_flood(1_000)) == []
    assert len(rule.table) <= 100
    assert rule.table[gw].static
    # the backwards index matches the table exactly, so nothing stale is left behind
    assert {(ip, b.mac) for ip, b in rule.table.items()} == \
        {(ip, mac) for mac, ips in rule.ips_of.items() for ip in ips}
    # detection still works after the flood: spoofing the gateway is caught at once
    assert run(rule, [_arp(gw, "02:00:00:00:00:66", 2.0)])


def test_arp_relearned_ip_no_longer_counts_for_old_mac(cfg):
    """.30 moved from MAC A to MAC B after 5 min of silence; A then taking a new IP is just a
    machine getting a new address, not A "claiming a second IP"."""
    rule = ArpSpoofRule(cfg.rule("arp_spoof"))
    a, b = "02:00:00:00:00:0a", "02:00:00:00:00:0b"
    assert run(rule, [_arp("172.16.0.30", a, 0), _arp("172.16.0.30", b, 400),
                      _arp("172.16.0.40", a, 401)]) == []
    # B does own .30 now: B claiming another IP within the window is still caught
    alerts = rule.process(_arp("172.16.0.50", b, 402))
    assert alerts and alerts[0].src_ip == "172.16.0.30"


def test_future_timestamp_does_not_cause_false_flood(cfg):
    rule = IcmpFloodRule(cfg.rule("icmp_flood"))
    p = dict(proto="ICMP", icmp_type=8, sport=None, dport=None, tcp_flags=None)
    out = rule.process(pkt(ts=5000.0, **p))
    out += run(rule, [pkt(ts=1000.0 + i, **p) for i in range(60)])  # 1 ping/s after a clock step
    assert out == []


def test_synflood_not_hidden_by_open_connection_acks(cfg):
    """Data ACKs of one open download used to count as many completed handshakes."""
    rule = SynFloodRule(cfg.rule("synflood"))
    acks = [pkt(ts=1000 + i * 0.0005, tcp_flags="A", sport=40000) for i in range(1000)]
    syns = [pkt(ts=1000 + i * 0.002, tcp_flags="S", sport=41000 + i) for i in range(200)]
    assert run(rule, sorted(acks + syns, key=lambda p: p.ts))


def test_mdns_names_not_dns_tunnel(cfg):
    rule = DnsTunnelRule(cfg.rule("dns_tunnel"))
    name = "Chromecast-Ultra-0f3a9c2e7b1d4a6f8e2c5b9d1a3f7e40._googlecast._tcp.local"
    assert rule.process(pkt(proto="UDP", dport=5353, tcp_flags=None, dns_qname=name)) == []


@pytest.mark.parametrize("payload", [
    b"GET /?id='or'1'='1 HTTP/1.1",
    b"GET /?id='||1=1 HTTP/1.1",
    b"GET /?id=%252527%252520or%2525201=1 HTTP/1.1",  # triple URL-encoded
    b"GET /?id='/**/or/**/1=1 HTTP/1.1",
])
def test_web_evasions_caught(payload):
    assert match(payload) is not None


@pytest.mark.parametrize("payload", [
    b"GET /search?q=how+to+sleep+(better) HTTP/1.1",
    b'POST /c HTTP/1.1\r\n\r\ncomment="#1 fan of the show"',
])
def test_web_benign_not_flagged(payload):
    assert match(payload) is None
