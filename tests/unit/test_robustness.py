"""Edge cases that once fooled capture, decoding or detection. Each test names the problem."""

import logging

import pytest
from scapy.layers.inet import ICMP, IP, TCP, UDP, IPerror, TCPerror, UDPerror
from scapy.layers.l2 import Ether
from scapy.packet import Raw

from netguard.capture.decoder import decode
from netguard.capture.sniffer import CaptureError, Sniffer
from netguard.detect.engine import DetectionEngine
from netguard.detect.rules.base import Rule
from netguard.detect.rules.bruteforce import SshBruteForceRule
from netguard.detect.rules.dns_tunnel import DnsTunnelRule
from netguard.detect.rules.portscan import PortScanRule
from netguard.detect.rules.synflood import SynFloodRule
from netguard.respond.firewall import DryRunBackend, Firewall
from netguard.runtime import NetGuard
from tests.conftest import pkt


def _wire(p, t=5.0):
    p = p.__class__(bytes(p))
    p.time = t
    return p


# ---- decoding ----------------------------------------------------------------------------
def test_ethernet_padding_is_not_payload():
    """A 3-byte FTP reply travels in a 60-byte frame: the 6 padding zeros are not data."""
    frame = bytes(Ether() / IP(src="172.16.0.67", dst="198.51.100.50") / TCP(sport=21, flags="PA") / b"530")
    p = Ether(frame + b"\x00" * 6)
    p.time = 1.0
    assert decode(p).payload == b"530"


def test_icmp_error_is_not_tcp_or_udp():
    """'Port unreachable' quotes the old UDP/TCP header; that copy must not count as traffic."""
    s = decode(_wire(Ether() / IP() / ICMP(type=3, code=3) / IPerror() / UDPerror(dport=53)))
    assert (s.proto, s.icmp_type, s.sport) == ("ICMP", 3, None)
    s = decode(_wire(Ether() / IP() / ICMP(type=3) / IPerror() / TCPerror(flags="S", dport=80)))
    assert (s.proto, s.tcp_flags) == ("ICMP", None)


def test_ecn_flags_are_kept_but_ignored_by_flags():
    s = decode(_wire(Ether() / IP() / TCP(flags="SEC")))
    assert s.tcp_flags == "SEC"  # exactly what Wireshark shows
    assert s.flags == "S"  # what the rules compare


def test_truncated_packets_do_not_crash():
    raw = bytes(Ether() / IP(proto=6)) + b"\x01\x02"  # says TCP, but only 2 bytes follow
    assert decode(_wire(Ether(raw))).proto == "IP"
    junk_dns = bytes(Ether() / IP() / UDP(sport=1234, dport=53)) + b"\xff" * 12
    assert decode(_wire(Ether(junk_dns))).proto == "UDP"


# ---- evasion with ECN flags ------------------------------------------------------------------
def test_ecn_syn_scan_still_detected(cfg):
    rule = PortScanRule(cfg.rule("portscan"))
    alerts = [a for i in range(20) for a in rule.process(pkt(ts=1000 + i * 0.01, dport=i + 1, tcp_flags="SEC"))]
    assert alerts


def test_ecn_syn_flood_still_detected(cfg):
    rule = SynFloodRule(cfg.rule("synflood"))
    alerts = [a for i in range(150) for a in rule.process(pkt(ts=1000 + i * 0.005, tcp_flags="SE"))]
    assert alerts


def test_ecn_ssh_bruteforce_still_detected(cfg):
    rule = SshBruteForceRule(cfg.rule("ssh_bruteforce"))
    alerts = [a for i in range(10) for a in rule.process(pkt(ts=1000 + i, dport=22, tcp_flags="SEC"))]
    assert alerts


# ---- DNS false alarms ------------------------------------------------------------------------
def test_reverse_lookups_are_not_tunnelling(cfg):
    rule = DnsTunnelRule(cfg.rule("dns_tunnel"))
    v6 = "b.a.9.8.7.6.5.0.4.0.0.0.3.0.0.0.2.0.0.1.0.0.0.0.0.0.0.0.0.0.0.0.ip6.arpa"  # 72 characters
    for name in (v6, v6.upper(), "13.1.168.192.in-addr.arpa"):
        assert rule.process(pkt(proto="UDP", dport=53, tcp_flags=None, dns_qname=name)) == []
    tunnel = "x" * 70 + ".ip6.arpa.evil.com"  # only names that *end* in a reverse zone are skipped
    assert rule.process(pkt(proto="UDP", dport=53, tcp_flags=None, dns_qname=tunnel))


# ---- engine and capture ------------------------------------------------------------------------
class BrokenRule(Rule):
    rule_id = "broken"

    def process(self, p):
        raise ValueError("bug in a rule")


def test_a_crashing_rule_does_not_stop_the_others(cfg, caplog):
    engine = DetectionEngine(cfg)
    engine.rules.insert(0, BrokenRule(cfg.rule("broken")))
    alerts = []
    with caplog.at_level(logging.CRITICAL, logger="netguard.detect"):
        for i in range(20):
            alerts += engine.process(pkt(ts=1000 + i * 0.01, dport=i + 1))
    assert engine.rule_errors == 20
    assert any(a.rule_id == "portscan" for a in alerts)


def test_undecodable_packet_is_counted_not_fatal(cfg, monkeypatch):
    ng = NetGuard(cfg, Firewall(DryRunBackend()), print_alerts=False)

    def boom(*a, **k):
        raise ValueError("malformed packet")

    monkeypatch.setattr("netguard.runtime.decode", boom)
    assert ng.handle_raw(_wire(Ether() / IP() / Raw(b"x"))) == []
    assert ng.decode_errors == 1


def test_capture_on_missing_interface_fails_clearly():
    sniffer = Sniffer(["no-such-if0"], on_packet=lambda p: None)
    with pytest.raises(CaptureError, match="no-such-if0"):
        sniffer.start()
    assert not sniffer.alive
