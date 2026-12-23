"""Contract tests for ``netguard.models``.

PacketSummary, Alert and the block-key helpers are the boundary
between capture, detection, response, persistence and the
dashboard, so their wire values and payload shape are pinned here.
"""

from __future__ import annotations

import pytest

from netguard.models import (
    SEVERITY_POINTS,
    Alert,
    PacketSummary,
    Severity,
    event,
    ip_key,
    mac_key,
    split_key,
)


def _alert() -> Alert:
    return Alert(
        ts=0.0,
        rule_id="port_scan",
        attack="Port scan",
        layer="L4",
        severity=Severity.HIGH,
        src_ip="192.0.2.1",
        dst_ip="198.51.100.1",
        evidence="20 ports in 5s",
        block_key=ip_key("192.0.2.1"),
    )


def test_severity_values_and_points() -> None:
    assert [s.value for s in Severity] == ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
    assert SEVERITY_POINTS[Severity.LOW] == 10
    assert SEVERITY_POINTS[Severity.CRITICAL] == 70
    points = [SEVERITY_POINTS[s] for s in Severity]
    assert points == sorted(points)


def test_alert_ids_are_unique() -> None:
    assert _alert().id != _alert().id


def test_alert_to_dict_payload() -> None:
    payload = _alert().to_dict()
    assert payload["rule_id"] == "port_scan"
    assert payload["severity"] == "HIGH"
    assert payload["block_key"] == "ip:192.0.2.1"
    assert payload["action"] == "ALERT"
    assert payload["risk_score"] == 0
    assert "T" in payload["time"]


def test_packet_flags_strip_ecn_bits() -> None:
    packet = PacketSummary(ts=0.0, length=60, proto="TCP", tcp_flags="SEC")
    assert packet.flags == "S"
    assert PacketSummary(ts=0.0, length=60, proto="TCP").flags == ""


def test_packet_describe_tcp() -> None:
    packet = PacketSummary(
        ts=0.0,
        length=60,
        proto="TCP",
        src_ip="10.0.0.5",
        dst_ip="93.184.216.34",
        sport=51234,
        dport=443,
        tcp_flags="S",
    )
    assert packet.describe() == "TCP 10.0.0.5:51234 -> 93.184.216.34:443 [S] 60 B"


def test_packet_describe_arp_reply() -> None:
    packet = PacketSummary(
        ts=0.0,
        length=42,
        proto="ARP",
        arp_op=2,
        arp_psrc="10.0.0.1",
        arp_hwsrc="aa:bb:cc:dd:ee:ff",
        arp_pdst="10.0.0.5",
    )
    assert packet.describe() == (
        "ARP reply: 10.0.0.1 is at aa:bb:cc:dd:ee:ff (asking for 10.0.0.5)"
    )


def test_block_key_round_trip() -> None:
    assert split_key(ip_key("192.0.2.1")) == ("ip", "192.0.2.1")
    assert mac_key("AA:BB:CC:DD:EE:FF") == "mac:aa:bb:cc:dd:ee:ff"
    assert split_key("mac:aa:bb:cc:dd:ee:ff") == ("mac", "aa:bb:cc:dd:ee:ff")


@pytest.mark.parametrize("bad", ["", "ip:", "host:example", "192.0.2.1"])
def test_split_key_rejects_bad_keys(bad: str) -> None:
    with pytest.raises(ValueError, match="bad block key"):
        split_key(bad)


def test_event_envelope() -> None:
    assert event("alert", {"id": "1"}) == {"type": "alert", "data": {"id": "1"}}
