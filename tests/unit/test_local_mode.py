"""Live capture on your own computer: interface choice and the one-line packet view."""

from argparse import Namespace

import pytest

from netguard import __main__ as cli
from netguard.capture import sniffer
from tests.conftest import pkt


@pytest.fixture
def lab_cfg(cfg):
    from netguard.config import InterfaceConfig

    cfg.interfaces = [InterfaceConfig("ng-inet"), InterfaceConfig("ng-dmz")]
    return cfg


def fake_ifaces(monkeypatch, names, default="wlan0"):
    monkeypatch.setattr(sniffer, "available_interfaces", lambda: names)
    monkeypatch.setattr(sniffer, "default_interface", lambda: default)


def test_lab_bridges_used_when_lab_is_up(monkeypatch, lab_cfg):
    fake_ifaces(monkeypatch, ["lo", "wlan0", "ng-inet", "ng-dmz"])
    assert cli.choose_interfaces(Namespace(iface=None), lab_cfg) == (["ng-inet", "ng-dmz"], True)


def test_local_mode_uses_default_card_without_lab(monkeypatch, lab_cfg):
    fake_ifaces(monkeypatch, ["lo", "wlan0"])
    assert cli.choose_interfaces(Namespace(iface=None), lab_cfg) == (["wlan0"], False)


def test_explicit_interface(monkeypatch, lab_cfg):
    fake_ifaces(monkeypatch, ["lo", "eth0", "ng-inet", "ng-dmz"])
    assert cli.choose_interfaces(Namespace(iface=["eth0"]), lab_cfg) == (["eth0"], False)
    with pytest.raises(SystemExit, match="interface not found: eth9"):
        cli.choose_interfaces(Namespace(iface=["eth9"]), lab_cfg)


def test_describe_packets():
    assert pkt(tcp_flags="S").describe() == "TCP 198.51.100.50:40000 -> 172.16.0.66:80 [S] 60 B"
    icmp = pkt(proto="ICMP", sport=None, dport=None, tcp_flags=None, icmp_type=8)
    assert icmp.describe() == "ICMP 198.51.100.50 -> 172.16.0.66 type 8 60 B"
    arp = pkt(proto="ARP", arp_op=2, arp_psrc="172.16.0.1", arp_hwsrc="aa:bb:cc:dd:ee:ff", arp_pdst="172.16.0.10")
    assert arp.describe() == "ARP reply: 172.16.0.1 is at aa:bb:cc:dd:ee:ff (asking for 172.16.0.10)"
