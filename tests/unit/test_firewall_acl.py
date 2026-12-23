import types

from netguard.models import Alert, Severity
from netguard.respond import firewall as fw_mod
from netguard.respond.acl import AclGenerator
from netguard.respond.firewall import DryRunBackend, Firewall, IptablesBackend, make_backend
from netguard.respond.responder import Responder


def test_iptables_backend_prepends_wait_flag_and_checks_returncode(monkeypatch) -> None:
    calls: list[list[str]] = []

    def fake_run(cmd, capture_output, text, timeout=None):
        assert timeout == 5.0
        calls.append(cmd)
        rc = 0 if "-S" not in cmd else 1
        return types.SimpleNamespace(returncode=rc, stderr="rule missing\n")

    monkeypatch.setattr(fw_mod.shutil, "which", lambda b: "/usr/sbin/iptables")
    monkeypatch.setattr(fw_mod.subprocess, "run", fake_run)

    backend = IptablesBackend("iptables")
    assert backend.run(["iptables", "-I", "NETGUARD", "1", "-s", "198.51.100.50", "-j", "DROP"]) is True
    assert calls[-1] == ["/usr/sbin/iptables", "-w", "-I", "NETGUARD", "1", "-s", "198.51.100.50", "-j", "DROP"]

    assert backend.run(["iptables", "-S", "NETGUARD"]) is False
    assert backend.run(["ipset", "list"]) is True
    assert calls[-1] == ["ipset", "list"]


def test_make_backend_modes(monkeypatch) -> None:
    assert isinstance(make_backend("dry-run"), DryRunBackend)
    assert isinstance(make_backend("iptables"), IptablesBackend)

    monkeypatch.setattr(fw_mod.os, "geteuid", lambda: 1000, raising=False)
    assert isinstance(make_backend("auto"), DryRunBackend)

    monkeypatch.setattr(fw_mod.os, "geteuid", lambda: 0, raising=False)
    monkeypatch.setattr(fw_mod.shutil, "which", lambda _b: "/usr/sbin/iptables")
    assert isinstance(make_backend("auto"), IptablesBackend)


def test_firewall_block_does_not_record_when_backend_fails() -> None:
    class _FailingBackend:
        name = "failing"

        def run(self, args: list[str], check: bool = True) -> bool:
            return False

    fw = Firewall(_FailingBackend())
    assert fw.block("ip:198.51.100.50", "SYN Flood", now=100.0, ttl=600.0) is None
    assert fw.is_blocked("ip:198.51.100.50") is False
    assert fw.list() == []


def test_firewall_setup_flushes_existing_chain_and_skips_existing_jump() -> None:
    cmds: list[list[str]] = []

    class _ExistingBackend:
        name = "existing"

        def run(self, args: list[str], check: bool = True) -> bool:
            cmds.append(args)
            if "-N" in args:
                return False  # chain already exists
            return True  # -C jump already exists

    fw = Firewall(_ExistingBackend(), chain="NETGUARD", parent_chains=["DOCKER-USER"])
    fw.setup()
    assert ["iptables", "-F", "NETGUARD"] in cmds
    assert ["iptables", "-I", "DOCKER-USER", "1", "-j", "NETGUARD"] not in cmds


def test_acl_generator_handles_invalid_ip_empty_list_and_custom_subnets() -> None:
    acl = AclGenerator(internal=["10.0.0.0/8"])
    assert acl.is_external("not-an-ip") is False
    assert acl.is_external("10.1.2.3") is False
    assert acl.is_external("198.51.100.50") is True

    text = acl.full_config([("not-an-ip", "bad"), ("10.1.2.3", "internal"), ("198.51.100.50", "scan")], now=1700000000.0)
    assert "1 blocked host(s)" in text
    assert "2023-11-14 22:13:20 UTC" in text
    assert "deny ip host 198.51.100.50 any" in text
    assert "deny ip host not-an-ip any" not in text
    assert "deny ip host 10.1.2.3 any" not in text

    empty_text = acl.full_config([])
    assert "0 blocked host(s)" in empty_text
    assert "no ip access-list extended NETGUARD-BLOCK" in empty_text
    assert "permit ip any any" in empty_text


def test_responder_handles_none_block_key_and_filters_macs_from_acl(cfg) -> None:
    fw = Firewall(DryRunBackend())
    resp = Responder(cfg, fw)

    low_alert = Alert(
        ts=10.0, rule_id="R9", attack="DNS Tunnel", layer="L7", severity=Severity.LOW,
        src_ip=None, dst_ip="172.16.0.68", evidence="qname", block_key=None,
    )
    d_low = resp.handle(low_alert)
    assert d_low.block is None
    assert d_low.alert.risk_score == 10
    assert d_low.alert.action == "LOGGED"

    high_alert = Alert(
        ts=11.0, rule_id="R8", attack="Web Attack", layer="L7", severity=Severity.CRITICAL,
        src_ip=None, dst_ip="172.16.0.66", evidence="sqli", block_key=None,
    )
    d_high = resp.handle(high_alert)
    assert d_high.block is None
    assert d_high.alert.risk_score == 70
    assert d_high.alert.action == "ALERT"

    fw.block("mac:02:42:ac:10:00:14", "ARP Spoof", now=20.0, ttl=600.0)
    fw.block("ip:198.51.100.50", "SYN Flood", now=21.0, ttl=600.0)
    acl_text = resp.acl_text(now=30.0)
    assert "deny ip host 198.51.100.50 any" in acl_text
    assert "02:42:ac:10:00:14" not in acl_text
