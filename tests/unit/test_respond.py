import asyncio
import subprocess

import pytest

from netguard.api.hub import Hub
from netguard.models import Alert, Severity
from netguard.respond import firewall as fw_mod
from netguard.respond.acl import AclGenerator
from netguard.respond.firewall import DryRunBackend, Firewall, IptablesBackend
from netguard.respond.responder import Responder
from netguard.respond.risk import RiskTracker


def alert(ts=100.0, sev=Severity.HIGH, key="ip:198.51.100.50", src="198.51.100.50"):
    return Alert(ts=ts, rule_id="portscan", attack="Port Scan", layer="L4", severity=sev, src_ip=src,
                 dst_ip="172.16.0.66", evidence="test", block_key=key)


def make(cfg):
    fw = Firewall(DryRunBackend())
    return Responder(cfg, fw), fw


# ---- risk score -------------------------------------------------------------------------------
def test_risk_adds_and_caps():
    r = RiskTracker(decay_per_minute=5)
    assert r.add("k", 40, 0) == 40
    assert r.add("k", 40, 0) == 80
    assert r.add("k", 40, 0) == 100


def test_risk_decays_5_per_minute():
    r = RiskTracker(decay_per_minute=5)
    r.add("k", 40, 0)
    assert r.get("k", 60) == 35
    assert r.get("k", 600) == 0


def test_top_drops_zero_scores():
    r = RiskTracker(5)
    r.add("a", 10, 0)
    r.add("b", 40, 0)
    assert [x["key"] for x in r.top(120)] == ["b"]  # a: 10 - 2 min x 5 = 0


def test_risk_bounds_memory_under_flood():
    r = RiskTracker(decay_per_minute=5, max_keys=10)
    for i in range(50):
        r.add(f"ip:203.0.113.{i}", 10, now=float(i))
    assert len(r._scores) <= 10
    # After decay window (> 2 min for score 10), stale keys prune cleanly first.
    r.add("ip:198.51.100.99", 40, now=500.0)
    assert len(r._scores) == 1 and r.get("ip:198.51.100.99", 500.0) == 40


# ---- responder ----------------------------------------------------------------------------------
def test_two_high_alerts_block(cfg):
    resp, fw = make(cfg)
    d1 = resp.handle(alert(ts=100.0))
    assert d1.alert.risk_score == 40 and d1.alert.action == "ALERT" and d1.block is None
    d2 = resp.handle(alert(ts=101.0))
    assert d2.alert.risk_score == 80 and d2.block is not None
    assert d2.alert.action.startswith("BLOCKED")
    assert d2.alert.cisco_acl == "deny ip host 198.51.100.50 any"
    assert fw.backend.commands[-1] == ["iptables", "-I", "NETGUARD", "1", "-s", "198.51.100.50", "-j", "DROP"]


def test_low_alert_only_logged(cfg):
    resp, _ = make(cfg)
    assert resp.handle(alert(sev=Severity.LOW)).alert.action == "LOGGED"


def test_blocked_attacker_alerts_are_suppressed(cfg):
    resp, _ = make(cfg)
    resp.handle(alert(ts=1))
    resp.handle(alert(ts=2))
    assert resp.handle(alert(ts=3)).alert is None
    assert resp.blocked_hits == 1


def test_whitelisted_host_never_blocked(cfg):
    resp, fw = make(cfg)
    for t in range(3):
        d = resp.handle(alert(ts=t, key="ip:172.16.0.66", src="172.16.0.66"))
    assert d.block is None and "whitelisted" in d.alert.action
    assert fw.blocks == {}


def test_mac_block_uses_mac_match(cfg):
    resp, fw = make(cfg)
    resp.handle(alert(ts=1, key="mac:02:42:ac:10:00:14", src=None))
    d = resp.handle(alert(ts=2, key="mac:02:42:ac:10:00:14", src=None))
    assert d.block and d.alert.cisco_acl is None
    assert fw.backend.commands[-1][-6:] == ["-m", "mac", "--mac-source", "02:42:ac:10:00:14", "-j", "DROP"]


def test_internal_host_gets_no_edge_acl(cfg):
    resp, _ = make(cfg)
    resp.handle(alert(ts=1, key="ip:172.16.0.10", src="172.16.0.10"))
    d = resp.handle(alert(ts=2, key="ip:172.16.0.10", src="172.16.0.10"))
    assert d.block and d.alert.cisco_acl is None


# ---- firewall -------------------------------------------------------------------------------------
def test_firewall_setup_and_teardown_commands():
    fw = Firewall(DryRunBackend(), "NETGUARD", ["DOCKER-USER"])
    fw.setup()
    assert ["iptables", "-I", "DOCKER-USER", "1", "-j", "NETGUARD"] in fw.backend.commands
    fw.teardown()
    assert fw.backend.commands[-1] == ["iptables", "-X", "NETGUARD"]


def test_firewall_expiry_and_unblock():
    fw = Firewall(DryRunBackend())
    fw.block("ip:1.2.3.4", "test", now=0, ttl=600)
    assert fw.block("ip:1.2.3.4", "again", now=1, ttl=600) is None  # no duplicate rule
    assert fw.expired(599) == [] and fw.expired(600) == ["ip:1.2.3.4"]
    assert fw.unblock("ip:1.2.3.4") is not None
    assert fw.backend.commands[-1] == ["iptables", "-D", "NETGUARD", "-s", "1.2.3.4", "-j", "DROP"]
    assert fw.unblock("ip:1.2.3.4") is None


# ---- Cisco ACL ---------------------------------------------------------------------------------------
def test_acl_denies_before_permit_for_every_attacker():
    text = AclGenerator().full_config([("198.51.100.50", "scan"), ("198.51.100.77", "flood")])
    lines = [line.strip() for line in text.splitlines()]
    permit = lines.index("permit ip any any")
    assert lines.index("deny ip host 198.51.100.50 any") < permit
    assert lines.index("deny ip host 198.51.100.77 any") < permit
    assert lines.index("no ip access-list extended NETGUARD-BLOCK") < lines.index("ip access-list extended NETGUARD-BLOCK")
    assert "ip access-group NETGUARD-BLOCK in" in lines


def test_acl_skips_internal_hosts():
    text = AclGenerator().full_config([("172.16.0.10", "dns tunnel")])
    assert "deny ip host 172.16.0.10 any" not in text
    assert "internal 172.16.0.10" in text


def test_acl_empty_and_mixed_with_timestamp():
    empty = AclGenerator().full_config([])
    assert "no ip access-list extended NETGUARD-BLOCK" in empty
    assert "permit ip any any" in empty
    mixed = AclGenerator().full_config([("198.51.100.50", "scan"), ("172.16.0.10", "dns")], now=1700000000.0)
    assert "1 blocked host(s) 202" in mixed
    assert "deny ip host 198.51.100.50 any" in mixed
    assert "internal 172.16.0.10 not in edge ACL" in mixed


# ---- WebSocket Hub -----------------------------------------------------------------------------------
def test_hub_detached_publish_and_drop_counting():
    hub = Hub()
    hub.publish({"type": "tick", "data": {}})  # no-op while detached

    async def exercise():
        hub.attach(asyncio.get_running_loop())
        hub.queue = asyncio.Queue(maxsize=1)
        hub._put({"type": "a"})
        hub._put({"type": "b"})
        assert hub.dropped == 1
        hub.clients.add(object())
        hub.detach()
        assert hub.clients == set() and hub.loop is None

    asyncio.run(exercise())


def test_hub_prunes_failing_clients():
    class DeadSocket:
        async def send_text(self, _data: str) -> None:
            raise RuntimeError("socket closed")

    class GoodSocket:
        def __init__(self) -> None:
            self.messages: list[str] = []

        async def send_text(self, data: str) -> None:
            self.messages.append(data)

    async def exercise():
        hub = Hub()
        hub.attach(asyncio.get_running_loop())
        dead, good = DeadSocket(), GoodSocket()
        hub.clients.update({dead, good})
        task = asyncio.create_task(hub.run())
        hub.publish({"type": "alert", "data": {"id": "1"}})
        await asyncio.sleep(0.05)
        task.cancel()
        assert good.messages and hub.sent == 1
        assert dead not in hub.clients

    asyncio.run(exercise())


# ---- prevention hardening --------------------------------------------------------------------
def test_iptables_backend_returns_false_on_timeout(monkeypatch):
    def timeout_run(*_args, **_kwargs):
        raise subprocess.TimeoutExpired(cmd="iptables", timeout=5.0)

    monkeypatch.setattr(fw_mod.subprocess, "run", timeout_run)
    backend = IptablesBackend("iptables", timeout=5.0)
    assert backend.run(["iptables", "-I", "NETGUARD", "1", "-s", "198.51.100.50", "-j", "DROP"]) is False


def test_firewall_validates_ip_and_mac_targets():
    fw = Firewall(DryRunBackend())
    with pytest.raises(ValueError):
        fw.block("ip:not-an-ip", "bad", now=1.0, ttl=60)
    with pytest.raises(ValueError):
        fw.block("mac:not-a-mac", "bad", now=1.0, ttl=60)
    rec = fw.block("mac:02:42:AC:10:00:14", "spoof", now=1.0, ttl=60)
    assert rec is not None
    assert fw.backend.commands[-1][-3] == "02:42:ac:10:00:14"


def test_acl_skips_ipv6_and_deduplicates_ips():
    acl = AclGenerator()
    assert acl.is_external("2001:db8::1") is False
    text = acl.full_config([
        ("198.51.100.50", "scan"),
        ("198.51.100.50", "synflood"),
        ("2001:db8::1", "ipv6"),
    ])
    assert text.count("deny ip host 198.51.100.50 any") == 1
    assert "deny ip host 2001:db8::1" not in text
    assert "1 blocked host(s)" in text


def test_risk_monotonic_timestamp_and_deterministic_top():
    r = RiskTracker(decay_per_minute=60)  # 1 point/sec
    assert r.add("k", 40, now=100.0) == 40
    # Out-of-order older packet must not rewind s.updated backwards
    assert r.add("k", 10, now=80.0) == 50
    assert r.get("k", now=105.0) == 45

    r2 = RiskTracker(decay_per_minute=0)
    r2.add("ip:2.2.2.2", 40, now=10.0)
    r2.add("ip:1.1.1.1", 20, now=10.0)
    r2.add("ip:1.1.1.1", 20, now=11.0)
    assert [row["key"] for row in r2.top(now=12.0)] == ["ip:1.1.1.1", "ip:2.2.2.2"]


def test_repeat_offender_escalation_and_full_reset(cfg):
    resp, fw = make(cfg)
    base_ttl = cfg.block_ttl_seconds

    d1 = resp.handle(alert(ts=10.0, sev=Severity.CRITICAL))
    assert d1.block is not None and (d1.block.expires_at - d1.block.blocked_at) == base_ttl
    assert "repeat #" not in d1.alert.action

    fw.unblock("ip:198.51.100.50")
    resp.risk.reset("ip:198.51.100.50")

    d2 = resp.handle(alert(ts=20.0, sev=Severity.CRITICAL))
    assert d2.block is not None and (d2.block.expires_at - d2.block.blocked_at) == base_ttl * 2
    assert "repeat #2" in d2.alert.action

    fw.unblock("ip:198.51.100.50")
    resp.risk.reset("ip:198.51.100.50")

    d3 = resp.handle(alert(ts=30.0, sev=Severity.CRITICAL))
    assert d3.block is not None and (d3.block.expires_at - d3.block.blocked_at) == base_ttl * 4
    assert "repeat #3" in d3.alert.action

    # Full reset clears offense history back to 1x TTL
    fw.unblock("ip:198.51.100.50")
    resp.risk.reset()
    d4 = resp.handle(alert(ts=40.0, sev=Severity.CRITICAL))
    assert d4.block is not None and (d4.block.expires_at - d4.block.blocked_at) == base_ttl


def test_offense_history_is_bounded_and_whitelist_cache_invalidates(cfg):
    r = RiskTracker(max_keys=3)
    for i in range(6):
        r.record_offense(f"ip:198.51.100.{i}")
    assert len(r._offenses) == 3

    assert cfg.is_whitelisted("203.0.113.99") is False
    cfg.whitelist.append("203.0.113.0/24")
    assert cfg.is_whitelisted("203.0.113.99") is True
    assert cfg.is_whitelisted("not-an-ip") is False
