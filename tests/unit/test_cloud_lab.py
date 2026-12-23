"""The cloud attack lab (cloud/sim.py): every attack goes through the real rules and gives
the expected decision, and state carried in the database (scores, blocks) is respected."""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "cloud"))

import sim  # noqa: E402

from netguard.config import load_config  # noqa: E402

CFG = load_config()
NOW = 1_800_000_000.0


def launch(kind, scores=None, blocks=None, **options):
    return sim.run(CFG, kind, options, scores or {}, blocks or [], now=NOW, seed=1)


@pytest.mark.parametrize("kind", ["portscan", "synflood", "icmp_flood", "arp_spoof", "ftp_bruteforce",
                                  "ssh_bruteforce", "dns_tunnel"])
def test_default_attack_is_detected_and_blocked(kind):
    r = launch(kind)
    assert r.outcome == "blocked" and r.blocks and r.alerts
    assert r.analysed + r.dropped == r.packets


def test_normal_traffic_raises_nothing():
    r = launch("normal")
    assert r.outcome == "clean" and not r.alerts and r.dropped == 0


def test_under_the_limit_is_not_detected():
    assert launch("portscan", ports=CFG.rule("portscan").get("distinct_ports")).outcome == "clean"
    assert launch("synflood", rate=50).outcome == "clean"
    assert launch("web_attack", request="/search?q=network+security").outcome == "clean"
    assert launch("dns_tunnel", qname="www.netguard.lab").outcome == "clean"


def test_one_web_attack_alerts_and_the_second_blocks():
    first = launch("web_attack", src_ip="203.0.113.9")
    assert first.outcome == "alert" and first.steps[0]["risk"] == 40
    saved = {k: (s.value, s.updated, s.last_attack, s.alerts) for k, s in first.scores.items()}
    second = launch("web_attack", scores=saved, src_ip="203.0.113.9", request="/q?x=<script>alert(1)</script>")
    assert second.outcome == "blocked" and second.steps[0]["attack"] == "XSS"
    assert second.steps[0]["cisco_acl"] == "deny ip host 203.0.113.9 any"


def test_blocked_source_is_dropped_before_the_rules():
    block = {"block_key": "ip:203.0.113.9", "reason": "test", "blocked_at": NOW - 5, "expires_at": NOW + 600}
    r = launch("synflood", blocks=[block], src_ip="203.0.113.9")
    assert r.outcome == "dropped" and r.analysed == 0 and r.dropped == r.packets and not r.alerts


def test_whitelisted_source_is_never_blocked():
    r = launch("synflood", src_ip="172.16.0.66", dst_ip="172.16.0.67")
    assert r.alerts and not r.blocks and "whitelist" in r.verdict


def test_arp_spoofer_is_blocked_by_mac():
    r = launch("arp_spoof")
    assert r.blocks[0].key.startswith("mac:")


def test_bad_input_is_rejected():
    with pytest.raises(ValueError):
        launch("synflood", src_ip="not-an-ip")
    with pytest.raises(ValueError):
        launch("teleport")
    assert launch("portscan", ports=10**9).packets <= sim.MAX_PACKETS


def test_harmless_text_is_not_counted_as_a_missed_attack():
    assert launch("web_attack", request="/search?q=network+security").under_limit
    assert launch("dns_tunnel", qname="www.netguard.lab").under_limit
    assert not launch("web_attack").under_limit
    assert launch("portscan", ports=10).under_limit and not launch("portscan").under_limit
