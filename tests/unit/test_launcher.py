"""Tests for the live on-demand attack launcher (no recorded pcaps)."""

from __future__ import annotations

import time

from fastapi.testclient import TestClient

from netguard.api.app import create_app
from netguard.launcher import build_catalog, build_packets
from netguard.respond.firewall import DryRunBackend, Firewall
from netguard.runtime import NetGuard


def test_catalog_contains_all_lab_attacks_and_defaults(cfg):
    cat = build_catalog(cfg)
    ids = [a["id"] for a in cat["attacks"]]
    assert ids == [
        "portscan", "synflood", "icmp_flood", "ping_sweep", "arp_spoof",
        "ftp_bruteforce", "ssh_bruteforce", "web_attack", "dns_tunnel", "normal",
    ]
    assert cat["hosts"]["172.16.0.66"] == "Web Server"
    assert cat["hosts"]["172.16.0.67"] == "FTP Server"
    assert cat["hosts"]["172.16.0.68"] == "DNS Server"
    assert cat["hosts"]["172.16.0.10"] == "Client PC"


def test_build_packets_uses_lab_ips_and_triggers_real_rules(cfg):
    ng = NetGuard(cfg, Firewall(DryRunBackend()), db=None, mode="live", lab_mode=True, print_alerts=False)
    pkts, meta = build_packets("synflood", {"src_ip": "198.51.100.50", "dst_ip": "172.16.0.66", "rate": 300})
    assert meta["src_ip"] == "198.51.100.50"
    assert meta["dst_ip"] == "172.16.0.66"
    assert len(pkts) > 100
    for p in pkts:
        ng.handle_packet(p)
    assert ng.alert_count >= 1
    assert ng.firewall.is_blocked("ip:198.51.100.50")


def test_normal_traffic_raises_zero_alerts_and_records_routed_flows(cfg):
    ng = NetGuard(cfg, Firewall(DryRunBackend()), db=None, mode="live", lab_mode=True, print_alerts=False)
    pkts, meta = build_packets("normal", {"src_ip": "172.16.0.10", "pages": 3})
    assert meta["src_ip"] == "172.16.0.10"
    for p in pkts:
        ng.handle_packet(p)
    assert ng.alert_count == 0
    flows = ng.flush_flows()
    assert any(f["src"] == "172.16.0.10" and f["dst"] == "172.16.0.66" and f["hop"] == "routed" for f in flows)


def test_arp_spoof_launch_attributes_to_insider(cfg):
    ng = NetGuard(
        cfg,
        Firewall(DryRunBackend()),
        db=None,
        arp_static={"172.16.0.1": "02:42:ac:10:00:01"},
        mode="live",
        lab_mode=True,
        print_alerts=False,
    )
    pkts, meta = build_packets("arp_spoof", {"src_ip": "172.16.0.20", "replies": 4})
    assert meta["src_ip"] == "172.16.0.20"
    for p in pkts:
        ng.handle_packet(p)
    assert ng.alert_count >= 1
    flows = ng.flush_flows()
    assert any(f["proto"] == "ARP" and f["src"] == "172.16.0.20" and f["dst"] == "172.16.0.10" and f["hop"] == "intra" for f in flows)


def test_api_catalog_and_live_launch_streams_over_ws(cfg):
    ng = NetGuard(cfg, Firewall(DryRunBackend()), db=None, mode="live", lab_mode=True, print_alerts=False)
    ng.start()
    try:
        client = TestClient(create_app(ng), headers={"X-NetGuard": "1"})
        with client:
            cat = client.get("/api/catalog")
            assert cat.status_code == 200
            assert len(cat.json()["attacks"]) == 10

            with client.websocket_connect("/ws") as ws:
                assert ws.receive_json()["type"] == "hello"
                r = client.post("/api/launch", json={
                    "type": "web_attack",
                    "src_ip": "198.51.100.50",
                    "dst_ip": "172.16.0.66",
                    "requests": 2,
                    "duration_s": 0.4,
                })
                assert r.status_code == 200
                body = r.json()
                assert body["ok"] is True
                assert body["type"] == "web_attack"
                assert body["src_ip"] == "198.51.100.50"

                seen_types = set()
                deadline = time.time() + 3.0
                while time.time() < deadline and not ({"alert", "flows"} <= seen_types):
                    msg = ws.receive_json()
                    seen_types.add(msg["type"])
                assert {"alert", "flows"} <= seen_types
    finally:
        ng.stop()


def test_api_launch_rejects_bad_ip_and_unknown_attack(cfg):
    ng = NetGuard(cfg, Firewall(DryRunBackend()), db=None, mode="live", lab_mode=True, print_alerts=False)
    client = TestClient(create_app(ng), headers={"X-NetGuard": "1"})
    with client:
        r1 = client.post("/api/launch", json={"type": "web_attack", "src_ip": "not-an-ip"})
        assert r1.status_code == 400
        r2 = client.post("/api/launch", json={"type": "unknown_attack"})
        assert r2.status_code == 400
