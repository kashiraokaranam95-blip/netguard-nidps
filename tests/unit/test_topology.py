"""Tests for Host-as-Router topology metadata and real-time FlowTracker."""

from __future__ import annotations

from netguard.models import Alert, Severity
from netguard.topology import FlowTracker, build_topology
from tests.conftest import pkt


def _alert(rule_id: str = "synflood", attack: str = "SYN flood", src_ip: str | None = "198.51.100.50",
           dst_ip: str | None = "172.16.0.66", src_mac: str | None = None, ts: float = 1000.0) -> Alert:
    return Alert(
        ts=ts,
        rule_id=rule_id,
        attack=attack,
        layer="L4",
        severity=Severity.HIGH,
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_mac=src_mac,
        evidence="test evidence",
        block_key=f"ip:{src_ip}" if src_ip else (f"mac:{src_mac}" if src_mac else None),
    )


def test_build_topology_lab_layout(cfg):
    topo = build_topology(cfg, mode="live", ifaces=["ng-inet", "ng-dmz", "ng-office"], lab_mode=True)
    assert topo["lab_mode"] is True
    assert topo["router"]["id"] == "router"
    assert set(topo["router"]["gateways"]) == {"198.51.100.1", "172.16.0.1", "172.16.0.65"}
    assert set(topo["zones"].keys()) == {"inet", "office", "dmz"}
    node_ids = {n["id"] for n in topo["nodes"]}
    assert node_ids == {
        "198.51.100.50",
        "172.16.0.10",
        "172.16.0.20",
        "172.16.0.66",
        "172.16.0.67",
        "172.16.0.68",
    }
    assert topo["fallback_nodes"] == {"inet": "ext-other", "office": "office-other", "dmz": "dmz-other"}


def test_routed_normal_flow(cfg):
    ft = FlowTracker(cfg, lab_mode=True)
    ft.record(pkt(ts=1000.0, src_ip="172.16.0.10", dst_ip="172.16.0.66", proto="TCP", dport=80), alerts=[])
    items = ft.flush(now=1000.25)
    assert len(items) == 1
    f = items[0]
    assert f["src"] == "172.16.0.10"
    assert f["dst"] == "172.16.0.66"
    assert f["proto"] == "TCP"
    assert f["verdict"] == "normal"
    assert f["hop"] == "routed"
    assert f["count"] == 1
    assert f["bytes"] == 60
    assert "172.16.0.10" in f["sample"]
    assert ft.flush(now=1000.5) == []


def test_blocked_cross_zone_flow_stops_at_router(cfg):
    ft = FlowTracker(cfg, lab_mode=True)
    ft.record(
        pkt(ts=1000.0, src_ip="198.51.100.50", dst_ip="172.16.0.66", proto="TCP", dport=80),
        alerts=[_alert()],
        is_blocked=True,
    )
    items = ft.flush(now=1000.25)
    assert len(items) == 1
    assert items[0]["verdict"] == "blocked"
    assert items[0]["hop"] == "to-router"
    assert items[0]["attack"] == "SYN flood"


def test_alert_sticky_between_cooldowns(cfg):
    ft = FlowTracker(cfg, lab_mode=True, alert_sticky_s=1.5)
    ft.record(pkt(ts=1000.0, src_ip="198.51.100.50", dst_ip="172.16.0.66"), alerts=[_alert(ts=1000.0)])
    assert ft.flush(now=1000.25)[0]["verdict"] == "alert"

    # Follow-up packet 0.5 s later during cooldown (no new Alert emitted) stays "alert"
    ft.record(pkt(ts=1000.5, src_ip="198.51.100.50", dst_ip="172.16.0.66"), alerts=[])
    sticky = ft.flush(now=1000.75)
    assert sticky[0]["verdict"] == "alert"
    assert sticky[0]["attack"] == "SYN flood"

    # After sticky window expires (>1.5 s), normal packets are normal again
    ft.record(pkt(ts=1002.1, src_ip="198.51.100.50", dst_ip="172.16.0.66"), alerts=[])
    assert ft.flush(now=1002.25)[0]["verdict"] == "normal"


def test_arp_spoof_attribution_learned_docker_mac_and_fallback(cfg):
    # 1) Learned MAC -> IP from prior IPv4 packet
    ft = FlowTracker(cfg, lab_mode=True)
    ft.record(
        pkt(ts=1000.0, proto="ICMP", src_ip="172.16.0.20", dst_ip="172.16.0.10", src_mac="aa:bb:cc:dd:ee:20"),
        alerts=[],
    )
    ft.flush(now=1000.1)
    arp_spoof_pkt = pkt(
        ts=1000.2,
        proto="ARP",
        src_ip="172.16.0.1",
        dst_ip="172.16.0.10",
        src_mac="aa:bb:cc:dd:ee:20",
        arp_op=2,
        arp_psrc="172.16.0.1",
        arp_hwsrc="aa:bb:cc:dd:ee:20",
        arp_pdst="172.16.0.10",
    )
    ft.record(
        arp_spoof_pkt,
        alerts=[_alert(rule_id="arp_spoof", attack="ARP spoofing", src_ip="172.16.0.20",
                       dst_ip="172.16.0.10", src_mac="aa:bb:cc:dd:ee:20", ts=1000.2)],
    )
    items = ft.flush(now=1000.3)
    assert items[0]["src"] == "172.16.0.20"
    assert items[0]["dst"] == "172.16.0.10"
    assert items[0]["hop"] == "intra"

    # 2) Docker synthetic MAC 02:42:ac:10:00:14 without prior IPv4 -> 172.16.0.20 (Insider)
    ft2 = FlowTracker(cfg, lab_mode=True)
    docker_arp = pkt(
        ts=1000.2,
        proto="ARP",
        src_ip="172.16.0.1",
        dst_ip="172.16.0.10",
        src_mac="02:42:ac:10:00:14",
        arp_op=2,
        arp_psrc="172.16.0.1",
        arp_hwsrc="02:42:ac:10:00:14",
        arp_pdst="172.16.0.10",
    )
    ft2.record(
        docker_arp,
        alerts=[_alert(rule_id="arp_spoof", attack="ARP spoofing", src_ip=None,
                       dst_ip="172.16.0.10", src_mac="02:42:ac:10:00:14", ts=1000.2)],
    )
    items2 = ft2.flush(now=1000.3)
    assert items2[0]["src"] == "172.16.0.20"
    assert items2[0]["dst"] == "172.16.0.10"
    assert items2[0]["hop"] == "intra"

    # 3) Completely unknown MAC with arp_spoof alert -> office-other (never "router")
    ft3 = FlowTracker(cfg, lab_mode=True)
    unknown_arp = pkt(
        ts=1000.2,
        proto="ARP",
        src_ip="172.16.0.1",
        dst_ip="172.16.0.10",
        src_mac="de:ad:be:ef:00:01",
        arp_op=2,
        arp_psrc="172.16.0.1",
        arp_hwsrc="de:ad:be:ef:00:01",
        arp_pdst="172.16.0.10",
    )
    ft3.record(
        unknown_arp,
        alerts=[_alert(rule_id="arp_spoof", attack="ARP spoofing", src_ip=None,
                       dst_ip="172.16.0.10", src_mac="de:ad:be:ef:00:01", ts=1000.2)],
    )
    items3 = ft3.flush(now=1000.3)
    assert items3[0]["src"] == "office-other"
    assert items3[0]["dst"] == "172.16.0.10"
    assert items3[0]["hop"] == "intra"


def test_mac_blocked_intra_lan_vs_routed_hop(cfg):
    ft = FlowTracker(cfg, lab_mode=True)
    # Intra-LAN ARP from MAC-blocked Insider stays on VLAN 10 ("intra")
    ft.record(
        pkt(
            ts=1000.0,
            proto="ARP",
            src_ip="172.16.0.1",
            dst_ip="172.16.0.10",
            src_mac="02:42:ac:10:00:14",
            arp_op=2,
            arp_psrc="172.16.0.1",
            arp_hwsrc="02:42:ac:10:00:14",
            arp_pdst="172.16.0.10",
        ),
        alerts=[],
        is_blocked=True,
    )
    # Cross-zone routed TCP from MAC-blocked Insider drops at Host Router ("to-router")
    ft.record(
        pkt(
            ts=1000.0,
            proto="TCP",
            src_ip="172.16.0.20",
            dst_ip="172.16.0.66",
            src_mac="02:42:ac:10:00:14",
            dport=80,
        ),
        alerts=[],
        is_blocked=True,
    )
    items = ft.flush(now=1000.25)
    by_proto = {f["proto"]: f for f in items}
    assert by_proto["ARP"]["hop"] == "intra"
    assert by_proto["ARP"]["verdict"] == "blocked"
    assert by_proto["TCP"]["hop"] == "to-router"
    assert by_proto["TCP"]["verdict"] == "blocked"


def test_dry_run_dst_blocked_suppresses_return_flow(cfg):
    ft = FlowTracker(cfg, lab_mode=True)
    ft.record(
        pkt(ts=1000.0, src_ip="172.16.0.66", dst_ip="198.51.100.50", proto="TCP", sport=80, dport=40000),
        alerts=[],
        is_blocked=False,
        dst_blocked=True,
    )
    assert ft.flush(now=1000.25) == []


def test_spoofed_flood_capped_and_mapped_to_internet(cfg):
    ft = FlowTracker(cfg, lab_mode=True, max_flows=24)
    # 500 distinct spoofed 10.0.x.y sources hitting Web + 30 different destination ports/protos
    for i in range(500):
        ft.record(
            pkt(ts=1000.0, src_ip=f"10.0.{i // 250}.{i % 250 + 1}", dst_ip="172.16.0.66", proto="TCP", dport=80),
            alerts=[],
        )
    # Also create >24 distinct flow keys to test capping & verdict priority
    for proto in ["TCP", "UDP", "ICMP", "ARP", "OTHER"]:
        for dst in ["172.16.0.66", "172.16.0.67", "172.16.0.68", "172.16.0.10", "172.16.0.20", "198.51.100.50"]:
            if dst != "198.51.100.50":
                ft.record(pkt(ts=1000.0, src_ip="198.51.100.50", dst_ip=dst, proto=proto), alerts=[])
    ft.record(
        pkt(ts=1000.0, src_ip="198.51.100.50", dst_ip="172.16.0.67", proto="TCP", dport=21),
        alerts=[_alert(attack="FTP brute force")],
        is_blocked=True,
    )
    items = ft.flush(now=1000.25)
    assert len(items) <= 24
    # Highest priority flow must be the blocked one
    assert items[0]["verdict"] == "blocked"
    # Spoofed 10.0.x.y sources must map to ext-other (Internet), never office-other
    ext_flows = [f for f in items if f["src"] == "ext-other" and f["dst"] == "172.16.0.66"]
    assert len(ext_flows) == 1
    assert ext_flows[0]["count"] == 500


def test_local_mode_routing_and_reset(cfg):
    ft = FlowTracker(cfg, lab_mode=False, router_ips={"192.168.1.1"}, local_subnets=["192.168.1.0/24"])
    ft.record(pkt(ts=1000.0, src_ip="192.168.1.42", dst_ip="8.8.8.8", proto="UDP", dport=53), alerts=[])
    ft.record(pkt(ts=1000.0, src_ip="192.168.1.42", dst_ip="192.168.1.1", proto="ICMP"), alerts=[])
    items = ft.flush(now=1000.25)
    by_dst = {f["dst"]: f for f in items}
    assert by_dst["ext-other"]["src"] == "office-other"
    assert by_dst["ext-other"]["hop"] == "routed"
    assert by_dst["router"]["src"] == "office-other"
    assert by_dst["router"]["hop"] == "to-router"

    ft.record(pkt(ts=1001.0, src_ip="192.168.1.42", dst_ip="8.8.8.8"), alerts=[_alert(src_ip="192.168.1.42", ts=1001.0)])
    ft.reset()
    assert ft.flush(now=1001.25) == []
    assert ft.node_snapshot(now=1001.25) == {}


def test_api_topology_endpoint(cfg):
    from fastapi.testclient import TestClient

    from netguard.api.app import create_app
    from netguard.respond.firewall import DryRunBackend, Firewall
    from netguard.runtime import NetGuard

    ng = NetGuard(cfg, Firewall(DryRunBackend()), db=None, mode="live", lab_mode=True, print_alerts=False)
    client = TestClient(create_app(ng), headers={"X-NetGuard": "1"})
    with client:
        r = client.get("/api/topology")
        assert r.status_code == 200
        body = r.json()
        assert body["lab_mode"] is True
        assert body["firewall"] == "dry-run"
        assert body["router"]["id"] == "router"
        assert len(body["nodes"]) == 6
        assert isinstance(body["node_stats"], dict)


def test_runtime_flush_flows_publishes_ws_event_and_keeps_handle_packet_quiet(cfg):
    from fastapi.testclient import TestClient

    from netguard.api.app import create_app
    from netguard.respond.firewall import DryRunBackend, Firewall
    from netguard.runtime import NetGuard

    ng = NetGuard(cfg, Firewall(DryRunBackend()), db=None, mode="live", lab_mode=True, print_alerts=False)
    client = TestClient(create_app(ng), headers={"X-NetGuard": "1"})
    with client:
        with client.websocket_connect("/ws") as ws:
            assert ws.receive_json()["type"] == "hello"
            ng.handle_packet(pkt(ts=1000.0, src_ip="172.16.0.10", dst_ip="172.16.0.66", proto="TCP", dport=80))
            # Nothing published yet until flush_flows() is called
            items = ng.flush_flows(now=1000.25)
            assert len(items) == 1
            msg = ws.receive_json()
            assert msg["type"] == "flows"
            assert msg["data"]["items"][0]["src"] == "172.16.0.10"
            assert msg["data"]["items"][0]["dst"] == "172.16.0.66"
            assert "nodes" in msg["data"]
            # Empty flush emits nothing
            assert ng.flush_flows(now=1000.5) == []

        ng.handle_packet(pkt(ts=1001.0, src_ip="172.16.0.10", dst_ip="172.16.0.66"))
        ng.reset()
        assert ng.flush_flows(now=1001.25) == []


def test_replay_pcaps_produce_expected_topology_flows(cfg):
    from pathlib import Path

    from scapy.utils import rdpcap

    from netguard.respond.firewall import DryRunBackend, Firewall
    from netguard.runtime import NetGuard

    pcaps = Path(__file__).resolve().parents[1] / "pcaps"

    # 1) Normal pcap: Client -> Web/FTP/DNS routed flows
    ng = NetGuard(cfg, Firewall(DryRunBackend()), db=None, mode="replay", lab_mode=True, print_alerts=False)
    for p in rdpcap(str(pcaps / "normal.pcap"))[:40]:
        ng.handle_raw(p)
    normal_flows = ng.flush_flows()
    assert any(f["verdict"] == "normal" and f["hop"] == "routed" for f in normal_flows)

    # 2) SYN flood pcap: transitions from alert to blocked (to-router) and suppresses dry-run return traffic
    ng2 = NetGuard(cfg, Firewall(DryRunBackend()), db=None, mode="replay", lab_mode=True, print_alerts=False)
    all_syn_flows = []
    for i, p in enumerate(rdpcap(str(pcaps / "synflood.pcap"))):
        ng2.handle_raw(p)
        if i % 50 == 0:
            all_syn_flows.extend(ng2.flush_flows())
    all_syn_flows.extend(ng2.flush_flows())
    assert any(f["src"] == "198.51.100.50" and f["verdict"] == "blocked" and f["hop"] == "to-router" for f in all_syn_flows)

    # 3) Synthetic ARP spoof pcap (02:42:ac:10:00:14 without prior IPv4): resolves to Insider -> Client ("intra")
    ng3 = NetGuard(cfg, Firewall(DryRunBackend()), db=None, mode="replay", lab_mode=True, print_alerts=False)
    for p in rdpcap(str(pcaps / "arp_spoof.pcap")):
        ng3.handle_raw(p)
    arp_flows = ng3.flush_flows()
    assert any(
        f["proto"] == "ARP" and f["src"] == "172.16.0.20" and f["dst"] == "172.16.0.10" and f["hop"] == "intra"
        for f in arp_flows
    )
    assert not any(f["proto"] == "ARP" and f["src"] == "router" and f["verdict"] in ("alert", "blocked") for f in arp_flows)


def test_tick_includes_decaying_node_snapshot(cfg):
    from netguard.respond.firewall import DryRunBackend, Firewall
    from netguard.runtime import NetGuard

    ng = NetGuard(cfg, Firewall(DryRunBackend()), db=None, mode="live", lab_mode=True, print_alerts=False)
    ng.handle_packet(pkt(ts=1000.0, src_ip="172.16.0.10", dst_ip="172.16.0.66", proto="TCP", dport=80))
    ng.flush_flows(now=1000.25)
    t1 = ng.tick(now=1000.5)
    assert "nodes" in t1
    assert t1["nodes"]["172.16.0.10"]["tx"] == 1
    # After >1.25 s of silence, tick reports empty node snapshot so dashboard clears stale PPS
    t2 = ng.tick(now=1003.0)
    assert t2["nodes"] == {}


def test_ftp_bruteforce_reverse_alert_does_not_stick_on_server(cfg):
    ft = FlowTracker(cfg, lab_mode=True, alert_sticky_s=1.5)
    # FTP server sends "530 Login incorrect" to attacker; alert.src_ip is attacker (198.51.100.50)
    ftp_alert = _alert(
        rule_id="ftp_bruteforce",
        attack="Brute Force (FTP)",
        src_ip="198.51.100.50",
        dst_ip="172.16.0.67",
        ts=1000.0,
    )
    ft.record(
        pkt(ts=1000.0, src_ip="172.16.0.67", dst_ip="198.51.100.50", proto="TCP", sport=21, dport=40000),
        alerts=[ftp_alert],
    )
    ft.flush(now=1000.25)

    # Next legitimate reply from FTP server to Client must be "normal", NOT stuck as "alert"
    ft.record(
        pkt(ts=1000.5, src_ip="172.16.0.67", dst_ip="172.16.0.10", proto="TCP", sport=21, dport=50000),
        alerts=[],
    )
    # Meanwhile attacker's next packet to FTP server IS sticky "alert"
    ft.record(
        pkt(ts=1000.5, src_ip="198.51.100.50", dst_ip="172.16.0.67", proto="TCP", sport=40001, dport=21),
        alerts=[],
    )
    items = ft.flush(now=1000.75)
    by_src = {f["src"]: f for f in items}
    assert by_src["172.16.0.67"]["verdict"] == "normal"
    assert by_src["198.51.100.50"]["verdict"] == "alert"
    assert by_src["198.51.100.50"]["attack"] == "Brute Force (FTP)"


def test_local_mode_router_mac_not_poisoned_and_empty_router_ips(cfg):
    # Real router MAC forwards an external packet (8.8.8.8 -> host); must NOT poison mac_to_ip
    ft = FlowTracker(
        cfg,
        lab_mode=False,
        router_ips={"192.168.1.1"},
        router_macs={"aa:bb:cc:00:00:01"},
        local_subnets=["192.168.1.0/24"],
    )
    ft.record(
        pkt(ts=1000.0, src_ip="8.8.8.8", dst_ip="192.168.1.42", src_mac="aa:bb:cc:00:00:01", proto="UDP", sport=53),
        alerts=[],
    )
    ft.flush(now=1000.25)
    # Legitimate ARP from the router still maps to "router", not ext-other
    ft.record(
        pkt(
            ts=1000.3,
            proto="ARP",
            src_ip="192.168.1.1",
            dst_ip="192.168.1.42",
            src_mac="aa:bb:cc:00:00:01",
            arp_op=2,
            arp_psrc="192.168.1.1",
            arp_hwsrc="aa:bb:cc:00:00:01",
            arp_pdst="192.168.1.42",
        ),
        alerts=[],
    )
    items = ft.flush(now=1000.5)
    assert items[0]["src"] == "router"

    # Empty router_ips in local mode must NOT fall back to Docker lab gateways
    topo = build_topology(cfg, mode="live", ifaces=["wlan0"], lab_mode=False, router_ips=set())
    assert topo["router"]["gateways"] == []


def test_unknown_mac_arp_spoof_stays_attributed_during_cooldown(cfg):
    ft = FlowTracker(cfg, lab_mode=True)
    spoof_pkt_1 = pkt(
        ts=1000.0,
        proto="ARP",
        src_ip="172.16.0.1",
        dst_ip="172.16.0.10",
        src_mac="de:ad:be:ef:00:01",
        arp_op=2,
        arp_psrc="172.16.0.1",
        arp_hwsrc="de:ad:be:ef:00:01",
        arp_pdst="172.16.0.10",
    )
    ft.record(
        spoof_pkt_1,
        alerts=[_alert(rule_id="arp_spoof", attack="ARP spoofing", src_ip=None,
                       dst_ip="172.16.0.10", src_mac="de:ad:be:ef:00:01", ts=1000.0)],
    )
    ft.flush(now=1000.25)

    # Packet 2 during 1 s cooldown has alerts=[] — must still resolve to office-other, NEVER "router"
    spoof_pkt_2 = pkt(
        ts=1000.4,
        proto="ARP",
        src_ip="172.16.0.1",
        dst_ip="172.16.0.10",
        src_mac="de:ad:be:ef:00:01",
        arp_op=2,
        arp_psrc="172.16.0.1",
        arp_hwsrc="de:ad:be:ef:00:01",
        arp_pdst="172.16.0.10",
    )
    ft.record(spoof_pkt_2, alerts=[])
    items = ft.flush(now=1000.6)
    assert items[0]["src"] == "office-other"
    assert items[0]["hop"] == "intra"
    assert items[0]["verdict"] == "alert"


def test_dry_run_dst_blocked_does_not_suppress_arp_or_alerts_and_negative_ts_not_sticky(cfg):
    ft = FlowTracker(cfg, lab_mode=True, alert_sticky_s=1.5)
    # L2 ARP spoofing targeting a blocked IP must NOT be suppressed
    arp_pkt = pkt(
        ts=1000.0,
        proto="ARP",
        src_ip="172.16.0.1",
        dst_ip="172.16.0.10",
        src_mac="02:42:ac:10:00:14",
        arp_op=2,
        arp_psrc="172.16.0.1",
        arp_hwsrc="02:42:ac:10:00:14",
        arp_pdst="172.16.0.10",
    )
    ft.record(
        arp_pkt,
        alerts=[_alert(rule_id="arp_spoof", attack="ARP spoofing", src_ip="172.16.0.20", dst_ip="172.16.0.10")],
        is_blocked=False,
        dst_blocked=True,
    )
    items = ft.flush(now=1000.25)
    assert len(items) == 1 and items[0]["proto"] == "ARP"

    # Negative timestamp delta (earlier pcap replayed without reset) must NOT keep sticky alert alive
    ft.record(pkt(ts=2000.0, src_ip="198.51.100.50", dst_ip="172.16.0.66"), alerts=[_alert(ts=2000.0)])
    ft.flush(now=2000.25)
    ft.record(pkt(ts=1500.0, src_ip="198.51.100.50", dst_ip="172.16.0.66"), alerts=[])
    out = ft.flush(now=1500.25)
    assert out[0]["verdict"] == "normal"
