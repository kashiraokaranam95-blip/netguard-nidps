import time

import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from netguard.api.app import create_app
from netguard.db.repo import Database
from netguard.models import Alert, Severity
from netguard.respond.firewall import DryRunBackend, Firewall
from netguard.runtime import NetGuard


def _client(cfg, db: Database | None = None) -> tuple[NetGuard, TestClient]:
    ng = NetGuard(cfg, Firewall(DryRunBackend()), db=db, print_alerts=False)
    return ng, TestClient(create_app(ng))


def test_host_and_action_middleware_rules(cfg) -> None:
    _, client = _client(cfg)
    with client:
        assert client.get("/api/health", headers={"Host": "[::1]:8000"}).status_code == 200
        assert client.get("/api/health", headers={"Host": "evil.example:8000"}).status_code == 403

        r = client.post("/api/reset")
        assert r.status_code == 403
        assert "x-netguard" in r.json()["detail"]

        r2 = client.post("/api/reset", headers={"X-NetGuard": "1", "Origin": "https://evil.example"})
        assert r2.status_code == 403
        assert "cross-site" in r2.json()["detail"]


def test_ws_rejects_disallowed_host_and_origin(cfg) -> None:
    _, client = _client(cfg)
    with client:
        with pytest.raises(WebSocketDisconnect) as bad_origin:
            with client.websocket_connect(
                "/ws",
                headers={"host": "127.0.0.1:8000", "origin": "http://evil.example"},
            ):
                pass
        assert bad_origin.value.code == 1008

        with pytest.raises(WebSocketDisconnect) as bad_host:
            with client.websocket_connect("/ws", headers={"host": "evil.example:8000"}):
                pass
        assert bad_host.value.code == 1008


def test_launch_validation_errors(cfg) -> None:
    _, client = _client(cfg)
    with client:
        headers = {"X-NetGuard": "1", "Content-Type": "application/json"}
        bad_json = client.post("/api/launch", content=b"{not-json", headers=headers)
        assert bad_json.status_code == 400
        assert "Invalid JSON" in bad_json.json()["detail"]

        missing_type = client.post("/api/launch", json={"src_ip": "198.51.100.50"}, headers={"X-NetGuard": "1"})
        assert missing_type.status_code == 400
        assert "type" in missing_type.json()["detail"]

        unknown = client.post("/api/launch", json={"type": "does_not_exist"}, headers={"X-NetGuard": "1"})
        assert unknown.status_code == 400


def test_in_memory_alerts_filtering_and_reset(cfg) -> None:
    ng, client = _client(cfg, db=None)
    ng.recent_alerts.appendleft(Alert(
        ts=100.0, rule_id="R1", attack="SYN Flood", layer="L4", severity=Severity.CRITICAL,
        src_ip="198.51.100.50", dst_ip="172.16.0.66", evidence="syn", block_key="ip:198.51.100.50",
    ).to_dict())
    ng.recent_alerts.appendleft(Alert(
        ts=200.0, rule_id="R2", attack="Port Scan", layer="L4", severity=Severity.HIGH,
        src_ip="198.51.100.77", dst_ip="172.16.0.67", evidence="scan", block_key="ip:198.51.100.77",
    ).to_dict())
    ng.recent_alerts.appendleft(Alert(
        ts=300.0, rule_id="R3", attack="DNS Tunnel", layer="L7", severity=Severity.MEDIUM,
        src_ip="172.16.0.10", dst_ip="172.16.0.68", evidence="dns", block_key="ip:172.16.0.10",
    ).to_dict())

    ng.firewall.block("ip:198.51.100.50", "scan", now=100.0, ttl=600.0)
    ng.risk.add("ip:198.51.100.50", 70, now=time.time(), attack="SYN Flood")

    with client:
        assert len(client.get("/api/alerts?since=150&until=250").json()) == 1
        assert [a["rule_id"] for a in client.get("/api/alerts?attack=tunnel").json()] == ["R3"]
        assert [a["rule_id"] for a in client.get("/api/alerts?ip=172.16.0.67").json()] == ["R2"]
        assert [a["rule_id"] for a in client.get("/api/alerts?severity=critical").json()] == ["R1"]
        assert [a["rule_id"] for a in client.get("/api/alerts?rule_id=R2").json()] == ["R2"]
        assert len(client.get("/api/alerts?limit=2").json()) == 2

        reset = client.post("/api/reset", headers={"X-NetGuard": "1"})
        assert reset.status_code == 200
        assert reset.json() == {"ok": True}
        assert ng.firewall.list() == []
        assert client.get("/api/scores").json() == []


def test_rules_traffic_scores_and_block_history_endpoints(cfg) -> None:
    ng_mem, client_mem = _client(cfg, db=None)
    ng_mem.traffic.roll(10)
    ng_mem.traffic.roll(20)
    ng_mem.traffic.roll(30)
    ng_mem.risk.add("ip:198.51.100.50", 40, now=time.time(), attack="Port Scan")
    ng_mem.risk.add("ip:198.51.100.77", 70, now=time.time(), attack="SYN Flood")

    with client_mem:
        assert client_mem.get("/api/blocks/history").json() == []
        rules = client_mem.get("/api/rules").json()
        assert len(rules) >= 9
        assert {"rule_id", "attack", "layer", "priority", "severity"}.issubset(rules[0].keys())
        assert [r["ts"] for r in client_mem.get("/api/traffic?seconds=2").json()] == [20, 30]
        top_scores = client_mem.get("/api/scores?n=1").json()
        assert len(top_scores) == 1
        assert top_scores[0]["key"] == "ip:198.51.100.77"

    db = Database("sqlite://")
    db.create_all()
    db.insert_block("ip:198.51.100.50", "SYN Flood", "R1", 100.0, 700.0)
    _, client_db = _client(cfg, db=db)
    with client_db:
        hist = client_db.get("/api/blocks/history?limit=10").json()
        assert len(hist) == 1
        assert hist[0]["block_key"] == "ip:198.51.100.50"


def test_alerts_export_csv_json_and_formula_injection_defense(cfg) -> None:
    ng, client = _client(cfg, db=None)
    ng.recent_alerts.appendleft(Alert(
        ts=100.0, rule_id="R8", attack="+Web Attack", layer="L7", severity=Severity.HIGH,
        src_ip="198.51.100.50", dst_ip="172.16.0.66",
        evidence='=HYPERLINK("http://evil.example")', block_key="ip:198.51.100.50",
    ).to_dict())
    ng.recent_alerts.appendleft(Alert(
        ts=200.0, rule_id="R2", attack="Port Scan", layer="L4", severity=Severity.MEDIUM,
        src_ip="198.51.100.77", dst_ip="172.16.0.67", evidence="ports=20", block_key="ip:198.51.100.77",
    ).to_dict())

    with client:
        csv_resp = client.get("/api/alerts/export")
        assert csv_resp.status_code == 200
        assert 'filename="netguard-alerts.csv"' in csv_resp.headers["content-disposition"]
        assert "'+Web Attack" in csv_resp.text
        assert "'=HYPERLINK" in csv_resp.text

        json_resp = client.get("/api/alerts/export?format=json&severity=HIGH")
        assert json_resp.status_code == 200
        assert 'filename="netguard-alerts.json"' in json_resp.headers["content-disposition"]
        exported = json_resp.json()
        assert len(exported) == 1
        assert exported[0]["rule_id"] == "R8"

        assert client.get("/api/alerts/export?format=xml").status_code == 400
