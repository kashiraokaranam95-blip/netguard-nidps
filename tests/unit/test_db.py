import time

from netguard.db.repo import Database, DbWriter
from netguard.models import Alert, Severity
from netguard.traffic import TrafficStats


def _alert(
    ts: float = 100.0,
    rule_id: str = "R1",
    attack: str = "SYN Flood",
    layer: str = "L4",
    severity: Severity = Severity.HIGH,
    src_ip: str | None = "198.51.100.50",
    dst_ip: str | None = "172.16.0.66",
    evidence: str = "syn=120",
    block_key: str | None = "ip:198.51.100.50",
    alert_id: str | None = None,
) -> Alert:
    kw: dict = dict(
        ts=ts,
        rule_id=rule_id,
        attack=attack,
        layer=layer,
        severity=severity,
        src_ip=src_ip,
        dst_ip=dst_ip,
        evidence=evidence,
        block_key=block_key,
    )
    if alert_id is not None:
        kw["id"] = alert_id
    return Alert(**kw)


def _fresh_db() -> Database:
    db = Database("sqlite://")
    db.create_all()
    return db


def test_create_all_and_ping() -> None:
    db = _fresh_db()
    assert db.ping() is True


def test_insert_and_query_alerts_filters_and_order() -> None:
    db = _fresh_db()
    db.insert_alerts([
        _alert(ts=10.0, rule_id="R1", attack="SYN Flood", severity=Severity.CRITICAL, src_ip="198.51.100.50"),
        _alert(ts=20.0, rule_id="R2", attack="Port Scan", severity=Severity.MEDIUM, src_ip="198.51.100.77", alert_id="0001"),
        _alert(ts=20.0, rule_id="R3", attack="UDP Flood", severity=Severity.HIGH, src_ip="203.0.113.9", dst_ip="192.0.2.10", alert_id="0002"),
    ])

    all_rows = db.query_alerts()
    assert len(all_rows) == 3
    # Same timestamp tie-breaks by descending row id
    assert [(r["ts"], r["rule_id"]) for r in all_rows] == [
        (20.0, "R3"),
        (20.0, "R2"),
        (10.0, "R1"),
    ]

    assert len(db.query_alerts(since=15.0)) == 2
    assert len(db.query_alerts(until=15.0)) == 1
    assert [r["rule_id"] for r in db.query_alerts(attack="Port Scan")] == ["R2"]
    assert [r["rule_id"] for r in db.query_alerts(severity="CRITICAL")] == ["R1"]
    assert [r["rule_id"] for r in db.query_alerts(rule_id="R3")] == ["R3"]
    assert len(db.query_alerts(limit=1)) == 1

    # Exact IP match works across src_ip and dst_ip; CIDR works on SQLite fallback
    assert [r["rule_id"] for r in db.query_alerts(ip="192.0.2.10")] == ["R3"]
    assert [r["rule_id"] for r in db.query_alerts(ip="198.51.100.0/24")] == ["R2", "R1"]
    assert db.query_alerts(ip="10.99.99.99") == []


def test_alert_counts_overall_and_since() -> None:
    db = _fresh_db()
    db.insert_alerts([
        _alert(ts=10.0, attack="SYN Flood"),
        _alert(ts=20.0, attack="SYN Flood"),
        _alert(ts=30.0, attack="Port Scan"),
        _alert(ts=40.0, attack="ARP Spoof"),
    ])

    counts = db.alert_counts()
    assert counts == {"SYN Flood": 2, "Port Scan": 1, "ARP Spoof": 1}

    recent = db.alert_counts(since=25.0)
    assert recent == {"Port Scan": 1, "ARP Spoof": 1}


def test_block_lifecycle_mark_unblocked_and_close_open() -> None:
    db = _fresh_db()
    db.insert_block("ip:198.51.100.50", "SYN Flood", "R1", 100.0, 700.0)
    db.insert_block("mac:02:42:c6:33:64:32", "ARP Spoof", "R5", 105.0, 705.0)

    db.mark_unblocked("ip:198.51.100.50", 150.0, "manual")
    history = db.block_history()
    assert [h["block_key"] for h in history] == ["mac:02:42:c6:33:64:32", "ip:198.51.100.50"]
    assert history[0]["unblocked_at"] is None
    assert history[1]["unblocked_at"] == 150.0
    assert history[1]["unblocked_by"] == "manual"

    db.close_open_blocks(200.0, by="shutdown")
    after_close = db.block_history()
    assert after_close[0]["unblocked_at"] == 200.0
    assert after_close[0]["unblocked_by"] == "shutdown"
    # Already-unblocked row stays untouched
    assert after_close[1]["unblocked_at"] == 150.0
    assert after_close[1]["unblocked_by"] == "manual"


def test_insert_traffic_and_traffic_since() -> None:
    db = _fresh_db()
    stats = TrafficStats()
    stats.add("TCP", 60)
    row1 = stats.roll(10)
    stats.add("UDP", 120)
    stats.add("ICMP", 42)
    row2 = stats.roll(20)

    db.insert_traffic([row1, row2])
    rows = db.traffic_since(15.0)
    assert len(rows) == 1
    assert rows[0]["ts"] == 20
    assert rows[0]["packets"] == 2
    assert rows[0]["bytes"] == 162


def test_save_rules_is_idempotent(cfg) -> None:
    db = _fresh_db()
    db.save_rules(cfg)
    db.save_rules(cfg)
    assert db.ping() is True


def test_db_writer_batches_and_flushes() -> None:
    db = _fresh_db()
    stats = TrafficStats()
    stats.add("TCP", 100)
    t_row = stats.roll(50)

    writer = DbWriter(db, flush_interval=0.05)
    writer.start()
    writer.put_alert(_alert(ts=50.0, rule_id="R2"))
    writer.put_traffic(t_row)
    writer.put_block("ip:198.51.100.50", "Port Scan", "R2", 50.0, 650.0)
    writer.put_unblock("ip:198.51.100.50", 55.0, "auto")

    deadline = time.monotonic() + 2.0
    while time.monotonic() < deadline:
        if db.query_alerts() and db.traffic_since(40.0) and db.block_history():
            hist = db.block_history()
            if hist[0]["unblocked_at"] == 55.0:
                break
        time.sleep(0.02)
    writer.stop()

    assert writer.errors == 0
    assert len(db.query_alerts()) == 1
    assert len(db.traffic_since(40.0)) == 1
    assert db.block_history()[0]["unblocked_by"] == "auto"


def test_db_writer_counts_errors_without_dropping_other_types(monkeypatch) -> None:
    db = _fresh_db()
    stats = TrafficStats()
    stats.add("ARP", 42)
    t_row = stats.roll(60)

    def boom(_items):
        raise RuntimeError("simulated db error")

    monkeypatch.setattr(db, "insert_alerts", boom)

    writer = DbWriter(db, flush_interval=10.0)
    writer.put_alert(_alert(ts=60.0))
    writer.put_traffic(t_row)
    writer.put_block("ip:198.51.100.50", "SYN Flood", "R1", 60.0, 660.0)
    writer._flush()

    assert writer.errors == 1
    assert len(db.traffic_since(50.0)) == 1
    assert len(db.block_history()) == 1
