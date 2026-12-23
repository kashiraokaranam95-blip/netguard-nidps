"""Data access: every SQL statement NetGuard runs lives here.

Writes go through DbWriter (one background thread, batched every half second), so a slow
database can never slow down packet processing. Reads are used by the API.
"""

from __future__ import annotations

import ipaddress
import logging
import queue
import threading
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import cast, create_engine, delete, event, insert, select, text, update
from sqlalchemy.dialects.postgresql import INET
from sqlalchemy.engine import Engine
from sqlalchemy.pool import StaticPool

from ..config import Config
from ..models import Alert
from . import schema

log = logging.getLogger("netguard.db")


def make_engine(url: str) -> Engine:
    if url.startswith("sqlite"):
        kwargs: dict[str, Any] = {"connect_args": {"check_same_thread": False}}
        if url in ("sqlite://", "sqlite:///:memory:"):
            kwargs["poolclass"] = StaticPool
        engine = create_engine(url, **kwargs)

        @event.listens_for(engine, "connect")
        def _pragmas(conn, _record):  # WAL: readers never block the writer
            cur = conn.cursor()
            cur.execute("PRAGMA journal_mode=WAL")
            cur.execute("PRAGMA synchronous=NORMAL")
            cur.close()

        return engine
    return create_engine(url, pool_pre_ping=True, pool_size=5)


def ip_matches(query: str, *ips: str | None) -> bool:
    """Does any of `ips` equal `query`, or fall inside it when `query` is a subnet (a.b.c.0/24)?"""
    return _ip_matches(_parse_network(query), query, *ips)


def _parse_network(query: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network | None:
    try:
        return ipaddress.ip_network(query, strict=False)
    except ValueError:
        return None


def _ip_matches(net: ipaddress.IPv4Network | ipaddress.IPv6Network | None,
                query: str, *ips: str | None) -> bool:
    if net is None:
        return query in ips
    for ip in ips:
        try:
            if ip and ipaddress.ip_address(ip) in net:
                return True
        except ValueError:
            continue
    return False


def _alert_row(a: Alert) -> dict[str, Any]:
    return {
        "id": a.id,
        "time": datetime.fromtimestamp(a.ts, tz=UTC),
        "ts": a.ts,
        "rule_id": a.rule_id,
        "attack": a.attack,
        "layer": a.layer,
        "severity": a.severity.value,
        "src_ip": a.src_ip,
        "src_mac": a.src_mac,
        "dst_ip": a.dst_ip,
        "evidence": a.evidence,
        "block_key": a.block_key,
        "risk_score": a.risk_score,
        "action": a.action,
        "cisco_acl": a.cisco_acl,
    }


def _alert_ip(value: Any) -> str | None:
    return str(value).split("/")[0] if value is not None else None


def _alert_out(row) -> dict[str, Any]:
    d = dict(row._mapping)
    d["time"] = datetime.fromtimestamp(d["ts"]).isoformat(timespec="seconds")
    for k in ("src_ip", "dst_ip"):
        d[k] = _alert_ip(d[k])
    return d


class Database:
    def __init__(self, url: str) -> None:
        self.url = url
        self.engine = make_engine(url)
        self.is_postgres = self.engine.dialect.name == "postgresql"

    def create_all(self) -> None:
        schema.metadata.create_all(self.engine)

    def ping(self) -> bool:
        try:
            with self.engine.connect() as c:
                c.execute(text("SELECT 1"))
            return True
        except Exception:
            return False

    # ---- writes -------------------------------------------------------------------------
    def insert_alerts(self, items: list[Alert]) -> None:
        if items:
            with self.engine.begin() as c:
                c.execute(insert(schema.alerts), [_alert_row(a) for a in items])

    def insert_block(self, key: str, reason: str, alert_id: str | None, blocked_at: float,
                     expires_at: float) -> None:
        with self.engine.begin() as c:
            c.execute(insert(schema.blocks).values(block_key=key, reason=reason, alert_id=alert_id,
                                                   blocked_at=blocked_at, expires_at=expires_at))

    def mark_unblocked(self, key: str, at: float, by: str) -> None:
        with self.engine.begin() as c:
            c.execute(
                update(schema.blocks)
                .where(schema.blocks.c.block_key == key, schema.blocks.c.unblocked_at.is_(None))
                .values(unblocked_at=at, unblocked_by=by)
            )

    def close_open_blocks(self, at: float, by: str = "shutdown") -> None:
        with self.engine.begin() as c:
            c.execute(update(schema.blocks).where(schema.blocks.c.unblocked_at.is_(None))
                      .values(unblocked_at=at, unblocked_by=by))

    def insert_traffic(self, rows: list[dict[str, Any]]) -> None:
        if rows:
            with self.engine.begin() as c:
                c.execute(insert(schema.traffic_1s), rows)

    def save_rules(self, cfg: Config) -> None:
        rows = [
            {"rule_id": rid, "enabled": r.enabled, "severity": r.severity.value,
             "cooldown_s": r.cooldown_s, "params": r.params}
            for rid, r in cfg.rules.items()
        ]
        with self.engine.begin() as c:
            c.execute(delete(schema.rules))
            if rows:
                c.execute(insert(schema.rules), rows)

    # ---- reads --------------------------------------------------------------------------
    def query_alerts(self, *, since: float | None = None, until: float | None = None,
                     attack: str | None = None, ip: str | None = None, severity: str | None = None,
                     rule_id: str | None = None, limit: int = 200) -> list[dict[str, Any]]:
        t = schema.alerts
        limit = min(max(limit, 1), 5000)
        q = select(t).order_by(t.c.ts.desc(), t.c.id.desc()).limit(limit)
        if since is not None:
            q = q.where(t.c.ts >= since)
        if until is not None:
            q = q.where(t.c.ts <= until)
        if attack:
            q = q.where(t.c.attack.ilike(f"%{attack}%"))
        if severity:
            q = q.where(t.c.severity == severity.upper())
        if rule_id:
            q = q.where(t.c.rule_id == rule_id)
        if ip:
            if self.is_postgres and "/" in ip:  # subnet search, e.g. 198.51.100.0/24
                net = cast(ip, INET)
                q = q.where(t.c.src_ip.op("<<=")(net) | t.c.dst_ip.op("<<=")(net))
            elif self.is_postgres:
                addr = cast(ip, INET)
                q = q.where((t.c.src_ip == addr) | (t.c.dst_ip == addr))
            elif "/" not in ip:
                q = q.where((t.c.src_ip == ip) | (t.c.dst_ip == ip))
            else:  # SQLite has no IP type: filter the subnet in Python
                network = _parse_network(ip)
                q = q.limit(None)
                with self.engine.connect() as c:
                    matches = []
                    with c.execute(q) as rows:
                        for row in rows:
                            if _ip_matches(network, ip, _alert_ip(row.src_ip), _alert_ip(row.dst_ip)):
                                matches.append(_alert_out(row))
                                if len(matches) == limit:
                                    break
                    return matches
        with self.engine.connect() as c:
            return [_alert_out(r) for r in c.execute(q)]

    def alert_counts(self, since: float | None = None) -> dict[str, int]:
        from sqlalchemy import func

        t = schema.alerts
        q = select(t.c.attack, func.count()).group_by(t.c.attack)
        if since is not None:
            q = q.where(t.c.ts >= since)
        with self.engine.connect() as c:
            return {a: n for a, n in c.execute(q)}

    def traffic_since(self, since: float) -> list[dict[str, Any]]:
        t = schema.traffic_1s
        q = select(t).where(t.c.ts >= int(since)).order_by(t.c.ts)
        with self.engine.connect() as c:
            return [dict(r._mapping) for r in c.execute(q)]

    def block_history(self, limit: int = 200) -> list[dict[str, Any]]:
        t = schema.blocks
        q = select(t).order_by(t.c.blocked_at.desc(), t.c.id.desc()).limit(limit)
        with self.engine.connect() as c:
            return [dict(r._mapping) for r in c.execute(q)]

    def insert_dns_event(self, result: dict[str, Any]) -> None:
        resolver_names = ",".join(r["name"] for r in result["resolvers"]) or None
        ttls = [r.get("ttl") for r in result["resolvers"] if r.get("ttl") is not None]
        times = [r.get("response_time_ms") for r in result["resolvers"] if r.get("response_time_ms") is not None]
        row = {
            "id": result["id"],
            "ts": result["timestamp"],
            "domain": result["domain"],
            "resolver": resolver_names,
            "returned_records": result["received_records"],
            "ttl": max(ttls) if ttls else None,
            "response_time_ms": max(times) if times else None,
            "risk_score": result["risk_score"],
            "detection_status": result["status"],
            "detection_reason": "; ".join(result["reasons"]),
            "prevention_action": result["prevention_action"],
            "simulated": bool(result["simulated"]),
            "details": result,
        }
        with self.engine.begin() as c:
            c.execute(insert(schema.dns_events), [row])

    def query_dns_events(self, limit: int = 500) -> list[dict[str, Any]]:
        t = schema.dns_events
        q = select(t).order_by(t.c.ts.desc(), t.c.id.desc()).limit(min(max(limit, 1), 500))
        with self.engine.connect() as c:
            return [dict(r._mapping) for r in c.execute(q)]

    def clear_dns_events(self) -> None:
        with self.engine.begin() as c:
            c.execute(delete(schema.dns_events))


class DbWriter:
    """Single writer thread. Other threads call put_*(); nothing ever waits on the database."""

    def __init__(self, db: Database, flush_interval: float = 0.5) -> None:
        self.db = db
        self.flush_interval = flush_interval
        self.q: queue.Queue[tuple[str, Any]] = queue.Queue()
        self.errors = 0
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, name="db-writer", daemon=True)

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        self._thread.join(timeout=5)
        self._flush()

    def put_alert(self, a: Alert) -> None:
        self.q.put(("alert", a))

    def put_traffic(self, row: dict[str, Any]) -> None:
        self.q.put(("traffic", row))

    def put_block(self, key: str, reason: str, alert_id: str | None, blocked_at: float,
                  expires_at: float) -> None:
        self.q.put(("block", (key, reason, alert_id, blocked_at, expires_at)))

    def put_unblock(self, key: str, at: float, by: str) -> None:
        self.q.put(("unblock", (key, at, by)))

    def _run(self) -> None:
        while not self._stop.wait(self.flush_interval):
            self._flush()

    def _flush(self) -> None:
        alerts: list[Alert] = []
        traffic: list[dict[str, Any]] = []
        ops: list[tuple[str, Any]] = []
        while True:
            try:
                kind, item = self.q.get_nowait()
            except queue.Empty:
                break
            if kind == "alert":
                alerts.append(item)
            elif kind == "traffic":
                traffic.append(item)
            else:
                ops.append((kind, item))
        # Each kind is written separately, so a failure in one (e.g. a duplicate traffic second)
        # never loses the others. Blocks go after their alerts, in order.
        self._write(f"{len(alerts)} alerts", self.db.insert_alerts, alerts)
        self._write(f"{len(traffic)} traffic rows", self.db.insert_traffic, traffic)
        for kind, item in ops:
            if kind == "block":
                self._write(f"block of {item[0]}", self.db.insert_block, *item)
            else:
                self._write(f"unblock of {item[0]}", self.db.mark_unblocked, *item)

    def _write(self, what: str, fn, *args) -> None:
        try:
            fn(*args)
        except Exception:
            self.errors += 1
            log.exception("database write failed, lost: %s", what)
