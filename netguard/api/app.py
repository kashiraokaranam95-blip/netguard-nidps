"""Backend API (FastAPI). REST for history and actions, WebSocket for live updates.
Interactive documentation is generated automatically at http://127.0.0.1:8000/docs

Safety: NetGuard runs as root and the API can unblock attackers, so only the dashboard itself
may use it. Listening on 127.0.0.1 is not enough on its own, because any web page open in the
browser can send requests to 127.0.0.1. So:
  - Host check: requests must be addressed to localhost/127.0.0.1 (stops DNS rebinding).
  - Actions (POST) need the header `X-NetGuard: 1`. Browsers never let another site add a
    custom header without permission (CORS), which this API never grants.
  - WebSocket: the Origin header must be this server, so another site can't read alerts.
"""

from __future__ import annotations

import asyncio
import contextlib
import csv
import io
import json
import math
import time
from pathlib import Path
from typing import TYPE_CHECKING, Any

from fastapi import FastAPI, HTTPException, Query, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import JSONResponse, PlainTextResponse, Response
from fastapi.staticfiles import StaticFiles

from ..db.repo import ip_matches
from ..dns_shield import DNSShield
from ..dns_shield import valid_domain as valid_dns_domain
from ..launcher import build_catalog, live_launch
from ..models import Alert, Severity, event, split_key

if TYPE_CHECKING:
    from ..runtime import NetGuard

DASHBOARD_DIR = Path(__file__).resolve().parents[2] / "dashboard"
ACTION_HEADER = "x-netguard"
LOCAL_HOSTS = {"127.0.0.1", "localhost", "[::1]", "testserver"}  # testserver: FastAPI's TestClient


def _hostname(host_header: str) -> str:
    """'127.0.0.1:8000' -> '127.0.0.1', '[::1]:8000' -> '[::1]'."""
    if host_header.startswith("["):
        return host_header.split("]")[0] + "]"
    return host_header.rsplit(":", 1)[0] if ":" in host_header else host_header


def _same_origin(origin: str | None, host_header: str) -> bool:
    if not origin:  # not a browser (curl, scripts)
        return True
    scheme, sep, rest = origin.partition("://")
    if not sep or scheme.lower() not in ("http", "https"):
        return False
    return rest.rstrip("/").lower() == host_header.lower()


_EXPORT_COLS = (
    "ts", "rule_id", "attack", "layer", "severity",
    "src_ip", "src_mac", "dst_ip", "risk_score", "action",
    "block_key", "cisco_acl", "evidence",
)
_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def _csv_safe(value: Any) -> str:
    """Neutralize OWASP CSV formula injection on attacker-controlled strings."""
    if value is None:
        return ""
    if isinstance(value, str) and value.startswith(_FORMULA_PREFIXES):
        return "'" + value
    return str(value)


def _query_alerts(
    ng: NetGuard,
    *,
    since: float | None,
    until: float | None,
    attack: str | None,
    ip: str | None,
    severity: str | None,
    rule_id: str | None,
    limit: int,
) -> list[dict[str, Any]]:
    if ng.db is not None:
        return ng.db.query_alerts(
            since=since, until=until, attack=attack, ip=ip,
            severity=severity, rule_id=rule_id, limit=limit,
        )
    rows = list(ng.recent_alerts)
    if since is not None:
        rows = [r for r in rows if r["ts"] >= since]
    if until is not None:
        rows = [r for r in rows if r["ts"] <= until]
    if attack:
        rows = [r for r in rows if attack.lower() in r["attack"].lower()]
    if ip:
        rows = [r for r in rows if ip_matches(ip, r["src_ip"], r["dst_ip"])]
    if severity:
        rows = [r for r in rows if r["severity"] == severity.upper()]
    if rule_id:
        rows = [r for r in rows if r["rule_id"] == rule_id]
    return rows[:limit]


def create_app(ng: NetGuard) -> FastAPI:
    dns_shield = DNSShield(ng.db)

    @contextlib.asynccontextmanager
    async def lifespan(app: FastAPI):
        ng.hub.attach(asyncio.get_running_loop())
        task = asyncio.create_task(ng.hub.run())
        try:
            yield
        finally:
            ng.hub.detach()
            task.cancel()

    app = FastAPI(title="NetGuard API", version="1.0.0", lifespan=lifespan,
                  description="Real-time Network Intrusion Detection & Prevention System (CS2006, Group 7)")
    allowed_hosts = LOCAL_HOSTS | {ng.cfg.api_host}

    @app.middleware("http")
    async def local_only(request: Request, call_next):
        host = request.headers.get("host", "")
        if _hostname(host) not in allowed_hosts:
            return JSONResponse({"detail": f"host {host!r} not allowed"}, status_code=403)
        if request.method not in ("GET", "HEAD", "OPTIONS"):
            if request.headers.get(ACTION_HEADER) != "1":
                return JSONResponse({"detail": f"missing header {ACTION_HEADER}: 1"}, status_code=403)
            if not _same_origin(request.headers.get("origin"), host):
                return JSONResponse({"detail": "cross-site request refused"}, status_code=403)
        return await call_next(request)

    @app.get("/api/health")
    def health():
        return {
            "ok": True,
            "mode": ng.mode,
            "database": ng.db.ping() if ng.db else None,
            "firewall": ng.firewall.mode,
            "blocked": len(ng.firewall.blocks),
            "ws_clients": len(ng.hub.clients),
        }

    @app.get("/api/stats")
    def stats():
        return ng.stats()

    @app.get("/api/topology")
    def topology():
        return ng.topology()

    @app.get("/api/catalog")
    def catalog():
        return build_catalog(ng.cfg)

    @app.post("/api/launch")
    async def launch(request: Request):
        try:
            body = await request.json()
        except Exception:
            raise HTTPException(400, "Invalid JSON payload") from None
        if not isinstance(body, dict) or not body.get("type"):
            raise HTTPException(400, "Missing 'type' field")
        try:
            return live_launch(ng, str(body["type"]), body)
        except ValueError as e:
            raise HTTPException(400, str(e)) from e

    @app.get("/api/alerts")
    def alerts(
        since: float | None = Query(None, description="epoch seconds"),
        until: float | None = None,
        attack: str | None = Query(None, description="substring, e.g. 'scan'"),
        ip: str | None = Query(None, description="IP, or a subnet like 198.51.100.0/24 (PostgreSQL)"),
        severity: str | None = None,
        rule_id: str | None = None,
        limit: int = Query(200, ge=1, le=5000),
    ):
        return _query_alerts(
            ng, since=since, until=until, attack=attack, ip=ip,
            severity=severity, rule_id=rule_id, limit=limit,
        )

    @app.get("/api/alerts/export")
    def alerts_export(
        format: str = Query("csv", description="csv or json"),
        since: float | None = Query(None, description="epoch seconds"),
        until: float | None = None,
        attack: str | None = Query(None, description="substring, e.g. 'scan'"),
        ip: str | None = Query(None, description="IP, or a subnet like 198.51.100.0/24 (PostgreSQL)"),
        severity: str | None = None,
        rule_id: str | None = None,
        limit: int = Query(1000, ge=1, le=5000),
    ):
        fmt = format.lower()
        if fmt not in ("csv", "json"):
            raise HTTPException(400, "format must be 'csv' or 'json'")
        rows = _query_alerts(
            ng, since=since, until=until, attack=attack, ip=ip,
            severity=severity, rule_id=rule_id, limit=limit,
        )
        if fmt == "json":
            return Response(
                content=json.dumps(rows, indent=2, default=str),
                media_type="application/json",
                headers={"Content-Disposition": 'attachment; filename="netguard-alerts.json"'},
            )
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(_EXPORT_COLS)
        for row in rows:
            writer.writerow([_csv_safe(row.get(col)) for col in _EXPORT_COLS])
        return PlainTextResponse(
            buf.getvalue(),
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="netguard-alerts.csv"'},
        )

    @app.get("/api/alerts/summary")
    def alert_summary(since: float | None = None):
        if ng.db is not None:
            return ng.db.alert_counts(since)
        counts: dict[str, int] = {}
        for r in ng.recent_alerts:
            if since is None or r["ts"] >= since:
                counts[r["attack"]] = counts.get(r["attack"], 0) + 1
        return counts

    @app.get("/api/blocks")
    def blocks():
        acl = ng.responder.acl
        out = []
        for rec in ng.firewall.list():
            d = rec.to_dict()
            d["cisco_acl"] = (acl.deny_line(d["value"])
                              if d["kind"] == "ip" and acl.is_external(d["value"]) else None)
            out.append(d)
        return out

    @app.post("/api/blocks")
    async def create_block(request: Request):
        try:
            body = await request.json()
        except Exception:
            raise HTTPException(400, "Invalid JSON payload") from None
        if not isinstance(body, dict) or not isinstance(body.get("key"), str):
            raise HTTPException(400, "Missing 'key' field")
        raw_ttl = body.get("ttl_seconds")
        ttl: float | None = None
        if raw_ttl is not None:
            if isinstance(raw_ttl, bool) or not isinstance(raw_ttl, int | float) or not math.isfinite(raw_ttl):
                raise HTTPException(400, "Invalid 'ttl_seconds' value")
            ttl = float(raw_ttl)
        reason = str(body.get("reason") or "Manual block")
        try:
            rec = ng.block(body["key"].strip(), reason=reason, ttl_seconds=ttl, by="dashboard")
        except PermissionError as e:
            raise HTTPException(403, str(e)) from e
        except ValueError as e:
            raise HTTPException(400, str(e)) from e
        if rec is None:
            raise HTTPException(409, f"{body['key'].strip()} is already blocked")
        d = rec.to_dict()
        acl = ng.responder.acl
        d["cisco_acl"] = acl.deny_line(d["value"]) if d["kind"] == "ip" and acl.is_external(d["value"]) else None
        return d

    @app.get("/api/blocks/history")
    def block_history(limit: int = Query(200, ge=1, le=5000)):
        return ng.db.block_history(limit) if ng.db else []

    @app.post("/api/blocks/{key}/unblock")
    def unblock(key: str):
        try:
            kind, value = split_key(key)
        except ValueError as e:
            raise HTTPException(400, str(e)) from e
        norm_key = f"{kind}:{value.lower()}" if kind == "mac" else key
        if not ng.unblock(norm_key, by="dashboard"):
            raise HTTPException(404, f"{norm_key} is not blocked")
        return {"ok": True, "key": norm_key}

    @app.get("/api/scores")
    def scores(n: int = Query(10, ge=1, le=100)):
        return ng.risk.top(time.time(), n)

    @app.get("/api/acl", response_class=PlainTextResponse)
    def acl(download: bool = Query(False, description="download as netguard-acl.txt")):
        text = ng.acl_text()
        if download:
            return PlainTextResponse(
                text,
                headers={"Content-Disposition": 'attachment; filename="netguard-acl.txt"'},
            )
        return text

    @app.get("/api/traffic")
    def traffic(seconds: int = Query(120, ge=1, le=3600)):
        return list(ng.traffic.history)[-seconds:]

    @app.get("/api/rules")
    def rules():
        return [
            {"rule_id": r.rule_id, "attack": r.attack, "layer": r.layer, "priority": r.priority,
             "severity": r.severity.value, "cooldown_s": r.cfg.cooldown_s, "params": r.cfg.params}
            for r in ng.engine.rules
        ]

    @app.post("/api/dns/check")
    async def dns_check(request: Request):
        try:
            body = await request.json()
        except Exception:
            raise HTTPException(400, "Invalid JSON payload") from None
        domain = str(body.get("domain") or "").strip()
        resolver = str(body.get("resolver") or "all").strip().lower()
        timeout = body.get("timeout", 3.0)
        if isinstance(timeout, bool) or not isinstance(timeout, int | float):
            raise HTTPException(400, "timeout must be a number")
        timeout = min(max(float(timeout), 1.0), 10.0)
        try:
            result = dns_shield.resolve(domain, resolver, timeout)
        except (ValueError, RuntimeError) as exc:
            raise HTTPException(400, str(exc)) from exc
        payload = result.to_dict()
        ng.hub.publish(event("dns", {"kind": "check", "result": payload}))
        if result.status in ("suspicious", "critical"):
            severity = Severity.CRITICAL if result.risk_score >= 85 else Severity.HIGH
            alert = Alert(
                ts=result.ts,
                rule_id="dns_spoof",
                attack="DNS Spoofing",
                layer="L7/DNS",
                severity=severity,
                src_ip=None,
                dst_ip=None,
                evidence=f"{result.domain}: {'; '.join(result.reasons)}",
                block_key=None,
                risk_score=result.risk_score,
                action=result.prevention_action,
            )
            ng.recent_alerts.append(alert.to_dict())
            ng.alert_count += 1
            ng.hub.publish(event("alert", alert.to_dict()))
            if ng.db is not None:
                ng.db.insert_alerts([alert])
        return payload

    @app.post("/api/dns/simulate")
    async def dns_simulate(request: Request):
        try:
            body = await request.json()
        except Exception:
            raise HTTPException(400, "Invalid JSON payload") from None
        domain = str(body.get("domain") or "example.com").strip()
        kind = str(body.get("kind") or "conflict").strip().lower()
        if not valid_dns_domain(domain):
            raise HTTPException(400, "Enter a valid domain name")
        try:
            result = dns_shield.simulate(domain, kind)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
        payload = result.to_dict()
        ng.hub.publish(event("dns", {"kind": "simulate", "result": payload}))
        alert = Alert(
            ts=result.ts,
            rule_id="dns_spoof_sim",
            attack="DNS Spoofing (Simulated)",
            layer="L7/DNS",
            severity=Severity.CRITICAL,
            src_ip=None,
            dst_ip=None,
            evidence=f"SIMULATED: {result.domain}: {'; '.join(result.reasons)}",
            block_key=None,
            risk_score=result.risk_score,
            action=result.prevention_action,
        )
        ng.recent_alerts.append(alert.to_dict())
        ng.alert_count += 1
        ng.hub.publish(event("alert", alert.to_dict()))
        if ng.db is not None:
            ng.db.insert_alerts([alert])
        return payload

    @app.get("/api/dns/summary")
    def dns_summary():
        return dns_shield.summary()

    @app.get("/api/dns/history")
    def dns_history(limit: int = Query(100, ge=1, le=500)):
        if ng.db is not None:
            return ng.db.query_dns_events(limit)
        return [item.to_dict() for item in dns_shield.history[:limit]]

    @app.post("/api/dns/history/clear")
    def dns_history_clear():
        dns_shield.history.clear()
        if ng.db is not None:
            ng.db.clear_dns_events()
        ng.hub.publish(event("dns", {"kind": "cleared"}))
        return {"ok": True}

    @app.post("/api/dns/settings")
    async def dns_settings(request: Request):
        try:
            body = await request.json()
        except Exception:
            raise HTTPException(400, "Invalid JSON payload") from None
        if "enabled" in body:
            dns_shield.enabled = bool(body["enabled"])
        resolver = str(body.get("trusted_resolver") or dns_shield.trusted_resolver).lower()
        if resolver not in ("google", "cloudflare", "system"):
            raise HTTPException(400, "trusted_resolver must be google, cloudflare, or system")
        dns_shield.trusted_resolver = resolver
        return {"enabled": dns_shield.enabled, "trusted_resolver": dns_shield.trusted_resolver}

    @app.post("/api/reset")
    def reset():
        """Clear blocks, scores and rule counters. Used between test-matrix runs."""
        ng.reset()
        return {"ok": True}

    @app.websocket("/ws")
    async def ws(socket: WebSocket):
        host = socket.headers.get("host", "")
        if _hostname(host) not in allowed_hosts or not _same_origin(socket.headers.get("origin"), host):
            await socket.close(code=1008)  # policy violation: another site tried to listen in
            return
        await socket.accept()
        ng.hub.clients.add(socket)
        await socket.send_json(event("hello", {"stats": ng.stats(), "recent": list(ng.recent_alerts)[:50]}))
        try:
            while True:
                await socket.receive_text()  # dashboard does not send anything; keeps socket open
        except WebSocketDisconnect:
            pass
        finally:
            ng.hub.clients.discard(socket)

    if DASHBOARD_DIR.exists():
        app.mount("/", StaticFiles(directory=DASHBOARD_DIR, html=True), name="dashboard")
    return app
