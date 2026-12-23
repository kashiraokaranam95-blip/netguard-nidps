"""NetGuard attack lab: the cloud version of NetGuard, on Vercel with a Neon PostgreSQL database.

A Vercel function cannot capture packets, so this app has no recorded data and no sensor.
Instead you launch an attack from the page (or with curl); sim.py builds its packets and runs
them through the real NetGuard rules, risk score and responder; the results are stored in Neon.

  POST /api/attack   launch one attack, get the analysis back
  GET  /api/state    everything the page shows, polled every 2 s
  GET  /api/catalog  attack types and the rule limits from config.yaml
  GET  /api/run/{id} one launch again, with its timeline (the page replays launches made by curl)
  GET  /api/analysis what the stored data says: per attack type, port, target, attacker
  POST /api/unblock  remove one block (admin token)   POST /api/reset  empty the lab (admin token)

A function keeps nothing in memory between requests, so risk scores and blocks live in the
database (schema.sql) and are loaded before each launch.
"""

from __future__ import annotations

import hmac
import json
import os
import random
import time
import uuid
from pathlib import Path
from typing import Annotated

import sim
from fastapi import Body, Depends, FastAPI, Header, HTTPException, Response
from sqlalchemy import create_engine, text

from netguard.config import load_config
from netguard.models import split_key
from netguard.respond.acl import AclGenerator

HERE = Path(__file__).resolve().parent
CFG = load_config(HERE / "config.yaml" if (HERE / "config.yaml").exists() else None)
CATALOG = sim.catalog(CFG)
ACL = AclGenerator(CFG.acl_name, CFG.acl_router, CFG.acl_interface, CFG.acl_internal)
MAX_RUNS_PER_MINUTE = 40
KEEP_SECONDS = 24 * 3600

_engine = None


def engine():
    global _engine
    if _engine is None:
        url = os.environ.get("DATABASE_URL")
        if not url:
            raise HTTPException(503, "DATABASE_URL is not set")
        for old in ("postgresql://", "postgres://"):
            if url.startswith(old):
                url = "postgresql+psycopg://" + url[len(old):]
        # Neon's pooled endpoint (PgBouncer) cannot keep prepared statements: prepare_threshold=None.
        _engine = create_engine(url, pool_size=1, max_overflow=2, pool_pre_ping=True, pool_recycle=240,
                                connect_args={"prepare_threshold": None, "connect_timeout": 10})
    return _engine


def rows(conn, sql: str, **p) -> list[dict]:
    return [dict(r._mapping) for r in conn.execute(text(sql), p)]


app = FastAPI(title="NetGuard attack lab", docs_url=None, redoc_url=None, openapi_url=None)


def require_admin(
    x_netguard_admin_token: Annotated[str | None, Header()] = None,
) -> None:
    """Guard destructive lab actions; simulated launches and reads stay public.

    The token comes only from the deployment environment. When it is unset, reset and
    unblock fail closed instead of letting any visitor alter the shared demo data.
    """
    expected = os.environ.get("NETGUARD_LAB_ADMIN_TOKEN")
    if not expected:
        raise HTTPException(503, "Lab admin actions are disabled: NETGUARD_LAB_ADMIN_TOKEN is not set.")
    if not x_netguard_admin_token or not hmac.compare_digest(x_netguard_admin_token, expected):
        raise HTTPException(403, "A valid lab admin token is required for this action.")


def _expire(conn, now: float) -> None:
    """Auto-unblock: there is no ticker thread on Vercel, so expired blocks are closed whenever
    anyone looks. Like NetGuard, unblocking also clears that attacker's risk score."""
    gone = rows(conn, """UPDATE lab.blocks SET unblocked_at = expires_at, unblocked_by = 'timer'
                         WHERE unblocked_at IS NULL AND expires_at <= :now RETURNING block_key""", now=now)
    if gone:
        conn.execute(text("DELETE FROM lab.scores WHERE key = ANY(:keys)"), {"keys": [g["block_key"] for g in gone]})


def _decayed(value: float, updated: float, now: float) -> int:
    return round(max(0.0, value - CFG.decay_per_minute / 60.0 * max(0.0, now - updated)))


@app.get("/api/health")
def health(resp: Response):
    resp.headers["Cache-Control"] = "no-store"
    with engine().connect() as c:
        c.execute(text("select 1"))
    return {"ok": True, "mode": "attack-lab", "database": True}


@app.get("/api/catalog")
def catalog(resp: Response):
    resp.headers["Cache-Control"] = "public, s-maxage=300"
    return {"attacks": CATALOG, "hosts": sim.HOSTS,
            "thresholds": {"alert": CFG.alert_threshold, "block": CFG.block_threshold,
                           "decay_per_minute": CFG.decay_per_minute, "block_ttl_seconds": CFG.block_ttl_seconds},
            "points": {"LOW": 10, "MEDIUM": 25, "HIGH": 40, "CRITICAL": 70},
            "whitelist": CFG.whitelist}


@app.get("/api/state")
def state(resp: Response):
    resp.headers["Cache-Control"] = "no-store"
    now = time.time()
    with engine().begin() as c:
        _expire(c, now)
        alerts = rows(c, """SELECT id, ts, attack, layer, severity, src_ip, src_mac, dst_ip, dst_port, proto,
                            evidence, risk_score, action, cisco_acl FROM lab.alerts ORDER BY ts DESC LIMIT 60""")
        blocks = rows(c, """SELECT id, block_key, reason, blocked_at, expires_at, unblocked_at, unblocked_by,
                            rule_text, cisco_acl FROM lab.blocks ORDER BY blocked_at DESC LIMIT 30""")
        scores = rows(c, "SELECT key, value, updated, last_attack, alerts FROM lab.scores")
        traffic = rows(c, """SELECT ts, proto, packets FROM lab.traffic WHERE ts > :s ORDER BY ts""", s=int(now) - 300)
        runs = rows(c, """SELECT id, ts, kind, src_ip, dst_ip, dst_port, packets, analysed, dropped, alerts,
                          outcome, verdict, detect_s, block_s FROM lab.runs ORDER BY ts DESC LIMIT 25""")
        totals = rows(c, """SELECT (SELECT count(*) FROM lab.runs) AS runs,
                            (SELECT COALESCE(sum(packets), 0) FROM lab.runs) AS packets,
                            (SELECT COALESCE(sum(dropped), 0) FROM lab.runs) AS dropped,
                            (SELECT count(*) FROM lab.alerts) AS alerts""")[0]
    for b in blocks:
        b["active"] = b["unblocked_at"] is None
        b["remaining_s"] = max(0, round(b["expires_at"] - now)) if b["active"] else 0
    active = [b for b in blocks if b["active"]]
    blocked_keys = {b["block_key"] for b in active}
    risk = sorted(({"key": s["key"], "score": _decayed(s["value"], s["updated"], now),
                    "last_attack": s["last_attack"], "alerts": s["alerts"], "blocked": s["key"] in blocked_keys}
                   for s in scores), key=lambda r: -r["score"])
    risk = [r for r in risk if r["score"] > 0][:10]
    acl_entries = [(split_key(b["block_key"])[1], b["reason"]) for b in active if b["block_key"].startswith("ip:")]
    return {"server_time": now, "totals": {**totals, "active_blocks": len(active)},
            "alerts": alerts, "blocks": blocks, "scores": risk, "traffic": traffic, "runs": runs,
            "acl": ACL.full_config(acl_entries, now)}


@app.post("/api/attack")
def attack(resp: Response, body: Annotated[dict | None, Body()] = None):
    body = body or {}
    resp.headers["Cache-Control"] = "no-store"
    kind = str(body.get("type") or "")
    if kind not in sim.GENERATORS:
        raise HTTPException(400, f"type must be one of: {', '.join(sim.GENERATORS)}")
    began = time.perf_counter()
    now = time.time()
    with engine().begin() as c:
        if rows(c, "SELECT count(*) AS n FROM lab.runs WHERE ts > :s", s=now - 60)[0]["n"] >= MAX_RUNS_PER_MINUTE:
            raise HTTPException(429, "Too many launches in the last minute. Wait a few seconds.")
        _expire(c, now)
        scores = {s["key"]: (s["value"], s["updated"], s["last_attack"], s["alerts"])
                  for s in rows(c, "SELECT key, value, updated, last_attack, alerts FROM lab.scores")}
        active = rows(c, """SELECT block_key, reason, blocked_at, expires_at, alert_id FROM lab.blocks
                            WHERE unblocked_at IS NULL""")
        try:
            res = sim.run(CFG, kind, body, scores, active, now=now)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from None
        run_id = uuid.uuid4().hex

        if res.alerts:
            c.execute(text("""INSERT INTO lab.alerts (id, run_id, ts, rule_id, attack, layer, severity, src_ip, src_mac,
                              dst_ip, dst_port, proto, evidence, block_key, risk_score, action, cisco_acl)
                              VALUES (:id, :run_id, :ts, :rule_id, :attack, :layer, :severity, :src_ip, :src_mac,
                              :dst_ip, :dst_port, :proto, :evidence, :block_key, :risk_score, :action, :cisco_acl)"""),
                      [{"id": a.id, "run_id": run_id, "ts": a.ts, "rule_id": a.rule_id, "attack": a.attack,
                        "layer": a.layer, "severity": a.severity.value, "src_ip": a.src_ip, "src_mac": a.src_mac,
                        "dst_ip": a.dst_ip, "dst_port": (res.port or p.dport) if p.proto in ("TCP", "UDP") else None,
                        "proto": p.proto, "evidence": a.evidence, "block_key": a.block_key,
                        "risk_score": a.risk_score, "action": a.action, "cisco_acl": a.cisco_acl}
                       for a, p in res.alerts])
        if res.blocks:
            c.execute(text("""INSERT INTO lab.blocks (block_key, reason, alert_id, blocked_at, expires_at, rule_text, cisco_acl)
                              VALUES (:k, :reason, :alert_id, :at, :exp, :rule, :acl)"""),
                      [{"k": b.key, "reason": b.reason, "alert_id": b.alert_id, "at": b.blocked_at, "exp": b.expires_at,
                        "rule": sim.rule_text(CFG, b.key),
                        "acl": ACL.deny_line(b.key[3:]) if b.key.startswith("ip:") and ACL.is_external(b.key[3:]) else None}
                       for b in res.blocks])
        if res.scores:
            c.execute(text("""INSERT INTO lab.scores (key, value, updated, last_attack, alerts)
                              VALUES (:key, :value, :updated, :last_attack, :alerts)
                              ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated = EXCLUDED.updated,
                              last_attack = EXCLUDED.last_attack, alerts = EXCLUDED.alerts"""),
                      [{"key": k, "value": s.value, "updated": s.updated, "last_attack": s.last_attack,
                        "alerts": s.alerts} for k, s in res.scores.items()])
        if res.traffic:
            c.execute(text("""INSERT INTO lab.traffic (ts, proto, packets, bytes) VALUES (:ts, :proto, :n, :b)
                              ON CONFLICT (ts, proto) DO UPDATE SET packets = lab.traffic.packets + EXCLUDED.packets,
                              bytes = lab.traffic.bytes + EXCLUDED.bytes"""),
                      [{"ts": ts, "proto": proto, "n": n, "b": b} for (ts, proto), (n, b) in res.traffic.items()])
        took_ms = round((time.perf_counter() - began) * 1000)
        if res.ports:
            c.execute(text("""INSERT INTO lab.port_stats (dst_ip, port, proto, packets, dropped, launches, last_seen)
                              VALUES (:ip, :port, :proto, :n, :d, 1, :now)
                              ON CONFLICT (dst_ip, port, proto) DO UPDATE SET
                              packets = lab.port_stats.packets + EXCLUDED.packets,
                              dropped = lab.port_stats.dropped + EXCLUDED.dropped,
                              launches = lab.port_stats.launches + 1, last_seen = EXCLUDED.last_seen"""),
                      [{"ip": ip, "port": port, "proto": proto, "n": n, "d": d, "now": now}
                       for (ip, port, proto), (n, d) in res.ports.items()])
        c.execute(text("""INSERT INTO lab.runs (id, ts, kind, src_ip, dst_ip, dst_port, options, packets, analysed,
                          dropped, alerts, outcome, verdict, steps, took_ms, detect_s, block_s, span_s, under_limit,
                          protocols, timeline, sample)
                          VALUES (:id, :ts, :kind, :src, :dst, :port, CAST(:options AS jsonb), :packets, :analysed,
                          :dropped, :alerts, :outcome, :verdict, CAST(:steps AS jsonb), :took, :detect_s, :block_s,
                          :span_s, :under_limit, CAST(:protocols AS jsonb), CAST(:timeline AS jsonb),
                          CAST(:sample AS jsonb))"""),
                  {"id": run_id, "ts": now, "kind": kind, "src": res.src, "dst": res.dst, "port": res.port,
                   "options": json.dumps({k: v for k, v in body.items() if isinstance(v, (str, int, float))})[:2000],
                   "packets": res.packets, "analysed": res.analysed, "dropped": res.dropped,
                   "alerts": len(res.alerts), "outcome": res.outcome, "verdict": res.verdict,
                   "steps": json.dumps(res.steps), "took": took_ms, "detect_s": res.detect_s, "block_s": res.block_s,
                   "span_s": res.span, "under_limit": res.under_limit, "protocols": json.dumps(res.protocols),
                   "timeline": json.dumps(res.timeline), "sample": json.dumps(res.sample)})
        if random.random() < 0.05:  # housekeeping: this lab keeps one day of history
            for table in ("alerts", "runs", "traffic"):
                c.execute(text(f"DELETE FROM lab.{table} WHERE ts < :s"), {"s": now - KEEP_SECONDS})
    return {"run_id": run_id, "type": kind, "src_ip": res.src, "dst_ip": res.dst, "dst_port": res.port,
            "packets": res.packets, "analysed": res.analysed, "dropped": res.dropped,
            "alerts": len(res.alerts), "blocked": bool(res.blocks), "already_blocked": res.already_blocked,
            "outcome": res.outcome, "verdict": res.verdict, "steps": res.steps, "sample": res.sample,
            "took_ms": took_ms, "ts": now, "span_s": res.span, "protocols": res.protocols, "timeline": res.timeline,
            "detect_s": res.detect_s, "block_s": res.block_s}


@app.get("/api/run/{run_id}")
def one_run(run_id: str, resp: Response):
    """A stored launch in the same shape /api/attack returns, so the page can replay it."""
    resp.headers["Cache-Control"] = "no-store"
    with engine().connect() as c:
        found = rows(c, """SELECT id AS run_id, kind AS type, ts, src_ip, dst_ip, dst_port, packets, analysed, dropped,
                           alerts, outcome, verdict, steps, sample, took_ms, span_s, protocols, timeline, detect_s,
                           block_s FROM lab.runs WHERE id = :id""", id=run_id[:64])
    if not found:
        raise HTTPException(404, "No such launch.")
    r = found[0]
    r["steps"], r["sample"], r["timeline"] = r["steps"] or [], r["sample"] or [], r["timeline"] or []
    r["protocols"] = r["protocols"] or {}
    r["blocked"], r["already_blocked"] = r["outcome"] == "blocked", r["outcome"] == "dropped"
    return r


SERVICES = {21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 80: "HTTP", 110: "POP3", 143: "IMAP",
            443: "HTTPS", 445: "SMB", 3306: "MySQL", 3389: "RDP", 8080: "HTTP-alt"}
NAMES = {a["id"]: a["name"] for a in CATALOG}


def _advice(kinds: list[dict], ports: list[dict], attackers: list[dict]) -> list[dict]:
    """Where to work more: plain findings computed from the stored launches."""
    out: list[dict] = []
    add = lambda level, title, detail: out.append({"level": level, "title": title, "detail": detail})  # noqa: E731
    by = {k["kind"]: k for k in kinds}
    for k in kinds:
        name = NAMES.get(k["kind"], k["kind"])
        if k["kind"] == "normal":
            if k["detected"]:
                add("gap", "False alarms on normal traffic",
                    f"{k['detected']} of {k['launches']} normal-traffic launches raised an alert. Loosen the rule that fired.")
            continue
        if k["missed"]:
            add("gap", f"{name}: missed above the limit",
                f"{k['missed']} launch(es) were over the rule's limit and still raised no alert. This rule needs fixing.")
        if k["under_limit"] and k["kind"] in ("web_attack", "dns_tunnel"):
            add("info", f"{name}: {k['under_limit']} launch(es) matched no signature",
                "Harmless text is expected to pass. If one of these was meant as an attack, the rule needs a new "
                "signature for it.")
        elif k["under_limit"]:
            add("watch", f"{name}: slow attacks pass under the limit",
                f"{k['under_limit']} launch(es) stayed under the limit and were not detected. An attacker who goes "
                "slowly is invisible to a fixed threshold. Consider a lower limit or a second, longer time window.")
        if k["detected"] and not k["blocked"] and not k["dropped_runs"]:
            add("watch", f"{name}: detected but never blocked",
                f"{k['detected']} launch(es) raised alerts but the score stayed under {CFG.block_threshold}. "
                "One launch of this attack is not enough to block; decide if its severity should be higher.")
        if k["avg_detect_s"] is not None and k["avg_detect_s"] > 2:
            add("watch", f"{name}: slow to detect",
                f"The first alert comes after {k['avg_detect_s']:.1f} s on average, over the 2 s target. "
                "The rule waits for many events; a lower count would detect sooner but risks false alarms.")
    untested = [NAMES[a["id"]] for a in CATALOG if a["id"] not in by]
    if untested:
        add("todo", "Not tested yet", "No launches stored for: " + ", ".join(untested) + ".")
    repeat = [a for a in attackers if a["times_blocked"] > 1]
    if repeat:
        add("watch", "Repeat offenders",
            f"{len(repeat)} address(es) were blocked more than once (e.g. {repeat[0]['address']}). A block lasts "
            f"{CFG.block_ttl_seconds // 60} minutes; a longer block for repeat offenders would stop them coming back.")
    inside = [a for a in attackers if a["internal"] and a["times_blocked"]]
    if inside:
        add("watch", "Attackers inside the network",
            f"{len(inside)} blocked address(es) are internal (e.g. {inside[0]['address']}). The router ACL only "
            "stops outside hosts; internal ones need switch port-security or Dynamic ARP Inspection.")
    hot = [p for p in ports if p["alerts"]]
    if hot:
        top = max(hot, key=lambda p: p["alerts"])
        add("info", f"Most attacked service: port {top['port']} ({top['service'] or top['proto']}) on {top['dst_ip']}",
            f"{top['alerts']} alert(s) and {top['packets']:,} packets. This is the service to harden first.")
    if not any(o["level"] == "gap" for o in out) and kinds:
        add("good", "No detection gaps found", "Every launch above a rule's limit was detected.")
    order = {"gap": 0, "watch": 1, "todo": 2, "info": 3, "good": 4}
    return sorted(out, key=lambda o: order[o["level"]])


@app.get("/api/analysis")
def analysis(resp: Response):
    resp.headers["Cache-Control"] = "no-store"
    now = time.time()
    with engine().begin() as c:
        _expire(c, now)
        kinds = rows(c, """SELECT kind, count(*) AS launches, count(*) FILTER (WHERE alerts > 0) AS detected,
                           count(*) FILTER (WHERE outcome = 'blocked') AS blocked,
                           count(*) FILTER (WHERE outcome = 'dropped') AS dropped_runs,
                           count(*) FILTER (WHERE alerts = 0 AND outcome = 'clean' AND under_limit) AS under_limit,
                           count(*) FILTER (WHERE alerts = 0 AND outcome = 'clean' AND NOT under_limit) AS missed,
                           avg(detect_s) AS avg_detect_s, avg(block_s) AS avg_block_s,
                           sum(packets)::bigint AS packets, sum(dropped)::bigint AS dropped
                           FROM lab.runs GROUP BY kind ORDER BY launches DESC""")
        ports = rows(c, """SELECT p.dst_ip, p.port, p.proto, p.packets, p.dropped, p.launches,
                           (SELECT count(*) FROM lab.alerts a WHERE a.dst_ip = p.dst_ip AND a.dst_port = p.port) AS alerts,
                           (SELECT string_agg(DISTINCT a.attack, ', ') FROM lab.alerts a
                             WHERE a.dst_ip = p.dst_ip AND a.dst_port = p.port) AS attacks
                           FROM lab.port_stats p ORDER BY p.packets DESC, p.port LIMIT 12""")
        targets = rows(c, """SELECT t.dst_ip, t.ports, t.packets, t.dropped,
                             (SELECT count(*) FROM lab.alerts a WHERE a.dst_ip = t.dst_ip) AS alerts
                             FROM (SELECT dst_ip, count(*) AS ports, sum(packets)::bigint AS packets,
                                   sum(dropped)::bigint AS dropped FROM lab.port_stats GROUP BY dst_ip) t
                             ORDER BY t.packets DESC LIMIT 8""")
        alert_types = rows(c, """SELECT attack, layer, count(*) AS alerts, max(risk_score) AS peak_risk
                                 FROM lab.alerts GROUP BY attack, layer ORDER BY alerts DESC""")
        severity = rows(c, "SELECT severity, count(*) AS alerts FROM lab.alerts GROUP BY severity")
        minutes = rows(c, """SELECT (floor(ts / 60) * 60)::bigint AS minute, severity, count(*) AS alerts
                             FROM lab.alerts WHERE ts > :s GROUP BY 1, 2 ORDER BY 1""", s=now - 3600)
        who = rows(c, """SELECT COALESCE(block_key, 'ip:' || src_ip) AS key, count(*) AS alerts, max(risk_score) AS peak_risk,
                         min(ts) AS first_seen, max(ts) AS last_seen, count(DISTINCT dst_ip) AS targets,
                         string_agg(DISTINCT attack, ', ') AS attacks, max(src_ip) AS src_ip
                         FROM lab.alerts WHERE COALESCE(block_key, src_ip) IS NOT NULL GROUP BY 1""")
        blocked = rows(c, """SELECT block_key, count(*) AS times, bool_or(unblocked_at IS NULL) AS active,
                             max(expires_at) FILTER (WHERE unblocked_at IS NULL) AS expires_at,
                             sum(COALESCE(unblocked_at, :now) - blocked_at) AS blocked_seconds
                             FROM lab.blocks GROUP BY block_key""", now=now)
        sent = rows(c, """SELECT src_ip, count(*) AS launches, sum(packets)::bigint AS packets,
                          sum(dropped)::bigint AS dropped FROM lab.runs GROUP BY src_ip""")
        history = rows(c, """SELECT block_key, reason, blocked_at, expires_at, unblocked_at, unblocked_by, rule_text,
                             cisco_acl FROM lab.blocks ORDER BY blocked_at DESC LIMIT 40""")
    for p in ports:
        p["service"] = SERVICES.get(p["port"], "")
    for t in targets:
        t["name"] = sim.HOSTS.get(t["dst_ip"], "")
    blocks_by = {b["block_key"]: b for b in blocked}
    sent_by = {s["src_ip"]: s for s in sent}
    attackers = []
    for w in who:
        kind, value = w["key"].split(":", 1)
        b, s = blocks_by.get(w["key"], {}), sent_by.get(w["src_ip"] or value, {})
        attackers.append({"key": w["key"], "address": value, "kind": kind, "ip": w["src_ip"],
                          "alerts": w["alerts"], "peak_risk": w["peak_risk"], "attacks": w["attacks"],
                          "targets": w["targets"], "first_seen": w["first_seen"], "last_seen": w["last_seen"],
                          "times_blocked": b.get("times", 0), "active": bool(b.get("active")),
                          "remaining_s": max(0, round((b.get("expires_at") or now) - now)) if b.get("active") else 0,
                          "blocked_seconds": round(b.get("blocked_seconds") or 0),
                          "launches": s.get("launches", 0), "packets": s.get("packets", 0),
                          "dropped": s.get("dropped", 0),
                          "internal": not ACL.is_external(w["src_ip"] or value) if (w["src_ip"] or kind == "ip") else True})
    attackers.sort(key=lambda a: (-a["times_blocked"], -a["alerts"]))
    attack_runs = [k for k in kinds if k["kind"] != "normal"]
    n = sum(k["launches"] for k in attack_runs)
    over = sum(k["launches"] - k["under_limit"] for k in attack_runs)
    caught = sum(k["detected"] + k["dropped_runs"] for k in attack_runs)
    det = [(k["avg_detect_s"], k["detected"]) for k in attack_runs if k["avg_detect_s"] is not None]
    blk = [(k["avg_block_s"], k["blocked"]) for k in attack_runs if k["avg_block_s"] is not None and k["blocked"]]
    wavg = lambda pairs: sum(v * w for v, w in pairs) / sum(w for _, w in pairs) if pairs and sum(w for _, w in pairs) else None  # noqa: E731
    packets, dropped = sum(k["packets"] or 0 for k in kinds), sum(k["dropped"] or 0 for k in kinds)
    normal = next((k for k in kinds if k["kind"] == "normal"), None)
    for k in kinds:
        k["name"] = NAMES.get(k["kind"], k["kind"])
    return {"server_time": now,
            "summary": {"attack_launches": n, "over_limit": over, "caught": caught,
                        "detection_rate": round(100 * caught / over) if over else None,
                        "avg_detect_s": wavg(det), "avg_block_s": wavg(blk), "packets": packets, "dropped": dropped,
                        "normal_launches": normal["launches"] if normal else 0,
                        "false_alarms": normal["detected"] if normal else 0,
                        "attackers": len(attackers), "blocked_now": sum(1 for a in attackers if a["active"])},
            "by_attack": kinds, "alert_types": alert_types, "severity": severity, "minutes": minutes,
            "ports": ports, "targets": targets, "attackers": attackers[:40], "block_history": history,
            "advice": _advice(kinds, ports, attackers)}


@app.post("/api/unblock", dependencies=[Depends(require_admin)])
def unblock(body: Annotated[dict | None, Body()] = None):
    body = body or {}
    key = str(body.get("key") or "")
    now = time.time()
    with engine().begin() as c:
        done = rows(c, """UPDATE lab.blocks SET unblocked_at = :now, unblocked_by = 'dashboard'
                          WHERE block_key = :k AND unblocked_at IS NULL RETURNING id""", now=now, k=key)
        if not done:
            raise HTTPException(404, "That address is not blocked.")
        c.execute(text("DELETE FROM lab.scores WHERE key = :k"), {"k": key})
    return {"ok": True, "key": key}


@app.post("/api/reset", dependencies=[Depends(require_admin)])
def reset():
    """Empty the lab: every alert, block, score, run and traffic row."""
    with engine().begin() as c:
        c.execute(text("TRUNCATE lab.alerts, lab.blocks, lab.scores, lab.runs, lab.traffic, lab.port_stats"))
    return {"ok": True}
