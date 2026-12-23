"""Microbenchmark for NetGuard's prevention & WebSocket layer (Hamza Rana, O4/O5).

Measures RiskTracker scoring + eviction under floods, Responder decisioning + Firewall
dry-run blocking, Cisco ACL full regeneration, and Hub WebSocket fan-out latency without
requiring root, Docker, or live sockets.

  .venv/bin/python tools/benchmark_prevention.py
  .venv/bin/python tools/benchmark_prevention.py --events 5000 --clients 10 --json
"""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import statistics
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from netguard.api.hub import Hub  # noqa: E402
from netguard.config import load_config  # noqa: E402
from netguard.models import Alert, Severity, event  # noqa: E402
from netguard.respond.acl import AclGenerator  # noqa: E402
from netguard.respond.firewall import DryRunBackend, Firewall  # noqa: E402
from netguard.respond.responder import Responder  # noqa: E402
from netguard.respond.risk import RiskTracker  # noqa: E402


def _pct(samples_ms: list[float], p: float) -> float:
    if not samples_ms:
        return 0.0
    ordered = sorted(samples_ms)
    idx = min(len(ordered) - 1, int((p / 100.0) * len(ordered)))
    return ordered[idx]


def bench_risk_tracker(events: int, max_keys: int = 1_000) -> dict[str, float | int]:
    risk = RiskTracker(decay_per_minute=5.0, max_keys=max_keys)
    lat_ms: list[float] = []
    t0 = time.perf_counter()
    for i in range(events):
        ip = f"198.51.{(i // 250) % 255}.{i % 250}"
        s = time.perf_counter()
        risk.add(f"ip:{ip}", 40, now=1000.0 + i * 0.001, attack="SYN Flood")
        lat_ms.append((time.perf_counter() - s) * 1000.0)
    total_ms = (time.perf_counter() - t0) * 1000.0
    return {
        "events": events,
        "total_ms": round(total_ms, 2),
        "p50_ms": round(statistics.median(lat_ms), 4),
        "p95_ms": round(_pct(lat_ms, 95), 4),
        "max_ms": round(max(lat_ms), 4),
        "retained_keys": len(risk._scores),
        "max_keys": max_keys,
    }


def bench_responder_and_acl(events: int) -> dict[str, dict[str, float | int]]:
    cfg = load_config(Path(__file__).resolve().parent.parent / "config.yaml")
    fw = Firewall(DryRunBackend())
    resp = Responder(cfg, fw)
    resp_ms: list[float] = []
    blocked = 0
    for i in range(events):
        host = f"198.51.{(i // 250) % 250}.{(i % 250) + 1}"
        a = Alert(
            ts=1000.0 + i * 0.01,
            rule_id="portscan",
            attack="Port Scan",
            layer="L4",
            severity=Severity.CRITICAL if i % 2 == 0 else Severity.HIGH,
            src_ip=host,
            dst_ip="172.16.0.66",
            evidence="bench",
            block_key=f"ip:{host}",
        )
        s = time.perf_counter()
        dec = resp.handle(a)
        resp_ms.append((time.perf_counter() - s) * 1000.0)
        if dec.block is not None:
            blocked += 1

    acl = AclGenerator()
    entries = [(f"198.51.100.{(i % 200) + 1}", "Port Scan") for i in range(min(200, max(1, blocked)))]
    s_acl = time.perf_counter()
    cfg_text = acl.full_config(entries, now=1000.0)
    acl_ms = (time.perf_counter() - s_acl) * 1000.0
    return {
        "responder": {
            "events": events,
            "blocked": blocked,
            "p50_ms": round(statistics.median(resp_ms), 4),
            "p95_ms": round(_pct(resp_ms, 95), 4),
            "max_ms": round(max(resp_ms), 4),
        },
        "acl": {
            "entries": len(entries),
            "bytes": len(cfg_text.encode("utf-8")),
            "gen_ms": round(acl_ms, 4),
        },
    }


def bench_ws_hub(events: int, clients: int) -> dict[str, float | int]:
    class _BenchSocket:
        def __init__(self) -> None:
            self.received = 0
            self.last_at = 0.0

        async def send_text(self, _data: str) -> None:
            self.received += 1
            self.last_at = time.perf_counter()

    async def _run() -> dict[str, float | int]:
        hub = Hub()
        hub.attach(asyncio.get_running_loop())
        sockets = [_BenchSocket() for _ in range(clients)]
        hub.clients.update(sockets)
        task = asyncio.create_task(hub.run())
        lat_ms: list[float] = []
        t0 = time.perf_counter()
        sample = Alert(
            ts=1000.0,
            rule_id="synflood",
            attack="SYN Flood",
            layer="L4",
            severity=Severity.CRITICAL,
            src_ip="198.51.100.50",
            dst_ip="172.16.0.66",
            evidence="bench",
            block_key="ip:198.51.100.50",
        ).to_dict()
        for _ in range(events):
            sent_t = time.perf_counter()
            hub.publish(event("alert", sample))
            await asyncio.sleep(0)
            lat_ms.append((time.perf_counter() - sent_t) * 1000.0)
        deadline = time.monotonic() + 5.0
        target = events * clients
        while hub.sent < target and time.monotonic() < deadline:
            await asyncio.sleep(0.005)
        total_ms = (time.perf_counter() - t0) * 1000.0
        task.cancel()
        hub.detach()
        return {
            "events": events,
            "clients": clients,
            "sent": hub.sent,
            "dropped": hub.dropped,
            "total_ms": round(total_ms, 2),
            "p50_ms": round(statistics.median(lat_ms), 4),
            "p95_ms": round(_pct(lat_ms, 95), 4),
        }

    return asyncio.run(_run())


def run_benchmark(events: int = 2000, ws_events: int = 200, ws_clients: int = 5) -> dict:
    fw_log = logging.getLogger("netguard.firewall")
    prev_level = fw_log.level
    fw_log.setLevel(logging.ERROR)
    try:
        resp_acl = bench_responder_and_acl(events)
        return {
            "risk": bench_risk_tracker(events),
            "responder": resp_acl["responder"],
            "acl": resp_acl["acl"],
            "hub": bench_ws_hub(ws_events, ws_clients),
        }
    finally:
        fw_log.setLevel(prev_level)


def _print_markdown(res: dict) -> None:
    r, resp, acl, hub = res["risk"], res["responder"], res["acl"], res["hub"]
    print("| Stage | Workload | p50 (ms) | p95 (ms) | Extra |")
    print("| --- | --- | ---: | ---: | --- |")
    print(f"| RiskTracker (bounded flood) | {r['events']} alerts | {r['p50_ms']} | {r['p95_ms']} | "
          f"{r['retained_keys']}/{r['max_keys']} keys kept |")
    print(f"| Responder + DryRun Firewall | {resp['events']} alerts | {resp['p50_ms']} | {resp['p95_ms']} | "
          f"{resp['blocked']} blocks issued |")
    print(f"| Cisco AclGenerator | {acl['entries']} hosts | {acl['gen_ms']} | {acl['gen_ms']} | "
          f"{acl['bytes']} B config |")
    print(f"| WebSocket Hub fan-out | {hub['events']}x{hub['clients']} msgs | {hub['p50_ms']} | {hub['p95_ms']} | "
          f"{hub['sent']} sent, {hub['dropped']} dropped |")


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Benchmark NetGuard prevention and WebSocket modules")
    p.add_argument("--events", type=int, default=2000)
    p.add_argument("--ws-events", type=int, default=200)
    p.add_argument("--clients", type=int, default=5)
    p.add_argument("--json", action="store_true")
    args = p.parse_args(argv)
    res = run_benchmark(events=args.events, ws_events=args.ws_events, ws_clients=args.clients)
    if args.json:
        print(json.dumps(res, indent=2))
    else:
        _print_markdown(res)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
