"""NetGuard runtime: joins the five modules into one pipeline (proposal Figure 2).

  packet -> decode -> ingress check -> detect -> respond -> database + dashboard

One NetGuard object is shared by the detector thread (handle_packet), the 1-second ticker
thread (traffic totals, auto-unblock timer) and the FastAPI routes.
"""

from __future__ import annotations

import ipaddress
import logging
import re
import threading
import time
from collections import OrderedDict, deque
from typing import Any

from .api.hub import Hub
from .capture.decoder import decode
from .config import Config
from .db.repo import Database, DbWriter
from .detect.engine import DetectionEngine
from .models import Alert, PacketSummary, event, ip_key, mac_key, split_key
from .respond.firewall import BlockRecord, Firewall
from .respond.responder import Responder
from .respond.risk import RiskTracker
from .topology import FlowTracker, build_topology
from .traffic import TrafficStats

log = logging.getLogger("netguard")

SEVERITY_COLOUR = {"LOW": "\033[36m", "MEDIUM": "\033[33m", "HIGH": "\033[31m", "CRITICAL": "\033[35m"}
_MAC_RE = re.compile(r"^[0-9a-f]{2}(?::[0-9a-f]{2}){5}$", re.IGNORECASE)


class NetGuard:
    def __init__(self, cfg: Config, firewall: Firewall, db: Database | None = None,
                 arp_static: dict[str, str] | None = None, mode: str = "live",
                 print_alerts: bool = True, show_packets: bool = False,
                 lab_mode: bool = True, router_ips: set[str] | None = None,
                 local_subnets: list[str] | None = None) -> None:
        self.cfg = cfg
        self.mode = mode
        self.lab_mode = lab_mode
        self._router_ips = set(router_ips) if router_ips is not None else None
        self.firewall = firewall
        self.db = db
        self.writer = DbWriter(db) if db else None
        self.arp_static = dict(arp_static or {})
        self.engine = DetectionEngine(cfg, self.arp_static)
        self.risk = RiskTracker(cfg.decay_per_minute)
        self.responder = Responder(cfg, firewall, self.risk)
        self.traffic = TrafficStats()
        router_macs = {
            mac.lower()
            for ip, mac in self.arp_static.items()
            if (self._router_ips is not None and ip in self._router_ips) or (lab_mode and self._router_ips is None)
        }
        self.flows = FlowTracker(cfg, lab_mode=lab_mode, router_ips=self._router_ips,
                                 router_macs=router_macs, local_subnets=local_subnets)
        self.hub = Hub()
        self.recent_alerts: deque[dict[str, Any]] = deque(maxlen=500)
        self.ifaces = {i.name: i for i in cfg.interfaces}
        self.print_alerts = print_alerts
        self.show_packets = show_packets  # print every decoded packet (to see capture working)
        self.started = time.time()
        self.alert_count = 0
        self.ingress_skipped = 0
        self.decode_errors = 0
        self._capture_lost_logged = False
        self._recent_foreign: OrderedDict[tuple, tuple[float, str]] = OrderedDict()
        self.sniffer = None  # set by __main__ in live mode
        self._lock = threading.RLock()
        self._stop = threading.Event()
        self._ticker: threading.Thread | None = None

    # ---- pipeline -----------------------------------------------------------------------
    def handle_raw(self, pkt) -> list[Alert]:
        """Entry point for every captured (or replayed) Scapy packet."""
        try:
            s = decode(pkt, payload_bytes=self.cfg.payload_bytes)
        except Exception:  # a malformed packet must never stop capture or a replay
            self.decode_errors += 1
            log.debug("cannot decode packet", exc_info=True)
            return []
        if s is None:  # e.g. IPv6: not analysed
            return []
        if self.show_packets:
            print(f"  {s.describe()}", flush=True)
        return self.handle_packet(s)

    FOREIGN_DEDUP_S = 1.0  # a routed copy reaches the next bridge within microseconds
    FOREIGN_MAX = 50_000

    def _is_ingress(self, s: PacketSummary) -> bool:
        """A packet routed between two lab bridges is captured on both; analyse it only once.

        - Source inside a sniffed bridge's subnet: analyse only the copy on that bridge.
        - Source in no sniffed subnet (internet hosts beyond the lab range, spoofed or random
          sources such as hping3 --rand-source, 0.0.0.0): analyse the first copy and skip an
          identical copy (same IP id, addresses, ports, flags, length) seen on another bridge
          within 1 s. Before, these packets were all thrown away as "duplicates", so a
          spoofed-source flood was invisible.
        """
        iface = self.ifaces.get(s.iface or "")
        if iface is None or iface.subnet is None or s.proto == "ARP":
            return True
        if iface.owns(s.src_ip):
            return True
        if any(i.owns(s.src_ip) for i in self.ifaces.values()):
            return False  # its own bridge's copy is the one analysed
        key = (s.src_ip, s.dst_ip, s.ip_id, s.proto, s.sport, s.dport, s.tcp_flags, s.icmp_type, s.length)
        seen = self._recent_foreign.get(key)
        if seen is not None and seen[1] != iface.name and abs(s.ts - seen[0]) < self.FOREIGN_DEDUP_S:
            return False
        self._recent_foreign[key] = (s.ts, iface.name)
        self._recent_foreign.move_to_end(key)
        if len(self._recent_foreign) > self.FOREIGN_MAX:
            self._recent_foreign.popitem(last=False)
        return True

    def handle_packet(self, s: PacketSummary) -> list[Alert]:
        if not self._is_ingress(s):
            self.ingress_skipped += 1
            return []
        self.traffic.add(s.proto, s.length)
        out: list[Alert] = []
        with self._lock:
            for alert in self.engine.process(s):
                decision = self.responder.handle(alert)
                if decision.alert is None:
                    continue
                self._emit_alert(decision.alert)
                if decision.block is not None:
                    rec = decision.block
                    if self.writer:
                        self.writer.put_block(rec.key, rec.reason, rec.alert_id, rec.blocked_at, rec.expires_at)
                    self.hub.publish(event("block", rec.to_dict()))
                out.append(decision.alert)
            src_blocked = bool(
                (s.src_ip and self.firewall.is_blocked(ip_key(s.src_ip)))
                or (s.src_mac and self.firewall.is_blocked(mac_key(s.src_mac)))
            )
            dst_blocked = bool(
                self.firewall.mode == "dry-run"
                and s.proto != "ARP"
                and not out
                and s.dst_ip
                and self.firewall.is_blocked(ip_key(s.dst_ip))
            )
            self.flows.record(s, out, is_blocked=src_blocked, dst_blocked=dst_blocked)
        return out

    def _emit_alert(self, a: Alert) -> None:
        self.alert_count += 1
        d = a.to_dict()
        self.recent_alerts.appendleft(d)
        if self.writer:
            self.writer.put_alert(a)
        self.hub.publish(event("alert", d))
        if self.print_alerts:
            c = SEVERITY_COLOUR.get(a.severity.value, "")
            print(f"{c}[{a.time}] {a.severity.value:<8} {a.attack:<20}\033[0m {a.src_ip or a.src_mac or '-':>17} -> "
                  f"{a.dst_ip or '-':<15} risk {a.risk_score:>3}  {a.action}\n    {a.evidence}", flush=True)

    # ---- blocking -----------------------------------------------------------------------
    def block(self, key: str, reason: str = "Manual block", ttl_seconds: float | None = None,
              by: str = "dashboard") -> BlockRecord | None:
        """Manually block an IP or MAC with whitelist protection, DB logging, and WS broadcast."""
        kind, value = split_key(key)
        if kind == "ip":
            addr = ipaddress.ip_address(value)
            norm_key = f"ip:{addr}"
            if self.cfg.is_whitelisted(str(addr)):
                raise PermissionError(f"{addr} is whitelisted and cannot be blocked")
        else:
            if not _MAC_RE.match(value):
                raise ValueError(f"bad mac address: {value!r}")
            norm_key = f"mac:{value.lower()}"
        ttl = float(self.cfg.block_ttl_seconds if ttl_seconds is None else ttl_seconds)
        if ttl <= 0:
            raise ValueError("ttl_seconds must be positive")
        now = time.time()
        label = f"{reason.strip() or 'Manual block'} ({by})"
        with self._lock:
            rec = self.firewall.block(norm_key, label, now, ttl)
        if rec is None:
            return None
        if self.writer:
            self.writer.put_block(rec.key, rec.reason, rec.alert_id, rec.blocked_at, rec.expires_at)
        self.hub.publish(event("block", rec.to_dict()))
        return rec

    def unblock(self, key: str, by: str = "dashboard") -> bool:
        with self._lock:
            rec = self.firewall.unblock(key)
            if rec is None:
                return False
            self.risk.reset(key)
            self.engine.forget(key)
        now = time.time()
        if self.writer:
            self.writer.put_unblock(key, now, by)
        self.hub.publish(event("unblock", {"key": key, "by": by, "at": now}))
        return True

    def reset(self) -> None:
        """Clear blocks, scores and counters (between test-matrix runs)."""
        for rec in self.firewall.list():
            self.unblock(rec.key, by="reset")
        with self._lock:
            self.risk.reset()
            self.engine = DetectionEngine(self.cfg, self.arp_static)
            self.responder.blocked_hits = 0
            self.recent_alerts.clear()
            self.alert_count = 0
            self.ingress_skipped = 0
        self.flows.reset()
        self.hub.publish(event("reset", {"at": time.time()}))

    def acl_text(self) -> str:
        return self.responder.acl_text(time.time())

    def topology(self) -> dict[str, Any]:
        ifaces = self.sniffer.ifaces if self.sniffer is not None else [i.name for i in self.cfg.interfaces]
        topo = build_topology(
            self.cfg,
            mode=self.mode,
            ifaces=ifaces or None,
            lab_mode=self.lab_mode,
            router_ips=self._router_ips,
        )
        topo["firewall"] = self.firewall.mode
        topo["node_stats"] = self.flows.node_snapshot()
        return topo

    def flush_flows(self, now: float | None = None) -> list[dict[str, Any]]:
        ts = now if now is not None else time.time()
        items = self.flows.flush(ts)
        if items:
            self.hub.publish(event("flows", {"ts": ts, "items": items, "nodes": self.flows.node_snapshot(ts)}))
        return items

    # ---- 1-second ticker (+ 250 ms flow flush) --------------------------------------------
    FLOW_FLUSH_INTERVAL = 0.25

    def tick(self, now: float | None = None) -> dict[str, Any]:
        now = now or time.time()
        row = self.traffic.roll(int(now) - 1)
        if self.writer:
            self.writer.put_traffic(row)
        for key in self.firewall.expired(now):
            self.unblock(key, by="timer")
        if self.sniffer is not None and not self.sniffer.alive and not self._capture_lost_logged:
            self._capture_lost_logged = True
            log.error("packet capture stopped: %s", self.sniffer.error or "capture thread ended")
        data = {
            "traffic": row,
            "scores": self.risk.top(now),
            "stats": self.stats(now),
            "nodes": self.flows.node_snapshot(now),
        }
        self.hub.publish(event("tick", data))
        return data

    def _tick_loop(self) -> None:
        # Sleep on the monotonic clock: if the wall clock steps back (NTP, resume from suspend)
        # the ticker would otherwise stall, and auto-unblock with it; a step forward would cause
        # a burst of catch-up ticks. The wall clock is only used for the time handed to tick().
        step = self.FLOW_FLUSH_INTERVAL
        next_m = time.monotonic() + step
        sub = 0
        while not self._stop.wait(max(0.0, next_m - time.monotonic())):
            sub += 1
            try:
                self.flush_flows()
            except Exception:
                log.exception("flow flush failed")
            if sub >= 4:
                sub = 0
                try:
                    self.tick(float(int(time.time())))
                except Exception:
                    log.exception("tick failed")
            next_m += step
            if next_m < time.monotonic():  # fell far behind (debugger, suspend): don't burst
                next_m = time.monotonic() + step

    def start(self) -> None:
        if self.writer:
            self.writer.start()
        self._ticker = threading.Thread(target=self._tick_loop, name="ticker", daemon=True)
        self._ticker.start()

    def stop(self) -> None:
        self._stop.set()
        if self._ticker:
            self._ticker.join(timeout=2)
        if self.writer:
            self.writer.stop()

    def stats(self, now: float | None = None) -> dict[str, Any]:
        now = now or time.time()
        s: dict[str, Any] = {
            "mode": self.mode,
            "uptime_s": round(now - self.started),
            "packets": self.traffic.total_packets,
            "bytes": self.traffic.total_bytes,
            "alerts": self.alert_count,
            "blocked": len(self.firewall.blocks),
            "alerts_rate_limited": self.engine.alerts_suppressed,
            "hits_from_blocked": self.responder.blocked_hits,
            "ingress_duplicates_skipped": self.ingress_skipped,
            "firewall": self.firewall.mode,
            "database": self.db.engine.dialect.name if self.db else "none",
            "db_errors": self.writer.errors if self.writer else 0,
            "rules": [r.rule_id for r in self.engine.rules],
        }
        s["rule_errors"] = self.engine.rule_errors
        s["decode_errors"] = self.decode_errors
        if self.sniffer is not None:
            s.update(captured=self.sniffer.captured, capture_dropped=self.sniffer.dropped,
                     backlog=self.sniffer.backlog, interfaces=self.sniffer.ifaces,
                     capture_alive=self.sniffer.alive, capture_error=self.sniffer.error)
        return s
