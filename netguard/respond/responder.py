"""Respond: turn an alert into a decision (log, alert, or block).

For each alert:
  1. Attacker already blocked?  -> the packet was dropped by iptables anyway; count it, stay quiet
     (Gaps table #9: otherwise alerts keep firing and the score stays pinned).
  2. Add risk points.            -> alert.risk_score
  3. Score >= block threshold and not whitelisted -> iptables block + Cisco ACL line.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from ..config import Config
from ..models import SEVERITY_POINTS, Alert, split_key
from .acl import AclGenerator
from .firewall import BlockRecord, Firewall
from .risk import RiskTracker


@dataclass
class Decision:
    alert: Alert | None
    block: BlockRecord | None = None
    notes: list[str] = field(default_factory=list)


class Responder:
    def __init__(self, cfg: Config, firewall: Firewall, risk: RiskTracker | None = None) -> None:
        self.cfg = cfg
        self.firewall = firewall
        self.risk = risk or RiskTracker(cfg.decay_per_minute)
        self.acl = AclGenerator(cfg.acl_name, cfg.acl_router, cfg.acl_interface, cfg.acl_internal)
        self.blocked_hits = 0

    def _whitelisted(self, key: str) -> bool:
        kind, value = split_key(key)
        return kind == "ip" and self.cfg.is_whitelisted(value)

    def handle(self, alert: Alert) -> Decision:
        key = alert.block_key
        if key and self.firewall.is_blocked(key):
            self.blocked_hits += 1
            return Decision(None)

        if key:
            alert.risk_score = self.risk.add(key, SEVERITY_POINTS[alert.severity], alert.ts, alert.attack)
        else:
            alert.risk_score = SEVERITY_POINTS[alert.severity]

        decision = Decision(alert)
        if key and alert.risk_score >= self.cfg.block_threshold:
            if self._whitelisted(key):
                alert.action = "ALERT (whitelisted, not blocked)"
                return decision
            offenses = self.risk.offense_count(key) + 1
            ttl = self.cfg.block_ttl_seconds * min(4, 2 ** (offenses - 1))
            suffix = f", repeat #{offenses}" if offenses > 1 else ""
            reason = f"{alert.attack} from {alert.src_ip or key} (risk {alert.risk_score}{suffix})"
            rec = self.firewall.block(key, reason, alert.ts, ttl, alert.id)
            if rec is not None:
                self.risk.record_offense(key)
                decision.block = rec
                minutes = max(1, round(ttl / 60))
                alert.action = f"BLOCKED (auto-unblock in {minutes} min{suffix})"
                kind, value = split_key(key)
                if kind == "ip" and self.acl.is_external(value):
                    alert.cisco_acl = self.acl.deny_line(value)
                return decision
        alert.action = "ALERT" if alert.risk_score >= self.cfg.alert_threshold else "LOGGED"
        return decision

    def acl_text(self, now: float | None = None) -> str:
        entries = []
        for rec in self.firewall.list():
            kind, value = split_key(rec.key)
            if kind == "ip":
                entries.append((value, rec.reason))
        return self.acl.full_config(entries, now)
