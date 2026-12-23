"""Detect: run every enabled rule on every packet, and rate-limit the alerts.

    PacketSummary ──► rule 1 ──┐
                  ──► rule 2 ──┼──► cooldown filter ──► list of Alerts
                  ──► ...    ──┘

Cooldown: while an attack continues, the same rule re-alerts the same attacker at most once
per `cooldown_s` (default 1 s). Each repeat adds risk points, so an ongoing HIGH attack goes
40 -> 80 in about one second and gets blocked, meeting the proposal's "< 2 s" target
(Gaps table #1), while the dashboard is not flooded with thousands of copies.

Isolation: if one rule crashes on a strange packet, the error is logged and counted, and the
other rules still see that packet.
"""

from __future__ import annotations

import logging

from ..config import Config
from ..models import Alert, PacketSummary
from .rules import ALL_RULES, Rule
from .rules.arp_spoof import ArpSpoofRule

log = logging.getLogger("netguard.detect")

MAX_COOLDOWN_KEYS = 100_000  # memory guard: forget all cooldowns if this many are remembered


class DetectionEngine:
    def __init__(self, cfg: Config, arp_static: dict[str, str] | None = None) -> None:
        """Create one object per enabled rule in config.yaml. The ARP rule also gets the
        static IP -> MAC bindings (gateways, your router) that may never change."""
        self.cfg = cfg
        self.rules: list[Rule] = []
        for cls in ALL_RULES:
            rcfg = cfg.rule(cls.rule_id)
            if not rcfg.enabled:
                continue
            rule = cls(rcfg, extra_static=arp_static) if cls is ArpSpoofRule else cls(rcfg)
            self.rules.append(rule)
        # (rule_id, attack, attacker, severity) -> time of the last alert sent for it
        self._last_alert: dict[tuple, float] = {}
        self.packets = 0
        self.alerts_raised = 0
        self.alerts_suppressed = 0
        self.rule_errors = 0
        log.info("rules enabled: %s", ", ".join(r.rule_id for r in self.rules))

    def process(self, p: PacketSummary) -> list[Alert]:
        """Give one packet to every rule; return the alerts that pass the cooldown."""
        self.packets += 1
        out: list[Alert] = []
        for rule in self.rules:
            try:
                alerts = rule.process(p)
            except Exception:
                self.rule_errors += 1
                log.exception("rule %s failed on packet %s", rule.rule_id, p.describe())
                continue
            for alert in alerts:
                if self._cooling_down(rule, alert):
                    self.alerts_suppressed += 1
                    continue
                self.alerts_raised += 1
                out.append(alert)
        if len(self._last_alert) > MAX_COOLDOWN_KEYS:
            self._last_alert.clear()
        return out

    def _cooling_down(self, rule: Rule, alert: Alert) -> bool:
        """True if this rule alerted this attacker (same attack, same severity) less than
        `cooldown_s` ago. A higher severity (e.g. HIGH -> CRITICAL) always gets through."""
        who = alert.block_key or alert.src_ip or alert.dst_ip or "-"
        key = (rule.rule_id, alert.attack, who, alert.severity)
        last = self._last_alert.get(key)
        if last is not None and 0 <= alert.ts - last < rule.cfg.cooldown_s:
            return True
        self._last_alert[key] = alert.ts
        return False

    def forget(self, block_key: str) -> None:
        """Clear cooldowns for an attacker (after an unblock or a test-matrix reset)."""
        for key in [k for k in self._last_alert if k[2] == block_key]:
            del self._last_alert[key]
