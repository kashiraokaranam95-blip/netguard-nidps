"""Base class for every detection rule.

A rule is a small object with one method, `process(packet)`. It looks at one decoded packet
(a PacketSummary), updates its own counters, and returns a list of Alerts: usually empty,
one when the packet pushed a counter over its limit.

Cooldowns (not re-alerting the same attacker on every packet) are handled by the engine, so a
rule only has to say *what* it saw.
"""

from __future__ import annotations

from ...config import RuleConfig
from ...models import Alert, PacketSummary, Severity, ip_key


class Rule:
    rule_id: str = "base"  # name of this rule's section under `rules:` in config.yaml
    attack: str = "Unknown"  # shown on the dashboard
    layer: str = ""  # OSI layer, e.g. "Transport (L4)"
    priority: str = "MUST"  # MoSCoW priority from the proposal

    def __init__(self, cfg: RuleConfig) -> None:
        self.cfg = cfg
        self.severity: Severity = cfg.severity

    def process(self, p: PacketSummary) -> list[Alert]:
        raise NotImplementedError

    def alert(self, p: PacketSummary, evidence: str, **changes) -> Alert:
        """Build an Alert about packet `p`.

        By default the packet's sender is the attacker: src_ip / src_mac come from the packet
        and the sender's IP is what gets blocked. Pass any Alert field to change that, e.g.
        `src_ip=p.dst_ip` when the attacker is the receiver, or `block_key=None` to only alert.
        """
        fields = dict(
            src_ip=p.src_ip,
            dst_ip=p.dst_ip,
            src_mac=p.src_mac,
            block_key=ip_key(p.src_ip) if p.src_ip else None,
            attack=self.attack,
            severity=self.severity,
        )
        fields.update(changes)
        return Alert(ts=p.ts, rule_id=self.rule_id, layer=self.layer, evidence=evidence, **fields)
