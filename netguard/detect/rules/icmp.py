"""ICMP flood and ping sweep (L3, MUST).

Networking idea: ICMP echo request (type 8) is "are you there?" and echo reply (type 0)
is "yes" (RFC 792). A normal ping sends one per second.
- Flood: a host is hammered with echo requests so its link and CPU are busy answering.
- Sweep: reconnaissance; ping every address in a subnet to learn which hosts are alive.
  (nmap -sn from another subnet also sends ICMP timestamp requests, type 13.)

Note: run on the *same* subnet as root, nmap -sn uses ARP instead of ICMP, so test the
sweep from the attacker container (another subnet) or with -PE.
"""

from __future__ import annotations

from ...models import Alert, PacketSummary
from ..window import DistinctCounter, SlidingCounter
from .base import Rule

ECHO_REQUEST = 8
TIMESTAMP_REQUEST = 13


class IcmpFloodRule(Rule):
    rule_id = "icmp_flood"
    attack = "ICMP Flood"
    layer = "Network (L3)"

    def __init__(self, cfg) -> None:
        super().__init__(cfg)
        self.window = float(cfg.get("window_s", 1))
        self.limit = int(cfg.get("echo_per_window", 50))
        self.counter = SlidingCounter(self.window)

    def process(self, p: PacketSummary) -> list[Alert]:
        if p.proto != "ICMP" or p.icmp_type != ECHO_REQUEST:
            return []
        n = self.counter.add(p.src_ip, p.ts)
        if n <= self.limit:
            return []
        return [self.alert(p, f"{n} echo requests in {self.window:g} s (limit {self.limit})")]


class PingSweepRule(Rule):
    rule_id = "ping_sweep"
    attack = "ICMP Sweep"
    layer = "Network (L3)"

    def __init__(self, cfg) -> None:
        super().__init__(cfg)
        self.window = float(cfg.get("window_s", 5))
        self.limit = int(cfg.get("distinct_hosts", 10))
        self.hosts = DistinctCounter(self.window)

    def process(self, p: PacketSummary) -> list[Alert]:
        if p.proto != "ICMP" or p.icmp_type not in (ECHO_REQUEST, TIMESTAMP_REQUEST):
            return []
        n = self.hosts.add(p.src_ip, p.dst_ip, p.ts)
        if n <= self.limit:
            return []
        return [self.alert(p, f"pings to {n} different hosts in {self.window:g} s")]
