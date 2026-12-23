"""Port scan (L4, MUST).

Networking idea: a normal client opens a TCP connection to one or two ports of a server.
A scanner "knocks" on many ports to find which services are open. nmap -sS sends a bare
SYN (first step of the 3-way handshake) to each port and never completes it. Stealth scans
use odd flag combinations no real client sends: FIN only, no flags at all (NULL), or
FIN+PSH+URG (XMAS, "lit up like a Christmas tree").

Rule: one source sends probe packets to more than `distinct_ports` different ports of the
same host within `window_s` seconds. More than `critical_ports` is CRITICAL (70 points =
immediate block): real nmap scans 1,000 ports in 0.2 s, finishing before a second alert could
come. Only probes count, so the victim's SYN-ACK / RST
replies (which also touch many ports) never make the victim look like a scanner.
"""

from __future__ import annotations

from ...models import Alert, PacketSummary, Severity
from ..window import DistinctCounter
from .base import Rule

PROBE_TYPES = {"S": "SYN", "F": "FIN", "": "NULL", "FPU": "XMAS"}


class PortScanRule(Rule):
    rule_id = "portscan"
    attack = "Port Scan"
    layer = "Transport (L4)"

    def __init__(self, cfg) -> None:
        super().__init__(cfg)
        self.window = float(cfg.get("window_s", 5))
        self.limit = int(cfg.get("distinct_ports", 15))
        self.critical = int(cfg.get("critical_ports", 100))
        self.ports = DistinctCounter(self.window)

    def process(self, p: PacketSummary) -> list[Alert]:
        if p.proto != "TCP" or p.flags not in PROBE_TYPES:  # flags: ECN bits ignored
            return []
        key = (p.src_ip, p.dst_ip)
        n = self.ports.add(key, p.dport, p.ts)
        if n <= self.limit:
            return []
        kind = PROBE_TYPES[p.flags]
        evidence = f"{n} distinct ports of {p.dst_ip} probed in {self.window:g} s (latest probe: {kind})"
        severity = Severity.CRITICAL if n > self.critical else self.severity
        return [self.alert(p, evidence, severity=severity)]
