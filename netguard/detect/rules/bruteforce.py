"""Password guessing: FTP (L7, MUST) and SSH (L4, SHOULD).

FTP sends everything in clear text. After a wrong password the server answers
"530 Login incorrect." (RFC 959). Rule: more than `failures` 530 replies to one client within
`window_s`. The 530 packet goes *from the server to the attacker*, so the attacker is the
packet's destination: counting by source would blame our own FTP server.

SSH is encrypted, so we cannot read the replies. But each guess needs a new TCP
connection after a few tries (OpenSSH allows 6 per connection and slows each failure down), so
rule: more than `connections` new connections (bare SYN) to port 22 from one source within
`window_s`. Measured with real hydra -t 4: about 5 connections per 25 s, so the window is 60 s.
"""

from __future__ import annotations

from ...models import Alert, PacketSummary, ip_key
from ..window import SlidingCounter
from .base import Rule


class FtpBruteForceRule(Rule):
    rule_id = "ftp_bruteforce"
    attack = "Brute Force (FTP)"
    layer = "Application (L7)"

    def __init__(self, cfg) -> None:
        super().__init__(cfg)
        self.window = float(cfg.get("window_s", 30))
        self.limit = int(cfg.get("failures", 5))
        self.ports = set(cfg.get("ports", [21]))
        self.fails = SlidingCounter(self.window)

    def process(self, p: PacketSummary) -> list[Alert]:
        if p.proto != "TCP" or p.sport not in self.ports or not p.payload.startswith(b"530"):
            return []
        attacker = p.dst_ip
        n = self.fails.add(attacker, p.ts)
        if n <= self.limit:
            return []
        evidence = f"{n} failed FTP logins (530) on {p.src_ip} in {self.window:g} s"
        # This packet goes server -> attacker, so swap: the attacker is the receiver.
        return [self.alert(p, evidence, src_ip=attacker, dst_ip=p.src_ip, src_mac=p.dst_mac,
                           block_key=ip_key(attacker))]


class SshBruteForceRule(Rule):
    rule_id = "ssh_bruteforce"
    attack = "Brute Force (SSH)"
    layer = "Transport (L4)"
    priority = "SHOULD"

    def __init__(self, cfg) -> None:
        super().__init__(cfg)
        self.window = float(cfg.get("window_s", 60))
        self.limit = int(cfg.get("connections", 8))
        self.ports = set(cfg.get("ports", [22]))
        self.conns = SlidingCounter(self.window)

    def process(self, p: PacketSummary) -> list[Alert]:
        if p.proto != "TCP" or p.flags != "S" or p.dport not in self.ports:
            return []
        n = self.conns.add(p.src_ip, p.ts)
        if n <= self.limit:
            return []
        return [self.alert(p, f"{n} new SSH connections to {p.dst_ip} in {self.window:g} s")]
