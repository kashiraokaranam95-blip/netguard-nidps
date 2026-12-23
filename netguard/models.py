"""The three contracts every NetGuard module codes against.

1. PacketSummary  - what the decoder hands to the detector (one per packet).
2. Alert          - what the detector hands to the responder, database and dashboard
                    (the Appendix B format of the proposal, plus id / rule_id / block_key).
3. Event          - what goes out to the dashboard over the WebSocket.

Keeping these small and stable is what lets five people build five modules in parallel.
"""

from __future__ import annotations

import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any


class Severity(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


# Risk points each alert adds to the attacker's danger score (proposal section 4.4).
SEVERITY_POINTS: dict[Severity, int] = {
    Severity.LOW: 10,
    Severity.MEDIUM: 25,
    Severity.HIGH: 40,
    Severity.CRITICAL: 70,
}


@dataclass(slots=True)
class PacketSummary:
    """Every header field the detection rules need, and nothing more.

    ts is the packet's own capture time (pkt.time), never time.time(), so replaying a
    pcap produces exactly the same alerts every run.
    """

    ts: float
    length: int
    proto: str  # "ARP" | "ICMP" | "TCP" | "UDP" | "IP" | "OTHER"
    iface: str | None = None
    src_mac: str | None = None
    dst_mac: str | None = None
    src_ip: str | None = None
    dst_ip: str | None = None
    ttl: int | None = None
    ip_id: int | None = None  # IP identification: tells two copies of one routed packet apart
    sport: int | None = None
    dport: int | None = None
    # TCP flags in Scapy order (F S R P A U E C N), e.g. "S", "SA", "A", "F", "", "FPU".
    tcp_flags: str | None = None
    icmp_type: int | None = None
    arp_op: int | None = None  # 1 = who-has (request), 2 = is-at (reply)
    arp_psrc: str | None = None  # IP the ARP sender claims to own
    arp_hwsrc: str | None = None  # MAC the ARP sender claims for that IP
    arp_pdst: str | None = None
    dns_qname: str | None = None
    payload: bytes = b""

    @property
    def flags(self) -> str:
        """TCP flags without the three ECN bits (E = ECE, C = CWR, N = NS / AccECN).

        ECN only signals congestion; it does not change what a packet *is*. Clients may send
        their SYN as "SEC", and an attacker can add E/C/N on purpose so that a check like
        `tcp_flags == "S"` misses the scan. Rules compare `p.flags` instead.
        """
        return "".join(c for c in (self.tcp_flags or "") if c not in "ECN")

    def describe(self) -> str:
        """One readable line, e.g. 'TCP 10.0.0.5:51234 -> 93.184.216.34:443 [S] 60 B'
        (printed by `netguard run --show-packets`)."""
        if self.proto == "ARP":
            op = "reply" if self.arp_op == 2 else "request"
            return f"ARP {op}: {self.arp_psrc} is at {self.arp_hwsrc} (asking for {self.arp_pdst})"
        src, dst = self.src_ip or "?", self.dst_ip or "?"
        if self.sport is not None:
            src, dst = f"{src}:{self.sport}", f"{dst}:{self.dport}"
        extra = ""
        if self.proto == "TCP":
            extra = f" [{self.tcp_flags or 'no flags'}]"
        elif self.proto == "ICMP":
            extra = f" type {self.icmp_type}"
        if self.dns_qname:
            extra += f" DNS query {self.dns_qname}"
        return f"{self.proto} {src} -> {dst}{extra} {self.length} B"


@dataclass(slots=True)
class Alert:
    """One detected attack. to_dict() is the JSON shown in Appendix B."""

    ts: float
    rule_id: str
    attack: str
    layer: str
    severity: Severity
    src_ip: str | None
    dst_ip: str | None
    evidence: str
    # What to block: "ip:198.51.100.50" or "mac:02:42:ac:10:00:14". None = alert only.
    block_key: str | None
    src_mac: str | None = None
    risk_score: int = 0
    action: str = "ALERT"
    cisco_acl: str | None = None
    id: str = field(default_factory=lambda: uuid.uuid4().hex)

    @property
    def time(self) -> str:
        return datetime.fromtimestamp(self.ts).isoformat(timespec="seconds")

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["severity"] = self.severity.value
        d["time"] = self.time
        return d


def ip_key(ip: str) -> str:
    return f"ip:{ip}"


def mac_key(mac: str) -> str:
    return f"mac:{mac.lower()}"


def split_key(key: str) -> tuple[str, str]:
    """'ip:1.2.3.4' -> ('ip', '1.2.3.4'). Raises ValueError for anything else."""
    kind, _, value = key.partition(":")
    if kind not in ("ip", "mac") or not value:
        raise ValueError(f"bad block key: {key!r}")
    return kind, value


def event(kind: str, data: Any) -> dict[str, Any]:
    """A WebSocket message: {"type": "alert" | "block" | "unblock" | "tick", "data": ...}."""
    return {"type": kind, "data": data}
