"""DNS tunnelling (L7, COULD).

Networking idea: DNS queries are almost never blocked, so malware can hide data inside the
name it asks for, e.g. "aGVsbG8gd29ybGQgc2VjcmV0.data.evil.com". Real names are short and
made of words; tunnelled names are long and look random.

Rule: a query name longer than `max_name_length`, or a label at least `entropy_min_label`
characters long whose Shannon entropy (bits per character, a measure of randomness) is
above `entropy_threshold`.

Reverse lookups (".in-addr.arpa" for IPv4, ".ip6.arpa" for IPv6) are skipped: an IPv6 reverse
name is 32 single hex digits and always about 72 characters long, and every computer on an
IPv6 network sends them (e.g. mDNS). They carry no free text, so they cannot hide data.
"""

from __future__ import annotations

import math
from collections import Counter

from ...models import Alert, PacketSummary
from .base import Rule

REVERSE_ZONES = (".in-addr.arpa", ".ip6.arpa")
LOCAL_ZONES = (".local",)  # mDNS service names (RFC 6762): LAN device names, never leave the link


def shannon_entropy(text: str) -> float:
    """Average bits of information per character: 0 for "aaaa", about 2.5-3.3 for English
    words, up to log2(36) = 5.2 for random letters and digits."""
    if not text:
        return 0.0
    counts = Counter(text)
    n = len(text)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


class DnsTunnelRule(Rule):
    rule_id = "dns_tunnel"
    attack = "DNS Tunnelling"
    layer = "Application (L7)"
    priority = "COULD"

    def __init__(self, cfg) -> None:
        super().__init__(cfg)
        self.max_len = int(cfg.get("max_name_length", 60))
        self.min_label = int(cfg.get("entropy_min_label", 20))
        self.threshold = float(cfg.get("entropy_threshold", 3.8))

    def process(self, p: PacketSummary) -> list[Alert]:
        name = p.dns_qname
        if not name or name.lower().endswith(REVERSE_ZONES + LOCAL_ZONES) or p.dport == 5353:
            return []
        reason = None
        if len(name) > self.max_len:
            reason = f"query name is {len(name)} characters (limit {self.max_len})"
        else:
            for label in name.split("."):
                if len(label) >= self.min_label:
                    h = shannon_entropy(label.lower())
                    if h > self.threshold:
                        reason = f"random-looking label ({h:.2f} bits/char)"
                        break
        if not reason:
            return []
        shown = name if len(name) <= 70 else name[:67] + "..."
        return [self.alert(p, f"{reason}: {shown}")]
