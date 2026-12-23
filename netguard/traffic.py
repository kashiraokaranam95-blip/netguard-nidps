"""Per-second traffic counters for the dashboard's live chart (packets per second by protocol).

Only the totals of each second are pushed and stored, never individual packets: during a
SYN flood that is 1 message per second instead of thousands.
"""

from __future__ import annotations

import threading
from collections import Counter, deque

PROTOCOLS = ("TCP", "UDP", "ICMP", "ARP", "OTHER")


class TrafficStats:
    def __init__(self, history_seconds: int = 300) -> None:
        self._lock = threading.Lock()
        self._current = Counter()
        self._bytes = 0
        self.total_packets = 0
        self.total_bytes = 0
        self.history: deque[dict] = deque(maxlen=history_seconds)

    def add(self, proto: str, length: int) -> None:
        proto = proto if proto in PROTOCOLS else "OTHER"
        with self._lock:
            self._current[proto] += 1
            self._bytes += length
            self.total_packets += 1
            self.total_bytes += length

    def roll(self, second: int) -> dict:
        """Close the current second and return its row."""
        with self._lock:
            counts = {p: self._current.get(p, 0) for p in PROTOCOLS}
            row = {"ts": second, "counts": counts, "bytes": self._bytes, "packets": sum(counts.values())}
            self._current = Counter()
            self._bytes = 0
            self.history.append(row)
            return row
