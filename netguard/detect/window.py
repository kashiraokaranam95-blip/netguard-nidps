"""Sliding-window counters: "how many X did this source do in the last N seconds?"

Threshold detection (proposal section 2.4) is just this: keep recent events per key,
forget the ones older than the window, and compare the count with a limit.
Times are packet timestamps, so the same pcap always gives the same counts.
"""

from __future__ import annotations

import itertools
from collections import Counter, deque
from collections.abc import Hashable


class SlidingCounter:
    """Counts events per key within the last `window` seconds."""

    def __init__(self, window: float, max_keys: int = 50_000) -> None:
        self.window = window
        self.max_keys = max_keys
        self._events: dict[Hashable, deque[float]] = {}

    def add(self, key: Hashable, ts: float) -> int:
        q = self._events.get(key)
        if q is None:
            if len(self._events) >= self.max_keys:
                self.prune(ts)
            q = self._events[key] = deque()
        if q and ts < q[-1] - self.window:  # clock stepped back: old stamps would never expire
            q.clear()
        q.append(ts)
        cutoff = ts - self.window
        while q and q[0] <= cutoff:
            q.popleft()
        return len(q)

    def count(self, key: Hashable, now: float) -> int:
        q = self._events.get(key)
        if not q:
            return 0
        cutoff = now - self.window
        while q and q[0] <= cutoff:
            q.popleft()
        return len(q)

    def reset(self, key: Hashable) -> None:
        self._events.pop(key, None)

    def prune(self, now: float) -> None:
        cutoff = now - self.window
        for key in [k for k, q in self._events.items() if not q or q[-1] <= cutoff]:
            del self._events[key]
        if len(self._events) >= self.max_keys:  # all keys live (spoofed flood): drop oldest 10%
            for key in list(itertools.islice(self._events, max(1, self.max_keys // 10))):
                del self._events[key]


class DistinctCounter:
    """Counts how many *different* values a key touched within the last `window` seconds
    (e.g. different ports one source probed)."""

    def __init__(self, window: float, max_keys: int = 50_000) -> None:
        self.window = window
        self.max_keys = max_keys
        self._events: dict[Hashable, deque[tuple[float, Hashable]]] = {}
        self._counts: dict[Hashable, Counter] = {}

    def add(self, key: Hashable, value: Hashable, ts: float) -> int:
        q = self._events.get(key)
        if q is None:
            if len(self._events) >= self.max_keys:
                self.prune(ts)
            q = self._events[key] = deque()
            self._counts[key] = Counter()
        counts = self._counts[key]
        if q and ts < q[-1][0] - self.window:  # clock stepped back
            q.clear()
            counts.clear()
        q.append((ts, value))
        counts[value] += 1
        cutoff = ts - self.window
        while q and q[0][0] <= cutoff:
            _, old = q.popleft()
            counts[old] -= 1
            if counts[old] <= 0:
                del counts[old]
        return len(counts)

    def count(self, key: Hashable, now: float) -> int:
        q = self._events.get(key)
        if not q:
            return 0
        counts, cutoff = self._counts[key], now - self.window
        while q and q[0][0] <= cutoff:
            _, old = q.popleft()
            counts[old] -= 1
            if counts[old] <= 0:
                del counts[old]
        return len(counts)

    def values(self, key: Hashable) -> list[Hashable]:
        return list(self._counts.get(key, ()))

    def reset(self, key: Hashable) -> None:
        self._events.pop(key, None)
        self._counts.pop(key, None)

    def prune(self, now: float) -> None:
        cutoff = now - self.window
        for key in [k for k, q in self._events.items() if not q or q[-1][0] <= cutoff]:
            del self._events[key]
            del self._counts[key]
        if len(self._events) >= self.max_keys:
            for key in list(itertools.islice(self._events, max(1, self.max_keys // 10))):
                del self._events[key]
                del self._counts[key]
