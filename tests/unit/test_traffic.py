"""Unit and edge-case tests for ``netguard.traffic.TrafficStats``.

The dashboard chart depends on one aggregated row per second, so
these pin the roll-over reset, unknown-protocol bucketing, the
bounded history and the running totals under concurrency.
"""

from __future__ import annotations

import threading

from netguard.traffic import PROTOCOLS, TrafficStats


def test_empty_roll_returns_zero_row() -> None:
    stats = TrafficStats()
    row = stats.roll(100)
    assert row["ts"] == 100
    assert row["packets"] == 0
    assert row["bytes"] == 0
    assert row["counts"] == {p: 0 for p in PROTOCOLS}


def test_roll_aggregates_by_protocol() -> None:
    stats = TrafficStats()
    stats.add("TCP", 60)
    stats.add("TCP", 40)
    stats.add("UDP", 100)
    row = stats.roll(101)
    assert row["counts"]["TCP"] == 2
    assert row["counts"]["UDP"] == 1
    assert row["packets"] == 3
    assert row["bytes"] == 200


def test_unknown_and_lowercase_protocols_bucket_as_other() -> None:
    stats = TrafficStats()
    stats.add("GRE", 50)
    stats.add("tcp", 50)
    row = stats.roll(102)
    assert row["counts"]["OTHER"] == 2
    assert row["counts"]["TCP"] == 0


def test_roll_resets_current_second_but_keeps_totals() -> None:
    stats = TrafficStats()
    stats.add("ICMP", 84)
    stats.roll(103)
    second = stats.roll(104)
    assert second["packets"] == 0
    assert stats.total_packets == 1
    assert stats.total_bytes == 84
    assert [row["ts"] for row in stats.history] == [103, 104]


def test_history_is_bounded() -> None:
    stats = TrafficStats(history_seconds=3)
    for second in range(5):
        stats.roll(second)
    assert len(stats.history) == 3
    assert [row["ts"] for row in stats.history] == [2, 3, 4]


def test_zero_length_packets_still_count() -> None:
    stats = TrafficStats()
    stats.add("ARP", 0)
    row = stats.roll(105)
    assert row["counts"]["ARP"] == 1
    assert row["bytes"] == 0


def test_concurrent_adds_are_not_lost() -> None:
    stats = TrafficStats()

    def worker() -> None:
        for _ in range(250):
            stats.add("TCP", 10)

    threads = [threading.Thread(target=worker) for _ in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert stats.total_packets == 1000
    assert stats.total_bytes == 10_000
    assert stats.roll(106)["counts"]["TCP"] == 1000
