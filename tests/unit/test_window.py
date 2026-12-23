from netguard.detect.window import DistinctCounter, SlidingCounter


def test_sliding_counter_forgets_old_events():
    c = SlidingCounter(window=1.0)
    assert [c.add("a", t) for t in (0.0, 0.5, 0.9)] == [1, 2, 3]
    assert c.add("a", 1.6) == 2  # 0.0 and 0.5 have left the window
    assert c.count("a", 10.0) == 0


def test_distinct_counter_counts_unique_values():
    d = DistinctCounter(window=5.0)
    for t, port in [(0, 22), (1, 22), (2, 80), (3, 443)]:
        n = d.add("src", port, t)
    assert n == 3
    assert d.add("src", 8080, 7.5) == 2  # only 443 (t=3) and 8080 remain


def test_prune_limits_memory():
    c = SlidingCounter(window=1.0, max_keys=10)
    for i in range(10):
        c.add(i, 0.0)
    c.add("new", 5.0)  # triggers prune of the stale keys
    assert len(c._events) == 1
