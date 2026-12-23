import threading
import time

import pytest

from netguard.capture import sniffer as sniffer_mod
from netguard.capture.sniffer import CaptureError, Sniffer


class _FakeAsyncSniffer:
    def __init__(self, *, iface, filter, prn, store, started_callback):
        self.iface = iface
        self.filter = filter
        self.prn = prn
        self.store = store
        self.started_callback = started_callback
        self.exception = None
        self.stopped = False
        self._done = threading.Event()
        self.thread: threading.Thread | None = None

    def start(self) -> None:
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def _run(self) -> None:
        if self.started_callback:
            self.started_callback()
        self._done.wait(timeout=2.0)

    def stop(self) -> None:
        self.stopped = True
        self._done.set()
        if self.thread is not None:
            self.thread.join(timeout=1.0)


def test_enqueue_counts_captured_dropped_and_backlog() -> None:
    s = Sniffer(["eth0"], lambda _p: None, queue_size=2)
    s._enqueue("p1")
    s._enqueue("p2")
    s._enqueue("p3")
    assert s.captured == 3
    assert s.dropped == 1
    assert s.backlog == 2


def test_worker_continues_when_callback_raises() -> None:
    seen: list[str] = []

    def handler(pkt) -> None:
        if pkt == "bad":
            raise ValueError("malformed packet")
        seen.append(pkt)

    s = Sniffer(["eth0"], handler)
    s._worker = threading.Thread(target=s._work, daemon=True)
    s._worker.start()
    s._enqueue("bad")
    s._enqueue("good")

    deadline = time.monotonic() + 2.0
    while "good" not in seen and time.monotonic() < deadline:
        time.sleep(0.01)
    s.stop()
    assert seen == ["good"]


def test_start_and_stop_single_and_multi_iface(monkeypatch) -> None:
    created: list[_FakeAsyncSniffer] = []

    def factory(**kwargs):
        inst = _FakeAsyncSniffer(**kwargs)
        created.append(inst)
        return inst

    monkeypatch.setattr(sniffer_mod, "AsyncSniffer", factory)

    delivered: list[str] = []
    s1 = Sniffer(["ng-inet"], delivered.append)
    s1.start()
    try:
        assert created[-1].iface == "ng-inet"
        assert created[-1].store is False
        assert s1.alive is True
        assert s1.error is None
        created[-1].prn("pkt-1")
        deadline = time.monotonic() + 2.0
        while not delivered and time.monotonic() < deadline:
            time.sleep(0.01)
        assert delivered == ["pkt-1"]
    finally:
        s1.stop()
    assert created[-1].stopped is True

    s2 = Sniffer(["ng-inet", "ng-dmz"], lambda _p: None)
    s2.start()
    try:
        assert created[-1].iface == ["ng-inet", "ng-dmz"]
    finally:
        s2.stop()


def test_start_raises_capture_error_with_sniffer_exception(monkeypatch) -> None:
    class _FailingSniffer(_FakeAsyncSniffer):
        def _run(self) -> None:
            self.exception = PermissionError("Operation not permitted")

    monkeypatch.setattr(sniffer_mod, "AsyncSniffer", _FailingSniffer)
    s = Sniffer(["eth0"], lambda _p: None)
    with pytest.raises(CaptureError, match="Operation not permitted"):
        s.start()


def test_start_raises_capture_error_on_timeout(monkeypatch) -> None:
    class _HungSniffer(_FakeAsyncSniffer):
        def _run(self) -> None:
            self._done.wait(timeout=2.0)

    monkeypatch.setattr(sniffer_mod, "START_TIMEOUT", 0.05)
    monkeypatch.setattr(sniffer_mod, "AsyncSniffer", _HungSniffer)
    s = Sniffer(["eth0"], lambda _p: None)
    with pytest.raises(CaptureError, match="unknown error"):
        s.start()
