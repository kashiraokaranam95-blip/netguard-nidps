"""Capture: put the network card(s) in promiscuous mode and receive every packet.

How it works, in two threads:

  Scapy capture thread                 "detector" thread
  --------------------                 -----------------
  packet arrives -> _enqueue()  --->   queue  --->  _work() -> on_packet(packet)
  (only counts it and queues it)                    (decode + detect + respond: the slow part)

The capture thread never waits for the slow work, so a flood of packets does not make Scapy
miss packets (the proposal's answer to "Scapy drops packets during floods"). If the queue is
ever full, the packet is counted in `dropped` instead of blocking capture.

Capturing needs root (sudo) on Linux. If capture cannot start (wrong interface, no permission)
start() raises CaptureError with the reason. If it stops later (e.g. the Wi-Fi card goes away),
`alive` becomes False and `error` says why; the dashboard and the terminal show it.
"""

from __future__ import annotations

import logging
import queue
import threading
import time
from collections.abc import Callable

from scapy.packet import Packet
from scapy.sendrecv import AsyncSniffer

log = logging.getLogger("netguard.capture")


START_TIMEOUT = 5.0  # seconds to wait for Scapy to open the interface


class CaptureError(RuntimeError):
    """Packet capture could not start or has stopped."""


def default_interface() -> str:
    """The interface the computer uses for its default route (e.g. wlp0s20f3 or eth0)."""
    from scapy.config import conf

    return str(conf.iface)


def available_interfaces() -> list[str]:
    from scapy.interfaces import get_if_list

    return list(get_if_list())


class Sniffer:
    def __init__(
        self,
        ifaces: list[str],
        on_packet: Callable[[Packet], None],
        bpf: str = "ip or arp",
        queue_size: int = 200_000,
    ) -> None:
        self.ifaces = ifaces
        self.bpf = bpf  # kernel-level filter: only IPv4 and ARP packets reach Python
        self.on_packet = on_packet
        self.queue: queue.Queue[Packet] = queue.Queue(maxsize=queue_size)
        self.captured = 0
        self.dropped = 0
        self._stop = threading.Event()
        self._sniffer: AsyncSniffer | None = None
        self._worker: threading.Thread | None = None

    def _enqueue(self, pkt: Packet) -> None:
        """Runs in Scapy's capture thread for every packet: keep it tiny."""
        self.captured += 1
        try:
            self.queue.put_nowait(pkt)
        except queue.Full:
            self.dropped += 1

    def _work(self) -> None:
        """Runs in the detector thread: take packets off the queue and analyse them."""
        while not self._stop.is_set():
            try:
                pkt = self.queue.get(timeout=0.2)
            except queue.Empty:
                continue
            try:
                self.on_packet(pkt)
            except Exception:  # one bad packet must never stop the IDS
                log.exception("error while handling packet")

    def start(self) -> None:
        log.info("sniffing on %s (filter %r)", ", ".join(self.ifaces), self.bpf)
        self._worker = threading.Thread(target=self._work, name="detector", daemon=True)
        self._worker.start()
        started = threading.Event()
        self._sniffer = AsyncSniffer(
            iface=self.ifaces if len(self.ifaces) > 1 else self.ifaces[0],
            filter=self.bpf,
            prn=self._enqueue,
            store=False,  # do not keep packets in memory after they are queued
            started_callback=started.set,  # Scapy calls this once the interface is open
        )
        self._sniffer.start()
        # Scapy opens the interface in its own thread: wait until it either reports "started" or
        # fails (thread ends with an exception), at most START_TIMEOUT seconds.
        deadline = time.monotonic() + START_TIMEOUT
        while not started.is_set() and self.alive and time.monotonic() < deadline:
            started.wait(0.05)
        if not started.is_set() or not self.alive:
            reason = self.error or "unknown error"
            self.stop()
            raise CaptureError(f"cannot capture on {', '.join(self.ifaces)}: {reason}")

    @property
    def alive(self) -> bool:
        """True while Scapy's capture thread is running without an error."""
        s = self._sniffer
        return bool(s and s.thread and s.thread.is_alive() and getattr(s, "exception", None) is None)

    @property
    def error(self) -> str | None:
        """Why capture failed or stopped (Scapy's exception message), else None."""
        exc = getattr(self._sniffer, "exception", None)
        return str(exc) if exc is not None else None

    def stop(self) -> None:
        if self._sniffer is not None:
            try:
                self._sniffer.stop()
            except Exception:
                log.debug("sniffer already stopped", exc_info=True)
        self._stop.set()
        if self._worker is not None:
            self._worker.join(timeout=2)
            if self._worker.is_alive():  # e.g. stuck in an iptables call: say so, don't hide it
                log.warning("detector thread still busy after 2 s; %d queued packets discarded",
                            self.queue.qsize())

    @property
    def backlog(self) -> int:
        return self.queue.qsize()
