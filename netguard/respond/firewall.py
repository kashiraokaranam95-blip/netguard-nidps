"""Linux firewall blocking with iptables.

All NetGuard rules live in their own chain (NETGUARD), jumped to from the top of DOCKER-USER
(the chain Docker evaluates first for traffic between containers). That makes cleanup safe and
complete: `iptables -F NETGUARD` removes every block and touches nothing else.

  block ip  -> iptables -I NETGUARD 1 -s 198.51.100.50 -j DROP
  block mac -> iptables -I NETGUARD 1 -m mac --mac-source 02:42:ac:10:00:14 -j DROP

Without root (development, CI, a Windows laptop) the DryRun backend only records and logs the
commands, so the rest of NetGuard behaves exactly the same.
"""

from __future__ import annotations

import ipaddress
import logging
import os
import re
import shutil
import subprocess
import threading
from dataclasses import dataclass

from ..models import split_key

log = logging.getLogger("netguard.firewall")
_MAC_RE = re.compile(r"^[0-9a-f]{2}(?::[0-9a-f]{2}){5}$", re.IGNORECASE)


@dataclass
class BlockRecord:
    key: str
    reason: str
    blocked_at: float
    expires_at: float
    alert_id: str | None = None

    def to_dict(self) -> dict:
        kind, value = split_key(self.key)
        return {"key": self.key, "kind": kind, "value": value, "reason": self.reason,
                "blocked_at": self.blocked_at, "expires_at": self.expires_at,
                "alert_id": self.alert_id}


class DryRunBackend:
    name = "dry-run"

    def __init__(self) -> None:
        self.commands: list[list[str]] = []

    def run(self, args: list[str], check: bool = True) -> bool:
        self.commands.append(args)
        if "-C" in args:  # "does this rule exist?" - pretend not, so setup shows the full command list
            return False
        log.info("[dry-run] %s", " ".join(args))
        return True


class IptablesBackend:
    name = "iptables"

    def __init__(self, binary: str = "iptables", timeout: float = 5.0) -> None:
        self.binary = shutil.which(binary) or binary
        self.timeout = timeout

    def run(self, args: list[str], check: bool = True) -> bool:
        cmd = [self.binary, "-w", *args[1:]] if args and args[0] == "iptables" else args
        try:
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=self.timeout)
        except subprocess.TimeoutExpired:
            log.error("command timed out after %.1fs: %s", self.timeout, " ".join(cmd))
            return False
        if res.returncode != 0 and check:
            log.error("command failed: %s: %s", " ".join(cmd), res.stderr.strip())
        return res.returncode == 0


def make_backend(mode: str):
    if mode == "dry-run":
        return DryRunBackend()
    if mode == "iptables":
        return IptablesBackend()
    # auto
    if hasattr(os, "geteuid") and os.geteuid() == 0 and shutil.which("iptables"):
        return IptablesBackend()
    log.warning("not running as root: firewall in dry-run mode (commands are only printed)")
    return DryRunBackend()


class Firewall:
    def __init__(self, backend=None, chain: str = "NETGUARD",
                 parent_chains: list[str] | None = None) -> None:
        self.backend = backend or DryRunBackend()
        self.chain = chain
        self.parent_chains = parent_chains if parent_chains is not None else ["DOCKER-USER"]
        self.blocks: dict[str, BlockRecord] = {}
        self._lock = threading.Lock()

    @property
    def mode(self) -> str:
        return self.backend.name

    @staticmethod
    def _normalize_key(key: str) -> str:
        return f"mac:{key[4:].lower()}" if key.startswith("mac:") else key

    @staticmethod
    def _match(key: str) -> list[str]:
        kind, value = split_key(key)
        if kind == "ip":
            ipaddress.ip_address(value)
            return ["-s", value]
        if not _MAC_RE.match(value):
            raise ValueError(f"bad mac address: {value!r}")
        return ["-m", "mac", "--mac-source", value.lower()]

    def setup(self) -> None:
        """Create the NETGUARD chain (empty) and jump to it from the top of each parent chain."""
        b = self.backend
        if not b.run(["iptables", "-N", self.chain], check=False):
            b.run(["iptables", "-F", self.chain])
        for parent in self.parent_chains:
            if not b.run(["iptables", "-C", parent, "-j", self.chain], check=False):
                b.run(["iptables", "-I", parent, "1", "-j", self.chain])

    def teardown(self) -> None:
        b = self.backend
        b.run(["iptables", "-F", self.chain], check=False)
        for parent in self.parent_chains:
            b.run(["iptables", "-D", parent, "-j", self.chain], check=False)
        b.run(["iptables", "-X", self.chain], check=False)
        with self._lock:
            self.blocks.clear()

    def is_blocked(self, key: str) -> bool:
        key = self._normalize_key(key)
        with self._lock:
            return key in self.blocks

    def block(self, key: str, reason: str, now: float, ttl: float, alert_id: str | None = None
              ) -> BlockRecord | None:
        key = self._normalize_key(key)
        match = self._match(key)
        with self._lock:
            if key in self.blocks:
                return None
            ok = self.backend.run(["iptables", "-I", self.chain, "1", *match, "-j", "DROP"])
            if not ok:
                return None
            rec = BlockRecord(key, reason, now, now + ttl, alert_id)
            self.blocks[key] = rec
            log.warning("BLOCKED %s (%s)", key, reason)
            return rec

    def unblock(self, key: str) -> BlockRecord | None:
        key = self._normalize_key(key)
        with self._lock:
            rec = self.blocks.pop(key, None)
            if rec is None:
                return None
            self.backend.run(["iptables", "-D", self.chain, *self._match(key), "-j", "DROP"], check=False)
            log.warning("unblocked %s", key)
            return rec

    def expired(self, now: float) -> list[str]:
        with self._lock:
            return [k for k, r in self.blocks.items() if r.expires_at <= now]

    def list(self) -> list[BlockRecord]:
        with self._lock:
            return sorted(self.blocks.values(), key=lambda r: r.blocked_at, reverse=True)
