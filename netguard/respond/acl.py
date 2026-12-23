"""Cisco ACL generator: the router-level version of NetGuard's block.

The whole list is regenerated every time. Appending a new `deny` to an existing list would
put it *after* `permit ip any any`, where the router never reaches it (Gaps table #2).
Removing and re-creating the named list keeps every deny above the final permit.

The ACL sits on R2's outside interface (inbound from the ISP), so it can only stop hosts
*outside* the campus. Internal attackers (e.g. a DNS-tunnelling office PC) are listed as a
comment instead: they are stopped by iptables in the lab, and by the switch/R1 in a real network.
"""

from __future__ import annotations

import ipaddress
from datetime import UTC, datetime


class AclGenerator:
    def __init__(self, name: str = "NETGUARD-BLOCK", router: str = "R2",
                 interface: str = "GigabitEthernet0/1", internal: list[str] | None = None) -> None:
        self.name = name
        self.router = router
        self.interface = interface
        self.internal = [ipaddress.ip_network(n, strict=False) for n in (internal or ["172.16.0.0/24"])]

    def is_external(self, ip: str) -> bool:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return addr.version == 4 and not any(addr in net for net in self.internal)

    @staticmethod
    def deny_line(ip: str) -> str:
        return f"deny ip host {ip} any"

    def full_config(self, entries: list[tuple[str, str]], now: float | None = None) -> str:
        """entries: (ip, reason) for every blocked IP. Returns text ready to paste into R2."""
        stamp = datetime.fromtimestamp(now, tz=UTC).strftime("%Y-%m-%d %H:%M:%S UTC") if now else ""
        seen: set[str] = set()
        unique: list[tuple[str, str]] = []
        for ip, reason in entries:
            if ip not in seen:
                seen.add(ip)
                unique.append((ip, reason))
        external = [(ip, r) for ip, r in unique if self.is_external(ip)]
        internal = [(ip, r) for ip, r in unique if not self.is_external(ip)]
        lines = [f"! NetGuard ACL for {self.router}, {len(external)} blocked host(s) {stamp}".rstrip()]
        for ip, reason in external:
            lines.append(f"! {ip}: {reason}")
        for ip, reason in internal:
            lines.append(f"! internal {ip} not in edge ACL (blocked by iptables): {reason}")
        entries = external
        lines += [
            "enable",
            "configure terminal",
            f"no ip access-list extended {self.name}",
            f"ip access-list extended {self.name}",
        ]
        lines += [f" {self.deny_line(ip)}" for ip, _ in entries]
        lines += [
            " permit ip any any",
            " exit",
            f"interface {self.interface}",
            f" ip access-group {self.name} in",
            " end",
            f"show access-lists {self.name}",
        ]
        return "\n".join(lines)
