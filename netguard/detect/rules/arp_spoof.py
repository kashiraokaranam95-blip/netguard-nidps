"""ARP spoofing (L2, MUST).

Networking idea: inside one LAN, hosts find each other's MAC address with ARP
("who has 172.16.0.1? tell 172.16.0.10" / "172.16.0.1 is at aa:bb:..", RFC 826). ARP has no
authentication, so an attacker can keep sending "172.16.0.1 is at <my MAC>" and the victim
then sends its gateway traffic to the attacker (man in the middle).

Rule 1: remember which MAC owns each IP. If an ARP packet claims a known IP for a different
MAC, raise an alert.
Rule 2: one MAC that recently owned one IP suddenly claims a second IP (typically the
gateway). On one LAN a normal PC has one address, so this is impersonation, even when NetGuard
never saw the real owner of the claimed IP. Static bindings (configured, plus the gateway address of every bridge
NetGuard sniffs) never change. Learned bindings may move to a new MAC only after
`relearn_after_s` seconds of silence, so a restarted container does not cause endless alerts.

Speed and memory: the table is also kept backwards (MAC -> its IPs), so "which IPs does this
MAC own?" is one lookup instead of a scan of the whole table. A flood of fake claims (a new
random IP and MAC in every packet) used to slow the rule to a few hundred packets per second
and grow the table forever; now the table holds at most MAX_BINDINGS entries and forgets the
learned ones that have been silent longest. Static bindings are never forgotten.

Prevention: the spoofer is lying about its IP, so blocking by IP would block the innocent
owner. NetGuard blocks the attacker's MAC instead, and there is no Cisco ACL for it (ACLs work
at L3). The switch-level defence is port-security / Dynamic ARP Inspection (see packet-tracer/).
"""

from __future__ import annotations

from dataclasses import dataclass

from ...models import Alert, PacketSummary, mac_key
from .base import Rule

IGNORED_IPS = {"0.0.0.0"}  # ARP probes (RFC 5227) use sender IP 0.0.0.0
MAX_BINDINGS = 50_000  # memory guard, like the sliding windows' max_keys


@dataclass
class Binding:
    mac: str
    last_seen: float
    static: bool = False


class ArpSpoofRule(Rule):
    rule_id = "arp_spoof"
    attack = "ARP Spoofing"
    layer = "Data Link (L2)"

    def __init__(self, cfg, extra_static: dict[str, str] | None = None,
                 max_bindings: int = MAX_BINDINGS) -> None:
        super().__init__(cfg)
        self.relearn_after = float(cfg.get("relearn_after_s", 300))
        self.multi_ip_window = float(cfg.get("multi_ip_window_s", 60))
        self.max_bindings = max_bindings
        self.table: dict[str, Binding] = {}  # IP -> the MAC that owns it
        self.ips_of: dict[str, dict[str, None]] = {}  # MAC -> its IPs (the same table, read backwards)
        static = dict(cfg.get("static_bindings") or {})
        static.update(extra_static or {})
        for ip, mac in static.items():
            self._bind(str(ip), str(mac).lower(), 0.0, static=True)

    def process(self, p: PacketSummary) -> list[Alert]:
        if p.proto != "ARP" or not p.arp_psrc or not p.arp_hwsrc or p.arp_psrc in IGNORED_IPS:
            return []
        ip, mac = p.arp_psrc, p.arp_hwsrc
        known = self.table.get(ip)
        if known is None:
            owner = next((i for i in self.ips_of.get(mac, ())
                          if not self.table[i].static and p.ts - self.table[i].last_seen <= self.multi_ip_window),
                         None)
            if owner is None:
                self._bind(ip, mac, p.ts)
                return []
            return [self.alert(p, f"{mac} (owner of {owner}) now also claims to be {ip}",
                               src_ip=owner, dst_ip=p.arp_pdst, src_mac=mac, block_key=mac_key(mac))]
        if known.mac == mac:
            known.last_seen = p.ts
            return []
        if not known.static and p.ts - known.last_seen > self.relearn_after:
            self._bind(ip, mac, p.ts)  # old owner silent for long: legitimate change
            return []
        kind = "reply" if p.arp_op == 2 else "request"
        # The attacker's own IP, if it ever announced itself honestly; otherwise only its MAC is known.
        real_ip = next((i for i in self.ips_of.get(mac, ()) if i != ip), None)
        evidence = f"ARP {kind} claims {ip} is at {mac}, but it belongs to {known.mac}"
        if known.static:
            evidence += " (static)"
        # Blocked by MAC, not IP: the IP in the packet is the victim's, the MAC is the liar's.
        return [self.alert(p, evidence, src_ip=real_ip, dst_ip=p.arp_pdst, src_mac=mac, block_key=mac_key(mac))]

    def _bind(self, ip: str, mac: str, ts: float, static: bool = False) -> None:
        """Write "ip is at mac" into the table and into the MAC -> IPs index."""
        old = self.table.get(ip)
        if old is not None:
            self._unindex(ip, old.mac)
        elif len(self.table) >= self.max_bindings:
            self._make_room(ts)
        self.table[ip] = Binding(mac, ts, static)
        self.ips_of.setdefault(mac, {})[ip] = None

    def _unindex(self, ip: str, mac: str) -> None:
        ips = self.ips_of.get(mac)
        if ips is not None:
            ips.pop(ip, None)
            if not ips:
                del self.ips_of[mac]

    def _make_room(self, now: float) -> None:
        """The table is full (a flood of fake claims). Forget the learned bindings that have been
        silent longest: every one silent for more than `relearn_after_s`, and at least 10% of the
        table, so this sort runs rarely. Static bindings stay."""
        learned = sorted((b.last_seen, i) for i, b in self.table.items() if not b.static)
        silent = sum(1 for seen, _ in learned if now - seen > self.relearn_after)
        for _, i in learned[: max(silent, self.max_bindings // 10, 1)]:
            self._unindex(i, self.table.pop(i).mac)
