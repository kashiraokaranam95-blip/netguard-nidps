"""Host-as-Router live topology metadata and fast flow aggregation for the dashboard.

Keeps per-250ms aggregated flows (src_node, dst_node, proto, verdict) so the dashboard can
animate real packets moving through the Host Router + NetGuard IDPS without ever flooding
the WebSocket during SYN/ICMP floods.
"""

from __future__ import annotations

import ipaddress
import threading
import time
from collections import OrderedDict, deque
from dataclasses import dataclass
from typing import Any

from .config import Config
from .models import Alert, PacketSummary

PROTOCOLS = ("TCP", "UDP", "ICMP", "ARP", "OTHER")
VERDICT_RANK = {"normal": 0, "alert": 1, "blocked": 2}

DEFAULT_LAB_ZONES: dict[str, dict[str, str]] = {
    "inet": {
        "id": "inet",
        "label": "Internet",
        "iface": "ng-inet",
        "subnet": "198.51.100.0/24",
        "gateway": "198.51.100.1",
    },
    "office": {
        "id": "office",
        "label": "Office LAN · VLAN 10",
        "iface": "ng-office",
        "subnet": "172.16.0.0/26",
        "gateway": "172.16.0.1",
    },
    "dmz": {
        "id": "dmz",
        "label": "Server DMZ · VLAN 20",
        "iface": "ng-dmz",
        "subnet": "172.16.0.64/28",
        "gateway": "172.16.0.65",
    },
}

DEFAULT_LAB_NODES: tuple[dict[str, Any], ...] = (
    {"id": "198.51.100.50", "name": "Attacker", "role": "attacker", "zone": "inet", "ip": "198.51.100.50", "services": []},
    {"id": "172.16.0.10", "name": "Client", "role": "client", "zone": "office", "ip": "172.16.0.10", "services": []},
    {"id": "172.16.0.20", "name": "Insider", "role": "insider", "zone": "office", "ip": "172.16.0.20", "services": []},
    {"id": "172.16.0.66", "name": "Web Server", "role": "server", "zone": "dmz", "ip": "172.16.0.66", "services": ["HTTP :80"]},
    {"id": "172.16.0.67", "name": "FTP Server", "role": "server", "zone": "dmz", "ip": "172.16.0.67", "services": ["FTP :21", "SSH :22"]},
    {"id": "172.16.0.68", "name": "DNS Server", "role": "server", "zone": "dmz", "ip": "172.16.0.68", "services": ["DNS :53"]},
)

FALLBACK_NODES: dict[str, str] = {
    "inet": "ext-other",
    "office": "office-other",
    "dmz": "dmz-other",
}

NODE_ZONES: dict[str, str] = {n["id"]: n["zone"] for n in DEFAULT_LAB_NODES}
for _z, _fid in FALLBACK_NODES.items():
    NODE_ZONES[_fid] = _z

DEFAULT_GATEWAYS: tuple[str, ...] = ("198.51.100.1", "172.16.0.1", "172.16.0.65")
KNOWN_LAB_IPS: frozenset[str] = frozenset(n["ip"] for n in DEFAULT_LAB_NODES)


def _parse_network(cidr: str | None) -> ipaddress.IPv4Network | ipaddress.IPv6Network | None:
    if not cidr:
        return None
    try:
        return ipaddress.ip_network(cidr, strict=False)
    except ValueError:
        return None


def _docker_mac_to_ip(mac: str | None) -> str | None:
    """Decode Docker's standard synthetic MAC convention `02:42:<ip-hex>` when it matches a lab host."""
    if not mac:
        return None
    parts = mac.lower().split(":")
    if len(parts) != 6 or parts[0] != "02" or parts[1] != "42":
        return None
    try:
        ip = ".".join(str(int(b, 16)) for b in parts[2:])
    except ValueError:
        return None
    return ip if ip in KNOWN_LAB_IPS else None


def _zones_from_config(cfg: Config) -> dict[str, dict[str, str]]:
    zones = {k: dict(v) for k, v in DEFAULT_LAB_ZONES.items()}
    iface_to_zone = {"ng-inet": "inet", "ng-office": "office", "ng-dmz": "dmz"}
    for ic in cfg.interfaces:
        z = iface_to_zone.get(ic.name)
        if z and ic.subnet:
            zones[z]["subnet"] = ic.subnet
            net = _parse_network(ic.subnet)
            if net and net.num_addresses >= 2:
                zones[z]["gateway"] = str(next(net.hosts()))
    return zones


def build_topology(
    cfg: Config,
    mode: str,
    ifaces: list[str] | None = None,
    lab_mode: bool = True,
    router_ips: set[str] | None = None,
) -> dict[str, Any]:
    """Static topology metadata returned by GET /api/topology."""
    zones = _zones_from_config(cfg)
    if router_ips is not None:
        gateways = sorted(router_ips)
    elif lab_mode:
        gateways = [zones["inet"]["gateway"], zones["office"]["gateway"], zones["dmz"]["gateway"]]
    else:
        gateways = []
    active_ifaces = list(ifaces) if ifaces else ([zones[z]["iface"] for z in ("inet", "office", "dmz")] if lab_mode else [])
    return {
        "mode": mode,
        "lab_mode": lab_mode,
        "router": {
            "id": "router",
            "label": "Host Router + NetGuard",
            "gateways": gateways,
            "interfaces": active_ifaces,
        },
        "zones": zones,
        "nodes": [dict(n) for n in DEFAULT_LAB_NODES],
        "fallback_nodes": dict(FALLBACK_NODES),
    }


@dataclass(slots=True)
class _FlowBucket:
    src: str
    dst: str
    src_ip: str | None
    dst_ip: str | None
    proto: str
    dport: int | None
    verdict: str
    hop: str
    count: int = 0
    bytes: int = 0
    attack: str | None = None
    sample: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "src": self.src,
            "dst": self.dst,
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "proto": self.proto,
            "dport": self.dport,
            "count": self.count,
            "bytes": self.bytes,
            "verdict": self.verdict,
            "hop": self.hop,
            "attack": self.attack,
            "sample": self.sample,
        }


class FlowTracker:
    """Thread-safe packet flow aggregator flushed every ~250 ms to the dashboard WebSocket."""

    MAX_CACHE = 2048

    def __init__(
        self,
        cfg: Config,
        lab_mode: bool = True,
        router_ips: set[str] | None = None,
        router_macs: set[str] | None = None,
        local_subnets: list[str] | None = None,
        max_flows: int = 24,
        alert_sticky_s: float = 1.5,
    ) -> None:
        self.lab_mode = lab_mode
        self.max_flows = max_flows
        self.alert_sticky_s = alert_sticky_s
        zones = _zones_from_config(cfg)
        self._office_net = _parse_network(zones["office"]["subnet"])
        self._dmz_net = _parse_network(zones["dmz"]["subnet"])
        self._local_nets = [n for n in (_parse_network(c) for c in (local_subnets or [])) if n is not None]
        if router_ips is not None:
            self._router_ips = set(router_ips)
        elif lab_mode:
            self._router_ips = {zones["inet"]["gateway"], zones["office"]["gateway"], zones["dmz"]["gateway"]}
        else:
            self._router_ips = set()
        self._router_macs: set[str] = {m.lower() for m in (router_macs or ())}
        self._lock = threading.Lock()
        self._buckets: dict[tuple[str, str, str, str, str], _FlowBucket] = {}
        self._mac_to_ip: OrderedDict[str, str] = OrderedDict()
        self._spoof_macs: OrderedDict[str, str] = OrderedDict()
        self._recent_alerts: OrderedDict[str, tuple[float, str]] = OrderedDict()
        # Rolling 1-second node activity slices: deque of (ts, {node_id: [tx, rx, dropped]})
        self._node_slices: deque[tuple[float, dict[str, list[int]]]] = deque(maxlen=16)
        self._current_node_counts: dict[str, list[int]] = {}

    def _put_lru(self, cache: OrderedDict, key: Any, val: Any) -> None:
        cache[key] = val
        cache.move_to_end(key)
        if len(cache) > self.MAX_CACHE:
            cache.popitem(last=False)

    def _resolve_node(self, ip: str | None) -> str:
        if not ip:
            return FALLBACK_NODES["inet"]
        if ip in self._router_ips:
            return "router"
        if self.lab_mode:
            if ip in KNOWN_LAB_IPS:
                return ip
            try:
                addr = ipaddress.ip_address(ip)
            except ValueError:
                return FALLBACK_NODES["inet"]
            if self._office_net is not None and addr in self._office_net:
                return FALLBACK_NODES["office"]
            if self._dmz_net is not None and addr in self._dmz_net:
                return FALLBACK_NODES["dmz"]
            return FALLBACK_NODES["inet"]
        # Local capture mode (Docker lab offline)
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return FALLBACK_NODES["inet"]
        if self._local_nets:
            if any(addr in net for net in self._local_nets):
                return FALLBACK_NODES["office"]
            return FALLBACK_NODES["inet"]
        if addr.is_private:
            return FALLBACK_NODES["office"]
        return FALLBACK_NODES["inet"]

    def _zone_of(self, node_id: str) -> str | None:
        return NODE_ZONES.get(node_id)

    def _classify_hop(self, src_node: str, dst_node: str, verdict: str) -> str:
        src_zone = self._zone_of(src_node)
        dst_zone = self._zone_of(dst_node)
        # Priority 1: Intra-LAN (e.g., Insider -> Client ARP) stays on its LAN segment even if MAC-blocked
        if src_node != "router" and dst_node != "router" and src_zone is not None and src_zone == dst_zone:
            return "intra"
        # Priority 2: Direct to router, or blocked cross-zone traffic stopped at the Host Router shield
        if dst_node == "router" or verdict == "blocked":
            return "to-router"
        # Priority 3: Originating from router
        if src_node == "router":
            return "from-router"
        # Priority 4: Cross-zone routed packet (src -> router -> dst)
        return "routed"

    def _resolve_arp_src(self, s: PacketSummary, alerts: list[Alert], dst_node: str) -> tuple[str, str | None]:
        """Resolve ARP sender node; prevents spoofed gateway ARP from blaming the router."""
        claimed_ip = s.arp_psrc or s.src_ip
        mac = (s.src_mac or s.arp_hwsrc or "").lower() or None
        is_arp_alert = any(a.rule_id == "arp_spoof" for a in alerts)
        # Legitimate router ARP (known router MAC and no ARP spoof alert) always maps to "router"
        if claimed_ip in self._router_ips and mac and mac in self._router_macs and not is_arp_alert:
            return "router", claimed_ip
        # Check if packet claims a gateway IP (or triggered an ARP spoof alert)
        if claimed_ip in self._router_ips or is_arp_alert:
            # 1) Learned MAC -> IP from earlier non-ARP IPv4 traffic
            if mac and mac in self._mac_to_ip:
                real_ip = self._mac_to_ip[mac]
                return self._resolve_node(real_ip), real_ip
            # 2) Explicit src_ip populated by ArpSpoofRule alert
            for a in alerts:
                if a.rule_id == "arp_spoof" and a.src_ip and a.src_ip not in self._router_ips:
                    return self._resolve_node(a.src_ip), a.src_ip
            # 3) Docker synthetic MAC 02:42:<ip-hex> matching a known lab host
            docker_ip = _docker_mac_to_ip(mac)
            if docker_ip:
                return self._resolve_node(docker_ip), docker_ip
            # 4) Fallback to destination's zone bucket if an arp_spoof alert fired or MAC was previously flagged
            dst_zone = self._zone_of(dst_node) or "office"
            if is_arp_alert:
                if mac:
                    self._put_lru(self._spoof_macs, mac, dst_zone)
                return FALLBACK_NODES.get(dst_zone, FALLBACK_NODES["office"]), None
            if mac and mac in self._spoof_macs:
                z = self._spoof_macs[mac]
                return FALLBACK_NODES.get(z, FALLBACK_NODES["office"]), None
        return self._resolve_node(claimed_ip), claimed_ip

    def _bump_node(self, node_id: str, idx: int) -> None:
        arr = self._current_node_counts.get(node_id)
        if arr is None:
            arr = [0, 0, 0]  # [tx, rx, dropped]
            self._current_node_counts[node_id] = arr
        arr[idx] += 1

    def record(
        self,
        pkt: PacketSummary,
        alerts: list[Alert],
        is_blocked: bool = False,
        dst_blocked: bool = False,
    ) -> None:
        """Record one decoded, ingress-accepted packet into the current 250 ms flow window."""
        proto = pkt.proto if pkt.proto in PROTOCOLS else "OTHER"
        if dst_blocked and not is_blocked and proto != "ARP" and not alerts:
            return  # Dry-run / replay: suppress simulated server replies to an already-blocked host

        mac = pkt.src_mac.lower() if pkt.src_mac else None
        now_ts = pkt.ts

        with self._lock:
            # Learn MAC -> IP bindings from non-ARP IPv4 traffic (excluding router gateways and router MACs)
            if (
                proto != "ARP"
                and mac
                and mac not in self._router_macs
                and pkt.src_ip
                and pkt.src_ip not in self._router_ips
            ):
                self._put_lru(self._mac_to_ip, mac, pkt.src_ip)

            dst_ip = pkt.arp_pdst if proto == "ARP" else pkt.dst_ip
            dst_node = self._resolve_node(dst_ip)
            if proto == "ARP":
                src_node, effective_src_ip = self._resolve_arp_src(pkt, alerts, dst_node)
            else:
                effective_src_ip = pkt.src_ip
                src_node = self._resolve_node(effective_src_ip)

            # Determine sticky alert state by logical source key.
            # Note: reverse-direction rules (e.g. FTP 530 reply from server -> attacker) set
            # alert.src_ip to the real attacker, NOT pkt.src_ip — stick on the attacker, not the server!
            sticky_key = effective_src_ip or mac or src_node
            attack_name: str | None = alerts[0].attack if alerts else None
            if alerts:
                a0 = alerts[0]
                attacker_key = a0.src_ip or (a0.src_mac.lower() if a0.src_mac else None) or sticky_key
                self._put_lru(self._recent_alerts, attacker_key, (now_ts, a0.attack))
            else:
                prev = self._recent_alerts.get(sticky_key)
                if prev is not None:
                    delta = now_ts - prev[0]
                    if 0 <= delta <= self.alert_sticky_s:
                        attack_name = prev[1]
                    else:
                        self._recent_alerts.pop(sticky_key, None)
                elif mac and mac in self._recent_alerts:
                    prev_mac = self._recent_alerts[mac]
                    delta = now_ts - prev_mac[0]
                    if 0 <= delta <= self.alert_sticky_s:
                        attack_name = prev_mac[1]
                    else:
                        self._recent_alerts.pop(mac, None)

            if is_blocked:
                verdict = "blocked"
            elif alerts or attack_name is not None:
                verdict = "alert"
            else:
                verdict = "normal"

            hop = self._classify_hop(src_node, dst_node, verdict)
            key = (src_node, dst_node, proto, verdict, hop)
            bucket = self._buckets.get(key)
            if bucket is None:
                bucket = _FlowBucket(
                    src=src_node,
                    dst=dst_node,
                    src_ip=effective_src_ip,
                    dst_ip=dst_ip,
                    proto=proto,
                    dport=pkt.dport,
                    verdict=verdict,
                    hop=hop,
                    attack=attack_name,
                    sample=pkt.describe(),
                )
                self._buckets[key] = bucket
            bucket.count += 1
            bucket.bytes += pkt.length
            if attack_name:
                bucket.attack = attack_name
            if pkt.dport is not None and bucket.dport is None:
                bucket.dport = pkt.dport

            # Per-node activity counters
            self._bump_node(src_node, 0)
            if hop == "to-router" and verdict == "blocked":
                self._bump_node("router", 2)
                self._bump_node(src_node, 2)
            elif hop == "intra" and verdict == "blocked":
                self._bump_node(dst_node, 1)
                self._bump_node(src_node, 2)
            else:
                self._bump_node(dst_node, 1)
                if hop == "routed":
                    self._bump_node("router", 0)
                    self._bump_node("router", 1)

    def flush(self, now: float | None = None) -> list[dict[str, Any]]:
        """Return and clear the top aggregated flows from the current slice."""
        ts = now if now is not None else time.time()
        with self._lock:
            if self._current_node_counts:
                self._node_slices.append((ts, self._current_node_counts))
                self._current_node_counts = {}
            while self._node_slices and ts - self._node_slices[0][0] > 1.25:
                self._node_slices.popleft()

            if not self._buckets:
                return []
            buckets = list(self._buckets.values())
            self._buckets.clear()

        buckets.sort(key=lambda b: (-VERDICT_RANK.get(b.verdict, 0), -b.count, b.src, b.dst, b.proto))
        return [b.to_dict() for b in buckets[: self.max_flows]]

    def node_snapshot(self, now: float | None = None) -> dict[str, dict[str, int]]:
        """Rolling ~1-second tx/rx/dropped packet counts per active node."""
        ts = now if now is not None else time.time()
        totals: dict[str, list[int]] = {}
        with self._lock:
            while self._node_slices and ts - self._node_slices[0][0] > 1.25:
                self._node_slices.popleft()
            for _, slice_counts in self._node_slices:
                for nid, vals in slice_counts.items():
                    acc = totals.get(nid)
                    if acc is None:
                        totals[nid] = [vals[0], vals[1], vals[2]]
                    else:
                        acc[0] += vals[0]
                        acc[1] += vals[1]
                        acc[2] += vals[2]
            for nid, vals in self._current_node_counts.items():
                acc = totals.get(nid)
                if acc is None:
                    totals[nid] = [vals[0], vals[1], vals[2]]
                else:
                    acc[0] += vals[0]
                    acc[1] += vals[1]
                    acc[2] += vals[2]
        return {nid: {"tx": v[0], "rx": v[1], "dropped": v[2]} for nid, v in totals.items()}

    def reset(self) -> None:
        with self._lock:
            self._buckets.clear()
            self._mac_to_ip.clear()
            self._spoof_macs.clear()
            self._recent_alerts.clear()
            self._node_slices.clear()
            self._current_node_counts.clear()
