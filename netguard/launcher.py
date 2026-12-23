"""Live on-demand packet launcher for the local NetGuard dashboard.

Builds real PacketSummary objects for any of the 9 attack scenarios (or normal user traffic)
and streams them in real time through the live NetGuard pipeline (DetectionEngine -> RiskTracker
-> Responder -> Firewall -> FlowTracker -> WebSocket). Nothing is recorded in advance.
"""

from __future__ import annotations

import ipaddress
import random
import string
import threading
import time
import uuid
from typing import TYPE_CHECKING, Any

from .config import Config
from .models import PacketSummary, event

if TYPE_CHECKING:
    from .runtime import NetGuard

HOSTS: dict[str, str] = {
    "172.16.0.66": "Web Server",
    "172.16.0.67": "FTP Server",
    "172.16.0.68": "DNS Server",
    "172.16.0.10": "Client PC",
    "172.16.0.20": "Insider PC",
}

GATEWAY_IP = "172.16.0.1"
GATEWAY_MAC = "02:42:ac:10:00:01"
VICTIM_IP = "172.16.0.10"
VICTIM_MAC = "02:42:ac:10:00:0a"

DEFAULT_SRC: dict[str, str] = {
    "arp_spoof": "172.16.0.20",
    "normal": "172.16.0.10",
}
DEFAULT_ATTACKER_IP = "198.51.100.50"

WEB_PRESETS: dict[str, str] = {
    "sqli": "/login?user=admin' OR 1=1--&pass=x",
    "union": "/item?id=1 UNION SELECT username,password FROM users",
    "xss": "/search?q=<script>alert(1)</script>",
    "traversal": "/download?file=../../../../etc/passwd",
    "clean": "/search?q=network+security+lab",
}


def _docker_mac(ip: str) -> str:
    """Deterministic Docker-style MAC (`02:42:<ip-hex>`) for a lab IPv4 address."""
    n = int(ipaddress.ip_address(ip)) & 0xFFFFFFFF
    return "02:42:" + ":".join(f"{(n >> s) & 0xFF:02x}" for s in (24, 16, 8, 0))


def _clamp(val: Any, lo: int, hi: int, default: int) -> int:
    try:
        return max(lo, min(hi, int(val)))
    except (TypeError, ValueError):
        return default


def clean_ip(value: Any, default: str) -> str:
    text = str(value or "").strip() or default
    try:
        addr = ipaddress.ip_address(text)
    except ValueError:
        raise ValueError(f"'{text}' is not a valid IPv4 address (e.g. 198.51.100.50)") from None
    if addr.version != 4:
        raise ValueError("Please enter an IPv4 address (e.g. 198.51.100.50)")
    return str(addr)


def build_catalog(cfg: Config) -> dict[str, Any]:
    """Attack catalog & thresholds derived directly from config.yaml."""
    r = lambda rid, name, d: cfg.rule(rid).get(name, d)  # noqa: E731
    attacks = [
        {
            "id": "portscan", "name": "Port scan", "layer": "L4", "tool": "nmap",
            "default_src": DEFAULT_ATTACKER_IP, "target": "172.16.0.66", "port": None,
            "what": "Knocks on many TCP ports of one host to discover open services.",
            "rule": f"More than {r('portscan', 'distinct_ports', 15)} ports in {r('portscan', 'window_s', 5)} s "
                    f"(>{r('portscan', 'critical_ports', 100)} is CRITICAL and blocked immediately).",
            "knob": {"name": "ports", "label": "Ports probed", "min": 1, "max": 1000, "value": 150,
                     "limit": r("portscan", "distinct_ports", 15)},
            "options": {"name": "scan", "label": "Scan type",
                        "choices": [["S", "SYN (-sS)"], ["F", "FIN (-sF)"], ["N", "NULL (-sN)"], ["X", "XMAS (-sX)"]]},
            "lab_cmd": "./lab/attack.sh portscan sS",
        },
        {
            "id": "synflood", "name": "SYN flood", "layer": "L4", "tool": "hping3",
            "default_src": DEFAULT_ATTACKER_IP, "target": "172.16.0.66", "port": 80,
            "what": "Floods a server with TCP SYN packets without completing the 3-way handshake.",
            "rule": f"More than {r('synflood', 'syn_per_window', 100)} SYN/s to one service with under "
                    f"{round(r('synflood', 'max_ack_ratio', 0.2) * 100)}% handshakes completed.",
            "knob": {"name": "rate", "label": "SYN per second", "min": 10, "max": 1200, "value": 350,
                     "limit": r("synflood", "syn_per_window", 100)},
            "lab_cmd": "./lab/attack.sh synflood 8 500",
        },
        {
            "id": "icmp_flood", "name": "ICMP flood", "layer": "L3", "tool": "hping3",
            "default_src": DEFAULT_ATTACKER_IP, "target": "172.16.0.66", "port": None,
            "what": "Hammers a target with high-rate ICMP Echo Requests (ping flood).",
            "rule": f"More than {r('icmp_flood', 'echo_per_window', 50)} echo requests/s from one source.",
            "knob": {"name": "rate", "label": "Pings per second", "min": 1, "max": 800, "value": 160,
                     "limit": r("icmp_flood", "echo_per_window", 50)},
            "lab_cmd": "./lab/attack.sh icmpflood 8 200",
        },
        {
            "id": "ping_sweep", "name": "Ping sweep", "layer": "L3", "tool": "nmap -sn",
            "default_src": DEFAULT_ATTACKER_IP, "target": "172.16.0.0/24", "port": None, "fixed_target": True,
            "what": "Pings addresses across the internal subnet to map live hosts.",
            "rule": f"Pings to more than {r('ping_sweep', 'distinct_hosts', 10)} distinct hosts within "
                    f"{r('ping_sweep', 'window_s', 5)} s.",
            "knob": {"name": "hosts", "label": "Hosts pinged", "min": 1, "max": 60, "value": 28,
                     "limit": r("ping_sweep", "distinct_hosts", 10)},
            "lab_cmd": "./lab/attack.sh pingsweep",
        },
        {
            "id": "arp_spoof", "name": "ARP spoofing", "layer": "L2", "tool": "arpspoof",
            "default_src": "172.16.0.20", "target": "172.16.0.10", "port": None, "fixed_target": True,
            "what": "Insider PC inside VLAN 10 tells Client PC 'I am gateway 172.16.0.1' to intercept LAN traffic.",
            "rule": "A gateway IP is claimed by another MAC. Blocked by MAC address.",
            "knob": {"name": "replies", "label": "Forged ARP replies", "min": 1, "max": 20, "value": 6, "limit": 0},
            "lab_cmd": "./lab/attack.sh arpspoof 10",
        },
        {
            "id": "ftp_bruteforce", "name": "FTP brute force", "layer": "L7", "tool": "hydra",
            "default_src": DEFAULT_ATTACKER_IP, "target": "172.16.0.67", "port": 21,
            "what": "Repeatedly guesses FTP passwords; the server answers each failure with '530 Login incorrect'.",
            "rule": f"More than {r('ftp_bruteforce', 'failures', 5)} failed logins (530) in "
                    f"{r('ftp_bruteforce', 'window_s', 30)} s.",
            "knob": {"name": "attempts", "label": "Password guesses", "min": 1, "max": 40, "value": 12,
                     "limit": r("ftp_bruteforce", "failures", 5)},
            "lab_cmd": "./lab/attack.sh ftp_bruteforce",
        },
        {
            "id": "ssh_bruteforce", "name": "SSH brute force", "layer": "L4", "tool": "hydra",
            "default_src": DEFAULT_ATTACKER_IP, "target": "172.16.0.67", "port": 22,
            "what": "Rapidly opens new SSH connections to brute-force credentials (encrypted payload).",
            "rule": f"More than {r('ssh_bruteforce', 'connections', 8)} new SSH connections in "
                    f"{r('ssh_bruteforce', 'window_s', 60)} s.",
            "knob": {"name": "connections", "label": "New connections", "min": 1, "max": 40, "value": 14,
                     "limit": r("ssh_bruteforce", "connections", 8)},
            "lab_cmd": "./lab/attack.sh ssh_bruteforce",
        },
        {
            "id": "web_attack", "name": "Web attack", "layer": "L7", "tool": "curl",
            "default_src": DEFAULT_ATTACKER_IP, "target": "172.16.0.66", "port": 80,
            "what": "Sends crafted HTTP payloads (SQL injection, XSS, path traversal) to the DMZ Web Server.",
            "rule": "URL-decodes twice and matches OWASP SQLi, XSS, and traversal signatures.",
            "knob": {"name": "requests", "label": "Requests sent", "min": 1, "max": 10, "value": 3, "limit": 0},
            "text": {
                "name": "request", "label": "HTTP request path", "value": WEB_PRESETS["sqli"],
                "presets": [
                    ["SQL injection", WEB_PRESETS["sqli"]],
                    ["UNION select", WEB_PRESETS["union"]],
                    ["XSS", WEB_PRESETS["xss"]],
                    ["Path traversal", WEB_PRESETS["traversal"]],
                    ["Normal request", WEB_PRESETS["clean"]],
                ],
            },
            "lab_cmd": "./lab/attack.sh webattack",
        },
        {
            "id": "dns_tunnel", "name": "DNS tunnelling", "layer": "L7", "tool": "dig",
            "default_src": DEFAULT_ATTACKER_IP, "target": "172.16.0.68", "port": 53,
            "what": "Exfiltrates encoded data inside long, high-entropy DNS subdomain queries.",
            "rule": f"Query name >{r('dns_tunnel', 'max_name_length', 60)} chars or label entropy "
                    f">{r('dns_tunnel', 'entropy_threshold', 3.8)} bits/char.",
            "knob": {"name": "queries", "label": "Queries sent", "min": 1, "max": 10, "value": 4, "limit": 0},
            "text": {
                "name": "qname", "label": "DNS query name", "value": "",
                "presets": [["Tunnelled data (random)", ""], ["Normal lookup", "www.netguard.lab"]],
            },
            "lab_cmd": "./lab/attack.sh dnstunnel",
        },
        {
            "id": "normal", "name": "Normal traffic", "layer": "Clean", "tool": "client",
            "default_src": "172.16.0.10", "target": "172.16.0.66", "port": 80, "fixed_target": True,
            "what": "Client PC browsing: DNS lookup, TCP 3-way handshake, HTTP page fetch, and a ping. Zero alerts.",
            "rule": "No rule should fire — verifies legitimate traffic passes through your Host Router cleanly.",
            "knob": {"name": "pages", "label": "Pages loaded", "min": 1, "max": 20, "value": 6, "limit": 0},
            "lab_cmd": "./lab/attack.sh normal 1",
        },
    ]
    return {"attacks": attacks, "hosts": HOSTS}


def _tcp(ts: float, src: str, dst: str, sport: int, dport: int, flags: str,
         payload: bytes = b"", length: int | None = None) -> PacketSummary:
    return PacketSummary(
        ts=ts, length=length or 54 + len(payload), proto="TCP", iface=None,
        src_mac=_docker_mac(src), dst_mac=_docker_mac(dst), src_ip=src, dst_ip=dst,
        ttl=64, sport=sport, dport=dport, tcp_flags=flags, payload=payload,
    )


def _spread(start: float, n: int, seconds: float) -> list[float]:
    return [start + seconds * i / max(1, n) for i in range(n)]


def _handshake(ts: float, src: str, dst: str, sport: int, dport: int) -> list[PacketSummary]:
    return [
        _tcp(ts, src, dst, sport, dport, "S"),
        _tcp(ts + 0.01, dst, src, dport, sport, "SA"),
        _tcp(ts + 0.02, src, dst, sport, dport, "A"),
    ]


def build_packets(
    attack_type: str,
    opts: dict[str, Any] | None = None,
    now: float | None = None,
) -> tuple[list[PacketSummary], dict[str, Any]]:
    """Build live PacketSummary list and launch metadata for one attack or normal session."""
    o = dict(opts or {})
    t0 = now if now is not None else time.time()
    rng = random.Random()

    valid = {
        "portscan", "synflood", "icmp_flood", "ping_sweep", "arp_spoof",
        "ftp_bruteforce", "ssh_bruteforce", "web_attack", "dns_tunnel", "normal",
    }
    if attack_type not in valid:
        raise ValueError(f"Unknown attack type: {attack_type!r}")

    default_src = DEFAULT_SRC.get(attack_type, DEFAULT_ATTACKER_IP)
    src = clean_ip(o.get("src_ip"), default_src)
    default_dst = {
        "arp_spoof": VICTIM_IP,
        "ftp_bruteforce": "172.16.0.67",
        "ssh_bruteforce": "172.16.0.67",
        "dns_tunnel": "172.16.0.68",
    }.get(attack_type, "172.16.0.66")
    dst = clean_ip(o.get("dst_ip"), default_dst) if attack_type not in ("ping_sweep", "arp_spoof", "normal") else default_dst
    dport = _clamp(o.get("dst_port"), 1, 65535, {"synflood": 80, "ftp_bruteforce": 21, "ssh_bruteforce": 22, "web_attack": 80, "dns_tunnel": 53, "normal": 80}.get(attack_type, 80))

    pkts: list[PacketSummary] = []
    if attack_type == "portscan":
        flags = {"S": "S", "F": "F", "N": "", "X": "FPU"}.get(str(o.get("scan", "S")).upper()[:1], "S")
        n = _clamp(o.get("ports"), 1, 1000, 150)
        span = max(0.8, min(3.2, n / 120.0))
        pkts = [_tcp(ts, src, dst, 40000 + i % 20000, port, flags)
                for i, (ts, port) in enumerate(zip(_spread(t0, n, span), range(1, n + 1), strict=True))]
    elif attack_type == "synflood":
        rate = _clamp(o.get("rate"), 10, 1200, 350)
        pkts = [_tcp(ts, src, dst, 1024 + i % 60000, dport, "S")
                for i, ts in enumerate(_spread(t0, min(3600, rate * 3), 3.0))]
    elif attack_type == "icmp_flood":
        rate = _clamp(o.get("rate"), 1, 800, 160)
        pkts = [PacketSummary(ts=ts, length=98, proto="ICMP", src_mac=_docker_mac(src), dst_mac=_docker_mac(dst),
                              src_ip=src, dst_ip=dst, ttl=64, icmp_type=8)
                for ts in _spread(t0, min(2400, rate * 3), 3.0)]
    elif attack_type == "ping_sweep":
        n = _clamp(o.get("hosts"), 1, 60, 28)
        targets = ["172.16.0.66", "172.16.0.67", "172.16.0.68", "172.16.0.10", "172.16.0.20"]
        pkts = [PacketSummary(ts=ts, length=98, proto="ICMP", src_mac=_docker_mac(src),
                              src_ip=src, dst_ip=targets[i] if i < len(targets) else f"172.16.0.{i + 2}",
                              ttl=64, icmp_type=8)
                for i, ts in enumerate(_spread(t0, n, 2.5))]
    elif attack_type == "arp_spoof":
        liar_mac = _docker_mac(src)
        n = _clamp(o.get("replies"), 1, 20, 6)
        # Honest ping first so NetGuard learns Insider's IP/MAC, then forged gateway ARP replies
        pkts.append(PacketSummary(ts=t0, length=60, proto="ICMP", src_mac=liar_mac, dst_mac=VICTIM_MAC,
                                  src_ip=src, dst_ip=VICTIM_IP, ttl=64, icmp_type=8))
        for i in range(n):
            pkts.append(PacketSummary(ts=t0 + 0.35 + i * 0.65, length=42, proto="ARP", src_mac=liar_mac,
                                      dst_mac=VICTIM_MAC, src_ip=GATEWAY_IP, dst_ip=VICTIM_IP,
                                      arp_op=2, arp_psrc=GATEWAY_IP, arp_hwsrc=liar_mac, arp_pdst=VICTIM_IP))
    elif attack_type == "ftp_bruteforce":
        n = _clamp(o.get("attempts"), 1, 40, 12)
        for i, ts in enumerate(_spread(t0, n, 3.2)):
            sport = 50000 + i
            pkts.append(_tcp(ts, src, dst, sport, dport, "PA", f"PASS guess{i}\r\n".encode()))
            pkts.append(_tcp(ts + 0.04, dst, src, dport, sport, "PA", b"530 Login incorrect.\r\n"))
    elif attack_type == "ssh_bruteforce":
        n = _clamp(o.get("connections"), 1, 40, 14)
        pkts = [_tcp(ts, src, dst, 52000 + i, dport, "S") for i, ts in enumerate(_spread(t0, n, 3.2))]
    elif attack_type == "web_attack":
        path = str(o.get("request") or WEB_PRESETS["sqli"])[:400]
        if not path.startswith("/"):
            path = "/" + path
        body = f"GET {path} HTTP/1.1\r\nHost: {dst}\r\nUser-Agent: curl/8.5.0\r\n\r\n".encode("latin-1", "replace")
        n = _clamp(o.get("requests"), 1, 10, 3)
        for i in range(n):
            ts, sport = t0 + i * 1.15, 53000 + i
            pkts.extend(_handshake(ts, src, dst, sport, dport))
            pkts.append(_tcp(ts + 0.05, src, dst, sport, dport, "PA", body))
    elif attack_type == "dns_tunnel":
        name = str(o.get("qname") or "").strip().strip(".")[:250]
        n = _clamp(o.get("queries"), 1, 10, 4)
        for i in range(n):
            qname = name or ("".join(rng.choices(string.ascii_lowercase + string.digits, k=44)) + ".data.exfil.example")
            pkts.append(PacketSummary(ts=t0 + i * 1.1, length=60 + len(qname), proto="UDP",
                                      src_mac=_docker_mac(src), dst_mac=_docker_mac(dst),
                                      src_ip=src, dst_ip=dst, ttl=64, sport=40000 + i, dport=dport,
                                      dns_qname=qname))
    elif attack_type == "normal":
        n = _clamp(o.get("pages"), 1, 20, 6)
        for i in range(n):
            ts, sport = t0 + i * 0.65, 55000 + i
            pkts.append(PacketSummary(ts=ts, length=74, proto="UDP", src_mac=_docker_mac(src),
                                      dst_mac=_docker_mac("172.16.0.68"), src_ip=src, dst_ip="172.16.0.68",
                                      ttl=64, sport=41000 + i, dport=53, dns_qname="www.netguard.lab"))
            pkts.extend(_handshake(ts + 0.08, src, "172.16.0.66", sport, 80))
            pkts.append(_tcp(ts + 0.14, src, "172.16.0.66", sport, 80, "PA",
                             f"GET /index.html?page={i} HTTP/1.1\r\nHost: www.netguard.lab\r\n\r\n".encode()))
            pkts.append(_tcp(ts + 0.22, "172.16.0.66", src, 80, sport, "PA", b"HTTP/1.1 200 OK\r\n\r\n", 1200))
            pkts.append(_tcp(ts + 0.30, src, "172.16.0.66", sport, 80, "FA"))
        pkts.append(PacketSummary(ts=t0 + 0.25, length=98, proto="ICMP", src_mac=_docker_mac(src),
                                  dst_mac=_docker_mac("172.16.0.66"), src_ip=src, dst_ip="172.16.0.66",
                                  ttl=64, icmp_type=8))

    span = (pkts[-1].ts - pkts[0].ts) if len(pkts) >= 2 else 0.0
    meta = {
        "launch_id": uuid.uuid4().hex[:10],
        "type": attack_type,
        "src_ip": src,
        "dst_ip": dst if attack_type != "ping_sweep" else "172.16.0.0/24",
        "dst_port": dport if attack_type in ("synflood", "ftp_bruteforce", "ssh_bruteforce", "web_attack", "dns_tunnel", "normal") else None,
        "packets": len(pkts),
        "duration_s": round(span, 2),
        "ts": t0,
    }
    return pkts, meta


def live_launch(ng: NetGuard, attack_type: str, opts: dict[str, Any] | None = None) -> dict[str, Any]:
    """Stream freshly generated packets in real time into the live NetGuard pipeline."""
    o = dict(opts or {})
    t0 = time.time()
    pkts, meta = build_packets(attack_type, o, now=t0)

    # Optional explicit duration override (used in tests or fast runs)
    req_dur = o.get("duration_s")
    if req_dur is not None and len(pkts) >= 2:
        try:
            target = max(0.05, min(10.0, float(req_dur)))
            orig_span = pkts[-1].ts - pkts[0].ts
            if orig_span > 0:
                scale = target / orig_span
                for p in pkts:
                    p.ts = t0 + (p.ts - t0) * scale
                meta["duration_s"] = round(target, 2)
        except (TypeError, ValueError):
            pass

    ng.hub.publish(event("launch", meta))

    def _stream() -> None:
        base_mono = time.monotonic()
        for p in pkts:
            if ng._stop.is_set():
                break
            delay = (p.ts - t0) - (time.monotonic() - base_mono)
            if delay > 0.002:
                if ng._stop.wait(min(delay, 1.5)):
                    break
            p.ts = time.time()
            ng.handle_packet(p)

    threading.Thread(target=_stream, name=f"launch-{attack_type}", daemon=True).start()
    return {"ok": True, **meta}
