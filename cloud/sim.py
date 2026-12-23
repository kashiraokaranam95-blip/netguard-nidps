"""Attack lab: build the packets of one attack and run them through the real NetGuard code.

Vercel cannot sniff a network card, so the *capture* step is replaced by a packet generator:
each attack below produces the same PacketSummary objects the decoder produces from a real
capture (same fields, same order, same timing). Everything after that is the unchanged
NetGuard code: DetectionEngine (the nine rules), RiskTracker, Responder, Firewall (dry-run)
and the Cisco ACL generator.

Nothing is sent on any network. The IP addresses are labels inside these objects.
"""

from __future__ import annotations

import ipaddress
import random
import string
import time
from dataclasses import dataclass, field

from netguard.config import Config
from netguard.detect import DetectionEngine
from netguard.models import PacketSummary, ip_key, mac_key
from netguard.respond.firewall import BlockRecord, DryRunBackend, Firewall
from netguard.respond.responder import Responder
from netguard.respond.risk import RiskTracker, Score

MAX_PACKETS = 6000  # per launch, whatever the form says
BUCKETS = 60        # slices of one run kept for the replay animation

HOSTS = {
    "172.16.0.66": "web server",
    "172.16.0.67": "FTP server",
    "172.16.0.68": "DNS server",
    "172.16.0.10": "office PC",
    "172.16.0.1": "gateway",
}
GATEWAY_IP, GATEWAY_MAC = "172.16.0.1", "02:42:ac:10:00:01"
VICTIM_MAC = "02:42:ac:10:00:0a"

WEB_PRESETS = {
    "sqli": "/login?user=admin' OR 1=1--&pass=x",
    "union": "/item?id=1 UNION SELECT username,password FROM users",
    "xss": "/search?q=<script>alert(1)</script>",
    "traversal": "/download?file=../../../../etc/passwd",
    "clean": "/search?q=network+security+lab",
}


def _rule(cfg: Config, rule_id: str, name: str, default):
    return cfg.rule(rule_id).get(name, default)


def catalog(cfg: Config) -> list[dict]:
    """What the page needs to draw the launch form. Limits come from config.yaml, so the page
    always shows the thresholds the rules really use."""
    r = lambda rid, name, d: _rule(cfg, rid, name, d)  # noqa: E731
    return [
        {"id": "portscan", "name": "Port scan", "layer": "L4", "tool": "nmap",
         "target": "172.16.0.66", "port": None,
         "what": "Knocks on many TCP ports of one host to find open services.",
         "rule": f"More than {r('portscan', 'distinct_ports', 15)} different ports of one host in "
                 f"{r('portscan', 'window_s', 5)} s. More than {r('portscan', 'critical_ports', 100)} is CRITICAL.",
         "knob": {"name": "ports", "label": "Ports probed", "min": 1, "max": 1000, "value": 1000,
                  "limit": r("portscan", "distinct_ports", 15)},
         "options": {"name": "scan", "label": "Scan type",
                     "choices": [["S", "SYN (-sS)"], ["F", "FIN (-sF)"], ["N", "NULL (-sN)"], ["X", "XMAS (-sX)"]]}},
        {"id": "synflood", "name": "SYN flood", "layer": "L4", "tool": "hping3",
         "target": "172.16.0.66", "port": 80,
         "what": "Sends connection requests and never finishes the handshake, filling the server's backlog.",
         "rule": f"More than {r('synflood', 'syn_per_window', 100)} SYN per second to one service with under "
                 f"{round(r('synflood', 'max_ack_ratio', 0.2) * 100)}% of handshakes completed.",
         "knob": {"name": "rate", "label": "SYN per second", "min": 10, "max": 1500, "value": 500,
                  "limit": r("synflood", "syn_per_window", 100)}},
        {"id": "icmp_flood", "name": "ICMP flood", "layer": "L3", "tool": "hping3",
         "target": "172.16.0.66", "port": None,
         "what": "Hammers a host with ping requests so its link and CPU are busy replying.",
         "rule": f"More than {r('icmp_flood', 'echo_per_window', 50)} echo requests per second from one source.",
         "knob": {"name": "rate", "label": "Pings per second", "min": 1, "max": 1000, "value": 200,
                  "limit": r("icmp_flood", "echo_per_window", 50)}},
        {"id": "ping_sweep", "name": "Ping sweep", "layer": "L3", "tool": "nmap -sn",
         "target": "172.16.0.0", "port": None, "fixed_target": True,
         "what": "Pings every address in a subnet to learn which hosts are alive.",
         "rule": f"Pings to more than {r('ping_sweep', 'distinct_hosts', 10)} different hosts in "
                 f"{r('ping_sweep', 'window_s', 5)} s.",
         "knob": {"name": "hosts", "label": "Hosts pinged", "min": 1, "max": 60, "value": 30,
                  "limit": r("ping_sweep", "distinct_hosts", 10)}},
        {"id": "arp_spoof", "name": "ARP spoofing", "layer": "L2", "tool": "arpspoof",
         "target": "172.16.0.10", "port": None, "fixed_target": True,
         "what": "An office machine tells the victim \"I am the gateway\", so the victim's traffic goes through it.",
         "rule": "A known IP is claimed by a different MAC address. The liar is blocked by MAC, not by IP.",
         "knob": {"name": "replies", "label": "Forged ARP replies", "min": 1, "max": 20, "value": 6, "limit": 0}},
        {"id": "ftp_bruteforce", "name": "FTP brute force", "layer": "L7", "tool": "hydra",
         "target": "172.16.0.67", "port": 21,
         "what": "Guesses passwords. The server answers each wrong one with \"530 Login incorrect\".",
         "rule": f"More than {r('ftp_bruteforce', 'failures', 5)} failed logins (530) to one client in "
                 f"{r('ftp_bruteforce', 'window_s', 30)} s.",
         "knob": {"name": "attempts", "label": "Password guesses", "min": 1, "max": 40, "value": 14,
                  "limit": r("ftp_bruteforce", "failures", 5)}},
        {"id": "ssh_bruteforce", "name": "SSH brute force", "layer": "L4", "tool": "hydra",
         "target": "172.16.0.66", "port": 22,
         "what": "SSH is encrypted, so NetGuard counts new connections instead of reading replies.",
         "rule": f"More than {r('ssh_bruteforce', 'connections', 8)} new SSH connections from one source in "
                 f"{r('ssh_bruteforce', 'window_s', 60)} s.",
         "knob": {"name": "connections", "label": "New connections", "min": 1, "max": 40, "value": 14,
                  "limit": r("ssh_bruteforce", "connections", 8)}},
        {"id": "web_attack", "name": "Web attack", "layer": "L7", "tool": "curl",
         "target": "172.16.0.66", "port": 80,
         "what": "Sends an HTTP request. NetGuard URL-decodes it and looks for SQL injection, XSS and path traversal.",
         "rule": "The decoded request matches an OWASP attack signature. Edit the request to try your own.",
         "knob": {"name": "requests", "label": "Requests sent", "min": 1, "max": 10, "value": 1, "limit": 0},
         "text": {"name": "request", "label": "Request path", "value": WEB_PRESETS["sqli"],
                  "presets": [["SQL injection", WEB_PRESETS["sqli"]], ["UNION select", WEB_PRESETS["union"]],
                              ["XSS", WEB_PRESETS["xss"]], ["Path traversal", WEB_PRESETS["traversal"]],
                              ["Normal request", WEB_PRESETS["clean"]]]}},
        {"id": "dns_tunnel", "name": "DNS tunnelling", "layer": "L7", "tool": "dig",
         "target": "172.16.0.68", "port": 53,
         "what": "Hides data inside the name of a DNS query, because DNS is almost never blocked.",
         "rule": f"A query name longer than {r('dns_tunnel', 'max_name_length', 60)} characters, or a long label "
                 f"that looks random (entropy above {r('dns_tunnel', 'entropy_threshold', 3.8)} bits per character).",
         "knob": {"name": "queries", "label": "Queries sent", "min": 1, "max": 10, "value": 3, "limit": 0},
         "text": {"name": "qname", "label": "Query name", "value": "",
                  "presets": [["Tunnelled data", ""], ["Normal name", "www.netguard.lab"]]}},
        {"id": "normal", "name": "Normal traffic", "layer": "", "tool": "browser",
         "target": "172.16.0.66", "port": 80, "fixed_target": True,
         "what": "A user browsing: full handshakes, a DNS lookup, a web page, one ping. Nothing should fire.",
         "rule": "No rule should fire. This is the false-alarm check.",
         "knob": {"name": "pages", "label": "Pages loaded", "min": 1, "max": 20, "value": 5, "limit": 0}},
    ]


# ---------------------------------------------------------------- packet builders

@dataclass
class Pkt:
    p: PacketSummary
    attack: bool = True  # False = background traffic that a block of the attacker does not stop


def _mac(ip: str) -> str:
    """A stable made-up MAC for an IP, in the locally administered range (02:...)."""
    n = int(ipaddress.ip_address(ip)) & 0xFFFFFFFF
    return "02:00:" + ":".join(f"{(n >> s) & 0xFF:02x}" for s in (24, 16, 8, 0))


def _tcp(ts, src, dst, sport, dport, flags, payload=b"", length=None) -> PacketSummary:
    return PacketSummary(ts=ts, length=length or 54 + len(payload), proto="TCP", iface="lab",
                         src_mac=_mac(src), dst_mac=_mac(dst), src_ip=src, dst_ip=dst, ttl=64,
                         sport=sport, dport=dport, tcp_flags=flags, payload=payload)


def _spread(start: float, n: int, seconds: float) -> list[float]:
    return [start + seconds * i / max(1, n) for i in range(n)]


def _handshake(ts, src, dst, sport, dport) -> list[PacketSummary]:
    return [_tcp(ts, src, dst, sport, dport, "S"), _tcp(ts + 0.001, dst, src, dport, sport, "SA"),
            _tcp(ts + 0.002, src, dst, sport, dport, "A")]


def gen_portscan(o, t0, rng):
    flags = {"S": "S", "F": "F", "N": "", "X": "FPU"}.get(str(o.get("scan", "S")).upper()[:1], "S")
    n = _clamp(o.get("ports"), 1, 1000, 1000)
    return [Pkt(_tcp(ts, o["src"], o["dst"], 40000 + i % 20000, port, flags))
            for i, (ts, port) in enumerate(zip(_spread(t0, n, max(0.2, n / 800)), range(1, n + 1), strict=True))]


def gen_synflood(o, t0, rng):
    rate, port = _clamp(o.get("rate"), 10, 1500, 500), o["port"] or 80
    return [Pkt(_tcp(ts, o["src"], o["dst"], 1024 + i % 60000, port, "S"))
            for i, ts in enumerate(_spread(t0, rate * 3, 3.0))]


def gen_icmp_flood(o, t0, rng):
    rate = _clamp(o.get("rate"), 1, 1000, 200)
    return [Pkt(PacketSummary(ts=ts, length=98, proto="ICMP", iface="lab", src_mac=_mac(o["src"]),
                              dst_mac=_mac(o["dst"]), src_ip=o["src"], dst_ip=o["dst"], ttl=64, icmp_type=8))
            for ts in _spread(t0, rate * 3, 3.0)]


def gen_ping_sweep(o, t0, rng):
    n = _clamp(o.get("hosts"), 1, 60, 30)
    return [Pkt(PacketSummary(ts=ts, length=98, proto="ICMP", iface="lab", src_mac=_mac(o["src"]),
                              src_ip=o["src"], dst_ip=f"172.16.0.{i + 1}", ttl=64, icmp_type=8))
            for i, ts in enumerate(_spread(t0, n, 2.0))]


def gen_arp_spoof(o, t0, rng):
    def arp(ts, ip, mac, op, asking, attack):
        return Pkt(PacketSummary(ts=ts, length=42, proto="ARP", iface="lab", src_mac=mac, arp_op=op,
                                 arp_psrc=ip, arp_hwsrc=mac, arp_pdst=asking), attack)
    liar_mac, victim = _mac(o["src"]), "172.16.0.10"
    out = [arp(t0, GATEWAY_IP, GATEWAY_MAC, 2, victim, False),  # the real gateway answers the victim
           arp(t0 + 0.05, victim, VICTIM_MAC, 1, GATEWAY_IP, False),
           arp(t0 + 0.1, o["src"], liar_mac, 1, GATEWAY_IP, False)]  # the insider's honest ARP
    n = _clamp(o.get("replies"), 1, 20, 6)
    out += [arp(t0 + 0.5 + 1.1 * i, GATEWAY_IP, liar_mac, 2, victim, True) for i in range(n)]
    return out


def gen_ftp_bruteforce(o, t0, rng):
    out, port = [], o["port"] or 21
    for i, ts in enumerate(_spread(t0, _clamp(o.get("attempts"), 1, 40, 14), 4.0)):
        sport = 50000 + i
        out.append(Pkt(_tcp(ts, o["src"], o["dst"], sport, port, "PA", b"PASS " + f"guess{i}".encode() + b"\r\n")))
        out.append(Pkt(_tcp(ts + 0.01, o["dst"], o["src"], port, sport, "PA", b"530 Login incorrect.\r\n")))
    return out


def gen_ssh_bruteforce(o, t0, rng):
    port = o["port"] or 22
    return [Pkt(_tcp(ts, o["src"], o["dst"], 52000 + i, port, "S"))
            for i, ts in enumerate(_spread(t0, _clamp(o.get("connections"), 1, 40, 14), 6.0))]


def gen_web_attack(o, t0, rng):
    path = (str(o.get("request") or WEB_PRESETS["sqli"]))[:400]
    if not path.startswith("/"):
        path = "/" + path
    body = f"GET {path} HTTP/1.1\r\nHost: {o['dst']}\r\nUser-Agent: curl/8.5.0\r\n\r\n".encode("latin-1", "replace")
    out, port = [], o["port"] or 80
    for i in range(_clamp(o.get("requests"), 1, 10, 1)):
        ts, sport = t0 + 1.2 * i, 53000 + i
        out += [Pkt(p) for p in _handshake(ts, o["src"], o["dst"], sport, port)]
        out.append(Pkt(_tcp(ts + 0.003, o["src"], o["dst"], sport, port, "PA", body)))
    return out


def gen_dns_tunnel(o, t0, rng):
    name = str(o.get("qname") or "").strip().strip(".")[:250]
    out = []
    for i in range(_clamp(o.get("queries"), 1, 10, 3)):
        qname = name or ("".join(rng.choices(string.ascii_lowercase + string.digits, k=44)) + ".data.exfil.example")
        out.append(Pkt(PacketSummary(ts=t0 + 1.2 * i, length=60 + len(qname), proto="UDP", iface="lab",
                                     src_mac=_mac(o["src"]), dst_mac=_mac(o["dst"]), src_ip=o["src"],
                                     dst_ip=o["dst"], ttl=64, sport=40000 + i, dport=o["port"] or 53,
                                     dns_qname=qname)))
    return out


def gen_normal(o, t0, rng):
    out, src = [], o["src"]
    for i in range(_clamp(o.get("pages"), 1, 20, 5)):
        ts, sport = t0 + 0.6 * i, 55000 + i
        out.append(Pkt(PacketSummary(ts=ts, length=74, proto="UDP", iface="lab", src_mac=_mac(src), src_ip=src,
                                     dst_ip="172.16.0.68", ttl=64, sport=41000 + i, dport=53,
                                     dns_qname="www.netguard.lab")))
        out += [Pkt(p) for p in _handshake(ts + 0.02, src, "172.16.0.66", sport, 80)]
        out.append(Pkt(_tcp(ts + 0.03, src, "172.16.0.66", sport, 80, "PA",
                            b"GET /index.html?page=" + str(i).encode() + b" HTTP/1.1\r\nHost: www.netguard.lab\r\n\r\n")))
        out.append(Pkt(_tcp(ts + 0.04, "172.16.0.66", src, 80, sport, "PA", b"HTTP/1.1 200 OK\r\n\r\n", 1200)))
        out.append(Pkt(_tcp(ts + 0.05, src, "172.16.0.66", sport, 80, "FA")))
    out.append(Pkt(PacketSummary(ts=t0 + 0.1, length=98, proto="ICMP", iface="lab", src_mac=_mac(src), src_ip=src,
                                 dst_ip="172.16.0.66", ttl=64, icmp_type=8)))
    return out


GENERATORS = {"portscan": gen_portscan, "synflood": gen_synflood, "icmp_flood": gen_icmp_flood,
              "ping_sweep": gen_ping_sweep, "arp_spoof": gen_arp_spoof, "ftp_bruteforce": gen_ftp_bruteforce,
              "ssh_bruteforce": gen_ssh_bruteforce, "web_attack": gen_web_attack, "dns_tunnel": gen_dns_tunnel,
              "normal": gen_normal}
DEFAULT_SRC = {"arp_spoof": "172.16.0.20", "normal": "172.16.0.10"}


def _clamp(v, lo: int, hi: int, default: int) -> int:
    try:
        return max(lo, min(hi, int(v)))
    except (TypeError, ValueError):
        return default


def clean_ip(value, default: str) -> str:
    """A valid IPv4 address, or ValueError with a message for the user."""
    text = str(value or "").strip() or default
    try:
        addr = ipaddress.ip_address(text)
    except ValueError:
        raise ValueError(f"'{text}' is not an IP address. Example: 203.0.113.9") from None
    if addr.version != 4:
        raise ValueError("Use an IPv4 address, e.g. 203.0.113.9")
    return str(addr)


def random_src(rng: random.Random | None = None) -> str:
    """A dummy attacker in TEST-NET-3 (203.0.113.0/24), a range reserved for examples."""
    return f"203.0.113.{(rng or random).randint(2, 254)}"


# ---------------------------------------------------------------- one launch

@dataclass
class RunResult:
    kind: str
    src: str
    dst: str
    port: int | None
    started: float
    packets: int = 0
    analysed: int = 0
    dropped: int = 0
    alerts: list = field(default_factory=list)      # (Alert, PacketSummary)
    blocks: list = field(default_factory=list)      # BlockRecord
    steps: list = field(default_factory=list)       # timeline shown to the user
    traffic: dict = field(default_factory=dict)     # (second, proto) -> [packets, bytes]
    scores: dict = field(default_factory=dict)      # key -> Score (changed in this run)
    already_blocked: bool = False
    verdict: str = ""
    outcome: str = "clean"                          # clean | logged | alert | blocked | dropped
    sample: list = field(default_factory=list)      # first packets, one readable line each
    timeline: list = field(default_factory=list)    # BUCKETS slices of the run: {"a": {proto: analysed}, "d": dropped}
    span: float = 0.0                               # seconds from first to last packet
    protocols: dict = field(default_factory=dict)   # proto -> packets
    ports: dict = field(default_factory=dict)       # (dst_ip, port, proto) -> [packets, dropped]
    detect_s: float | None = None                   # seconds until the first alert
    block_s: float | None = None                    # seconds until the block
    under_limit: bool = False                       # the form asked for less than the rule's limit


def run(cfg: Config, kind: str, options: dict, scores: dict[str, tuple], active_blocks: list[dict],
        now: float | None = None, seed: int | None = None) -> RunResult:
    """Run one attack through NetGuard.

    scores: block key -> (value, updated, last_attack, alerts) loaded from the database.
    active_blocks: rows of blocks that are still in force.
    Both are how a stateless Vercel function remembers what earlier launches did.
    """
    if kind not in GENERATORS:
        raise ValueError(f"unknown attack '{kind}'")
    now = time.time() if now is None else now
    rng = random.Random(seed)
    spec = next(c for c in catalog(cfg) if c["id"] == kind)
    o = dict(options)
    o["src"] = clean_ip(options.get("src_ip"), DEFAULT_SRC.get(kind) or random_src(rng))
    o["dst"] = spec["target"] if spec.get("fixed_target") else clean_ip(options.get("dst_ip"), spec["target"])
    o["port"] = _clamp(options.get("dst_port"), 1, 65535, spec["port"] or 0) or None
    if o["src"] == o["dst"]:
        raise ValueError("Source and target are the same address.")

    packets = GENERATORS[kind](o, 0.0, rng)[:MAX_PACKETS]
    span = max((k.p.ts for k in packets), default=0.0)
    t0 = now - span  # the last packet is "now"; alerts and traffic get real, current timestamps
    for k in packets:
        k.p.ts += t0

    firewall = Firewall(DryRunBackend(), cfg.firewall_chain, cfg.firewall_parent_chains)
    for b in active_blocks:
        firewall.blocks[b["block_key"]] = BlockRecord(b["block_key"], b["reason"], b["blocked_at"], b["expires_at"],
                                                      b.get("alert_id"))
    risk = RiskTracker(cfg.decay_per_minute)
    for key, (value, updated, last_attack, n) in scores.items():
        risk._scores[key] = Score(float(value), float(updated), last_attack or "", int(n or 0))
    responder = Responder(cfg, firewall, risk)
    engine = DetectionEngine(cfg)

    res = RunResult(kind=kind, src=o["src"], dst=o["dst"], port=o["port"], started=t0, packets=len(packets))
    res.span = round(span, 3)
    res.timeline = [{"a": {}, "d": 0} for _ in range(BUCKETS)]
    knob = spec["knob"]
    res.under_limit = bool(knob["limit"]) and _clamp(o.get(knob["name"]), knob["min"], knob["max"], knob["value"]) <= knob["limit"]
    attacker_keys = {ip_key(o["src"]), mac_key(_mac(o["src"]))}
    res.already_blocked = any(firewall.is_blocked(k) for k in attacker_keys)
    res.sample = [k.p.describe() for k in packets if k.attack][:4]
    touched: set[str] = set()

    for k in packets:
        p = k.p
        bucket = res.traffic.setdefault((int(p.ts), p.proto), [0, 0])
        bucket[0] += 1
        bucket[1] += p.length
        res.protocols[p.proto] = res.protocols.get(p.proto, 0) + 1
        slot = res.timeline[min(BUCKETS - 1, int((p.ts - t0) / span * BUCKETS)) if span else 0]
        port_row = None
        if k.attack and p.src_ip == o["src"] and p.dport is not None:
            port_row = res.ports.setdefault((p.dst_ip, p.dport, p.proto), [0, 0])
            port_row[0] += 1
        if k.attack and any(firewall.is_blocked(key) for key in attacker_keys):
            res.dropped += 1  # iptables DROP: the packet never reaches a server or a rule
            slot["d"] += 1
            if port_row:
                port_row[1] += 1
            continue
        res.analysed += 1
        slot["a"][p.proto] = slot["a"].get(p.proto, 0) + 1
        for alert in engine.process(p):
            decision = responder.handle(alert)
            if decision.alert is None:
                continue
            res.alerts.append((alert, p))
            if alert.block_key:
                touched.add(alert.block_key)
            step = {"t": round(p.ts - t0, 2), "rule_id": alert.rule_id, "layer": alert.layer,
                    "attack": alert.attack, "severity": alert.severity.value,
                    "evidence": alert.evidence, "risk": alert.risk_score, "action": alert.action}
            if decision.block:
                res.blocks.append(decision.block)
                res.block_s = step["t"]
                step["rule_text"] = rule_text(cfg, decision.block.key)
                step["cisco_acl"] = alert.cisco_acl
            res.steps.append(step)

    if res.steps:
        res.detect_s = res.steps[0]["t"]
    elif not knob["limit"] and not res.already_blocked:
        # Web and DNS rules have no count to stay under: a launch with no alert carried harmless
        # text, so it is not a missed attack.
        res.under_limit = True
    for key in touched:
        s = risk._scores.get(key)
        if s:
            res.scores[key] = s
    _verdict(res, spec, cfg)
    return res


def rule_text(cfg: Config, key: str) -> str:
    return " ".join(["iptables", "-I", cfg.firewall_chain, "1", *Firewall._match(key), "-j", "DROP"])


def _verdict(res: RunResult, spec: dict, cfg: Config) -> None:
    n, name = len(res.alerts), spec["name"]
    if res.already_blocked:
        res.outcome = "dropped"
        res.verdict = (f"{res.src} is already blocked, so the firewall dropped all {res.dropped} packets before "
                       "any rule saw them. Unblock it, wait for the block to expire, or use a new source address.")
    elif res.blocks:
        res.outcome = "blocked"
        first = res.steps[0]
        res.verdict = (f"Detected after {first['t']:.2f} s and blocked. The risk score reached "
                       f"{max(s['risk'] for s in res.steps)} (block line {cfg.block_threshold}). "
                       f"{res.dropped} of {res.packets} packets were dropped after the block.")
    elif n:
        top = max(s["risk"] for s in res.steps)
        whitelisted = any("whitelisted" in s["action"] for s in res.steps)
        res.outcome = "alert" if top >= cfg.alert_threshold else "logged"
        res.verdict = (f"Detected: {n} alert{'s' if n != 1 else ''}, risk score {top}. "
                       + ("The source is on the whitelist, so it is never blocked." if whitelisted else
                          f"Not blocked yet: the block line is {cfg.block_threshold}. Launch again to push it over."))
    elif res.kind == "normal":
        res.verdict = f"No alerts from {res.packets} packets of normal traffic. No false alarm."
    else:
        res.verdict = (f"No alert: these {res.packets} packets did not trip the {name.lower()} rule. "
                       f"Rule: {spec['rule']}")
