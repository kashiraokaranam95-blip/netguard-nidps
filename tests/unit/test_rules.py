"""One test group per detection rule: fires above the threshold, stays quiet below it,
and ignores the look-alike normal traffic that could cause a false alarm."""

from netguard.detect.engine import DetectionEngine
from netguard.detect.rules.arp_spoof import ArpSpoofRule
from netguard.detect.rules.bruteforce import FtpBruteForceRule, SshBruteForceRule
from netguard.detect.rules.dns_tunnel import DnsTunnelRule, shannon_entropy
from netguard.detect.rules.icmp import IcmpFloodRule, PingSweepRule
from netguard.detect.rules.portscan import PortScanRule
from netguard.detect.rules.synflood import SynFloodRule
from netguard.detect.rules.web_attack import WebAttackRule, match
from tests.conftest import pkt


def run(rule, packets):
    out = []
    for p in packets:
        out += rule.process(p)
    return out


# ---- port scan ---------------------------------------------------------------------------
def test_portscan_fires_after_16_ports(cfg):
    rule = PortScanRule(cfg.rule("portscan"))
    assert run(rule, [pkt(ts=i * 0.1, dport=p) for i, p in enumerate(range(1, 16))]) == []
    alerts = rule.process(pkt(ts=2.0, dport=999))
    assert alerts and alerts[0].attack == "Port Scan" and alerts[0].block_key == "ip:198.51.100.50"


def test_portscan_detects_stealth_flags(cfg):
    for flags in ("F", "", "FPU"):
        rule = PortScanRule(cfg.rule("portscan"))
        assert run(rule, [pkt(ts=i * 0.1, dport=i + 1, tcp_flags=flags) for i in range(20)])


def test_portscan_ignores_victim_replies(cfg):
    """The server's SYN-ACK / RST replies touch many ports but are not probes."""
    rule = PortScanRule(cfg.rule("portscan"))
    replies = [pkt(ts=i * 0.01, src_ip="172.16.0.66", dst_ip="198.51.100.50", sport=i + 1, dport=40000,
                   tcp_flags=f) for i in range(200) for f in ("SA", "RA")]
    assert run(rule, replies) == []


def test_portscan_slow_scan_below_window(cfg):
    rule = PortScanRule(cfg.rule("portscan"))
    assert run(rule, [pkt(ts=i * 1.0, dport=i + 1) for i in range(40)]) == []  # 1 port/s: max 5 in 5 s


# ---- SYN flood ---------------------------------------------------------------------------
def test_synflood_fires(cfg):
    rule = SynFloodRule(cfg.rule("synflood"))
    alerts = run(rule, [pkt(ts=i / 1000, sport=1024 + i) for i in range(150)])
    assert alerts and alerts[0].attack == "SYN Flood"


def test_synflood_quiet_when_handshakes_complete(cfg):
    """A busy honest client: 150 connections/s, every one completed with an ACK."""
    rule = SynFloodRule(cfg.rule("synflood"))
    packets = []
    for i in range(150):
        packets += [pkt(ts=i / 1000, sport=1024 + i), pkt(ts=i / 1000 + 0.0002, sport=1024 + i, tcp_flags="A")]
    assert run(rule, packets) == []


def test_synflood_not_triggered_by_fast_port_scan(cfg):
    rule = SynFloodRule(cfg.rule("synflood"))
    assert run(rule, [pkt(ts=i / 1000, dport=i + 1) for i in range(500)]) == []


def test_synflood_distributed_alert_has_no_block(cfg):
    rule = SynFloodRule(cfg.rule("synflood"))
    alerts = run(rule, [pkt(ts=i / 2000, src_ip=f"10.{i // 250 % 250}.{i % 250}.1") for i in range(1100)])
    assert alerts and alerts[-1].attack == "SYN Flood (distributed)" and alerts[-1].block_key is None


# ---- ICMP ----------------------------------------------------------------------------------
def test_icmp_flood(cfg):
    rule = IcmpFloodRule(cfg.rule("icmp_flood"))
    assert run(rule, [pkt(proto="ICMP", icmp_type=8, ts=i / 100) for i in range(50)]) == []
    assert run(rule, [pkt(proto="ICMP", icmp_type=8, ts=0.5 + i / 1000) for i in range(10)])


def test_normal_ping_is_not_a_flood(cfg):
    rule = IcmpFloodRule(cfg.rule("icmp_flood"))
    assert run(rule, [pkt(proto="ICMP", icmp_type=8, ts=float(i)) for i in range(100)]) == []


def test_icmp_echo_replies_ignored(cfg):
    rule = IcmpFloodRule(cfg.rule("icmp_flood"))
    assert run(rule, [pkt(proto="ICMP", icmp_type=0, ts=i / 1000) for i in range(500)]) == []


def test_ping_sweep(cfg):
    rule = PingSweepRule(cfg.rule("ping_sweep"))
    alerts = run(rule, [pkt(proto="ICMP", icmp_type=8, dst_ip=f"172.16.0.{h}", ts=h * 0.05) for h in range(65, 79)])
    assert alerts and alerts[0].attack == "ICMP Sweep"


def test_pinging_one_host_is_not_a_sweep(cfg):
    rule = PingSweepRule(cfg.rule("ping_sweep"))
    assert run(rule, [pkt(proto="ICMP", icmp_type=8, ts=i * 0.01) for i in range(100)]) == []


# ---- ARP spoofing ---------------------------------------------------------------------------
def arp(ip, mac, ts, op=2):
    return pkt(proto="ARP", arp_op=op, arp_psrc=ip, arp_hwsrc=mac, arp_pdst="172.16.0.10", ts=ts,
               src_ip=ip, dst_ip="172.16.0.10")


def test_arp_spoof_detected(cfg):
    rule = ArpSpoofRule(cfg.rule("arp_spoof"))
    assert rule.process(arp("172.16.0.20", "02:00:00:00:00:14", 0)) == []  # insider announces itself
    assert rule.process(arp("172.16.0.1", "02:00:00:00:00:01", 1)) == []   # real gateway
    alerts = rule.process(arp("172.16.0.1", "02:00:00:00:00:14", 2))       # insider claims the gateway
    assert alerts and alerts[0].block_key == "mac:02:00:00:00:00:14"
    assert alerts[0].src_ip == "172.16.0.20"  # its real IP, not the gateway it impersonates
    assert alerts[0].cisco_acl is None


def test_arp_static_binding_never_relearns(cfg):
    rule = ArpSpoofRule(cfg.rule("arp_spoof"), extra_static={"172.16.0.1": "02:00:00:00:00:01"})
    assert rule.process(arp("172.16.0.1", "02:00:00:00:00:99", 10_000))


def test_arp_learned_binding_relearns_after_silence(cfg):
    """A restarted container gets a new MAC; after 5 min of silence that is not an attack."""
    rule = ArpSpoofRule(cfg.rule("arp_spoof"))
    rule.process(arp("172.16.0.30", "02:00:00:00:00:30", 0))
    assert rule.process(arp("172.16.0.30", "02:00:00:00:00:31", 400)) == []


def test_arp_probe_ignored(cfg):
    rule = ArpSpoofRule(cfg.rule("arp_spoof"))
    assert rule.process(arp("0.0.0.0", "02:00:00:00:00:01", 0, op=1)) == []
    assert rule.process(arp("0.0.0.0", "02:00:00:00:00:02", 1, op=1)) == []


# ---- brute force -------------------------------------------------------------------------------
def ftp_530(ts, client="198.51.100.50"):
    return pkt(src_ip="172.16.0.67", dst_ip=client, sport=21, dport=40000, tcp_flags="PA",
               payload=b"530 Login incorrect.\r\n", ts=ts)


def test_ftp_bruteforce_blames_the_client_not_the_server(cfg):
    rule = FtpBruteForceRule(cfg.rule("ftp_bruteforce"))
    assert run(rule, [ftp_530(i) for i in range(5)]) == []
    alerts = rule.process(ftp_530(6))
    assert alerts and alerts[0].src_ip == "198.51.100.50" and alerts[0].block_key == "ip:198.51.100.50"


def test_ftp_typos_are_fine(cfg):
    rule = FtpBruteForceRule(cfg.rule("ftp_bruteforce"))
    assert run(rule, [ftp_530(i * 20) for i in range(10)]) == []  # one typo every 20 s


def test_ssh_bruteforce(cfg):
    rule = SshBruteForceRule(cfg.rule("ssh_bruteforce"))
    assert run(rule, [pkt(dport=22, ts=i * 5) for i in range(8)]) == []
    assert rule.process(pkt(dport=22, ts=41))


def test_portscan_escalates_to_critical(cfg):
    """Real nmap: 1000 ports in 0.2 s. HIGH at 16 ports, CRITICAL past 100: blocked at once."""
    engine = DetectionEngine(cfg)
    alerts = []
    for i in range(1000):
        alerts += engine.process(pkt(ts=i * 0.0002, dport=i + 1))
    assert [a.severity.value for a in alerts] == ["HIGH", "CRITICAL"]


def test_arp_mac_claiming_second_ip(cfg):
    """arpspoof seen before the real gateway ever spoke: the insider's MAC already owns .20."""
    rule = ArpSpoofRule(cfg.rule("arp_spoof"))
    rule.process(arp("172.16.0.20", "02:00:00:00:00:14", 0))
    alerts = rule.process(arp("172.16.0.1", "02:00:00:00:00:14", 1))
    assert alerts and alerts[0].src_ip == "172.16.0.20" and alerts[0].block_key == "mac:02:00:00:00:00:14"


# ---- web attacks --------------------------------------------------------------------------------
def http(path):
    return pkt(tcp_flags="PA", payload=f"GET {path} HTTP/1.1\r\nHost: x\r\n\r\n".encode())


def test_sqli_url_encoded_as_curl_sends_it(cfg):
    alerts = WebAttackRule(cfg.rule("web_attack")).process(http("/?id=1%27+OR+1%3D1--"))
    assert alerts and alerts[0].attack == "SQL Injection"


def test_web_signatures():
    assert match(b"GET /?q=1 UNION SELECT name FROM users")[0] == "SQL Injection"
    assert match(b"GET /?q=%253Cscript%253E")[0] == "XSS"  # double-encoded
    assert match(b"GET /?q=<img src=x onerror=alert(1)>")[0] == "XSS"
    assert match(b"GET /../../../../etc/passwd")[0] == "Path Traversal"
    assert match(b"POST /login\r\n\r\nuser=admin'--&pw=x")[0] == "SQL Injection"


def test_normal_requests_are_clean():
    for path in ["/", "/index.html", "/search?q=network+security", "/news?id=12",
                 "/login?user=ahmad&next=%2Fhome", "/q?text=Tom%27s+cafe", "/a?b=select+a+course"]:
        assert match(f"GET {path} HTTP/1.1\r\nHost: x\r\n\r\n".encode()) is None, path


def test_web_rule_ignores_https_port(cfg):
    p = http("/?id=1%27+OR+1%3D1--")
    p.dport = 443
    assert WebAttackRule(cfg.rule("web_attack")).process(p) == []


# ---- DNS tunnelling ------------------------------------------------------------------------------
def dns(name):
    return pkt(proto="UDP", dport=53, dns_qname=name, tcp_flags=None)


def test_dns_long_name(cfg):
    assert DnsTunnelRule(cfg.rule("dns_tunnel")).process(dns("a" * 50 + ".data.evil.example.com"))


def test_dns_random_label(cfg):
    assert DnsTunnelRule(cfg.rule("dns_tunnel")).process(dns("x7k2p9qz4m1v8w3n6b5c0rty.evil.com"))


def test_dns_normal_names(cfg):
    rule = DnsTunnelRule(cfg.rule("dns_tunnel"))
    for name in ["www.netguard.lab", "updates.ubuntu.com", "fast.nu.edu.pk", "github.com",
                 "connectivity-check.ubuntu.com", "safebrowsing.googleapis.com"]:
        assert rule.process(dns(name)) == [], name


def test_entropy():
    assert shannon_entropy("aaaa") == 0
    assert shannon_entropy("abcd") == 2


# ---- engine cooldown ----------------------------------------------------------------------------
def test_engine_rate_limits_repeat_alerts(cfg):
    engine = DetectionEngine(cfg)
    alerts = []
    for i in range(1000):  # 1000 SYN/s for 2.5 s
        alerts += engine.process(pkt(ts=i * 0.0025, sport=1024 + i))
    flood = [a for a in alerts if a.attack == "SYN Flood"]
    assert 2 <= len(flood) <= 3  # one per second, not hundreds
    assert engine.alerts_suppressed > 0


def test_disabled_rule_is_not_loaded(cfg):
    cfg.rules["portscan"].enabled = False
    assert "portscan" not in [r.rule_id for r in DetectionEngine(cfg).rules]
