"""Generate synthetic packet captures of every attack plus 15 minutes of normal traffic.

They let the whole team (and GitHub CI) test detection without root, Docker or a network.
Addresses follow the proposal's IP plan. Replace or extend them with real lab captures:
    sudo tcpdump -i ng-inet -w tests/pcaps/lab_portscan.pcap      (while running lab/attack.sh portscan)

Usage: python tools/make_sample_pcaps.py   ->  tests/pcaps/*.pcap + expected.json
"""

from __future__ import annotations

import json
import random
from pathlib import Path

from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.l2 import ARP, Ether
from scapy.packet import Raw
from scapy.utils import wrpcap

OUT = Path(__file__).resolve().parent.parent / "tests" / "pcaps"
T0 = 1796300000.0  # 2026-12-03, fixed so results never change

ATTACKER, ATTACKER_MAC = "198.51.100.50", "02:42:c6:33:64:32"
GW_INET_MAC = "02:42:00:00:00:01"
WEB, FTP, DNS_SRV = "172.16.0.66", "172.16.0.67", "172.16.0.68"
WEB_MAC, FTP_MAC, DNS_MAC = "02:42:ac:10:00:42", "02:42:ac:10:00:43", "02:42:ac:10:00:44"
GW_DMZ_MAC = "02:42:00:00:00:41"
CLIENT, CLIENT_MAC = "172.16.0.10", "02:42:ac:10:00:0a"
INSIDER, INSIDER_MAC = "172.16.0.20", "02:42:ac:10:00:14"
GW_OFFICE, GW_OFFICE_MAC = "172.16.0.1", "02:42:00:00:00:02"

rng = random.Random(7)


def at(pkt, t):
    pkt.time = t
    return pkt


def tcp(src, dst, sport, dport, flags, t, payload=b"", smac=ATTACKER_MAC, dmac=GW_INET_MAC, seq=1000, ack=0):
    p = Ether(src=smac, dst=dmac) / IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags=flags,
                                                               seq=seq, ack=ack)
    if payload:
        p = p / Raw(payload)
    return at(p, t)


def http_session(t, client, cmac, server, smac, path, sport):
    """One complete, normal HTTP request: 3-way handshake, GET, response, close."""
    req = f"GET {path} HTTP/1.1\r\nHost: {server}\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\n\r\n".encode()
    return [
        tcp(client, server, sport, 80, "S", t, smac=cmac, dmac=smac),
        tcp(server, client, 80, sport, "SA", t + 0.001, smac=smac, dmac=cmac),
        tcp(client, server, sport, 80, "A", t + 0.002, smac=cmac, dmac=smac),
        tcp(client, server, sport, 80, "PA", t + 0.003, req, smac=cmac, dmac=smac),
        tcp(server, client, 80, sport, "PA", t + 0.010, b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello",
            smac=smac, dmac=cmac),
        tcp(client, server, sport, 80, "A", t + 0.011, smac=cmac, dmac=smac),
        tcp(client, server, sport, 80, "FA", t + 0.012, smac=cmac, dmac=smac),
        tcp(server, client, 80, sport, "FA", t + 0.013, smac=smac, dmac=cmac),
        tcp(client, server, sport, 80, "A", t + 0.014, smac=cmac, dmac=smac),
    ]


def portscan(t=T0):
    pkts = []
    ports = list(range(1, 1001))
    rng.shuffle(ports)
    for i, port in enumerate(ports):
        ts = t + i * 0.002
        pkts.append(tcp(ATTACKER, WEB, 54321, port, "S", ts))
        if port in (22, 80):
            pkts.append(tcp(WEB, ATTACKER, port, 54321, "SA", ts + 0.0005, smac=WEB_MAC, dmac=GW_DMZ_MAC))
            pkts.append(tcp(ATTACKER, WEB, 54321, port, "R", ts + 0.001))
        else:
            pkts.append(tcp(WEB, ATTACKER, port, 54321, "RA", ts + 0.0005, smac=WEB_MAC, dmac=GW_DMZ_MAC))
    return pkts


def xmas_scan(t=T0):
    return [tcp(ATTACKER, WEB, 40000, port, "FPU", t + i * 0.01) for i, port in enumerate(range(20, 60))]


def synflood(t=T0, seconds=3, rate=1000):
    pkts = []
    for i in range(seconds * rate):
        ts = t + i / rate
        pkts.append(tcp(ATTACKER, WEB, 1024 + i % 60000, 80, "S", ts, seq=rng.randrange(2**32)))
    return pkts


def icmp_flood(t=T0, seconds=3, rate=1000):
    return [at(Ether(src=ATTACKER_MAC, dst=GW_INET_MAC) / IP(src=ATTACKER, dst=WEB) / ICMP(type=8, id=1, seq=i),
               t + i / rate) for i in range(seconds * rate)]


def ping_sweep(t=T0):
    pkts = []
    for i, host in enumerate(range(65, 79)):
        ts = t + i * 0.05
        pkts.append(at(Ether(src=ATTACKER_MAC, dst=GW_INET_MAC) / IP(src=ATTACKER, dst=f"172.16.0.{host}")
                       / ICMP(type=8), ts))
        pkts.append(at(Ether(src=ATTACKER_MAC, dst=GW_INET_MAC) / IP(src=ATTACKER, dst=f"172.16.0.{host}")
                       / ICMP(type=13), ts + 0.001))
    return pkts


def arp_spoof(t=T0):
    pkts = [
        # normal: the client asks for its gateway, the real gateway answers
        at(Ether(src=CLIENT_MAC, dst="ff:ff:ff:ff:ff:ff") / ARP(op=1, hwsrc=CLIENT_MAC, psrc=CLIENT, pdst=GW_OFFICE), t),
        at(Ether(src=GW_OFFICE_MAC, dst=CLIENT_MAC) / ARP(op=2, hwsrc=GW_OFFICE_MAC, psrc=GW_OFFICE,
                                                          hwdst=CLIENT_MAC, pdst=CLIENT), t + 0.001),
    ]
    # attack: the insider keeps telling the client "172.16.0.1 is at <insider MAC>" every 0.5 s
    for i in range(10):
        pkts.append(at(Ether(src=INSIDER_MAC, dst=CLIENT_MAC) / ARP(op=2, hwsrc=INSIDER_MAC, psrc=GW_OFFICE,
                                                                    hwdst=CLIENT_MAC, pdst=CLIENT), t + 1 + i * 0.5))
    return pkts


def ftp_bruteforce(t=T0):
    pkts = []
    for i in range(12):
        ts = t + i * 0.8
        sport = 40000 + i
        pkts.append(tcp(ATTACKER, FTP, sport, 21, "PA", ts, b"USER admin\r\n"))
        pkts.append(tcp(FTP, ATTACKER, 21, sport, "PA", ts + 0.01, b"331 Please specify the password.\r\n",
                        smac=FTP_MAC, dmac=GW_DMZ_MAC))
        pkts.append(tcp(ATTACKER, FTP, sport, 21, "PA", ts + 0.02, f"PASS guess{i}\r\n".encode()))
        pkts.append(tcp(FTP, ATTACKER, 21, sport, "PA", ts + 0.5, b"530 Login incorrect.\r\n",
                        smac=FTP_MAC, dmac=GW_DMZ_MAC))
    return pkts


def ssh_bruteforce(t=T0):
    pkts = []
    for i in range(16):
        ts = t + i * 1.0
        pkts += [tcp(ATTACKER, WEB, 50000 + i, 22, "S", ts),
                 tcp(WEB, ATTACKER, 22, 50000 + i, "SA", ts + 0.001, smac=WEB_MAC, dmac=GW_DMZ_MAC),
                 tcp(ATTACKER, WEB, 50000 + i, 22, "A", ts + 0.002)]
    return pkts


def web_attack(t=T0):
    payloads = [
        "/?id=1%27+OR+1%3D1--",                        # curl -G --data-urlencode "id=1' OR 1=1--"
        "/products.php?cat=1+UNION+SELECT+username,password+FROM+users",
        "/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E",  # XSS
        "/download?file=../../../../etc/passwd",          # path traversal
    ]
    pkts = []
    for i, path in enumerate(payloads):
        req = f"GET {path} HTTP/1.1\r\nHost: {WEB}\r\nUser-Agent: curl/8.5.0\r\n\r\n".encode()
        pkts.append(tcp(ATTACKER, WEB, 45000 + i, 80, "PA", t + i * 2.0, req))
    return pkts


def dns_tunnel(t=T0):
    pkts = []
    alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
    for i in range(5):
        chunk = "".join(rng.choice(alphabet) for _ in range(40))
        name = f"{chunk}.{i}.exfil.netguard.lab"
        pkts.append(at(Ether(src=CLIENT_MAC, dst=GW_OFFICE_MAC) / IP(src=CLIENT, dst=DNS_SRV)
                       / UDP(sport=53000 + i, dport=53) / DNS(rd=1, qd=DNSQR(qname=name)), t + i * 2.0))
    return pkts


def normal(t=T0, seconds=900):
    """15 minutes of a normal office user: web pages, downloads, DNS, one FTP login, pings,
    one SSH session and ARP. The proposal's false-alarm test (O6) expects 0 alerts here."""
    pkts = []
    pages = ["/", "/index.html", "/about.html", "/news?id=12", "/search?q=network+security",
             "/files/report.pdf", "/login?user=ahmad&next=%2Fhome"]
    names = ["www.netguard.lab", "ftp.netguard.lab", "updates.ubuntu.com", "fast.nu.edu.pk", "github.com"]
    sport = 30000
    s = 0.0
    while s < seconds:
        # a page load: 1-4 HTTP requests in a burst
        for _ in range(rng.randint(1, 4)):
            sport += 1
            pkts += http_session(t + s, CLIENT, CLIENT_MAC, WEB, GW_OFFICE_MAC, rng.choice(pages), sport)
            s += rng.uniform(0.05, 0.3)
        name = rng.choice(names)
        pkts.append(at(Ether(src=CLIENT_MAC, dst=GW_OFFICE_MAC) / IP(src=CLIENT, dst=DNS_SRV)
                       / UDP(sport=rng.randint(40000, 60000), dport=53) / DNS(rd=1, qd=DNSQR(qname=name)), t + s))
        s += rng.uniform(1.5, 6.0)
    # one successful FTP login, with one typo first
    ft = t + 100
    pkts += [tcp(CLIENT, FTP, 41000, 21, "PA", ft, b"USER admin\r\n", smac=CLIENT_MAC, dmac=GW_OFFICE_MAC),
             tcp(FTP, CLIENT, 21, 41000, "PA", ft + 0.4, b"530 Login incorrect.\r\n", smac=FTP_MAC, dmac=GW_DMZ_MAC),
             tcp(FTP, CLIENT, 21, 41000, "PA", ft + 5, b"230 Login successful.\r\n", smac=FTP_MAC, dmac=GW_DMZ_MAC)]
    # a normal ping: 1 per second for 10 s
    for i in range(10):
        pkts.append(at(Ether(src=CLIENT_MAC, dst=GW_OFFICE_MAC) / IP(src=CLIENT, dst=WEB) / ICMP(type=8, seq=i),
                       t + 200 + i))
    # one SSH session
    pkts += [tcp(CLIENT, WEB, 42000, 22, "S", t + 300, smac=CLIENT_MAC, dmac=GW_OFFICE_MAC),
             tcp(CLIENT, WEB, 42000, 22, "A", t + 300.01, smac=CLIENT_MAC, dmac=GW_OFFICE_MAC)]
    # ARP refreshes every ~60 s, always the same answers
    for i in range(0, seconds, 60):
        pkts.append(at(Ether(src=CLIENT_MAC, dst="ff:ff:ff:ff:ff:ff") / ARP(op=1, hwsrc=CLIENT_MAC, psrc=CLIENT,
                                                                           pdst=GW_OFFICE), t + i))
        pkts.append(at(Ether(src=GW_OFFICE_MAC, dst=CLIENT_MAC) / ARP(op=2, hwsrc=GW_OFFICE_MAC, psrc=GW_OFFICE,
                                                                      hwdst=CLIENT_MAC, pdst=CLIENT), t + i + 0.001))
    pkts.sort(key=lambda p: p.time)
    return pkts


SCENARIOS = {
    "portscan": (portscan, ["portscan"]),
    "xmas_scan": (xmas_scan, ["portscan"]),
    "synflood": (synflood, ["synflood"]),
    "icmp_flood": (icmp_flood, ["icmp_flood"]),
    "ping_sweep": (ping_sweep, ["ping_sweep"]),
    "arp_spoof": (arp_spoof, ["arp_spoof"]),
    "ftp_bruteforce": (ftp_bruteforce, ["ftp_bruteforce"]),
    "ssh_bruteforce": (ssh_bruteforce, ["ssh_bruteforce"]),
    "web_attack": (web_attack, ["web_attack"]),
    "dns_tunnel": (dns_tunnel, ["dns_tunnel"]),
    "normal": (normal, []),
}


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    expected = {}
    combined = []
    offset = 0.0
    for name, (fn, rules) in SCENARIOS.items():
        pkts = fn()
        wrpcap(str(OUT / f"{name}.pcap"), pkts)
        expected[f"{name}.pcap"] = rules
        if name != "normal":  # demo file: every attack, 20 s apart
            for p in fn(T0 + offset):
                combined.append(p)
            offset += 20
        print(f"{name:<15} {len(pkts):>6} packets  expects {rules or 'no alerts'}")
    combined.sort(key=lambda p: p.time)
    wrpcap(str(OUT / "all_attacks.pcap"), combined)
    (OUT / "expected.json").write_text(json.dumps(expected, indent=2) + "\n")
    print(f"all_attacks     {len(combined):>6} packets")


if __name__ == "__main__":
    main()
