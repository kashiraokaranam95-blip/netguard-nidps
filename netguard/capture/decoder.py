"""Decode: open each header of a Scapy packet and copy out the fields the rules need.

A captured packet is a stack of headers, outermost first:

    Ethernet (L2) -> ARP (L2)                          ARP spoofing
                  -> IP (L3) -> ICMP                   ICMP flood, ping sweep
                             -> TCP (L4) -> payload    port scan, SYN flood, brute force, web attacks
                             -> UDP (L4) -> DNS (L7)   DNS tunnelling

decode() walks that stack once, with one small helper per header, and fills a PacketSummary
(netguard/models.py). The rules only ever see the PacketSummary, never Scapy objects, so they
can be tested with hand-made packets.

Not analysed (decode returns None): IPv6 and anything that is neither IPv4 nor ARP. The capture
filter "ip or arp" already drops those in the kernel; the check here covers replayed pcaps.
"""

from __future__ import annotations

from scapy.layers.dns import DNS
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.l2 import ARP, Ether
from scapy.packet import Packet, Padding

from ..models import PacketSummary


def decode(pkt: Packet, iface: str | None = None, payload_bytes: int = 1024) -> PacketSummary | None:
    """Return a PacketSummary for an ARP or IPv4 packet, or None for anything else."""
    s = PacketSummary(
        ts=float(pkt.time),  # capture time from the packet itself, so replays are repeatable
        length=len(pkt),
        proto="OTHER",
        iface=iface or getattr(pkt, "sniffed_on", None),
    )
    if pkt.haslayer(Ether):
        read_ethernet(pkt[Ether], s)

    if pkt.haslayer(ARP):
        # Only Ethernet/IPv4 ARP is analysed. A malformed one (hwlen 8, IPv6 ptype) would
        # otherwise give a garbage "MAC" that ends up in the ARP table and as a block key.
        return s if read_arp(pkt[ARP], s) else None

    if not pkt.haslayer(IP):
        return None
    read_ip(pkt[IP], s)

    # haslayer() matches the exact class, so the copy of an old TCP/UDP header quoted inside an
    # ICMP error (TCPerror / UDPerror) is not mistaken for real TCP/UDP: those stay "ICMP".
    if pkt.haslayer(TCP):
        read_tcp(pkt[TCP], s, payload_bytes)
    elif pkt.haslayer(UDP):
        read_udp(pkt, s, payload_bytes)
    elif pkt.haslayer(ICMP):
        s.proto = "ICMP"
        s.icmp_type = int(pkt[ICMP].type)
    return s


def read_ethernet(eth: Ether, s: PacketSummary) -> None:
    """L2: the sender and receiver MAC addresses."""
    s.src_mac = eth.src.lower() if eth.src else None
    s.dst_mac = eth.dst.lower() if eth.dst else None


def read_arp(arp: ARP, s: PacketSummary) -> bool:
    """L2 ARP: "IP psrc is at MAC hwsrc" (op 2 = reply / is-at, op 1 = request / who-has).

    Returns False (packet ignored) unless it is Ethernet + IPv4 ARP: 6-byte MACs, 4-byte IPs.
    """
    if arp.hwlen != 6 or arp.plen != 4 or arp.ptype != 0x0800:
        return False
    s.proto = "ARP"
    s.arp_op = int(arp.op)
    s.arp_psrc = arp.psrc
    s.arp_hwsrc = str(arp.hwsrc).lower() if arp.hwsrc else None
    s.arp_pdst = arp.pdst
    s.src_ip = arp.psrc
    s.dst_ip = arp.pdst
    return True


def read_ip(ip: IP, s: PacketSummary) -> None:
    """L3: source and destination IP address, TTL."""
    s.proto = "IP"  # becomes TCP / UDP / ICMP below if one of those follows
    s.src_ip = ip.src
    s.dst_ip = ip.dst
    s.ttl = int(ip.ttl)
    s.ip_id = int(ip.id)


def read_tcp(tcp: TCP, s: PacketSummary, payload_bytes: int) -> None:
    """L4 TCP: ports, flags (Scapy letters, e.g. "S", "SA", "FPU") and the start of the data."""
    s.proto = "TCP"
    s.sport = int(tcp.sport)
    s.dport = int(tcp.dport)
    s.tcp_flags = str(tcp.flags)
    s.payload = app_data(tcp, payload_bytes)


def read_udp(pkt: Packet, s: PacketSummary, payload_bytes: int) -> None:
    """L4 UDP: ports. For a DNS question (qr = 0), the name asked for; otherwise the data.

    A query may carry several questions; the longest name is kept, so a tunnel can't hide its
    random label in question 2 behind an innocent first question.
    """
    udp = pkt[UDP]
    s.proto = "UDP"
    s.sport = int(udp.sport)
    s.dport = int(udp.dport)
    dns = pkt.getlayer(DNS)
    questions = list(dns.qd or []) if dns is not None and dns.qr == 0 else []
    if questions:
        names = [q.qname.decode(errors="replace") if isinstance(q.qname, bytes) else str(q.qname)
                 for q in questions]
        s.dns_qname = max(names, key=len).rstrip(".")  # "www.example.com." -> "www.example.com"
    else:
        s.payload = app_data(udp, payload_bytes)


def app_data(layer: Packet, limit: int) -> bytes:
    """The application bytes after a TCP/UDP header, at most `limit` of them.

    Ethernet frames are at least 60 bytes, so a short packet arrives with zero padding after
    the real data. Scapy keeps that in a Padding layer; it is cut off here, so a rule never sees
    bytes the sender did not send.
    """
    data = bytes(layer.payload)
    pad = layer.getlayer(Padding)
    if pad is not None:
        data = data[: len(data) - len(bytes(pad))]
    return data[:limit]
