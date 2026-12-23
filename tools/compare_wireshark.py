"""Objective O2: prove NetGuard decodes packets exactly like Wireshark.

Decodes the same pcap with NetGuard and with tshark (Wireshark's command-line version) and
compares IPs, ports, TCP flags, ICMP type and ARP fields packet by packet.

  sudo apt install tshark
  python tools/compare_wireshark.py tests/pcaps/real/real_portscan.pcap
"""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from scapy.utils import PcapReader  # noqa: E402

from netguard.capture.decoder import decode  # noqa: E402

FIELDS = ["ip.src", "ip.dst", "tcp.srcport", "tcp.dstport", "tcp.flags", "udp.srcport", "udp.dstport",
          "icmp.type", "arp.src.proto_ipv4", "arp.src.hw_mac"]
# tcp.flags bits -> Scapy letters (F S R P A U E C N)
BITS = [(0x01, "F"), (0x02, "S"), (0x04, "R"), (0x08, "P"), (0x10, "A"), (0x20, "U"), (0x40, "E"), (0x80, "C"),
        (0x100, "N")]


def tshark_rows(pcap: str) -> list[list[str]]:
    cmd = ["tshark", "-r", pcap, "-T", "fields", "-E", "separator=|", "-E", "occurrence=f"]
    for f in FIELDS:
        cmd += ["-e", f]
    out = subprocess.run(cmd, capture_output=True, text=True, check=True).stdout
    return [line.split("|") for line in out.splitlines()]


def flags_from_hex(h: str) -> str:
    v = int(h, 16)
    return "".join(letter for bit, letter in BITS if v & bit)


def main(pcap: str) -> int:
    if not shutil.which("tshark"):
        print("tshark not found: sudo apt install tshark")
        return 2
    ts_rows = tshark_rows(pcap)
    total = mismatches = 0
    with PcapReader(pcap) as reader:
        for i, (pkt, row) in enumerate(zip(reader, ts_rows, strict=False), start=1):
            s = decode(pkt)
            if s is None:
                continue
            w = dict(zip(FIELDS, row, strict=False))
            ours = {
                "src": s.arp_psrc if s.proto == "ARP" else s.src_ip,
                "dst": None if s.proto == "ARP" else s.dst_ip,
                "sport": s.sport, "dport": s.dport, "flags": s.tcp_flags, "icmp": s.icmp_type,
                "arp_mac": s.arp_hwsrc,
            }
            theirs = {
                "src": w["arp.src.proto_ipv4"] or w["ip.src"] or None,
                "dst": None if s.proto == "ARP" else (w["ip.dst"] or None),
                "sport": int(w["tcp.srcport"] or w["udp.srcport"] or 0) or None,
                "dport": int(w["tcp.dstport"] or w["udp.dstport"] or 0) or None,
                "flags": flags_from_hex(w["tcp.flags"]) if w["tcp.flags"] else None,
                "icmp": int(w["icmp.type"]) if w["icmp.type"] else None,
                "arp_mac": w["arp.src.hw_mac"] or None,
            }
            total += 1
            diff = {k: (ours[k], theirs[k]) for k in ours if ours[k] != theirs[k]}
            if diff:
                mismatches += 1
                if mismatches <= 10:
                    print(f"packet {i}: {diff}")
    print(f"{total} packets compared, {mismatches} mismatches "
          f"({100 * (total - mismatches) / max(total, 1):.2f}% identical to Wireshark)")
    return 0 if mismatches == 0 else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
