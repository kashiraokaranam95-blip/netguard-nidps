# How capture and detection work

The full study guide is [NetGuard_Capture_Decoding_Detection_Guide.pdf](NetGuard_Capture_Decoding_Detection_Guide.pdf).
It starts with the networking basics, then explains every function in simple words with its real code
and line numbers, shows a real example alert for each rule, lists the edge cases, and answers 46 likely questions. Rebuild it after changing this code with
`python tools/make_guide.py . docs/NetGuard_Capture_Decoding_Detection_Guide.pdf` (needs `pip install reportlab`).

This page follows one packet from the network card to an alert. It covers the code in
`netguard/capture/` and `netguard/detect/`, which is about 600 lines.

## The path of one packet

```text
network card ──► 1. capture ──► 2. decode ──► 3. detect ──► alert ──► risk score / block / dashboard
                 sniffer.py      decoder.py     engine.py + rules/*.py
```

### 1. Capture (`netguard/capture/sniffer.py`)

Scapy's `AsyncSniffer` puts the card in promiscuous mode and calls `_enqueue()` for every
packet. `_enqueue()` only puts the packet on a queue. A second thread (`_work()`) takes packets
off the queue and analyses them. Capture never waits for analysis, so a flood does not make it
miss packets. The BPF filter `ip or arp` makes the kernel drop everything else (IPv6, for
example) before it reaches Python.

Which card is used:

| Situation | Interfaces |
| --- | --- |
| `-i NAME` given | exactly those |
| the Docker lab is up (`ng-inet`, `ng-dmz` and `ng-office` exist) | all three lab bridges |
| anything else ("local mode") | your computer's default card, e.g. `wlp0s20f3` or `eth0` |

### 2. Decode (`netguard/capture/decoder.py`)

`decode()` opens each header layer by layer and copies the useful fields into a small
`PacketSummary` (`netguard/models.py`):

| Layer | Fields | Used by |
| --- | --- | --- |
| L2 Ethernet / ARP | MACs, "IP X is at MAC Y" | ARP spoofing |
| L3 IP / ICMP | IPs, ICMP type (8 = ping) | ICMP flood, ping sweep |
| L4 TCP / UDP | ports, TCP flags (`S` = SYN, `A` = ACK…) | port scan, SYN flood, SSH brute force |
| L7 payload | HTTP text, FTP replies, DNS query name | web attacks, FTP brute force, DNS tunnelling |

`--show-packets` prints every `PacketSummary` as one line, so you can watch this step.

The decoder keeps TCP flags exactly as on the wire (`SEC` for a SYN with the ECN bits), but rules
compare `p.flags`, which drops the three ECN bits (E, C and N/NS). Otherwise an attacker could add them to hide a scan.
The zero padding of short Ethernet frames is cut off, so rules see only the bytes the sender sent.

### 3. Detect (`netguard/detect/`)

`DetectionEngine.process()` gives each packet to every enabled rule. A rule is a class with
one method, `process(packet) -> list[Alert]`. Most rules are only this:

1. Skip packets this rule doesn't care about (for example, "not a TCP SYN").
2. Add the packet to a sliding-window counter (`window.py`): "how many in the last N seconds?"
3. If the count is above the limit from `config.yaml`, return `self.alert(packet, "evidence")`.

For example, the whole ICMP flood rule:

```python
def process(self, p):
    if p.proto != "ICMP" or p.icmp_type != ECHO_REQUEST:   # 1. only pings
        return []
    n = self.counter.add(p.src_ip, p.ts)                   # 2. pings from this source in the window
    if n <= self.limit:                                    # 3. under the limit: fine
        return []
    return [self.alert(p, f"{n} echo requests in {self.window:g} s (limit {self.limit})")]
```

`self.alert()` (in `rules/base.py`) treats the packet's sender as the attacker by default, and
the sender is the one that gets blocked. A rule passes other values only when that's wrong.
The FTP rule is one example: the "530 Login incorrect" packet comes from the server, so the
attacker is the receiver.

The engine then applies a cooldown: one rule alerts the same attacker at most once per
`cooldown_s` seconds, so the dashboard isn't flooded with copies.

| Rule file | Detects | Counts |
| --- | --- | --- |
| `portscan.py` | port scan (SYN/FIN/NULL/XMAS) | different ports of one host in 5 s |
| `synflood.py` | SYN flood | SYNs per second vs completed handshakes |
| `icmp.py` | ICMP flood, ping sweep | pings per second; different hosts pinged in 5 s |
| `arp_spoof.py` | ARP spoofing | remembers which MAC owns each IP |
| `bruteforce.py` | FTP / SSH password guessing | 530 replies; new SSH connections |
| `web_attack.py` | SQL injection, XSS, path traversal | regex signatures on decoded HTTP text |
| `dns_tunnel.py` | DNS tunnelling | long or random-looking query names |

To add a rule, write `rules/<name>.py`, add it to `ALL_RULES` in `rules/__init__.py`, give it a
section under `rules:` in `config.yaml`, and add a test in `tests/unit/test_rules.py`.

## Try it

```bash
./run_live.sh --no-api --show-packets   # live, on your own Wi-Fi/Ethernet (asks for sudo)
./run_live.sh                           # live, with the dashboard on http://127.0.0.1:8000/
python -m netguard replay tests/pcaps/real/real_portscan.pcap   # recorded attack, no root needed
```

In local mode nothing is blocked. Firewall commands are only printed unless you add `--block`.
Your own IP and your router are never blocked. At start-up NetGuard asks the router for its MAC
and pins it, so a packet claiming "the router is at another MAC" (the classic Wi-Fi
man-in-the-middle) raises an ARP Spoofing alert at once.
Only test attacks against machines you own.
