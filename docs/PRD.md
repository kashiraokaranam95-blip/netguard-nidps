# Product Requirements Document (PRD) — NetGuard IDPS

- **Product:** NetGuard (`netguard` v1.0.0) — Real-Time Network Intrusion Detection & Prevention System
- **Organization:** FAST-NUCES Peshawar · CS-2006 Computer Networks Lab · Group 7
- **Status:** Core local IDPS, live Host-as-Router topology, interactive launcher, and Vercel Cloud Attack Lab implemented; automated tests and replay/simulated evidence verified on 2026-12-12 (see `../results/verified-results.md`); live Ubuntu matrix, `netguard.pkt`, and final report pending.

---

## 1. Problem Statement & Product Vision

Small networks (university labs, small offices, home networks) rarely run dedicated intrusion prevention hardware, while industry engines like Snort, Suricata, and Zeek have large C codebases or custom rule DSLs that obscure the underlying TCP/IP mechanics for students.

**NetGuard** is a lightweight, transparent, Python-based IDPS designed to:
1. Capture live IPv4/ARP traffic (or simulate/replay attacks on demand) and decode Ethernet through Application headers.
2. Detect common reconnaissance, DoS, spoofing, credential, and web attacks using clear, hardened, single-file rules mapped directly to OSI layers.
3. Escalate per-attacker risk scores and automatically drop malicious hosts via Linux `iptables` while generating copy-pasteable Cisco IOS extended ACLs for the campus edge router.
4. Stream live Host-as-Router packet flows, protocol charts, alerts, risk scores, and blocks to a self-contained 5-tab web dashboard over WebSockets—plus offer a public serverless Cloud Attack Lab (`https://netguard-nidps.vercel.app`) backed by Neon PostgreSQL.

---

## 2. Target Personas

| Persona | Primary Needs | Key Touchpoints |
| --- | --- | --- |
| **Network Admin / Lab Instructor** | Real-time visual topology of packet flow + router blocking, instant attack launch during demo, manual override (`Unblock`), router ACL export, searchable history | 5-tab Dashboard (`/`), `Launch`, `Live topology`, `Analysis`, `Blocked`, `How it works` |
| **CN Student / Developer** | Readable rule implementations tied to RFC/OSI concepts, deterministic `.pcap` replay without root/Linux, local capture mode, cloud sandbox | `netguard/detect/rules/*.py`, `netguard replay`, `netguard serve`, `cloud/` |
| **Security Evaluator / QA** | Repeatable attack scripts, input validation in attack scripts, automated multi-run latency & detection-rate reporting, Wireshark parity check | `lab/run_test_matrix.py`, `tools/compare_wireshark.py`, `tests/` |

---

## 3. Measurable Product Objectives (O1–O6)

| ID | Objective | Acceptance Metric | Current Verification Status |
| --- | --- | --- | --- |
| **O1** | Multi-subnet campus network in Cisco Packet Tracer (VLSM, VLANs, OSPF, DHCP, NAT) | End-to-end reachability; `ping` / `show ip route` verified | Configs & guide ready (`packet-tracer/`); `.pkt` binary pending (Hashir) |
| **O2** | Capture & decode L2–L7 packets using Python + Scapy | Decoded fields match `tshark`/Wireshark | Verified 100% match across real packets (`tools/compare_wireshark.py`); unit tests pass |
| **O3** | Detect ≥ 5 attack types (7+ stretch) with threshold & signature rules | Detection rate **≥ 90%** across planned runs | **9/9 rules** pass all 20 synthetic + real-tool pcaps + hardening tests |
| **O4** | Auto-block attackers on Linux host & generate matching Cisco ACL | Traffic stops **< 2 s** from first alert; `R2` ACL drops attacker | Verified `< 2 s` in pcap pipeline & dry-run (`0.002–1.001 s` for scans/floods); live `sudo` Ubuntu run pending |
| **O5** | Live traffic, alerts, and blocked hosts on web dashboard | Alert reaches dashboard **< 1 s** | Verified over live `uvicorn` + `/ws`; dashboard displays live ms latency |
| **O6** | Low false alarms during normal operation | **≤ 5%** false alerts over 15 min normal traffic | `0` alerts on `tests/pcaps/normal.pcap` (`5,133` packets); live 15-min Ubuntu run pending |

---

## 4. Scope & MoSCoW Prioritization

### 4.1 In-Scope Attack Coverage (9 Implemented & Hardened Rules)

| Priority | Rule ID | Attack Name | OSI Layer | Detection Mechanism (`config.yaml` defaults & hardening) | Enforcement Key |
| --- | --- | --- | --- | --- | --- |
| **MUST** | `portscan` | Port Scan (SYN/FIN/NULL/XMAS) | L4 | `> 15` distinct dst ports from one `(src, dst)` in `5 s` (`> 100` → `CRITICAL`); ignores ECN (`E`/`C`/`N`) | `ip:<src>` |
| **MUST** | `synflood` | TCP SYN Flood (+ Distributed) | L4 | `> 100` SYNs/`1 s` to `(dst, port)` with `< 20%` distinct-`sport` ACK completion; `> 1000` SYNs/s to victim → distributed alert only | `ip:<src>` (or `None` if distributed) |
| **MUST** | `icmp_flood` | ICMP Flood | L3 | `> 50` ICMP echo requests (type 8) per `1 s` from `src_ip` | `ip:<src>` |
| **MUST** | `ping_sweep` | ICMP Sweep | L3 | Pings (type 8 or 13) to `> 10` distinct hosts in `5 s` | `ip:<src>` |
| **MUST** | `arp_spoof` | ARP Spoofing | L2 | Known IP claimed by new MAC (before `300 s` relearn), static binding violation, or one MAC claiming a 2nd IP within `60 s`; bounded to `50,000` entries | `mac:<hwsrc>` |
| **MUST** | `ftp_bruteforce` | Brute Force (FTP) | L7 | `> 5` server `"530"` replies to same client in `30 s` | `ip:<dst_of_530>` |
| **SHOULD** | `ssh_bruteforce` | Brute Force (SSH) | L4 | `> 8` new SSH SYN connections to port 22 from one `src_ip` in `60 s` | `ip:<src>` |
| **SHOULD** | `web_attack` | SQL Injection / XSS / Path Traversal | L7 | Up to 4x URL-decoded, HTML-unescaped, inline-comment-stripped HTTP payload on `[80, 8080]` matches OWASP regexes | `ip:<src>` |
| **COULD** | `dns_tunnel` | DNS Tunnelling | L7 | Query name `> 60` chars or label `≥ 20` chars with Shannon entropy `> 3.8` bits/char (skips `.in-addr.arpa`, `.ip6.arpa`, `.local`, port `5353`) | `ip:<src>` |

### 4.2 Out of Scope (v1.0.0)
- Inspecting decrypted HTTPS/TLS or SSH payloads (only connection cadence is analyzed for SSH).
- Machine-learning anomaly classifiers.
- Multi-gigabit line-rate capture (Python Scapy capture drops at high multi-thousand pkt/s bursts; measured lab runs use `1,000 pkt/s`).
- Automated SSH/NETCONF push to physical Cisco routers (ACLs are exported for copy-paste into Packet Tracer `R2`).
- TCP stream reassembly across fragmented HTTP payloads.
- Scanning or attacking external/unauthorized networks.

---

## 5. Functional Requirements

- **FR-1 Capture & Execution Modes:** Support live multi-bridge Docker lab sniffing (`ng-inet`, `ng-dmz`, `ng-office`), automatic fallback to host default interface ("local mode" with dry-run default and router MAC pinning), explicit `-i` selection, offline/realtime `.pcap` replay (`netguard replay`), and on-demand interactive simulation (`netguard serve`).
- **FR-2 Ingress & Foreign-Source Deduplication:** Analyze bridge-owned packets once on their ingress bridge and deduplicate non-subnet/spoofed packets across bridges within `1.0 s` using `ip_id` + 5-tuple so spoofed floods are never dropped as duplicates.
- **FR-3 Resilient Decoding:** Decode Ethernet, Ethernet/IPv4 ARP (`hwlen==6`, `plen==4`, `ptype==0x0800`), IPv4 (`ip_id`), ICMP, TCP, UDP, and longest multi-question DNS `qname` into `PacketSummary`; strip Ethernet `Padding` and `E`/`C`/`N` ECN bits; isolate malformed packets via `decode_errors`.
- **FR-4 Cooldown, Memory Bounds & Isolation:** Rate-limit alerts per `(rule_id, attack, attacker, severity)` (`cooldown_s = 1` default) while allowing higher-severity escalation (`HIGH → CRITICAL`); bound all counters and binding tables against spoofed floods; catch per-rule exceptions in `rule_errors`.
- **FR-5 Risk Scoring & Prevention:** Maintain `0–100` score per key (`LOW +10`, `MEDIUM +25`, `HIGH +40`, `CRITICAL +70`, decay `5/min`). Highlight at `≥ 35`, auto-block at `≥ 70` for `600 s` unless whitelisted. Enforce IP or MAC drops in `NETGUARD` iptables chain; suppress duplicate alerts from already-blocked keys (`blocked_hits`).
- **FR-6 Cisco Edge ACL Export:** Generate regenerated `NETGUARD-BLOCK` extended ACL for `R2` (`GigabitEthernet0/1` inbound), excluding `172.16.0.0/24` hosts (rendered as comments).
- **FR-7 Persistence:** Persist alerts, block lifecycle, 1-second traffic rollups, and active rule config to PostgreSQL 16 (with automatic SQLite WAL fallback); support deterministic tie-break ordering and fast CIDR subnet filtering.
- **FR-8 Backend API, Live Topology & Launcher:** Expose REST endpoints (`/api/health`, `/api/stats`, `/api/topology`, `/api/catalog`, `/api/launch`, `/api/alerts`, `/api/blocks`, `/api/scores`, `/api/acl`, `/api/traffic`, `/api/rules`, `/api/reset`, `/api/blocks/{key}/unblock`); stream `hello`, `alert`, `block`, `unblock`, `flows` (`250 ms`), `launch`, `tick`, and `reset` events over `/ws`.
- **FR-9 5-Tab Dashboard & Cloud Attack Lab:** Provide local 5-tab UI (`Launch`, `Live topology`, `Analysis`, `Blocked`, `How it works`) with live Host-as-Router animation and triage filters, plus a stateless Vercel + Neon Cloud Attack Lab (`cloud/`) executing the identical detection/scoring/ACL code.

---

## 6. Non-Functional Requirements

- **NFR-1 Performance Decoupling:** Capture (`_enqueue`), database writes (`DbWriter` 0.5 s batch), flow aggregation (`FlowTracker` 250 ms top-24 batch), and WebSocket broadcasts (`Hub` async queue) must never block packet decoding/detection.
- **NFR-2 Monotonic Tick Scheduling:** Ticker and 250 ms flow flushes must schedule via `time.monotonic()` so NTP adjustments or laptop suspend/resume cannot stall auto-unblock timers.
- **NFR-3 Root API Security:** Because `netguard run` executes as `root`, API must bind to `127.0.0.1`, reject non-local `Host` headers (anti-DNS-rebinding), require `X-NetGuard: 1` + same-origin on `POST` routes, and validate `Origin` on `/ws`.
- **NFR-4 XSS Safety:** Dashboard must render all attacker-controlled fields (`evidence`, URLs, DNS names) via `textContent` / Canvas APIs, never `innerHTML`.
- **NFR-5 Portability & Consistency:** The full test suite, `ruff`, `shellcheck`, `netguard serve`, and `--serve` pcap replay must run on macOS, Windows, and Linux without `root` or Docker, and automated tests must verify IP/bridge/rule consistency across `config.yaml`, `lab/`, and `tests/`.

---

## 7. Proposal-to-Implementation Delta Log

| Component | Proposal Baseline | Implemented Reality | Rationale |
| --- | --- | --- | --- |
| Risk Scoring | `LOW/MEDIUM/HIGH` (`+10/+25/+40`) | Added **`CRITICAL` (`+70`)** | Fast `nmap` scans finish 1,000 ports in `0.19 s`, before a 1 s cooldown allows a second `HIGH` alert. |
| Firewall Chain & L2 | Direct `DOCKER-USER` IP rules | Dedicated **`NETGUARD` chain** + **MAC blocking** | Isolates NetGuard rules for safe `iptables -F NETGUARD`; ARP spoofers forge IPs so blocking by IP harms victims. |
| Cisco ACL | Append `deny` lines | **Full regeneration** + internal IPs as comments | Appending places new denies after `permit ip any any`; `R2` edge never sees internal campus traffic. |
| Database | SQLite | **PostgreSQL 16** primary + **SQLite (WAL)** fallback | Native `INET` (`<<=`) CIDR queries, `JSONB`, concurrent readers/writers. |
| Rule Thresholds & Hardening | SSH `>10 in 30 s`; R2 WAN `/30` | SSH **`>8 in 60 s`**; R2 WAN **`203.0.113.0/29`**; ECN (`E`/`C`/`N`) stripping, mDNS skip, bounded tables | Real `hydra` opens ~5 conns/25 s; `/30` lacked `.3` for Web NAT; prevents evasion & flood OOM. |
| Visualization & Interactive Lab | Static dashboard only | **Host-as-Router live topology (`topology.py`) + On-demand launcher (`launcher.py`) + Vercel Cloud Lab (`cloud/`)** | Lets instructors watch real packet routing & router drops live without pre-recorded data or local installs. |
| API Security | Localhost FastAPI | `Host`, `Origin`, `X-NetGuard: 1` middleware | Protects root process from browser CSRF and DNS rebinding. |

---

## 8. Remaining Milestones to Final Delivery

1. Build and commit `packet-tracer/netguard.pkt` (Mohammad Hashir) and verify pasted `R2` ACL blocks `198.51.100.50`.
2. Execute first live `sudo` lab run and `lab/run_test_matrix.py` on Ubuntu demo laptop to populate `results/` (Sardar Umair + team).
3. Clean up accidental `.DS_Store` files on `main` (repo hygiene) and finalize report/slides + 10-minute backup demo video.
