# NetGuard System Architecture

This document is the authoritative architectural reference for **NetGuard (`v1.0.0`)**. It covers the single-process local/lab IDPS pipeline, the Host-as-Router live topology subsystem, the on-demand launcher, the Vercel + Neon Cloud Attack Lab (`cloud/`), concurrency, security boundaries, and design trade-offs.

---

## 1. High-Level Pipeline & Module Boundaries

NetGuard runs as a **single Python process** (privileged when sniffing live interfaces or managing `iptables`) structured around decoupled stages connected by typed contracts in [netguard/models.py](../netguard/models.py):

```mermaid
flowchart LR
    NIC["Network Bridges / NIC (ng-inet, ng-dmz, ng-office)"] -->|"BPF: ip or arp"| SNIFF["1. Capture - Sniffer._enqueue()"]
    LAUNCH["Interactive Launcher (launcher.py)"] -->|"live_launch()"| PIPE["NetGuard.handle_packet()"]
    SNIFF -->|"queue.Queue (200k)"| WORK["Sniffer._work() (detector thread)"]
    WORK -->|"decode()"| DEC["2. Decode - PacketSummary"]
    DEC -->|"NetGuard._is_ingress()"| PIPE
    PIPE --> ENG["3. Detect - DetectionEngine (9 rules)"]
    ENG -->|"Alert (cooldown filtered)"| RESP["4. Respond - Responder + RiskTracker"]
    RESP -->|"score >= 70 & !whitelisted"| FW["Firewall (NETGUARD chain) + AclGenerator (R2)"]
    PIPE -->|"record(pkt, alerts, blocked)"| FLOW["FlowTracker (250 ms buckets)"]
    RESP -->|"async batch (0.5 s)"| DBW["DbWriter Thread - PostgreSQL 16 / SQLite"]
    FLOW -->|"flows event (250 ms)"| HUB["Hub (asyncio.Queue 10k) - FastAPI + /ws"]
    RESP -->|"alert / block events"| HUB
    HUB -->|"WebSocket / REST"| UI["5. Dashboard (5 tabs + Live Topology)"]
```

### Shared Contracts (`netguard/models.py`)

Every module communicates exclusively through three contracts:
1. **`PacketSummary`** (`slots=True` dataclass): Normalized L2–L7 packet fields (`ts` from `pkt.time`, `length`, `proto`, `iface`, MACs, IPs, `ttl`, `ip_id`, ports, `tcp_flags`, `icmp_type`, ARP fields, `dns_qname`, `payload`), plus `.flags` (strips `E`, `C`, and `N` ECN bits) and `.describe()`.
2. **`Alert`** (`slots=True` dataclass): Emitted by rules (`ts`, `rule_id`, `attack`, `layer`, `severity`, `src_ip`, `dst_ip`, `evidence`, `block_key`, `src_mac`) and enriched by `Responder` (`risk_score`, `action`, `cisco_acl`). Serialized via `.to_dict()`.
3. **`event(kind, data)`**: WebSocket envelope `{"type": kind, "data": data}` used for `hello`, `alert`, `block`, `unblock`, `flows`, `launch`, `tick`, and `reset`.

---

## 2. Concurrency & Threading Model

Flood resilience is achieved by never letting packet capture wait on rule evaluation, database I/O, flow rendering, or browser sockets:

| Thread / Loop | Owner | Responsibility | Backpressure / Safety Mechanism |
| --- | --- | --- | --- |
| **Scapy Capture** | `Sniffer` (`AsyncSniffer`) | Calls `_enqueue(pkt)` on each wire packet; signals `started_callback` (`START_TIMEOUT=5 s`) | `store=False`; `queue.put_nowait()` increments `dropped` if `200,000` queue fills |
| **Detector Worker** | `Sniffer._work()` | Calls `NetGuard.handle_raw()` → decode → detect → respond → flows | Isolates exceptions per packet (`decode_errors`) and per rule (`rule_errors`) |
| **Ticker (`0.25 s` / `1 s`)** | `NetGuard._tick_loop()` | Monotonic-clock loop: flushes `FlowTracker` every `0.25 s`; every 4th sub-tick (`1 s`) rolls `TrafficStats`, expires `Firewall` TTLs, checks `sniffer.alive`, emits `tick` | Monotonic scheduling avoids NTP step stalls or post-suspend bursts |
| **Launcher Streams** | `live_launch()` | Daemon thread per interactive launch pacing `PacketSummary` objects into `handle_packet()` | Capped durations (`0.05–10.0 s`); stops cleanly on `ng._stop` |
| **DB Writer** | `DbWriter._run()` | Drains `queue.Queue` every `0.5 s` and executes batched SQL writes | Failures increment `errors` and log without affecting detection |
| **Asyncio Server** | `uvicorn` + `Hub.run()` | Serves REST routes, static 5-tab dashboard, and broadcasts `/ws` messages | `asyncio.Queue(maxsize=10_000)`; drops overflow (`Hub.dropped`); `2 s` send timeout per socket |

**Synchronization:** `NetGuard._lock` (`threading.RLock`) serializes packet analysis, unblocking, and resets; `RiskTracker._lock`, `Firewall._lock`, `TrafficStats._lock`, and `FlowTracker._lock` protect concurrent reads from FastAPI routes.

---

## 3. Runtime Lifecycle & Execution Modes

`netguard/__main__.py` exposes four CLI subcommands (`run`, `replay`, `serve`, `initdb`):

```mermaid
flowchart TD
    START["python -m netguard run"] --> IFACE{"choose_interfaces()"}
    IFACE -->|"-i NAME given"| EXP["Use explicit interface(s) (lab_mode = False)"]
    IFACE -->|"ng-inet, ng-dmz, ng-office exist"| LAB["Docker Lab Mode (lab_mode = True, parent=[DOCKER-USER])"]
    IFACE -->|"Lab bridges absent"| LOCAL["Local Mode - default NIC (lab_mode = False, parent=[INPUT])"]
    LOCAL --> SAFE["Dry-Run unless --block; Pin own & router ARP MAC; Whitelist self + gateway; SQLite default"]
    LAB --> FW["Firewall.setup() + DB open + Sniffer + API/No-API"]
    SAFE --> FW
```

| Mode | Command | Root Needed | Firewall Backend | Database Default | Purpose |
| --- | --- | --- | --- | --- | --- |
| **Lab Live** | `sudo .venv/bin/python -m netguard run` | Yes | `iptables` (`DOCKER-USER` → `NETGUARD`) | PostgreSQL 16 (SQLite fallback) | Live Docker lab attack & prevention |
| **Local Live** | `./run_live.sh` (`--block` optional) | Yes | `dry-run` unless `--block` (`INPUT` → `NETGUARD`) | `sqlite:///netguard.db` | Safe live inspection on personal Wi-Fi/Ethernet |
| **Interactive Serve** | `.venv/bin/python -m netguard serve` | No | `dry-run` | PostgreSQL / SQLite fallback | Live dashboard + on-demand attack launcher (`launcher.py`), pinned lab gateway MACs |
| **Demo Replay** | `./run_demo.sh` | No | `dry-run` | `sqlite:///netguard_demo.db` | Cross-platform looped dashboard demo (`--spread-attacker`) |
| **Offline Pcap** | `python -m netguard replay <pcap>` | No | `dry-run` | Optional (`--db`) | Deterministic regression & rule testing |

---

## 4. Packet Processing, Flow Aggregation & Prevention Sequence

```mermaid
sequenceDiagram
    participant Wire as Packet (Wire / Pcap / Launcher)
    participant Dec as decode()
    participant Eng as DetectionEngine
    participant Resp as Responder
    participant FW as Firewall / ACL
    participant Flow as FlowTracker & Out

    Wire->>Dec: Scapy Packet (or PacketSummary)
    Dec-->>Eng: PacketSummary (None if IPv6 / non-IPv4 ARP)
    Note over Eng: _is_ingress(): own bridge subnet, or 1 s ip_id dedupe for foreign/spoofed IPs
    Eng->>Eng: TrafficStats.add(proto, len)
    Eng->>Eng: Run 9 rules -> _cooling_down() (1 s per rule/attack/who/severity)
    Eng->>Resp: Alert
    alt firewall.is_blocked(key)
        Resp-->>Resp: blocked_hits += 1; suppress alert
    else Not blocked
        Resp->>Resp: RiskTracker.add(key, SEVERITY_POINTS)
        alt risk >= 70 and not whitelisted
            Resp->>FW: block(ip or mac, ttl=600 s)
            FW-->>Resp: BlockRecord + cisco_acl (if external IP)
        end
        Resp->>Flow: emit alert (+ block event)
    end
    Note over Flow: FlowTracker.record(): resolve ARP MAC->IP, classify hop (intra/to-router/routed), suppress dry-run return replies
```

---

## 5. Cloud Attack Lab Architecture (`cloud/`)

For zero-install browser demos (`https://netguard-nidps.vercel.app`), `cloud/` deploys NetGuard to **Vercel Serverless Functions** + **Neon PostgreSQL** (`lab` schema):
- **Why serverless differs:** Vercel functions cannot sniff raw NICs or retain in-memory state between HTTP calls.
- **What changes:** `cloud/sim.py` replaces Scapy capture by building the exact `PacketSummary` objects for each attack (`MAX_PACKETS = 6000`), while executing the **same** `DetectionEngine`, `RiskTracker`, `Responder`, and `AclGenerator`.
- **State persistence:** Risk scores (`lab.scores`), blocks (`lab.blocks`), alerts (`lab.alerts`), runs (`lab.runs` with 60-slice replay timelines), traffic (`lab.traffic`), and targeted ports (`lab.port_stats`) live in Neon under the restricted `netguard_api` role; expired blocks are closed lazily on read (`_expire()`).
- **Rate & retention guards:** Capped at `40` launches/minute (`MAX_RUNS_PER_MINUTE`) and `24 h` retention (`KEEP_SECONDS`).

---

## 6. Security Architecture

Because live NetGuard runs with **`root`** privileges (`CAP_NET_RAW` + `CAP_NET_ADMIN` / `iptables`), the local control plane enforces strict boundaries:

1. **Loopback Binding & DNS Rebinding Guard:** `uvicorn` binds to `127.0.0.1:8000` by default; `local_only` HTTP middleware and `/ws` reject requests whose `Host` header is not in `{"127.0.0.1", "localhost", "[::1]", "testserver", api_host}`.
2. **CSRF / Cross-Site Control Protection:** Any non-GET HTTP request (`POST /api/blocks/{key}/unblock`, `/api/launch`, `/api/reset`) must carry custom header `X-NetGuard: 1` (blocked by browser CORS preflight) **and** pass `_same_origin()` if `Origin` is present.
3. **WebSocket Origin Check:** `/ws` checks `_same_origin(origin, host)` and closes mismatched browser origins with code `1008`.
4. **Anti-Self-DoS Whitelisting:** Gateways (`198.51.100.1`, `172.16.0.1`, `172.16.0.65`, `172.16.0.81`), DMZ servers (`.66–.68`), loopback (`127.0.0.0/8`), and local-mode host/router IPs raise alerts without ever being dropped by `iptables`.
5. **XSS-Hardened UI:** Both `dashboard/` and `cloud/public/` render all untrusted payloads via `textContent` / Canvas APIs—never `innerHTML`.

---

## 7. Key Design Decisions & Known Limitations

### Design Decisions (Summary)
1. **Ingress + foreign-source deduplication:** Bridge-owned packets are analyzed on their own bridge; internet/spoofed sources (`--rand-source`) are analyzed on the first bridge seen and deduplicated via `(src, dst, ip_id, proto, sport, dport, flags, icmp_type, length)` within `1 s`.
2. **Cooldown (`1 s`) + `CRITICAL` (`+70`) escalation:** Ongoing `HIGH` floods cross `70` in ~1 s; 1,000-port `nmap` scans (`0.19 s`) escalate to `CRITICAL` (`+70`) at `> 100` ports for immediate single-alert blocking.
3. **Bounded memory & O(1) ARP lookup:** Sliding windows (`max_keys=50_000`), `ArpSpoofRule` (`ips_of` reverse index + `MAX_BINDINGS=50_000`), and `FlowTracker` (`MAX_CACHE=2048`) survive randomized-source floods.
4. **Whole-ACL regeneration:** Rebuilding `NETGUARD-BLOCK` from `no ip access-list extended` keeps every `deny` above `permit ip any any`.
5. **Monotonic ticker & 250 ms flow batching:** Keeps topology animations smooth at 60 fps (`≤ 24` flows/batch) without stalling on clock steps or saturating WebSockets.

### Known Limitations
- Spoofed-source floods (`hping3 --rand-source`) raise `SYN Flood (distributed)` alerts without per-IP blocking.
- Encrypted traffic (HTTPS, SSH contents) is not inspected; SSH brute force uses connection-rate cadence (`> 8` SYNs / `60 s`).
- Python capture drops packets at high burst rates (Scapy dissects each frame in the capture thread); measured test-matrix runs use `1,000 pkt/s` and expose `capture_dropped` on the dashboard.
- Single-segment HTTP inspection (no multi-segment TCP stream reassembly).
- An office PC that changes IP within `60 s` triggers `ArpSpoofRule`'s multi-IP signal until `relearn_after_s` (`300 s`) passes.
