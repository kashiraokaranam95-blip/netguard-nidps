# NetGuard Design Specification (`DESIGN.md`)

This document specifies the exact data contracts, database schemas (local & cloud), REST and WebSocket API contracts, 5-tab dashboard UI design, network addressing plan, and firewall chain layout for **NetGuard (`v1.0.0`)**.

---

## 1. Data Contracts (`netguard/models.py`)

### 1.1 `PacketSummary`
```text
ts: float                      # packet capture timestamp (pkt.time)
length: int                    # wire frame length in bytes
proto: str                     # "ARP" | "ICMP" | "TCP" | "UDP" | "IP" | "OTHER"
iface: str | None              # interface name (e.g. "ng-inet")
src_mac / dst_mac: str | None  # lowercase aa:bb:cc:dd:ee:ff
src_ip / dst_ip: str | None
ttl: int | None
ip_id: int | None              # IP identification (tells routed copies apart)
sport / dport: int | None
tcp_flags: str | None          # raw Scapy flags (F S R P A U E C N), e.g. "SEC"
icmp_type: int | None          # 8 = echo request, 13 = timestamp request
arp_op: int | None             # 1 = who-has, 2 = is-at
arp_psrc / arp_hwsrc / arp_pdst: str | None
dns_qname: str | None          # longest question qname (trailing dot stripped) for DNS qr == 0
payload: bytes                 # truncated to config.capture.payload_bytes (1024), Padding stripped
```
Computed property: `flags` removes `"E"`, `"C"`, and `"N"` from `tcp_flags` so ECN/AccECN bits cannot evade rules.

### 1.2 `Alert` & `Severity`
- `Severity` enum & `SEVERITY_POINTS`: `LOW` (`10`), `MEDIUM` (`25`), `HIGH` (`40`), `CRITICAL` (`70`).
- Key helpers: `ip_key(ip) -> "ip:<ip>"`, `mac_key(mac) -> "mac:<lower_mac>"`, `split_key(key) -> (kind, value)`.
- `Alert.to_dict()` JSON shape (Proposal Appendix B + `id`, `rule_id`, `block_key`, `src_mac`, `ts`):
  ```json
  {
    "id": "32-char hex uuid",
    "ts": 1733236327.12,
    "time": "2026-12-03T14:32:07",
    "rule_id": "portscan",
    "attack": "Port Scan",
    "layer": "Transport (L4)",
    "severity": "HIGH",
    "src_ip": "198.51.100.50",
    "dst_ip": "172.16.0.66",
    "src_mac": "02:42:c6:33:64:32",
    "evidence": "112 distinct ports of 172.16.0.66 probed in 5 s (latest probe: SYN)",
    "block_key": "ip:198.51.100.50",
    "risk_score": 80,
    "action": "BLOCKED (auto-unblock in 10 min)",
    "cisco_acl": "deny ip host 198.51.100.50 any"
  }
  ```

---

## 2. Database Schemas

### 2.1 Primary Local/Lab Schema (`netguard/db/schema.py`)
Dual-engine SQLAlchemy Core (`PostgreSQL 16` via `psycopg`, or `SQLite` with `PRAGMA journal_mode=WAL`, `synchronous=NORMAL`):
- `IpType = String(45).with_variant(INET(), "postgresql")`, `JsonType = JSON().with_variant(JSONB(), "postgresql")`.

| Table | Primary Key | Key Columns | Indexes |
| --- | --- | --- | --- |
| `alerts` | `id` (`String(32)`) | `time`, `ts`, `rule_id`, `attack`, `layer`, `severity`, `src_ip` (`IpType`), `src_mac`, `dst_ip` (`IpType`), `evidence`, `block_key`, `risk_score`, `action`, `cisco_acl` | `ix_alerts_ts`, `ix_alerts_src` |
| `blocks` | `id` (`Integer`, auto) | `block_key`, `reason`, `alert_id`, `blocked_at`, `expires_at`, `unblocked_at`, `unblocked_by` (`timer` \| `dashboard` \| `shutdown` \| `reset`) | `ix_blocks_key` |
| `traffic_1s` | `ts` (`Integer`, epoch) | `counts` (`JsonType`), `bytes`, `packets` | PK on `ts` |
| `rules` | `rule_id` (`String(40)`) | `enabled`, `severity`, `cooldown_s`, `params` (`JsonType`) | PK on `rule_id` |

`query_alerts()` orders deterministically by `(ts.desc(), id.desc())`, uses PostgreSQL `<<=` for CIDR queries, and streams SQLite subnet scans until `limit` is reached.

### 2.2 Cloud Attack Lab Schema (`cloud/schema.sql`)
Isolated inside Neon PostgreSQL schema `lab` (role `netguard_api`):
- `lab.runs` (per-launch outcome, verdict, steps, `detect_s`, `block_s`, `timeline` 60-slice replay array, `sample`)
- `lab.alerts`, `lab.blocks` (with partial index `blocks_open WHERE unblocked_at IS NULL`), `lab.scores`, `lab.traffic`, `lab.port_stats`.

---

## 3. REST & WebSocket API Contracts

### 3.1 Local / Lab API (`netguard/api/app.py`, `http://127.0.0.1:8000`)

**Security Middleware:**
- Allowed `Host`: `127.0.0.1`, `localhost`, `[::1]`, `testserver`, or `cfg.api_host` (else `403`).
- Non-GET requests require `X-NetGuard: 1` and matching `Origin` if `Origin` is sent (else `403`).
- `WS /ws` closes mismatched `Host`/`Origin` with code `1008`.

| Method & Path | Params / Body | Response / Behavior |
| --- | --- | --- |
| `GET /api/health` | – | `{"ok": true, "mode": "live"\|"replay", "database": true\|false\|null}` |
| `GET /api/stats` | – | `uptime_s`, `packets`, `bytes`, `alerts`, `blocked`, `alerts_rate_limited`, `hits_from_blocked`, `ingress_duplicates_skipped`, `firewall`, `database`, `db_errors`, `rules`, `rule_errors`, `decode_errors`, sniffer stats |
| `GET /api/topology` | – | Static router/zones/nodes/fallback_nodes metadata (`build_topology`), `firewall` mode, and rolling 1 s `node_stats` (`tx`, `rx`, `dropped`) |
| `GET /api/catalog` | – | Attack catalog (`portscan`..`normal`) with live thresholds read from `config.yaml` and `HOSTS` map |
| `POST /api/launch` | JSON `{"type": "...", ...}` | Builds live `PacketSummary` packets via `live_launch()`, streams them in a background thread, emits `launch` WS event |
| `GET /api/alerts` | `since`, `until`, `attack`, `ip` (or CIDR), `severity`, `rule_id`, `limit` (`≤5000`) | Newest-first alert dicts from DB (or `recent_alerts` deque max 500) |
| `GET /api/alerts/summary` | `since` | Dict mapping `attack -> count` |
| `GET /api/blocks` | – | Active blocks enriched with `cisco_acl` for external IP blocks |
| `GET /api/blocks/history` | `limit` (`1..5000`) | Historical `blocks` rows |
| `POST /api/blocks/{key}/unblock` | `key` (`ip:...` or `mac:...`) | Removes `iptables` rule, resets risk & engine cooldowns, updates DB (`by="dashboard"`), emits `unblock` WS event |
| `GET /api/scores` | `n` (`1..100`) | Top decayed risk scores |
| `GET /api/acl` | – | `text/plain` regenerated Cisco IOS config for `R2` |
| `GET /api/traffic` | `seconds` (`≤3600`) | Recent 1-second protocol buckets |
| `GET /api/rules` | – | Enabled rules and active thresholds |
| `POST /api/reset` | – | Unblocks all, resets risk, engine, and `FlowTracker`, emits `reset` WS event |
| `WS /ws` | – | Sends `hello` (`stats` + `recent` 50), then streams `alert`, `block`, `unblock`, `flows` (`250 ms`), `launch`, `tick`, `reset` |

### 3.2 Cloud Attack Lab API (`cloud/main.py`)
Stateless endpoints over HTTPS (`https://netguard-nidps.vercel.app`):
`GET /api/health`, `GET /api/catalog`, `GET /api/state`, `GET /api/analysis`, `GET /api/run/{id}`, `POST /api/attack`, `POST /api/unblock`, `POST /api/reset`.

---

## 4. Dashboard UI Design (`dashboard/`)

- **Assets:** `dashboard/index.html`, `dashboard/style.css`, `dashboard/app.js` (767 lines), `dashboard/topology.js` (1,214 lines), vendored offline `vendor/chart.umd.min.js`. Zero external CDN calls.
- **5-Tab Architecture:**
  1. **Launch (`#tab-launch`):** Interactive attack selector (`portscan`..`normal`), parameter knobs (`ports`, `rate`, `scan`, HTTP presets, DNS qname), real-time launch trigger (`POST /api/launch`), and copyable equivalent `./lab/attack.sh` terminal command.
  2. **Live topology (`#tab-live`):**
     - **5-Stage Pipeline Strip:** `1. Capture` → `2. Route` → `3. Analyse` → `4. Score` → `5. Respond`.
     - **Host-as-Router SVG + Canvas Stage:** Displays `Internet` (`Attacker .50`, `ext-other`), `Office LAN · VLAN 10` (`Client .10`, `Insider .20`, `office-other`), center `Host Router + NetGuard IDPS` (with firewall shield & gateways), and `Server DMZ · VLAN 20` (`Web .66`, `FTP .67`, `DNS .68`, `dmz-other`).
     - **60 fps Particle Engine (`topology.js`):** Animates `flows` (`routed`, `intra`, `to-router` `✕ DROP`), respects `prefers-reduced-motion`, offers **Pause/Resume**, **Expand**, clickable **Node Inspector**, and **Live Packet Trace** strip.
     - **KPI Tiles & Triage Panels:** PPS, analysed/drops, alerts & O5 latency (ms), blocked count, risk scores, mini active-blocks table, and searchable/severity-filterable **Live alerts** feed.
  3. **Analysis (`#tab-analysis`):** 60-second protocol PPS Chart.js graph + full database **Alert history** search (`attack`, `ip`/CIDR, `severity`, time window).
  4. **Blocked (`#tab-blocked`):** Active blocks table (with live countdown, `Unblock`, `Copy ACL`) + regenerated **Cisco ACL for R2** viewer (`Copy ACL`).
  5. **How it works (`#tab-how`):** 5-stage visual summary + live `config.yaml` rules reference table.

---

## 5. Network & Lab Topology Design

### 5.1 Dual-Environment Addressing Plan (`config.yaml`, `packet-tracer/README.md`, `lab/docker-compose.yml`)

| Zone | VLAN | Subnet / Mask | Gateway | Hosts & Role |
| --- | --- | --- | --- | --- |
| **Office LAN** | 10 | `172.16.0.0/26` (`255.255.255.192`) | `172.16.0.1` | PT: DHCP `.10–.62` (`.1–.9` excluded); Docker (`ng-office`): `ng-client` `.10`, `ng-insider` `.20` |
| **Server DMZ** | 20 | `172.16.0.64/28` (`255.255.255.240`) | `172.16.0.65` | `ng-web` `.66` (Apache+SSH), `ng-ftp` `.67` (vsftpd+SSH in launcher), `ng-dns` `.68` (`*.netguard.lab`) |
| **Monitoring** | 30 | `172.16.0.80/29` (`255.255.255.248`) | `172.16.0.81` | PT: NetGuard station `.82` |
| **R1–R2 Link** | – | `172.16.0.88/30` (`255.255.255.252`) | – | PT only: `R1` `.89`, `R2` `.90` (OSPF Area 0) |
| **R2–ISP WAN** | – | `203.0.113.0/29` (`255.255.255.248`) | – | PT only: `ISP` `.1`, `R2` `.2` (PAT), static NAT for Web `.3` |
| **Internet** | – | `198.51.100.0/24` (`255.255.255.0`) | `198.51.100.1` | `ng-attacker` `.50`; PT `Public-Server` `.10` |
| **Docker Mgmt** | – | Docker bridge `ng-mgmt` | – | `ng-db` PostgreSQL 16 (`127.0.0.1:5432`, not sniffed) |

### 5.2 Linux `iptables` Chain Layout (`lab/setup_host.sh`, `netguard/respond/firewall.py`)
```text
DOCKER-USER
  ├─ 1: -j NETGUARD
  │      ├─ -s <attacker_ip> -j DROP
  │      └─ -m mac --mac-source <insider_mac> -j DROP
  ├─ 2..4: ACCEPT lab inter-subnet routing (--comment netguard-lab)
```
`br_netfilter` (`net.bridge.bridge-nf-call-iptables=1`) routes intra-bridge frames through `iptables` so MAC blocks also halt L2/L3 communication from `ng-insider`.
