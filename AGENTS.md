# AGENTS.md — NetGuard AI & Engineering Handoff

> **Read this file first.** It gives any AI coding assistant or new engineer complete situational awareness of **NetGuard** (`v1.0.0`), its non-negotiable invariants, module ownership, exact commands, and current completion state.

---

## 1. Project Identity

- **Name:** NetGuard — Real-Time Network Intrusion Detection & Prevention System (IDPS)
- **Course / Context:** CS-2006 Computer Networks Lab · FAST-NUCES Peshawar · Group 7
- **Primary Language & Runtime:** Python `>= 3.11` (CI uses Python `3.12`)
- **Core Stack:** Scapy `AsyncSniffer`, FastAPI + Uvicorn + WebSockets, SQLAlchemy (`PostgreSQL 16` / `Neon` / `SQLite` WAL fallback), Linux `iptables`, vanilla JS + CSS + Chart.js (vendored offline), Docker Compose (`routed` bridges), Vercel Serverless (`cloud/`), Cisco Packet Tracer 8.
- **License:** MIT

---

## 2. Deep Documentation Map

| File | Purpose | Read When |
| --- | --- | --- |
| [AGENTS.md](AGENTS.md) | AI onboarding, hard invariants, repo map, commands | Starting any session |
| [docs/PRD.md](docs/PRD.md) | Objectives (O1–O6), MoSCoW scope, FR/NFRs, post-proposal deltas | Checking requirements or scope |
| [docs/architecture.md](docs/architecture.md) | Threading model, packet pipeline, live topology, cloud lab, security | Changing runtime, capture, detect, respond, topology, or API |
| [docs/DESIGN.md](docs/DESIGN.md) | Contracts, DB schemas (local & cloud), REST/WS specs, 5-tab UI, VLSM/lab IPs | Modifying schemas, endpoints, dashboard, or lab IPs |
| [docs/SKILLS.md](docs/SKILLS.md) | Tech competencies, rule/API playbooks, CI gates (`ruff`, `shellcheck`, `pytest`), runbooks | Adding rules, debugging, or onboarding |
| [docs/capture-and-detection.md](docs/capture-and-detection.md) | Beginner walkthrough of `capture/` and `detect/` | Explaining packet decoding/rules |
| [docs/prevention-and-api.md](docs/prevention-and-api.md) | Walkthrough of `respond/` and `api/`, post-proposal changes & demo steps | Explaining risk, iptables, ACLs, API security |
| [docs/superpowers/specs/2026-12-07-live-topology-design.md](docs/superpowers/specs/2026-12-07-live-topology-design.md) | Detailed design spec for Host-as-Router live topology | Working on `topology.py` or `dashboard/topology.js` |
| [cloud/README.md](cloud/README.md) | Vercel + Neon serverless Cloud Attack Lab documentation | Working on or deploying `cloud/` |
| [docs/team_plan.md](docs/team_plan.md) | Historical proposal-vs-code deltas & status log | Preparing report/demo updates |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Branching, PR checklist, code ownership | Opening a branch or PR |

---

## 3. Repository Layout & Ownership

| Path | Responsibility | Owner (Lead / Support) |
| --- | --- | --- |
| `netguard/models.py` | Shared contracts: `PacketSummary`, `Alert`, `Severity`, `event()`, keys | **Shared — do not alter without team agreement** |
| `netguard/config.py`, `config.yaml` | Typed YAML config loader (`NETGUARD_DB_URL` override) & rule thresholds | Shared |
| `netguard/runtime.py`, `netguard/__main__.py` | Pipeline orchestrator (`NetGuard`), `0.25 s` flow / `1 s` tick loop, CLI (`run`, `replay`, `serve`, `initdb`) | Shared |
| `netguard/topology.py` | Host-as-Router static topology metadata (`build_topology`) & `FlowTracker` (`250 ms` batching) | Shared / Frontend-Backend |
| `netguard/launcher.py` | On-demand live packet generator (`build_catalog`, `build_packets`, `live_launch`) | Shared |
| `netguard/traffic.py` | Per-second protocol & byte counters (`TrafficStats`) | Shared |
| `netguard/capture/` | `Sniffer` (`AsyncSniffer` + `200k` queue + `started_callback`) & `decode()` | Arslan Tariq / Hamza Rana |
| `netguard/detect/` | `DetectionEngine`, sliding windows (`window.py`), 9 hardened rules (`rules/*.py`) | Arslan Tariq / Umair, Hashir |
| `netguard/respond/` | `RiskTracker`, `Firewall` (`NETGUARD` iptables chain), `AclGenerator`, `Responder` | Hamza Rana / Arslan Tariq |
| `netguard/api/` | FastAPI routes & security middleware (`app.py`), WebSocket `Hub` (`hub.py`) | Hamza Rana / Ahmad Mughal |
| `netguard/db/` | SQLAlchemy schema (`schema.py`), Postgres/SQLite `Database` & `DbWriter` (`repo.py`) | Ahmad Mughal / Hamza Rana |
| `dashboard/` | 5-tab UI (`index.html`, `style.css`, `app.js`, `topology.js`) + offline vendored Chart.js | Ahmad Mughal / Hashir |
| `cloud/` | Vercel serverless Cloud Attack Lab (`main.py`, `sim.py`, `schema.sql`, `public/`, `deploy.sh`) | Arslan Tariq / Team |
| `packet-tracer/` | Cisco IOS configs (`configs/*.txt`) + build/verification guide (`README.md`) | Mohammad Hashir / Ahmad |
| `lab/` | Docker Compose (`routed` bridges), attack scripts, `setup_host.sh`, `run_test_matrix.py` | Sardar Umair / Arslan |
| `tests/` | Unit tests (`tests/unit/`), integration (`tests/integration/`), `.pcap` captures (`tests/pcaps/`) | Umair + Module Owners |
| `tools/` | `make_sample_pcaps.py`, `compare_wireshark.py` (O2), `make_guide.py` | Arslan Tariq |

---

## 4. Non-Negotiable Architectural & Security Invariants

An AI modifying this codebase **must preserve** these invariants:

1. **Contracts in `netguard/models.py` are frozen:** Modules interact solely via `PacketSummary`, `Alert`, `Severity`, and `event()`. Do not rename or remove fields without updating `netguard/`, `cloud/`, and all tests.
2. **Capture never blocks on analysis, flows, or DB I/O:**
   - `Sniffer._enqueue()` only increments `captured` and pushes to `queue.Queue(maxsize=200_000)`.
   - `DbWriter` batches SQL inserts every `0.5 s` on a dedicated daemon thread.
   - `Hub.publish()` pushes via `loop.call_soon_threadsafe` into `asyncio.Queue(maxsize=10_000)`.
   - `FlowTracker` aggregates into bounded buckets (`max_flows=24`) flushed every `0.25 s` rather than streaming raw packets over WebSocket.
3. **Deterministic replay timestamps:** Rules and sliding windows must use `p.ts` (`pkt.time`), **never** `time.time()`, so `.pcap` replay is deterministic.
4. **TCP ECN-evasion protection:** Rules must compare `p.flags` (strips `E`, `C`, and `N`), never raw `p.tcp_flags`.
5. **Ingress-only & foreign-packet deduplication:** `NetGuard._is_ingress()` analyzes bridge-owned traffic on its ingress bridge and deduplicates non-subnet/spoofed packets across bridges within `1.0 s` using `ip_id` + 5-tuple (`_recent_foreign`). ARP always passes.
6. **Bounded memory under floods:** `SlidingCounter`/`DistinctCounter` (`max_keys=50_000`), `ArpSpoofRule` (`MAX_BINDINGS=50_000`), `DetectionEngine` (`MAX_COOLDOWN_KEYS=100_000`), and `FlowTracker` (`MAX_CACHE=2048`) all evict stale entries so randomized floods cannot exhaust RAM.
7. **Anti-self-DoS & root API protection:**
   - Whitelisted gateways/servers in `config.yaml` (and local mode's own IP + router IP) are never blocked.
   - `netguard/api/app.py` must keep `Host` validation, `X-NetGuard: 1` header enforcement on non-GET requests, and `Origin` verification on `POST` + `/ws`.
8. **XSS-safe dashboard:** `dashboard/app.js` and `dashboard/topology.js` must use `textContent` / DOM helpers (`el()`) / Canvas APIs, **never** `innerHTML`, because `Alert.evidence` contains raw attacker payloads.
9. **Whole-ACL regeneration:** `AclGenerator.full_config()` always issues `no ip access-list extended NETGUARD-BLOCK` before writing `deny` lines so denies stay above `permit ip any any`.
10. **WebSocket test contract preserved:** `NetGuard.handle_packet()` must not emit unsolicited `flows` frames directly (only `_tick_loop()` flushes flows after `ng.start()`), keeping `test_api_end_to_end` deterministic.
11. **Normal traffic zero-false-alarm gate:** Any threshold change must still yield `0 alerts` on `tests/pcaps/normal.pcap`.

---

## 5. Standard Commands (Verified on `origin/main` `c4e96cd`)

```bash
# 1. Environment setup (Python >= 3.11; CI uses 3.12)
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"

# 2. Lint (Python + shell scripts) & full test suite (runs without root/Docker; exact count in results/verified-results.md)
.venv/bin/ruff check netguard tests tools lab cloud
shellcheck -S warning lab/*.sh lab/attacks/*.sh run_demo.sh run_live.sh
.venv/bin/pytest -q

# 3. Normal-traffic false-alarm gate (CI check)
NETGUARD_DB_URL=sqlite:// .venv/bin/python -m netguard replay -q tests/pcaps/normal.pcap

# 4. Live dashboard + interactive attack launcher (no root, no Docker, no recorded pcaps)
.venv/bin/python -m netguard serve

# 5. Offline demo dashboard (no root, no Docker, replays real-tool pcaps in a loop)
./run_demo.sh

# 6. Local live capture on Mac/Linux Wi-Fi or Ethernet (requires sudo; dry-run unless --block)
./run_live.sh

# 7. Live Docker lab on Ubuntu Linux demo laptop
cd lab && docker compose up -d --build && sudo ./setup_host.sh
cd .. && sudo .venv/bin/python -m netguard run

# 8. Automated live test matrix (run against live Ubuntu lab)
.venv/bin/python lab/run_test_matrix.py
```

---

## 6. Project Completion Status (As of 2026-12-12)

- **Completed & Verified (full suite passing on 2026-12-12 — see `results/verified-results.md` for the exact count — `ruff` clean including `cloud/`, `0` alerts on `normal.pcap`):**
  - Full Python pipeline (`capture`, `decoder`, hardened `detect` with 9 rules, `respond`, `api`, `db`), live Host-as-Router `topology.py` + interactive `launcher.py`, redesigned 5-tab `dashboard/`, Vercel + Neon `cloud/` lab, `lab/` Docker + attack scripts, `packet-tracer/configs/*.txt`, unit/integration tests, and synthetic + real-tool pcaps.
  - Note: `.github/CODEOWNERS` includes `@ranahamza16` for `/netguard/respond/` and `/netguard/api/` (merged via PR #7).
- **Pending Team Deliverables (Outside Mac Sandbox):**
  - `packet-tracer/netguard.pkt` binary file to be built in Packet Tracer 8 (Hashir) and tested with `R2` ACLs.
  - First live `sudo` run + `lab/run_test_matrix.py` live measurements on the Ubuntu Linux demo laptop (Umair + team). `results/verified-results.md` covers only replay, local dashboard, and simulated Vercel evidence.
  - Final consolidated project report & presentation slides.
