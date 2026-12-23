# Live Host-as-Router Network Topology Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add a real-time Host-as-Router live network topology panel to the NetGuard local dashboard that animates actual normal, attack, and router-blocked packet flows across the Docker lab zones.

**Architecture:** A thread-safe `FlowTracker` in `netguard/topology.py` aggregates captured `(src, dst, proto, verdict)` flows inside `NetGuard.handle_packet()` and flushes capped batches over WebSocket every 250 ms from `_tick_loop`, alongside a `GET /api/topology` metadata endpoint. On the frontend, `dashboard/topology.js` renders an offline-safe layered SVG (zones, 6 lab devices, Host Router + NetGuard shield) + 60 fps HTML5 Canvas (animated packet dots, router drop bursts, intra-LAN bus) integrated into `dashboard/index.html` and `dashboard/app.js`.

**Tech Stack:** Python 3.12, FastAPI + WebSocket, pytest, Plain JavaScript, SVG + HTML5 Canvas, vendored Tailwind CSS.

**Spec:** [docs/superpowers/specs/2026-12-07-live-topology-design.md](../specs/2026-12-07-live-topology-design.md)

## Global Constraints

- Offline vendored frontend: zero external CDNs, zero build step, plain JS only.
- XSS safety: never assign untrusted strings (`src_ip`, `dst_ip`, `attack`, `sample`, `evidence`) to `innerHTML`; always use `textContent` or Canvas drawing APIs.
- Existing tests (including `tests/unit/test_pipeline.py::test_api_end_to_end`) must continue passing without modifying their assertions.
- Exact IP plan: `ng-inet` `198.51.100.0/24` (gw `.1`, Attacker `.50`), `ng-office` `172.16.0.0/26` (gw `.1`, Client `.10`, Insider `.20`), `ng-dmz` `172.16.0.64/28` (gw `.65`, Web `.66`, FTP `.67`, DNS `.68`).
- Respect `prefers-reduced-motion: reduce` in frontend animation.

## Review Focus

- Spoofed SYN flood with 500+ random `10.x.x.x` sources in lab mode must map to `ext-other` (Internet), stay capped at 24 flows per flush, and never crash or leak unbounded memory.
- Synthetic `tests/pcaps/arp_spoof.pcap` (where MAC `02:42:ac:10:00:14` never sends IPv4 first) must attribute spoofed gateway ARP frames to `172.16.0.20` (`Insider → Client`, `hop="intra"`), never `router → Client`.
- MAC-blocked `Insider` sending L2 ARP must keep `hop="intra"` with `verdict="blocked"`, while `Insider` sending L3 traffic to DMZ/Internet gets `hop="to-router"` with `verdict="blocked"`.
- Dry-run/replay return packets addressed to an already-blocked host (`dst_blocked=True`) must be suppressed from topology flows while live `iptables` traffic and `TrafficStats` remain unaffected.
- `NetGuard.handle_packet()` must never publish directly to `Hub`, ensuring `test_api_end_to_end` receives only `hello`, `alert`, and `block`.

---

### Task 1: Backend `netguard/topology.py` (`build_topology` and `FlowTracker`)

**Files:**
- Create: `netguard/topology.py`
- Create: `tests/unit/test_topology.py`

**Interfaces:**
- Consumes: `Config` (`netguard/config.py`), `PacketSummary`, `Alert` (`netguard/models.py`)
- Produces:
  - `build_topology(cfg: Config, mode: str, ifaces: list[str] | None = None, lab_mode: bool = True, router_ips: set[str] | None = None) -> dict[str, Any]`
  - `FlowTracker(cfg: Config, lab_mode: bool = True, router_ips: set[str] | None = None, max_flows: int = 24, alert_sticky_s: float = 1.5)`
  - `FlowTracker.record(pkt: PacketSummary, alerts: list[Alert], is_blocked: bool = False, dst_blocked: bool = False) -> None`
  - `FlowTracker.flush(now: float | None = None) -> list[dict[str, Any]]`
  - `FlowTracker.node_snapshot(now: float | None = None) -> dict[str, dict[str, int]]`
  - `FlowTracker.reset() -> None`

- [ ] **Step 1: Write failing unit tests in `tests/unit/test_topology.py`** covering:
  - `test_build_topology_lab_layout`: verifies `router`, 3 `zones`, 6 `nodes`, `fallback_nodes`, and `lab_mode=True`.
  - `test_routed_normal_flow`: Client `172.16.0.10` → Web `172.16.0.66` produces `verdict="normal"`, `hop="routed"`, `proto="TCP"`, `count=1`, and non-empty `sample`.
  - `test_blocked_cross_zone_flow_stops_at_router`: Attacker `198.51.100.50` → Web `172.16.0.66` with `is_blocked=True` produces `verdict="blocked"`, `hop="to-router"`.
  - `test_alert_sticky_between_cooldowns`: Packet with alert followed 0.5 s later by packet without alert still yields `verdict="alert"` (within 1.5 s window), then returns to `"normal"` after >1.5 s.
  - `test_arp_spoof_attribution_learned_docker_mac_and_fallback`: Tests (1) learned IPv4 `mac_to_ip`, (2) Docker synthetic MAC `02:42:ac:10:00:14` without prior IPv4 → `172.16.0.20`, and (3) unmapped MAC with `arp_spoof` alert → `office-other` (never `"router"`).
  - `test_mac_blocked_intra_lan_vs_routed_hop`: `Insider → Client` ARP with `is_blocked=True` keeps `hop="intra"` and `verdict="blocked"`; `Insider → Web` TCP with `is_blocked=True` gets `hop="to-router"` and `verdict="blocked"`.
  - `test_dry_run_dst_blocked_suppresses_return_flow`: `Web → Attacker` with `dst_blocked=True` produces no flushed flow.
  - `test_spoofed_flood_capped_and_mapped_to_internet`: 500 distinct `10.0.x.y` sources in lab mode map to `ext-other` and `flush()` caps to `<= 24` flows prioritized by `blocked > alert > normal`, then `count`.
  - `test_local_mode_routing_and_reset`: Local mode maps `router_ips` to `"router"`, same-subnet local IPs to `office-other`, external IPs to `ext-other`; `reset()` clears all accumulated flows and sticky alerts.
- [ ] **Step 2: Run `.venv/bin/pytest tests/unit/test_topology.py -v`** — Expected: FAIL (`ModuleNotFoundError: No module named 'netguard.topology'`).
- [ ] **Step 3: Implement `netguard/topology.py`** matching all spec contracts and interfaces cleanly with thread-safe locking (`threading.Lock`) and bounded caches.
- [ ] **Step 4: Run `.venv/bin/pytest tests/unit/test_topology.py -v`** — Expected: PASS.

---

### Task 2: Wire `NetGuard`, CLI (`__main__.py`), and FastAPI (`/api/topology`)

**Files:**
- Modify: `netguard/runtime.py`
- Modify: `netguard/__main__.py`
- Modify: `netguard/api/app.py`
- Modify: `tests/unit/test_topology.py`

**Interfaces:**
- Consumes: `FlowTracker`, `build_topology` from `netguard/topology.py`
- Produces:
  - `NetGuard(..., lab_mode: bool = True, router_ips: set[str] | None = None)`
  - `NetGuard.flush_flows(now: float | None = None) -> list[dict[str, Any]]` (publishes `event("flows", {"ts": now, "items": items, "nodes": nodes})` when `items` non-empty)
  - `NetGuard.topology() -> dict[str, Any]`
  - `GET /api/topology` HTTP endpoint
  - `_tick_loop` waking at 0.25 s intervals (flushing flows every 0.25 s, rolling `tick()` every 1.0 s)

- [ ] **Step 1: Add failing integration/API tests to `tests/unit/test_topology.py`**:
  - `test_api_topology_endpoint`: `GET /api/topology` returns 200 with `router`, `zones`, `nodes`, `lab_mode`, `firewall`.
  - `test_runtime_flush_flows_publishes_ws_event_and_keeps_handle_packet_quiet`: verifies `handle_packet` records flows without publishing directly to `hub`, `flush_flows()` publishes `{"type": "flows", "data": ...}`, and `reset()` clears flows.
  - `test_replay_pcaps_produce_expected_topology_flows`: replays `tests/pcaps/normal.pcap`, `tests/pcaps/synflood.pcap`, and `tests/pcaps/arp_spoof.pcap` through `NetGuard` and verifies normal routed flows, blocked drop flows at router, and `Insider → Client` intra-LAN ARP flows.
- [ ] **Step 2: Run `.venv/bin/pytest tests/unit/test_topology.py -v`** — Expected: FAIL (new tests fail on missing `lab_mode`/`flush_flows`/`/api/topology`).
- [ ] **Step 3: Update `netguard/runtime.py`, `netguard/__main__.py`, and `netguard/api/app.py`**:
  - Wire `FlowTracker`, `lab_mode`, `router_ips`, `flush_flows()`, 0.25 s sub-tick loop, `reset()`, and `GET /api/topology`.
  - In `netguard/__main__.py`, pass `lab_mode=lab` and in local mode pass `router_ips=set(router_binding().keys())` (separating real gateway from host IP).
- [ ] **Step 4: Run `.venv/bin/pytest tests/unit/test_topology.py tests/unit/test_pipeline.py -v`** — Expected: PASS.

---

### Task 3: Frontend Live Host-as-Router Topology (`dashboard/topology.js`, `dashboard/index.html`, `dashboard/app.js`)

**Files:**
- Create: `dashboard/topology.js`
- Modify: `dashboard/index.html`
- Modify: `dashboard/app.js`

**Interfaces:**
- Consumes: `GET /api/topology`, WebSocket events (`flows`, `alert`, `block`, `unblock`, `tick`, `reset`), `PROTO_COLOURS`, `api()`, `toast()` from `dashboard/app.js`
- Produces: `window.NetGuardTopology` module mounted inside `#topology-card` in `dashboard/index.html` with `init(topo)`, `onFlows(data)`, `onAlert(alert)`, `onScores(scores)`, `onBlocks(blocksMap)`, `onStats(stats)`, `onReset()`.

- [ ] **Step 1: Add the `#topology-card` section to `dashboard/index.html`** below KPI cards and above Traffic + Top Attackers, including header legend, Pause/Resume & Expand/Compact buttons, SVG+Canvas stage container, live packet trace strip, inline node inspector panel, and `<script src="topology.js"></script>` before `app.js`.
- [ ] **Step 2: Implement `dashboard/topology.js`**:
  - Crisp Host-as-Router vector layout (Internet top-left, Office VLAN 10 bottom-left with intra-LAN bus, Host Router + NetGuard IDPS shield center with `.1 / .1 / .65` gateways and firewall badge, Server DMZ right with Web/FTP/DNS; dynamic fallback pills `ext-other`, `office-other`, `dmz-other` shown only when active).
  - `requestAnimationFrame` Canvas overlay (HiDPI `devicePixelRatio`, `ResizeObserver`) animating routed 2-hop packets (`src → router → dst`), blocked router drops (`src → router` + crimson `✕ DROP` burst), intra-LAN ARP packets (`Insider ↔ Client` + sensor mirror pulse + `"L3 blocked · L2 ARP"` indicator when MAC-blocked), capped at 180 particles, honoring `prefers-reduced-motion`.
  - Interactive node click inspector (Name, IP, Zone, TX/RX/Drop pps, Risk score, Block status + quick Unblock button) and live XSS-safe monospace packet trace strip (`textContent` only).
- [ ] **Step 3: Wire `dashboard/app.js`** to load `/api/topology` on `loadInitial()`, forward `flows`, `alert`, `block`, `unblock`, `tick`, and `reset` WebSocket events to `window.NetGuardTopology`, and verify JS syntax with `node --check dashboard/topology.js dashboard/app.js`.

---

### Task 4: Full Verification & Fresh Code Review

- [ ] **Step 1: Run full `pytest` suite** (`.venv/bin/pytest -q`) and JS syntax checks (`node --check dashboard/topology.js dashboard/app.js`) and XSS safety grep (`innerHTML` check in `dashboard/`).
- [ ] **Step 2: Live end-to-end replay smoke test** spinning up `netguard replay tests/pcaps/normal.pcap tests/pcaps/synflood.pcap tests/pcaps/arp_spoof.pcap --serve --realtime --speed 4` briefly on a test port and verifying `/api/topology`, `/` HTML, `topology.js`, and WebSocket `flows` frames in real time.
- [ ] **Step 3: Dispatch fresh code reviewer subagent** to inspect the complete diff against the spec and Review Focus; address any Critical/Important findings via TDD and re-verify full suite green.
