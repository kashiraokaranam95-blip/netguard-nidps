# Live Host-as-Router Network Topology — Design Document

**Date:** 2026-12-07  
**Project:** NetGuard NIDPS (CS2006 Computer Networks Lab)  
**Scope:** Backend flow aggregation + Live animated Host-as-Router topology panel on the local dashboard

---

## 1. Intent & Why

In the NetGuard Docker lab ([lab/docker-compose.yml](../../../lab/docker-compose.yml)), six containerized hosts live across three routed subnets (`Internet`, `Office LAN / VLAN 10`, and `Server DMZ / VLAN 20`), with the user's Linux machine acting as the router and running NetGuard + `iptables` (`DOCKER-USER` → `NETGUARD`).

Currently, the local dashboard ([dashboard/index.html](../../../dashboard/index.html)) displays aggregate protocol charts, alert logs, risk scores, blocked hosts, and Cisco ACLs, but does not visually show **how packets travel across the network**. During the course demo for the instructor, the presenter wants to launch normal traffic or attacks (e.g., `client → web`, `attacker → web/ftp/dns`, `insider → client`) and watch real packets travel from source PC → through the Host Router/NetGuard engine → to the destination, and visibly get intercepted and dropped at the router once NetGuard blocks an attacker — visually echoing Cisco Packet Tracer's Simulation Mode while staying truthful to the live Docker lab.

---

## 2. Goals, Non-Goals, and Anti-Goals

### Goals
- **Real packet-driven animation:** Animate actual captured packets (normal traffic, attack traffic, and blocked/dropped traffic) across the Host-as-Router topology in near real time (~250 ms latency).
- **Clear routing visualization:** Show inter-subnet traffic traversing `Source Host → Host Router (NetGuard IDPS) → Destination Host`, and intra-LAN traffic (such as `insider → client` ARP spoofing or office pings) moving directly within the Office LAN zone while still visible to NetGuard's sensor.
- **Visual enforcement (IPS proof):** When a source IP or MAC is blocked by NetGuard's firewall, incoming packets from that attacker visibly travel from the attacker to the Host Router, hit the firewall shield, and stop with a red drop flash (`DROPPED`) — never reaching the target server — while legitimate `client → web` traffic continues passing through.
- **Zero-friction demo experience:** Works automatically in both **live Docker lab mode** (`netguard run`) and **offline pcap replay demo mode** (`netguard replay ... --serve --realtime`), works 100% offline with zero new third-party dependencies, and stays visible alongside the existing KPI cards, traffic chart, live alerts, and Cisco ACL.
- **Interactive inspection & demo controls:** Clicking a node opens a lightweight inline inspector showing its IP/zone, live PPS in/out, risk score, block status, and recent flows. Includes **Pause / Resume** (to freeze mid-attack while explaining to the instructor) and **Expand / Compact** layout toggle, plus a compact live packet trace ticker inside the panel.

### Non-Goals
- Replacing the Cisco Packet Tracer `.pkt` deliverable or simulating Cisco IOS routing protocols (OSPF/NAT/DHCP) inside the browser.
- Streaming every individual raw packet over WebSocket (would break browser responsiveness during a 1,000+ pps SYN flood).
- Modifying the separate Vercel cloud simulator (`cloud/`).
- Changing detection rules, risk scoring thresholds, or `iptables` enforcement logic.

### Anti-Goals (What would make this a failure)
- **Fake or purely alert-driven animations:** Normal `client → web` traffic must visibly animate even when zero alerts are firing.
- **Browser freeze during floods:** Launching `synflood` or `icmpflood` must keep the UI smooth (60 fps animation cap, bounded active particles, aggregated flow batches).
- **XSS vulnerability:** Dynamic text (hostnames, IPs, attack labels, evidence) must strictly use `textContent` / canvas drawing APIs — never `innerHTML`.
- **Breaking existing tests or WebSocket consumers:** Existing unit/integration tests (especially `test_api_end_to_end` which reads the exact first 3 WebSocket messages after `hello`) must continue to pass untouched.

---

## 3. Constraints

- **Offline vendored frontend:** Plain HTML + Tailwind (vendored) + plain JS (no React/Vue/bundler, no CDN links).
- **Existing IP plan & zones** (shared by `lab/docker-compose.yml`, `config.yaml`, `packet-tracer/README.md`, and `tests/pcaps/`):
  - **Internet (`ng-inet`, `198.51.100.0/24`, gw `198.51.100.1`):** `Attacker` (`198.51.100.50`), plus dynamic bucket/badges for other external or spoofed IPs (e.g., `198.51.100.51+` during `--spread-attacker`, or random spoofed sources during distributed SYN floods).
  - **Office LAN — VLAN 10 (`ng-office`, `172.16.0.0/26`, gw `172.16.0.1`):** `Client` (`172.16.0.10`), `Insider` (`172.16.0.20`).
  - **Server DMZ — VLAN 20 (`ng-dmz`, `172.16.0.64/28`, gw `172.16.0.65`):** `Web` (`172.16.0.66`), `FTP` (`172.16.0.67`), `DNS` (`172.16.0.68`).
  - **Center:** `Host Router + NetGuard IDPS` (owns gateways `198.51.100.1`, `172.16.0.1`, `172.16.0.65`).
- **Local mode fallback (Engineering call):** `NetGuard` tracks `lab_mode: bool` (True when sniffing the configured Docker lab bridges or running `replay`; False when running local-mode capture on Wi-Fi/Ethernet).
  - In **lab / replay mode**, node/zone mapping uses the configured lab bridge subnets strictly (`ng-office` `172.16.0.0/26` → `office-other`, `ng-dmz` `172.16.0.64/28` → `dmz-other`, all other IPs including spoofed `10.x.x.x` sources on `ng-inet` → `ext-other`), guaranteeing spoofed SYN floods always originate from the Internet zone.
  - In **local mode** (Docker lab offline), the same topology canvas renders with a subtle `"Local capture on <iface> (Docker lab offline)"` badge on the Host Router node; the real default gateway maps to `"router"`, this machine's own IP and same-subnet peers map to `office-other`, and external IPs map to `ext-other`. The 6 lab host icons remain dimmed/idle so the layout stays stable and familiar.
- **Ingress deduplication preserved:** `NetGuard.handle_packet()` already runs `_is_ingress()` so routed packets seen on two Docker bridges are processed once; flow tracking happens right after `_is_ingress()` succeeds so packets are never double-counted.
- **Accessibility:** Respect `prefers-reduced-motion: reduce` (disable flying particles, show static pulsing/highlighted links and live counters instead).

---

## 4. Approaches Considered

### Approach A — Live Topology Panel on the Dashboard + Fast Flow Stream *(Chosen)*
- Add a thread-safe `FlowTracker` in the backend that aggregates `(src_ip, dst_ip, proto, status)` flows and flushes a compact `flows` WebSocket message every **250 ms** (only when non-empty) from the background ticker, plus a `GET /api/topology` endpoint returning the static zone/node layout and current host states.
- Embed a full-width interactive **Host-as-Router Live Topology** panel directly below the KPI cards in `dashboard/index.html`, using layered SVG (crisp zones, devices, links, status rings) + HTML5 Canvas (60 fps animated packet particles and drop bursts), with an inline node inspector, live packet trace strip, and Pause/Expand controls.
- **Trade-off:** Moderate backend + frontend scope, keeps topology visible side-by-side with live alerts, risk bars, and Cisco ACL with zero tab switching during the demo.

### Approach B — Full-Screen Simulation Tab + Packet Inspector Rail
- Two-view switcher (`Dashboard | Live Topology`) dedicating the whole viewport to the topology and a Packet Tracer–style PDU header inspector sidebar.
- **Trade-off:** Deeper per-packet header inspection, but hides the live alerts, risk scores, blocked table, and Cisco ACL during the demo unless switching tabs.

### Approach C — Lightweight 1-Second Tick Overlay
- Attach flow counts to the existing 1-second `tick` message and pulse SVG links once per second.
- **Trade-off:** Minimal code, but 1-second batching feels sluggish and disconnected for quick commands (`ping`, `curl`, 0.2 s `nmap` scans).

**Why Approach A was chosen:** The user selected the **Host-as-Router** representation and **Approach A** so the instructor can see real-time packet flow, router blocking, alerts, risk escalation, and Cisco ACL updates together on one screen.

---

## 5. Detailed Design

### 5.1 Backend: Flow Tracking (`netguard/topology.py`)

Create a focused, testable module `netguard/topology.py` with two responsibilities:

1. **Topology Metadata (`build_topology(cfg, mode, ifaces)`)**
   - Returns the JSON structure served by `GET /api/topology`:
     - `router`: `{ id: "router", label: "Host Router + NetGuard", gateways: ["198.51.100.1", "172.16.0.1", "172.16.0.65"], interfaces: [...] }`
     - `zones`:
       - `inet`: `{ id: "inet", label: "Internet", iface: "ng-inet", subnet: "198.51.100.0/24", gateway: "198.51.100.1" }`
       - `office`: `{ id: "office", label: "Office LAN · VLAN 10", iface: "ng-office", subnet: "172.16.0.0/26", gateway: "172.16.0.1" }`
       - `dmz`: `{ id: "dmz", label: "Server DMZ · VLAN 20", iface: "ng-dmz", subnet: "172.16.0.64/28", gateway: "172.16.0.65" }`
     - `nodes`: known lab hosts:
       - `198.51.100.50` → `{ id: "198.51.100.50", name: "Attacker", role: "attacker", zone: "inet", ip: "198.51.100.50" }`
       - `172.16.0.10` → `{ id: "172.16.0.10", name: "Client", role: "client", zone: "office", ip: "172.16.0.10" }`
       - `172.16.0.20` → `{ id: "172.16.0.20", name: "Insider", role: "insider", zone: "office", ip: "172.16.0.20" }`
       - `172.16.0.66` → `{ id: "172.16.0.66", name: "Web Server", role: "server", zone: "dmz", ip: "172.16.0.66", services: ["HTTP :80"] }`
       - `172.16.0.67` → `{ id: "172.16.0.67", name: "FTP Server", role: "server", zone: "dmz", ip: "172.16.0.67", services: ["FTP :21", "SSH :22"] }`
       - `172.16.0.68` → `{ id: "172.16.0.68", name: "DNS Server", role: "server", zone: "dmz", ip: "172.16.0.68", services: ["DNS :53"] }`
     - `fallback_nodes`: `{ inet: "ext-other", office: "office-other", dmz: "dmz-other" }` — virtual nodes that appear dynamically only when traffic involves an IP not in the 6 known hosts (e.g., `--spread-attacker` IPs `.51`, `.52`, spoofed flood sources, or local-mode Wi-Fi peers).

2. **Thread-Safe `FlowTracker`**
   - Called from `NetGuard.handle_packet(s)` (after `_is_ingress(s)` passes and after detection/response for that packet runs) with `(packet_summary, alerts_raised, is_blocked)`.
   - **MAC-to-IP resolution for ARP spoofing (Engineering call):** Maintains a bounded `mac_to_ip` dict (updated on non-ARP IPv4 packets when `s.src_mac` and `s.src_ip` are present, excluding gateway IPs). For an ARP packet (`s.proto == "ARP"`) claiming a gateway IP (`s.arp_psrc` is a router gateway), resolve the flow's logical `src` in priority order:
     1. Learned `mac_to_ip[s.src_mac]` (covers live `arpspoof.sh` and `real_arpspoof.pcap`, which send an initial ping).
     2. Docker's synthetic MAC convention (`02:42:<ip-hex>`, e.g., `02:42:ac:10:00:14` → `172.16.0.20`) if it matches a known lab host (covers synthetic `tests/pcaps/arp_spoof.pcap`).
     3. If an `arp_spoof` alert fired for that packet and the MAC is still unmapped, attribute `src` to the destination's zone fallback (`office-other`) rather than falsely attributing the attack to `"router"`.
   - **Dry-run / pcap replay return-traffic suppression (Engineering call):** In live `iptables` mode, blocked packets are dropped before reaching DMZ servers, so no server replies exist. In `dry-run` / `replay` mode, pre-recorded pcaps still contain server replies back to an already-blocked attacker. When `firewall.mode == "dry-run"` and `dst_ip` is currently blocked in `firewall.blocks`, `FlowTracker` suppresses animating that return flow so offline demos visually match real `iptables` enforcement (`TrafficStats` and detection rules remain untouched).
   - **Flow key:** `(src_node, dst_node, proto, verdict)` where:
     - `src_node` / `dst_node`: canonical node ID (`"198.51.100.50"`, `"172.16.0.66"`, `"router"`, or zone fallback `"ext-other"` / `"office-other"` / `"dmz-other"`). Gateway IPs (`198.51.100.1`, `172.16.0.1`, `172.16.0.65`) map to `"router"`.
     - `proto`: `"TCP" | "UDP" | "ICMP" | "ARP" | "OTHER"`.
     - `verdict`:
       - `"blocked"` if `is_blocked` is True (either `ip_key(src_ip)` or `mac_key(src_mac)` is currently in `firewall.blocks`) — **highest priority** so blocked attackers visibly show enforcement.
       - `"alert"` if `alerts_raised` is non-empty OR if the source recently triggered an alert within the last 1.5 s (so continuous attack streams between 1-second cooldown alerts stay visually red/amber instead of flickering green between alerts!).
       - `"normal"` otherwise.
   - **Routing path classification (`hop`, checked in strict priority order — Engineering call):**
     1. `"intra"` when `src_node` and `dst_node` are in the same zone and neither is `"router"` (e.g., `Insider → Client` ARP spoofing on `ng-office`). This takes precedence even when `Insider` is MAC-blocked, staying networking-truthful: `iptables` (`DOCKER-USER`) blocks L3 routed traffic from that MAC at the Host Router, while L2 bridged ARP frames remain on VLAN 10 (where the frontend renders a crimson LAN-bus alert + `"L3 blocked at Router · L2 ARP on VLAN 10"` badge, and `Insider`'s routed traffic drops at the Host Router shield).
     2. `"to-router"` when `dst_node == "router"` OR (`verdict == "blocked"` for cross-zone traffic — stops at the Host Router firewall shield with `✕ DROP`).
     3. `"from-router"` when `src_node == "router"`.
     4. `"routed"` when `src_node` and `dst_node` are in different zones (travels `src_node → router → dst_node`).
   - **Per-batch payload (flushed every 250 ms when non-empty):**
     - Caps to the **top 24 flows** by priority (`blocked` > `alert` > `normal`, then highest packet count) to guarantee tiny WebSocket frames even during spoofed-source floods.
     - Each flow entry:
       ```json
       {
         "src": "198.51.100.50",
         "dst": "172.16.0.66",
         "src_ip": "198.51.100.50",
         "dst_ip": "172.16.0.66",
         "proto": "TCP",
         "dport": 80,
         "count": 42,
         "bytes": 2520,
         "verdict": "blocked",
         "hop": "to-router",
         "attack": "SYN flood",
         "sample": "TCP 198.51.100.50:49152 -> 172.16.0.66:80 [S] 60 B"
       }
       ```
     - Also maintains lightweight per-node rolling 1-second counters (`tx_pps`, `rx_pps`, `dropped_pps`) included in the snapshot for node badges and inspector details.
     - `reset()` clears active flow accumulators, recent-alert memory, and MAC-to-IP cache when `ng.reset()` is called.

### 5.2 Backend Integration (`netguard/runtime.py` & `netguard/api/app.py`)

- **`NetGuard.__init__`:** Accepts `lab_mode: bool = True` and optional `router_ips: set[str] | None = None` (defaulting to configured lab gateways) and instantiates `self.flows = FlowTracker(cfg, lab_mode=lab_mode, router_ips=router_ips)`.
- **`NetGuard.handle_packet`:**
  - Checks if the packet's sender is currently blocked (`self.firewall.is_blocked(ip_key(s.src_ip))` or `self.firewall.is_blocked(mac_key(s.src_mac))`) **after** running detection/response (so the very packet that triggers a block immediately records as `"blocked"`).
  - Also passes `dst_blocked` when `self.firewall.mode == "dry-run"` and `self.firewall.is_blocked(ip_key(s.dst_ip))`, allowing `FlowTracker` to suppress simulated post-block return traffic in dry-run/replay mode.
  - Calls `self.flows.record(s, out, is_blocked, dst_blocked=dst_blocked)`.
  - Does **not** publish directly to `self.hub` from `handle_packet`, preserving `test_api_end_to_end` and avoiding per-packet WebSocket overhead.
- **250 ms Flow Flush in `_tick_loop`:**
  - Instead of sleeping 1.0 s at a time, `_tick_loop` wakes every **0.25 s** on the monotonic clock:
    - Every 0.25 s: calls `self.flush_flows()` — if `self.flows.flush(now)` returns any flows, publishes `event("flows", {"ts": now, "items": items})`.
    - Every 4th sub-tick (1.0 s): calls `self.tick()` as before.
  - Because `ng.start()` starts `_tick_loop`, tests that do not call `ng.start()` receive zero unsolicited `flows` frames.
- **`NetGuard.reset`:** Also calls `self.flows.reset()`.
- **API Route (`GET /api/topology`):** Returns `build_topology(ng.cfg, ng.mode, ifaces)` plus the latest node stats so the dashboard initializes the map immediately on page load.

### 5.3 Frontend: Host-as-Router Live Topology (`dashboard/topology.js`, `dashboard/index.html`, `dashboard/app.js`)

- **Placement in `dashboard/index.html`:**
  - Full-width white rounded card (`rounded-xl bg-white border border-slate-200 shadow-sm p-4`) right **below the KPI cards** and **above the Traffic + Top Attackers section**.
  - Header bar includes:
    - Title: **Live Network Topology** + subtitle `Host-as-Router packet flow (real-time)`
    - Protocol/verdict legend (`Normal TCP/UDP/ICMP/ARP`, `Attack / Alert`, `Blocked at Router`)
    - Controls: **Pause / Resume** button, **Expand / Compact** height button (`h-[340px]` default, `h-[520px]` expanded).
  - Below the diagram inside the same card:
    - **Live Packet Trace strip** (last 1–3 sampled flows in monospace, e.g., `BLOCKED · TCP 198.51.100.50:49152 → Router [DROP] (SYN flood)` or `NORMAL · TCP 172.16.0.10:53120 → Router → 172.16.0.66:80`), clickable/hoverable and XSS-safe (`textContent` only).
    - **Inline Node Inspector bar** (appears when a user clicks any node, showing Name, IP, Zone, TX/RX/Dropped pps, Risk Score, Active Block status + quick Unblock button if blocked, and recent attack label).

- **Visual Layout (Responsive SVG + Canvas):**
  - Clean light-mode styling matching the existing Slate + Emerald dashboard palette:
    - **Top-Left Zone:** `Internet (ng-inet · 198.51.100.0/24)` — `Attacker (.50)` + dynamic `External / Spoofed` pill (appears only when other external IPs are active).
    - **Bottom-Left Zone:** `Office LAN · VLAN 10 (ng-office · 172.16.0.0/26)` — `Client (.10)` and `Insider (.20)`, connected by an internal LAN bus line so `Insider → Client` ARP spoofing visually travels directly across VLAN 10.
    - **Center Hub:** **Host Router + NetGuard IDPS** card/icon showing the 3 gateway badges (`.1`, `.1`, `.65`), live firewall status badge (`IPTABLES` emerald / `DRY-RUN` amber), active block count shield, and a glowing shield border that flashes red when actively dropping packets.
    - **Right Zone:** `Server DMZ · VLAN 20 (ng-dmz · 172.16.0.64/28)` — stacked vertically: `Web (.66 · :80)`, `FTP (.67 · :21/:22)`, `DNS (.68 · :53)`.
  - Each device node displays:
    - Crisp vector icon (PC, Attacker skull/terminal, Server rack, Router/Shield)
    - Name + monospace IP
    - Live status ring: neutral slate (idle), emerald/blue pulse (active normal traffic), amber/red pulse (suspicious/under attack), solid red + `BLOCKED` pill (blocked in firewall).
    - Live mini packet badge when active (e.g., `120 pps`).

- **Packet Animation Engine (`dashboard/topology.js`):**
  - Uses an HTML5 `<canvas>` aligned over the SVG diagram (crisp `devicePixelRatio` scaling, auto-resizes via `ResizeObserver`).
  - On each `flows` WebSocket message:
    - Spawns `1` to `6` animated packet tokens per flow (logarithmic mapping `min(6, 1 + floor(log2(count)))`), staggered slightly in time across the 250 ms window so a steady ping shows single rhythmic dots while a flood shows a dense stream without ever exceeding a hard cap of **180 active particles** on screen.
    - **Routed normal/alert packet (`hop === "routed"`):** Travels smoothly along `src → router` (segment 1, ~450 ms), briefly pulses the Host Router inspection ring, then continues `router → dst` (segment 2, ~450 ms) and pulses the destination node.
    - **Blocked routed packet (`hop === "to-router"` and `verdict === "blocked"`):** Travels along `src → router` (~400 ms), stops right at the router's **Firewall Shield edge**, and triggers an expanding red ring + crisp `✕ DROP` ripple at the router (never enters the DMZ/Office segment!).
    - **Intra-LAN packet (`hop === "intra"`):** Travels directly along the Office LAN link (`Insider ↔ Client`) while sending a subtle dashed mirror pulse to the NetGuard sensor badge (showing promiscuous bridge monitoring). If `verdict === "blocked"` (MAC-blocked `Insider` still sending L2 ARP on VLAN 10), renders in crimson with a compact `"L3 blocked · L2 ARP"` indicator on the LAN bus while any routed packets from `Insider` stop at the Host Router shield.
    - **Color coding:**
      - Normal traffic uses the dashboard's existing `PROTO_COLOURS` (`TCP` sky-blue `#0369a1`, `UDP` violet `#6d28d9`, `ICMP` amber `#a16207`, `ARP` emerald `#047857`, `OTHER` slate `#475569`).
      - Alert traffic uses bright orange/red (`#dc2626`) with a glowing halo.
      - Blocked/dropped traffic uses crimson (`#b91c1c`) with a `✕` drop burst at the router.
    - **Pause / Resume:** Freezes particle positions and incoming flow queueing while paused so the presenter can point at a mid-flight packet or blocked shield; resuming clears stale queued flows so there's no burst backlog.
    - **Reduced motion:** When `prefers-reduced-motion: reduce` is enabled, disables flying dots and instead highlights active links and updates per-node status badges/counters cleanly.

### 5.4 Decisions Left to the Builder
- Exact SVG coordinates, responsive viewBox breakpoints, and easing curve constants.
- Exact visual styling of device icons (inline SVG primitives, zero external assets).
- Specific helper decomposition inside `netguard/topology.py` and `dashboard/topology.js`.

---

## 6. Verification Strategy

- **Unit tests (`tests/unit/test_topology.py`):**
  - Zone & node resolution for all 6 lab hosts, gateways (`→ router`), dynamic external/spoofed IPs, and ARP spoofing MAC-to-IP attribution (`Insider → Client`).
  - Verdict prioritization (`blocked` > `alert` > `normal`), recent-alert stickiness between cooldown alerts, and `hop` classification (`routed`, `intra`, `to-router`, `from-router`).
  - Flow batching cap (top 24 flows under a 500-source spoofed flood) and `reset()` clearing state.
  - `GET /api/topology` endpoint response shape and `flush_flows()` WebSocket event emission without breaking `test_api_end_to_end`.
- **Full test suite:** Run `pytest` across all existing unit and integration tests to confirm zero regressions.
- **Live / Replay end-to-end check:** Run `netguard replay tests/pcaps/normal.pcap tests/pcaps/synflood.pcap tests/pcaps/arp_spoof.pcap --serve --realtime` and verify the dashboard topology renders, animates normal traffic through the router, turns red on attack, shows drops at the router upon block, and handles ARP spoofing inside VLAN 10.
