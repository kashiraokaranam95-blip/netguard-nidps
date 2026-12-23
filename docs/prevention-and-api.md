# How Prevention and the Backend API Work

> **Module Owner:** Hamza Rana (`24P-0587`, `@ranahamza16`) · Covers `netguard/respond/` and `netguard/api/` (companion to [capture-and-detection.md](capture-and-detection.md)).

This guide follows what happens **after** a detection rule raises an `Alert`: how NetGuard scores the attacker, blocks traffic with `iptables`, builds the Cisco edge ACL for Router `R2`, and streams live events to the dashboard over REST and WebSockets.

---

## 1. From Alert to Decision (`netguard/respond/`)

```text
Alert ─► Responder.handle() ─► already blocked? ──yes──► blocked_hits += 1 (suppress)
                                      │ no
                                      ▼
                              RiskTracker.add() (0–100, -5 pts/min decay)
                                      │
                        ┌─────────────┴─────────────┐
                    score < 70                 score >= 70
                        │                           │
                        ▼                           ▼
                LOGGED (<35) or             whitelisted? ──yes──► ALERT (not blocked)
                ALERT (>=35)                        │ no
                                                    ▼
                                     Firewall.block() (NETGUARD chain)
                                     + AclGenerator.deny_line() (if external IP)
```

### 1.1 Risk Scoring (`netguard/respond/risk.py`)
- `RiskTracker` maintains a thread-safe (`threading.Lock`) `0–100` score per attacker key (`ip:<addr>` or `mac:<addr>`), bounded to `max_keys = 50_000` so randomized-source floods cannot exhaust memory.
- Each alert adds severity points (`LOW +10`, `MEDIUM +25`, `HIGH +40`, `CRITICAL +70`) after applying continuous linear decay (`5.0 / 60` points per second).
- **Why decay matters:** One accidental threshold trip fades back to `0`, whereas an ongoing attack crosses `70` within ~1 second (`40 + 40 = 80`). Fast `nmap` scans (`> 100` ports in `0.19 s`) escalate directly to `CRITICAL` (`+70`) for immediate blocking on the first alert.

### 1.2 Coordinator & Anti-Self-DoS (`netguard/respond/responder.py`)
- **Duplicate suppression:** If `firewall.is_blocked(key)` is true, `Responder.handle()` increments `blocked_hits` and returns `Decision(None)` so continuing floods cannot spam the dashboard or pin the score.
- **Whitelist protection:** Lab gateways (`198.51.100.1`, `172.16.0.1`, `172.16.0.65`, `172.16.0.81`), DMZ servers (`.66–.68`), loopback (`127.0.0.0/8`), and local-mode host/router IPs are never blocked—preventing spoofed-source denial-of-service against our own network.

### 1.3 Host Firewall (`netguard/respond/firewall.py`)
- **Dedicated `NETGUARD` chain:** `Firewall.setup()` creates `NETGUARD` and inserts `-j NETGUARD` at rule `#1` of `DOCKER-USER` (lab mode) or `INPUT` (local mode). Docker's own chains stay untouched, and `teardown()` cleans up via `iptables -F NETGUARD` and `-X NETGUARD`.
- **IP & MAC blocking:** IP attacks insert `-s <ip> -j DROP`; L2 ARP spoofing inserts `-m mac --mac-source <mac> -j DROP` (because the spoofer lies about the victim's IP).
- **Auto-unblock TTL:** Blocks expire after `600 s` (`10 min`) checked every second by `NetGuard.tick()`.
- **Cross-platform `DryRunBackend`:** When not running as `root` on Linux (macOS, Windows, CI), `make_backend("auto")` picks `DryRunBackend`, which records exact `iptables` commands without modifying the host firewall.

### 1.4 Cisco Edge ACL Generator (`netguard/respond/acl.py`)
- `AclGenerator.full_config()` builds ready-to-paste Cisco IOS commands for edge router `R2` (`GigabitEthernet0/1` inbound from the ISP):
  1. **Whole-list regeneration:** Emits `no ip access-list extended NETGUARD-BLOCK` before rebuilding the list so new `deny ip host <ip> any` lines always sit **above** `permit ip any any`.
  2. **Scope-aware filtering:** Hosts inside `172.16.0.0/24` (e.g., an internal ARP spoofer) are written as `! internal ... not in edge ACL (blocked by iptables)` comments because `R2`'s outside interface never sees intra-campus traffic.

---

## 2. Backend API & Live WebSocket (`netguard/api/`)

### 2.1 Security Middleware (`netguard/api/app.py`)
Because live `netguard run` requires `root` privileges, binding to `127.0.0.1` alone is not enough—any open website in the user's browser could otherwise hit `http://127.0.0.1:8000/api/blocks/.../unblock`. `local_only` enforces:
1. **`Host` check:** Rejects non-localhost `Host` headers (`403`) to stop DNS rebinding.
2. **`X-NetGuard: 1` + `_same_origin()` on `POST`:** Browser cross-site requests cannot set custom headers without CORS permission (never granted here), and non-`http`/`https` or `Origin: null` requests are refused.
3. **WebSocket `Origin` check:** `/ws` closes mismatched browser origins with code `1008`.

### 2.2 Thread-Safe WebSocket Hub (`netguard/api/hub.py`)
- Synchronous detector and ticker threads call `ng.hub.publish(event(kind, data))`, which enqueues via `loop.call_soon_threadsafe` into `asyncio.Queue(maxsize=10_000)`.
- `Hub.run()` serializes each event once and pushes to connected dashboards with a `2 s` timeout, pruning dead sockets automatically (`Hub.detach()` clears `clients` on shutdown).

---

## 3. Changes Since the Project Proposal (Report Summary)

| Area | Proposal Said | Final Code |
| --- | --- | --- |
| Risk Tiers | `LOW +10`, `MEDIUM +25`, `HIGH +40` | Added **`CRITICAL +70`** for >100-port scans (`0.19 s` `nmap`) |
| Firewall | Direct `DOCKER-USER` IP drops | Isolated **`NETGUARD` chain** + **MAC blocking** for ARP spoofing |
| Cisco ACL | Append `deny` lines | **Full regeneration** + internal `172.16.0.0/24` hosts as comments |
| Database | SQLite only | **PostgreSQL 16** primary (`INET`/`JSONB`) + **SQLite (WAL)** fallback |
| API Security | Localhost FastAPI | `Host`, `Origin`, and `X-NetGuard: 1` CSRF/rebinding protection |

---

## 4. Demo Walkthrough (Steps 3–4 of Proposal 11.1)

1. **Live Risk Score & Auto-Block:** Trigger `./lab/attack.sh synflood 6 1000` (or `portscan` from the Launch tab). Risk climbs `0 → 40 → 80` in `~1 s`; `sudo iptables -S NETGUARD` shows `-s 198.51.100.50/32 -j DROP`; `docker exec ng-attacker ping -c 1 172.16.0.66` fails.
2. **Manual Unblock:** Click **Unblock** on the dashboard (calls `POST /api/blocks/ip:198.51.100.50/unblock` with `X-NetGuard: 1`). Verify `iptables -S NETGUARD` is clear and ping succeeds again.
3. **Cisco ACL in Packet Tracer (`R2`):** Copy **Cisco ACL for R2** (`GET /api/acl`), paste into `R2` CLI, confirm `ping 203.0.113.3` fails from `Attacker` (`show access-lists NETGUARD-BLOCK` shows matches), and confirm `Office-PC1` still reaches `198.51.100.10`.
