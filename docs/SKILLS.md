# NetGuard Engineering Skills & Playbooks (`SKILLS.md`)

This guide documents the technical competencies, coding conventions, developer playbooks, CI gates, and troubleshooting runbooks for **NetGuard (`v1.0.0`)**.

---

## 1. Domain & Technical Skill Matrix

| Area | Required Knowledge & Tools | Where Applied in NetGuard |
| --- | --- | --- |
| **Packet Analysis** | OSI L2–L7 headers, Ethernet `Padding`, ICMP error encapsulation, ECN (`E`/`C`/`N`), multi-question DNS | `netguard/capture/decoder.py`, `tools/compare_wireshark.py` |
| **Async Capture** | Scapy `AsyncSniffer` (`started_callback`), BPF (`ip or arp`), `queue.Queue` producer/consumer | `netguard/capture/sniffer.py` |
| **Intrusion Detection** | Monotonic/packet-ts sliding & distinct counters, flood-safe eviction, Shannon entropy, OWASP regexes, 4x URL decode | `netguard/detect/window.py`, `netguard/detect/rules/*.py` |
| **Linux Prevention** | `iptables` custom chains (`NETGUARD` under `DOCKER-USER`), `--mac-source`, `br_netfilter`, `DryRunBackend` | `netguard/respond/firewall.py`, `lab/setup_host.sh` |
| **Cisco Networking** | VLSM, 802.1Q trunking, router-on-a-stick, DHCP, OSPF Area 0, PAT/static NAT, extended ACL ordering | `netguard/respond/acl.py`, `packet-tracer/configs/*.txt` |
| **Backend & Real-Time** | FastAPI lifespan/middleware, `asyncio.Queue` thread bridging, WebSockets, `250 ms` flow aggregation, launcher threads | `netguard/api/`, `netguard/topology.py`, `netguard/launcher.py` |
| **Database & Serverless** | SQLAlchemy Core, PostgreSQL 16 `INET`/`JSONB` vs SQLite `WAL`, batched `DbWriter`, Neon PgBouncer (`prepare_threshold=None`) | `netguard/db/`, `cloud/main.py`, `cloud/schema.sql` |
| **Frontend & Visualization** | Vanilla JS DOM (`textContent` XSS safety), SVG + HTML5 Canvas 60 fps particle animation, Chart.js | `dashboard/`, `cloud/public/` |
| **Lab & QA Engineering** | Docker Compose `routed` bridges, `nmap`, `hping3`, `hydra`, `arpspoof`, `curl`, `dig`, `tshark`, `shellcheck` | `lab/`, `tests/`, `.github/workflows/ci.yml` |

---

## 2. Playbook A — Adding or Modifying a Detection Rule

1. Create `netguard/detect/rules/<name>.py` subclassing `Rule` (`netguard/detect/rules/base.py`):
   - Include a top-of-file docstring explaining the networking mechanism and thresholds.
   - Set `rule_id`, `attack`, `layer`, `priority`.
   - Always inspect `p.flags` (never raw `p.tcp_flags`) so `E`/`C`/`N` ECN bits cannot evade detection, and use `p.ts` (never `time.time()`) so `.pcap` replay is deterministic.
   - Bound any per-source state with `max_keys` / `MAX_BINDINGS` so randomized floods cannot exhaust memory.
   - Override `src_ip`, `dst_ip`, `src_mac`, and `block_key` in `self.alert(...)` when the packet comes from the server/victim (e.g., FTP `530`), or set `block_key=None` for distributed/spoofed alerts.
2. Register the class in `ALL_RULES` inside `netguard/detect/rules/__init__.py`.
3. Add defaults under `rules.<rule_id>:` in `config.yaml` and matching catalog/packet builder entries in `netguard/launcher.py` + `cloud/sim.py` if exposed in the UI launcher.
4. Add unit tests in `tests/unit/test_rules.py` and `tests/unit/test_hardening.py` (evasion, bounds, false-alarm edge cases).
5. Run all local verification gates (below).

---

## 3. Playbook B — Modifying Prevention, API, or Topology

- **Non-root testing:** Pass `DryRunBackend()` to `Firewall(...)` in unit tests so CI and macOS/Windows laptops verify exact `iptables` argument arrays without root.
- **API security:** Never disable `local_only` middleware checks (`Host`, `X-NetGuard: 1`, `_same_origin`) or bind `api.host` to `0.0.0.0`—live `netguard run` executes as `root`.
- **WebSocket framing:** Never emit `flows` frames directly from `NetGuard.handle_packet()`; keep `flush_flows()` in `_tick_loop()` so `test_api_end_to_end` stays deterministic.
- **Launcher & Topology:** Keep `build_catalog(cfg)` reading live thresholds from `config.yaml` so UI labels never drift from detection behavior.
- **Lab consistency:** Any IP/subnet/container/rule rename must stay aligned across `config.yaml`, `lab/docker-compose.yml`, `lab/attack.sh`, `lab/run_test_matrix.py`, and `netguard/topology.py` (enforced by `tests/unit/test_lab_consistency.py`).

---

## 4. Playbook C — Quality, Lint & Evaluation Gates

### CI Pipeline (`.github/workflows/ci.yml`)
1. `ruff check netguard tests tools lab cloud` (line length `110`, target `py311`).
2. `shellcheck -S warning lab/*.sh lab/attacks/*.sh run_demo.sh run_live.sh`.
3. `pytest -q` (SQLite backend, tests covering decoder, windowing, rules, hardening, local mode, topology, launcher, cloud sim, lab consistency, attack scripts, responder, pipeline, API, WS, and test-matrix runner).
4. Normal-traffic zero-alert check (`NETGUARD_DB_URL=sqlite:// python -m netguard replay -q tests/pcaps/normal.pcap` → `0 alerts`).
5. `test-postgres`: runs `tests/unit/test_pipeline.py` against `postgres:16-alpine` via `NETGUARD_TEST_PG_URL`.

### Wireshark Parity (O2, requires `tshark`)
```bash
.venv/bin/python tools/compare_wireshark.py tests/pcaps/real/real_portscan.pcap
```

### Live Ubuntu Test Matrix (O3–O6)
```bash
# Terminal 1 (root)
cd lab && docker compose up -d --build && sudo ./setup_host.sh
cd .. && sudo .venv/bin/python -m netguard run

# Terminal 2 (normal user)
.venv/bin/python lab/run_test_matrix.py
```
Writes `results/test_matrix_<stamp>.csv` and `results/summary_<stamp>.md` incrementally after each run (targets: `≥ 90%` detection, `≤ 5%` false alarms, `< 2 s` alert-to-block, `< 1 s` dashboard latency).

---

## 5. Troubleshooting Runbook

| Symptom | Root Cause | Fix |
| --- | --- | --- |
| `PermissionError: '/etc/resolv.conf'` in sandboxed macOS agent | Scapy reads `/etc/resolv.conf` on import (`scapy.layers.dns`) | Run Python/pytest outside restrictive file sandbox |
| `Capturing packets needs root` | Sniffing raw interfaces requires `root` / `CAP_NET_RAW` | Use `sudo .venv/bin/python -m netguard run` (or `netguard serve` / `replay` without root) |
| NetGuard starts in `"Local mode"` instead of lab | Docker bridges `ng-inet`, `ng-dmz`, `ng-office` aren't up | `cd lab && docker compose up -d && sudo ./setup_host.sh` |
| Attacker cannot reach `ng-web` in lab | Host IP forwarding / `DOCKER-USER` routing lost after reboot | Re-run `sudo lab/setup_host.sh` |
| Apache logs show `172.16.0.65` instead of `198.51.100.50` | Docker bridge NAT masquerading is enabled | Keep `gateway_mode_ipv4: routed` & `enable_ip_masquerade: "false"` in `lab/docker-compose.yml` |
| Dashboard shows `firewall dry-run` | Started without `sudo`, via `serve`/`replay`, or on macOS/Windows | Expected outside root Linux; run with `sudo` on Ubuntu (plus `--block` in local mode) |
| `cannot reach postgresql` warning | `ng-db` container isn't running | Expected fallback to `sqlite:///netguard.db`; start `cd lab && docker compose up -d db` for Postgres |
| `403 missing header x-netguard: 1` on `POST` | Security middleware blocked raw script/CSRF call | Pass `-H 'X-NetGuard: 1'` and local `Host` |
| Stale `iptables` blocks remain after hard crash | Process killed before `finally: firewall.teardown()` | `sudo iptables -F NETGUARD` or `sudo lab/teardown_host.sh` |
| Vercel build fails on GitHub push | Vercel root build misses copied `netguard/` modules | Deploy via `cd cloud && ./deploy.sh` |
