# Verified results (2026-12-12)

This file records only evidence that was actually observed. It is **not** a live test matrix:
live network-card capture, real iptables enforcement, the Docker live matrix, Packet Tracer
ACL enforcement, and performance/load were not measured here, so no live detection rate or
latency is claimed.

## Automated tests and lint (local, no root)

| Check | Result |
| --- | --- |
| `pytest -q` (SQLite, Python 3.12) | 262 passed, 1 dependency deprecation warning |
| `ruff check netguard tests tools lab cloud` | all checks passed |

The suite covers rules, individual synthetic and real-tool pcap replay, normal traffic, API,
database (SQLite locally; PostgreSQL is a separate CI job), launcher, cloud simulator, and
cloud admin-action authorization. Firewall tests use mocks/dry-run, not real iptables.

## Local pcap replay (dry-run firewall)

| Capture | Packets | Alerts | Blocks |
| --- | ---: | ---: | --- |
| `tests/pcaps/normal.pcap` | 5,133 | 0 | 0 |
| `tests/pcaps/real/real_portscan.pcap` | 2,006 | 2 Port Scan | 1 dry-run block, risk 100 |
| `tests/pcaps/all_attacks.pcap` | 8,187 | 7 (DNS Tunnelling ×3, ARP Spoofing ×2, Port Scan ×2) | 3 would be blocked |

The combined capture alone does not show all nine rules in one run; individual rule evidence
comes from the parametrized pipeline tests over the synthetic and real-tool pcaps.

## Local dashboard smoke check (no root, SQLite, dry-run)

Realtime-shifted replay of `real_portscan.pcap` served the dashboard and APIs (health, stats,
topology, catalog, alerts, blocks, scores, ACL, traffic, rules) with HTTP 200: 2,006 packets,
2 alerts, 1 active dry-run block, and 0 database, rule, or decode errors. Visual WebSocket
behaviour in a browser was not part of this local check.

## Simulated Vercel lab (generated packets, no live capture)

One default simulated port-scan launch on 2026-12-12: 1,000 generated packets, first alert at
16 distinct ports, critical at 101, risk 40 → 100, 899 generated packets dropped, a 10-minute
lab block, and a generated Cisco ACL. No packet left the page and no real router or firewall
was changed.

The dashboard's earlier "100% detection" figure meant only 56 of 56 over-limit generated
launches in the stored lab data before that run. It is not a real-world detection rate.

## Still pending

- First live `sudo` run and `lab/run_test_matrix.py` measurements on the demo laptop.
- `packet-tracer/netguard.pkt` and Packet Tracer ACL verification.
- Final consolidated report and presentation slides.
