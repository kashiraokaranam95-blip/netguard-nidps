# Team plan

The full plan (owners, Week 1 contracts, local vs GitHub, four-week schedule, testing plan, demo
script) is the shared doc: https://claude.ai/artifact/XQ9moYLJ1nSYQpeHfswrz7

## Changes made while building the code (update the report)

| Area | Proposal said | Now | Why |
| --- | --- | --- | --- |
| R2-ISP WAN | 203.0.113.0/30 | 203.0.113.0/29, web server public address .3 | a /30 leaves no address for static NAT |
| SSH brute force | > 10 connections in 30 s | > 8 in 60 s, HIGH | real hydra opened 5 connections in 25 s |
| Port scan | HIGH only | > 100 ports = CRITICAL (instant block) | real nmap finished 1,000 ports in 0.19 s |
| ARP spoofing | new MAC for a known IP | + one MAC claiming a second IP; blocked by MAC | spoofer may be seen before the real owner |
| Web attack test | `curl "http://.../?id=1' OR 1=1--"` | `curl -G --data-urlencode ...` | curl rejects spaces in URLs |
| Ping sweep test | `nmap -sn` | `nmap -sn -PE` from the attacker subnet | same-subnet `-sn` sends ARP, not ICMP |
| Database | SQLite | PostgreSQL 16 (SQLite fallback) | team decision; INET subnet search |
| SYN flood test rate | `--flood` | 1,000/s for measured runs, one `--flood` stress run | Python capture keeps up at 1,000/s |
| Edge ACL regeneration | append deny rule | `no ip access-list extended NETGUARD-BLOCK` + internal hosts as comments | prevents denies landing below `permit ip any any` |
| Local API security | bind `127.0.0.1` only | `Host` allow-list + `X-NetGuard: 1` header + `Origin` check | prevents cross-site requests and DNS rebinding |

## Status (2026-12-12)

- 262 automated unit/integration tests passed locally on 2026-12-12 (SQLite; PostgreSQL is a
  separate CI job), `ruff` clean including `cloud/`, `normal.pcap` raises 0 alerts. Evidence and
  limits: `../results/verified-results.md`.
- All 9 attacks detected from real nmap/hping3/hydra/arpspoof/curl/dig traffic (`tests/pcaps/real/`).
- Decoder matches Wireshark on 100% of 2,502 real packets (O2).
- Prevention, API, and DB hardening complete: bounded `RiskTracker`, `NETGUARD` chain + MAC blocks, normalized unblock keys, `test_db.py`, and engineering documentation (`AGENTS.md`, `PRD.md`, `DESIGN.md`, `SKILLS.md`, `prevention-and-api.md`).
- `results/verified-results.md` now records verified replay, local-dashboard and simulated
  Vercel evidence only; it is not a live test matrix.
- Still to do by the team: build `netguard.pkt` (Hashir), first live run with `sudo` on the demo
  laptop, `run_test_matrix.py` full live results (Umair), final report compilation and slides.
  Set `NETGUARD_LAB_ADMIN_TOKEN` in Vercel before redeploying the cloud lab if reset/unblock
  should be usable; without it they are disabled.
