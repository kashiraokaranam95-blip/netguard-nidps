# NetGuard: Real-Time Network Intrusion Detection & Prevention System

CS2006 Computer Networks Lab · FAST-NUCES Peshawar · Group 7

NetGuard watches every packet on a small network, recognises common attacks with clear,
commented rules, raises a risk score per attacker, blocks dangerous hosts with iptables,
generates the matching Cisco ACL for the edge router, and shows it all on a live dashboard.

| Attack | Layer | Rule (starting thresholds, `config.yaml`) | Priority |
| --- | --- | --- | --- |
| Port scan (SYN/FIN/NULL/XMAS) | L4 | > 15 ports of one host in 5 s; > 100 = CRITICAL | MUST |
| TCP SYN flood | L4 | > 100 SYN/s to one service, < 20% handshakes completed | MUST |
| ICMP flood | L3 | > 50 echo requests/s from one source | MUST |
| Ping sweep | L3 | pings to > 10 hosts in 5 s | MUST |
| ARP spoofing | L2 | known IP claimed by a new MAC, or one MAC claiming a second IP | MUST |
| FTP brute force | L7 | > 5 "530 Login incorrect" to one client in 30 s | MUST |
| SSH brute force | L4 | > 8 new SSH connections from one source in 60 s | SHOULD |
| SQL injection / XSS / path traversal | L7 | URL-decoded HTTP text matches OWASP signatures | SHOULD |
| DNS tunnelling | L7 | query name > 60 chars or a high-entropy label | COULD |

Risk score: LOW +10, MEDIUM +25, HIGH +40, CRITICAL +70, falling 5 points/minute. At 70 or
more the attacker is blocked for 10 minutes (whitelisted servers and gateways never are).

## Architecture

```text
 lab bridges ──► Capture ──► Decode ──► Detect ──► Respond ─────────► iptables NETGUARD chain
 (ng-inet,       Scapy       Packet-    9 rules    risk score,          + Cisco ACL text for R2
  ng-dmz,        AsyncSniffer Summary   sliding    block/unblock
  ng-office)     + queue                windows        │
                                                       ▼
 Browser ◄── WebSocket / REST ── FastAPI + uvicorn ◄── DB writer thread ──► PostgreSQL (SQLite fallback)
 dashboard/ (HTML, custom CSS, Chart.js)
```

One Python process, run with `sudo` (capture and iptables need root):

| Thread | Job |
| --- | --- |
| Scapy sniffer | only puts packets on a queue, so floods do not stall capture |
| detector | decode → ingress check → rules → responder |
| ticker (1 s) | traffic totals, auto-unblock timer, pushes a `tick` to dashboards |
| DB writer | batches inserts every 0.5 s; the database never slows detection |
| asyncio (uvicorn) | REST API, WebSocket hub, serves the dashboard |

Why each choice: see [docs/architecture.md](docs/architecture.md).

## Fastest way to see it: one command (no root, no Docker)

```bash
git clone https://github.com/arslantariq364/netguard-nidps.git && cd netguard-nidps
./run_demo.sh            # creates .venv on first run, then open http://127.0.0.1:8000/
```

The demo runs the real dashboard and replays attacks recorded in our lab with the real tools
(nmap, hping3, hydra, arpspoof, curl, dig) through the real detector, risk score, database and ACL
generator, in a loop. The firewall runs in dry-run mode (commands printed, not applied).

## DNS Shield

The dashboard includes a dedicated **DNS Shield** tab for direct DNS-response integrity checks.
It queries the system resolver, Google Public DNS (`8.8.8.8`) and Cloudflare DNS (`1.1.1.1`) with
`dnspython`, compares A/AAAA/CNAME answers and TTLs, reports resolver errors and response times,
and rates conflicting or unavailable resolver responses. It does not treat every legitimate CDN or
geographic answer mismatch as spoofing. DNSSEC support is reported as a limitation unless a
DNSSEC-validating resolver is actually used; this module does not claim validation it did not perform.

DNS Shield also exposes a controlled simulation for normal answers, conflicting answers, mismatched
transaction IDs, unexpected response sources and invalid DNSSEC states. Simulated events are labelled
and stored separately from real network incidents. Suspicious responses are rejected inside the
controlled NetGuard monitoring component and generate a `dns_spoof` alert; the application does not
change Windows DNS settings or execute firewall/administrative commands automatically.

```bash
# Start NetGuard, open http://127.0.0.1:8000/#dns, then enter a domain
.venv/bin/python -m netguard serve

# API examples
curl -X POST http://127.0.0.1:8000/api/dns/check \
  -H 'X-NetGuard: 1' -H 'Content-Type: application/json' \
  -d '{"domain":"github.com","resolver":"all","timeout":3}'

curl -X POST http://127.0.0.1:8000/api/dns/simulate \
  -H 'X-NetGuard: 1' -H 'Content-Type: application/json' \
  -d '{"domain":"example.com","kind":"conflict"}'
```

## Try it in the browser (nothing to install)

**https://netguard-nidps.vercel.app** is the cloud attack lab: launch any of the attacks with a
dummy source address, from the page or with `curl`, and watch the same rules, risk score and
responder detect and block it. It runs on Vercel and stores its data in Neon PostgreSQL.
Packet capture is the one simulated step. Details, terminal commands and the database design:
[cloud/README.md](cloud/README.md).

## Live on your own computer (no Docker)

Capture real packets from your own Wi-Fi or Ethernet card and run every detection rule on them:

```bash
./run_live.sh --no-api --show-packets   # terminal: every packet (one line each) and every alert
./run_live.sh                           # same, with the dashboard on http://127.0.0.1:8000/
./run_live.sh -i eth0                   # choose the interface (default: the one with your default route)
```

It asks for `sudo`, because packet capture needs root. If the Docker lab isn't running, NetGuard
watches your computer's default network card, stores alerts in `netguard.db` (SQLite), and blocks
nothing: firewall commands are only printed unless you add `--block`. How a packet goes from the
card to an alert: [docs/capture-and-detection.md](docs/capture-and-detection.md). Every function of capture,
decoding and detection, with code, line numbers, worked examples and Q&A:
[docs/NetGuard_Capture_Decoding_Detection_Guide.pdf](docs/NetGuard_Capture_Decoding_Detection_Guide.pdf).

## Quick start 1: any laptop, no root, no Docker (2 minutes)

This replays recorded attacks into the real dashboard. It's the best way for every member to develop and demo their part.

```bash
git clone <repo> && cd NIDPS
python3 -m venv .venv && .venv/bin/pip install -e ".[dev]"      # Windows: .venv\Scripts\pip
.venv/bin/pytest -q                                                # all tests, ~15 s
NETGUARD_DB_URL=sqlite:///netguard.db .venv/bin/python -m netguard replay \
    tests/pcaps/all_attacks.pcap --serve --realtime --speed 4
# open http://127.0.0.1:8000/
```

Offline check of one capture: `python -m netguard replay tests/pcaps/real/real_portscan.pcap`.

## Quick start 2: the live lab (Ubuntu, the demo laptop)

```bash
sudo apt install docker.io docker-compose-v2      # compose v2 plugin is required
cd lab && docker compose up -d --build             # 6 containers + PostgreSQL, ~5 min first time
sudo ./setup_host.sh                               # once per boot: route between lab networks
cd .. && sudo .venv/bin/python -m netguard run     # dashboard on http://127.0.0.1:8000/
```

In a second terminal, attack (the full list is in `lab/attack.sh`):

```bash
cd lab
./attack.sh portscan          # nmap -sS        -> Port Scan, blocked
./attack.sh synflood 10       # hping3 1000/s   -> SYN Flood, blocked
./attack.sh pingsweep         # nmap -sn -PE    -> ICMP Sweep
./attack.sh icmpflood 10      # hping3 -1       -> ICMP Flood, blocked
./attack.sh arpspoof 10       # from ng-insider -> ARP Spoofing, MAC blocked
./attack.sh ftp_bruteforce    # hydra           -> Brute Force (FTP), blocked
./attack.sh ssh_bruteforce    # hydra           -> Brute Force (SSH)
./attack.sh webattack         # curl SQLi/XSS   -> SQL Injection
./attack.sh dnstunnel         # dig long names  -> DNS Tunnelling
./attack.sh normal 15         # normal user for 15 min -> no alerts expected
```

Terminal-only mode for checkpoint C2: `sudo .venv/bin/python -m netguard run --no-api`.
`config.yaml` defaults to SQLite and contains no database credential. To use the lab
PostgreSQL instead, set `NETGUARD_DB_URL` in your local environment to its SQLAlchemy URL
(do not commit that value); unset, NetGuard uses `netguard.db`.

| Container | IP | Role |
| --- | --- | --- |
| ng-attacker | 198.51.100.50 | nmap, hping3, hydra, curl, dig ("Internet") |
| ng-insider | 172.16.0.20 | compromised office PC, ARP spoofing |
| ng-web | 172.16.0.66 | Apache (HTTP) + OpenSSH |
| ng-ftp | 172.16.0.67 | vsftpd, user `admin` |
| ng-dns | 172.16.0.68 | dnsmasq for `*.netguard.lab` |
| ng-client | 172.16.0.10 | normal user traffic |
| ng-db | 127.0.0.1:5432 | PostgreSQL 16 (alerts, blocks, traffic, rules) |

## Testing (proposal section 10)

| Layer | Command | Where |
| --- | --- | --- |
| Unit tests: every rule fires above its threshold and stays quiet below | `pytest -q tests/unit/test_rules.py` | anywhere + GitHub CI |
| Pcap replay: 11 synthetic + 9 real-tool captures, 15 min normal = 0 alerts | `pytest -q tests/unit/test_pipeline.py` | anywhere + GitHub CI |
| Lab files agree: docker-compose.yml, config.yaml, attack scripts and test matrix name the same bridges, addresses, containers and rules; attack scripts refuse bad numbers | `pytest -q tests/unit/test_lab_consistency.py tests/unit/test_attack_scripts.py` | anywhere + GitHub CI |
| PostgreSQL | `NETGUARD_TEST_PG_URL=postgresql+psycopg://... pytest -q` | CI job `test-postgres` |
| Decoder vs Wireshark (O2) | `python tools/compare_wireshark.py tests/pcaps/real/real_portscan.pcap` | needs `tshark` |
| Live test matrix (O3–O6) | `python lab/run_test_matrix.py` (10 runs per attack + 15 min normal) | demo laptop |

Verified replay, local-dashboard and simulated-Vercel evidence (and what was **not** measured)
is in [results/verified-results.md](results/verified-results.md). `run_test_matrix.py` will write
`results/test_matrix_*.csv` and a Markdown summary when the live matrix is run on the demo laptop;
those live detection-rate and latency figures do not exist yet.
The dashboard shows the alert-to-screen latency (O5) on the Alerts card and in the browser console.

## Repository layout and owners

| Path | What | Owner (lead / support) |
| --- | --- | --- |
| `netguard/models.py` | the three shared contracts | everyone |
| `netguard/capture/` | sniffer, decoder | Arslan / Hamza |
| `netguard/detect/` | engine, sliding windows, `rules/` (one file per attack) | Arslan / Umair, Hashir |
| `netguard/respond/` | risk score, iptables firewall, Cisco ACL generator | Hamza / Arslan |
| `netguard/api/` | FastAPI routes, WebSocket hub | Hamza / Ahmad |
| `netguard/db/` | tables (PostgreSQL INET/JSONB), queries, writer thread | Ahmad / Hamza |
| `dashboard/` | single-page dashboard (custom CSS + vendored Chart.js, works offline) | Ahmad / Hashir |
| `packet-tracer/` | device configs + build guide for `netguard.pkt` | Hashir / Ahmad |
| `lab/` | Docker lab, attack scripts, host setup, test matrix | Umair / Arslan |
| `tests/` | unit tests, pcaps (synthetic + real-tool) | Umair + each owner |
| `tools/` | pcap generator, Wireshark comparison | Arslan |

API documentation: http://127.0.0.1:8000/docs (generated by FastAPI).

## Ethics and safety

All attacks run only inside our own Docker containers on our own laptop, or inside Packet Tracer.
Never point these scripts at the university network or any other network. Addresses are the RFC 5737
documentation ranges and private 172.16.0.0/24. The API listens on 127.0.0.1 only, and because NetGuard
runs as root it also refuses requests from other websites open in your browser: actions (POST) need
the header `X-NetGuard: 1`, the Host must be localhost, and WebSocket connections must come from the
dashboard itself (see `netguard/api/app.py`).

## Troubleshooting

| Problem | Fix |
| --- | --- |
| NetGuard says "Local mode" but you wanted the lab | `cd lab && docker compose up -d && sudo ./setup_host.sh`, then run again |
| attacker cannot reach the web server | `sudo ./setup_host.sh` (run again after every reboot or Docker restart) |
| web server's log shows 172.16.0.65 as the client | NAT is on: the lab networks must use `gateway_mode_ipv4: routed` (see `docker-compose.yml`) |
| `docker: unknown command: docker compose` | `sudo apt install docker-compose-v2` |
| dashboard shows `firewall dry-run` | NetGuard was not started with `sudo`, so blocks are only printed |
| `cannot reach postgresql` warning | `cd lab && docker compose up -d db`; NetGuard falls back to `netguard.db` (SQLite) meanwhile |
| `403 missing header x-netguard` from a script | add `-H 'X-NetGuard: 1'` to POST requests (curl, Python) |
| blocks stay after a crash | `sudo iptables -F NETGUARD` or `sudo lab/teardown_host.sh` |

## Contributing

`main` is protected: every change goes through a pull request that must pass CI and be approved
by the maintainer before it is merged. See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

[MIT](LICENSE) © 2026 Arslan Tariq
