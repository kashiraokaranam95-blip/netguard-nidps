# NetGuard attack lab (cloud)

The cloud version of NetGuard: a web page on Vercel with a Neon PostgreSQL database.

**Live:** https://netguard-nidps.vercel.app

You launch an attack with a dummy source address. NetGuard builds the packets of that attack,
runs them through its real detection rules, scores the attacker, blocks it, and stores the
result. The page shows no recorded data: everything on it comes from launches made on the page
or from a terminal.

## What is real and what is simulated

A Vercel function cannot capture packets from a network card, so one step is replaced:

| Step | Lab laptop (`netguard run`) | Cloud lab |
| --- | --- | --- |
| Capture | Scapy sniffs the network card | `sim.py` builds the packets of the chosen attack |
| Decode | `PacketSummary` per packet | the same `PacketSummary` objects |
| Detect | `DetectionEngine`, nine rules | **the same code**, unchanged |
| Score | `RiskTracker` | **the same code**; the score is kept in the database |
| Respond | `Responder` + iptables | **the same code**; iptables runs in dry-run, so commands are generated, not applied |
| Router | Cisco ACL text | **the same code** |

No packet is sent on any network. The IP addresses are labels inside the packet objects, which
is why any address can be used safely. The default source is a random address in
203.0.113.0/24, a range reserved for examples.

## The page

| Tab | What it shows |
| --- | --- |
| Launch | Pick an attack, source, target, port and intensity. Ready commands to do the same from a terminal. Recent launches (click one to replay it). |
| Live detection | The launch plays as an animation: packets are captured, separated by protocol, checked by the rules, scored and blocked. Then the verdict and every alert. Launches made with curl play here within 2 seconds. |
| Analysis | Detection rate, time to detect and block, results per attack type, ports under attack, targets, severity, alerts per minute, and "Where to work more": findings computed from the stored launches. |
| Blocked | Who is blocked now (with Unblock), a profile of every attacker, block history, and the Cisco ACL. |
| How it works | The five steps and every rule with its limit, read from `config.yaml`. |

## Attacks

| `type` | Layer | Main option (default) | Rule limit |
| --- | --- | --- | --- |
| `portscan` | L4 | `ports` (1000), `scan`: S, F, N or X | more than 15 ports of one host in 5 s; more than 100 is CRITICAL |
| `synflood` | L4 | `rate` SYN per second (500) | more than 100 per second, under 20% handshakes completed |
| `icmp_flood` | L3 | `rate` pings per second (200) | more than 50 per second |
| `ping_sweep` | L3 | `hosts` (30) | more than 10 hosts in 5 s |
| `arp_spoof` | L2 | `replies` (6) | a known IP claimed by another MAC |
| `ftp_bruteforce` | L7 | `attempts` (14) | more than 5 failed logins in 30 s |
| `ssh_bruteforce` | L4 | `connections` (14) | more than 8 new connections in 60 s |
| `web_attack` | L7 | `request` path, `requests` (1) | SQL injection, XSS or path traversal signature |
| `dns_tunnel` | L7 | `qname`, `queries` (3) | name over 60 characters or a random-looking label |
| `normal` | | `pages` (5) | nothing should fire |

Every launch also accepts `src_ip`, and where it makes sense `dst_ip` and `dst_port`.

Risk points per alert: LOW 10, MEDIUM 25, HIGH 40, CRITICAL 70. The score falls 5 points a
minute. At 70 the attacker is blocked for 10 minutes. Unblocking clears the score.

## Test it from a terminal

Keep the **Live detection** tab open while you run these; each launch plays there.

```bash
URL=https://netguard-nidps.vercel.app

# is it up?
curl -s $URL/api/health

# an attack that is detected and blocked
curl -s -X POST $URL/api/attack -H 'Content-Type: application/json' \
  -d '{"type":"synflood","src_ip":"203.0.113.9"}' | python3 -m json.tool

# the same source again: every packet is dropped by the block
curl -s -X POST $URL/api/attack -H 'Content-Type: application/json' \
  -d '{"type":"portscan","src_ip":"203.0.113.9"}'

# under the rule's limit: no alert
curl -s -X POST $URL/api/attack -H 'Content-Type: application/json' \
  -d '{"type":"portscan","src_ip":"203.0.113.20","ports":10}'

# a stealth scan, a different server and port, your own HTTP request, your own DNS name
curl -s -X POST $URL/api/attack -H 'Content-Type: application/json' \
  -d '{"type":"portscan","src_ip":"203.0.113.21","scan":"X","ports":200}'
curl -s -X POST $URL/api/attack -H 'Content-Type: application/json' \
  -d '{"type":"synflood","src_ip":"203.0.113.22","dst_ip":"172.16.0.67","dst_port":21,"rate":800}'
curl -s -X POST $URL/api/attack -H 'Content-Type: application/json' \
  -d '{"type":"web_attack","src_ip":"203.0.113.23","request":"/item?id=1 UNION SELECT user,pass FROM users"}'
curl -s -X POST $URL/api/attack -H 'Content-Type: application/json' \
  -d '{"type":"dns_tunnel","src_ip":"203.0.113.24","qname":"www.netguard.lab"}'

# read the results
curl -s $URL/api/state    | python3 -m json.tool | head -60
curl -s $URL/api/analysis | python3 -m json.tool | head -60

# admin only: unblock one address, or empty the lab (token from your environment)
curl -s -X POST $URL/api/unblock -H 'Content-Type: application/json' \
  -H "X-NetGuard-Admin-Token: $NETGUARD_LAB_ADMIN_TOKEN" -d '{"key":"ip:203.0.113.9"}'
curl -s -X POST $URL/api/reset -H 'Content-Type: application/json' \
  -H "X-NetGuard-Admin-Token: $NETGUARD_LAB_ADMIN_TOKEN" -d '{}'
```

One script runs 16 launches (attacks, under-the-limit cases and normal traffic) and checks
that each one gets the expected outcome:

```bash
./test_lab.sh            # the deployed lab
RESET=1 ./test_lab.sh    # empty the lab first (needs NETGUARD_LAB_ADMIN_TOKEN)
```

The launch answer contains `outcome` (`clean`, `logged`, `alert`, `blocked` or `dropped`),
`verdict` (one sentence), `steps` (every alert with its time, evidence, risk score, and the
iptables rule and ACL line when it blocked), and the packet counts.

## API

| Route | What it does |
| --- | --- |
| `POST /api/attack` | launch one attack, return the analysis |
| `GET /api/state` | totals, alerts, blocks, risk scores, traffic and recent launches (polled every 2 s) |
| `GET /api/analysis` | per attack type, port, target and attacker, plus the findings |
| `GET /api/run/{id}` | one stored launch with its timeline, for replay |
| `GET /api/catalog` | attack types and rule limits from `config.yaml` |
| `POST /api/unblock` | admin token required; `{"key": "ip:1.2.3.4"}` removes a block and clears that score |
| `POST /api/reset` | admin token required; empties the lab tables |
| `GET /api/health` | database check |

## Database

Neon PostgreSQL, schema `lab` (see `schema.sql`). A Vercel function keeps nothing in memory
between requests, so the state NetGuard normally holds in memory lives here.

| Table | One row per | Used for |
| --- | --- | --- |
| `lab.runs` | launch | outcome, verdict, alert steps, timing, the 60-slice timeline for replay |
| `lab.alerts` | alert | the alert feed and every per-type, per-layer and per-severity count |
| `lab.blocks` | block | active blocks, history, the Cisco ACL |
| `lab.scores` | attacker | risk score with its timestamp, so decay can be applied on read |
| `lab.traffic` | second and protocol | the traffic chart |
| `lab.port_stats` | target port | the "ports under attack" analysis |

Blocks have no ticker thread to expire them, so an expired block is closed the next time
anyone reads the state. Alerts, launches and traffic older than one day are deleted.

The function logs in as the role `netguard_api`, which may only write inside `lab`.

## Files

| File | Job |
| --- | --- |
| `sim.py` | builds the packets of each attack and runs them through NetGuard |
| `main.py` | the FastAPI app: routes, database reads and writes, the analysis |
| `public/` | the page: `index.html`, `style.css`, `app.js` (no libraries) |
| `schema.sql` | the `lab` tables and grants |
| `deploy.sh` | copies the NetGuard code in, then deploys to Vercel |
| `test_lab.sh` | terminal test of every attack |
| `../tests/unit/test_cloud_lab.py` | unit tests of the simulator against the real rules |

## Run it locally

```bash
cd cloud
export DATABASE_URL='postgresql://...'      # a Neon connection string with the lab schema
PYTHONPATH=.. ../.venv/bin/python -m uvicorn main:app --port 8011
./test_lab.sh http://127.0.0.1:8011         # the API; the page itself is served by Vercel
```

## Deploy

```bash
cd cloud
./deploy.sh            # production
./deploy.sh preview    # preview
```

Vercel uploads only this folder, so `deploy.sh` first copies the NetGuard modules the lab runs
(`models`, `config`, `detect/`, parts of `respond/`) and `config.yaml` into it. Those copies are
ignored by git and never edited here. The project needs `DATABASE_URL`, plus `NETGUARD_LAB_ADMIN_TOKEN`
if reset/unblock should be enabled (set it only in Vercel/local environment, never in git;
when unset those destructive actions fail closed, while reads and simulated launches stay public). To set up a new database, run `schema.sql` on it once.

Deploy with this script, not by pushing: a build started by Vercel from a GitHub push runs at
the repository root, finds no app there, and fails. The live site is not affected by that.

## Limits

- Capture is simulated. Timing figures (time to detect, time to block) are measured on the
  simulated packet timestamps, not on a real network.
- Reads and simulated launches have no login, so anyone with the link can launch generated
  scenarios (rate-capped, `lab` tables only). Reset and unblock require the
  `X-NetGuard-Admin-Token` header matching `NETGUARD_LAB_ADMIN_TOKEN`; the page prompts for it
  each time and does not store it.
- A launch is capped at 6,000 packets and the lab at 40 launches a minute.
