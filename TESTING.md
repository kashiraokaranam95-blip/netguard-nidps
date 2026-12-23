# Testing NetGuard

NetGuard's test suite lives in `tests/` and runs without root, live
capture or a running database for the unit and offline integration
tests. PostgreSQL-backed tests are exercised separately in CI.

## Setup

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

## Run the tests

```bash
# Full suite
python -m pytest

# Unit tests only (fast, no I/O)
python -m pytest tests/unit -q

# A single file, e.g. the model contract tests
python -m pytest tests/unit/test_models.py -q

# Lint and format check (same gates as CI)
ruff check netguard tests lab
ruff format --check netguard tests lab
```

## What is covered

| Area | Location | Focus |
|---|---|---|
| Detection rules | `tests/unit/` | Port scan, SYN/ICMP flood, ARP spoofing, brute force, SQLi/XSS, DNS tunnelling, thresholds and cooldowns |
| Models | `tests/unit/test_models.py` | `PacketSummary`/`Alert` payload shape, severity points, block-key round trips and invalid keys |
| Configuration | `tests/unit/test_config.py` | Defaults, YAML loading, whitelist IP/CIDR matching, interface subnets, `NETGUARD_DB_URL` override |
| Traffic counters | `tests/unit/test_traffic.py` | Per-second aggregation, unknown-protocol bucketing, bounded history, concurrent adds |
| Pipeline | `tests/integration/` | End-to-end detection/response flow with synthetic packets, API and WebSocket behaviour |
| Lab matrix | `lab/` | Scripted attack scenarios and the test-matrix runner used in the networks lab |

## Notes for contributors

- Tests must not require root, a live interface or external network
  access; use synthetic `PacketSummary` objects and `tmp_path` files.
- Keep tests deterministic: no wall-clock sleeps where a fake
  timestamp can be injected instead.
- A new detection rule needs positive and negative cases (attack
  traffic fires, benign traffic does not) before it is merged.
- CI (`.github/workflows/ci.yml`) runs ruff, the unit/integration
  suite, and a PostgreSQL-backed job on every push and pull request.
