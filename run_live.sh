#!/usr/bin/env bash
# Live mode on your own computer: capture real packets from your Wi-Fi/Ethernet card and run
# every detection rule on them. Needs sudo (packet capture needs root). Nothing is blocked
# unless you pass --block.
#   ./run_live.sh                         dashboard on http://127.0.0.1:8000/
#   ./run_live.sh --no-api --show-packets terminal only: every packet and every alert
#   ./run_live.sh -i eth0                 choose the interface
set -euo pipefail
cd "$(dirname "$0")"
if [ ! -x .venv/bin/python ]; then
  echo "creating .venv and installing dependencies (first run only)..."
  python3 -m venv .venv
  .venv/bin/pip install -q -e ".[dev]"
fi
exec sudo NETGUARD_DB_URL="${NETGUARD_DB_URL:-sqlite:///netguard.db}" .venv/bin/python -m netguard run "$@"
