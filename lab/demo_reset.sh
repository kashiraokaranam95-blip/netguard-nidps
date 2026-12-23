#!/usr/bin/env bash
# Before the demo / between rehearsals: fresh containers, routing, and an empty NetGuard state.
# Usage: sudo ./demo_reset.sh   (NetGuard itself is restarted separately)
set -euo pipefail
cd "$(dirname "$0")"
docker compose up -d --force-recreate attacker insider web ftp dns client
docker compose up -d db
./setup_host.sh
curl -sf -X POST -H 'X-NetGuard: 1' http://127.0.0.1:8000/api/reset >/dev/null && echo "NetGuard state reset" \
  || echo "NetGuard not running yet: start it with sudo ../.venv/bin/python -m netguard run"
