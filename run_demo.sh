#!/usr/bin/env bash
# Review / demo mode: no sudo, no Docker. Starts the real NetGuard dashboard and replays the
# recorded attacks (real nmap, hping3, hydra, arpspoof, curl, dig captures) plus normal traffic
# in a loop, through the real detector, risk score, (dry-run) firewall, ACL and database.
#   ./run_demo.sh            then open http://127.0.0.1:8000/
set -euo pipefail
cd "$(dirname "$0")"
if [ ! -x .venv/bin/python ]; then
  echo "creating .venv and installing dependencies (first run only)..."
  python3 -m venv .venv
  .venv/bin/pip install -q -e ".[dev]"
fi
PORT=${PORT:-8000}
export NETGUARD_DB_URL=${NETGUARD_DB_URL:-sqlite:///netguard_demo.db}
rm -f netguard_demo.db netguard_demo.db-*
echo "NetGuard demo: open http://127.0.0.1:$PORT/  (Ctrl+C to stop)"
exec .venv/bin/python -m netguard replay --serve --realtime --loop --speed "${SPEED:-1}" --port "$PORT" -q \
  --spread-attacker 172.16.0.70 \
  tests/pcaps/real/real_portscan.pcap tests/pcaps/real/real_synflood.pcap \
  tests/pcaps/real/real_ftp_brute.pcap tests/pcaps/real/real_webattack.pcap tests/pcaps/real/real_arpspoof.pcap \
  tests/pcaps/real/real_dnstunnel.pcap tests/pcaps/real/real_icmpflood.pcap tests/pcaps/real/real_ssh_brute.pcap tests/pcaps/normal.pcap
