#!/usr/bin/env bash
# Run every attack against the NetGuard attack lab from a terminal and print what NetGuard decided.
#   ./test_lab.sh                        the deployed lab
#   ./test_lab.sh http://127.0.0.1:8011  a local copy
#   RESET=1 ./test_lab.sh                empty the lab first
# Keep the "Live detection" tab of the page open while this runs: each launch plays there.
set -euo pipefail
URL=${1:-https://netguard-nidps.vercel.app}

launch() {  # launch <label> <json body> <expected outcome>
  local answer outcome
  answer=$(curl -s -X POST "$URL/api/attack" -H 'Content-Type: application/json' -d "$2")
  outcome=$(printf '%s' "$answer" | python3 -c 'import sys,json; d=json.load(sys.stdin); print(d.get("outcome") or d.get("detail"))')
  printf '%-34s %-8s %s\n' "$1" "$outcome" "$([ "$outcome" = "$3" ] && echo ok || echo "EXPECTED $3")"
  [ "$outcome" = "$3" ] || failed=1
  sleep "${PAUSE:-1}"
}

failed=0
curl -sf "$URL/api/health" >/dev/null || { echo "cannot reach $URL"; exit 1; }
if [ "${RESET:-0}" = 1 ]; then
  : "${NETGUARD_LAB_ADMIN_TOKEN:?set NETGUARD_LAB_ADMIN_TOKEN to reset the lab}"
  curl -sf -X POST "$URL/api/reset" -H 'Content-Type: application/json' \
    -H "X-NetGuard-Admin-Token: $NETGUARD_LAB_ADMIN_TOKEN" -d '{}' >/dev/null
  echo "lab emptied"
fi
n=$((RANDOM % 150 + 50))   # a fresh attacker range each run, so earlier blocks do not interfere
ip() { echo "203.0.113.$((n + $1))"; }

printf '%-34s %-8s %s\n' ATTACK OUTCOME CHECK
launch "normal traffic"                '{"type":"normal"}'                                                clean
launch "port scan, 10 ports"           "{\"type\":\"portscan\",\"src_ip\":\"$(ip 1)\",\"ports\":10}"      clean
launch "port scan, 1000 ports"         "{\"type\":\"portscan\",\"src_ip\":\"$(ip 2)\"}"                   blocked
launch "XMAS scan, 200 ports"          "{\"type\":\"portscan\",\"src_ip\":\"$(ip 3)\",\"scan\":\"X\",\"ports\":200}" blocked
launch "SYN flood, 50/s"               "{\"type\":\"synflood\",\"src_ip\":\"$(ip 4)\",\"rate\":50}"       clean
launch "SYN flood, 500/s"              "{\"type\":\"synflood\",\"src_ip\":\"$(ip 5)\"}"                   blocked
launch "same source again"             "{\"type\":\"synflood\",\"src_ip\":\"$(ip 5)\"}"                   dropped
launch "ICMP flood"                    "{\"type\":\"icmp_flood\",\"src_ip\":\"$(ip 6)\"}"                 blocked
launch "ping sweep"                    "{\"type\":\"ping_sweep\",\"src_ip\":\"$(ip 7)\"}"                 alert
launch "FTP brute force"               "{\"type\":\"ftp_bruteforce\",\"src_ip\":\"$(ip 8)\"}"             blocked
launch "SSH brute force"               "{\"type\":\"ssh_bruteforce\",\"src_ip\":\"$(ip 9)\"}"             blocked
launch "SQL injection, first request"  "{\"type\":\"web_attack\",\"src_ip\":\"$(ip 10)\"}"                alert
launch "XSS, second request"           "{\"type\":\"web_attack\",\"src_ip\":\"$(ip 10)\",\"request\":\"/q?x=<script>alert(1)</script>\"}" blocked
launch "normal web request"            "{\"type\":\"web_attack\",\"src_ip\":\"$(ip 11)\",\"request\":\"/search?q=network+lab\"}" clean
launch "DNS tunnelling"                "{\"type\":\"dns_tunnel\",\"src_ip\":\"$(ip 12)\"}"                blocked
launch "normal DNS name"               "{\"type\":\"dns_tunnel\",\"src_ip\":\"$(ip 13)\",\"qname\":\"www.netguard.lab\"}" clean

echo
curl -s "$URL/api/analysis" | python3 -c '
import sys, json
s = json.load(sys.stdin)["summary"]
print("detection rate: %s%%   first alert: %.2f s   block: %.2f s   false alarms: %s of %s" % (
    s["detection_rate"], s["avg_detect_s"] or 0, s["avg_block_s"] or 0, s["false_alarms"], s["normal_launches"]))'
[ "$failed" = 0 ] && echo "all outcomes as expected" || { echo "some outcomes differ (an address may still be blocked from an earlier run; ARP spoofing is left out for that reason)"; exit 1; }
