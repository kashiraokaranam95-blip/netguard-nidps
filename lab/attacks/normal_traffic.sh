#!/bin/sh
# Normal office user, for the false-alarm test (O6). Runs in ng-client (172.16.0.10).
# Usage: normal_traffic.sh [minutes]   (default 15, as in the proposal)
MIN=${1:-15}
case "$MIN" in ''|*[!0-9]*) MIN=0 ;; esac   # not a number: refused below
[ "$MIN" -ge 1 ] || { echo "usage: normal_traffic.sh [minutes, a whole number >= 1], got '$1'" >&2; exit 2; }
END=$(( $(date +%s) + MIN * 60 ))
WEB=http://172.16.0.66
PAGES="/ /index.html /about.html /news.html /search?q=network+security /news.html?id=12"
n=0
while [ "$(date +%s)" -lt "$END" ]; do
  for p in $PAGES; do
    curl -s -o /dev/null "$WEB$p"
    sleep 0.$(( $(od -An -N1 -tu1 /dev/urandom) % 9 + 1 ))
  done
  dig +short +tries=1 +time=1 www.netguard.lab >/dev/null
  dig +short +tries=1 +time=1 ftp.netguard.lab >/dev/null
  n=$((n + 1))
  if [ $((n % 5)) -eq 0 ]; then
    wget -q -O /dev/null "$WEB/files/report.pdf"
    curl -s -o /dev/null "ftp://admin:N3tGuard-Lab!@172.16.0.67/welcome.txt"
    ping -c 3 -i 1 172.16.0.66 >/dev/null
  fi
  if [ $((n % 9)) -eq 0 ]; then  # an honest typo, then the right password
    curl -s -o /dev/null "ftp://admin:wrong@172.16.0.67/welcome.txt"
    curl -s -o /dev/null "ftp://admin:N3tGuard-Lab!@172.16.0.67/dataset.bin"
  fi
  sleep $(( $(od -An -N1 -tu1 /dev/urandom) % 5 + 2 ))
done
echo "normal traffic done ($n rounds)"
