#!/usr/bin/env bash
# Launch one attack from the attacker container. Usage: ./attack.sh <name> [args...]
#   portscan [sS|sF|sN|sX]   synflood [secs] [rate|flood]   icmpflood [secs] [rate|flood]
#   pingsweep                arpspoof [secs]                ftp_bruteforce
#   ssh_bruteforce           webattack                      dnstunnel
#   normal [minutes]         (normal user traffic from the client)
set -euo pipefail
name=${1:?usage: ./attack.sh <name> [args]}; shift || true
case "$name" in
  arpspoof)  exec docker exec ng-insider /attacks/arpspoof.sh "$@" ;;
  normal)    exec docker exec ng-client /normal_traffic.sh "$@" ;;
  dnstunnel) exec docker exec ng-attacker /attacks/dnstunnel.sh "$@" ;;
  portscan|synflood|icmpflood|pingsweep|ftp_bruteforce|ssh_bruteforce|webattack)
             exec docker exec ng-attacker "/attacks/$name.sh" "$@" ;;
  *) echo "unknown attack: $name"; exit 1 ;;
esac
