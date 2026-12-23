#!/usr/bin/env bash
# Undo setup_host.sh. Usage: sudo ./teardown_host.sh
set -uo pipefail
[[ $EUID -eq 0 ]] || { echo "run with sudo: sudo $0"; exit 1; }
while iptables -S DOCKER-USER 2>/dev/null | grep -q netguard-lab; do
  rule=$(iptables -S DOCKER-USER | grep netguard-lab | head -1 | sed 's/^-A /-D /')
  eval iptables "$rule"
done
iptables -F NETGUARD 2>/dev/null
iptables -D DOCKER-USER -j NETGUARD 2>/dev/null
iptables -X NETGUARD 2>/dev/null
echo "lab firewall rules removed"
