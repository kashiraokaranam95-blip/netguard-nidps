#!/usr/bin/env bash
# Make the host laptop route between the three lab networks (run once per boot, after
# `docker compose up -d`). Usage: sudo ./setup_host.sh
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "run with sudo: sudo $0"; exit 1; }
for br in ng-inet ng-dmz ng-office; do
  ip link show "$br" >/dev/null 2>&1 || { echo "bridge $br missing: run 'docker compose up -d' first"; exit 1; }
done

sysctl -qw net.ipv4.ip_forward=1
# Make traffic between two containers on the SAME bridge pass through iptables too, so a MAC
# block (ARP spoofing) also stops the insider talking to the client.
modprobe br_netfilter 2>/dev/null || true
sysctl -qw net.bridge.bridge-nf-call-iptables=1 || true

TAG=(-m comment --comment netguard-lab)
# remove our old rules (if the script runs twice)
while iptables -S DOCKER-USER | grep -q netguard-lab; do
  rule=$(iptables -S DOCKER-USER | grep netguard-lab | head -1 | sed 's/^-A /-D /')
  eval iptables "$rule"
done

# 1. NetGuard's own chain, checked first. NetGuard adds/removes its DROP rules here.
iptables -N NETGUARD 2>/dev/null || true
iptables -C DOCKER-USER -j NETGUARD 2>/dev/null || iptables -I DOCKER-USER 1 -j NETGUARD
# 2. Docker isolates separate networks by default; allow the lab subnets to reach each other.
iptables -I DOCKER-USER 2 -s 198.51.100.0/24 -d 172.16.0.0/24 "${TAG[@]}" -j ACCEPT
iptables -I DOCKER-USER 3 -s 172.16.0.0/24 -d 198.51.100.0/24 "${TAG[@]}" -j ACCEPT
iptables -I DOCKER-USER 4 -s 172.16.0.0/24 -d 172.16.0.0/24 "${TAG[@]}" -j ACCEPT

echo "DOCKER-USER chain now:"
iptables -S DOCKER-USER
echo
echo "Check (C1): the web server must see the attacker's real address 198.51.100.50:"
docker exec ng-attacker ping -c 2 -W 1 172.16.0.66 >/dev/null && echo "  attacker -> web: OK" || echo "  attacker -> web: FAILED"
docker exec ng-client curl -s -o /dev/null -w "  client -> web: HTTP %{http_code}\n" http://172.16.0.66/ || true
echo "  last client seen by Apache: $(docker exec ng-web tail -1 /var/log/apache2/access.log | cut -d' ' -f1)"
