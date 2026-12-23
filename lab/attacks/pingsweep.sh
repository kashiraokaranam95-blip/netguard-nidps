#!/bin/sh
# Ping sweep (MUST). Run from the attacker (another subnet) so nmap uses ICMP, not ARP;
# -PE forces ICMP echo even on the same subnet (Gaps table #6).
exec nmap -n -sn -PE ${1:-172.16.0.64/28}
