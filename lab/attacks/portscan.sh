#!/bin/sh
# Port scan (MUST). Usage: portscan.sh [sS|sF|sN|sX] [target]
#   sS = SYN scan (default), sF = FIN, sN = NULL, sX = XMAS
TYPE=${1:-sS}; TARGET=${2:-172.16.0.66}
exec nmap -n -Pn -"$TYPE" -p 1-1000 --max-retries 0 "$TARGET"
