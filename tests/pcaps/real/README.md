# Real-tool captures

Recorded on 2026-11-22 inside the NetGuard Docker lab with the real tools from the proposal
(nmap, hping3, hydra, arpspoof, curl, dig). The attacker was a container at 172.16.0.70 in the
server subnet; tcpdump ran inside each victim's network namespace.

| File | Command (attacker side) |
| --- | --- |
| real_portscan.pcap | `nmap -n -Pn -sS -p 1-1000 --max-retries 0 172.16.0.66` (finished in 0.19 s) |
| real_xmas.pcap | `nmap -n -Pn -sX -p 1-200 172.16.0.66` |
| real_synflood.pcap | `hping3 -S -p 80 -i u1000 172.16.0.66` for 3 s |
| real_icmpflood.pcap | `hping3 -1 -i u1000 172.16.0.66` for 3 s |
| real_ftp_brute.pcap | `hydra -l admin -P passwords.txt -t 4 -f ftp://172.16.0.67` |
| real_ssh_brute.pcap | `hydra -l student -P passwords.txt -t 4 ssh://172.16.0.66` for 60 s |
| real_webattack.pcap | `lab/attacks/webattack.sh` |
| real_dnstunnel.pcap | `lab/attacks/dnstunnel.sh` |
| real_arpspoof.pcap | `arpspoof -i eth0 -t 172.16.0.10 172.16.0.1` from 172.16.0.20 |

These captures changed three rules: SSH counts over 60 s (hydra reuses each connection for
~6 guesses), port scans past 100 ports escalate to CRITICAL (a whole scan takes 0.2 s), and ARP
flags a MAC that claims a second IP. Record more with `sudo tcpdump -i ng-dmz -w file.pcap`.
