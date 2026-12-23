# Environment A: Cisco Packet Tracer network

Owner: Mohammad Hashir. Output: `packet-tracer/netguard.pkt` (deliverable D2).

A `.pkt` file is Packet Tracer's own encrypted binary format, so it cannot be generated from
code. It must be built in Packet Tracer 8 (installed on the demo laptop at `/opt/pt`,
started with `packettracer`). Everything else is ready: every command for every device is in
`configs/`, so building the file is placing devices, cabling them, and pasting configs. Expect about 45 minutes.

## Topology (proposal Figure 6)

```text
 Attacker PC 198.51.100.50 ─┐
 Public server 198.51.100.10┤ SW-Internet (2960)
                            └─ Gi0/1 ISP Gi0/0 ── 203.0.113.0/29 ── Gi0/1 R2 Gi0/0 ── 172.16.0.88/30 ── Gi0/0 R1 Gi0/1
                                                  (public WAN)      EDGE: NAT +       OSPF area 0        CORE: router-on-a-stick,
                                                                    NETGUARD ACL                       DHCP for VLAN 10
                                                                                                             │ 802.1Q trunk
                                                                                                        Gi0/1 SWCore (2960)
                         ┌──────────────────────────┬────────────────────────────┬──────────────────────────┤
                    Fa0/1-10 VLAN 10            Fa0/11-15 VLAN 20             Fa0/16-20 VLAN 30
                    Office-PC1, Office-PC2      Web .66, FTP .67, DNS .68    NetGuard station .82
                    (DHCP)                      (static)                     (static)
```

## Addressing plan (VLSM of 172.16.0.0/24)

| Zone | VLAN | Network | Mask | Gateway | Hosts |
| --- | --- | --- | --- | --- | --- |
| Office LAN | 10 | 172.16.0.0/26 | 255.255.255.192 | 172.16.0.1 (R1 Gi0/1.10) | DHCP .10-.62 (.1-.9 excluded) |
| Server zone (DMZ) | 20 | 172.16.0.64/28 | 255.255.255.240 | 172.16.0.65 (R1 Gi0/1.20) | Web .66, FTP .67, DNS .68 |
| Monitoring | 30 | 172.16.0.80/29 | 255.255.255.248 | 172.16.0.81 (R1 Gi0/1.30) | NetGuard station .82 |
| R1-R2 link | – | 172.16.0.88/30 | 255.255.255.252 | – | R1 .89, R2 .90 |
| R2-ISP WAN | – | 203.0.113.0/29 | 255.255.255.248 | – | ISP .1, R2 .2, web server's public NAT address .3 |
| Internet | – | 198.51.100.0/24 | 255.255.255.0 | 198.51.100.1 (ISP) | Attacker .50, public server .10 |

Change from the proposal: the WAN is a **/29, not a /30**. A /30 has only two usable addresses
(ISP and R2), leaving none for the web server's static NAT (team plan, Gaps table #3).
Update Section 5.2's table in the final report to match.

## Build steps

1. **Place devices.** Use 3 × 2911 routers (`ISP`, `R2`, `R1`), 2 × 2960-24TT switches
   (`SWCore`, `SW-Internet`), 3 PCs (`Office-PC1`, `Office-PC2`, `Attacker`), 4 servers (`Web`,
   `FTP`, `DNS`, `Public-Server`) and 1 PC (`NetGuard`). Name each with its display name.
2. **Cable them** (Copper Straight-Through, or the lightning "automatic" cable):

   | From | To |
   | --- | --- |
   | ISP Gi0/0 | R2 Gi0/1 |
   | ISP Gi0/1 | SW-Internet Gi0/1 |
   | Attacker Fa0 | SW-Internet Fa0/1 |
   | Public-Server Fa0 | SW-Internet Fa0/2 |
   | R2 Gi0/0 | R1 Gi0/0 |
   | R1 Gi0/1 | SWCore Gi0/1 |
   | Office-PC1, Office-PC2 | SWCore Fa0/1, Fa0/2 |
   | Web, FTP, DNS | SWCore Fa0/11, Fa0/12, Fa0/13 |
   | NetGuard | SWCore Fa0/16 |

3. **Paste configs.** For each device, open the CLI tab, press Enter, and paste the whole file:
   `configs/ISP.txt`, `configs/R2.txt`, `configs/R1.txt`, `configs/SWCore.txt`. SW-Internet needs no config.
4. **Configure end devices** (Desktop → IP Configuration; Services tab for servers):

   | Device | IP / mask | Gateway | DNS | Services |
   | --- | --- | --- | --- | --- |
   | Office-PC1/2 | DHCP | (from DHCP) | (from DHCP) | – |
   | Web | 172.16.0.66 / 255.255.255.240 | 172.16.0.65 | 172.16.0.68 | HTTP on |
   | FTP | 172.16.0.67 / 255.255.255.240 | 172.16.0.65 | 172.16.0.68 | FTP on, user `admin` / `N3tGuard-Lab!` |
   | DNS | 172.16.0.68 / 255.255.255.240 | 172.16.0.65 | – | DNS on: `www.netguard.lab` A 172.16.0.66, `ftp.netguard.lab` A 172.16.0.67 |
   | NetGuard | 172.16.0.82 / 255.255.255.248 | 172.16.0.81 | 172.16.0.68 | – |
   | Attacker | 198.51.100.50 / 255.255.255.0 | 198.51.100.1 | – | – |
   | Public-Server | 198.51.100.10 / 255.255.255.0 | 198.51.100.1 | – | HTTP on |

5. Save as `packet-tracer/netguard.pkt`. Commit it (only Hashir edits this binary file).
6. Optional: try `configs/SWCore_optional_arp_defence.txt` (DHCP snooping + Dynamic ARP
   Inspection) and `configs/SWCore_optional_span.txt` (mirror port to the NetGuard station).
   Not every Packet Tracer version accepts these; if it rejects them, note that in the report.

## Verification (screenshots for the report, objective O1)

| Check | Command / action | Expected |
| --- | --- | --- |
| DHCP works | Office-PC1: `ipconfig` | 172.16.0.10 (or next free), gateway .1, DNS .68 |
| VLANs and trunk | SWCore: `show vlan brief`, `show interfaces trunk` | Ports in VLAN 10/20/30; Gi0/1 trunking 10,20,30 |
| Inter-VLAN routing | Office-PC1: `ping 172.16.0.66` | Replies |
| OSPF | R1: `show ip ospf neighbor`; `show ip route` | R2 FULL; `O*E2 0.0.0.0/0` via 172.16.0.90 |
| PAT | Office-PC1: `ping 198.51.100.10`, then R2: `show ip nat translations` | Replies; ICMP entries using 203.0.113.2 |
| Static NAT | Attacker: browser `http://203.0.113.3` | The Web server's page |
| DNS | Office-PC1 browser `http://www.netguard.lab` | The Web server's page |

## The NetGuard ACL demo (proposal 11.1, step 4)

1. Attacker: `ping 203.0.113.3`. It gets replies, because the attacker can reach the published web server.
2. In the NetGuard dashboard, click **Copy** on the *Cisco ACL for R2* panel (or `GET /api/acl`).
   The text regenerates the whole list each time, so every `deny` stays above `permit ip any any`:

   ```text
   enable
   configure terminal
   no ip access-list extended NETGUARD-BLOCK
   ip access-list extended NETGUARD-BLOCK
    deny ip host 198.51.100.50 any
    permit ip any any
    exit
   interface GigabitEthernet0/1
    ip access-group NETGUARD-BLOCK in
    end
   show access-lists NETGUARD-BLOCK
   ```

3. Paste it into R2's CLI.
4. Attacker: `ping 203.0.113.3`. Now it shows *Destination host unreachable* (R2 drops it at the edge).
5. R2: `show access-lists NETGUARD-BLOCK`. The `deny` line shows matches.
6. Office-PC1: `ping 198.51.100.10` still works, so only the attacker is blocked.
7. Simulation mode: filter ICMP and step through to show the packet being dropped at R2 Gi0/1.

To remove the block: `configure terminal`, `interface GigabitEthernet0/1`, `no ip access-group NETGUARD-BLOCK in`.
