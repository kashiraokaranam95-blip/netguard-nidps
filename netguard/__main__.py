"""NetGuard command line.

  sudo .venv/bin/python -m netguard run                 live capture + dashboard (lab bridges if the
                                                        Docker lab is up, else this computer's Wi-Fi/Ethernet)
  sudo .venv/bin/python -m netguard run --no-api --show-packets
                                                        terminal only: every packet and every alert
  sudo .venv/bin/python -m netguard run --no-api        live capture, alerts printed in the terminal only
  python -m netguard replay tests/pcaps/portscan.pcap   offline: replay a capture, print alerts
  python -m netguard replay tests/pcaps/all_attacks.pcap --serve --realtime
                                                        replay into the dashboard (any OS, no root)
  python -m netguard initdb                             create the database tables
"""

from __future__ import annotations

import argparse
import contextlib
import logging
import os
import signal
import sys
import threading
import time

from .config import load_config
from .db.repo import Database
from .respond.firewall import Firewall, make_backend

log = logging.getLogger("netguard")


@contextlib.contextmanager
def _sigterm_as_exit():
    """Convert SIGTERM into SystemExit so finally-block firewall/DB cleanup always runs."""
    if threading.current_thread() is not threading.main_thread() or not hasattr(signal, "SIGTERM"):
        yield
        return
    prev = signal.getsignal(signal.SIGTERM)

    def _handle(_signum, _frame):
        raise SystemExit(0)

    signal.signal(signal.SIGTERM, _handle)
    try:
        yield
    finally:
        signal.signal(signal.SIGTERM, prev)


def open_database(url: str, allow_fallback: bool = True) -> Database | None:
    db = Database(url)
    if db.ping():
        db.create_all()
        log.info("database: %s", db.engine.url.render_as_string(hide_password=True))
        return db
    if not allow_fallback:
        raise SystemExit(f"cannot reach database {url}")
    fallback = "sqlite:///netguard.db"
    log.warning("cannot reach %s (is `docker compose up -d db` running?); falling back to %s",
                db.engine.url.render_as_string(hide_password=True), fallback)
    db = Database(fallback)
    db.create_all()
    return db


def gateway_bindings(ifaces: list[str]) -> dict[str, str]:
    """The host's own IP/MAC on every sniffed bridge = the gateway of that lab subnet.
    These become static ARP bindings, so spoofing the gateway is always detected."""
    from scapy.arch import get_if_addr, get_if_hwaddr

    out = {}
    for name in ifaces:
        try:
            ip, mac = get_if_addr(name), get_if_hwaddr(name)
            if ip and ip != "0.0.0.0":
                out[ip] = mac.lower()
        except Exception:
            log.warning("interface %s not found (is the Docker lab up?)", name)
    return out


def router_binding() -> dict[str, str]:
    """Local mode: your real router's IP and MAC (asked once with ARP at start-up).

    It becomes a static ARP binding, so "the router is at <another MAC>" (the classic
    man-in-the-middle on Wi-Fi) is detected from the very first spoofed packet.
    """
    from scapy.config import conf
    from scapy.layers.l2 import getmacbyip

    try:
        gw = conf.route.route("0.0.0.0")[2]
        mac = getmacbyip(gw) if gw and gw != "0.0.0.0" else None
    except Exception:
        log.debug("cannot find the router", exc_info=True)
        return {}
    if not mac:
        log.warning("router %s did not answer ARP; it is not pinned", gw)
        return {}
    log.info("router %s is at %s (pinned: a different MAC for it is ARP spoofing)", gw, mac)
    return {gw: mac.lower()}


def serve(ng, cfg, host: str | None, port: int | None) -> None:
    import uvicorn

    from .api.app import create_app

    host = host or cfg.api_host
    port = port or cfg.api_port
    print(f"\n  NetGuard dashboard: http://{host}:{port}/    API docs: http://{host}:{port}/docs\n", flush=True)
    uvicorn.run(create_app(ng), host=host, port=port, log_level="warning")


def choose_interfaces(args, cfg) -> tuple[list[str], bool]:
    """Which network cards to sniff, and whether this is the Docker lab.

    1. `-i NAME` given: exactly those.
    2. The lab bridges from config.yaml exist (lab is up): sniff all of them.
    3. Otherwise "local mode": this computer's own default interface (Wi-Fi / Ethernet).
    """
    from .capture.sniffer import available_interfaces, default_interface

    available = set(available_interfaces())
    if args.iface:
        missing = [i for i in args.iface if i not in available]
        if missing:
            raise SystemExit(f"interface not found: {', '.join(missing)}. "
                             f"Available: {', '.join(sorted(available))}")
        return args.iface, False
    lab = [i.name for i in cfg.interfaces]
    if lab and all(i in available for i in lab):
        return lab, True
    return [default_interface()], False


def cmd_run(args) -> int:
    from .capture.sniffer import CaptureError, Sniffer
    from .runtime import NetGuard

    cfg = load_config(args.config)
    ifaces, lab = choose_interfaces(args, cfg)
    if hasattr(os, "geteuid") and os.geteuid() != 0:
        print("Capturing packets needs root. Run:  sudo .venv/bin/python -m netguard run", file=sys.stderr)
        return 2

    arp_static = gateway_bindings(ifaces)  # this computer's own IP/MAC on each interface
    router_ips: set[str] | None = None
    if lab:
        fw_mode = "dry-run" if args.dry_run else cfg.firewall_mode
    else:
        # Your own computer: never touch its firewall unless asked, and use a local SQLite file.
        fw_mode = "iptables" if args.block else "dry-run"
        cfg.firewall_parent_chains = ["INPUT"]
        # Never block yourself or your router (that would cut your own internet).
        gw_bind = router_binding()
        router_ips = set(gw_bind)
        own_and_router = {**arp_static, **gw_bind}
        arp_static.update(own_and_router)
        cfg.whitelist += list(own_and_router)
        if not os.environ.get("NETGUARD_DB_URL"):
            cfg.db_url = "sqlite:///netguard.db"
        print(f"Local mode: watching {', '.join(ifaces)} (Docker lab not running). Firewall: "
              f"{'real iptables blocks' if args.block else 'dry-run, nothing is blocked (add --block to block)'}.",
              flush=True)

    firewall = Firewall(make_backend(fw_mode), cfg.firewall_chain, cfg.firewall_parent_chains)
    firewall.setup()
    db = open_database(cfg.db_url)
    if db:
        db.close_open_blocks(time.time(), "restart")
        db.save_rules(cfg)
    ng = NetGuard(cfg, firewall, db, arp_static=arp_static, mode="live",
                  show_packets=args.show_packets, lab_mode=lab, router_ips=router_ips)
    sniffer = Sniffer(ifaces, ng.handle_raw, cfg.bpf, cfg.queue_size)
    ng.sniffer = sniffer
    ng.start()
    code = 0
    with _sigterm_as_exit():
        try:
            sniffer.start()
            if args.no_api:
                print("NetGuard running, alerts below. Ctrl+C to stop.", flush=True)
                while True:
                    time.sleep(1)
            else:
                serve(ng, cfg, args.host, args.port)
        except CaptureError as e:
            print(f"{e}\nCheck the interface name (-i) and that you used sudo.", file=sys.stderr)
            code = 2
        except (KeyboardInterrupt, SystemExit):
            pass
        finally:
            sniffer.stop()
            ng.stop()
            if db:
                db.close_open_blocks(time.time(), "shutdown")
            firewall.teardown()
            print("NetGuard stopped; all blocks removed.")
    return code


def cmd_replay(args) -> int:
    from scapy.utils import PcapReader

    from .runtime import NetGuard

    cfg = load_config(args.config)
    firewall = Firewall(make_backend("dry-run"), cfg.firewall_chain, cfg.firewall_parent_chains)
    db = open_database(cfg.db_url) if args.db or args.serve else None
    ng = NetGuard(cfg, firewall, db, mode="replay", print_alerts=not args.quiet)

    def feed() -> None:
        while True:
            replay_once()
            if not args.loop:
                break
            log.info("loop: replaying again in 5 s (blocks and scores are reset)")
            time.sleep(5)
            ng.reset()

    def replay_once() -> None:
        from scapy.layers.inet import IP

        cursor = time.time()
        for i, pcap in enumerate(args.pcap):
            new_ip = f"198.51.100.{50 + i}" if args.spread_attacker else None
            first = None
            last = cursor
            with PcapReader(pcap) as reader:
                for pkt in reader:
                    if new_ip and pkt.haslayer(IP):
                        # demo: every capture gets its own attacker, so blocks accumulate in the ACL
                        ip = pkt[IP]
                        if ip.src == args.spread_attacker:
                            ip.src = new_ip
                        if ip.dst == args.spread_attacker:
                            ip.dst = new_ip
                    if args.realtime:
                        # each file starts where the previous ended; times shifted to "now"
                        first = float(pkt.time) if first is None else first
                        last = cursor + (float(pkt.time) - first) / args.speed
                        delay = last - time.time()
                        if delay > 0:
                            time.sleep(delay)
                        pkt.time = last
                    ng.handle_raw(pkt)
            cursor = max(last, time.time()) + (args.gap if args.realtime else 0)
            if args.realtime and i < len(args.pcap) - 1:
                time.sleep(max(0.0, cursor - time.time()))
        log.info("replay finished: %d packets, %d alerts", ng.traffic.total_packets, ng.alert_count)

    if args.serve:
        ng.start()
        threading.Thread(target=feed, name="replay", daemon=True).start()
        try:
            serve(ng, cfg, args.host, args.port)
        finally:
            ng.stop()
        return 0

    if db:
        ng.writer.start()
    feed()
    if db:
        ng.writer.stop()
    counts: dict[str, int] = {}
    for a in ng.recent_alerts:
        counts[a["attack"]] = counts.get(a["attack"], 0) + 1
    print(f"\n{ng.traffic.total_packets} packets, {ng.alert_count} alerts, "
          f"{len(firewall.blocks)} would be blocked: {counts}")
    if firewall.blocks:
        print("\nGenerated Cisco ACL:\n" + ng.acl_text())
    return 0


def cmd_serve(args) -> int:
    """Start the live NetGuard dashboard & interactive attack launcher without recorded pcaps."""
    from .runtime import NetGuard

    cfg = load_config(args.config)
    firewall = Firewall(make_backend("dry-run"), cfg.firewall_chain, cfg.firewall_parent_chains)
    db = open_database(cfg.db_url)
    if db:
        db.close_open_blocks(time.time(), "restart")
        db.save_rules(cfg)
    # Pin lab gateway MACs so live ARP spoofing launches fire immediately
    arp_static = {
        "172.16.0.1": "02:42:ac:10:00:01",
        "172.16.0.65": "02:42:ac:10:00:41",
        "198.51.100.1": "02:42:c6:33:64:01",
    }
    ng = NetGuard(cfg, firewall, db, arp_static=arp_static, mode="live", lab_mode=True, print_alerts=True)
    ng.start()
    with _sigterm_as_exit():
        try:
            serve(ng, cfg, args.host, args.port)
        except (KeyboardInterrupt, SystemExit):
            pass
        finally:
            ng.stop()
            if db:
                db.close_open_blocks(time.time(), "shutdown")
    return 0


def cmd_initdb(args) -> int:
    cfg = load_config(args.config)
    db = open_database(cfg.db_url, allow_fallback=False)
    db.save_rules(cfg)
    print("tables ready in", db.engine.url.render_as_string(hide_password=True))
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="netguard", description="NetGuard IDPS")
    p.add_argument("-c", "--config", help="path to config.yaml")
    p.add_argument("-v", "--verbose", action="store_true")
    sub = p.add_subparsers(dest="cmd", required=True)

    r = sub.add_parser("run", help="live capture (needs root): the lab bridges if the lab is up, "
                                   "otherwise this computer's own network card")
    r.add_argument("-i", "--iface", action="append", help="interface to sniff (repeatable)")
    r.add_argument("--no-api", action="store_true", help="terminal only, no dashboard")
    r.add_argument("--show-packets", action="store_true", help="print every captured packet (one line each)")
    r.add_argument("--dry-run", action="store_true", help="lab: print iptables commands instead of running them")
    r.add_argument("--block", action="store_true", help="local mode: really block attackers with iptables")
    r.add_argument("--host")
    r.add_argument("--port", type=int)
    r.set_defaults(func=cmd_run)

    rp = sub.add_parser("replay", help="replay pcap file(s) through the detector")
    rp.add_argument("pcap", nargs="+")
    rp.add_argument("--serve", action="store_true", help="also start the dashboard")
    rp.add_argument("--realtime", action="store_true", help="replay at the original speed")
    rp.add_argument("--speed", type=float, default=1.0, help="with --realtime: 2 = twice as fast")
    rp.add_argument("--gap", type=float, default=6.0, help="with --realtime: seconds between files")
    rp.add_argument("--spread-attacker", metavar="IP",
                    help="demo: rewrite this attacker IP to 198.51.100.50, .51, ... (one per file)")
    rp.add_argument("--loop", action="store_true", help="with --serve: replay again and again (demo mode)")
    rp.add_argument("--db", action="store_true", help="store alerts in the database")
    rp.add_argument("-q", "--quiet", action="store_true", help="only print the summary")
    rp.add_argument("--host")
    rp.add_argument("--port", type=int)
    rp.set_defaults(func=cmd_replay)

    s = sub.add_parser("serve", help="start live dashboard + interactive attack launcher (no recorded pcaps)")
    s.add_argument("--host")
    s.add_argument("--port", type=int)
    s.set_defaults(func=cmd_serve)

    i = sub.add_parser("initdb", help="create database tables")
    i.set_defaults(func=cmd_initdb)

    args = p.parse_args(argv)
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(asctime)s %(levelname)-7s %(name)s: %(message)s", datefmt="%H:%M:%S")
    logging.getLogger("scapy.runtime").setLevel(logging.ERROR)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
