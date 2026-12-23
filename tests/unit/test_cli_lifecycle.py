import os
import signal
import types

from netguard import __main__ as cli_mod
from netguard.capture import sniffer as sniffer_mod
from netguard.models import Alert, Severity
from netguard.respond.firewall import DryRunBackend, Firewall
from netguard.runtime import NetGuard


def test_sigterm_triggers_cleanup_and_restores_handler() -> None:
    prev = signal.getsignal(signal.SIGTERM)
    cleaned = False
    with cli_mod._sigterm_as_exit():
        try:
            os.kill(os.getpid(), signal.SIGTERM)
        except SystemExit:
            pass
        finally:
            cleaned = True
    assert cleaned is True
    assert signal.getsignal(signal.SIGTERM) is prev


def test_cmd_run_teardown_and_closes_db_on_sigterm(monkeypatch, cfg, tmp_path) -> None:
    db_file = tmp_path / "run.db"
    cfg.db_url = f"sqlite:///{db_file}"
    # Local mode otherwise replaces the URL with ./netguard.db, making this test
    # depend on rows left by earlier runs instead of its isolated tmp database.
    monkeypatch.setenv("NETGUARD_DB_URL", cfg.db_url)
    cfg.interfaces = []

    torn_down: list[bool] = []

    class _FakeSniffer:
        def __init__(self, *args, **kwargs):
            self.captured = 0
            self.dropped = 0
            self.backlog = 0
            self.ifaces = ["lo0"]
            self.alive = True
            self.error = None

        def start(self) -> None:
            pass

        def stop(self) -> None:
            pass

    monkeypatch.setattr(cli_mod, "load_config", lambda _p=None: cfg)
    monkeypatch.setattr(cli_mod, "choose_interfaces", lambda _a, _c: (["lo0"], False))
    monkeypatch.setattr(cli_mod, "gateway_bindings", lambda _i: {})
    monkeypatch.setattr(cli_mod, "router_binding", lambda: {})
    monkeypatch.setattr(cli_mod.os, "geteuid", lambda: 0, raising=False)
    monkeypatch.setattr(sniffer_mod, "Sniffer", _FakeSniffer)

    orig_teardown = cli_mod.Firewall.teardown

    def tracked_teardown(self) -> None:
        torn_down.append(True)
        orig_teardown(self)

    monkeypatch.setattr(cli_mod.Firewall, "teardown", tracked_teardown)

    def fake_serve(ng, _cfg, _host, _port) -> None:
        ng.db.insert_block("ip:198.51.100.50", "SYN Flood", "R1", 10.0, 610.0)
        os.kill(os.getpid(), signal.SIGTERM)

    monkeypatch.setattr(cli_mod, "serve", fake_serve)

    args = types.SimpleNamespace(
        config=None, iface=None, no_api=False, show_packets=False,
        dry_run=True, block=False, host="127.0.0.1", port=8000,
    )
    rc = cli_mod.cmd_run(args)
    assert rc == 0
    assert torn_down == [True]

    from netguard.db.repo import Database

    db = Database(cfg.db_url)
    hist = db.block_history()
    assert len(hist) == 1
    assert hist[0]["unblocked_by"] == "shutdown"


def test_reset_clears_alert_and_suppression_counters(cfg) -> None:
    ng = NetGuard(cfg, Firewall(DryRunBackend()), db=None, print_alerts=False)
    a1 = Alert(
        ts=10.0, rule_id="R1", attack="SYN Flood", layer="L4", severity=Severity.CRITICAL,
        src_ip="198.51.100.50", dst_ip="172.16.0.66", evidence="syn", block_key="ip:198.51.100.50",
    )
    ng._emit_alert(a1)
    ng.responder.blocked_hits = 4
    ng.ingress_skipped = 9

    ng.reset()

    stats = ng.stats()
    assert stats["alerts"] == 0
    assert stats["hits_from_blocked"] == 0
    assert stats["ingress_duplicates_skipped"] == 0
    assert list(ng.recent_alerts) == []
