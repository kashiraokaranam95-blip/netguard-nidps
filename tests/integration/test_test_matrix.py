"""Tests for lab/run_test_matrix.py that need no Docker, root or running NetGuard.

Docker and the NetGuard API are replaced with fakes, so CI checks the bookkeeping
(latencies, error handling, summary table) that turns lab runs into the report's numbers.
"""

import importlib.util
import subprocess
import urllib.error
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
_spec = importlib.util.spec_from_file_location("run_test_matrix", ROOT / "lab" / "run_test_matrix.py")
tm = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(tm)


class Clock:
    """Fake time: sleep() moves the clock forward instead of waiting."""

    def __init__(self, t=1000.0):
        self.t = t

    def time(self):
        return self.t

    def sleep(self, s):
        self.t += s


@pytest.fixture
def clock(monkeypatch):
    c = Clock()
    monkeypatch.setattr(tm.time, "time", c.time)
    monkeypatch.setattr(tm.time, "sleep", c.sleep)
    return c


def fake_docker(monkeypatch, returncode=0, exc=None):
    def run(cmd, **kw):
        if exc:
            raise exc
        return subprocess.CompletedProcess(cmd, returncode, stdout="", stderr="")
    monkeypatch.setattr(tm.subprocess, "run", run)


def alert(ts, action="LOGGED", evidence="ev"):
    return {"ts": ts, "action": action, "evidence": evidence, "attack": "Port scan"}


def test_detected_and_blocked_latencies(monkeypatch, clock):
    fake_docker(monkeypatch)
    # attack starts at 1001.5 (after the 1.5 s settle); alert at +0.5 s, block 0.2 s later
    monkeypatch.setattr(tm, "api", lambda path, method="GET": [] if "reset" in path else
                        [alert(1002.2, "BLOCKED (iptables)"), alert(1002.0)])
    row = tm.run_once("portscan", 1, wait=5)
    assert row["detected"] and row["blocked"]
    assert row["detect_latency_s"] == 0.5
    assert row["block_latency_s"] == 0.2
    assert row["alerts"] == 2 and row["error"] == ""
    assert list(row) == tm.CSV_FIELDS


def test_not_detected_waits_then_gives_up(monkeypatch, clock):
    fake_docker(monkeypatch)
    monkeypatch.setattr(tm, "api", lambda path, method="GET": [])
    row = tm.run_once("synflood", 1, wait=3)
    assert not row["detected"] and row["detect_latency_s"] == ""
    assert clock.t >= 1001.5 + 3


def test_attack_timeout_is_recorded_and_alerts_still_checked(monkeypatch, clock):
    fake_docker(monkeypatch, exc=subprocess.TimeoutExpired("docker", tm.ATTACK_TIMEOUT_S))
    monkeypatch.setattr(tm, "api", lambda path, method="GET": [] if "reset" in path else [alert(1003.0)])
    row = tm.run_once("pingsweep", 1, wait=5)
    assert row["exit_code"] == "timeout" and "longer than" in row["error"]
    assert row["detected"]


def test_failed_reset_skips_only_that_run(monkeypatch, clock):
    def api(path, method="GET"):
        raise urllib.error.URLError("connection refused")
    monkeypatch.setattr(tm, "api", api)
    fake_docker(monkeypatch, exc=AssertionError("attack must not run"))
    row = tm.run_once("portscan", 1, wait=5)
    assert "reset failed" in row["error"] and not row["detected"]


def test_polling_survives_api_errors(monkeypatch, clock):
    calls = {"n": 0}

    def api(path, method="GET"):
        if "reset" in path:
            return None
        calls["n"] += 1
        if calls["n"] < 3:
            raise urllib.error.URLError("busy")
        return [alert(1002.0)]
    monkeypatch.setattr(tm, "api", api)
    fake_docker(monkeypatch)
    assert tm.run_once("dnstunnel", 1, wait=5)["detected"]


def test_missing_containers(monkeypatch):
    monkeypatch.setattr(tm.subprocess, "run", lambda cmd, **kw: subprocess.CompletedProcess(
        cmd, 0, stdout="ng-attacker\nng-web\n", stderr=""))
    assert tm.missing_containers(["portscan"], with_normal=False) == []
    assert tm.missing_containers(["portscan", "arpspoof"], with_normal=True) == ["ng-client", "ng-insider"]
    fake_docker(monkeypatch, exc=FileNotFoundError("docker"))
    assert tm.missing_containers(["portscan"], with_normal=False) is None


def test_summary_table():
    rows = [
        {"attack": "portscan", "detected": True, "detect_latency_s": 0.4, "blocked": True,
         "block_latency_s": 0.1, "error": ""},
        {"attack": "portscan", "detected": False, "detect_latency_s": "", "blocked": False,
         "block_latency_s": "", "error": "attack ran longer than 300 s"},
    ]
    md = tm.summarise(rows, {"minutes": 1, "packets": 50, "alerts": 0, "attacks": []}, "stamp")
    assert "| portscan | 2 | 1 | 50% | 0.4 | 1 | 0.1 |" in md
    assert "1/2 = 50.0%" in md
    assert "Runs with errors: 1" in md
    assert "**0 alerts**" in md


def test_summary_with_no_runs():
    assert "No attack runs finished." in tm.summarise([], None, "stamp")


def test_ctrl_c_keeps_finished_runs(monkeypatch, tmp_path, clock):
    monkeypatch.setattr(tm, "RESULTS", tmp_path)
    monkeypatch.setattr(tm, "ROOT", tmp_path)
    monkeypatch.setattr(tm, "api", lambda path, method="GET": [])
    monkeypatch.setattr(tm, "missing_containers", lambda names, with_normal: [])
    done = []

    def run_once(name, run, wait):
        if len(done) == 2:
            raise KeyboardInterrupt
        done.append(run)
        return {f: "" for f in tm.CSV_FIELDS} | {"attack": name, "run": run, "detected": True,
                                                  "blocked": False, "detect_latency_s": 0.3}
    monkeypatch.setattr(tm, "run_once", run_once)
    monkeypatch.setattr("sys.argv", ["run_test_matrix.py", "--only", "portscan", "--runs", "5"])
    assert tm.main() == 0
    [csv_file] = tmp_path.glob("test_matrix_*.csv")
    assert len(csv_file.read_text().splitlines()) == 3  # header + 2 finished runs
    [summary] = tmp_path.glob("summary_*.md")
    assert "2/2 = 100.0%" in summary.read_text()
