"""The attack scripts check their numbers before they start anything.

These run the real scripts with `sh`, but with stand-in `timeout` and `ping` programs that only
print what they were asked to run: no packet is sent and no Docker is needed. They also pin
the exact hping3 / arpspoof commands the test matrix (lab/run_test_matrix.py) relies on.
"""

import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ATTACKS = Path(__file__).resolve().parents[2] / "lab" / "attacks"
pytestmark = pytest.mark.skipif(sys.platform == "win32" or shutil.which("sh") is None, reason="needs a POSIX sh")


@pytest.fixture
def run_script(tmp_path):
    for tool in ("timeout", "ping"):
        stub = tmp_path / tool
        stub.write_text(f'#!/bin/sh\necho "RAN: {tool} $*"\n')
        stub.chmod(0o755)

    def run(name, *args):
        return subprocess.run(["sh", str(ATTACKS / name), *args], capture_output=True, text=True, timeout=10,
                              env={"PATH": f"{tmp_path}:/usr/bin:/bin"})
    return run


@pytest.mark.parametrize(("script", "args", "command"), [
    ("synflood.sh", [], "timeout 10 hping3 -S -p 80 -i u1000 172.16.0.66"),
    ("synflood.sh", ["6", "1000"], "timeout 6 hping3 -S -p 80 -i u1000 172.16.0.66"),  # test matrix
    ("synflood.sh", ["5", "flood"], "timeout 5 hping3 -S -p 80 --flood 172.16.0.66"),
    ("icmpflood.sh", ["6", "1000"], "timeout 6 hping3 -1 -i u1000 172.16.0.66"),  # test matrix
    ("icmpflood.sh", ["3", "1000000"], "timeout 3 hping3 -1 -i u1 172.16.0.66"),
    ("arpspoof.sh", ["6"], "timeout 6 arpspoof -i eth0 -t 172.16.0.10 172.16.0.1"),  # test matrix
])
def test_good_arguments_run_the_expected_command(run_script, script, args, command):
    r = run_script(script, *args)
    assert r.returncode == 0, r.stderr
    assert r.stdout.strip() == f"RAN: {command}"


@pytest.mark.parametrize(("script", "args"), [
    *[(s, a) for s in ("synflood.sh", "icmpflood.sh") for a in (
        ["5", "0"],          # used to crash: division by zero
        ["5", "abc"],        # used to crash: illegal number
        ["5", "2000000"],    # used to become "-i u0": an unlimited flood instead of the rate asked for
        ["x", "1000"],       # used to reach timeout as "timeout x"
        ["-3", "1000"],
        ["0", "1000"],
    )],
    ("arpspoof.sh", ["0"]),  # timeout 0 would never stop the spoofing
    ("arpspoof.sh", ["00"]),
    ("arpspoof.sh", ["ten"]),
    ("normal_traffic.sh", ["0"]),
    ("normal_traffic.sh", ["15m"]),
])
def test_bad_arguments_are_refused_before_anything_runs(run_script, script, args):
    r = run_script(script, *args)
    assert r.returncode == 2
    assert "usage" in r.stderr
    assert "RAN:" not in r.stdout
