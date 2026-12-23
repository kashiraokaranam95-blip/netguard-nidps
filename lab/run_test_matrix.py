"""Run the proposal's test plan (section 10) against the live lab and record the results.

Each attack runs N times (default 10). Before each run NetGuard's state is reset, so one run
never affects the next. For every run we record:
  detected          did the expected rule raise an alert?
  detect_latency_s  first attack command start -> first alert (packet timestamp)
  blocked           was the attacker blocked?
  block_latency_s   first alert -> block (the "< 2 s" target, O4)
Then normal traffic runs for M minutes (default 15) and every alert raised is a false alarm (O6).

Needs: lab up (docker compose up -d && sudo ./setup_host.sh) and NetGuard running
(sudo .venv/bin/python -m netguard run). Runs as a normal user.

  python lab/run_test_matrix.py                 # full plan: 10 runs each + 15 min normal
  python lab/run_test_matrix.py --runs 3 --normal-minutes 2 --only portscan synflood

Results: results/test_matrix_<time>.csv and results/summary_<time>.md (tables for the report).
"""

from __future__ import annotations

import argparse
import csv
import json
import statistics
import subprocess
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime
from pathlib import Path

API = "http://127.0.0.1:8000"
ROOT = Path(__file__).resolve().parent.parent
RESULTS = ROOT / "results"
ATTACK_TIMEOUT_S = 300
CSV_FIELDS = ["attack", "run", "rule_id", "detected", "detect_latency_s", "blocked", "block_latency_s",
              "alerts", "evidence", "exit_code", "error"]

# name -> (container, command, expected rule_id, expect a block?)
MATRIX = {
    "portscan": ("ng-attacker", ["/attacks/portscan.sh", "sS"], "portscan", True),
    "portscan_xmas": ("ng-attacker", ["/attacks/portscan.sh", "sX"], "portscan", True),
    "synflood": ("ng-attacker", ["/attacks/synflood.sh", "6", "1000"], "synflood", True),
    "icmpflood": ("ng-attacker", ["/attacks/icmpflood.sh", "6", "1000"], "icmp_flood", True),
    "pingsweep": ("ng-attacker", ["/attacks/pingsweep.sh"], "ping_sweep", False),
    "arpspoof": ("ng-insider", ["/attacks/arpspoof.sh", "6"], "arp_spoof", True),
    "ftp_bruteforce": ("ng-attacker", ["/attacks/ftp_bruteforce.sh"], "ftp_bruteforce", True),
    "ssh_bruteforce": ("ng-attacker", ["/attacks/ssh_bruteforce.sh"], "ssh_bruteforce", False),
    "webattack": ("ng-attacker", ["/attacks/webattack.sh"], "web_attack", True),
    "dnstunnel": ("ng-attacker", ["/attacks/dnstunnel.sh"], "dns_tunnel", False),
}


def api(path: str, method: str = "GET"):
    req = urllib.request.Request(API + path, method=method, headers={"X-NetGuard": "1"})
    with urllib.request.urlopen(req, timeout=10) as r:
        return json.loads(r.read() or b"null")


def poll_alerts(start: float, rule_id: str, expect_block: bool, wait: float) -> list[dict]:
    """Poll the API until the expected alert (and block, if expected) shows up or `wait` runs out.

    A failed request (e.g. NetGuard busy or restarting) is retried instead of ending the matrix.
    """
    deadline = time.time() + wait
    alerts: list[dict] = []
    while time.time() < deadline:
        try:
            alerts = api(f"/api/alerts?since={start}&rule_id={rule_id}&limit=500")
        except (urllib.error.URLError, OSError, ValueError):
            pass
        if alerts and (not expect_block or any(a["action"].startswith("BLOCKED") for a in alerts)):
            break
        time.sleep(0.5)
    return alerts


def missing_containers(names: list[str], with_normal: bool) -> list[str] | None:
    """Return the lab containers these runs need that are not running (None if Docker is unusable)."""
    needed = {MATRIX[n][0] for n in names} | ({"ng-client"} if with_normal else set())
    try:
        out = subprocess.run(["docker", "ps", "--format", "{{.Names}}"], capture_output=True, text=True,
                             timeout=15)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if out.returncode != 0:
        return None
    return sorted(needed - set(out.stdout.split()))


def run_once(name: str, run: int, wait: float) -> dict:
    container, cmd, rule_id, expect_block = MATRIX[name]
    row = {"attack": name, "run": run, "rule_id": rule_id, "detected": False, "detect_latency_s": "",
           "blocked": False, "block_latency_s": "", "alerts": 0, "evidence": "", "exit_code": "",
           "error": ""}
    try:
        api("/api/reset", "POST")
    except (urllib.error.URLError, OSError) as e:
        row["error"] = f"reset failed: {e}"
        return row
    time.sleep(1.5)
    start = time.time()
    try:
        proc = subprocess.run(["docker", "exec", container, *cmd], capture_output=True, text=True,
                              timeout=ATTACK_TIMEOUT_S)
        row["exit_code"] = proc.returncode  # some tools (e.g. hydra) exit non-zero on success
    except subprocess.TimeoutExpired:
        # the attack may still have produced traffic: keep checking for alerts
        row["exit_code"] = "timeout"
        row["error"] = f"attack ran longer than {ATTACK_TIMEOUT_S} s"

    alerts = sorted(poll_alerts(start, rule_id, expect_block, wait), key=lambda a: a["ts"])
    first = alerts[0] if alerts else None
    blocked = next((a for a in alerts if a["action"].startswith("BLOCKED")), None)
    row.update(
        detected=bool(first),
        detect_latency_s=round(first["ts"] - start, 3) if first else "",
        blocked=bool(blocked),
        block_latency_s=round(blocked["ts"] - first["ts"], 3) if blocked and first else "",
        alerts=len(alerts),
        evidence=first["evidence"] if first else "",
    )
    return row


def normal_run(minutes: float) -> dict:
    api("/api/reset", "POST")
    start = time.time()
    print(f"normal traffic for {minutes:g} min ...", flush=True)
    subprocess.run(["docker", "exec", "ng-client", "/normal_traffic.sh", str(minutes)],
                   capture_output=True, text=True, timeout=int(minutes * 60) + 120)
    stats = api("/api/stats")
    alerts = api(f"/api/alerts?since={start}&limit=5000")
    return {"minutes": minutes, "packets": stats["packets"], "alerts": len(alerts),
            "attacks": sorted({a["attack"] for a in alerts})}


def summarise(rows: list[dict], normal: dict | None, stamp: str) -> str:
    lines = ["| Attack | Runs | Detected | Detection rate | Median detect (s) | Blocked | Median alert→block (s) |",
             "| --- | --- | --- | --- | --- | --- | --- |"]
    total = hit = 0
    for name in dict.fromkeys(r["attack"] for r in rows):
        rs = [r for r in rows if r["attack"] == name]
        det = [r for r in rs if r["detected"]]
        blk = [r for r in rs if r["blocked"]]
        dl = [r["detect_latency_s"] for r in det if r["detect_latency_s"] != ""]
        bl = [r["block_latency_s"] for r in blk if r["block_latency_s"] != ""]
        total += len(rs)
        hit += len(det)
        lines.append(f"| {name} | {len(rs)} | {len(det)} | {len(det) / len(rs):.0%} | "
                     f"{statistics.median(dl) if dl else '–'} | {len(blk)} | {statistics.median(bl) if bl else '–'} |")
    if total:
        lines.append(f"\nOverall detection rate: **{hit}/{total} = {hit / total:.1%}** (target ≥ 90%)")
    else:
        lines.append("\nNo attack runs finished.")
    failed = [r for r in rows if r.get("error")]
    if failed:
        lines.append(f"\nRuns with errors: {len(failed)} (see the `error` column in the CSV)")
    if normal:
        lines.append(f"\nNormal traffic: {normal['minutes']:g} min, {normal['packets']} packets, "
                     f"**{normal['alerts']} alerts** {normal['attacks'] or ''} (target: 0, ≤ 5%)")
    return f"# NetGuard test results {stamp}\n\n" + "\n".join(lines) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--runs", type=int, default=10)
    ap.add_argument("--normal-minutes", type=float, default=15)
    ap.add_argument("--only", nargs="*", choices=list(MATRIX))
    ap.add_argument("--wait", type=float, default=20, help="seconds to wait for the alert after each attack")
    args = ap.parse_args()
    try:
        api("/api/health")
    except Exception:
        print("NetGuard API not reachable on :8000. Start it: sudo .venv/bin/python -m netguard run")
        return 1

    names = args.only or list(MATRIX)
    missing = missing_containers(names, args.normal_minutes > 0)
    if missing is None:
        print("Cannot run 'docker ps'. Is Docker running, and is your user in the docker group?")
        return 1
    if missing:
        print(f"Lab containers not running: {', '.join(missing)}. "
              "Start the lab: cd lab && docker compose up -d && sudo ./setup_host.sh")
        return 1

    RESULTS.mkdir(exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    csv_path = RESULTS / f"test_matrix_{stamp}.csv"
    rows: list[dict] = []
    normal = None
    # Each row is written (and flushed) as soon as its run ends, so Ctrl-C or a crash
    # part-way through a multi-hour matrix keeps every finished run.
    with csv_path.open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=CSV_FIELDS)
        w.writeheader()
        try:
            for name in names:
                for run in range(1, args.runs + 1):
                    row = run_once(name, run, args.wait)
                    rows.append(row)
                    w.writerow(row)
                    f.flush()
                    print(f"{name:<15} run {run:>2}: detected={row['detected']!s:<5} "
                          f"detect={row['detect_latency_s']!s:<7} blocked={row['blocked']!s:<5} "
                          f"alert→block={row['block_latency_s']}"
                          + (f"  ERROR: {row['error']}" if row["error"] else ""), flush=True)
            if args.normal_minutes > 0:
                normal = normal_run(args.normal_minutes)
        except KeyboardInterrupt:
            print("\ninterrupted: writing the results collected so far", flush=True)
        except (subprocess.TimeoutExpired, urllib.error.URLError, OSError) as e:
            print(f"\nstopped early ({e}): writing the results collected so far", flush=True)

    md = summarise(rows, normal, stamp)
    (RESULTS / f"summary_{stamp}.md").write_text(md)
    print("\n" + md + f"\nsaved {csv_path.relative_to(ROOT)}")
    return 0

if __name__ == "__main__":
    sys.exit(main())
