import json

from tools import benchmark_prevention as bench


def test_run_benchmark_reports_expected_metrics() -> None:
    res = bench.run_benchmark(events=200, ws_events=40, ws_clients=3)
    assert res["risk"]["events"] == 200
    assert res["risk"]["retained_keys"] <= res["risk"]["max_keys"]
    assert res["responder"]["blocked"] >= 1
    assert res["acl"]["entries"] >= 1
    assert res["hub"]["sent"] == 120
    assert res["hub"]["dropped"] == 0


def test_benchmark_cli_json_and_markdown(capsys) -> None:
    assert bench.main(["--events", "50", "--ws-events", "10", "--clients", "2", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert set(payload) == {"risk", "responder", "acl", "hub"}

    assert bench.main(["--events", "50", "--ws-events", "10", "--clients", "2"]) == 0
    table = capsys.readouterr().out
    assert "| Stage |" in table
    assert "RiskTracker" in table
