import re
from pathlib import Path

DASHBOARD = Path(__file__).resolve().parents[2] / "dashboard"


def test_dashboard_uses_no_unsafe_dom_html_sinks() -> None:
    """Invariant #8: dashboard JS must never inject untrusted payloads via innerHTML."""
    unsafe = re.compile(r"\.(?:innerHTML|outerHTML|insertAdjacentHTML)\s*[=+]")
    for js_file in sorted(DASHBOARD.glob("*.js")):
        text = js_file.read_text(encoding="utf-8")
        assert not unsafe.search(text), f"unsafe HTML sink found in {js_file.name}"


def test_dashboard_blocked_tab_controls_exist() -> None:
    html = (DASHBOARD / "index.html").read_text(encoding="utf-8")
    app_js = (DASHBOARD / "app.js").read_text(encoding="utf-8")
    for elem_id in (
        "block-history",
        "block-history-empty",
        "download-acl",
        "refresh-block-history",
        "blocked-suppressed",
        "manual-block-form",
        "manual-block-key",
        "manual-block-reason",
        "manual-block-ttl",
    ):
        assert f'id="{elem_id}"' in html
        assert elem_id in app_js


def test_cloud_live_view_is_labelled_simulated_with_loading_placeholders() -> None:
    root = Path(__file__).resolve().parents[2]
    html = (root / "cloud" / "public" / "index.html").read_text(encoding="utf-8")
    assert "Simulated generated packets — no live capture" in html
    assert html.count("Loading…") >= 10
    for topology in (root / "cloud" / "public" / "topology.js", root / "dashboard" / "topology.js"):
        text = topology.read_text(encoding="utf-8")
        assert 'display: "none", "aria-hidden": "true"' in text
        assert 'blocked ? ", blocked" : ""' in text


def test_committed_config_has_no_database_credential(monkeypatch) -> None:
    from netguard.config import load_config

    monkeypatch.delenv("NETGUARD_DB_URL", raising=False)
    root = Path(__file__).resolve().parents[2]
    assert load_config(root / "config.yaml").db_url.startswith("sqlite:")
