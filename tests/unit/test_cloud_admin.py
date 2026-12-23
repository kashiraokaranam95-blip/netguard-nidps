"""Destructive cloud-lab actions fail closed; simulated launches stay public."""

import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "cloud"))

import main as cloud_main  # noqa: E402

CLIENT = TestClient(cloud_main.app, raise_server_exceptions=False)


@pytest.mark.parametrize("path", ["/api/reset", "/api/unblock"])
def test_admin_actions_disabled_when_token_unset(monkeypatch, path):
    monkeypatch.delenv("NETGUARD_LAB_ADMIN_TOKEN", raising=False)
    response = CLIENT.post(path, json={})
    assert response.status_code == 503
    assert "disabled" in response.json()["detail"]


@pytest.mark.parametrize("path", ["/api/reset", "/api/unblock"])
def test_admin_actions_reject_missing_or_wrong_token(monkeypatch, path):
    monkeypatch.setenv("NETGUARD_LAB_ADMIN_TOKEN", "test-only-token")
    assert CLIENT.post(path, json={}).status_code == 403
    wrong = CLIENT.post(path, json={}, headers={"X-NetGuard-Admin-Token": "wrong"})
    assert wrong.status_code == 403


def test_correct_admin_token_reaches_the_handler(monkeypatch):
    # No database is configured here, so passing auth surfaces the handler's own
    # DATABASE_URL error instead of an auth error. No data is touched.
    monkeypatch.setenv("NETGUARD_LAB_ADMIN_TOKEN", "test-only-token")
    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.setattr(cloud_main, "_engine", None)
    response = CLIENT.post("/api/reset", json={},
                           headers={"X-NetGuard-Admin-Token": "test-only-token"})
    assert response.status_code == 503
    assert "DATABASE_URL" in response.json()["detail"]


def test_public_launch_validation_needs_no_token():
    assert CLIENT.post("/api/attack", json={}).status_code == 400
    assert CLIENT.post("/api/attack").status_code == 400
