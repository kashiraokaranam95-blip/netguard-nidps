"""Unit tests for ``netguard.config``.

Covers the typed defaults, YAML loading, whitelist matching,
interface subnet checks and the NETGUARD_DB_URL override.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from netguard.config import Config, InterfaceConfig, config_from_dict, load_config
from netguard.models import Severity


def test_defaults() -> None:
    config = Config()
    assert config.bpf == "ip or arp"
    assert config.api_host == "127.0.0.1"
    assert config.api_port == 8000
    assert config.db_url == "sqlite:///netguard.db"
    assert config.whitelist == []


def test_missing_file_falls_back_to_defaults(tmp_path: Path) -> None:
    config = load_config(tmp_path / "missing.yaml")
    assert config.bpf == "ip or arp"
    assert config.alert_threshold == 35
    assert config.block_threshold == 70


def test_empty_yaml_file_works(tmp_path: Path) -> None:
    path = tmp_path / "config.yaml"
    path.write_text("", encoding="utf-8")
    assert load_config(path).queue_size == 200_000


def test_yaml_overrides_are_loaded(tmp_path: Path) -> None:
    path = tmp_path / "config.yaml"
    path.write_text(
        "capture:\n  bpf: tcp\n  queue_size: 5000\n"
        "api:\n  port: 9000\n",
        encoding="utf-8",
    )
    config = load_config(path)
    assert config.bpf == "tcp"
    assert config.queue_size == 5000
    assert config.api_port == 9000
    assert config.api_host == "127.0.0.1"


def test_db_url_env_override(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("NETGUARD_DB_URL", "postgresql://db/netguard")
    config = load_config(tmp_path / "missing.yaml")
    assert config.db_url == "postgresql://db/netguard"


def test_rule_lookup_defaults_and_params() -> None:
    config = config_from_dict(
        {
            "rules": {
                "port_scan": {
                    "severity": "high",
                    "cooldown_s": 5,
                    "threshold": 20,
                }
            }
        }
    )
    rule = config.rule("port_scan")
    assert rule.severity is Severity.HIGH
    assert rule.cooldown_s == 5.0
    assert rule.get("threshold") == 20
    assert rule.get("missing", "fallback") == "fallback"
    # Unknown rules get an enabled medium-severity default.
    assert config.rule("nope").severity is Severity.MEDIUM


def test_whitelist_matches_ips_and_cidrs() -> None:
    config = Config(whitelist=["10.0.0.1", "192.168.0.0/16"])
    assert config.is_whitelisted("10.0.0.1") is True
    assert config.is_whitelisted("192.168.4.9") is True
    assert config.is_whitelisted("198.51.100.1") is False
    assert config.is_whitelisted(None) is False
    assert config.is_whitelisted("not-an-ip") is False


def test_whitelist_ignores_invalid_entries() -> None:
    config = Config(whitelist=["bogus", "10.0.0.0/8"])
    assert config.is_whitelisted("10.1.2.3") is True


def test_interface_subnet_checks() -> None:
    iface = InterfaceConfig("eth0", "172.16.0.0/24")
    assert iface.contains("172.16.0.10") is True
    assert iface.contains("10.0.0.1") is False
    assert iface.owns("172.16.0.10") is True
    assert iface.owns(None) is False


def test_interface_without_subnet_contains_everything() -> None:
    iface = InterfaceConfig("eth0")
    assert iface.contains("10.0.0.1") is True
    assert iface.owns("10.0.0.1") is False


def test_interface_rejects_bad_subnet() -> None:
    with pytest.raises(ValueError, match="bad subnet"):
        InterfaceConfig("eth0", "198.51.100.0/33")
