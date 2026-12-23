from fastapi.testclient import TestClient

from netguard.api.app import create_app
from netguard.config import load_config
from netguard.db.repo import Database
from netguard.dns_shield import DNSResolverResult, DNSShield, valid_domain
from netguard.respond.firewall import Firewall, make_backend
from netguard.runtime import NetGuard


def test_valid_domain_and_invalid_input():
    assert valid_domain("google.com")
    assert valid_domain("example.co.uk")
    assert not valid_domain("127.0.0.1")
    assert not valid_domain("bad domain")
    assert not valid_domain("-bad.example")


def test_normal_simulation_is_not_suspicious():
    shield = DNSShield()
    result = shield.simulate("example.com", "normal")
    assert result.status == "normal"
    assert result.risk_score == 0
    assert result.simulated is True
    assert result.prevention_action == "Response accepted"


def test_conflicting_resolver_answers_are_suspicious():
    shield = DNSShield()
    result = shield._assess(
        "example.com",
        [
            DNSResolverResult("system", "NOERROR", 10, ["93.184.216.34"], [], 300),
            DNSResolverResult("google", "NOERROR", 12, ["93.184.216.34"], [], 300),
            DNSResolverResult("cloudflare", "NOERROR", 11, ["192.0.2.44"], [], 60),
        ],
        simulated=False,
    )
    assert result.status == "suspicious"
    assert result.risk_score >= 50
    assert "cloudflare" in result.suspicious_resolvers


def test_transaction_source_and_dnssec_simulations():
    shield = DNSShield()
    for kind in ("transaction", "source", "dnssec"):
        result = shield.simulate("example.com", kind)
        assert result.status == "critical"
        assert result.risk_score >= 85
        assert "rejected" in result.prevention_action.lower()


def test_dns_event_database_storage_and_clear():
    db = Database("sqlite://")
    db.create_all()
    shield = DNSShield(db)
    result = shield.simulate("example.com", "conflict")
    history = db.query_dns_events()
    assert len(history) == 1
    assert history[0]["domain"] == "example.com"
    assert history[0]["risk_score"] == result.risk_score
    db.clear_dns_events()
    assert db.query_dns_events() == []


def test_dns_simulation_api_and_settings():
    cfg = load_config("config.yaml")
    cfg.db_url = "sqlite://"
    cfg.interfaces = []
    db = Database("sqlite://")
    db.create_all()
    firewall = Firewall(make_backend("dry-run"), cfg.firewall_chain, cfg.firewall_parent_chains)
    ng = NetGuard(cfg, firewall, db, mode="replay")
    app = create_app(ng)
    with TestClient(app) as client:
        response = client.post(
            "/api/dns/simulate",
            json={"domain": "example.com", "kind": "conflict"},
            headers={"X-NetGuard": "1", "Origin": "http://testserver"},
        )
        assert response.status_code == 200
        assert response.json()["simulated"] is True
        settings = client.post(
            "/api/dns/settings",
            json={"enabled": True, "trusted_resolver": "cloudflare"},
            headers={"X-NetGuard": "1", "Origin": "http://testserver"},
        )
        assert settings.status_code == 200
        assert settings.json()["trusted_resolver"] == "cloudflare"
