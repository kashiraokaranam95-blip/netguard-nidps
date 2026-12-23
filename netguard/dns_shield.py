"""Direct DNS response integrity checking for NetGuard DNS Shield."""

from __future__ import annotations

import ipaddress
import time
import uuid
from dataclasses import asdict, dataclass, field
from typing import Any

try:
    import dns.exception
    import dns.resolver
except ImportError:  # pragma: no cover - dependency is declared in pyproject.toml
    dns = None


RESOLVERS = {
    "system": None,
    "google": ["8.8.8.8"],
    "cloudflare": ["1.1.1.1"],
}


@dataclass(slots=True)
class DNSResolverResult:
    name: str
    rcode: str
    response_time_ms: int
    addresses: list[str] = field(default_factory=list)
    cnames: list[str] = field(default_factory=list)
    ttl: int | None = None
    dnssec: str = "unavailable"
    error: str | None = None


@dataclass(slots=True)
class DNSShieldResult:
    id: str
    domain: str
    ts: float
    simulated: bool
    resolvers: list[DNSResolverResult]
    risk_score: int
    status: str
    reasons: list[str]
    suspicious_resolvers: list[str]
    expected_records: list[str]
    received_records: list[str]
    recommended_action: str
    prevention_action: str

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["timestamp"] = d.pop("ts")
        return d


def valid_domain(domain: str) -> bool:
    value = (domain or "").strip().rstrip(".").lower()
    if not value or len(value) > 253 or any(ch.isspace() for ch in value):
        return False
    try:
        ipaddress.ip_address(value)
        return False
    except ValueError:
        pass
    labels = value.split(".")
    return len(labels) >= 2 and all(
        1 <= len(label) <= 63
        and label[0] != "-"
        and label[-1] != "-"
        and all(ch.isascii() and (ch.isalnum() or ch == "-") for ch in label)
        for label in labels
    )


class DNSShield:
    def __init__(self, database=None) -> None:
        self.database = database
        self.enabled = True
        self.trusted_resolver = "google"
        self.history: list[DNSShieldResult] = []

    def resolve(self, domain: str, resolver_name: str = "all", timeout: float = 3.0,
                simulated: bool = False) -> DNSShieldResult:
        if not valid_domain(domain):
            raise ValueError("Enter a valid domain name, for example google.com")
        names = list(RESOLVERS) if resolver_name == "all" else [resolver_name]
        if not names or any(name not in RESOLVERS for name in names):
            raise ValueError("resolver must be system, google, cloudflare, or all")

        if simulated:
            result = self._simulate(domain)
        else:
            result = self._real_lookup(domain, names, timeout)
        self.history.insert(0, result)
        self.history[:] = self.history[:500]
        if self.database is not None:
            self.database.insert_dns_event(result.to_dict())
        return result

    def _query_resolver(self, name: str, domain: str, timeout: float) -> DNSResolverResult:
        started = time.perf_counter()
        resolver = dns.resolver.Resolver(configure=name == "system")
        if name != "system":
            resolver.nameservers = RESOLVERS[name]
        resolver.timeout = timeout
        resolver.lifetime = timeout
        addresses: list[str] = []
        cnames: list[str] = []
        ttls: list[int] = []

        for record_type in ("A", "AAAA", "CNAME"):
            try:
                answer = resolver.resolve(domain, record_type, raise_on_no_answer=False)
                rcode = getattr(answer.response, "rcode", lambda: 0)()
                rcode_name = dns.rcode.to_text(rcode) if callable(rcode) else "NOERROR"
            except dns.resolver.NXDOMAIN:
                rcode_name = "NXDOMAIN"
                break
            except dns.resolver.NoNameservers:
                rcode_name = "SERVFAIL"
                continue
            except dns.resolver.NoAnswer:
                rcode_name = "NOERROR"
                continue
            except dns.exception.Timeout:
                rcode_name = "TIMEOUT"
                continue
            except dns.resolver.LifetimeTimeout:
                rcode_name = "TIMEOUT"
                continue
            except Exception as exc:
                rcode_name = "ERROR"
                return DNSResolverResult(
                    name=name, rcode=rcode_name,
                    response_time_ms=round((time.perf_counter() - started) * 1000),
                    error=f"{type(exc).__name__}: {exc}",
                )

            try:
                for item in answer:
                    text = item.to_text().rstrip(".")
                    if record_type == "CNAME":
                        cnames.append(text)
                    else:
                        addresses.append(text)
                    ttls.append(answer.rrset.ttl if answer.rrset is not None else 0)
            except Exception:
                pass

        elapsed = round((time.perf_counter() - started) * 1000)
        unique_addresses = sorted(set(addresses), key=lambda value: (ipaddress.ip_address(value).version, value))
        unique_cnames = sorted(set(cnames))
        return DNSResolverResult(
            name=name,
            addresses=unique_addresses,
            cnames=unique_cnames,
            ttl=max(ttls) if ttls else None,
            rcode=rcode_name,
            response_time_ms=elapsed,
            dnssec="unavailable",
        )

    def _real_lookup(self, domain: str, names: list[str], timeout: float) -> DNSShieldResult:
        if dns is None:
            raise RuntimeError("DNS support is not installed; install the dnspython dependency")
        resolver_results = [self._query_resolver(name, domain, timeout) for name in names]
        return self._assess(domain, resolver_results, simulated=False)

    def _simulate(self, domain: str) -> DNSShieldResult:
        system = DNSResolverResult("system", "NOERROR", 18, ["93.184.216.34"], [], 300, "unsigned")
        google = DNSResolverResult("google", "NOERROR", 22, ["93.184.216.34"], [], 300, "unsigned")
        cloudflare = DNSResolverResult("cloudflare", "NOERROR", 19, ["192.0.2.44"], [], 60, "unsigned")
        return self._assess(domain, [system, google, cloudflare], simulated=True)

    def _assess(self, domain: str, resolvers: list[DNSResolverResult],
                simulated: bool) -> DNSShieldResult:
        address_sets = {
            r.name: set(r.addresses)
            for r in resolvers
            if r.addresses
        }
        all_records = sorted(set().union(*address_sets.values())) if address_sets else []
        reasons: list[str] = []
        suspicious: list[str] = []

        working_sets = list(address_sets.values())
        if len(working_sets) >= 2:
            first = working_sets[0]
            if any(record_set != first for record_set in working_sets[1:]):
                reasons.append("Resolvers returned conflicting A/AAAA answer sets")
                for name, record_set in address_sets.items():
                    if record_set != first:
                        suspicious.append(name)

        timeouts = [r.name for r in resolvers if r.rcode in ("TIMEOUT", "SERVFAIL", "ERROR")]
        if timeouts:
            reasons.append("Resolver timeout or service failure: " + ", ".join(timeouts))

        ttls = [r.ttl for r in resolvers if r.ttl is not None]
        if ttls and max(ttls) > 0 and max(ttls) / max(min(ttls), 1) >= 5:
            reasons.append("Unusually large TTL discrepancy between resolvers")

        simulated_conflict = simulated and len(suspicious) > 0
        if simulated_conflict:
            reasons.append("Controlled conflicting-answer simulation")

        if not reasons:
            status = "normal"
            risk = 10 if resolvers and any(r.error for r in resolvers) else 0
        elif suspicious or simulated_conflict:
            risk = 82 if len(reasons) >= 2 else 58
            status = "suspicious"
        else:
            risk = 25
            status = "investigate"

        if not self.enabled:
            prevention = "DNS protection disabled"
        elif status == "normal":
            prevention = "Response accepted"
        elif status == "investigate":
            prevention = "Response marked for investigation; not blocked"
        else:
            prevention = "Suspicious response rejected for controlled monitoring"

        if status == "suspicious":
            action = "Do not trust the conflicting answer; re-check with an additional trusted resolver"
        elif status == "investigate":
            action = "Investigate resolver availability and repeat the lookup"
        else:
            action = "No action required"

        return DNSShieldResult(
            id=uuid.uuid4().hex,
            domain=domain.lower().rstrip("."),
            ts=time.time(),
            simulated=simulated,
            resolvers=resolvers,
            risk_score=risk,
            status=status,
            reasons=reasons,
            suspicious_resolvers=sorted(set(suspicious)),
            expected_records=all_records,
            received_records=all_records,
            recommended_action=action,
            prevention_action=prevention,
        )

    def simulate(self, domain: str, kind: str = "conflict") -> DNSShieldResult:
        if kind not in ("normal", "conflict", "transaction", "source", "dnssec"):
            raise ValueError("Unsupported DNS spoofing simulation")
        if kind == "normal":
            result = DNSShieldResult(
                id=uuid.uuid4().hex, domain=domain.lower().rstrip("."), ts=time.time(), simulated=True,
                resolvers=[
                    DNSResolverResult("system", "NOERROR", 12, ["93.184.216.34"], [], 300, "unsigned"),
                    DNSResolverResult("google", "NOERROR", 15, ["93.184.216.34"], [], 300, "unsigned"),
                    DNSResolverResult("cloudflare", "NOERROR", 14, ["93.184.216.34"], [], 300, "unsigned"),
                ],
                risk_score=0, status="normal", reasons=[],
                suspicious_resolvers=[], expected_records=["93.184.216.34"],
                received_records=["93.184.216.34"], recommended_action="No action required",
                prevention_action="Response accepted",
            )
        else:
            result = self._simulate(domain)
            if kind == "transaction":
                result.reasons.append("Controlled mismatched DNS transaction ID")
                result.suspicious_resolvers.append("system")
                result.risk_score = 92
                result.status = "critical"
                result.prevention_action = "Mismatched transaction response rejected"
            elif kind == "source":
                result.reasons.append("Controlled unexpected DNS response source")
                result.suspicious_resolvers.append("system")
                result.risk_score = 88
                result.status = "critical"
                result.prevention_action = "Unexpected-source response rejected"
            elif kind == "dnssec":
                result.reasons.append("Controlled invalid DNSSEC validation state")
                result.suspicious_resolvers.append("google")
                result.risk_score = 90
                result.status = "critical"
                result.prevention_action = "DNSSEC-invalid response rejected"
        self.history.insert(0, result)
        self.history[:] = self.history[:500]
        if self.database is not None:
            self.database.insert_dns_event(result.to_dict())
        return result

    def summary(self) -> dict[str, Any]:
        items = self.history
        if self.database is not None:
            db_items = self.database.query_dns_events(limit=500)
            if db_items:
                items = db_items
        return {
            "enabled": self.enabled,
            "trusted_resolver": self.trusted_resolver,
            "totals": {
                "checks": len(items),
                "normal": sum(str(i.get("status") if isinstance(i, dict) else i.status) == "normal" for i in items),
                "suspicious": sum(str(i.get("status") if isinstance(i, dict) else i.status) in ("suspicious", "critical") for i in items),
                "blocked": sum("rejected" in str(i.get("prevention_action") if isinstance(i, dict) else i.prevention_action).lower() for i in items),
            },
            "history": [i if isinstance(i, dict) else i.to_dict() for i in items[:100]],
        }
