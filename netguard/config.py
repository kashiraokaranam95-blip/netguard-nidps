"""Loads config.yaml into typed objects. Every value has a default, so an empty file works."""

from __future__ import annotations

import ipaddress
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from .models import Severity

DEFAULT_CONFIG_PATH = Path(__file__).resolve().parent.parent / "config.yaml"


@dataclass
class InterfaceConfig:
    name: str
    subnet: str | None = None

    def __post_init__(self) -> None:
        # Parse once and fail loudly: a typo like "198.51.100.0/33" used to make contains()
        # return False for every packet, silently blinding that interface.
        try:
            self._net = ipaddress.ip_network(self.subnet, strict=False) if self.subnet else None
        except ValueError as exc:
            raise ValueError(f"capture interface {self.name!r}: bad subnet {self.subnet!r}: {exc}") from None

    def contains(self, ip: str | None) -> bool:
        if self._net is None or ip is None:
            return True
        try:
            return ipaddress.ip_address(ip) in self._net
        except ValueError:
            return False

    def owns(self, ip: str | None) -> bool:
        """True only when this interface has a subnet and ip is inside it."""
        return self._net is not None and ip is not None and self.contains(ip)


@dataclass
class RuleConfig:
    enabled: bool = True
    severity: Severity = Severity.MEDIUM
    cooldown_s: float = 1.0
    params: dict[str, Any] = field(default_factory=dict)

    def get(self, name: str, default: Any = None) -> Any:
        return self.params.get(name, default)


@dataclass
class Config:
    interfaces: list[InterfaceConfig] = field(default_factory=list)
    bpf: str = "ip or arp"
    queue_size: int = 200_000
    payload_bytes: int = 1024
    db_url: str = "sqlite:///netguard.db"
    api_host: str = "127.0.0.1"
    api_port: int = 8000
    alert_threshold: int = 35
    block_threshold: int = 70
    decay_per_minute: float = 5.0
    block_ttl_seconds: int = 600
    firewall_mode: str = "auto"
    firewall_chain: str = "NETGUARD"
    firewall_parent_chains: list[str] = field(default_factory=lambda: ["DOCKER-USER"])
    whitelist: list[str] = field(default_factory=list)
    acl_name: str = "NETGUARD-BLOCK"
    acl_router: str = "R2"
    acl_interface: str = "GigabitEthernet0/1"
    acl_internal: list[str] = field(default_factory=lambda: ["172.16.0.0/24"])
    rules: dict[str, RuleConfig] = field(default_factory=dict)
    _wl_snapshot: tuple[str, ...] = field(default=(), init=False, repr=False, compare=False)
    _wl_nets: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = field(
        default=(), init=False, repr=False, compare=False,
    )

    def rule(self, rule_id: str) -> RuleConfig:
        return self.rules.get(rule_id, RuleConfig())

    def _compiled_whitelist(self) -> tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]:
        snap = tuple(self.whitelist)
        if snap != self._wl_snapshot:
            nets = []
            for entry in snap:
                try:
                    nets.append(ipaddress.ip_network(entry, strict=False))
                except ValueError:
                    continue
            self._wl_nets = tuple(nets)
            self._wl_snapshot = snap
        return self._wl_nets

    def is_whitelisted(self, ip: str | None) -> bool:
        if not ip:
            return False
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(addr in net for net in self._compiled_whitelist())


_RULE_KEYS = {"enabled", "severity", "cooldown_s"}


def _rule_from_dict(d: dict[str, Any]) -> RuleConfig:
    return RuleConfig(
        enabled=bool(d.get("enabled", True)),
        severity=Severity(str(d.get("severity", "MEDIUM")).upper()),
        cooldown_s=float(d.get("cooldown_s", 1.0)),
        params={k: v for k, v in d.items() if k not in _RULE_KEYS},
    )


def config_from_dict(raw: dict[str, Any]) -> Config:
    cap = raw.get("capture") or {}
    db = raw.get("database") or {}
    api = raw.get("api") or {}
    resp = raw.get("response") or {}
    fw = resp.get("firewall") or {}
    acl = raw.get("acl") or {}
    cfg = Config(
        interfaces=[InterfaceConfig(i["name"], i.get("subnet")) for i in cap.get("interfaces") or []],
        bpf=cap.get("bpf", "ip or arp"),
        queue_size=int(cap.get("queue_size", 200_000)),
        payload_bytes=int(cap.get("payload_bytes", 1024)),
        db_url=db.get("url", "sqlite:///netguard.db"),
        api_host=api.get("host", "127.0.0.1"),
        api_port=int(api.get("port", 8000)),
        alert_threshold=int(resp.get("alert_threshold", 35)),
        block_threshold=int(resp.get("block_threshold", 70)),
        decay_per_minute=float(resp.get("decay_per_minute", 5)),
        block_ttl_seconds=int(resp.get("block_ttl_seconds", 600)),
        firewall_mode=fw.get("mode", "auto"),
        firewall_chain=fw.get("chain", "NETGUARD"),
        firewall_parent_chains=list(fw.get("parent_chains", ["DOCKER-USER"])),
        whitelist=[str(w) for w in resp.get("whitelist") or []],
        acl_name=acl.get("name", "NETGUARD-BLOCK"),
        acl_router=acl.get("router", "R2"),
        acl_interface=acl.get("interface", "GigabitEthernet0/1"),
        acl_internal=[str(n) for n in acl.get("internal_networks", ["172.16.0.0/24"])],
        rules={rid: _rule_from_dict(r or {}) for rid, r in (raw.get("rules") or {}).items()},
    )
    return cfg


def load_config(path: str | os.PathLike | None = None) -> Config:
    path = Path(path) if path else DEFAULT_CONFIG_PATH
    raw: dict[str, Any] = {}
    if path.exists():
        raw = yaml.safe_load(path.read_text()) or {}
    cfg = config_from_dict(raw)
    if os.environ.get("NETGUARD_DB_URL"):
        cfg.db_url = os.environ["NETGUARD_DB_URL"]
    return cfg
