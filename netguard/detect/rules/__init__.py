"""Rule registry. To add an attack: write rules/<name>.py with a Rule subclass, add it here,
add its settings under `rules:` in config.yaml, and add a test in tests/unit/test_rules.py."""

from .arp_spoof import ArpSpoofRule
from .base import Rule
from .bruteforce import FtpBruteForceRule, SshBruteForceRule
from .dns_tunnel import DnsTunnelRule
from .icmp import IcmpFloodRule, PingSweepRule
from .portscan import PortScanRule
from .synflood import SynFloodRule
from .web_attack import WebAttackRule

ALL_RULES: list[type[Rule]] = [
    PortScanRule,
    SynFloodRule,
    IcmpFloodRule,
    PingSweepRule,
    ArpSpoofRule,
    FtpBruteForceRule,
    SshBruteForceRule,
    WebAttackRule,
    DnsTunnelRule,
]

RULES_BY_ID: dict[str, type[Rule]] = {r.rule_id: r for r in ALL_RULES}

__all__ = ["ALL_RULES", "RULES_BY_ID", "Rule"]
