import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from netguard.config import load_config  # noqa: E402
from netguard.models import PacketSummary  # noqa: E402


@pytest.fixture
def cfg():
    c = load_config(ROOT / "config.yaml")
    c.db_url = "sqlite://"
    c.interfaces = []
    return c


def pkt(**kw) -> PacketSummary:
    """Build a PacketSummary with sensible defaults; override any field."""
    base = dict(ts=1000.0, length=60, proto="TCP", src_ip="198.51.100.50", dst_ip="172.16.0.66",
                src_mac="02:42:c6:33:64:32", dst_mac="02:42:00:00:00:01", sport=40000, dport=80, tcp_flags="S")
    base.update(kw)
    return PacketSummary(**base)
