"""Database tables (SQLAlchemy). PostgreSQL in the lab, SQLite for tests and quick runs:
the same code works on both; only the connection URL changes.

On PostgreSQL the IP columns use the native INET type, so the report can ask questions like
    SELECT attack, count(*) FROM alerts WHERE src_ip << '198.51.100.0/24' GROUP BY attack;
"""

from __future__ import annotations

from sqlalchemy import (
    JSON,
    Boolean,
    Column,
    DateTime,
    Float,
    Index,
    Integer,
    MetaData,
    String,
    Table,
    Text,
)
from sqlalchemy.dialects.postgresql import INET, JSONB

metadata = MetaData()

IpType = String(45).with_variant(INET(), "postgresql")
JsonType = JSON().with_variant(JSONB(), "postgresql")

alerts = Table(
    "alerts",
    metadata,
    Column("id", String(32), primary_key=True),
    Column("time", DateTime(timezone=True), nullable=False),
    Column("ts", Float, nullable=False),
    Column("rule_id", String(40), nullable=False),
    Column("attack", String(60), nullable=False),
    Column("layer", String(40)),
    Column("severity", String(10), nullable=False),
    Column("src_ip", IpType),
    Column("src_mac", String(17)),
    Column("dst_ip", IpType),
    Column("evidence", Text),
    Column("block_key", String(64)),
    Column("risk_score", Integer),
    Column("action", String(60)),
    Column("cisco_acl", Text),
    Index("ix_alerts_ts", "ts"),
    Index("ix_alerts_src", "src_ip"),
)

blocks = Table(
    "blocks",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("block_key", String(64), nullable=False),
    Column("reason", Text),
    Column("alert_id", String(32)),
    Column("blocked_at", Float, nullable=False),
    Column("expires_at", Float, nullable=False),
    Column("unblocked_at", Float),
    Column("unblocked_by", String(20)),  # "timer" | "dashboard" | "shutdown" | "reset"
    Index("ix_blocks_key", "block_key"),
)

traffic_1s = Table(
    "traffic_1s",
    metadata,
    Column("ts", Integer, primary_key=True),  # whole second (epoch)
    Column("counts", JsonType, nullable=False),  # {"TCP": 120, "UDP": 4, ...}
    Column("bytes", Integer, nullable=False),
    Column("packets", Integer, nullable=False),
)

rules = Table(
    "rules",
    metadata,
    Column("rule_id", String(40), primary_key=True),
    Column("enabled", Boolean, nullable=False),
    Column("severity", String(10)),
    Column("cooldown_s", Float),
    Column("params", JsonType),
)

dns_events = Table(
    "dns_events",
    metadata,
    Column("id", String(32), primary_key=True),
    Column("ts", Float, nullable=False),
    Column("domain", String(253), nullable=False),
    Column("resolver", String(40)),
    Column("returned_records", JsonType),
    Column("ttl", Integer),
    Column("response_time_ms", Integer),
    Column("risk_score", Integer, nullable=False),
    Column("detection_status", String(20), nullable=False),
    Column("detection_reason", Text),
    Column("prevention_action", String(120)),
    Column("simulated", Boolean, nullable=False),
    Column("details", JsonType),
    Index("ix_dns_events_ts", "ts"),
    Index("ix_dns_events_domain", "domain"),
)
