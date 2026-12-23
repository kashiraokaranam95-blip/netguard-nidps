-- NetGuard attack lab tables (Neon PostgreSQL). Everything lives in its own schema, "lab",
-- so it never mixes with the sensor tables in "public".

CREATE SCHEMA IF NOT EXISTS lab;

-- One row per launch: what was sent and what NetGuard decided.
CREATE TABLE IF NOT EXISTS lab.runs (
  id        text PRIMARY KEY,
  ts        double precision NOT NULL,
  kind      text NOT NULL,
  src_ip    text NOT NULL,
  dst_ip    text NOT NULL,
  dst_port  integer,
  options   jsonb,
  packets   integer NOT NULL,
  analysed  integer NOT NULL,
  dropped   integer NOT NULL,
  alerts    integer NOT NULL,
  outcome   text NOT NULL,
  verdict   text NOT NULL,
  steps     jsonb,
  took_ms   integer,
  detect_s  double precision,          -- seconds until the first alert
  block_s   double precision,          -- seconds until the block
  span_s    double precision,          -- seconds from first to last packet
  under_limit boolean NOT NULL DEFAULT false,  -- the launch asked for less than the rule's limit
  protocols jsonb,                     -- packets per protocol
  timeline  jsonb,                     -- 60 slices of the run, for the replay animation
  sample    jsonb                      -- first packets as text
);
CREATE INDEX IF NOT EXISTS runs_ts ON lab.runs (ts DESC);

-- One row per alert (the proposal's Appendix B fields, plus port and protocol).
CREATE TABLE IF NOT EXISTS lab.alerts (
  id         text PRIMARY KEY,
  run_id     text,
  ts         double precision NOT NULL,
  rule_id    text NOT NULL,
  attack     text NOT NULL,
  layer      text,
  severity   text NOT NULL,
  src_ip     text,
  src_mac    text,
  dst_ip     text,
  dst_port   integer,
  proto      text,
  evidence   text,
  block_key  text,
  risk_score integer,
  action     text,
  cisco_acl  text
);
CREATE INDEX IF NOT EXISTS alerts_ts ON lab.alerts (ts DESC);

-- One row per block. unblocked_at IS NULL means the block is in force.
CREATE TABLE IF NOT EXISTS lab.blocks (
  id           serial PRIMARY KEY,
  block_key    text NOT NULL,
  reason       text,
  alert_id     text,
  blocked_at   double precision NOT NULL,
  expires_at   double precision NOT NULL,
  unblocked_at double precision,
  unblocked_by text,
  rule_text    text,
  cisco_acl    text
);
CREATE INDEX IF NOT EXISTS blocks_open ON lab.blocks (block_key) WHERE unblocked_at IS NULL;

-- Risk score per attacker. The value decays with time, so it is stored with its timestamp.
CREATE TABLE IF NOT EXISTS lab.scores (
  key         text PRIMARY KEY,
  value       double precision NOT NULL,
  updated     double precision NOT NULL,
  last_attack text,
  alerts      integer NOT NULL DEFAULT 0
);

-- Packets per second by protocol, for the traffic chart.
CREATE TABLE IF NOT EXISTS lab.traffic (
  ts      bigint NOT NULL,
  proto   text NOT NULL,
  packets integer NOT NULL,
  bytes   bigint NOT NULL,
  PRIMARY KEY (ts, proto)
);

-- Packets per target port, added up over all launches (the "which service is attacked" view).
CREATE TABLE IF NOT EXISTS lab.port_stats (
  dst_ip    text NOT NULL,
  port      integer NOT NULL,
  proto     text NOT NULL,
  packets   bigint NOT NULL DEFAULT 0,
  dropped   bigint NOT NULL DEFAULT 0,
  launches  integer NOT NULL DEFAULT 0,
  last_seen double precision NOT NULL,
  PRIMARY KEY (dst_ip, port, proto)
);

-- The Vercel function logs in as netguard_api, which can read the sensor tables in "public"
-- but may only write inside "lab".
GRANT USAGE ON SCHEMA lab TO netguard_api;
GRANT SELECT, INSERT, UPDATE, DELETE, TRUNCATE ON ALL TABLES IN SCHEMA lab TO netguard_api;
GRANT USAGE, SELECT, UPDATE ON ALL SEQUENCES IN SCHEMA lab TO netguard_api;
