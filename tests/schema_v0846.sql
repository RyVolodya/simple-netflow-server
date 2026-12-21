
CREATE TABLE IF NOT EXISTS exporters (
  ip INET PRIMARY KEY,
  first_seen TIMESTAMPTZ NOT NULL DEFAULT now(),
  last_seen TIMESTAMPTZ NOT NULL DEFAULT now(),
  hostname TEXT,
  custom_name TEXT,
  sys_descr TEXT,
  snmp_enabled BOOLEAN NOT NULL DEFAULT false,
  snmp_version TEXT NOT NULL DEFAULT '2c',
  snmp_community TEXT,
  snmp_port INTEGER NOT NULL DEFAULT 161,
  snmp_last_poll TIMESTAMPTZ,
  snmp_last_error TEXT
);

CREATE TABLE IF NOT EXISTS interfaces (
  id BIGSERIAL PRIMARY KEY,
  exporter INET NOT NULL REFERENCES exporters(ip) ON DELETE CASCADE,
  if_index INTEGER NOT NULL,
  if_name TEXT,
  if_descr TEXT,
  if_alias TEXT,
  custom_name TEXT,
  if_speed BIGINT,
  admin_status INTEGER,
  oper_status INTEGER,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE(exporter, if_index)
);
CREATE INDEX IF NOT EXISTS idx_interfaces_exporter ON interfaces(exporter);

CREATE TABLE IF NOT EXISTS ip_names (
  ip INET PRIMARY KEY,
  name TEXT NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS dns_cache (
  ip INET PRIMARY KEY,
  hostname TEXT,
  resolved_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS app_settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS port_descriptions (
  id BIGSERIAL PRIMARY KEY,
  proto INTEGER NOT NULL CHECK(proto BETWEEN 0 AND 255),
  port INTEGER NOT NULL CHECK(port BETWEEN 1 AND 65535),
  description TEXT NOT NULL CHECK(length(btrim(description)) BETWEEN 1 AND 100),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE(proto, port)
);
CREATE INDEX IF NOT EXISTS idx_port_descriptions_proto_port ON port_descriptions(proto, port);


CREATE TABLE IF NOT EXISTS flow_agg_total_1m (
  bucket TIMESTAMPTZ PRIMARY KEY,
  bytes BIGINT NOT NULL DEFAULT 0, packets BIGINT NOT NULL DEFAULT 0, flows BIGINT NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS flow_agg_src_1m (
  bucket TIMESTAMPTZ NOT NULL, src_addr INET NOT NULL, bytes BIGINT NOT NULL DEFAULT 0, packets BIGINT NOT NULL DEFAULT 0, flows BIGINT NOT NULL DEFAULT 0,
  PRIMARY KEY(bucket, src_addr)
);
CREATE INDEX IF NOT EXISTS idx_agg_src_bucket ON flow_agg_src_1m(bucket DESC);
CREATE TABLE IF NOT EXISTS flow_agg_dst_1m (
  bucket TIMESTAMPTZ NOT NULL, dst_addr INET NOT NULL, bytes BIGINT NOT NULL DEFAULT 0, packets BIGINT NOT NULL DEFAULT 0, flows BIGINT NOT NULL DEFAULT 0,
  PRIMARY KEY(bucket, dst_addr)
);
CREATE INDEX IF NOT EXISTS idx_agg_dst_bucket ON flow_agg_dst_1m(bucket DESC);
CREATE TABLE IF NOT EXISTS flow_agg_exporter_1m (
  bucket TIMESTAMPTZ NOT NULL, exporter INET NOT NULL, bytes BIGINT NOT NULL DEFAULT 0, packets BIGINT NOT NULL DEFAULT 0, flows BIGINT NOT NULL DEFAULT 0,
  PRIMARY KEY(bucket, exporter)
);
CREATE INDEX IF NOT EXISTS idx_agg_exporter_bucket ON flow_agg_exporter_1m(bucket DESC);
CREATE TABLE IF NOT EXISTS flow_agg_app_1m (
  bucket TIMESTAMPTZ NOT NULL, proto INTEGER NOT NULL, port INTEGER NOT NULL, bytes BIGINT NOT NULL DEFAULT 0, packets BIGINT NOT NULL DEFAULT 0, flows BIGINT NOT NULL DEFAULT 0,
  PRIMARY KEY(bucket, proto, port)
);
CREATE INDEX IF NOT EXISTS idx_agg_app_bucket ON flow_agg_app_1m(bucket DESC);
CREATE TABLE IF NOT EXISTS flow_agg_interface_1m (
  bucket TIMESTAMPTZ NOT NULL, exporter INET NOT NULL, if_index INTEGER NOT NULL, bytes BIGINT NOT NULL DEFAULT 0, packets BIGINT NOT NULL DEFAULT 0, flows BIGINT NOT NULL DEFAULT 0,
  PRIMARY KEY(bucket, exporter, if_index)
);
CREATE INDEX IF NOT EXISTS idx_agg_interface_bucket ON flow_agg_interface_1m(bucket DESC);

CREATE TABLE IF NOT EXISTS flow_conversations_5m (
  id BIGSERIAL PRIMARY KEY,
  bucket_start TIMESTAMPTZ NOT NULL,
  conv_key TEXT NOT NULL,
  first_seen TIMESTAMPTZ NOT NULL,
  last_seen TIMESTAMPTZ NOT NULL,
  received_at TIMESTAMPTZ NOT NULL,
  flow_time TIMESTAMPTZ,
  exporter INET,
  flow_type TEXT,
  src_addr INET,
  dst_addr INET,
  src_port INTEGER,
  dst_port INTEGER,
  proto INTEGER,
  bytes BIGINT NOT NULL DEFAULT 0,
  packets BIGINT NOT NULL DEFAULT 0,
  flow_count BIGINT NOT NULL DEFAULT 0,
  in_if INTEGER,
  out_if INTEGER,
  src_as BIGINT,
  dst_as BIGINT,
  src_country TEXT,
  dst_country TEXT,
  sampling_rate INTEGER,
  tcp_flags INTEGER,
  service_port INTEGER,
  service_side TEXT,
  UNIQUE(bucket_start, conv_key)
);
ALTER TABLE flow_conversations_5m ADD COLUMN IF NOT EXISTS service_port INTEGER;
ALTER TABLE flow_conversations_5m ADD COLUMN IF NOT EXISTS service_side TEXT;
-- v0.7.7: keep indexed columns immutable so conversation UPSERTs can use HOT updates.
ALTER TABLE flow_conversations_5m SET (
  fillfactor = 80,
  autovacuum_vacuum_scale_factor = 0.02,
  autovacuum_analyze_scale_factor = 0.05
);
DROP INDEX IF EXISTS idx_conv5m_last_seen;
DROP INDEX IF EXISTS idx_conv5m_exporter;
DROP INDEX IF EXISTS idx_conv5m_src;
DROP INDEX IF EXISTS idx_conv5m_dst;
DROP INDEX IF EXISTS idx_conv5m_proto;
DROP INDEX IF EXISTS idx_conv5m_inif;
DROP INDEX IF EXISTS idx_conv5m_outif;
DROP INDEX IF EXISTS idx_conv5m_service;
CREATE INDEX IF NOT EXISTS idx_conv5m_src_bucket ON flow_conversations_5m(src_addr, bucket_start DESC);
CREATE INDEX IF NOT EXISTS idx_conv5m_dst_bucket ON flow_conversations_5m(dst_addr, bucket_start DESC);
CREATE INDEX IF NOT EXISTS idx_conv5m_exporter_bucket_if ON flow_conversations_5m(exporter, bucket_start DESC, in_if, out_if);
CREATE INDEX IF NOT EXISTS idx_conv5m_service_bucket ON flow_conversations_5m(proto, service_port, bucket_start DESC);

CREATE TABLE IF NOT EXISTS flow_stats_conversations_5m (
  bucket_start TIMESTAMPTZ NOT NULL,
  resolution_minutes INTEGER NOT NULL DEFAULT 5 CHECK (resolution_minutes IN (5,10,20,30,60)),
  exporter INET NOT NULL,
  src_addr INET NOT NULL,
  dst_addr INET NOT NULL,
  proto INTEGER NOT NULL,
  service_port INTEGER NOT NULL DEFAULT 0,
  service_side TEXT NOT NULL DEFAULT '',
  in_if INTEGER NOT NULL DEFAULT 0,
  out_if INTEGER NOT NULL DEFAULT 0,
  bytes BIGINT NOT NULL DEFAULT 0,
  packets BIGINT NOT NULL DEFAULT 0,
  flows BIGINT NOT NULL DEFAULT 0,
  PRIMARY KEY(bucket_start, resolution_minutes, exporter, src_addr, dst_addr, proto, service_port, service_side, in_if, out_if)
);
CREATE INDEX IF NOT EXISTS idx_stats_conv5m_src_bucket ON flow_stats_conversations_5m(src_addr,bucket_start DESC);
CREATE INDEX IF NOT EXISTS idx_stats_conv5m_dst_bucket ON flow_stats_conversations_5m(dst_addr,bucket_start DESC);
CREATE INDEX IF NOT EXISTS idx_stats_conv5m_exporter_bucket ON flow_stats_conversations_5m(exporter,bucket_start DESC);

CREATE TABLE IF NOT EXISTS users (
  id BIGSERIAL PRIMARY KEY, username TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL, role TEXT NOT NULL CHECK(role IN ('administrator','user')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(), enabled BOOLEAN NOT NULL DEFAULT true,
  must_change_password BOOLEAN NOT NULL DEFAULT false
);
ALTER TABLE users ADD COLUMN IF NOT EXISTS must_change_password BOOLEAN NOT NULL DEFAULT false;
CREATE TABLE IF NOT EXISTS sessions (
  token_hash TEXT PRIMARY KEY, user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(), expires_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions(expires_at);
