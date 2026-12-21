import asyncio
import logging
import json
import os
import re
import subprocess
import ipaddress
import hashlib
import secrets
import signal
import time
import socket
import threading
import urllib.request
import math
from collections import defaultdict
from contextlib import asynccontextmanager
from datetime import datetime, timezone, timedelta
from typing import Optional

import psycopg
from app.dns_config import configuration as dns_configuration
from app.nat import prefer_internal_endpoints, nat_metadata, firewall_metadata
from app.nat_schema import NAT_COLUMNS, EVENT_COLUMNS, schema as nat_schema
from app.firewall_series import chart_window, chart_step, fill_series, utc
from fastapi import FastAPI, HTTPException, Query, Request, Response
from fastapi.responses import StreamingResponse, JSONResponse
from pydantic import BaseModel, Field
from psycopg.rows import dict_row
from psycopg import sql

DB = os.getenv("DATABASE_URL", "postgresql://netflow:netflow@postgres:5432/netflow")
FLOW_FILE = os.getenv("FLOW_FILE", "/data/flows.jsonl")
SPOOL_ROTATE_BYTES = max(16 * 1024 * 1024, int(os.getenv("SPOOL_ROTATE_BYTES", str(128 * 1024 * 1024))))
SPOOL_HARD_LIMIT_MB = max(64, int(os.getenv("SPOOL_HARD_LIMIT_MB", "512")))
SPOOL_RESUME_MB = max(32, min(SPOOL_HARD_LIMIT_MB - 1, int(os.getenv("SPOOL_RESUME_MB", "384"))))
COLLECTOR_PID = int(os.getenv("COLLECTOR_PID", "1"))
DEFAULT_RETENTION_DAYS = int(os.getenv("RETENTION_DAYS", "30"))
DEFAULT_RAW_RETENTION_HOURS = int(os.getenv("RAW_RETENTION_HOURS", "24"))
DEFAULT_STATS_RETENTION_DAYS = int(os.getenv("STATS_RETENTION_DAYS", "30"))
VERSION = "0.9.2"
DEFAULT_ADMIN_USER = os.getenv("ADMIN_USERNAME", "admin")
DEFAULT_ADMIN_PASSWORD = os.getenv("ADMIN_PASSWORD", "netflow")
SESSION_HOURS = int(os.getenv("SESSION_HOURS", "24"))
IDLE_SECONDS = 300
ACTIVE_CACHE_FLUSH_SECONDS = max(1.0, float(os.getenv("ACTIVE_CACHE_FLUSH_SECONDS", "10")))
ACTIVE_CACHE_MAX_RECORDS = max(500, int(os.getenv("ACTIVE_CACHE_MAX_RECORDS", "10000")))
DASHBOARD_SUMMARY_CACHE_SECONDS = max(5.0, float(os.getenv("DASHBOARD_SUMMARY_CACHE_SECONDS", "30")))


LIVE_SUBSCRIBERS: set[asyncio.Queue] = set()
SUMMARY_CACHE = {'ts': 0.0, 'hours': None, 'data': None}
SUMMARY_CACHE_LOCK = threading.Lock()
EXPORTER_DELETE_JOBS = {}
EXPORTER_DELETE_TASKS = {}

def _job_snapshot(job_id):
    job = EXPORTER_DELETE_JOBS.get(job_id)
    return dict(job) if job else None

def _job_update(job_id, **fields):
    job = EXPORTER_DELETE_JOBS.get(job_id)
    if not job:
        return
    job.update(fields)
    job['updated_at'] = datetime.now(timezone.utc).isoformat()

def _job_fail(job_id, exc):
    detail = getattr(exc, 'detail', None) or str(exc) or exc.__class__.__name__
    _job_update(job_id, status='failed', stage='Failed', error=str(detail), progress=100)


def publish_live_event(payload: dict):
    """Broadcast a lightweight event to all connected SSE clients.

    Queues are intentionally small: the browser refreshes aggregate data from
    PostgreSQL and does not need one UI refresh per flow during bursts.
    """
    dead = []
    for q in list(LIVE_SUBSCRIBERS):
        try:
            if q.full():
                try:
                    q.get_nowait()
                except asyncio.QueueEmpty:
                    pass
            q.put_nowait(payload)
        except Exception:
            dead.append(q)
    for q in dead:
        LIVE_SUBSCRIBERS.discard(q)

SCHEMA = r"""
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
"""


FLOW_COLUMNS_SQL = """
  id BIGINT NOT NULL DEFAULT nextval('flows_id_seq'),
  received_at TIMESTAMPTZ NOT NULL DEFAULT now(),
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
  in_if INTEGER,
  out_if INTEGER,
  src_as BIGINT,
  dst_as BIGINT,
  src_country TEXT,
  dst_country TEXT,
  sampling_rate INTEGER,
  tcp_flags INTEGER
"""

OPTIMIZED_FLOW_INDEXES = [
    ("idx_flows_received_at", "received_at DESC"),
    ("idx_flows_exporter", "exporter"),
    ("idx_flows_src", "src_addr"),
    ("idx_flows_dst", "dst_addr"),
    ("idx_flows_proto", "proto"),
    ("idx_flows_exporter_inif", "exporter, in_if"),
    ("idx_flows_exporter_outif", "exporter, out_if"),
]


def _is_partitioned_flows(cur):
    cur.execute("""SELECT EXISTS(
        SELECT 1 FROM pg_partitioned_table pt
        JOIN pg_class c ON c.oid=pt.partrelid
        JOIN pg_namespace n ON n.oid=c.relnamespace
        WHERE n.nspname='public' AND c.relname='flows') AS yes""")
    return bool(cur.fetchone()['yes'])


def _partition_name(day):
    return 'flows_' + day.strftime('%Y%m%d')


def ensure_daily_partition(cur, day):
    from datetime import timedelta
    start = datetime(day.year, day.month, day.day, tzinfo=timezone.utc)
    end = start + timedelta(days=1)
    name = _partition_name(start)
    cur.execute(f"CREATE TABLE IF NOT EXISTS {name} PARTITION OF flows FOR VALUES FROM ('{start.isoformat()}') TO ('{end.isoformat()}')")
    return name


def ensure_future_flow_partitions(days_ahead=2):
    from datetime import timedelta
    with conn() as c, c.cursor() as cur:
        today=datetime.now(timezone.utc).replace(hour=0,minute=0,second=0,microsecond=0)
        for i in range(days_ahead+1):
            ensure_daily_partition(cur, today + timedelta(days=i))


def ensure_partitioned_flows():
    """Create v0.5.2 partitioned raw-flow storage or migrate the legacy table once."""
    from datetime import timedelta
    with psycopg.connect(DB, row_factory=dict_row) as c, c.cursor() as cur:
        cur.execute("CREATE SEQUENCE IF NOT EXISTS flows_id_seq")
        cur.execute("SELECT to_regclass('public.flows') AS reg")
        exists = cur.fetchone()['reg'] is not None
        if exists and _is_partitioned_flows(cur):
            today=datetime.now(timezone.utc).replace(hour=0,minute=0,second=0,microsecond=0)
            for i in range(3): ensure_daily_partition(cur, today+timedelta(days=i))
            for name,cols in OPTIMIZED_FLOW_INDEXES:
                cur.execute(f"CREATE INDEX IF NOT EXISTS {name} ON flows ({cols})")
            c.commit(); return

        if not exists:
            cur.execute(f"CREATE TABLE flows ({FLOW_COLUMNS_SQL}) PARTITION BY RANGE (received_at)")
            today=datetime.now(timezone.utc).replace(hour=0,minute=0,second=0,microsecond=0)
            for i in range(3): ensure_daily_partition(cur, today+timedelta(days=i))
            cur.execute("ALTER SEQUENCE flows_id_seq OWNED BY flows.id")
            for name,cols in OPTIMIZED_FLOW_INDEXES:
                cur.execute(f"CREATE INDEX {name} ON flows ({cols})")
            c.commit(); return

        print('[v0.8.2] Migrating raw flows to daily partitions. This is a one-time operation...', flush=True)
        cur.execute("SELECT count(*)::bigint n,min(received_at) mn,max(received_at) mx FROM flows")
        meta=cur.fetchone(); old_count=int(meta['n'])
        cur.execute("ALTER TABLE flows RENAME TO flows_legacy_052")
        cur.execute("ALTER SEQUENCE flows_id_seq OWNED BY NONE")
        cur.execute(f"CREATE TABLE flows ({FLOW_COLUMNS_SQL}) PARTITION BY RANGE (received_at)")
        if meta['mn'] is not None:
            d=meta['mn'].astimezone(timezone.utc).replace(hour=0,minute=0,second=0,microsecond=0)
            last=meta['mx'].astimezone(timezone.utc).replace(hour=0,minute=0,second=0,microsecond=0)
            while d <= last + timedelta(days=2):
                ensure_daily_partition(cur,d); d += timedelta(days=1)
        else:
            today=datetime.now(timezone.utc).replace(hour=0,minute=0,second=0,microsecond=0)
            for i in range(3): ensure_daily_partition(cur,today+timedelta(days=i))
        cols='id,received_at,flow_time,exporter,flow_type,src_addr,dst_addr,src_port,dst_port,proto,bytes,packets,in_if,out_if,src_as,dst_as,src_country,dst_country,sampling_rate,tcp_flags'
        cur.execute(f"INSERT INTO flows({cols}) SELECT {cols} FROM flows_legacy_052 ORDER BY received_at")
        cur.execute("SELECT count(*)::bigint n FROM flows"); new_count=int(cur.fetchone()['n'])
        if new_count != old_count:
            raise RuntimeError(f'flows migration count mismatch: old={old_count}, new={new_count}')
        cur.execute("SELECT setval('flows_id_seq', GREATEST((SELECT coalesce(max(id),0) FROM flows),1), true)")
        cur.execute("DROP TABLE flows_legacy_052")
        cur.execute("ALTER SEQUENCE flows_id_seq OWNED BY flows.id")
        for name,cols in OPTIMIZED_FLOW_INDEXES:
            cur.execute(f"CREATE INDEX {name} ON flows ({cols})")
        c.commit()
        print(f'[v0.8.2] Partition migration complete: {new_count} flows preserved.', flush=True)


def drop_expired_flow_partitions(cur, raw_hours):
    from datetime import timedelta
    cutoff=datetime.now(timezone.utc)-timedelta(hours=max(1,int(raw_hours)))
    cur.execute("""SELECT c.relname FROM pg_inherits i JOIN pg_class c ON c.oid=i.inhrelid
                   JOIN pg_class p ON p.oid=i.inhparent
                   WHERE p.relname='flows' ORDER BY c.relname""")
    for row in cur.fetchall():
        name=row['relname']
        m=re.fullmatch(r'flows_(\d{8})',name)
        if not m: continue
        day=datetime.strptime(m.group(1),'%Y%m%d').replace(tzinfo=timezone.utc)
        if day + timedelta(days=1) <= cutoff:
            cur.execute(f'DROP TABLE IF EXISTS {name}')
    cur.execute("DELETE FROM flows WHERE received_at < %s", (cutoff,))


def storage_breakdown():
    agg_tables=['flow_agg_total_1m','flow_agg_src_1m','flow_agg_dst_1m','flow_agg_exporter_1m','flow_agg_app_1m','flow_agg_interface_1m','flow_stats_conversations_5m','flow_stats_nat_5m','flow_agg_nat_delta_1m']
    with conn() as c,c.cursor() as cur:
        cur.execute("""SELECT pg_relation_size('flow_conversations_5m')::bigint raw_data,
                              pg_indexes_size('flow_conversations_5m')::bigint raw_indexes,
                              pg_total_relation_size('flow_conversations_5m')::bigint raw_total""")
        r=cur.fetchone()
        cur.execute('SELECT coalesce(sum(pg_total_relation_size(to_regclass(x))),0)::bigint bytes FROM unnest(%s::text[]) x',(agg_tables,))
        aggs=int(cur.fetchone()['bytes'] or 0)
        cur.execute('SELECT pg_database_size(current_database())::bigint bytes'); total=int(cur.fetchone()['bytes'])
        cur.execute('SELECT count(*)::bigint rows,coalesce(sum(flow_count),0)::bigint flows FROM flow_conversations_5m'); meta=cur.fetchone()
        cur.execute("SELECT pg_total_relation_size('firewall_events')::bigint bytes"); firewall_bytes=cur.fetchone()['bytes']
        return {'firewall_bytes':firewall_bytes,'raw_data_bytes':int(r['raw_data'] or 0),'raw_index_bytes':int(r['raw_indexes'] or 0),
                'raw_total_bytes':int(r['raw_total'] or 0),'aggregates_bytes':aggs,'database_bytes':total,
                'conversation_rows':int(meta['rows'] or 0),'aggregated_flows':int(meta['flows'] or 0)}


COMMON_APPS = {
    (6, 20): "FTP Data", (6, 21): "FTP", (6, 22): "SSH", (6, 23): "Telnet",
    (6, 25): "SMTP", (17, 53): "DNS", (6, 53): "DNS", (17, 67): "DHCP",
    (17, 68): "DHCP", (6, 80): "HTTP", (17, 123): "NTP", (6, 110): "POP3",
    (6, 143): "IMAP", (17, 161): "SNMP", (17, 162): "SNMP Trap", (6, 443): "HTTPS",
    (17, 500): "IKE", (6, 445): "SMB", (17, 514): "Syslog", (6, 993): "IMAPS",
    (6, 995): "POP3S", (17, 1194): "OpenVPN", (6, 1433): "MSSQL", (6, 3306): "MySQL",
    (6, 3389): "RDP", (6, 5432): "PostgreSQL", (6, 6379): "Redis", (6, 8000): "HTTP-alt",
    (6, 8080): "HTTP-alt", (6, 8443): "HTTPS-alt", (6, 10050): "Zabbix Agent", (6, 10051): "Zabbix Server",
    (17, 1812): "RADIUS", (17, 1813): "RADIUS Accounting", (17, 2055): "NetFlow", (17, 4739): "IPFIX",
    (6, 5060): "SIP", (17, 5060): "SIP", (6, 33060): "MySQL X", (17, 51820): "WireGuard"
}


def conn():
    return psycopg.connect(DB, row_factory=dict_row, autocommit=True)


def ip_from(v):
    if v in (None, "", "AAAAAA=="):
        return None
    text = str(v).strip()
    try:
        # GoFlow/PostgreSQL may represent host addresses as IPv4/32 or IPv6/128.
        # Store and expose only the host address so SNMP receives a valid target.
        return str(ipaddress.ip_interface(text).ip) if "/" in text else str(ipaddress.ip_address(text))
    except ValueError:
        return text.split("/", 1)[0]


def normalize_host(v):
    if v is None:
        return None
    text = str(v).strip()
    try:
        return str(ipaddress.ip_interface(text).ip) if "/" in text else str(ipaddress.ip_address(text))
    except ValueError:
        return text.split("/", 1)[0]


def as_int(v):
    try:
        return int(v)
    except Exception:
        return None


def ns_to_dt(v):
    try:
        n = int(v or 0)
        if n <= 0:
            return None
        return datetime.fromtimestamp(n / 1_000_000_000, tz=timezone.utc)
    except Exception:
        return None


PROTOCOL_NUMBERS = {
    "ICMP": 1,
    "IGMP": 2,
    "IPIP": 4,
    "TCP": 6,
    "EGP": 8,
    "IGP": 9,
    "UDP": 17,
    "IPv6": 41,
    "IPV6": 41,
    "IPv6-Route": 43,
    "IPV6-ROUTE": 43,
    "IPv6-Frag": 44,
    "IPV6-FRAG": 44,
    "GRE": 47,
    "ESP": 50,
    "AH": 51,
    "ICMPv6": 58,
    "ICMPV6": 58,
    "IPv6-ICMP": 58,
    "IPV6-ICMP": 58,
    "OSPF": 89,
    "SCTP": 132,
}


def parse_protocol(value):
    """Normalize GoFlow2 JSON protocol values to the IANA IP protocol number.

    GoFlow2 JSON normally serializes the protobuf enum as a protocol name
    (for example "TCP"), while older/other producers may emit 6.
    """
    if value is None:
        return None
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, (int, float)):
        return int(value)
    text = str(value).strip()
    if not text:
        return None
    try:
        return int(text, 10)
    except ValueError:
        pass
    # Accept canonical GoFlow2 names as well as common spelling variants.
    if text in PROTOCOL_NUMBERS:
        return PROTOCOL_NUMBERS[text]
    upper = text.upper().replace("_", "-")
    aliases = {k.upper().replace("_", "-"): v for k, v in PROTOCOL_NUMBERS.items()}
    return aliases.get(upper)


def protocol_name(proto):
    proto = parse_protocol(proto)
    return {1: "ICMP", 2: "IGMP", 4: "IPIP", 6: "TCP", 17: "UDP", 41: "IPv6", 47: "GRE", 50: "ESP", 51: "AH", 58: "ICMPv6", 89: "OSPF", 132: "SCTP"}.get(proto, f"IP/{proto}" if proto is not None else "Unknown")


def app_name(proto, port):
    proto = parse_protocol(proto)
    port = as_int(port)
    if not port:
        return f"Other · {protocol_name(proto)}"
    p = protocol_name(proto)
    name = COMMON_APPS.get((proto, port))
    if name:
        return f"{name} · {p}/{port}"
    return f"{p}/{port}"


def ensure_exporter(cur, exporter):
    if not exporter:
        return
    cur.execute(
        """INSERT INTO exporters(ip, first_seen, last_seen) VALUES (%s, now(), now())
           ON CONFLICT (ip) DO UPDATE SET last_seen=excluded.last_seen""",
        (exporter,),
    )


def normalize_flow(d):
    now = datetime.now(timezone.utc)
    return {
        "received_at": now,
        "flow_time": ns_to_dt(d.get("time_flow_start_ns") or d.get("time_received_ns")),
        "exporter": ip_from(d.get("sampler_address")),
        "flow_type": str(d.get("type", "")),
        "src_addr": ip_from(d.get("src_addr")),
        "dst_addr": ip_from(d.get("dst_addr")),
        "src_port": as_int(d.get("src_port")),
        "dst_port": as_int(d.get("dst_port")),
        "proto": parse_protocol(d.get("proto")),
        "bytes": as_int(d.get("bytes")) or 0,
        "packets": as_int(d.get("packets")) or 0,
        "in_if": as_int(d.get("in_if")),
        "out_if": as_int(d.get("out_if")),
        "src_as": as_int(d.get("src_as")),
        "dst_as": as_int(d.get("dst_as")),
        "src_country": d.get("src_country"),
        "dst_country": d.get("dst_country"),
        "sampling_rate": as_int(d.get("sampling_rate")),
        "tcp_flags": as_int(d.get("tcp_flags")),
        # GoFlow2 maps both original and translated fields; selection is reversible.
        "post_nat_src_v4": d.get("post_nat_src_v4"),
        "post_nat_dst_v4": d.get("post_nat_dst_v4"),
        "post_nat_src_v6": d.get("post_nat_src_v6"),
        "post_nat_dst_v6": d.get("post_nat_dst_v6"),
        "post_napt_src_port": d.get("post_napt_src_port"),
        "post_napt_dst_port": d.get("post_napt_dst_port"),
        **{k:d.get(k) for k in ("legacy_nat_src","legacy_nat_dst","legacy_napt_src_port","legacy_napt_dst_port","legacy_firewall_event","firewall_event","forwarding_status","nat_event")},
    }


def _bucket_minute(dt):
    return dt.replace(second=0, microsecond=0)


def _bucket_5m(dt):
    minute=(dt.minute//5)*5
    return dt.replace(minute=minute, second=0, microsecond=0)


def _service_endpoint(r):
    """Return (service_port, service_side, key_ports).

    The service may be either the source or destination endpoint.  We first
    prefer ports explicitly known by the application map, then well-known
    ports, then a conservative registered-vs-ephemeral heuristic.  If both
    ports are high/ambiguous, both remain in the key to avoid false merging.
    """
    sp=as_int(r.get('src_port')) or 0
    dp=as_int(r.get('dst_port')) or 0
    proto=parse_protocol(r.get('proto'))
    if not sp and not dp:
        return None, None, (None, None)
    if sp and not dp:
        return sp, 'source', (sp, None)
    if dp and not sp:
        return dp, 'destination', (None, dp)

    src_known=(proto,sp) in COMMON_APPS
    dst_known=(proto,dp) in COMMON_APPS
    if src_known and not dst_known:
        return sp, 'source', (sp, None)
    if dst_known and not src_known:
        return dp, 'destination', (None, dp)

    # IANA well-known ports are a strong signal when only one side is in range.
    if sp <= 1023 < dp:
        return sp, 'source', (sp, None)
    if dp <= 1023 < sp:
        return dp, 'destination', (None, dp)

    # Linux/BSD/Windows client ephemeral ranges commonly start around 32768 or
    # above.  If exactly one side is below that boundary, use it as service.
    if sp < 32768 <= dp:
        return sp, 'source', (sp, None)
    if dp < 32768 <= sp:
        return dp, 'destination', (None, dp)

    # Ambiguous custom/high-port traffic: keep exact ports in the key.
    return None, None, (sp, dp)


def _conversation_key(r):
    service_port, service_side, key_ports = _service_endpoint(r)
    # Direction remains explicit.  Ephemeral client ports are excluded when a
    # service endpoint can be identified, but exporter and interface path stay
    # in the key so WAN->LAN and LAN->WAN traffic never collapse together.
    parts=(r.get('exporter'),r.get('src_addr'),r.get('dst_addr'),r.get('proto'),
           service_port,service_side,key_ports[0],key_ports[1],r.get('in_if'),r.get('out_if'))
    return hashlib.sha1('|'.join('' if v is None else str(v) for v in parts).encode()).hexdigest(), service_port, service_side


def insert_flow_batch(rows, offset_key=None, end_offset=None):
    """Aggregate incoming NetFlow records into 5-minute conversations.

    Individual raw records are NOT inserted into PostgreSQL. Records are first
    collapsed in an in-memory micro-batch cache, then service-oriented rows and
    the durable spool offset are committed in one PostgreSQL transaction.
    """
    if not rows:
        return 0
    total = defaultdict(lambda: [0,0,0])
    src = defaultdict(lambda: [0,0,0])
    dst = defaultdict(lambda: [0,0,0])
    exp = defaultdict(lambda: [0,0,0])
    appagg = defaultdict(lambda: [0,0,0])
    iface = defaultdict(lambda: [0,0,0])
    conversations={}
    historical_conversations=defaultdict(lambda:[0,0,0])
    exporters_seen=set()

    resolution = int(get_setting("stats_resolution_minutes", 5))
    nat_history=defaultdict(lambda:[0,0,0])
    nat_delta=defaultdict(lambda:[0,0,0])
    events=[]
    for r in rows:
        meta=nat_metadata(r)
        effective=prefer_internal_endpoints(r)
        nat_cols={k:None for k in NAT_COLUMNS}
        if meta:
            nat_cols.update(meta)
            nat_cols.update({f'nat_{k}':effective.get(k) for k in ('src_addr','dst_addr','src_port','dst_port')})
            nat_cols['nat_service_port'],nat_cols['nat_service_side'],_=_service_endpoint(effective)
        event=firewall_metadata(r)
        if r.get('exporter'): exporters_seen.add(r['exporter'])
        if event:
            events.append({**r,**nat_cols,**event,'nat_event':as_int(r.get('nat_event'))})
        # Event-only records are not fictitious traffic.
        if (event or as_int(r.get('nat_event'))) and not (r['bytes'] or r['packets']):
            continue
        b1=_bucket_minute(r['received_at']); vals=(r['bytes'],r['packets'],1)
        a=total[b1]; a[0]+=vals[0]; a[1]+=vals[1]; a[2]+=1
        if r['src_addr']:
            a=src[(b1,r['src_addr'])]; a[0]+=vals[0]; a[1]+=vals[1]; a[2]+=1
        if r['dst_addr']:
            a=dst[(b1,r['dst_addr'])]; a[0]+=vals[0]; a[1]+=vals[1]; a[2]+=1
        if r['exporter']:
            exporters_seen.add(r['exporter']); a=exp[(b1,r['exporter'])]; a[0]+=vals[0]; a[1]+=vals[1]; a[2]+=1
            for idx in {r.get('in_if'),r.get('out_if')} - {None}:
                a=iface[(b1,r['exporter'],idx)]; a[0]+=vals[0]; a[1]+=vals[1]; a[2]+=1
        proto=r.get('proto')
        service_port, service_side, _ = _service_endpoint(r)
        port=service_port
        if proto is not None and port is not None:
            a=appagg[(b1,proto,int(port))]; a[0]+=vals[0]; a[1]+=vals[1]; a[2]+=1

        if meta:
            def delta(kind, old, new):
                if old==new: return
                for label,sign in ((old,-1),(new,1)):
                    if label is not None:
                        a=nat_delta[(b1,r.get('exporter') or '',kind,str(label))]
                        for i,v in enumerate(vals): a[i]+=v*sign
            for side in ('src','dst'):
                delta(side,r[side+'_addr'],effective[side+'_addr'])
            new_port=nat_cols['nat_service_port']
            if proto is not None:
                delta('app',f'{proto}:{port}' if port is not None else None,f'{proto}:{new_port}' if new_port is not None else None)
        b5=_bucket_5m(r['received_at']); conv_key, service_port, service_side = _conversation_key(r); key=(b5,conv_key)
        if meta:
            conv_key=hashlib.sha1(repr((conv_key,r.get('src_port'),r.get('dst_port'),tuple(nat_cols.items()))).encode()).hexdigest()
            key=(b5,conv_key)
        if r.get('exporter') and r.get('src_addr') and r.get('dst_addr') and r.get('proto') is not None:
            hb=r['received_at'].replace(minute=(r['received_at'].minute//resolution)*resolution,second=0,microsecond=0)
            hk=(hb,resolution,r['exporter'],r['src_addr'],r['dst_addr'],int(r['proto']),int(service_port or 0),service_side or '',int(r.get('in_if') or 0),int(r.get('out_if') or 0))
            if meta:
                hk=(*hk,conv_key,r.get('src_port'),r.get('dst_port'),*(nat_cols[k] for k in NAT_COLUMNS))
                hv=nat_history[hk]
            else:
                hv=historical_conversations[hk]
            hv[0]+=r['bytes']; hv[1]+=r['packets']; hv[2]+=1
        c=conversations.get(key)
        if c is None:
            c={**r,**nat_cols}
            c.update(bucket_start=b5,conv_key=key[1],first_seen=r['received_at'],last_seen=r['received_at'],flow_count=1,service_port=service_port,service_side=service_side)
            # Do not expose a stale client ephemeral port after multiple flows
            # have been merged into this service conversation.
            if not meta and service_side == 'source': c['dst_port']=None
            elif not meta and service_side == 'destination': c['src_port']=None
            conversations[key]=c
        else:
            c['bytes']+=r['bytes']; c['packets']+=r['packets']; c['flow_count']+=1
            c['first_seen']=min(c['first_seen'],r['received_at']); c['last_seen']=max(c['last_seen'],r['received_at'])
            c['received_at']=c['last_seen']
            if r.get('flow_time') and (not c.get('flow_time') or r['flow_time']>c['flow_time']): c['flow_time']=r['flow_time']
            # Keep recent metadata without increasing key cardinality.
            for k in ('src_as','dst_as','src_country','dst_country','sampling_rate','tcp_flags','flow_type'):
                if r.get(k) is not None: c[k]=r.get(k)

    with psycopg.connect(DB, row_factory=dict_row) as db, db.cursor() as cur:
        conv_cols=('bucket_start','conv_key','first_seen','last_seen','received_at','flow_time','exporter','flow_type','src_addr','dst_addr','src_port','dst_port','proto','bytes','packets','flow_count','in_if','out_if','src_as','dst_as','src_country','dst_country','sampling_rate','tcp_flags','service_port','service_side',*NAT_COLUMNS)
        vals=[tuple(c.get(k) for k in conv_cols) for c in conversations.values()]
        ph=','.join(['%s']*len(conv_cols))
        cur.executemany(f"""INSERT INTO flow_conversations_5m({','.join(conv_cols)}) VALUES({ph})
            ON CONFLICT(bucket_start,conv_key) DO UPDATE SET
              first_seen=LEAST(flow_conversations_5m.first_seen,excluded.first_seen),
              last_seen=GREATEST(flow_conversations_5m.last_seen,excluded.last_seen),
              received_at=GREATEST(flow_conversations_5m.received_at,excluded.received_at),
              flow_time=GREATEST(flow_conversations_5m.flow_time,excluded.flow_time),
              bytes=flow_conversations_5m.bytes+excluded.bytes,
              packets=flow_conversations_5m.packets+excluded.packets,
              flow_count=flow_conversations_5m.flow_count+excluded.flow_count,
              src_as=COALESCE(excluded.src_as,flow_conversations_5m.src_as),
              dst_as=COALESCE(excluded.dst_as,flow_conversations_5m.dst_as),
              src_country=COALESCE(excluded.src_country,flow_conversations_5m.src_country),
              dst_country=COALESCE(excluded.dst_country,flow_conversations_5m.dst_country),
              sampling_rate=COALESCE(excluded.sampling_rate,flow_conversations_5m.sampling_rate),
              tcp_flags=COALESCE(excluded.tcp_flags,flow_conversations_5m.tcp_flags),
              flow_type=COALESCE(excluded.flow_type,flow_conversations_5m.flow_type)""", vals)
        if historical_conversations:
            hvals=[(*k,*v) for k,v in historical_conversations.items()]
            cur.executemany("""INSERT INTO flow_stats_conversations_5m(bucket_start,resolution_minutes,exporter,src_addr,dst_addr,proto,service_port,service_side,in_if,out_if,bytes,packets,flows)
              VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
              ON CONFLICT(bucket_start,resolution_minutes,exporter,src_addr,dst_addr,proto,service_port,service_side,in_if,out_if) DO UPDATE SET
              bytes=flow_stats_conversations_5m.bytes+excluded.bytes,packets=flow_stats_conversations_5m.packets+excluded.packets,flows=flow_stats_conversations_5m.flows+excluded.flows""",hvals)
        if nat_history:
            cols=('bucket_start','resolution_minutes','exporter','src_addr','dst_addr','proto','service_port','service_side','in_if','out_if','conv_key','src_port','dst_port',*NAT_COLUMNS,'bytes','packets','flows')
            cur.executemany(f"""INSERT INTO flow_stats_nat_5m({','.join(cols)}) VALUES({','.join(['%s']*len(cols))})
            ON CONFLICT(bucket_start,resolution_minutes,conv_key) DO UPDATE SET
            bytes=flow_stats_nat_5m.bytes+excluded.bytes,packets=flow_stats_nat_5m.packets+excluded.packets,flows=flow_stats_nat_5m.flows+excluded.flows""",[(*k,*v) for k,v in nat_history.items()])
        if events:
            cols=(*EVENT_COLUMNS[1:],*NAT_COLUMNS)
            cur.executemany(f"INSERT INTO firewall_events({','.join(cols)}) VALUES({','.join(['%s']*len(cols))})",[tuple(e.get(k) for k in cols) for e in events])
        if exporters_seen:
            cur.executemany("""INSERT INTO exporters(ip,first_seen,last_seen) VALUES(%s::inet,now(),now())
                               ON CONFLICT(ip) DO UPDATE SET last_seen=excluded.last_seen""",[(x,) for x in exporters_seen])
        def upsert(table, cols, data):
            if not data: return
            vals=[]
            for k,v in data.items():
                kt=k if isinstance(k,tuple) else (k,)
                vals.append((*kt,*v))
            keycols=','.join(cols); placeholders=','.join(['%s']*(len(cols)+3)); conflict=','.join(cols)
            cur.executemany(f"INSERT INTO {table}({keycols},bytes,packets,flows) VALUES({placeholders}) ON CONFLICT({conflict}) DO UPDATE SET bytes={table}.bytes+excluded.bytes, packets={table}.packets+excluded.packets, flows={table}.flows+excluded.flows",vals)
        upsert('flow_agg_nat_delta_1m',['bucket','exporter','kind','label'],nat_delta)
        upsert('flow_agg_total_1m',['bucket'],total)
        upsert('flow_agg_src_1m',['bucket','src_addr'],src)
        upsert('flow_agg_dst_1m',['bucket','dst_addr'],dst)
        upsert('flow_agg_exporter_1m',['bucket','exporter'],exp)
        upsert('flow_agg_app_1m',['bucket','proto','port'],appagg)
        upsert('flow_agg_interface_1m',['bucket','exporter','if_index'],iface)
        if offset_key is not None and end_offset is not None:
            cur.execute("""INSERT INTO app_settings(key,value) VALUES(%s,%s)
                           ON CONFLICT(key) DO UPDATE SET value=excluded.value,updated_at=now()""",
                        (str(offset_key), str(int(end_offset))))
        db.commit()
    return len(rows)


def get_setting(key, default=None):
    with conn() as c, c.cursor() as cur:
        cur.execute("SELECT value FROM app_settings WHERE key=%s", (key,))
        row = cur.fetchone()
        return row["value"] if row else default


def set_setting(key, value):
    with conn() as c, c.cursor() as cur:
        cur.execute(
            """INSERT INTO app_settings(key,value) VALUES(%s,%s)
               ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=now()""",
            (key, str(value)),
        )


def _spool_rotation_state():
    return (
        str(get_setting("flow_spool_rotation_file", "") or ""),
        max(0, int(get_setting("flow_spool_rotation_offset", 0) or 0)),
    )


def _clear_spool_rotation_state():
    _set_spool_state(rotation_file="", rotation_offset=0)


def _set_spool_state(active_offset=None, rotation_file=None, rotation_offset=None):
    """Persist spool state changes in one PostgreSQL transaction.

    This prevents crash windows where rotation metadata was cleared but the
    active offset still pointed into the previous file generation.
    """
    updates=[]
    if active_offset is not None:
        updates.append(("flow_spool_offset", str(max(0, int(active_offset)))))
    if rotation_file is not None:
        updates.append(("flow_spool_rotation_file", str(rotation_file)))
    if rotation_offset is not None:
        updates.append(("flow_spool_rotation_offset", str(max(0, int(rotation_offset)))))
    if not updates:
        return
    with conn() as c, c.cursor() as cur:
        cur.executemany(
            """INSERT INTO app_settings(key,value) VALUES(%s,%s)
               ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=now()""",
            updates,
        )


def _spool_snapshot():
    """Return current durable spool/backlog state for health reporting."""
    try:
        active_size=os.path.getsize(FLOW_FILE) if os.path.exists(FLOW_FILE) else 0
    except OSError:
        active_size=0
    try:
        active_offset=max(0, int(get_setting("flow_spool_offset", 0) or 0))
    except Exception:
        active_offset=0
    try:
        rotation_file, rotation_offset=_spool_rotation_state()
    except Exception:
        rotation_file, rotation_offset="", 0
    try:
        rotation_size=os.path.getsize(rotation_file) if rotation_file and os.path.exists(rotation_file) else 0
    except OSError:
        rotation_size=0
    pending=max(0, active_size-active_offset) + max(0, rotation_size-rotation_offset)
    total=active_size+rotation_size
    if active_offset > active_size and not rotation_file:
        state="offset_mismatch"
    elif rotation_file:
        state="rotation_recovery"
    elif total >= SPOOL_HARD_LIMIT_MB*1024*1024:
        state="hard_limit"
    elif pending >= SPOOL_ROTATE_BYTES:
        state="backlog"
    else:
        state="healthy"
    collector_state="unknown"
    try:
        with open(f"/proc/{COLLECTOR_PID}/status", "r", encoding="utf-8", errors="ignore") as fh:
            for line in fh:
                if line.startswith("State:"):
                    collector_state=line.split(":",1)[1].strip()
                    break
    except Exception:
        pass
    return {
        "state": state,
        "active_size": active_size,
        "committed_offset": active_offset,
        "rotation_size": rotation_size,
        "rotation_offset": rotation_offset,
        "pending_bytes": pending,
        "total_spool_bytes": total,
        "rotate_bytes": SPOOL_ROTATE_BYTES,
        "hard_limit_bytes": SPOOL_HARD_LIMIT_MB*1024*1024,
        "resume_bytes": SPOOL_RESUME_MB*1024*1024,
        "collector_process_state": collector_state,
    }


def _ingest_file_tail(path, start_pos, offset_key="flow_spool_rotation_offset"):
    """Ingest a stable JSONL tail and atomically persist its committed offset."""
    pos=max(0,int(start_pos))
    batch=[]
    batch_end=pos
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        f.seek(pos)
        while True:
            line=f.readline()
            if not line:
                break
            line_end=f.tell()
            try:
                batch.append(normalize_flow(json.loads(line)))
                batch_end=line_end
            except Exception:
                # Flush valid records before consuming a malformed line so the
                # offset never jumps over uncommitted data.
                if batch:
                    insert_flow_batch(batch, offset_key, batch_end)
                    batch=[]
                set_setting(offset_key, int(line_end))
                pos=line_end
                continue
            if len(batch)>=ACTIVE_CACHE_MAX_RECORDS:
                insert_flow_batch(batch, offset_key, batch_end)
                batch=[]
                pos=batch_end
        if batch:
            insert_flow_batch(batch, offset_key, batch_end)
            pos=batch_end
        else:
            pos=max(pos, f.tell())
    return pos


async def _recover_rotated_spool():
    """Finish an interrupted spool rotation without re-importing already committed records."""
    rotated, offset = await asyncio.to_thread(_spool_rotation_state)
    if not rotated:
        return
    try:
        if os.path.exists(rotated):
            # The collector receives SIGHUP during rotation. Give any final O_APPEND write time to land.
            last=-1
            stable=0
            while stable < 3:
                size=os.path.getsize(rotated)
                stable = stable + 1 if size == last else 0
                last=size
                await asyncio.sleep(0.05)
            final_pos=await asyncio.to_thread(_ingest_file_tail, rotated, offset, "flow_spool_rotation_offset")
            os.unlink(rotated)
        await asyncio.to_thread(_set_spool_state, 0, "", 0)
        print(f"[v0.8.2] recovered spool rotation: {rotated}", flush=True)
    except Exception as e:
        print(f"[v0.8.2] spool rotation recovery error: {e}", flush=True)
        raise


async def _rotate_consumed_spool(path, pos):
    """
    Crash-safe spool compaction:
      1) only rotate when backend has committed through EOF;
      2) rename the active file (same inode remains open in GoFlow2);
      3) SIGHUP GoFlow2 so it closes the renamed file and opens a new flows.jsonl;
      4) ingest the tiny race-window tail from the rotated file;
      5) delete the rotated file only after PostgreSQL commit.
    """
    if pos < SPOOL_ROTATE_BYTES or not os.path.exists(path):
        return pos, False
    size=os.path.getsize(path)
    if size != pos:
        return pos, False

    rotated=f"{path}.rotated"
    if os.path.exists(rotated):
        # A previous interrupted rotation will be recovered before another rotation starts.
        return pos, False

    # Persist recovery metadata BEFORE changing the filesystem.
    await asyncio.to_thread(_set_spool_state, None, rotated, int(pos))
    os.replace(path, rotated)

    try:
        os.kill(COLLECTOR_PID, signal.SIGHUP)
    except Exception as e:
        # Restore the original path if the collector cannot be told to reopen it.
        try:
            if not os.path.exists(path) and os.path.exists(rotated):
                os.replace(rotated, path)
        finally:
            await asyncio.to_thread(_clear_spool_rotation_state)
        raise RuntimeError(f"cannot signal collector PID {COLLECTOR_PID}: {e}")

    # Wait until the collector has closed the renamed O_APPEND file.
    last=-1
    stable=0
    while stable < 3:
        size_now=os.path.getsize(rotated) if os.path.exists(rotated) else 0
        stable = stable + 1 if size_now == last else 0
        last=size_now
        await asyncio.sleep(0.05)

    # Consume only bytes appended after the already-committed offset.
    final_pos=await asyncio.to_thread(_ingest_file_tail, rotated, pos, "flow_spool_rotation_offset")
    if os.path.exists(rotated):
        os.unlink(rotated)
    await asyncio.to_thread(_set_spool_state, 0, "", 0)
    print(f"[v0.8.2] spool rotated and compacted: freed {final_pos} bytes", flush=True)
    return 0, True


async def spool_ingester():
    path = FLOW_FILE

    # Recover first if the backend/container was interrupted in the middle of a prior rotation.
    try:
        await _recover_rotated_spool()
    except Exception:
        # Keep retrying recovery; do not start normal ingestion while a rotated file is unresolved.
        while True:
            await asyncio.sleep(2)
            try:
                await _recover_rotated_spool()
                break
            except Exception:
                pass

    while not os.path.exists(path):
        await asyncio.sleep(0.2)

    try:
        pos = max(0, int(get_setting("flow_spool_offset", 0)))
    except Exception:
        pos = 0
    batch=[]
    last_flush=asyncio.get_running_loop().time()

    async def flush_batch(end_pos):
        nonlocal batch, last_flush, pos
        if batch:
            flushed=batch
            batch=[]
            n=await asyncio.to_thread(insert_flow_batch,flushed,'flow_spool_offset',int(end_pos))
            if n:
                publish_live_event({"type":"flow","count":n,"ts":datetime.now(timezone.utc).isoformat()})
        else:
            await asyncio.to_thread(set_setting, "flow_spool_offset", int(end_pos))
        pos=int(end_pos)
        last_flush=asyncio.get_running_loop().time()

    while True:
        try:
            if not os.path.exists(path):
                await asyncio.sleep(0.05)
                continue
            size=os.path.getsize(path)
            if size < pos:
                # Active file generation changed (manual truncate, completed
                # rotation or crash recovery).  The old committed prefix no
                # longer exists, so start at byte 0 of the new generation.
                print(f"[v0.8.2] spool offset mismatch recovered: offset={pos} size={size}; resetting to 0", flush=True)
                pos=0
                batch=[]
                await asyncio.to_thread(_set_spool_state, 0, "", 0)
            with open(path,'r',encoding='utf-8',errors='ignore') as f:
                f.seek(pos)
                while True:
                    line_start=f.tell()
                    line=f.readline()
                    if not line:
                        break
                    line_end=f.tell()
                    try:
                        batch.append(normalize_flow(json.loads(line)))
                    except Exception:
                        # Commit preceding valid records before consuming the bad line.
                        if batch:
                            await flush_batch(line_start)
                        await asyncio.to_thread(set_setting, "flow_spool_offset", int(line_end))
                        pos=line_end
                        continue
                    now=asyncio.get_running_loop().time()
                    if len(batch)>=ACTIVE_CACHE_MAX_RECORDS or now-last_flush>=ACTIVE_CACHE_FLUSH_SECONDS:
                        await flush_batch(line_end)
                if batch:
                    await flush_batch(f.tell())

            # Keep the active spool bounded under normal operation.
            pos, rotated = await _rotate_consumed_spool(path, pos)
            if rotated:
                batch=[]
                last_flush=asyncio.get_running_loop().time()
        except Exception as e:
            print(f"[v0.8.2] spool ingest error: {e}", flush=True)
            await asyncio.sleep(1.0)
            continue

        # v0.7.8 catch-up loop: never sleep for the full cache flush interval
        # while bytes are waiting in the spool.  The old 10-second sleep could
        # keep the reader permanently behind a busy collector, which meant the
        # EOF-only rotation condition was never reached and flows.jsonl grew
        # without bound.
        try:
            current_size=os.path.getsize(path) if os.path.exists(path) else 0
        except OSError:
            current_size=0
        pending=max(0, current_size-pos)
        await asyncio.sleep(0.02 if pending else 0.25)


async def retention_worker():
    while True:
        try:
            detailed_hours=max(1,int(get_setting('raw_retention_hours', DEFAULT_RAW_RETENTION_HOURS)))
            stats_days=max(1,int(get_setting('stats_retention_days', DEFAULT_STATS_RETENTION_DAYS)))
            with conn() as c,c.cursor() as cur:
                cur.execute("DELETE FROM flow_conversations_5m WHERE last_seen < now() - (%s || ' hours')::interval",(detailed_hours,))
                # v0.7 no longer writes legacy raw rows. If upgrading in place,
                # let the old raw partitions age out automatically.
                cur.execute("SELECT to_regclass('public.flows') AS reg")
                if cur.fetchone()['reg'] is not None:
                    try: drop_expired_flow_partitions(cur,detailed_hours)
                    except Exception as e: print(f'[v0.8.2] legacy raw cleanup warning: {e}',flush=True)
                for table in ['flow_agg_total_1m','flow_agg_src_1m','flow_agg_dst_1m','flow_agg_exporter_1m','flow_agg_app_1m','flow_agg_interface_1m']:
                    cur.execute(f"DELETE FROM {table} WHERE bucket < now() - (%s || ' days')::interval",(stats_days,))
                cur.execute("DELETE FROM flow_stats_conversations_5m WHERE bucket_start + resolution_minutes * interval '1 minute' < now() - (%s || ' days')::interval",(stats_days,))
                cur.execute("DELETE FROM flow_stats_nat_5m WHERE bucket_start + resolution_minutes * interval '1 minute' < now() - (%s || ' days')::interval",(stats_days,))
                cur.execute("DELETE FROM flow_agg_nat_delta_1m WHERE bucket < now() - (%s || ' days')::interval",(stats_days,))
                cur.execute("DELETE FROM firewall_events WHERE received_at < now() - (%s || ' days')::interval",(int(get_setting('firewall_retention_days',30)),))
                cur.execute('DELETE FROM sessions WHERE expires_at < now()')
                SUMMARY_CACHE['data']=None
        except Exception as e:
            print(f'[v0.8.2] retention error: {e}',flush=True)
        await asyncio.sleep(3600)


def hash_password(password, salt=None):
    salt = salt or secrets.token_hex(16)
    iterations = 200_000
    digest = hashlib.pbkdf2_hmac('sha256', password.encode(), salt.encode(), iterations).hex()
    return f"pbkdf2_sha256${iterations}${salt}${digest}"


def verify_password(password, stored):
    try:
        algo,it,salt,digest=stored.split('$',3)
        calc=hashlib.pbkdf2_hmac('sha256', password.encode(), salt.encode(), int(it)).hex()
        return secrets.compare_digest(calc,digest)
    except Exception:
        return False


def session_hash(token):
    return hashlib.sha256(token.encode()).hexdigest()


def authenticate_session(token):
    if not token: return None
    with conn() as c, c.cursor() as cur:
        cur.execute("""SELECT u.id,u.username,u.role,u.must_change_password FROM sessions s JOIN users u ON u.id=s.user_id
                       WHERE s.token_hash=%s AND s.expires_at>now() AND u.enabled=true""", (session_hash(token),))
        return cur.fetchone()


def rebuild_aggregates(force=False):
    with psycopg.connect(DB,row_factory=dict_row) as c,c.cursor() as cur:
        cur.execute('SELECT EXISTS(SELECT 1 FROM flow_agg_total_1m) has')
        if cur.fetchone()['has'] and not force: return
        if force:
            cur.execute('TRUNCATE flow_agg_total_1m,flow_agg_src_1m,flow_agg_dst_1m,flow_agg_exporter_1m,flow_agg_app_1m,flow_agg_interface_1m,flow_agg_nat_delta_1m')
        cur.execute('SELECT EXISTS(SELECT 1 FROM flow_conversations_5m) has')
        if not cur.fetchone()['has']: c.commit(); return
        print('[v0.8.2] rebuilding dashboard aggregates from 5-minute conversations...',flush=True)
        cur.execute("""INSERT INTO flow_agg_total_1m(bucket,bytes,packets,flows)
          SELECT date_trunc('minute',last_seen),sum(bytes),sum(packets),sum(flow_count) FROM flow_conversations_5m GROUP BY 1""")
        cur.execute("""INSERT INTO flow_agg_src_1m(bucket,src_addr,bytes,packets,flows)
          SELECT date_trunc('minute',last_seen),src_addr,sum(bytes),sum(packets),sum(flow_count) FROM flow_conversations_5m WHERE src_addr IS NOT NULL GROUP BY 1,2""")
        cur.execute("""INSERT INTO flow_agg_dst_1m(bucket,dst_addr,bytes,packets,flows)
          SELECT date_trunc('minute',last_seen),dst_addr,sum(bytes),sum(packets),sum(flow_count) FROM flow_conversations_5m WHERE dst_addr IS NOT NULL GROUP BY 1,2""")
        cur.execute("""INSERT INTO flow_agg_exporter_1m(bucket,exporter,bytes,packets,flows)
          SELECT date_trunc('minute',last_seen),exporter,sum(bytes),sum(packets),sum(flow_count) FROM flow_conversations_5m WHERE exporter IS NOT NULL GROUP BY 1,2""")
        cur.execute("""INSERT INTO flow_agg_app_1m(bucket,proto,port,bytes,packets,flows)
          SELECT date_trunc('minute',last_seen),proto,service_port,sum(bytes),sum(packets),sum(flow_count)
          FROM flow_conversations_5m WHERE proto IS NOT NULL AND service_port IS NOT NULL GROUP BY 1,2,3""")
        cur.execute("""INSERT INTO flow_agg_interface_1m(bucket,exporter,if_index,bytes,packets,flows)
          SELECT bucket,exporter,if_index,sum(bytes),sum(packets),sum(flows) FROM (
            SELECT date_trunc('minute',last_seen) bucket,exporter,in_if if_index,sum(bytes) bytes,sum(packets) packets,sum(flow_count) flows FROM flow_conversations_5m WHERE exporter IS NOT NULL AND in_if IS NOT NULL GROUP BY 1,2,3
            UNION ALL
            SELECT date_trunc('minute',last_seen),exporter,out_if,sum(bytes),sum(packets),sum(flow_count) FROM flow_conversations_5m WHERE exporter IS NOT NULL AND out_if IS NOT NULL GROUP BY 1,2,3
          ) x GROUP BY 1,2,3""")
        cur.execute("""INSERT INTO flow_agg_nat_delta_1m(bucket,exporter,kind,label,bytes,packets,flows)
          SELECT date_trunc('minute',last_seen),coalesce(host(exporter),''),v.kind,v.label,
            sum(bytes*v.sign),sum(packets*v.sign),sum(flow_count*v.sign)
          FROM flow_conversations_5m CROSS JOIN LATERAL (VALUES
            ('src',host(src_addr),-1),('src',host(nat_src_addr),1),
            ('dst',host(dst_addr),-1),('dst',host(nat_dst_addr),1),
            ('app',proto::text||':'||service_port::text,-1),('app',proto::text||':'||nat_service_port::text,1)
          ) v(kind,label,sign) WHERE (nat_src_addr IS NOT NULL OR nat_dst_addr IS NOT NULL) AND v.label IS NOT NULL
          GROUP BY 1,2,3,4 HAVING sum(flow_count*v.sign)<>0
          ON CONFLICT(bucket,exporter,kind,label) DO NOTHING""")
        c.commit()


def bootstrap_metadata():
    with conn() as c, c.cursor() as cur:
        cur.execute("ALTER TABLE exporters ADD COLUMN IF NOT EXISTS custom_name TEXT")
        cur.execute("ALTER TABLE interfaces ADD COLUMN IF NOT EXISTS custom_name TEXT")
        cur.execute("INSERT INTO app_settings(key,value) VALUES('dns_resolution_enabled','false'),('dns_local_resolution_enabled','true') ON CONFLICT(key) DO NOTHING")
        cur.execute("INSERT INTO app_settings(key,value) VALUES('nat_resolution_enabled','false'),('firewall_retention_days','30') ON CONFLICT(key) DO NOTHING")
        cur.execute(
            """INSERT INTO exporters(ip, first_seen, last_seen)
               SELECT exporter, min(first_seen), max(last_seen)
               FROM flow_conversations_5m WHERE exporter IS NOT NULL GROUP BY exporter
               ON CONFLICT(ip) DO UPDATE SET
                 first_seen=LEAST(exporters.first_seen, excluded.first_seen),
                 last_seen=GREATEST(exporters.last_seen, excluded.last_seen)"""
        )
        cur.execute(
            "INSERT INTO app_settings(key,value) VALUES('retention_days',%s) ON CONFLICT(key) DO NOTHING",
            (str(DEFAULT_RETENTION_DAYS),),
        )
        cur.execute("SELECT value FROM app_settings WHERE key='retention_days'")
        retention_days_row=cur.fetchone()
        existing_days=int(retention_days_row['value']) if retention_days_row else DEFAULT_RETENTION_DAYS
        cur.execute("INSERT INTO app_settings(key,value) VALUES('retention_hours',%s) ON CONFLICT(key) DO NOTHING", (str(existing_days * 24),))
        cur.execute("SELECT value FROM app_settings WHERE key='retention_hours'"); rh=cur.fetchone(); existing_hours=int(rh['value']) if rh else existing_days*24
        # v0.6.3 defaults for fresh installations. Existing installations keep
        # their saved values because ON CONFLICT does not overwrite them.
        cur.execute("INSERT INTO app_settings(key,value) VALUES('raw_retention_hours',%s) ON CONFLICT(key) DO NOTHING", (str(DEFAULT_RAW_RETENTION_HOURS),))
        cur.execute("SELECT value FROM app_settings WHERE key='raw_retention_hours'"); rr=cur.fetchone(); raw_saved=int(rr['value']) if rr else DEFAULT_RAW_RETENTION_HOURS
        if raw_saved not in (1,3,6,12,24):
            raw_saved=min((1,3,6,12,24),key=lambda x:abs(x-raw_saved)); cur.execute("UPDATE app_settings SET value=%s,updated_at=now() WHERE key='raw_retention_hours'",(str(raw_saved),))
        cur.execute("SELECT value FROM app_settings WHERE key='stats_retention_hours'")
        old_stats=cur.fetchone()
        migrated_stats_days=max(1,math.ceil(int(old_stats['value'])/24)) if old_stats else DEFAULT_STATS_RETENTION_DAYS
        cur.execute("INSERT INTO app_settings(key,value) VALUES('stats_retention_days',%s) ON CONFLICT(key) DO NOTHING",(str(migrated_stats_days),))
        cur.execute("SELECT 1 FROM information_schema.columns WHERE table_schema=current_schema() AND table_name='flow_stats_conversations_5m' AND column_name='resolution_minutes'")
        if not cur.fetchone():
            with c.transaction():
                cur.execute("ALTER TABLE flow_stats_conversations_5m ADD COLUMN resolution_minutes INTEGER NOT NULL DEFAULT 5 CHECK (resolution_minutes IN (5,10,20,30,60))")
                cur.execute("ALTER TABLE flow_stats_conversations_5m DROP CONSTRAINT flow_stats_conversations_5m_pkey, ADD PRIMARY KEY(bucket_start,resolution_minutes,exporter,src_addr,dst_addr,proto,service_port,service_side,in_if,out_if)")
        cur.execute("INSERT INTO app_settings(key,value) VALUES('stats_resolution_minutes','5') ON CONFLICT(key) DO NOTHING")
        cur.execute("SELECT 1 FROM flow_stats_conversations_5m UNION ALL SELECT 1 FROM flow_stats_nat_5m LIMIT 1")
        if not cur.fetchone():
            cur.execute("""INSERT INTO flow_stats_conversations_5m(bucket_start,exporter,src_addr,dst_addr,proto,service_port,service_side,in_if,out_if,bytes,packets,flows)
              SELECT bucket_start,exporter,src_addr,dst_addr,proto,coalesce(service_port,0),coalesce(service_side,''),coalesce(in_if,0),coalesce(out_if,0),sum(bytes),sum(packets),sum(flow_count)
              FROM flow_conversations_5m WHERE exporter IS NOT NULL AND src_addr IS NOT NULL AND dst_addr IS NOT NULL AND proto IS NOT NULL
              GROUP BY bucket_start,exporter,src_addr,dst_addr,proto,coalesce(service_port,0),coalesce(service_side,''),coalesce(in_if,0),coalesce(out_if,0) ON CONFLICT DO NOTHING""")
        cur.execute("SELECT 1 FROM users LIMIT 1")
        if not cur.fetchone():
            cur.execute("INSERT INTO users(username,password_hash,role,must_change_password) VALUES(%s,%s,'administrator',true)", (DEFAULT_ADMIN_USER, hash_password(DEFAULT_ADMIN_PASSWORD)))


@asynccontextmanager
async def lifespan(app: FastAPI):
    initialized=False
    last_error=None
    for attempt in range(30):
        try:
            with conn() as c:
                c.execute(SCHEMA)
                c.execute(nat_schema())
            bootstrap_metadata()
            await asyncio.to_thread(rebuild_aggregates, False)
            initialized=True
            break
        except Exception as e:
            last_error=e
            print(f'[v0.8.2] startup attempt {attempt+1}/30 failed: {e}', flush=True)
            await asyncio.sleep(1)
    if not initialized:
        raise RuntimeError(f'v0.8.2 storage initialization failed: {last_error}')
    t1 = asyncio.create_task(spool_ingester())
    t2 = asyncio.create_task(retention_worker())
    yield
    t1.cancel()
    t2.cancel()


app = FastAPI(title="Simple NetFlow Server", version=VERSION, lifespan=lifespan)


@app.middleware("http")
async def auth_middleware(request: Request, call_next):
    path=request.url.path
    if path == '/api/application-name' and request.method != 'GET':
        return JSONResponse({'detail':'Method not allowed'}, status_code=405)
    if path.startswith('/api/') and path not in ('/api/health','/api/system-status','/api/auth/login','/api/application-name'):
        user=authenticate_session(request.cookies.get('snf_session'))
        if not user:
            return JSONResponse({"detail":"Authentication required"}, status_code=401)
        request.state.user=user
        # A first-login password change is mandatory before the rest of the API can be used.
        password_paths=('/api/auth/change-password', '/api/auth/logout', '/api/auth/me')
        if user.get('must_change_password') and path not in password_paths:
            return JSONResponse({"detail":"Password change required", "must_change_password": True}, status_code=428)
        if path.startswith('/api/auth/users') and user['role']!='administrator':
            return JSONResponse({"detail":"Administrator access required"}, status_code=403)
        # Read-only users may change only their own password and log out.
        write_exceptions=('/api/auth/logout','/api/auth/change-password')
        if request.method in ('POST','PUT','PATCH','DELETE') and path not in write_exceptions and user['role']!='administrator':
            return JSONResponse({"detail":"Read-only user"}, status_code=403)
    return await call_next(request)


class LoginRequest(BaseModel):
    username: str
    password: str


class PortDescriptionItem(BaseModel):
    protocol: int | str
    port: int = Field(ge=1, le=65535)
    description: str = Field(min_length=1, max_length=100)


class PortDescriptionBulkRequest(BaseModel):
    items: list[PortDescriptionItem]


class PortDescriptionUpdateRequest(BaseModel):
    protocol: int | str
    port: int = Field(ge=1, le=65535)
    description: str = Field(min_length=1, max_length=100)

class ExporterDeleteRequest(BaseModel):
    exporter: str

class ExporterNameUpdate(BaseModel):
    name: Optional[str] = Field(default=None, max_length=100)

class InterfaceNameUpdate(BaseModel):
    name: Optional[str] = Field(default=None, max_length=100)

class IpNameUpdate(BaseModel):
    ip: str
    name: str = Field(min_length=1, max_length=100)

class UserCreate(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=6, max_length=128)
    role: str = Field(pattern='^(administrator|user)$')


class PasswordChange(BaseModel):
    current_password: str = Field(min_length=1, max_length=128)
    new_password: str = Field(min_length=6, max_length=128)

class AdminPasswordReset(BaseModel):
    new_password: str = Field(min_length=6, max_length=128)

class RetentionUpdate(BaseModel):
    days: int = Field(ge=0, le=3650)
    hours: int = Field(ge=0, le=23)

    def total_hours(self):
        total = self.days * 24 + self.hours
        if total < 1:
            raise ValueError('Retention must be at least 1 hour')
        return total


class SnmpUpdate(BaseModel):
    enabled: bool = True
    version: str = "2c"
    community: Optional[str] = Field(default=None, max_length=128)
    port: int = Field(default=161, ge=1, le=65535)


class SnmpConfigRequest(SnmpUpdate):
    exporter: str


class SnmpPollRequest(BaseModel):
    exporter: str


def time_where(hours: Optional[int], date_from: Optional[datetime], date_to: Optional[datetime]):
    clauses = []
    params = []
    if date_from:
        clauses.append("f.received_at >= %s")
        params.append(date_from)
    if date_to:
        clauses.append("f.received_at <= %s")
        params.append(date_to)
    if not date_from and not date_to:
        h = min(max(hours or 24, 1), 24 * 365)
        clauses.append("f.received_at >= now() - (%s || ' hours')::interval")
        params.append(h)
    return clauses, params


@app.post("/api/auth/login")
def login(payload: LoginRequest, response: Response):
    with psycopg.connect(DB, row_factory=dict_row) as c, c.cursor() as cur:
        cur.execute("SELECT id,username,password_hash,role,enabled,must_change_password FROM users WHERE username=%s", (payload.username,))
        u=cur.fetchone()
        if not u or not u['enabled'] or not verify_password(payload.password,u['password_hash']):
            raise HTTPException(401,'Invalid username or password')
        token=secrets.token_urlsafe(32)
        cur.execute("DELETE FROM sessions WHERE user_id=%s OR expires_at<now()", (u['id'],))
        cur.execute("INSERT INTO sessions(token_hash,user_id,expires_at) VALUES(%s,%s,now() + (%s || ' hours')::interval)", (session_hash(token),u['id'],SESSION_HOURS))
        c.commit()
    response.set_cookie('snf_session',token,max_age=SESSION_HOURS*3600,httponly=True,samesite='lax',secure=False,path='/')
    return {'id':u['id'],'username':u['username'],'role':u['role'],'must_change_password':u['must_change_password']}

@app.post("/api/auth/logout")
def logout(request: Request, response: Response):
    token=request.cookies.get('snf_session')
    if token:
        with conn() as c, c.cursor() as cur: cur.execute("DELETE FROM sessions WHERE token_hash=%s", (session_hash(token),))
    response.delete_cookie('snf_session',path='/')
    return {'status':'ok'}

@app.get("/api/auth/me")
def auth_me(request: Request):
    return dict(request.state.user)

@app.get("/api/auth/users")
def list_users():
    with conn() as c, c.cursor() as cur:
        cur.execute("SELECT id,username,role,enabled,must_change_password,created_at FROM users ORDER BY username")
        return cur.fetchall()

@app.post("/api/auth/users")
def create_user(payload: UserCreate):
    try:
        with conn() as c, c.cursor() as cur:
            cur.execute("INSERT INTO users(username,password_hash,role,must_change_password) VALUES(%s,%s,%s,false) RETURNING id,username,role,enabled,must_change_password,created_at", (payload.username.strip(),hash_password(payload.password),payload.role))
            return cur.fetchone()
    except psycopg.errors.UniqueViolation:
        raise HTTPException(409,'Username already exists')

@app.delete("/api/auth/users/{user_id}")
def delete_user(user_id: int, request: Request):
    if int(request.state.user['id'])==user_id: raise HTTPException(409,'You cannot delete your own account')
    with conn() as c, c.cursor() as cur:
        cur.execute("DELETE FROM users WHERE id=%s", (user_id,))
        if cur.rowcount==0: raise HTTPException(404,'User not found')
    return {'status':'deleted'}


@app.post("/api/auth/change-password")
def change_own_password(payload: PasswordChange, request: Request):
    user_id=int(request.state.user['id'])
    with psycopg.connect(DB, row_factory=dict_row) as c, c.cursor() as cur:
        cur.execute("SELECT password_hash FROM users WHERE id=%s FOR UPDATE", (user_id,))
        row=cur.fetchone()
        if not row or not verify_password(payload.current_password,row['password_hash']):
            raise HTTPException(400,'Current password is incorrect')
        cur.execute("UPDATE users SET password_hash=%s,must_change_password=false WHERE id=%s", (hash_password(payload.new_password),user_id))
        c.commit()
    return {'status':'ok'}

@app.post("/api/auth/users/{user_id}/password")
def admin_reset_password(user_id: int, payload: AdminPasswordReset):
    with conn() as c, c.cursor() as cur:
        cur.execute("UPDATE users SET password_hash=%s,must_change_password=false WHERE id=%s", (hash_password(payload.new_password),user_id))
        if cur.rowcount==0: raise HTTPException(404,'User not found')
        # Keep the current browser session valid; invalidate only other sessions for this user.
        current_token=request.cookies.get('snf_session')
        if current_token:
            cur.execute("DELETE FROM sessions WHERE user_id=%s AND token_hash<>%s", (user_id,session_hash(current_token)))
        else:
            cur.execute("DELETE FROM sessions WHERE user_id=%s", (user_id,))
    return {'status':'ok','must_change_password':False}

@app.get("/api/system-status")
def system_status():
    db_online=False
    try:
        with conn() as c, c.cursor() as cur:
            cur.execute("SELECT 1")
            db_online = cur.fetchone() is not None
    except Exception:
        db_online=False
    collector_online=False
    try:
        # Docker DNS publishes the service while the collector container is reachable.
        socket.getaddrinfo('collector', 2055, type=socket.SOCK_DGRAM)
        collector_online = os.path.exists(FLOW_FILE)
    except Exception:
        collector_online=False
    try:
        spool=_spool_snapshot()
    except Exception:
        spool={"state":"unknown","pending_bytes":0,"total_spool_bytes":0}
    return {
        'backend': {'online': True},
        'database': {'online': db_online},
        'collector': {'online': collector_online},
        'spool': spool,
        'version': VERSION,
    }


@app.get("/api/spool-status")
def spool_status():
    return _spool_snapshot()


@app.get("/api/health")
def health():
    return {"status": "ok", "version": VERSION}


@app.get("/api/events")
async def live_events():
    """Server-Sent Events stream used by the GUI for near-real-time refresh."""
    queue: asyncio.Queue = asyncio.Queue(maxsize=1)
    LIVE_SUBSCRIBERS.add(queue)

    async def event_stream():
        try:
            yield "event: ready\ndata: {\"status\":\"connected\"}\n\n"
            while True:
                try:
                    payload = await asyncio.wait_for(queue.get(), timeout=15)
                    yield f"event: flow\ndata: {json.dumps(payload, separators=(',', ':'))}\n\n"
                except asyncio.TimeoutError:
                    # Comment frame keeps proxies/connections alive without UI work.
                    yield ": keepalive\n\n"
        finally:
            LIVE_SUBSCRIBERS.discard(queue)

    return StreamingResponse(
        event_stream(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache, no-transform",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )


@app.get("/api/dashboard-summary")
@app.get("/api/summary")
def dashboard_summary(hours: int = 24):
    """Return all Dashboard cards from one cached backend snapshot.

    COUNT(DISTINCT src/dst) becomes expensive once the 1-minute aggregate
    tables contain hundreds of thousands of rows.  Keep one shared result
    for a short TTL and serialize cache misses so concurrent browser/SSE
    requests cannot launch the same PostgreSQL scans in parallel.
    """
    h=min(max(hours,1),24*365)
    now=time.monotonic()
    data=SUMMARY_CACHE.get('data')
    if data is not None and SUMMARY_CACHE.get('hours')==h and now-SUMMARY_CACHE.get('ts',0.0)<DASHBOARD_SUMMARY_CACHE_SECONDS:
        return data

    # Single-flight: only one worker is allowed to refresh the expensive
    # summary. Waiting workers re-check the cache after acquiring the lock.
    with SUMMARY_CACHE_LOCK:
        now=time.monotonic()
        data=SUMMARY_CACHE.get('data')
        if data is not None and SUMMARY_CACHE.get('hours')==h and now-SUMMARY_CACHE.get('ts',0.0)<DASHBOARD_SUMMARY_CACHE_SECONDS:
            return data

        with conn() as c, c.cursor() as cur:
            cur.execute("""SELECT coalesce(sum(flows),0)::bigint flows,coalesce(sum(bytes),0)::bigint bytes,coalesce(sum(packets),0)::bigint packets
                           FROM flow_agg_total_1m WHERE bucket>=now()-(%s || ' hours')::interval""", (h,))
            r=cur.fetchone()
            cur.execute("SELECT count(DISTINCT exporter)::bigint n FROM flow_agg_exporter_1m WHERE bucket>=now()-(%s || ' hours')::interval",(h,)); r['exporters']=cur.fetchone()['n']
            cur.execute("SELECT count(*)::bigint n FROM interfaces"); r['interfaces']=cur.fetchone()['n']
            cur.execute("SELECT count(DISTINCT src_addr)::bigint n FROM flow_agg_src_display WHERE bucket>=now()-(%s || ' hours')::interval",(h,)); r['sources']=cur.fetchone()['n']
            cur.execute("SELECT count(DISTINCT dst_addr)::bigint n FROM flow_agg_dst_display WHERE bucket>=now()-(%s || ' hours')::interval",(h,)); r['destinations']=cur.fetchone()['n']
            cur.execute("SELECT pg_database_size(current_database())::bigint bytes"); r['database_bytes']=cur.fetchone()['bytes']
            data=dict(r)

        SUMMARY_CACHE.update({'ts':time.monotonic(),'hours':h,'data':data})
        return data


@app.get("/api/top")
def top(kind: str = Query("src", pattern="^(src|dst|port|exporter|proto|app)$"), hours: int = 24, limit: int = 10):
    h=min(max(hours,1),24*365); limit=min(max(limit,1),50)
    table_map={'src':('flow_agg_src_display','host(src_addr)'),'dst':('flow_agg_dst_display','host(dst_addr)')}
    with conn() as c, c.cursor() as cur:
        if kind=='app':
            cur.execute("""SELECT a.proto,a.port,sum(a.bytes)::bigint bytes,sum(a.flows)::bigint flows,p.description
                           FROM flow_agg_app_display a LEFT JOIN port_descriptions p ON p.proto=a.proto AND p.port=a.port
                           WHERE a.bucket>=now()-(%s || ' hours')::interval
                           GROUP BY a.proto,a.port,p.description ORDER BY bytes DESC LIMIT %s""",(h,limit))
            rows=cur.fetchall()
            for r in rows:
                r['label']=(f"{r['description']} {protocol_name(r['proto'])}/{r['port']}" if r.get('description') else app_name(r['proto'],r['port']))
            return rows
        if kind=='exporter':
            cur.execute("""SELECT host(a.exporter) exporter,
                                  CASE WHEN coalesce(nullif(e.custom_name,''),nullif(e.hostname,'')) IS NOT NULL
                                       THEN coalesce(nullif(e.custom_name,''),nullif(e.hostname,'')) || ' (' || host(a.exporter) || ')'
                                       ELSE host(a.exporter) END AS label,
                                  sum(a.bytes)::bigint bytes,sum(a.flows)::bigint flows
                           FROM flow_agg_exporter_1m a
                           LEFT JOIN exporters e ON e.ip=a.exporter
                           WHERE a.bucket>=now()-(%s || ' hours')::interval
                           GROUP BY a.exporter,e.custom_name,e.hostname ORDER BY bytes DESC LIMIT %s""",(h,limit))
            return cur.fetchall()
        if kind in table_map:
            table,col=table_map[kind]
            cur.execute(f"SELECT {col} label,sum(bytes)::bigint bytes,sum(flows)::bigint flows FROM {table} WHERE bucket>=now()-(%s || ' hours')::interval GROUP BY 1 ORDER BY bytes DESC LIMIT %s",(h,limit))
            return cur.fetchall()
        if kind=='proto':
            cur.execute("SELECT proto::text label,sum(bytes)::bigint bytes,sum(flows)::bigint flows FROM flow_agg_app_display WHERE bucket>=now()-(%s || ' hours')::interval GROUP BY proto ORDER BY bytes DESC LIMIT %s",(h,limit));return cur.fetchall()
        cur.execute("SELECT port::text label,sum(bytes)::bigint bytes,sum(flows)::bigint flows FROM flow_agg_app_display WHERE bucket>=now()-(%s || ' hours')::interval GROUP BY port ORDER BY bytes DESC LIMIT %s",(h,limit));return cur.fetchall()


@app.get("/api/top-interfaces")
def top_interfaces(hours: int = 1, limit: int = 10):
    h=min(max(hours,1),24*30);limit=min(max(limit,1),50)
    with conn() as c,c.cursor() as cur:
        cur.execute("""WITH s AS (SELECT exporter,if_index,sum(bytes)::bigint bytes,sum(flows)::bigint flows FROM flow_agg_interface_1m
                                  WHERE bucket>=now()-(%s || ' hours')::interval GROUP BY exporter,if_index)
                       SELECT host(s.exporter) exporter,s.if_index,
                              CASE WHEN nullif(i.if_alias,'') IS NOT NULL THEN coalesce(nullif(i.custom_name,''),nullif(i.if_name,''),nullif(i.if_descr,''),'ifIndex '||s.if_index::text)||' ('||i.if_alias||')'
                                   ELSE coalesce(nullif(i.custom_name,''),nullif(i.if_name,''),nullif(i.if_descr,''),'ifIndex '||s.if_index::text) END interface_name,
                              coalesce(nullif(e.custom_name,''),nullif(e.hostname,''),host(s.exporter)) device_name,
                              (CASE WHEN nullif(i.if_alias,'') IS NOT NULL THEN coalesce(nullif(i.custom_name,''),nullif(i.if_name,''),nullif(i.if_descr,''),'ifIndex '||s.if_index::text)||' ('||i.if_alias||')'
                                    ELSE coalesce(nullif(i.custom_name,''),nullif(i.if_name,''),nullif(i.if_descr,''),'ifIndex '||s.if_index::text) END)||' ('||coalesce(nullif(e.custom_name,''),nullif(e.hostname,''),host(s.exporter))||')' label,
                              s.bytes,s.flows FROM s LEFT JOIN interfaces i ON i.exporter=s.exporter AND i.if_index=s.if_index
                              LEFT JOIN exporters e ON e.ip=s.exporter ORDER BY s.bytes DESC LIMIT %s""",(h,limit))
        return cur.fetchall()


def traffic_chart_resolution(start: datetime, end: datetime) -> int:
    if end - start <= timedelta(hours=24):
        return 5
    resolution = int(get_setting("stats_resolution_minutes", 5))
    return resolution if resolution in (5, 10, 20, 30, 60) else 5


@app.get("/api/analysis")
def analysis(mode: str = "devices", exporter: Optional[str] = None,
             start: Optional[datetime] = None, end: Optional[datetime] = None,
             beginning: bool = False, selected: str = "", hours: Optional[int] = None):
    if mode not in ("devices", "protocols", "interfaces"):
        raise HTTPException(400, "Invalid analysis mode")
    if exporter:
        try: exporter = str(ipaddress.ip_address(exporter))
        except ValueError: raise HTTPException(400, "Invalid exporter")
    now = datetime.now(timezone.utc)
    def aware(d):
        return d.replace(tzinfo=timezone.utc) if d.tzinfo is None else d.astimezone(timezone.utc)
    end = min(aware(end), now) if end else now
    if hours is not None or (start is None and not beginning):
        hours = 24 if hours is None else hours
        if hours not in (1, 6, 12, 24, 168, 720):
            raise HTTPException(400, "Invalid analysis period")
        end = end.replace(minute=end.minute // 5 * 5, second=0, microsecond=0)
        start = end - timedelta(hours=hours)
    # Protocol history preserves exporter and protocol, unlike the global application aggregate.
    table, stamp = ("flow_stats_conversations_display", "bucket_start") if mode == "protocols" else (("flow_agg_interface_1m", "bucket") if mode == "interfaces" else ("flow_agg_exporter_1m", "bucket"))
    key = {"devices":"host(exporter)", "protocols":"proto::text", "interfaces":"host(exporter)||'/'||if_index::text"}[mode]
    with conn() as c, c.cursor() as cur:
        cur.execute(f"SELECT min({stamp}) AS oldest FROM {table}" + (" WHERE exporter=%s::inet" if exporter else ""), [exporter] if exporter else [])
        oldest = cur.fetchone()['oldest']
        start = (oldest or end-timedelta(hours=24)) if beginning else (aware(start) if start else end-timedelta(hours=24))
        if beginning and oldest and oldest >= end: start = end-timedelta(hours=24)
        if start >= end: raise HTTPException(400, "From must be earlier than To")
        step = traffic_chart_resolution(start, end)
        interval = f"{step} minutes"
        where = f"{stamp} >= %s AND {stamp} < %s"
        params = [start,end]
        if exporter:
            where += " AND exporter=%s::inet"; params.append(exporter)
        cur.execute(f"SELECT DISTINCT {key} AS key FROM {table} WHERE {where} ORDER BY 1", params)
        available = [r['key'] for r in cur.fetchall()]
        if mode == 'devices':
            cur.execute("SELECT host(ip) AS key,coalesce(nullif(custom_name,''),nullif(hostname,''),host(ip)) AS label FROM exporters")
        elif mode == 'interfaces':
            cur.execute("SELECT host(i.exporter)||'/'||i.if_index::text AS key,coalesce(nullif(e.custom_name,''),nullif(e.hostname,''),host(i.exporter))||' · '||coalesce(nullif(i.custom_name,''),nullif(i.if_name,''),nullif(i.if_descr,''),'ifIndex '||i.if_index::text) AS label FROM interfaces i LEFT JOIN exporters e ON e.ip=i.exporter")
        else:
            cur.execute("SELECT NULL::text AS key,NULL::text AS label WHERE false")
        labels = {r['key']:r['label'] for r in cur.fetchall()}
        if mode == 'devices':
            available = sorted(set(available) | {k for k in labels if not exporter or k == exporter})
        selected_keys = set(selected.split(',')) if selected else None
        keys = [k for k in available if selected_keys is None or k in selected_keys]
        if len(keys) > 500: raise HTTPException(400, "Select fewer series (maximum 500)")
        cur.execute(f"SELECT date_bin(%s::interval,{stamp},%s::timestamptz) AS bucket,{key} AS key,sum(bytes)::bigint AS bytes FROM {table} WHERE {where} AND ({key})=ANY(%s::text[]) GROUP BY 1,2 ORDER BY 1,2", [interval,start,*params,keys])
        rows = cur.fetchall()
        buckets = [start + timedelta(minutes=step*i) for i in range(math.ceil((end-start).total_seconds()/(step*60)))]
    values = {(r['bucket'],r['key']):r['bytes'] for r in rows}
    def label(k):
        return protocol_name(int(k)) if mode == 'protocols' else labels.get(k,k) + (f" ({k})" if k in labels and labels[k]!=k else "")
    series = [{"key":k,"label":label(k),"data":[None]+[values.get((b,k),0) for b in buckets]} for k in keys]
    if mode == 'devices' and not exporter and series:
        series.insert(0,{"key":"total","label":"Total Traffic","data":[None]+[sum(x['data'][i] for x in series) for i in range(1,len(buckets)+1)]})
    return {"buckets":[start]+[min(b+timedelta(minutes=step),end) for b in buckets],"series":series,"available":[{"key":k,"label":label(k)} for k in available],"step_minutes":step,"oldest":oldest,"start":start,"end":end}


@app.get("/api/device-timeseries")
def device_timeseries(hours: int = 24, limit: int = 10):
    limit = min(max(limit, 1), 10)
    with conn() as c, c.cursor() as cur:
        cur.execute(
            """WITH top_devices AS (
                 SELECT exporter, sum(bytes) b FROM flow_conversations_display
                 WHERE received_at >= now() - (%s || ' hours')::interval AND exporter IS NOT NULL
                 GROUP BY exporter ORDER BY b DESC LIMIT %s
               )
               SELECT date_trunc('hour', f.received_at) bucket, host(f.exporter) exporter, sum(f.bytes)::bigint bytes
               FROM flow_conversations_display f JOIN top_devices t ON t.exporter=f.exporter
               WHERE f.received_at >= now() - (%s || ' hours')::interval
               GROUP BY 1,2 ORDER BY 1,2""",
            (hours, limit, hours),
        )
        return cur.fetchall()


def detailed_retention_hours():
    raw = int(get_setting('raw_retention_hours', DEFAULT_RAW_RETENTION_HOURS))
    return min((1, 3, 6, 12, 24), key=lambda x: abs(x - raw))


@app.get("/api/traffic-periods")
def traffic_periods():
    return {"raw_retention_total_hours": detailed_retention_hours()}


@app.get("/api/traffic-timeseries")
def traffic_timeseries(hours: int = 24):
    h=min(max(hours,1),detailed_retention_hours())
    resolution = 5
    with conn() as c,c.cursor() as cur:
        # Keep the rolling time filter, including partial edge buckets.
        # Generate missing buckets at query time; never insert synthetic flows.
        cur.execute("""WITH bounds AS (
                           SELECT now() - (%s * interval '1 hour') AS start_at,
                                  now() AS end_at,
                                  make_interval(mins => %s) AS step
                       ), totals AS (
                           SELECT date_bin(b.step, f.bucket,
                                           timestamptz '2000-01-01 00:00:00+00') AS bucket,
                                  sum(f.bytes)::bigint AS bytes,
                                  sum(f.packets)::bigint AS packets,
                                  sum(f.flows)::bigint AS flows
                           FROM flow_agg_total_1m f CROSS JOIN bounds b
                           WHERE f.bucket >= b.start_at AND f.bucket <= b.end_at
                           GROUP BY 1
                       ), timeline AS (
                           SELECT generate_series(
                               date_bin(step, start_at, timestamptz '2000-01-01 00:00:00+00'),
                               date_bin(step, end_at, timestamptz '2000-01-01 00:00:00+00'),
                               step) AS bucket
                           FROM bounds
                       )
                       SELECT t.bucket, %s::int AS resolution_minutes, coalesce(a.bytes, 0)::bigint AS bytes,
                              coalesce(a.packets, 0)::bigint AS packets,
                              coalesce(a.flows, 0)::bigint AS flows
                       FROM timeline t LEFT JOIN totals a ON a.bucket = t.bucket
                       ORDER BY t.bucket""", (h, resolution, resolution))
        return cur.fetchall()


def build_flow_filter(
    hours: Optional[int] = None,
    date_from: Optional[datetime] = None,
    date_to: Optional[datetime] = None,
    exporter: Optional[str] = None,
    q: Optional[str] = None,
    src: Optional[str] = None,
    dst: Optional[str] = None,
    src_port: Optional[int] = None,
    dst_port: Optional[int] = None,
    port: Optional[int] = None,
    proto: Optional[int] = None,
    interface: Optional[str] = None,
    interface_exporter: Optional[str] = None,
    interface_index: Optional[int] = None,
):
    clauses, params = [], []
    # v0.7.7: use immutable bucket_start as the indexable time predicate, then
    # keep received_at/last update as an exact boundary check. This avoids an
    # index on a column that changes on every conversation UPSERT.
    if date_from:
        clauses.append("f.bucket_start >= %s - interval '5 minutes'")
        params.append(date_from)
        clauses.append("f.received_at >= %s")
        params.append(date_from)
    if date_to:
        clauses.append("f.bucket_start <= %s")
        params.append(date_to)
        clauses.append("f.received_at <= %s")
        params.append(date_to)
    if not date_from and not date_to and hours is not None:
        h = min(max(hours, 1), 24 * 365)
        clauses.append("f.bucket_start >= now() - (%s || ' hours')::interval - interval '5 minutes'")
        params.append(h)
        clauses.append("f.received_at >= now() - (%s || ' hours')::interval")
        params.append(h)
    if q:
        clauses.append("(host(f.src_addr) ILIKE %s OR host(f.dst_addr) ILIKE %s OR host(f.exporter) ILIKE %s OR f.src_port::text ILIKE %s OR f.dst_port::text ILIKE %s OR f.service_port::text ILIKE %s)")
        v = f"%{q}%"
        params += [v, v, v, v, v, v]
    if exporter:
        clauses.append("f.exporter = %s::inet")
        params.append(normalize_host(exporter))
    if src:
        try:
            src_host=normalize_host(src); ipaddress.ip_address(src_host)
            clauses.append("f.src_addr=%s::inet"); params.append(src_host)
        except Exception:
            clauses.append("host(f.src_addr) ILIKE %s"); params.append(f"%{src}%")
    if dst:
        try:
            dst_host=normalize_host(dst); ipaddress.ip_address(dst_host)
            clauses.append("f.dst_addr=%s::inet"); params.append(dst_host)
        except Exception:
            clauses.append("host(f.dst_addr) ILIKE %s"); params.append(f"%{dst}%")
    if src_port is not None:
        clauses.append("f.src_port=%s")
        params.append(src_port)
    if dst_port is not None:
        clauses.append("f.dst_port=%s")
        params.append(dst_port)
    if port is not None:
        clauses.append("(f.service_port=%s OR f.src_port=%s OR f.dst_port=%s)")
        params += [port, port, port]
    if proto is not None:
        clauses.append("f.proto=%s")
        params.append(proto)
    if interface_index is not None:
        clauses.append("(f.in_if=%s OR f.out_if=%s)")
        params += [interface_index, interface_index]
        if interface_exporter:
            clauses.append("f.exporter=%s::inet")
            params.append(normalize_host(interface_exporter))
    elif interface:
        clauses.append("(f.in_if::text=%s OR f.out_if::text=%s OR ii.if_name ILIKE %s OR oi.if_name ILIKE %s OR ii.if_descr ILIKE %s OR oi.if_descr ILIKE %s)")
        params += [interface, interface, f"%{interface}%", f"%{interface}%", f"%{interface}%", f"%{interface}%"]
    return clauses, params


FLOW_SORT_COLUMNS = {
    "received_at": "f.received_at",
    "exporter": "COALESCE(NULLIF(e.custom_name,''),NULLIF(e.hostname,''),host(f.exporter))",
    "src": "f.src_addr",
    "dst": "f.dst_addr",
    "proto": "f.proto",
    "in_if": "f.in_if",
    "out_if": "f.out_if",
    "bytes": "f.bytes",
    "packets": "f.packets",
}


@app.get("/api/flows")
def flows(
    limit: int = 10,
    offset: int = 0,
    q: Optional[str] = None,
    hours: Optional[int] = None,
    date_from: Optional[datetime] = None,
    date_to: Optional[datetime] = None,
    exporter: Optional[str] = None,
    src: Optional[str] = None,
    dst: Optional[str] = None,
    src_port: Optional[int] = None,
    dst_port: Optional[int] = None,
    port: Optional[int] = None,
    proto: Optional[int] = None,
    interface: Optional[str] = None,
    interface_exporter: Optional[str] = None,
    interface_index: Optional[int] = None,
    sort: Optional[str] = None,
    order: Optional[str] = None,
):
    clauses, params = build_flow_filter(hours=hours, date_from=date_from, date_to=date_to, exporter=exporter, q=q, src=src, dst=dst, src_port=src_port, dst_port=dst_port, port=port, proto=proto, interface=interface, interface_exporter=interface_exporter, interface_index=interface_index)
    if not clauses and (sort is None or sort == "received_at"):
        clauses.append("f.bucket_start >= (SELECT max(bucket_start) - interval '10 minutes' FROM flow_conversations_display)")
    where = " AND ".join(clauses) if clauses else "TRUE"
    sort_col = FLOW_SORT_COLUMNS.get(sort or "received_at", "f.received_at")
    sort_dir = "ASC" if str(order).lower() == "asc" else "DESC"
    params += [min(max(limit, 1), 100), max(offset, 0)]
    with conn() as c, c.cursor() as cur:
        cur.execute(
            f"""SELECT f.id,f.received_at,f.flow_time,f.first_seen,f.last_seen,f.flow_count,host(f.exporter) exporter,coalesce(nullif(e.custom_name,''),nullif(e.hostname,'')) exporter_hostname,f.flow_type,
                       host(f.src_addr) src_addr,host(f.dst_addr) dst_addr,f.src_port,f.dst_port,f.proto,f.bytes,f.packets,
                       f.in_if,f.out_if,f.service_port,f.service_side,
                       CASE WHEN nullif(ii.if_alias,'') IS NOT NULL THEN coalesce(nullif(ii.custom_name,''),nullif(ii.if_name,''),nullif(ii.if_descr,''),'ifIndex '||f.in_if::text)||' ('||ii.if_alias||')' ELSE COALESCE(NULLIF(ii.custom_name,''),NULLIF(ii.if_name,''),NULLIF(ii.if_descr,'')) END in_if_name, CASE WHEN nullif(oi.if_alias,'') IS NOT NULL THEN coalesce(nullif(oi.custom_name,''),nullif(oi.if_name,''),nullif(oi.if_descr,''),'ifIndex '||f.out_if::text)||' ('||oi.if_alias||')' ELSE COALESCE(NULLIF(oi.custom_name,''),NULLIF(oi.if_name,''),NULLIF(oi.if_descr,'')) END out_if_name,
                       f.sampling_rate,host(f.original_src_addr) original_src_addr,host(f.original_dst_addr) original_dst_addr,f.original_src_port,f.original_dst_port,host(f.post_nat_src_addr) post_nat_src_addr,host(f.post_nat_dst_addr) post_nat_dst_addr,f.post_napt_src_port,f.post_napt_dst_port
                FROM flow_conversations_display f
                LEFT JOIN exporters e ON e.ip=f.exporter
                LEFT JOIN interfaces ii ON ii.exporter=f.exporter AND ii.if_index=f.in_if
                LEFT JOIN interfaces oi ON oi.exporter=f.exporter AND oi.if_index=f.out_if
                WHERE {where} ORDER BY {sort_col} {sort_dir}, f.id DESC LIMIT %s OFFSET %s""",
            params,
        )
        return cur.fetchall()


@app.get("/api/flows/count")
def flows_count(
    q: Optional[str] = None,
    hours: Optional[int] = None,
    date_from: Optional[datetime] = None,
    date_to: Optional[datetime] = None,
    exporter: Optional[str] = None,
    src: Optional[str] = None,
    dst: Optional[str] = None,
    src_port: Optional[int] = None,
    dst_port: Optional[int] = None,
    port: Optional[int] = None,
    proto: Optional[int] = None,
    interface: Optional[str] = None,
    interface_exporter: Optional[str] = None,
    interface_index: Optional[int] = None,
):
    clauses, params = build_flow_filter(hours=hours, date_from=date_from, date_to=date_to, exporter=exporter, q=q, src=src, dst=dst, src_port=src_port, dst_port=dst_port, port=port, proto=proto, interface=interface, interface_exporter=interface_exporter, interface_index=interface_index)
    where = " AND ".join(clauses) if clauses else "TRUE"
    with conn() as c, c.cursor() as cur:
        cur.execute(
            f"""SELECT count(*)::bigint total
                FROM flow_conversations_display f
                LEFT JOIN interfaces ii ON ii.exporter=f.exporter AND ii.if_index=f.in_if
                LEFT JOIN interfaces oi ON oi.exporter=f.exporter AND oi.if_index=f.out_if
                WHERE {where}""",
            params,
        )
        return cur.fetchone()



SUMMARY_SORT_COLUMNS = {
    "src": "src_addr",
    "dst": "dst_addr",
    "peer": "peer_addr",
    "proto": "proto",
    "port": "port",
    "bytes": "bytes",
    "packets": "packets",
    "flows": "flows",
}


def _summary_shape(src: Optional[str], dst: Optional[str]):
    """Return SELECT/GROUP expressions for context-aware flow summaries."""
    if src and not dst:
        return (
            "source",
            "host(f.dst_addr) AS peer_addr, NULL::text AS src_addr, host(f.dst_addr) AS dst_addr, f.proto, COALESCE(f.service_port,f.dst_port,f.src_port) AS port",
            "f.dst_addr, f.proto, COALESCE(f.service_port,f.dst_port,f.src_port)",
        )
    if dst and not src:
        return (
            "destination",
            "host(f.src_addr) AS peer_addr, host(f.src_addr) AS src_addr, NULL::text AS dst_addr, f.proto, COALESCE(f.service_port,f.src_port,f.dst_port) AS port",
            "f.src_addr, f.proto, COALESCE(f.service_port,f.src_port,f.dst_port)",
        )
    return (
        "pair",
        "NULL::text AS peer_addr, host(f.src_addr) AS src_addr, host(f.dst_addr) AS dst_addr, f.proto, COALESCE(f.service_port,f.dst_port,f.src_port) AS port",
        "f.src_addr, f.dst_addr, f.proto, COALESCE(f.service_port,f.dst_port,f.src_port)",
    )


@app.get("/api/flows/summary")
def flows_summary(
    limit: int = 10,
    offset: int = 0,
    q: Optional[str] = None,
    hours: Optional[int] = None,
    date_from: Optional[datetime] = None,
    date_to: Optional[datetime] = None,
    exporter: Optional[str] = None,
    src: Optional[str] = None,
    dst: Optional[str] = None,
    src_port: Optional[int] = None,
    dst_port: Optional[int] = None,
    port: Optional[int] = None,
    proto: Optional[int] = None,
    interface: Optional[str] = None,
    interface_exporter: Optional[str] = None,
    interface_index: Optional[int] = None,
    sort: Optional[str] = None,
    order: Optional[str] = None,
):
    clauses, params = build_flow_filter(hours=hours, date_from=date_from, date_to=date_to, exporter=exporter, q=q, src=src, dst=dst, src_port=src_port, dst_port=dst_port, port=port, proto=proto, interface=interface, interface_exporter=interface_exporter, interface_index=interface_index)
    where = " AND ".join(clauses) if clauses else "TRUE"
    mode, select_cols, group_cols = _summary_shape(src, dst)
    sort_col = SUMMARY_SORT_COLUMNS.get(sort or "bytes", "bytes")
    sort_dir = "ASC" if str(order).lower() == "asc" else "DESC"
    params += [min(max(limit, 1), 100), max(offset, 0)]
    with conn() as c, c.cursor() as cur:
        cur.execute(
            f"""SELECT {select_cols},
                       coalesce(sum(f.bytes),0)::bigint AS bytes,
                       coalesce(sum(f.packets),0)::bigint AS packets,
                       coalesce(sum(f.flow_count),0)::bigint AS flows,
                       max(f.last_seen) AS last_seen
                FROM flow_conversations_display f
                LEFT JOIN interfaces ii ON ii.exporter=f.exporter AND ii.if_index=f.in_if
                LEFT JOIN interfaces oi ON oi.exporter=f.exporter AND oi.if_index=f.out_if
                WHERE {where}
                GROUP BY {group_cols}
                ORDER BY {sort_col} {sort_dir} NULLS LAST
                LIMIT %s OFFSET %s""",
            params,
        )
        return {"mode": mode, "rows": cur.fetchall()}


@app.get("/api/flows/summary/count")
def flows_summary_count(
    q: Optional[str] = None,
    hours: Optional[int] = None,
    date_from: Optional[datetime] = None,
    date_to: Optional[datetime] = None,
    exporter: Optional[str] = None,
    src: Optional[str] = None,
    dst: Optional[str] = None,
    src_port: Optional[int] = None,
    dst_port: Optional[int] = None,
    port: Optional[int] = None,
    proto: Optional[int] = None,
    interface: Optional[str] = None,
    interface_exporter: Optional[str] = None,
    interface_index: Optional[int] = None,
):
    clauses, params = build_flow_filter(hours=hours, date_from=date_from, date_to=date_to, exporter=exporter, q=q, src=src, dst=dst, src_port=src_port, dst_port=dst_port, port=port, proto=proto, interface=interface, interface_exporter=interface_exporter, interface_index=interface_index)
    where = " AND ".join(clauses) if clauses else "TRUE"
    mode, _, group_cols = _summary_shape(src, dst)
    with conn() as c, c.cursor() as cur:
        cur.execute(
            f"""SELECT count(*)::bigint AS total FROM (
                   SELECT 1
                   FROM flow_conversations_display f
                   LEFT JOIN interfaces ii ON ii.exporter=f.exporter AND ii.if_index=f.in_if
                   LEFT JOIN interfaces oi ON oi.exporter=f.exporter AND oi.if_index=f.out_if
                   WHERE {where}
                   GROUP BY {group_cols}
                ) s""",
            params,
        )
        row=cur.fetchone()
        return {"mode": mode, "total": row["total"]}




@app.get("/api/conversations")
def conversations(
    limit: int = 10,
    offset: int = 0,
    q: Optional[str] = None,
    hours: Optional[int] = None,
    date_from: Optional[datetime] = None,
    date_to: Optional[datetime] = None,
    exporter: Optional[str] = None,
    src: Optional[str] = None,
    dst: Optional[str] = None,
    src_port: Optional[int] = None,
    dst_port: Optional[int] = None,
    port: Optional[int] = None,
    proto: Optional[int] = None,
    interface: Optional[str] = None,
    interface_exporter: Optional[str] = None,
    interface_index: Optional[int] = None,
    group_by: str = Query("ip", pattern="^(ip|interface)$"),
    in_if: Optional[int] = None,
    out_if: Optional[int] = None,
):
    """Aggregate directional conversations by IP pair or input -> output interface."""
    clauses, params = build_flow_filter(
        hours=hours, date_from=date_from, date_to=date_to, exporter=exporter,
        q=q, src=src, dst=dst, src_port=src_port, dst_port=dst_port,
        port=port, proto=proto, interface=interface,
        interface_exporter=interface_exporter, interface_index=interface_index,
    )
    if in_if is not None:
        clauses.append("f.in_if=%s"); params.append(in_if)
    if out_if is not None:
        clauses.append("f.out_if=%s"); params.append(out_if)
    where = " AND ".join(clauses) if clauses else "TRUE"
    params += [min(max(limit, 1), 100), max(offset, 0)]
    with conn() as c, c.cursor() as cur:
        if group_by == 'interface':
            cur.execute(f"""SELECT host(f.exporter) exporter,f.in_if,f.out_if,
                       CASE WHEN nullif(ii.if_alias,'') IS NOT NULL THEN coalesce(nullif(ii.custom_name,''),nullif(ii.if_name,''),nullif(ii.if_descr,''),'ifIndex '||coalesce(f.in_if::text,'—'))||' ('||ii.if_alias||')' ELSE coalesce(nullif(ii.custom_name,''),nullif(ii.if_name,''),nullif(ii.if_descr,''),'ifIndex '||coalesce(f.in_if::text,'—')) END in_if_name,
                       CASE WHEN nullif(oi.if_alias,'') IS NOT NULL THEN coalesce(nullif(oi.custom_name,''),nullif(oi.if_name,''),nullif(oi.if_descr,''),'ifIndex '||coalesce(f.out_if::text,'—'))||' ('||oi.if_alias||')' ELSE coalesce(nullif(oi.custom_name,''),nullif(oi.if_name,''),nullif(oi.if_descr,''),'ifIndex '||coalesce(f.out_if::text,'—')) END out_if_name,
                       coalesce(nullif(e.custom_name,''),nullif(e.hostname,''),host(f.exporter)) device_name,
                       coalesce(sum(f.bytes),0)::bigint bytes,coalesce(sum(f.packets),0)::bigint packets,
                       coalesce(sum(f.flow_count),0)::bigint flows,max(f.last_seen) last_seen
                FROM flow_conversations_display f
                LEFT JOIN exporters e ON e.ip=f.exporter
                LEFT JOIN interfaces ii ON ii.exporter=f.exporter AND ii.if_index=f.in_if
                LEFT JOIN interfaces oi ON oi.exporter=f.exporter AND oi.if_index=f.out_if
                WHERE {where}
                GROUP BY f.exporter,f.in_if,f.out_if,ii.custom_name,ii.if_name,ii.if_descr,ii.if_alias,oi.custom_name,oi.if_name,oi.if_descr,oi.if_alias,e.custom_name,e.hostname
                ORDER BY bytes DESC LIMIT %s OFFSET %s""",params)
            return cur.fetchall()
        cur.execute(
            f"""SELECT host(f.src_addr) AS src_addr,
                       host(f.dst_addr) AS dst_addr,
                       coalesce(sum(f.bytes),0)::bigint AS bytes,
                       coalesce(sum(f.packets),0)::bigint AS packets,
                       coalesce(sum(f.flow_count),0)::bigint AS flows,
                       min(f.first_seen) AS first_seen,max(f.last_seen) AS last_seen
                FROM flow_conversations_display f
                LEFT JOIN interfaces ii ON ii.exporter=f.exporter AND ii.if_index=f.in_if
                LEFT JOIN interfaces oi ON oi.exporter=f.exporter AND oi.if_index=f.out_if
                WHERE {where}
                GROUP BY f.src_addr, f.dst_addr
                ORDER BY bytes DESC, f.src_addr ASC, f.dst_addr ASC
                LIMIT %s OFFSET %s""",
            params,
        )
        return cur.fetchall()


@app.get("/api/conversations/count")
def conversations_count(
    q: Optional[str] = None,
    hours: Optional[int] = None,
    date_from: Optional[datetime] = None,
    date_to: Optional[datetime] = None,
    exporter: Optional[str] = None,
    src: Optional[str] = None,
    dst: Optional[str] = None,
    src_port: Optional[int] = None,
    dst_port: Optional[int] = None,
    port: Optional[int] = None,
    proto: Optional[int] = None,
    interface: Optional[str] = None,
    interface_exporter: Optional[str] = None,
    interface_index: Optional[int] = None,
    group_by: str = Query("ip", pattern="^(ip|interface)$"),
    in_if: Optional[int] = None,
    out_if: Optional[int] = None,
):
    clauses, params = build_flow_filter(
        hours=hours, date_from=date_from, date_to=date_to, exporter=exporter,
        q=q, src=src, dst=dst, src_port=src_port, dst_port=dst_port,
        port=port, proto=proto, interface=interface,
        interface_exporter=interface_exporter, interface_index=interface_index,
    )
    if in_if is not None: clauses.append("f.in_if=%s"); params.append(in_if)
    if out_if is not None: clauses.append("f.out_if=%s"); params.append(out_if)
    where = " AND ".join(clauses) if clauses else "TRUE"
    group_cols = "f.exporter,f.in_if,f.out_if" if group_by=='interface' else "f.src_addr,f.dst_addr"
    with conn() as c, c.cursor() as cur:
        cur.execute(
            f"""SELECT count(*)::bigint AS total FROM (
                   SELECT 1
                   FROM flow_conversations_display f
                   LEFT JOIN interfaces ii ON ii.exporter=f.exporter AND ii.if_index=f.in_if
                   LEFT JOIN interfaces oi ON oi.exporter=f.exporter AND oi.if_index=f.out_if
                   WHERE {where}
                   GROUP BY {group_cols}
                ) c""",
            params,
        )
        return cur.fetchone()



def build_stats_filter(date_from=None,date_to=None,exporter=None,q=None,src=None,dst=None,src_port=None,dst_port=None,port=None,proto=None,interface_exporter=None,interface_index=None,in_if=None,out_if=None):
    clauses=[]; params=[]
    if date_from: clauses.append("f.bucket_start > %s::timestamptz - interval '60 minutes' AND f.bucket_start + f.resolution_minutes * interval '1 minute' > %s::timestamptz"); params.extend([date_from,date_from])
    if date_to: clauses.append("f.bucket_start <= %s"); params.append(date_to)
    if q:
        v=f"%{q}%"; clauses.append('(host(f.src_addr) ILIKE %s OR host(f.dst_addr) ILIKE %s OR host(f.exporter) ILIKE %s OR f.service_port::text ILIKE %s)'); params += [v,v,v,v]
    if exporter: clauses.append('f.exporter=%s::inet'); params.append(normalize_host(exporter))
    if src:
        try: v=normalize_host(src); ipaddress.ip_address(v); clauses.append('f.src_addr=%s::inet'); params.append(v)
        except Exception: clauses.append('host(f.src_addr) ILIKE %s'); params.append(f"%{src}%")
    if dst:
        try: v=normalize_host(dst); ipaddress.ip_address(v); clauses.append('f.dst_addr=%s::inet'); params.append(v)
        except Exception: clauses.append('host(f.dst_addr) ILIKE %s'); params.append(f"%{dst}%")
    if src_port is not None: clauses.append("f.service_side='source' AND f.service_port=%s"); params.append(src_port)
    if dst_port is not None: clauses.append("f.service_side='destination' AND f.service_port=%s"); params.append(dst_port)
    if port is not None: clauses.append('f.service_port=%s'); params.append(port)
    if proto is not None: clauses.append('f.proto=%s'); params.append(proto)
    if interface_index is not None:
        clauses.append('(f.in_if=%s OR f.out_if=%s)'); params += [interface_index,interface_index]
        if interface_exporter: clauses.append('f.exporter=%s::inet'); params.append(normalize_host(interface_exporter))
    if in_if is not None: clauses.append('f.in_if=%s'); params.append(in_if)
    if out_if is not None: clauses.append('f.out_if=%s'); params.append(out_if)
    return (' AND '.join(clauses) if clauses else 'TRUE'),params

@app.get('/api/statistics/flows')
def statistics_flows(limit:int=10,offset:int=0,q:Optional[str]=None,date_from:Optional[datetime]=None,date_to:Optional[datetime]=None,exporter:Optional[str]=None,src:Optional[str]=None,dst:Optional[str]=None,src_port:Optional[int]=None,dst_port:Optional[int]=None,port:Optional[int]=None,proto:Optional[int]=None,interface_exporter:Optional[str]=None,interface_index:Optional[int]=None,sort:Optional[str]=None,order:Optional[str]=None):
    where,params=build_stats_filter(date_from,date_to,exporter,q,src,dst,src_port,dst_port,port,proto,interface_exporter,interface_index)
    sort_map={'received_at':'f.bucket_start','exporter':'COALESCE(e.hostname,host(f.exporter))','src':'f.src_addr','dst':'f.dst_addr','proto':'f.proto','in_if':'f.in_if','out_if':'f.out_if','bytes':'f.bytes','packets':'f.packets'}
    sort_col=sort_map.get(sort or 'received_at','f.bucket_start'); sort_dir='ASC' if str(order).lower()=='asc' else 'DESC'
    params += [min(max(limit,1),100),max(offset,0)]
    with conn() as c,c.cursor() as cur:
        cur.execute(f"""SELECT NULL::bigint id,f.bucket_start received_at,f.bucket_start first_seen,f.bucket_start+f.resolution_minutes*interval '1 minute' last_seen,f.flows flow_count,host(f.exporter) exporter,coalesce(nullif(e.custom_name,''),nullif(e.hostname,'')) exporter_hostname,'statistics' flow_type,host(f.src_addr) src_addr,host(f.dst_addr) dst_addr,NULL::integer src_port,NULL::integer dst_port,f.proto,f.bytes,f.packets,NULLIF(f.in_if,0) in_if,NULLIF(f.out_if,0) out_if,NULLIF(f.service_port,0) service_port,NULLIF(f.service_side,'') service_side,CASE WHEN nullif(ii.if_alias,'') IS NOT NULL THEN coalesce(nullif(ii.custom_name,''),nullif(ii.if_name,''),nullif(ii.if_descr,''),'ifIndex '||NULLIF(f.in_if,0)::text)||' ('||ii.if_alias||')' ELSE COALESCE(NULLIF(ii.custom_name,''),NULLIF(ii.if_name,''),NULLIF(ii.if_descr,'')) END in_if_name,CASE WHEN nullif(oi.if_alias,'') IS NOT NULL THEN coalesce(nullif(oi.custom_name,''),nullif(oi.if_name,''),nullif(oi.if_descr,''),'ifIndex '||NULLIF(f.out_if,0)::text)||' ('||oi.if_alias||')' ELSE COALESCE(NULLIF(oi.custom_name,''),NULLIF(oi.if_name,''),NULLIF(oi.if_descr,'')) END out_if_name FROM flow_stats_conversations_display f LEFT JOIN exporters e ON e.ip=f.exporter LEFT JOIN interfaces ii ON ii.exporter=f.exporter AND ii.if_index=NULLIF(f.in_if,0) LEFT JOIN interfaces oi ON oi.exporter=f.exporter AND oi.if_index=NULLIF(f.out_if,0) WHERE {where} ORDER BY {sort_col} {sort_dir},f.bytes DESC LIMIT %s OFFSET %s""",params)
        return cur.fetchall()

@app.get('/api/statistics/flows/count')
def statistics_flows_count(q:Optional[str]=None,date_from:Optional[datetime]=None,date_to:Optional[datetime]=None,exporter:Optional[str]=None,src:Optional[str]=None,dst:Optional[str]=None,src_port:Optional[int]=None,dst_port:Optional[int]=None,port:Optional[int]=None,proto:Optional[int]=None,interface_exporter:Optional[str]=None,interface_index:Optional[int]=None):
    where,params=build_stats_filter(date_from,date_to,exporter,q,src,dst,src_port,dst_port,port,proto,interface_exporter,interface_index)
    with conn() as c,c.cursor() as cur:
        cur.execute(f'SELECT count(*)::bigint total FROM flow_stats_conversations_display f WHERE {where}',params); return cur.fetchone()

@app.get('/api/statistics/flows/summary')
def statistics_flows_summary(limit:int=10,offset:int=0,q:Optional[str]=None,date_from:Optional[datetime]=None,date_to:Optional[datetime]=None,exporter:Optional[str]=None,src:Optional[str]=None,dst:Optional[str]=None,src_port:Optional[int]=None,dst_port:Optional[int]=None,port:Optional[int]=None,proto:Optional[int]=None,interface_exporter:Optional[str]=None,interface_index:Optional[int]=None,sort:Optional[str]=None,order:Optional[str]=None):
    where,params=build_stats_filter(date_from,date_to,exporter,q,src,dst,src_port,dst_port,port,proto,interface_exporter,interface_index)
    if src and not dst: mode='source'; select="host(f.dst_addr) peer_addr,NULL::text src_addr,host(f.dst_addr) dst_addr,f.proto,NULLIF(f.service_port,0) port"; group='f.dst_addr,f.proto,f.service_port'
    elif dst and not src: mode='destination'; select="host(f.src_addr) peer_addr,host(f.src_addr) src_addr,NULL::text dst_addr,f.proto,NULLIF(f.service_port,0) port"; group='f.src_addr,f.proto,f.service_port'
    else: mode='pair'; select="NULL::text peer_addr,host(f.src_addr) src_addr,host(f.dst_addr) dst_addr,f.proto,NULLIF(f.service_port,0) port"; group='f.src_addr,f.dst_addr,f.proto,f.service_port'
    sort_map={'src':'src_addr','dst':'dst_addr','peer':'peer_addr','proto':'proto','port':'port','bytes':'bytes','packets':'packets','flows':'flows'}; sort_col=sort_map.get(sort or 'bytes','bytes'); sort_dir='ASC' if str(order).lower()=='asc' else 'DESC'
    params += [min(max(limit,1),100),max(offset,0)]
    with conn() as c,c.cursor() as cur:
        cur.execute(f"SELECT {select},sum(f.bytes)::bigint bytes,sum(f.packets)::bigint packets,sum(f.flows)::bigint flows,max(f.bucket_start+f.resolution_minutes*interval '1 minute') last_seen FROM flow_stats_conversations_display f WHERE {where} GROUP BY {group} ORDER BY {sort_col} {sort_dir} NULLS LAST LIMIT %s OFFSET %s",params); return {'mode':mode,'rows':cur.fetchall()}

@app.get('/api/statistics/flows/summary/count')
def statistics_flows_summary_count(q:Optional[str]=None,date_from:Optional[datetime]=None,date_to:Optional[datetime]=None,exporter:Optional[str]=None,src:Optional[str]=None,dst:Optional[str]=None,src_port:Optional[int]=None,dst_port:Optional[int]=None,port:Optional[int]=None,proto:Optional[int]=None,interface_exporter:Optional[str]=None,interface_index:Optional[int]=None):
    where,params=build_stats_filter(date_from,date_to,exporter,q,src,dst,src_port,dst_port,port,proto,interface_exporter,interface_index)
    if src and not dst: mode='source'; group='f.dst_addr,f.proto,f.service_port'
    elif dst and not src: mode='destination'; group='f.src_addr,f.proto,f.service_port'
    else: mode='pair'; group='f.src_addr,f.dst_addr,f.proto,f.service_port'
    with conn() as c,c.cursor() as cur:
        cur.execute(f'SELECT count(*)::bigint total FROM (SELECT 1 FROM flow_stats_conversations_display f WHERE {where} GROUP BY {group}) x',params); return {'mode':mode,'total':cur.fetchone()['total']}

@app.get('/api/statistics/conversations')
def statistics_conversations(limit:int=10,offset:int=0,q:Optional[str]=None,date_from:Optional[datetime]=None,date_to:Optional[datetime]=None,exporter:Optional[str]=None,src:Optional[str]=None,dst:Optional[str]=None,src_port:Optional[int]=None,dst_port:Optional[int]=None,port:Optional[int]=None,proto:Optional[int]=None,group_by:str=Query('ip',pattern='^(ip|interface)$'),in_if:Optional[int]=None,out_if:Optional[int]=None):
    where,params=build_stats_filter(date_from,date_to,exporter,q,src,dst,src_port,dst_port,port,proto,in_if=in_if,out_if=out_if); params += [min(max(limit,1),100),max(offset,0)]
    with conn() as c,c.cursor() as cur:
        if group_by=='interface':
            cur.execute(f"""SELECT host(f.exporter) exporter,NULLIF(f.in_if,0) in_if,NULLIF(f.out_if,0) out_if,CASE WHEN nullif(ii.if_alias,'') IS NOT NULL THEN coalesce(nullif(ii.custom_name,''),nullif(ii.if_name,''),nullif(ii.if_descr,''),'ifIndex '||NULLIF(f.in_if,0)::text)||' ('||ii.if_alias||')' ELSE coalesce(nullif(ii.custom_name,''),nullif(ii.if_name,''),nullif(ii.if_descr,''),'ifIndex '||NULLIF(f.in_if,0)::text) END in_if_name,CASE WHEN nullif(oi.if_alias,'') IS NOT NULL THEN coalesce(nullif(oi.custom_name,''),nullif(oi.if_name,''),nullif(oi.if_descr,''),'ifIndex '||NULLIF(f.out_if,0)::text)||' ('||oi.if_alias||')' ELSE coalesce(nullif(oi.custom_name,''),nullif(oi.if_name,''),nullif(oi.if_descr,''),'ifIndex '||NULLIF(f.out_if,0)::text) END out_if_name,coalesce(nullif(e.custom_name,''),nullif(e.hostname,''),host(f.exporter)) device_name,sum(f.bytes)::bigint bytes,sum(f.packets)::bigint packets,sum(f.flows)::bigint flows,max(f.bucket_start+f.resolution_minutes*interval '1 minute') last_seen FROM flow_stats_conversations_display f LEFT JOIN exporters e ON e.ip=f.exporter LEFT JOIN interfaces ii ON ii.exporter=f.exporter AND ii.if_index=NULLIF(f.in_if,0) LEFT JOIN interfaces oi ON oi.exporter=f.exporter AND oi.if_index=NULLIF(f.out_if,0) WHERE {where} GROUP BY f.exporter,f.in_if,f.out_if,ii.custom_name,ii.if_name,ii.if_descr,ii.if_alias,oi.custom_name,oi.if_name,oi.if_descr,oi.if_alias,e.custom_name,e.hostname ORDER BY bytes DESC LIMIT %s OFFSET %s""",params); return cur.fetchall()
        cur.execute(f"SELECT host(f.src_addr) src_addr,host(f.dst_addr) dst_addr,sum(f.bytes)::bigint bytes,sum(f.packets)::bigint packets,sum(f.flows)::bigint flows,min(f.bucket_start) first_seen,max(f.bucket_start+f.resolution_minutes*interval '1 minute') last_seen FROM flow_stats_conversations_display f WHERE {where} GROUP BY f.src_addr,f.dst_addr ORDER BY bytes DESC,f.src_addr,f.dst_addr LIMIT %s OFFSET %s",params); return cur.fetchall()

@app.get('/api/statistics/conversations/count')
def statistics_conversations_count(q:Optional[str]=None,date_from:Optional[datetime]=None,date_to:Optional[datetime]=None,exporter:Optional[str]=None,src:Optional[str]=None,dst:Optional[str]=None,src_port:Optional[int]=None,dst_port:Optional[int]=None,port:Optional[int]=None,proto:Optional[int]=None,group_by:str=Query('ip',pattern='^(ip|interface)$'),in_if:Optional[int]=None,out_if:Optional[int]=None):
    where,params=build_stats_filter(date_from,date_to,exporter,q,src,dst,src_port,dst_port,port,proto,in_if=in_if,out_if=out_if); group='f.exporter,f.in_if,f.out_if' if group_by=='interface' else 'f.src_addr,f.dst_addr'
    with conn() as c,c.cursor() as cur:
        cur.execute(f'SELECT count(*)::bigint total FROM (SELECT 1 FROM flow_stats_conversations_display f WHERE {where} GROUP BY {group}) x',params); return cur.fetchone()

@app.get("/api/flows/series")
def flows_series(
    q: Optional[str] = None,
    hours: Optional[int] = None,
    date_from: Optional[datetime] = None,
    date_to: Optional[datetime] = None,
    exporter: Optional[str] = None,
    src: Optional[str] = None,
    dst: Optional[str] = None,
    src_port: Optional[int] = None,
    dst_port: Optional[int] = None,
    port: Optional[int] = None,
    proto: Optional[int] = None,
    interface: Optional[str] = None,
    interface_exporter: Optional[str] = None,
    interface_index: Optional[int] = None,
):
    clauses, params = build_flow_filter(hours=hours, date_from=date_from, date_to=date_to, exporter=exporter, q=q, src=src, dst=dst, src_port=src_port, dst_port=dst_port, port=port, proto=proto, interface=interface, interface_exporter=interface_exporter, interface_index=interface_index)
    where = " AND ".join(clauses) if clauses else "TRUE"
    with conn() as c, c.cursor() as cur:
        cur.execute(
            f"""SELECT date_trunc('hour', f.received_at)
                         + floor(date_part('minute', f.received_at) / 10) * interval '10 minutes' AS bucket,
                      coalesce(sum(f.bytes),0)::bigint bytes,
                      coalesce(sum(f.packets),0)::bigint packets,
                      coalesce(sum(f.flow_count),0)::bigint flows
                FROM flow_conversations_display f
                LEFT JOIN interfaces ii ON ii.exporter=f.exporter AND ii.if_index=f.in_if
                LEFT JOIN interfaces oi ON oi.exporter=f.exporter AND oi.if_index=f.out_if
                WHERE {where}
                GROUP BY 1 ORDER BY 1""",
            params,
        )
        return cur.fetchall()


@app.get("/api/firewall")
def firewall_events(date_from: Optional[datetime]=None,date_to: Optional[datetime]=None,
                    hours: int=24, exporter: Optional[str]=None, action: Optional[str]=None,
                    q: Optional[str]=Query(None,max_length=200), proto: Optional[int]=None,
                    limit: int=10, offset: int=0, export: bool=False):
    """Explicit exported firewall/forwarding events, not inferred permissions."""
    clauses,params=[],[]
    now=datetime.now(timezone.utc)
    if exporter:
        clauses.append("f.exporter=%s::inet"); params.append(normalize_host(exporter))
    if action:
        clauses.append("f.action=%s"); params.append(action)
    if proto is not None:
        clauses.append("f.proto=%s"); params.append(proto)
    if q:
        clauses.append("concat_ws(' ',host(f.src_addr),host(f.dst_addr),host(f.original_src_addr),host(f.original_dst_addr),host(f.post_nat_src_addr),host(f.post_nat_dst_addr),f.src_port,f.dst_port,f.post_napt_src_port,f.post_napt_dst_port) ILIKE %s")
        params.append('%'+q+'%')
    with conn() as c,c.cursor() as cur:
        oldest=None
        if date_from is None and date_to is not None:
            # Like Traffic: a To-only query starts with the earliest retained
            # matching event before To, not an arbitrary hourly bucket.
            oldest_where=' AND '.join([*clauses,"f.received_at < %s"])
            cur.execute(f"SELECT min(f.received_at) oldest FROM firewall_events_display f WHERE {oldest_where}",
                        [*params,min(utc(date_to),now)])
            oldest=cur.fetchone()['oldest']
        try:
            start,end=chart_window(now,hours,date_from,date_to,oldest)
        except ValueError as exc:
            raise HTTPException(400,str(exc))
        step=chart_step(start,end,int(get_setting("stats_resolution_minutes",5)))
        where=' AND '.join([*clauses,"f.received_at >= %s","f.received_at < %s"])
        params=[*params,start,end]
        base=f"FROM firewall_events_display f WHERE {where}"
        cur.execute(f"""SELECT date_bin(%s::interval,f.received_at,%s::timestamptz) bucket,
            f.action,count(*)::bigint n
            {base} GROUP BY 1,2 ORDER BY 1,2""",[f"{step} minutes",start,*params])
        series,counts,event_types=fill_series(start,end,step,cur.fetchall())
        cur.execute(f"""SELECT f.id,f.received_at,f.flow_time,host(f.exporter) exporter,f.flow_type,
            host(f.src_addr) src_addr,host(f.dst_addr) dst_addr,f.src_port,f.dst_port,f.proto,
            f.in_if,f.out_if,f.bytes,f.packets,f.event_code,f.forwarding_status,f.action,f.nat_event,
            host(f.original_src_addr) original_src_addr,host(f.original_dst_addr) original_dst_addr,
            f.original_src_port,f.original_dst_port,host(f.post_nat_src_addr) post_nat_src_addr,
            host(f.post_nat_dst_addr) post_nat_dst_addr,f.post_napt_src_port,f.post_napt_dst_port
            {base} ORDER BY f.received_at DESC,f.id DESC LIMIT %s OFFSET %s""",
            [*params, min(max(limit,1),10000 if export else 100),max(offset,0)])
        return {'rows':cur.fetchall(),'counts':counts,'total':sum(counts.values()),'series':series,'event_types':event_types,'start':start,'end':end,'step_minutes':step}


@app.get("/api/exporters")
def exporters():
    with conn() as c, c.cursor() as cur:
        cur.execute(
            """SELECT host(e.ip) exporter,e.hostname,e.custom_name,coalesce(nullif(e.custom_name,''),nullif(e.hostname,''),host(e.ip)) display_name,e.sys_descr,e.first_seen,e.last_seen,e.snmp_enabled,e.snmp_version,e.snmp_port,
                      e.snmp_last_poll,e.snmp_last_error,e.snmp_community,(e.snmp_community IS NOT NULL) community_set,
                      coalesce(fs.flows,0)::bigint flows,coalesce(fs.bytes,0)::bigint bytes,
                      coalesce(ic.interfaces,0)::bigint interfaces,
                      (e.last_seen >= now() - interval '5 minutes') active
               FROM exporters e
               LEFT JOIN (SELECT exporter,sum(flows) flows,sum(bytes) bytes FROM flow_agg_exporter_1m GROUP BY exporter) fs ON fs.exporter=e.ip
               LEFT JOIN (SELECT exporter,count(*) interfaces FROM interfaces GROUP BY exporter) ic ON ic.exporter=e.ip
               ORDER BY e.ip ASC"""
        )
        return cur.fetchall()


@app.put("/api/exporters/{exporter}/name")
def update_exporter_name(exporter: str, payload: ExporterNameUpdate):
    exporter = normalize_host(exporter)
    name = (payload.name or "").strip() or None
    with conn() as c, c.cursor() as cur:
        cur.execute("UPDATE exporters SET custom_name=%s WHERE ip=%s::inet RETURNING host(ip) exporter,custom_name,hostname", (name, exporter))
        row = cur.fetchone()
        if not row:
            raise HTTPException(404, "Exporter not found")
    return {"status":"ok", **row, "display_name": name or row.get("hostname") or exporter}


@app.delete("/api/exporters/{exporter}")
async def delete_exporter(exporter: str):
    """Compatibility endpoint: starts an asynchronous purge job."""
    return await _start_exporter_delete_job(exporter)


@app.post("/api/exporters/{exporter}/delete")
async def delete_exporter_post(exporter: str):
    """Compatibility endpoint: starts an asynchronous purge job."""
    return await _start_exporter_delete_job(exporter)


@app.post("/api/exporters/delete")
async def delete_exporter_stable(payload: ExporterDeleteRequest):
    return await _start_exporter_delete_job(payload.exporter)


@app.get("/api/exporters/delete-jobs/{job_id}")
def exporter_delete_job_status(job_id: str, request: Request):
    if getattr(request.state, 'user', {}).get('role') != 'administrator':
        raise HTTPException(403, "Administrator access required")
    job = _job_snapshot(job_id)
    if not job:
        raise HTTPException(404, "Delete job not found")
    return job


async def _start_exporter_delete_job(exporter: str):
    exporter = normalize_host(exporter)
    # Refuse duplicate jobs for the same exporter while one is in progress.
    for existing in EXPORTER_DELETE_JOBS.values():
        if existing.get('exporter') == exporter and existing.get('status') in ('queued', 'running'):
            return existing

    # Validate existence/Idle state before showing a progress dialog in the GUI.
    with conn() as c, c.cursor() as cur:
        cur.execute("SELECT last_seen FROM exporters WHERE ip=%s::inet", (exporter,))
        row = cur.fetchone()
        if not row:
            raise HTTPException(404, "Exporter not found")
        cur.execute("SELECT (last_seen < now() - interval '5 minutes') idle FROM exporters WHERE ip=%s::inet", (exporter,))
        if not cur.fetchone()['idle']:
            raise HTTPException(409, "Exporter is Active. Stop NetFlow export and wait until it becomes Idle before deleting it.")

    job_id = secrets.token_urlsafe(12)
    now = datetime.now(timezone.utc).isoformat()
    EXPORTER_DELETE_JOBS[job_id] = {
        'job_id': job_id,
        'exporter': exporter,
        'status': 'queued',
        'stage': 'Queued',
        'progress': 0,
        'message': 'Delete job queued',
        'created_at': now,
        'updated_at': now,
        'deleted_flows': 0,
    }
    task = asyncio.create_task(_run_exporter_delete_job(job_id, exporter))
    EXPORTER_DELETE_TASKS[job_id] = task
    task.add_done_callback(lambda _t, jid=job_id: EXPORTER_DELETE_TASKS.pop(jid, None))
    return _job_snapshot(job_id)


async def _run_exporter_delete_job(job_id: str, exporter: str):
    try:
        _job_update(job_id, status='running', stage='Checking exporter', progress=3,
                    message='Checking exporter state')
        result = await asyncio.to_thread(_purge_exporter_with_progress, exporter, job_id)
        _job_update(job_id, status='running', stage='Rebuilding statistics', progress=90,
                    message='Rebuilding dashboard statistics')
        await asyncio.to_thread(rebuild_aggregates, True)
        SUMMARY_CACHE['data'] = None
        _job_update(job_id, status='done', stage='Completed', progress=100,
                    message='Exporter and all related data were deleted', result=result,
                    deleted_flows=result.get('deleted_flows', 0))
        print(f"[v0.8.2] Exporter purge completed: {exporter}, {result.get('deleted_flows', 0)} flows removed.", flush=True)
    except Exception as exc:
        _job_fail(job_id, exc)
        print(f"[v0.8.2] Exporter purge failed for {exporter}: {getattr(exc, 'detail', exc)}", flush=True)


def _purge_exporter_with_progress(exporter: str, job_id: str):
    exporter=normalize_host(exporter)
    with psycopg.connect(DB,row_factory=dict_row) as c,c.cursor() as cur:
        cur.execute('SELECT last_seen FROM exporters WHERE ip=%s::inet FOR UPDATE',(exporter,)); row=cur.fetchone()
        if not row: raise HTTPException(404,'Exporter not found')
        cur.execute("SELECT (last_seen < now() - interval '5 minutes') idle FROM exporters WHERE ip=%s::inet",(exporter,))
        if not cur.fetchone()['idle']: raise HTTPException(409,'Exporter became Active. Stop NetFlow export and try again after it becomes Idle.')
        cur.execute('SELECT count(*)::bigint rows,coalesce(sum(flow_count),0)::bigint flows FROM flow_conversations_5m WHERE exporter=%s::inet',(exporter,)); meta=cur.fetchone()
        _job_update(job_id,stage='Deleting conversations',progress=20,message=f"Deleting {int(meta['rows'] or 0):,} aggregated conversation rows")
        cur.execute('DELETE FROM flow_conversations_5m WHERE exporter=%s::inet',(exporter,)); deleted_rows=cur.rowcount
        cur.execute('DELETE FROM flow_stats_conversations_5m WHERE exporter=%s::inet',(exporter,)); deleted_stats_rows=cur.rowcount
        cur.execute('DELETE FROM flow_stats_nat_5m WHERE exporter=%s::inet',(exporter,)); deleted_stats_rows+=cur.rowcount
        cur.execute('DELETE FROM firewall_events WHERE exporter=%s::inet',(exporter,))
        cur.execute("DELETE FROM flow_agg_nat_delta_1m WHERE exporter=%s",(exporter,))
        # Clean legacy raw rows only on upgrades where the old table still exists.
        cur.execute("SELECT to_regclass('public.flows') AS reg")
        if cur.fetchone()['reg'] is not None:
            try: cur.execute('DELETE FROM flows WHERE exporter=%s::inet',(exporter,))
            except Exception: c.rollback()
        _job_update(job_id,stage='Deleting exporter aggregates',progress=65,message='Deleting exporter/interface aggregates')
        cur.execute('DELETE FROM flow_agg_exporter_1m WHERE exporter=%s::inet',(exporter,)); deleted_exporter_agg=cur.rowcount
        cur.execute('DELETE FROM flow_agg_interface_1m WHERE exporter=%s::inet',(exporter,)); deleted_interface_agg=cur.rowcount
        cur.execute('DELETE FROM interfaces WHERE exporter=%s::inet',(exporter,)); deleted_interfaces=cur.rowcount
        cur.execute('DELETE FROM exporters WHERE ip=%s::inet',(exporter,))
        c.commit()
    SUMMARY_CACHE['data']=None
    return {'deleted_flows':int(meta['flows'] or 0),'deleted_conversation_rows':deleted_rows,'deleted_statistics_rows':deleted_stats_rows,'deleted_interfaces':deleted_interfaces,'deleted_exporter_aggregate_rows':deleted_exporter_agg,'deleted_interface_aggregate_rows':deleted_interface_agg}


@app.get("/api/service-labels")
def service_labels():
    """Return the effective service-name catalog used by every GUI table.

    Built-in well-known names are the baseline. Custom Port descriptions
    override them for the same protocol/port without changing stored flow data.
    """
    merged = {(int(proto), int(port)): str(name) for (proto, port), name in COMMON_APPS.items()}
    with conn() as c, c.cursor() as cur:
        cur.execute("SELECT proto,port,description FROM port_descriptions")
        for row in cur.fetchall():
            merged[(int(row['proto']), int(row['port']))] = str(row['description'])
    return [
        {"proto": proto, "port": port, "description": description}
        for (proto, port), description in sorted(merged.items())
    ]


@app.get("/api/port-descriptions")
def list_port_descriptions():
    with conn() as c, c.cursor() as cur:
        cur.execute("""SELECT id,proto,port,description,created_at,updated_at
                       FROM port_descriptions ORDER BY proto,port""")
        rows=cur.fetchall()
        for row in rows:
            row['protocol']=protocol_name(row['proto'])
            row['label']=f"{row['description']} {protocol_name(row['proto'])}/{row['port']}"
        return rows


@app.post("/api/port-descriptions")
def create_port_descriptions(payload: PortDescriptionBulkRequest):
    if not payload.items:
        raise HTTPException(422, "Add at least one port description")
    if len(payload.items) > 500:
        raise HTTPException(422, "Maximum 500 port descriptions per request")
    saved=[]
    with conn() as c, c.cursor() as cur:
        for item in payload.items:
            proto=parse_protocol(item.protocol)
            if proto is None or proto < 0 or proto > 255:
                raise HTTPException(422, f"Unsupported protocol: {item.protocol}")
            description=item.description.strip()
            if not description:
                raise HTTPException(422, "Description cannot be empty")
            cur.execute("""INSERT INTO port_descriptions(proto,port,description) VALUES(%s,%s,%s)
                           ON CONFLICT(proto,port) DO UPDATE SET description=excluded.description,updated_at=now()
                           RETURNING id,proto,port,description,created_at,updated_at""",
                        (proto,item.port,description))
            saved.append(cur.fetchone())
        c.commit()
    return {'status':'ok','saved':len(saved),'items':saved}


@app.put("/api/port-descriptions/{item_id}")
def update_port_description(item_id: int, payload: PortDescriptionUpdateRequest):
    proto=parse_protocol(payload.protocol)
    if proto is None or proto < 0 or proto > 255:
        raise HTTPException(422, f"Unsupported protocol: {payload.protocol}")
    description=payload.description.strip()
    if not description:
        raise HTTPException(422, "Description cannot be empty")
    with conn() as c, c.cursor() as cur:
        try:
            cur.execute("""UPDATE port_descriptions SET proto=%s,port=%s,description=%s,updated_at=now()
                           WHERE id=%s RETURNING id,proto,port,description,created_at,updated_at""",
                        (proto,payload.port,description,item_id))
        except psycopg.errors.UniqueViolation:
            raise HTTPException(409, f"{protocol_name(proto)}/{payload.port} already exists")
        row=cur.fetchone()
        if not row:
            raise HTTPException(404, "Port description not found")
        c.commit()
        return row


@app.delete("/api/port-descriptions/{item_id}")
def delete_port_description(item_id: int):
    with conn() as c, c.cursor() as cur:
        cur.execute("DELETE FROM port_descriptions WHERE id=%s RETURNING id",(item_id,))
        if not cur.fetchone():
            raise HTTPException(404, "Port description not found")
        c.commit()
    return {'status':'ok'}


@app.get("/api/application-name")
def application_name():
    return {"name": get_setting("application_name", "Simple NetFlow Server")}

class ApplicationNameUpdate(BaseModel):
    name: str = Field(min_length=1, max_length=80)

@app.put("/api/settings/application-name")
def update_application_name(payload: ApplicationNameUpdate):
    name = payload.name.strip()
    if not name or any(ord(ch) < 32 for ch in name):
        raise HTTPException(422, "Invalid application name")
    set_setting("application_name", name)
    return {"name": name}

_release_cache = {}
_release_lock = threading.Lock()

@app.get("/api/version-check")
def version_check():
    with _release_lock:
        if _release_cache and time.monotonic() < _release_cache['expires']:
            return _release_cache['result']
        result = {'current': VERSION, 'latest': None, 'status': 'unavailable'}
        try:
            req = urllib.request.Request('https://api.github.com/repos/RyVolodya/simple-netflow-server/releases/latest', headers={'Accept':'application/vnd.github+json','User-Agent':'Simple-NetFlow-Server'})
            with urllib.request.urlopen(req, timeout=5) as response:
                release = json.load(response)
            tag = release.get('tag_name', '')
            match = re.fullmatch(r'(?:v\.?)?(\d+\.\d+\.\d+)', tag)
            if not match or release.get('prerelease') or release.get('draft'):
                raise ValueError(f'Invalid stable release tag: {tag!r}')
            latest = match.group(1)
            remote = tuple(map(int, latest.split('.')))
            current = tuple(map(int, VERSION.split('.')))
            status = 'update_available' if remote > current else 'ahead_of_stable_release' if remote < current else 'up_to_date'
            result.update(latest=latest, status=status)
        except Exception as exc:
            logging.getLogger('uvicorn.error').warning('GitHub version check failed: %s', exc)
        _release_cache.update(result=result, expires=time.monotonic() + (3600 if result['latest'] else 300))
        return result

@app.get("/api/settings")
def settings():
    raw=detailed_retention_hours()
    stats_days=max(1,int(get_setting('stats_retention_days',DEFAULT_STATS_RETENTION_DAYS)))
    return {"firewall_retention_days":int(get_setting("firewall_retention_days",30)),"raw_retention_total_hours":raw,"stats_retention_days":stats_days,"stats_resolution_minutes":int(get_setting("stats_resolution_minutes",5)),"dns_servers":[v for v in dns_configuration().values() if v],"dns_configuration":dns_configuration(),"dns_resolution_enabled":get_setting('dns_resolution_enabled','false').lower()=='true',"dns_local_resolution_enabled":get_setting('dns_local_resolution_enabled','true').lower()=='true',"nat_resolution_enabled":get_setting("nat_resolution_enabled","false").lower()=="true",**storage_breakdown()}

@app.put("/api/settings/nat-resolution")
async def update_nat_resolution(request: Request):
    try:
        payload = await request.json()
    except Exception:
        raise HTTPException(400, "Invalid JSON request body")
    if not isinstance(payload, dict) or type(payload.get("enabled")) is not bool:
        raise HTTPException(422, "enabled must be a boolean")
    enabled = payload["enabled"]
    set_setting("nat_resolution_enabled", "true" if enabled else "false")
    SUMMARY_CACHE["data"]=None
    return {"status": "ok", "nat_resolution_enabled": enabled}


@app.put("/api/settings/retention")
async def update_retention(request: Request):
    try: payload=await request.json()
    except Exception: raise HTTPException(400,"Invalid JSON request body")
    try: raw=int(payload.get('raw_hours')); stats_days=int(payload.get('stats_days'))
    except Exception: raise HTTPException(422,"Invalid retention values")
    if raw not in (1,3,6,12,24): raise HTTPException(422,"Detailed conversations retention must be 1, 3, 6, 12 or 24 hours")
    if not 1 <= stats_days <= 3650: raise HTTPException(422,"Statistics retention must be between 1 and 3650 days")
    resolution=payload.get('stats_resolution_minutes',int(get_setting('stats_resolution_minutes',5)))
    if type(resolution) is not int or resolution not in (5,10,20,30,60): raise HTTPException(422,"Invalid statistics resolution")
    firewall_days=payload.get('firewall_retention_days',int(get_setting('firewall_retention_days',30)))
    if type(firewall_days) is not int or not 1<=firewall_days<=3650: raise HTTPException(422,"Firewall retention must be between 1 and 3650 days")
    with conn() as c, c.transaction(), c.cursor() as cur:
        for key,value in [('firewall_retention_days',firewall_days),('raw_retention_hours',raw),('stats_retention_days',stats_days),('stats_resolution_minutes',resolution)]:
            cur.execute("INSERT INTO app_settings(key,value) VALUES(%s,%s) ON CONFLICT(key) DO UPDATE SET value=excluded.value,updated_at=now()",(key,str(value)))
    return {"status":"ok","firewall_retention_days":firewall_days,"raw_retention_total_hours":raw,"stats_retention_days":stats_days,"stats_resolution_minutes":resolution}


@app.get("/api/exporters/{exporter}")
def exporter_detail(exporter: str):
    exporter = normalize_host(exporter)
    with conn() as c, c.cursor() as cur:
        cur.execute(
            """SELECT host(e.ip) exporter,e.hostname,e.custom_name,coalesce(nullif(e.custom_name,''),nullif(e.hostname,''),host(e.ip)) display_name,e.sys_descr,e.first_seen,e.last_seen,e.snmp_enabled,e.snmp_version,e.snmp_port,
                      e.snmp_last_poll,e.snmp_last_error,e.snmp_community,(e.snmp_community IS NOT NULL) community_set,
                      (e.last_seen >= now() - interval '5 minutes') active
               FROM exporters e WHERE e.ip=%s::inet""",
            (exporter,),
        )
        row = cur.fetchone()
        if not row:
            raise HTTPException(404, "Exporter not found")
        return row


@app.get("/api/exporters/{exporter}/interfaces")
def exporter_interfaces(exporter: str):
    exporter = normalize_host(exporter)
    with conn() as c, c.cursor() as cur:
        cur.execute(
            """SELECT if_index,if_name,if_descr,if_alias,custom_name,if_speed,admin_status,oper_status,updated_at
               FROM interfaces WHERE exporter=%s::inet ORDER BY if_index""",
            (exporter,),
        )
        return cur.fetchall()


@app.get("/api/exporter")
def exporter_detail_fixed(exporter: str):
    return exporter_detail(exporter)


@app.get("/api/interfaces")
def interfaces_fixed(exporter: Optional[str] = None):
    exporter = normalize_host(exporter) if exporter else None
    with conn() as c, c.cursor() as cur:
        if exporter:
            cur.execute(
                """WITH observed AS (
                       SELECT exporter,if_index FROM flow_agg_interface_1m WHERE exporter=%s::inet
                       UNION
                       SELECT exporter,if_index FROM flow_agg_interface_1m WHERE exporter=%s::inet
                   ), all_if AS (
                       SELECT exporter,if_index FROM observed
                       UNION
                       SELECT exporter,if_index FROM interfaces WHERE exporter=%s::inet
                   )
                   SELECT host(a.exporter) exporter,e.hostname,e.custom_name,coalesce(nullif(e.custom_name,''),nullif(e.hostname,''),host(a.exporter)) display_name,a.if_index,i.if_name,i.if_descr,i.if_alias,i.custom_name,i.if_speed,i.admin_status,i.oper_status,i.updated_at
                   FROM all_if a
                   LEFT JOIN interfaces i ON i.exporter=a.exporter AND i.if_index=a.if_index
                   LEFT JOIN exporters e ON e.ip=a.exporter
                   ORDER BY a.if_index""",
                (exporter, exporter, exporter),
            )
        else:
            cur.execute(
                """WITH observed AS (
                       SELECT exporter,if_index FROM flow_agg_interface_1m
                       UNION
                       SELECT exporter,if_index FROM flow_agg_interface_1m
                   ), all_if AS (
                       SELECT exporter,if_index FROM observed
                       UNION
                       SELECT exporter,if_index FROM interfaces
                   )
                   SELECT host(a.exporter) exporter,e.hostname,e.custom_name,coalesce(nullif(e.custom_name,''),nullif(e.hostname,''),host(a.exporter)) display_name,a.if_index,i.if_name,i.if_descr,i.if_alias,i.custom_name,i.if_speed,i.admin_status,i.oper_status,i.updated_at
                   FROM all_if a
                   LEFT JOIN interfaces i ON i.exporter=a.exporter AND i.if_index=a.if_index
                   LEFT JOIN exporters e ON e.ip=a.exporter
                   ORDER BY COALESCE(NULLIF(e.custom_name,''),NULLIF(e.hostname,''),host(a.exporter)),a.if_index"""
            )
        return cur.fetchall()


@app.put("/api/exporters/{exporter}/interfaces/{if_index}/name")
def update_interface_name(exporter: str, if_index: int, payload: InterfaceNameUpdate):
    exporter=normalize_host(exporter); name=(payload.name or "").strip() or None
    with conn() as c,c.cursor() as cur:
        cur.execute("""INSERT INTO interfaces(exporter,if_index,custom_name) VALUES(%s::inet,%s,%s)
                       ON CONFLICT(exporter,if_index) DO UPDATE SET custom_name=EXCLUDED.custom_name,updated_at=now()
                       RETURNING if_index,custom_name""",(exporter,if_index,name))
        row=cur.fetchone()
    return {"status":"ok","exporter":exporter,**row}

@app.get("/api/ip-names")
def list_ip_names():
    with conn() as c,c.cursor() as cur:
        cur.execute("SELECT host(ip) ip,name,updated_at FROM ip_names ORDER BY ip")
        return cur.fetchall()

@app.post("/api/ip-names")
def save_ip_name(payload: IpNameUpdate):
    ip=normalize_host(payload.ip); name=payload.name.strip()
    with conn() as c,c.cursor() as cur:
        cur.execute("""INSERT INTO ip_names(ip,name) VALUES(%s::inet,%s)
                       ON CONFLICT(ip) DO UPDATE SET name=EXCLUDED.name,updated_at=now()""",(ip,name))
    return {"status":"ok","ip":ip,"name":name}

@app.delete("/api/ip-names/{ip}")
def delete_ip_name(ip: str):
    ip=normalize_host(ip)
    with conn() as c,c.cursor() as cur: cur.execute("DELETE FROM ip_names WHERE ip=%s::inet",(ip,))
    return {"status":"ok"}

@app.put("/api/settings/dns-resolution")
async def set_dns_resolution(request: Request):
    try: payload=await request.json()
    except Exception: raise HTTPException(400,'Invalid JSON request body')
    if not isinstance(payload,dict) or not any(k in payload for k in ('enabled','local_enabled')):
        raise HTTPException(400,'Missing DNS resolution setting')
    for key in ('enabled','local_enabled'):
        if key in payload and not isinstance(payload[key],bool):
            raise HTTPException(400,'DNS resolution settings must be boolean')
    for key,setting in (('enabled','dns_resolution_enabled'),('local_enabled','dns_local_resolution_enabled')):
        if key in payload: set_setting(setting,'true' if payload[key] else 'false')
    return {"status":"ok","dns_resolution_enabled":get_setting('dns_resolution_enabled','false').lower()=='true',"dns_local_resolution_enabled":get_setting('dns_local_resolution_enabled','true').lower()=='true'}

_LOCAL_PTR_NETWORKS=tuple(ipaddress.ip_network(n) for n in ('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16','fc00::/7'))

def ptr_lookup_allowed(obj, local_enabled, global_enabled):
    if obj.version==6 and obj.ipv4_mapped is not None:
        obj=obj.ipv4_mapped
    if any(obj.version==n.version and obj in n for n in _LOCAL_PTR_NETWORKS):
        return local_enabled
    return global_enabled and obj.is_global and not obj.is_multicast and not obj.is_reserved


@app.get("/api/ip-labels")
def ip_labels(ips: str = Query(default="", max_length=10000)):
    requested=[]
    for raw in ips.split(',')[:100]:
        raw=raw.strip()
        if not raw: continue
        try: requested.append(str(ipaddress.ip_address(raw)))
        except ValueError: pass
    if not requested: return {}
    enabled=get_setting('dns_resolution_enabled','false').lower()=='true'
    local_enabled=get_setting('dns_local_resolution_enabled','true').lower()=='true'
    out={}
    with conn() as c,c.cursor() as cur:
        cur.execute("SELECT host(ip) ip,name FROM ip_names WHERE ip = ANY(%s::inet[])",(requested,))
        manual={r['ip']:r['name'] for r in cur.fetchall()}
        for ip in requested:
            if ip in manual: out[ip]={"name":manual[ip],"source":"manual"}; continue
            obj=ipaddress.ip_address(ip)
            if not ptr_lookup_allowed(obj,local_enabled,enabled): continue
            cur.execute("SELECT hostname,resolved_at FROM dns_cache WHERE ip=%s::inet",(ip,)); cached=cur.fetchone()
            if cached and cached['resolved_at'] > datetime.now(timezone.utc)-timedelta(hours=24):
                if cached['hostname']: out[ip]={"name":cached['hostname'],"source":"dns"}
                continue
            hostname=None
            try: hostname=socket.gethostbyaddr(ip)[0].rstrip('.')
            except Exception: pass
            cur.execute("""INSERT INTO dns_cache(ip,hostname,resolved_at) VALUES(%s::inet,%s,now())
                           ON CONFLICT(ip) DO UPDATE SET hostname=EXCLUDED.hostname,resolved_at=now()""",(ip,hostname))
            if hostname: out[ip]={"name":hostname,"source":"dns"}
    return out

@app.get("/api/snmp/config")
def snmp_config_get(exporter: str):
    return exporter_detail(exporter)


@app.post("/api/snmp/config")
def snmp_config_save(payload: SnmpConfigRequest):
    data = SnmpUpdate(enabled=payload.enabled, version=payload.version, community=payload.community, port=payload.port)
    return update_snmp(payload.exporter, data)


@app.post("/api/snmp/poll")
def snmp_poll_fixed(payload: SnmpPollRequest):
    return perform_snmp_poll(payload.exporter)


@app.put("/api/exporters/{exporter}/snmp")
def update_snmp(exporter: str, payload: SnmpUpdate):
    exporter = normalize_host(exporter)
    if payload.version != "2c":
        raise HTTPException(400, "This release supports SNMP v2c only")
    with conn() as c, c.cursor() as cur:
        cur.execute(
            """UPDATE exporters SET snmp_enabled=%s,snmp_version=%s,snmp_community=COALESCE(%s,snmp_community),snmp_port=%s
               WHERE ip=%s::inet""",
            (payload.enabled, payload.version, payload.community or None, payload.port, exporter),
        )
        if cur.rowcount == 0:
            raise HTTPException(404, "Exporter not found")
    return {"status": "ok"}


@app.post("/api/exporters/{exporter}/snmp")
def update_snmp_post(exporter: str, payload: SnmpUpdate):
    return update_snmp(exporter, payload)


def snmp_agent(host, port):
    host = normalize_host(host)
    if ":" in host:
        return f"udp6:[{host}]:{port}"
    return f"udp:{host}:{port}"


def snmp_cmd(args, timeout=15):
    try:
        p = subprocess.run(args, text=True, capture_output=True, timeout=timeout, check=False)
    except subprocess.TimeoutExpired:
        raise RuntimeError("SNMP request timed out")
    if p.returncode != 0:
        msg = (p.stderr or p.stdout or "SNMP request failed").strip().splitlines()[-1]
        raise RuntimeError(msg[:400])
    return p.stdout


def parse_scalar(text):
    if " = " in text:
        text = text.split(" = ", 1)[1]
    text = re.sub(r"^[A-Z0-9-]+:\s*", "", text.strip())
    if text.startswith('"') and text.endswith('"'):
        text = text[1:-1]
    return text.strip()


def walk_indexed(host, port, community, oid):
    out = snmp_cmd(["snmpwalk", "-v2c", "-c", community, "-On", "-t", "2", "-r", "1", snmp_agent(host, port), oid], timeout=25)
    result = {}
    base = oid.strip(".")
    for line in out.splitlines():
        m = re.match(r"\.?(\d+(?:\.\d+)*)\s*=\s*(.*)$", line.strip())
        if not m:
            continue
        full_oid, value = m.groups()
        if not full_oid.startswith(base + "."):
            continue
        try:
            idx = int(full_oid.rsplit(".", 1)[1])
        except ValueError:
            continue
        result[idx] = parse_scalar(value)
    return result


def int_from_snmp(v):
    if v is None:
        return None
    m = re.search(r"(-?\d+)", str(v))
    return int(m.group(1)) if m else None


def perform_snmp_poll(exporter):
    exporter = normalize_host(exporter)
    with conn() as c, c.cursor() as cur:
        cur.execute("SELECT snmp_enabled,snmp_version,snmp_community,snmp_port FROM exporters WHERE ip=%s::inet", (exporter,))
        cfg = cur.fetchone()
    if not cfg:
        raise HTTPException(404, "Exporter not found")
    if not cfg["snmp_enabled"] or not cfg["snmp_community"]:
        raise HTTPException(400, "SNMP is not configured for this exporter")
    community = cfg["snmp_community"]
    port = cfg["snmp_port"] or 161
    try:
        name_out = snmp_cmd(["snmpget", "-v2c", "-c", community, "-Oqv", "-t", "2", "-r", "1", snmp_agent(exporter, port), "1.3.6.1.2.1.1.5.0"])
        descr_out = snmp_cmd(["snmpget", "-v2c", "-c", community, "-Oqv", "-t", "2", "-r", "1", snmp_agent(exporter, port), "1.3.6.1.2.1.1.1.0"])
        hostname = parse_scalar(name_out)
        sys_descr = parse_scalar(descr_out)
        names = walk_indexed(exporter, port, community, "1.3.6.1.2.1.31.1.1.1.1")
        descrs = walk_indexed(exporter, port, community, "1.3.6.1.2.1.2.2.1.2")
        aliases = walk_indexed(exporter, port, community, "1.3.6.1.2.1.31.1.1.1.18")
        speeds = walk_indexed(exporter, port, community, "1.3.6.1.2.1.31.1.1.1.15")
        old_speeds = walk_indexed(exporter, port, community, "1.3.6.1.2.1.2.2.1.5")
        admin = walk_indexed(exporter, port, community, "1.3.6.1.2.1.2.2.1.7")
        oper = walk_indexed(exporter, port, community, "1.3.6.1.2.1.2.2.1.8")
        indices = sorted(set(names) | set(descrs) | set(aliases) | set(speeds) | set(old_speeds))
        with conn() as c, c.cursor() as cur:
            cur.execute("UPDATE exporters SET hostname=%s,sys_descr=%s,snmp_last_poll=now(),snmp_last_error=NULL WHERE ip=%s::inet", (hostname, sys_descr, exporter))
            for idx in indices:
                high_mbps = int_from_snmp(speeds.get(idx))
                speed = high_mbps * 1_000_000 if high_mbps and high_mbps > 0 else int_from_snmp(old_speeds.get(idx))
                cur.execute(
                    """INSERT INTO interfaces(exporter,if_index,if_name,if_descr,if_alias,if_speed,admin_status,oper_status,updated_at)
                       VALUES(%s::inet,%s,%s,%s,%s,%s,%s,%s,now())
                       ON CONFLICT(exporter,if_index) DO UPDATE SET
                         if_name=excluded.if_name,if_descr=excluded.if_descr,if_alias=excluded.if_alias,if_speed=excluded.if_speed,
                         admin_status=excluded.admin_status,oper_status=excluded.oper_status,updated_at=now()""",
                    (exporter, idx, names.get(idx), descrs.get(idx), aliases.get(idx), speed, int_from_snmp(admin.get(idx)), int_from_snmp(oper.get(idx))),
                )
        return {"status": "ok", "hostname": hostname, "sys_descr": sys_descr, "interfaces": len(indices)}
    except HTTPException:
        raise
    except Exception as e:
        with conn() as c, c.cursor() as cur:
            cur.execute("UPDATE exporters SET snmp_last_poll=now(),snmp_last_error=%s WHERE ip=%s::inet", (str(e)[:500], exporter))
        raise HTTPException(502, f"SNMP poll failed: {e}")


@app.post("/api/exporters/{exporter}/snmp/poll")
def snmp_poll(exporter: str):
    return perform_snmp_poll(exporter)
