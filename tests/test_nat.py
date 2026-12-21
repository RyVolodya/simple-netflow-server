"""Standard-library tests; no Docker / PostgreSQL needed."""
import ast
import asyncio
import hashlib
import pathlib
import sys
import types
import unittest
from collections import defaultdict
from datetime import datetime, timezone

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))
from app.nat import prefer_internal_endpoints, nat_metadata, firewall_metadata
from app.nat_schema import NAT_COLUMNS, EVENT_COLUMNS, schema


class TestNAT(unittest.TestCase):
    def flow(self, **kw):
        return dict(flow_type="IPFIX", src_addr="198.51.100.4",
                    dst_addr="203.0.113.1", src_port=56000, dst_port=8443,
                    proto=6, bytes=123, packets=3, exporter="192.168.9.1",
                    in_if=2, out_if=3, **kw)

    def test_dnat(self):
        f = self.flow(post_nat_dst_v4="192.168.1.20", post_napt_dst_port=443)
        r = prefer_internal_endpoints(f)
        self.assertEqual((r["src_addr"], r["dst_addr"], r["dst_port"]),
                         (f["src_addr"], "192.168.1.20", 443))
        self.assertEqual((f["dst_addr"], f["dst_port"]), ("203.0.113.1", 8443))
        for key in ("bytes", "packets", "exporter", "in_if", "out_if", "proto"):
            self.assertEqual(r[key], f[key])

    def test_snat_preserves_internal_source(self):
        f = self.flow(post_nat_src_v4="203.0.113.1", post_napt_src_port=60200)
        f["src_addr"] = "10.1.1.18"
        self.assertEqual(prefer_internal_endpoints(f), f)

    def test_snat_return(self):
        f = self.flow(post_nat_dst_v4="10.1.1.18", post_napt_dst_port=56000)
        r = prefer_internal_endpoints(f)
        self.assertEqual((r["dst_addr"], r["dst_port"]), ("10.1.1.18", 56000))

    def test_translated_source(self):
        f = self.flow(post_nat_src_v4="172.16.0.12", post_napt_src_port=443)
        r = prefer_internal_endpoints(f)
        self.assertEqual((r["src_addr"], r["src_port"]), ("172.16.0.12", 443))

    def test_private_to_private_hairpin(self):
        f = self.flow(post_nat_src_v4="192.168.1.1", post_nat_dst_v4="192.168.1.20")
        f["src_addr"] = "192.168.1.10"
        f["dst_addr"] = "192.168.1.1"
        r = prefer_internal_endpoints(f)
        self.assertEqual((r["src_addr"], r["dst_addr"]), ("192.168.1.10", "192.168.1.20"))

    def test_ipv6_and_placeholder(self):
        f = self.flow(post_nat_dst_v4="0.0.0.0", post_nat_dst_v6="fd12::20")
        f["dst_addr"] = "2001:db8::1"
        self.assertEqual(prefer_internal_endpoints(f)["dst_addr"], "fd12::20")

    def test_dual_nat(self):
        f = self.flow(post_nat_src_v4="10.1.1.21", post_nat_dst_v4="192.168.1.20")
        r = prefer_internal_endpoints(f)
        self.assertEqual((r["src_addr"], r["dst_addr"]), ("10.1.1.21", "192.168.1.20"))

    def test_cgn(self):
        f = self.flow(post_nat_dst_v4="100.64.1.2")
        self.assertEqual(prefer_internal_endpoints(f)["dst_addr"], "100.64.1.2")

    def test_invalid_missing_public_and_ambiguous(self):
        for value in (None, "", "0.0.0.0", "::", "invalid", "8.8.8.8", "127.0.0.1", "224.1.1.1", "fe80::1"):
            with self.subTest(value=value):
                f = self.flow(post_nat_dst_v4=value, post_napt_dst_port=443)
                self.assertEqual(prefer_internal_endpoints(f), f)
        f = self.flow(post_nat_dst_v4="192.168.1.20", post_nat_dst_v6="fd00::20")
        self.assertEqual(prefer_internal_endpoints(f), f)

    def test_missing_bad_port(self):
        for port in (None, "", 0, 65536, -1, True, 2.5):
            with self.subTest(port=port):
                f = self.flow(post_nat_dst_v4="192.168.1.20", post_napt_dst_port=port)
                r = prefer_internal_endpoints(f)
                self.assertEqual((r["dst_addr"], r["dst_port"]), ("192.168.1.20", 8443))

    def test_napt_only_when_post_address_known(self):
        f = self.flow(post_nat_dst_v4="192.168.1.20", post_napt_dst_port=443)
        f["dst_addr"] = "192.168.1.20"
        self.assertEqual(prefer_internal_endpoints(f)["dst_port"], 443)
        f.pop("post_nat_dst_v4")
        self.assertEqual(prefer_internal_endpoints(f), f)

    def test_other_protocols_unchanged(self):
        for version in ("NETFLOW_V5", "SFLOW_5", ""):
            f = self.flow(post_nat_dst_v4="192.168.1.20")
            f["flow_type"] = version
            self.assertEqual(prefer_internal_endpoints(f), f)


# Exercise the exact production batch function without connecting to a real DB.
# Capture the SQL-bound values, not a separately reimplemented aggregator.
class FakeDatabase:
    def __init__(self):
        self.rows = {}
        self.committed = False
        self.offset = None

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        pass

    def cursor(self):
        return self

    def executemany(self, sql, rows):
        table = sql.split("INSERT INTO ", 1)[1].split("(", 1)[0].strip()
        self.rows[table] = list(rows)
        if table == "flow_conversations_5m":
            self.columns = sql.split("INSERT INTO ", 1)[1].split("(", 1)[1].split(")", 1)[0].split(",")

    def execute(self, sql, params):
        if "app_settings" in sql:
            self.offset = params

    def commit(self):
        self.committed = True


class TestAggregation(unittest.TestCase):
    def load_functions(self, enabled, db):
        tree = ast.parse((ROOT / "backend/app/main.py").read_text())
        wanted = {"normalize_flow", "ip_from", "as_int", "ns_to_dt", "parse_protocol",
                  "_bucket_minute", "_bucket_5m", "_service_endpoint",
                  "_conversation_key", "insert_flow_batch", "update_nat_resolution"}
        constants = {"PROTOCOL_NUMBERS", "COMMON_APPS"}
        selected = []
        for n in tree.body:
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name in wanted:
                n.decorator_list = []
                selected.append(n)
            elif isinstance(n, ast.Assign) and any(isinstance(t, ast.Name) and t.id in constants for t in n.targets):
                selected.append(n)
        import ipaddress
        ns = dict(ipaddress=ipaddress, datetime=datetime, timezone=timezone,
                  hashlib=hashlib, defaultdict=defaultdict, prefer_internal_endpoints=prefer_internal_endpoints,
                  nat_metadata=nat_metadata, firewall_metadata=firewall_metadata, NAT_COLUMNS=NAT_COLUMNS, EVENT_COLUMNS=EVENT_COLUMNS,
                  psycopg=types.SimpleNamespace(connect=lambda *a, **k: db),
                  DB="test", dict_row=None, get_setting=lambda key, default: str(enabled).lower()
                  if key == "nat_resolution_enabled" else default,
                  Request=object)
        exec(compile(ast.Module(body=selected, type_ignores=[]), "<production-functions>", "exec"), ns)
        return ns

    def test_aggregation_and_switch(self):
        for enabled in (False, True):
            with self.subTest(enabled=enabled):
                db = FakeDatabase()
                ns = self.load_functions(enabled, db)
                now = datetime.now(timezone.utc)
                raw = dict(type="IPFIX", sampler_address="10.0.0.1",
                           src_addr="198.51.100.4", dst_addr="203.0.113.1",
                           src_port=55000, dst_port=8443, proto="TCP", bytes=123,
                           packets=4, in_if=1, out_if=2,
                           post_nat_dst_v4="192.168.1.20", post_napt_dst_port=443)
                rows = [ns["normalize_flow"](raw) for _ in range(2)]
                for row in rows:
                    row["received_at"] = now
                self.assertEqual(ns["insert_flow_batch"](rows, "flow_spool_offset", 42), 2)
                self.assertTrue(db.committed)
                self.assertEqual(db.offset, ("flow_spool_offset", "42"))
                dst = raw["dst_addr"]
                port = 8443
                detail = dict(zip(db.columns, db.rows["flow_conversations_5m"][0]))
                self.assertEqual((detail["dst_addr"], detail["service_port"], detail["bytes"], detail["flow_count"]),
                                 (dst, port, 246, 2))
                self.assertEqual((detail["post_nat_dst_addr"],detail["nat_dst_addr"],detail["nat_service_port"]),("192.168.1.20","192.168.1.20",443))
                history = db.rows["flow_stats_nat_5m"][0]
                self.assertEqual((history[4], history[6], history[-3:]), (dst, port, (246, 8, 2)))
                self.assertEqual(db.rows["flow_agg_dst_1m"][0][1:], (dst, 246, 8, 2))
                deltas = db.rows["flow_agg_nat_delta_1m"]
                self.assertEqual(sum(r[-3] for r in deltas),0)
                self.assertIn(("dst","192.168.1.20",246,8,2),[r[2:] for r in deltas])
                self.assertEqual(db.rows["flow_agg_total_1m"][0][1:], (246, 8, 2))
                self.assertEqual(rows[0]["dst_addr"], raw["dst_addr"])


    def test_event_only(self):
        db=FakeDatabase()
        ns=self.load_functions(False,db)
        r=ns["normalize_flow"](dict(type="NETFLOW_V9",sampler_address="10.0.0.1",
            src_addr="198.51.100.1",dst_addr="203.0.113.1",proto=6,
            legacy_firewall_event=3,legacy_nat_dst="192.168.1.2"))
        self.assertEqual(ns["insert_flow_batch"]([r],"flow_spool_offset",10),1)
        self.assertFalse(db.rows["flow_conversations_5m"])
        self.assertNotIn("flow_agg_total_1m",db.rows)
        row=dict(zip((*EVENT_COLUMNS[1:],*NAT_COLUMNS),db.rows["firewall_events"][0]))
        self.assertEqual((row["action"],row["dst_addr"],row["nat_dst_addr"]),("Denied","203.0.113.1","192.168.1.2"))

    def test_v9_aliases_and_firewall(self):
        r=dict(flow_type="NETFLOW_V9",src_addr="8.8.8.8",dst_addr="203.0.113.1",
            src_port=56000,dst_port=8443,proto=6,legacy_nat_dst="10.1.2.3",
            legacy_napt_dst_port=443,legacy_firewall_event=3)
        self.assertEqual(prefer_internal_endpoints(r)["dst_addr"],"10.1.2.3")
        self.assertEqual(prefer_internal_endpoints(r)["dst_port"],443)
        self.assertEqual(firewall_metadata(r)["action"],"Denied")
        self.assertIsNone(firewall_metadata(dict(flow_type="IPFIX")))
        self.assertEqual(firewall_metadata(dict(flow_type="IPFIX",forwarding_status=64))["action"],"Forwarded")
        self.assertEqual(firewall_metadata(dict(flow_type="IPFIX",forwarding_status=128))["action"],"Dropped")
        self.assertEqual(firewall_metadata(dict(flow_type="IPFIX",firewall_event=99))["action"],"Unknown event")

    def test_additive_schema(self):
        sql=schema().upper()
        self.assertNotIn("DROP TABLE",sql)
        self.assertNotIn("TRUNCATE",sql)
        self.assertIn("UNION ALL SELECT",sql)
        self.assertIn("NAT_RESOLUTION_ENABLED",sql)


if __name__ == "__main__":
    unittest.main()
