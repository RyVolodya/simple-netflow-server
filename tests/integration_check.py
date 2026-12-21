"""Run inside the backend container after tests/collector_smoke.py."""
import time
from app.main import conn, set_setting
from app.nat_schema import schema

target=['203.0.113.101','203.0.113.102','203.0.113.103']
with conn() as db,db.cursor() as c:
    for _ in range(60):
        c.execute("SELECT count(*) n FROM flow_conversations_5m WHERE host(dst_addr)=ANY(%s)",(target,))
        n=c.fetchone()['n']
        db.commit()
        if n==3: break
        time.sleep(2)
    assert n==3, f"Expected three decoded records, got {n}"
    # A second migration must be harmless and preserve history + old marker.
    c.execute(schema()); db.commit()
    for enabled in (False,True,False):
        set_setting('nat_resolution_enabled',str(enabled).lower())
        expected=['10.90.0.1','10.90.0.2','10.90.0.3'] if enabled else target
        c.execute("SELECT host(dst_addr) addr,dst_port,bytes FROM flow_conversations_display WHERE host(original_dst_addr)=ANY(%s) ORDER BY original_dst_addr",(target,))
        rows=c.fetchall()
        assert [x['addr'] for x in rows]==expected,rows
        assert all(x['dst_port']==(443 if enabled else 8443) and x['bytes']==123 for x in rows),rows
        c.execute("SELECT host(dst_addr) addr,sum(bytes) total FROM flow_stats_conversations_display WHERE host(dst_addr)=ANY(%s) GROUP BY dst_addr ORDER BY dst_addr",(expected,))
        assert [x['addr'] for x in c.fetchall()]==expected
        c.execute("SELECT sum(bytes) n FROM flow_agg_dst_display WHERE host(dst_addr)=ANY(%s)",(expected,))
        assert c.fetchone()['n']==369
        c.execute("SELECT count(*) n FROM firewall_events_display WHERE host(dst_addr)=ANY(%s) AND action='Denied'",(expected,))
        assert c.fetchone()['n']==3
        c.execute("SELECT value FROM app_settings WHERE key='v0846_test_marker'")
        assert c.fetchone()['value']=='preserve-me'
        db.commit()
    c.execute("SELECT bytes FROM flow_conversations_5m WHERE conv_key='v0846-test'")
    assert c.fetchone()['bytes']==321
print('Collector decoding, idempotent migration, original/effective addresses, history, dashboard totals and firewall events passed.')

# Compare chart points against the real decoded events in a 1-hour window.
from app.main import firewall_events
r=firewall_events(hours=1,q=None,limit=10)
assert (r['end']-r['start']).total_seconds()==3600
assert r['step_minutes']==5
assert len(r['series'])==13
assert r['series'][0]['bucket']==r['start'] and r['series'][-1]['bucket']==r['end']
assert sum(p['n'] or 0 for p in r['series'])==r['total']
assert sum(p['blocked'] or 0 for p in r['series'])==r['counts'].get('Denied',0)+r['counts'].get('Dropped',0)
print('Firewall chart range, zero-filled buckets and totals passed.')

assert 'Denied' in r['event_types']
for event in r['event_types']:
    assert sum(p['events'][event] or 0 for p in r['series'])==r['counts'].get(event,0)
print('Individual firewall series totals passed.')
