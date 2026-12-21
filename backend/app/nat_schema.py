"""Additive PostgreSQL migration for v0.9.0."""
NAT_COLUMNS = {
    'post_nat_src_addr':'inet', 'post_nat_dst_addr':'inet',
    'post_napt_src_port':'integer', 'post_napt_dst_port':'integer',
    'nat_src_addr':'inet', 'nat_dst_addr':'inet',
    'nat_src_port':'integer', 'nat_dst_port':'integer',
    'nat_service_port':'integer', 'nat_service_side':'text',
}
ENABLED = "(SELECT COALESCE((SELECT lower(value)='true' FROM app_settings WHERE key='nat_resolution_enabled'),false))"
DETAIL_COLUMNS = ('id bucket_start conv_key first_seen last_seen received_at flow_time exporter flow_type src_addr dst_addr src_port dst_port proto bytes packets flow_count in_if out_if src_as dst_as src_country dst_country sampling_rate tcp_flags service_port service_side').split()
HISTORY_COLUMNS = ('bucket_start resolution_minutes exporter src_addr dst_addr proto service_port service_side in_if out_if bytes packets flows').split()
EVENT_COLUMNS = ('id received_at flow_time exporter flow_type src_addr dst_addr src_port dst_port proto in_if out_if bytes packets event_code forwarding_status action nat_event').split()

def display_columns(cols, history=False):
    result=[]
    for col in cols:
        if col in ('src_addr','dst_addr','src_port','dst_port','service_port','service_side'):
            expr=f"nat_{col}"
            if history and col=='service_port': expr=f"coalesce({expr},0)"
            if history and col=='service_side': expr=f"coalesce({expr},'')"
            result.append(f"CASE WHEN {ENABLED} AND (nat_src_addr IS NOT NULL OR nat_dst_addr IS NOT NULL) THEN {expr} ELSE {col} END AS {col}")
        else:
            result.append(col)
    return ','.join(result)

def extra_columns():
    return ','.join(f'{k} {v}' for k,v in NAT_COLUMNS.items())

def schema():
    sql='\n'.join(f'ALTER TABLE flow_conversations_5m ADD COLUMN IF NOT EXISTS {k} {v};' for k,v in NAT_COLUMNS.items())
    sql+=f"""
CREATE TABLE IF NOT EXISTS flow_stats_nat_5m (
 bucket_start timestamptz NOT NULL, resolution_minutes integer NOT NULL,
 conv_key text NOT NULL, exporter inet NOT NULL, src_addr inet NOT NULL, dst_addr inet NOT NULL,
 proto integer NOT NULL, service_port integer NOT NULL, service_side text NOT NULL,
 in_if integer NOT NULL, out_if integer NOT NULL, bytes bigint NOT NULL, packets bigint NOT NULL, flows bigint NOT NULL,
 src_port integer, dst_port integer, {extra_columns()},
 PRIMARY KEY(bucket_start,resolution_minutes,conv_key)
);
CREATE INDEX IF NOT EXISTS idx_stats_nat_exporter ON flow_stats_nat_5m(exporter,bucket_start DESC);
CREATE TABLE IF NOT EXISTS flow_agg_nat_delta_1m (
 bucket timestamptz NOT NULL, exporter text NOT NULL, kind text NOT NULL, label text NOT NULL,
 bytes bigint NOT NULL, packets bigint NOT NULL, flows bigint NOT NULL,
 PRIMARY KEY(bucket,exporter,kind,label)
);
CREATE TABLE IF NOT EXISTS firewall_events (
 id bigserial PRIMARY KEY, received_at timestamptz NOT NULL, flow_time timestamptz,
 exporter inet, flow_type text, src_addr inet, dst_addr inet, src_port integer, dst_port integer,
 proto integer, in_if integer, out_if integer, bytes bigint, packets bigint,
 event_code integer, forwarding_status integer, action text NOT NULL, nat_event integer,
 {extra_columns()}
);
CREATE INDEX IF NOT EXISTS idx_firewall_time ON firewall_events(received_at DESC,id DESC);
CREATE INDEX IF NOT EXISTS idx_firewall_exporter ON firewall_events(exporter,received_at DESC);
CREATE INDEX IF NOT EXISTS idx_firewall_action ON firewall_events(action,received_at DESC);
CREATE OR REPLACE VIEW flow_conversations_display AS
 SELECT {display_columns(DETAIL_COLUMNS)},src_addr original_src_addr,dst_addr original_dst_addr,
 src_port original_src_port,dst_port original_dst_port,{','.join(NAT_COLUMNS)} FROM flow_conversations_5m;
CREATE OR REPLACE VIEW flow_stats_conversations_display AS
 SELECT {','.join(HISTORY_COLUMNS)} FROM flow_stats_conversations_5m
 UNION ALL SELECT {display_columns(HISTORY_COLUMNS,True)} FROM flow_stats_nat_5m;
CREATE OR REPLACE VIEW firewall_events_display AS
 SELECT {display_columns(EVENT_COLUMNS)},src_addr original_src_addr,dst_addr original_dst_addr,
 src_port original_src_port,dst_port original_dst_port,{','.join(NAT_COLUMNS)} FROM firewall_events;
"""
    # Original minute aggregates contain EVERY flow; signed NAT corrections
    # redistribute selected endpoints without changing totals or other metrics.
    for kind in ('src','dst','app'):
        cols=f'{kind}_addr' if kind!='app' else 'proto,port'
        label=f'{kind}_addr' if kind!='app' else 'proto,port'
        delta="label::inet" if kind!='app' else "split_part(label,':',1)::integer,split_part(label,':',2)::integer"
        table=f'flow_agg_{kind}_1m'
        sql+=f"""
CREATE OR REPLACE VIEW flow_agg_{kind}_display AS
 SELECT bucket,{cols},bytes,packets,flows FROM {table} WHERE NOT {ENABLED}
 UNION ALL SELECT bucket,{cols},sum(bytes)::bigint bytes,sum(packets)::bigint packets,sum(flows)::bigint flows
 FROM (SELECT bucket,{label},bytes,packets,flows FROM {table} WHERE {ENABLED}
 UNION ALL SELECT bucket,{delta},bytes,packets,flows FROM flow_agg_nat_delta_1m
 WHERE kind='{kind}' AND {ENABLED}) x GROUP BY bucket,{cols} HAVING sum(flows)>0;
"""
    return sql
