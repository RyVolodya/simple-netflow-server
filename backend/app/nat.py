"""NAT metadata and reversible internal endpoint selection."""
import ipaddress

# RFC 1918, shared IPv4 space (RFC 6598), IPv6 unique-local space (RFC 4193).
_INTERNAL = tuple(ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7",
))


def _address(value):
    """Ignore absent, malformed and zero-valued IPFIX fields."""
    if not isinstance(value, str) or "%" in value:
        return None
    try:
        addr = ipaddress.ip_address(value.strip())
    except ValueError:
        return None
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    if (addr.is_unspecified or addr.is_multicast or addr.is_loopback
            or addr.is_link_local or str(addr) == "255.255.255.255"):
        return None
    return addr


def _internal(addr):
    return addr is not None and any(addr.version == n.version and addr in n for n in _INTERNAL)


def _translated_port(value):
    # GoFlow2 maps IPFIX unsigned16 IEs to numeric JSON; absent fields can be null.
    if isinstance(value, bool):
        return None
    if isinstance(value, str) and value.isdecimal():
        value = int(value)
    return value if isinstance(value, int) and 1 <= value <= 65535 else None


def prefer_internal_endpoints(flow):
    """Return a normalized copy for IPFIX flows with an actual internal NAT endpoint.

    source/destination remain directional. Prefer pre-NAT source for SNAT,
    post-NAT destination for DNAT, and apply the same internal-address rule
    to return traffic. Do not infer public-to-public NAT or join separate
    NAT event records. Original ports are retained when a post-NAPT port
    is absent. Never modify traffic counts or exporter/interface metadata.
    """
    if str(flow.get("flow_type", "")).upper() not in ("IPFIX", "NETFLOW_V9"):
        return flow
    changes = {}
    for side in ("src", "dst"):
        original = _address(flow.get(side + "_addr"))
        if original is None:
            continue
        metadata = nat_metadata(flow)
        translated = _address(metadata.get(f"post_nat_{side}_addr"))
        if not _internal(translated):
            continue
        # If both sides are internal, source keeps pre-NAT; destination
        # prefers post-NAT. This also handles private-to-private hairpin NAT.
        if _internal(original) and side == "src":
            continue
        if original != translated:
            changes[side + "_addr"] = str(translated)
            # Original AS / country metadata may refer to a public address.
            changes[side + "_as"] = None
            changes[side + "_country"] = None
        port = _translated_port(metadata.get(f"post_napt_{side}_port"))
        if port is not None and flow.get("proto") in (6, 17, 132):
            changes[side + "_port"] = port
    return {**flow, **changes} if changes else flow


def nat_metadata(flow):
    """Keep translated fields independently of the display preference."""
    if str(flow.get("flow_type", "")).upper() not in ("IPFIX", "NETFLOW_V9"):
        return {}
    result = {}
    for side in ("src", "dst"):
        candidates = {_address(flow.get(f"post_nat_{side}_v{v}")) for v in (4, 6)}
        candidates.discard(None)
        legacy = _address(flow.get(f"legacy_nat_{side}"))
        if not candidates and legacy:
            candidates.add(legacy)
        if len(candidates) == 1:
            result[f"post_nat_{side}_addr"] = str(next(iter(candidates)))
        port = _translated_port(flow.get(f"post_napt_{side}_port")) or _translated_port(flow.get(f"legacy_napt_{side}_port"))
        if port:
            result[f"post_napt_{side}_port"] = port
    return result


def firewall_metadata(flow):
    """Do not treat ordinary traffic as a firewall allow event."""
    if str(flow.get("flow_type", "")).upper() not in ("IPFIX", "NETFLOW_V9"):
        return None
    def code(v):
        if isinstance(v, bool):
            return None
        try:
            v = int(v)
            return v if 0 < v <= 255 else None
        except (ValueError, TypeError):
            return None
    event = code(flow.get("firewall_event")) or code(flow.get("legacy_firewall_event"))
    forwarding = code(flow.get("forwarding_status"))
    status = (forwarding or 0) >> 6
    if not event and not status:
        return None
    labels = {1:"Flow created", 2:"Flow deleted", 3:"Denied", 4:"Alert", 5:"Flow updated"}
    action = labels.get(event, "Unknown event") if event else {1:"Forwarded", 2:"Dropped", 3:"Consumed"}[status]
    return {"event_code":event, "forwarding_status":forwarding, "action":action}
