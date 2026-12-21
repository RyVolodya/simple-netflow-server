"""Time-window and zero-filled event series for the Firewall chart."""
from datetime import datetime, timedelta, timezone
from math import ceil
from collections import Counter, defaultdict

MAX_BUCKETS = 10000
EVENT_TYPES = (
    "Flow created", "Flow deleted", "Denied", "Alert", "Flow updated",
    "Forwarded", "Dropped", "Consumed", "Unknown event",
)


def utc(value: datetime) -> datetime:
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)


def chart_window(now, hours=24, date_from=None, date_to=None, oldest=None):
    """Presets are exact rolling windows; custom single boundaries are open-ended."""
    now = utc(now)
    end = min(utc(date_to), now) if date_to is not None else now
    if date_from is not None:
        start = utc(date_from)
    elif date_to is not None:
        start = utc(oldest) if oldest is not None else end - timedelta(hours=24)
        if start >= end:
            start = end - timedelta(hours=24)
    else:
        start = end - timedelta(hours=min(max(hours, 1), 87600))
    if start >= end:
        raise ValueError("From must be earlier than To")
    return start, end


def chart_step(start, end, configured_resolution=5):
    """Match Traffic resolution, widening extremely long windows to bound payloads."""
    duration = (end - start).total_seconds()
    base = 5 if duration <= 86400 else configured_resolution
    if base not in (5, 10, 20, 30, 60):
        base = 5
    return base * max(1, ceil(duration / (base * 60 * MAX_BUCKETS)))


def fill_series(start, end, step_minutes, rows):
    """Build all event lines from one grouped SQL result.

    DB rows use left-edge bins and contain an action and count. Label each
    count at the actual right edge, keeping the same count and filter scope
    for the cards, combined lines, and individual event lines.
    """
    step = timedelta(minutes=step_minutes)
    bins = defaultdict(Counter)
    totals = Counter()
    for r in rows:
        bucket, action, n = utc(r["bucket"]), r["action"], int(r["n"])
        bins[bucket][action] += n
        totals[action] += n
    event_types = [*EVENT_TYPES, *sorted(set(totals) - set(EVENT_TYPES))]
    series = [{"bucket": start, "n": None, "blocked": None,
               "events": dict.fromkeys(event_types)}]
    b = start
    while b < end:
        right = b + min(step, end - b)
        current = bins.get(b, {})
        events = {action: current.get(action, 0) for action in event_types}
        series.append({"bucket": right, "n": sum(events.values()),
                       "blocked": events["Denied"] + events["Dropped"],
                       "events": events})
        b = right
    return series, dict(totals), event_types
