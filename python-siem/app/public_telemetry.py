"""Privacy-safe aggregates for the public homepage."""

import ipaddress
import os
import sqlite3
import threading
import time
from contextlib import closing
from datetime import datetime, timezone

from . import db

# Comma-separated exact IP addresses from the deployment environment.
EXCLUDED_IPS = tuple(
    str(ipaddress.ip_address(value.strip()))
    for value in os.environ.get("EXCLUDED_IPS", "").split(",")
    if value.strip()
)
CACHE_SECONDS = 300
_cache = None
_expires = 0.0
_lock = threading.Lock()


def _canonical_ip(value):
    try:
        address = ipaddress.ip_address((value or "").strip())
        return str(getattr(address, "ipv4_mapped", None) or address)
    except ValueError:
        return None


def _iso_timestamp(value):
    if not value:
        return None
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    return parsed.replace(tzinfo=timezone.utc).isoformat() if parsed.tzinfo is None else parsed.astimezone(timezone.utc).isoformat()


def _read_stats():
    excluded = tuple(_canonical_ip(ip) for ip in EXCLUDED_IPS)
    placeholders = ",".join("?" for _ in excluded)
    omit = f"WHERE ip IS NULL OR ip NOT IN ({placeholders})" if excluded else ""
    with closing(db.connect()) as conn:
        conn.create_function("canonical_ip", 1, _canonical_ip, deterministic=True)
        rows = conn.execute(
            f"""
            WITH sources AS (
                SELECT session_id, canonical_ip(src_ip) AS ip,
                       lower(trim(src_ip)) AS geo_key
                FROM sessions
            ),
            included AS (
                SELECT * FROM sources {omit}
            ),
            events AS (
                SELECT i.session_id, i.ip, i.geo_key,
                       min(datetime(r.timestamp)) AS first_seen,
                       max(datetime(r.timestamp)) AS last_seen,
                       sum(CASE WHEN r.eventid = 'cowrie.command.input' THEN 1 ELSE 0 END) AS commands
                FROM included i JOIN raw_events r ON r.session_id = i.session_id
                GROUP BY i.session_id
            ),
            geo_events AS (
                SELECT e.*, CASE WHEN json_valid(g.data)
                    THEN upper(json_extract(g.data, '$.countryCode')) END AS country_code
                FROM events e LEFT JOIN geo_cache g ON g.ip = e.geo_key
            )
            SELECT CASE WHEN country_code GLOB '[A-Z][A-Z]'
                        AND country_code NOT IN ('XX', 'ZZ')
                        AND ip IS NOT NULL
                        THEN country_code ELSE 'unknown' END AS country,
                   ip, count(*) AS sessions, sum(commands) AS commands,
                   min(first_seen) AS first_seen, max(last_seen) AS last_seen
            FROM geo_events
            GROUP BY country, ip
            """,
            excluded,
        ).fetchall()

    countries = {}
    first = []
    last = []
    for row in rows:
        code = row["country"]
        countries[code] = countries.get(code, 0) + row["sessions"]
        if row["first_seen"]:
            first.append(row["first_seen"])
            last.append(row["last_seen"])
    return {
        "sessions": sum(row["sessions"] for row in rows),
        "ips": len({row["ip"] for row in rows if row["ip"]}),
        "commands": sum(row["commands"] for row in rows),
        "countries": len(countries) - ("unknown" in countries),
        "country_sessions": [
            {"code": code, "sessions": count}
            for code, count in sorted(countries.items(), key=lambda item: (-item[1], item[0]))
        ],
        "collection_window": {
            "start": _iso_timestamp(min(first, default=None)),
            "end": _iso_timestamp(max(last, default=None)),
        },
        "updated_at": datetime.now(timezone.utc).isoformat(),
        "stale": False,
    }


def stats():
    """Refresh at most once per cache period, keeping the last good result."""
    global _cache, _expires
    with _lock:
        if time.monotonic() >= _expires:
            try:
                _cache = _read_stats()
            except sqlite3.Error:
                _cache = {**_cache, "stale": True} if _cache is not None else None
            _expires = time.monotonic() + CACHE_SECONDS
        return _cache


def findings():
    """Illustrative distributions until the snapshot is independently tabulated."""
    return {
        "mode": "sample",
        "hourly_failed_logins": [
            {"hour": "23:00", "count": 28},
            {"hour": "00:00", "count": 116},
            {"hour": "01:00", "count": 109},
            {"hour": "02:00", "count": 21},
        ],
        "usernames": [{"label": "Username A", "count": 122}, {"label": "Username B", "count": 65}],
        "passwords": [{"label": "Password A", "count": 51}, {"label": "Password B", "count": 37}],
        "commands": [{"label": "Command A", "count": 14}, {"label": "Command B", "count": 9}],
    }
