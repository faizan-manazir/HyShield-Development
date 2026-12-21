"""Read-only, filtered snapshots for the authenticated HTML report export."""

from contextlib import closing
from datetime import date
from ipaddress import ip_address

from . import db


def parse_filters(start, end, source_ip):
    try:
        first, last = date.fromisoformat(start), date.fromisoformat(end)
    except ValueError:
        raise ValueError("Enter a valid start and end date.") from None
    if first > last:
        raise ValueError("The end date must be on or after the start date.")
    source_ip = source_ip.strip()
    if source_ip:
        try:
            source_ip = _normalized_ip(source_ip)
        except ValueError:
            raise ValueError("Enter a valid IPv4 or IPv6 address.") from None
    return {"start": first.isoformat(), "end": last.isoformat(), "source_ip": source_ip}


def _normalized_ip(value):
    address = ip_address(value)
    return str(getattr(address, "ipv4_mapped", None) or address)


def _stored_ip(value):
    try:
        return _normalized_ip(value) if value else None
    except ValueError:
        return None


def snapshot(filters):
    """Filter before limiting detail rows. Use one SQLite read transaction."""
    args = (filters["start"], filters["end"])
    source = filters["source_ip"]
    source_expression = """COALESCE(NULLIF(s.src_ip, ''), CASE WHEN json_valid(r.payload)
                       THEN json_extract(r.payload, '$.src_ip') END)"""
    source_condition = f" AND report_ip({source_expression}) = ?" if source else ""
    event_args = (*args, source) if source else args
    scoped = f"""
        WITH scoped AS (
            SELECT r.session_id, r.timestamp, r.eventid, r.payload,
                   {source_expression} AS src_ip
            FROM raw_events r LEFT JOIN sessions s ON s.session_id = r.session_id
            WHERE date(r.timestamp) BETWEEN ? AND ? {source_condition}
        )
    """
    with closing(db.connect()) as conn:
        conn.create_function("report_ip", 1, _stored_ip, deterministic=True)
        conn.execute("BEGIN")

        totals = dict(conn.execute(scoped + """
            SELECT count(*) AS totalEvents, count(DISTINCT session_id) AS observedSessions,
                   count(DISTINCT report_ip(src_ip)) AS uniqueActors,
                   count(CASE WHEN eventid = 'cowrie.login.failed' THEN 1 END) AS failedLogins,
                   count(CASE WHEN eventid = 'cowrie.login.success' THEN 1 END) AS successfulLogins,
                   count(CASE WHEN eventid = 'cowrie.command.input' THEN 1 END) AS commands
            FROM scoped
        """, event_args).fetchone())

        sessions = conn.execute(scoped + """
            SELECT e.session_id AS id, s.src_ip, s.risk_level AS riskLevel,
                   s.threat_score AS threatScore, s.is_closed,
                   min(datetime(e.timestamp)) AS start_time, count(*) AS eventCount
            FROM scoped e JOIN sessions s ON s.session_id = e.session_id
            GROUP BY e.session_id
            ORDER BY max(datetime(e.timestamp)) DESC, e.session_id LIMIT 50
        """, event_args).fetchall()

        recent = conn.execute(scoped + """
            SELECT * FROM scoped ORDER BY julianday(timestamp) DESC, session_id LIMIT 100
        """, event_args).fetchall()

        alert_condition = " AND report_ip(s.src_ip) = ?" if source else ""
        alert_args = (*args, source) if source else args
        alerts = conn.execute("""
            SELECT a.session_id, a.severity, a.status, a.title, a.reason, a.mitre,
                   a.created_at AS timestamp, s.src_ip, count(*) OVER () AS total_alerts
            FROM alerts a LEFT JOIN sessions s ON s.session_id = a.session_id
            WHERE date(a.created_at) BETWEEN ? AND ?
        """ + alert_condition + " ORDER BY julianday(a.created_at) DESC, a.id LIMIT 100",
            alert_args).fetchall()

    events = []
    for row in recent:
        payload = db.jload(row["payload"])
        events.append({
            "timestamp": row["timestamp"], "eventid": row["eventid"], "src_ip": row["src_ip"],
            "session": row["session_id"], "username": payload.get("username"),
            "input": payload.get("input") if row["eventid"] == "cowrie.command.input" else None,
        })
    totals["relatedAlerts"] = alerts[0]["total_alerts"] if alerts else 0
    return {"metrics": totals, "sessions": sessions, "events": events, "alerts": alerts}
