"""Bounded, passive intelligence and investigation queries over retained telemetry."""
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
import csv
import io
import ipaddress
import re
from urllib.parse import urlsplit

from . import db, queries, cti, local_feeds

PAGE_SIZE = 50
MAX_ANALYTICS_EVENTS = 10000
URL = re.compile(r"https?://[^\s<>\"'`]+", re.I)
IPV4 = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")
HASH = re.compile(r"^[0-9a-fA-F]{64}$")
DOMAIN = re.compile(r"^(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,63}$")


def cutoff(days):
    return (datetime.now(timezone.utc) - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%S") if days else None


def normalize_days(days):
    return days if days in (0, 1, 7, 30, 90) else 0


def paginate(items, page):
    pages = max(1, (len(items) + PAGE_SIZE - 1) // PAGE_SIZE)
    page = min(max(page, 1), pages)
    return items[(page - 1)*PAGE_SIZE:page*PAGE_SIZE], page, pages, len(items)


def sources(days=0, q="", country="", risk="", sort="EVENTS", watched_only=False):
    rows = queries.actors(since=cutoff(normalize_days(days)))
    profiles, watched = cti.profiles()
    needle = q.strip().lower()[:200]
    out = []
    for r in rows:
        location = r["location"]
        if country and location["countryCode"] != country:
            continue
        if risk and r["riskLevel"] != risk:
            continue
        if needle and needle not in " ".join(str(x or "") for x in
                 (r["ip"], location["countryName"], location["city"], location["org"], location.get("asn"))).lower():
            continue
        if watched_only and r["ip"] not in watched:
            continue
        r["intel"] = profiles.get(r["ip"], {})
        r["reputation"] = cti.reputation(r["intel"])
        r["reputation_status"] = cti.status_label("abuseipdb", r["ip"], r["intel"])
        r["watched"] = r["ip"] in watched
        out.append(r)
    if sort == "RISK":
        out.sort(key=lambda r: (queries.RISK_RANK.get(r["riskLevel"], 0), r["eventCount"]), reverse=True)
    elif sort == "REPUTATION":
        out.sort(key=lambda r: (-1 if r["reputation"] is None else r["reputation"], r["eventCount"]), reverse=True)
    elif sort == "LATEST":
        out.sort(key=lambda r: r["lastSeen"] or "", reverse=True)
    elif sort == "SESSIONS":
        out.sort(key=lambda r: r["sessionCount"], reverse=True)
    return out


def country_activity(days=0):
    """Aggregate *all* retained sessions in selected window; unknown locations stay separate."""
    countries = {}
    for a in queries.actors(since=cutoff(normalize_days(days))):
        g = a["location"]
        c = countries.setdefault(g["countryCode"], {"code": g["countryCode"], "name": g["countryName"],
                                "flag": g["flag"], "events": 0, "sessions": 0, "ips": 0, "high": 0})
        c["events"] += a["eventCount"]
        c["sessions"] += a["sessionCount"]
        c["ips"] += 1
        c["high"] += a["riskLevel"] in ("CRITICAL", "HIGH")
    return sorted(countries.values(), key=lambda c: (-c["events"], c["name"]))


def source(ip):
    a = next(iter(queries.actors(source_ip=ip)), None)
    if not a:
        return None
    profile, watched = cti.profiles(ip)
    a.update(intel=profile.get(ip, {}), watched=ip in watched, reputation=cti.reputation(profile.get(ip, {})))
    a["reputation_status"] = cti.status_label("abuseipdb", ip, a["intel"])
    a["sessions"] = queries.sessions(source_ip=ip, limit=50)
    a["history"] = cti.history(ip)
    a["drop_match"] = local_feeds.drop_match(ip)
    return a


def _defang(value):
    value = re.sub(r"^https://", "hxxps://", value, flags=re.I)
    value = re.sub(r"^http://", "hxxp://", value, flags=re.I)
    return value.replace(".", "[.]")


def indicators(event):
    """Extract candidates from captured commands/file events. Never resolve, fetch, or execute them."""
    kind = event.get("eventid")
    if kind not in ("cowrie.command.input", "cowrie.session.file_download", "cowrie.session.file_download.failed", "cowrie.session.file_upload"):
        return set()
    text = str(event.get("input") if kind == "cowrie.command.input" else event.get("url") or "")[:8192]
    out = set()
    for match in URL.finditer(text):
        url = match.group(0).rstrip(".,;)]}")
        try:
            parsed = urlsplit(url)
            if not parsed.hostname or parsed.username or parsed.password:
                continue
            # Strip query/fragment to avoid storing credentials or access tokens in an IOC view.
            safe = parsed._replace(query="", fragment="").geturl()[:300]
            out.add(("URL", _defang(safe)))
            hostname = parsed.hostname.lower()
            if DOMAIN.fullmatch(hostname):
                out.add(("Domain", _defang(hostname)))
            elif cti.public_ip(hostname):
                out.add(("IP", _defang(hostname)))
        except ValueError:
            continue
    for candidate in IPV4.findall(text):
        if cti.public_ip(candidate):
            out.add(("IP", _defang(candidate)))
    sha = event.get("shasum") or event.get("sha256")
    if isinstance(sha, str) and HASH.fullmatch(sha):
        out.add(("SHA-256", sha.lower()))
    return set(sorted(out)[:10])


def analytics(days=7, include_iocs=True):
    since = cutoff(normalize_days(days))
    predicates = ["eventid IN ('cowrie.command.input','cowrie.login.failed','cowrie.login.success','cowrie.client.version','cowrie.client.kex','cowrie.session.file_download','cowrie.session.file_upload')"]
    args = []
    if since:
        predicates.append("timestamp>=?")
        args.append(since)
    args.append(MAX_ANALYTICS_EVENTS + 1)
    # Select only bounded, relevant columns; huge attacker-controlled JSON never enters Python.
    fields = ("input", "url", "username", "version", "hassh", "src_ip", "shasum", "sha256")
    extract = ", ".join(f"substr(json_extract(payload, '$.{field}'),1,{4096 if field in ('input','url') else 200}) AS {field}" for field in fields)
    predicates.append("json_valid(payload)")
    rows = queries._rows(f"SELECT {extract},session_id,timestamp,eventid FROM raw_events WHERE {' AND '.join(predicates)} ORDER BY timestamp DESC LIMIT ?", args)
    commands, usernames, clients, iocs = Counter(), Counter(), Counter(), Counter()
    sources_by_client = defaultdict(set)
    evidence = {}
    failed = success = 0
    for r in rows[:MAX_ANALYTICS_EVENTS]:
        e = dict(r)
        kind = r["eventid"]
        if kind == "cowrie.command.input":
            # Store command verb only here; full commands remain in authenticated Explorer.
            command = str(e.get("input") or "").strip().split(maxsplit=1)
            if command:
                commands[command[0][:100]] += 1
        elif kind in ("cowrie.login.failed", "cowrie.login.success"):
            name = str(e.get("username") or "(unknown)")[:100]
            usernames[name] += 1
            failed += kind == "cowrie.login.failed"
            success += kind == "cowrie.login.success"
        elif kind in ("cowrie.client.version", "cowrie.client.kex"):
            client = str(e.get("hassh") or e.get("version") or "")[:200]
            if client:
                clients[client] += 1
                if e.get("src_ip"):
                    sources_by_client[client].add(str(e["src_ip"])[:64])
        if include_iocs:
            for key in indicators(e):
                iocs[key] += 1
                evidence.setdefault(key, r["session_id"])
    feed = local_feeds.indicator_matches() if include_iocs else {}
    return {"commands": commands.most_common(50), "usernames": usernames.most_common(50),
            "clients": [(client, count, len(sources_by_client[client])) for client, count in clients.most_common(50)],
            "iocs": [{"type": t, "value": value, "count": n, "session": evidence[(t, value)], "feed": feed.get((t, value))}
                     for (t, value), n in iocs.most_common(250)],
            "sampled": min(len(rows), MAX_ANALYTICS_EVENTS), "truncated": len(rows)>MAX_ANALYTICS_EVENTS,
            "failed": failed, "success": success}


IOC_TYPES = {
    "ALL": "All candidates", "SOURCE": "Observed source IPs", "ARTIFACT": "Command / file indicators",
    "IP": "Referenced IP addresses", "Domain": "Domains", "URL": "URLs", "SHA-256": "File hashes",
}


def ioc_inventory(days=0, q="", kind="ALL"):
    """Two independent evidence streams: all source sessions and bounded command/file events.

    An SSH login attempt identifies an observed source, but may not expose any malware
    artifact. Keep the evidence type and occurrence unit explicit; never imply maliciousness.
    """
    days = normalize_days(days)
    kind = kind if kind in IOC_TYPES else "ALL"
    since = cutoff(days)
    source_args = [since] if since else []
    source_where = " WHERE src_ip IS NOT NULL AND src_ip<>''"
    if since:
        source_where += " AND start_time>=?"
    source_rows = queries._rows("""
        SELECT src_ip, COUNT(*) AS sessions, MAX(start_time) AS last_seen,
               MAX(session_id) AS evidence_session
        FROM sessions""" + source_where + " GROUP BY src_ip ORDER BY sessions DESC, src_ip", source_args)
    feed = local_feeds.indicator_matches()
    sources = []
    for row in source_rows:
        raw = row["src_ip"]
        try:
            addr = ipaddress.ip_address(raw)
        except (ValueError, TypeError):
            continue
        value = _defang(addr.compressed)
        sources.append({"type": "Source IP", "origin": "Observed SSH source", "value": value,
                        "count": row["sessions"], "unit": "sessions", "session": row["evidence_session"],
                        "source_ip": raw, "feed": feed.get(("IP", value))})
    # Search commands/file events separately, so frequent failed logins cannot crowd
    # artifact-bearing events out of the 10,000-event scan.
    event_where = """eventid IN ('cowrie.command.input','cowrie.session.file_download',
                      'cowrie.session.file_download.failed','cowrie.session.file_upload') AND json_valid(payload)"""
    event_args = []
    if since:
        event_where += " AND timestamp>=?"
        event_args.append(since)
    event_args.append(MAX_ANALYTICS_EVENTS+1)
    rows = queries._rows("""
        SELECT substr(json_extract(payload,'$.input'),1,4096) AS input,
               substr(json_extract(payload,'$.url'),1,4096) AS url,
               substr(json_extract(payload,'$.shasum'),1,200) AS shasum,
               substr(json_extract(payload,'$.sha256'),1,200) AS sha256,
               session_id,eventid
        FROM raw_events WHERE """ + event_where + " ORDER BY timestamp DESC,id LIMIT ?", event_args)
    counts, evidence = Counter(), {}
    for row in rows[:MAX_ANALYTICS_EVENTS]:
        for item in indicators(dict(row)):
            counts[item] += 1
            evidence.setdefault(item, row["session_id"])
    needle = q.strip().lower()[:200].replace("[.]", ".").replace("hxxps://", "https://").replace("hxxp://", "http://")
    def matches(item):
        value = (item["value"]+" "+item["type"]+" "+item["origin"]).lower()
        value = value.replace("[.]", ".").replace("hxxps://", "https://").replace("hxxp://", "http://")
        return needle in value
    artifacts = []
    # Search/filter before display cap to keep less-common candidates discoverable.
    for (t, v), n in counts.most_common():
        if kind not in ("ALL", "ARTIFACT", t):
            continue
        item = {"type": t, "origin": "Command / file event", "value": v, "count": n,
                "unit": "events", "session": evidence[(t, v)], "source_ip": None,
                "feed": feed.get((t, v))}
        if matches(item):
            artifacts.append(item)
    artifact_matches = len(artifacts)
    artifacts = artifacts[:250]
    visible_sources = [s for s in sources if kind in ("ALL", "SOURCE") and matches(s)]
    # Show command/file evidence first, followed by observed source addresses.
    return {"iocs": artifacts + visible_sources, "source_count": len(sources),
            "artifact_count": len(counts), "artifact_matches": artifact_matches,
            "artifact_display_capped": artifact_matches > 250,
            "sampled": min(len(rows),MAX_ANALYTICS_EVENTS), "truncated": len(rows)>MAX_ANALYTICS_EVENTS,
            "kind": kind}

def csv_text(headers, rows):
    def safe_cell(value):
        text = "" if value is None else str(value)
        # Prevent spreadsheet formulas from malicious telemetry.
        return "'" + text if text.lstrip().startswith(("=", "+", "-", "@")) or text.startswith(("\t","\r","\n")) else text
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(headers)
    w.writerows([safe_cell(x) for x in row] for row in rows)
    return out.getvalue()
