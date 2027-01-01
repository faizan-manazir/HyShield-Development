"""Optional read-only external IP intelligence. No captured credentials or raw logs leave the SIEM."""
import ipaddress
import json
import logging
import os
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

from . import db

log = logging.getLogger("hyshield.cti")
PROVIDERS = {
    "abuseipdb": ("AbuseIPDB", "HYSHIELD_ABUSEIPDB_KEY", 200),
    "greynoise": ("GreyNoise", "HYSHIELD_GREYNOISE_KEY", 5),
    "otx": ("AlienVault OTX", "HYSHIELD_OTX_KEY", 50),
    "virustotal": ("VirusTotal", "HYSHIELD_VIRUSTOTAL_KEY", 25),
}
TTL = 3 * 86400
ERROR_TTL = 6 * 3600
MIN_REFRESH = 3600
MAX_RESPONSE = 2 * 1024 * 1024
AUTH_RETRY = 300
# One request in flight; successful AbuseIPDB checks can run every five seconds.
INTERVALS = {"abuseipdb": 5, "greynoise": 30, "otx": 30, "virustotal": 30}


def public_ip(value):
    try:
        addr = ipaddress.ip_address(value)
        return addr.compressed if addr.is_global and not addr.is_multicast else None
    except (ValueError, TypeError):
        return None


def enabled(provider):
    return bool(os.environ.get(PROVIDERS[provider][1])) and os.environ.get("HYSHIELD_CTI", "off").lower() == "on"


def budget(provider):
    # Persistent local ceiling; operator must set a lower limit when their plan requires it.
    default = PROVIDERS[provider][2]
    try:
        return max(1, min(default, int(os.environ.get("HYSHIELD_" + provider.upper() + "_DAILY_LIMIT", default))))
    except ValueError:
        return default


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _json(url, header, key):
    req = urllib.request.Request(url, headers={"Accept": "application/json", header: key,
                                              "User-Agent": "HyShield-CTI/2.0"})
    with urllib.request.build_opener(NoRedirect()).open(req, timeout=8) as response:
        raw = response.read(MAX_RESPONSE + 1)
        if len(raw) > MAX_RESPONSE:
            raise ValueError("Provider response too large")
        return json.loads(raw)


def _number(value, maximum=None):
    if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
        if maximum is None or value <= maximum:
            return value
    return None


def _text(value, maxlen=200):
    return value[:maxlen] if isinstance(value, str) else None


def fetch(provider, ip):
    """Fetch an allowlisted endpoint. Only a canonical public IP is sent."""
    ip = public_ip(ip)
    if not ip or not enabled(provider):
        raise ValueError("Provider disabled or address not public")
    key = os.environ[PROVIDERS[provider][1]]
    escaped = urllib.parse.quote(ip, safe="")
    if provider == "abuseipdb":
        response = _json("https://api.abuseipdb.com/api/v2/check?" +
                         urllib.parse.urlencode({"ipAddress": ip, "maxAgeInDays": 90}), "Key", key)
        d = response["data"]
        return {"score": _number(d.get("abuseConfidenceScore"), 100),
                "reports": _number(d.get("totalReports")), "lastReported": _text(d.get("lastReportedAt")),
                "usage": _text(d.get("usageType")), "isp": _text(d.get("isp")),
                "tor": d.get("isTor") if isinstance(d.get("isTor"), bool) else None}
    if provider == "greynoise":
        d = _json("https://api.greynoise.io/v3/community/" + escaped, "key", key)
        return {"classification": _text(d.get("classification")), "scanner": d.get("noise") is True,
                "businessService": d.get("riot") is True, "name": _text(d.get("name")),
                "lastSeen": _text(d.get("last_seen"))}
    if provider == "otx":
        kind = "IPv6" if ":" in ip else "IPv4"
        d = _json(f"https://otx.alienvault.com/api/v1/indicators/{kind}/{escaped}/general", "X-OTX-API-KEY", key)
        p = d.get("pulse_info") or {}
        return {"pulses": _number(p.get("count"))}
    if provider == "virustotal":
        d = _json("https://www.virustotal.com/api/v3/ip_addresses/" + escaped, "x-apikey", key)["data"]["attributes"]
        s = d.get("last_analysis_stats") or {}
        return {"malicious": _number(s.get("malicious")), "suspicious": _number(s.get("suspicious")),
                "harmless": _number(s.get("harmless")), "undetected": _number(s.get("undetected"))}
    raise ValueError("Unknown provider")


def _attempt(provider, ip, now=None):
    now = int(time.time()) if now is None else now
    conn = db.connect()
    try:
        used = conn.execute("SELECT COUNT(*) FROM cti_attempts WHERE provider=? AND checked_at>?",
                            (provider, now - 86400)).fetchone()[0]
        limited = conn.execute("SELECT 1 FROM cti_history WHERE provider=? AND status='rate_limited' AND checked_at>? LIMIT 1",
                               (provider, now-86400)).fetchone()
        auth_paused = conn.execute("SELECT 1 FROM cti_history WHERE provider=? AND status='auth_error' AND checked_at>? LIMIT 1",
                                   (provider, now-AUTH_RETRY)).fetchone()
        if used >= budget(provider) or limited or auth_paused:
            return False
        # Record attempt before network I/O, so even crash/errors consume the quota.
        conn.execute("INSERT INTO cti_attempts(provider, ip, checked_at) VALUES (?,?,?)", (provider, ip, now))
        conn.commit()
    finally:
        conn.close()
    status, data, delay = "ok", {}, TTL
    try:
        data = fetch(provider, ip)
        if provider == "abuseipdb" and data.get("score") is None:
            status, delay = "unavailable", ERROR_TTL
    except urllib.error.HTTPError as exc:
        # Store only the status code, never the provider response or credentials.
        data = {"http_status": exc.code}
        if exc.code == 404:
            status = "not_found"
        elif exc.code in (401, 403):
            status, delay = "auth_error", AUTH_RETRY
        elif exc.code == 429:
            status, delay = "rate_limited", 86400
        else:
            status, delay = "unavailable", ERROR_TTL
    except Exception:
        status, delay = "unavailable", ERROR_TTL
    conn = db.connect()
    try:
        # Purging telemetry while an HTTP request is in flight must not resurrect the source.
        if not conn.execute("SELECT 1 FROM sessions WHERE src_ip=? LIMIT 1", (ip,)).fetchone():
            return True
        # Keep all successful/reported results in history (bounded retention).
        conn.execute("INSERT INTO cti_history(ip,provider,checked_at,status,data) VALUES (?,?,?,?,?)",
                     (ip, provider, now, status, json.dumps(data)))
        conn.execute("""INSERT INTO cti_cache(ip,provider,checked_at,next_check,status,data)
                     VALUES (?,?,?,?,?,?) ON CONFLICT(ip,provider) DO UPDATE SET
                     checked_at=excluded.checked_at,next_check=excluded.next_check,status=excluded.status,data=excluded.data""",
                     (ip, provider, now, now + delay, status, json.dumps(data)))
        conn.commit()
    finally:
        conn.close()
    return True


def _candidates(provider, now):
    conn = db.connect()
    try:
        # Recent, distinct observed sources; never an arbitrary user-supplied lookup.
        return [r["src_ip"] for r in conn.execute("""
            SELECT s.src_ip FROM sessions s
            LEFT JOIN cti_cache c ON c.ip=s.src_ip AND c.provider=?
            WHERE s.src_ip IS NOT NULL AND (c.next_check IS NULL OR c.next_check<=?)
            GROUP BY s.src_ip ORDER BY MAX(s.start_time) DESC LIMIT 200""", (provider, now))]
    finally:
        conn.close()


def _skip(provider, ip, now):
    # Avoid letting private or malformed addresses monopolize the bounded candidate scan.
    conn = db.connect()
    try:
        conn.execute("""INSERT INTO cti_cache(ip,provider,checked_at,next_check,status,data)
                        VALUES(?,?,?,?,?,?) ON CONFLICT(ip,provider) DO UPDATE SET
                        next_check=excluded.next_check,status=excluded.status""",
                     (ip, provider, now, now + TTL, "not_public", "{}"))
        conn.commit()
    finally:
        conn.close()


class Worker(threading.Thread):
    def __init__(self):
        super().__init__(name="cti", daemon=True)
        self.stopped = threading.Event()

    def stop(self):
        self.stopped.set()

    def run(self):
        due = {p: 0 for p in PROVIDERS}
        maintenance_due = 0
        while not self.stopped.is_set():
            try:
                for provider in PROVIDERS:
                    if self.stopped.is_set():
                        break
                    clock = time.monotonic()
                    if clock < due[provider] or not enabled(provider):
                        continue
                    now = int(time.time())
                    due[provider] = clock + INTERVALS[provider]
                    for ip in _candidates(provider, now):
                        if self.stopped.is_set():
                            break
                        if not public_ip(ip):
                            _skip(provider, ip, now)
                            continue
                        # A single sequential request, with a delay even after timeouts.
                        attempted = _attempt(provider, ip, now)
                        due[provider] = time.monotonic() + (INTERVALS[provider] if attempted else 30)
                        break
                    else:
                        # Nothing due: avoid scanning the session table every five seconds.
                        due[provider] = time.monotonic() + 30
                if not self.stopped.is_set() and time.monotonic() >= maintenance_due:
                    now = int(time.time())
                    conn = db.connect()
                    try:
                        conn.execute("DELETE FROM cti_history WHERE checked_at<?", (now - 90 * 86400,))
                        conn.execute("DELETE FROM cti_attempts WHERE checked_at<?", (now - 2 * 86400,))
                        conn.commit()
                    finally:
                        conn.close()
                    maintenance_due = time.monotonic() + 300
            except Exception:
                # Do not log provider response bodies, keys or request headers.
                log.warning("CTI background cycle failed")
            self.stopped.wait(1)


def profiles(ip=None):
    """One bulk read rather than one query per IP. Missing intelligence stays unknown."""
    conn = db.connect()
    try:
        result = {}
        watched = {r["ip"] for r in conn.execute("SELECT ip FROM cti_watchlist")}
        rows = conn.execute("SELECT * FROM cti_cache WHERE ip=?", (ip,)) if ip else conn.execute("SELECT * FROM cti_cache")
        for r in rows:
            result.setdefault(r["ip"], {})[r["provider"]] = {
                "status": r["status"], "checked_at": r["checked_at"], "data": db.jload(r["data"])}
        return result, watched
    finally:
        conn.close()


def reputation(profile):
    """Vendor reports are independent; no fabricated combined confidence score."""
    data = (profile.get("abuseipdb") or {}).get("data", {})
    return data.get("score")


STATUS_LABELS = {"ok": "Enriched", "not_found": "Not found", "unavailable": "Failed",
                 "auth_error": "Authentication failed", "rate_limited": "Rate limited",
                 "not_public": "Not public"}


def status_label(provider, ip, profile, configured=None):
    if not public_ip(ip):
        return "Not public"
    row = profile.get(provider)
    if row:
        return STATUS_LABELS.get(row["status"], "Unknown")
    if configured is None:
        configured = enabled(provider)
    return "Pending" if configured else "Not configured"


def provider_status(include_progress=False):
    conn = db.connect()
    try:
        now = int(time.time())
        ips = {r[0] for r in conn.execute("SELECT DISTINCT src_ip FROM sessions") if public_ip(r[0])} if include_progress else set()
        counts = {p: {"enriched": 0, "not_found": 0, "failed": 0, "pending": len(ips)} for p in PROVIDERS}
        for row in (conn.execute("SELECT ip,provider,status FROM cti_cache") if include_progress else ()):
            if row["ip"] not in ips or row["provider"] not in counts:
                continue
            c = counts[row["provider"]]
            if row["status"] in ("ok", "not_found", "unavailable", "auth_error", "rate_limited"):
                c["pending"] -= 1
                c[{"ok": "enriched", "not_found": "not_found"}.get(row["status"], "failed")] += 1
        result = []
        for p, (name, _, _) in PROVIDERS.items():
            used = conn.execute("SELECT COUNT(*) FROM cti_attempts WHERE provider=? AND checked_at>?",
                                (p, now - 86400)).fetchone()[0]
            limit = budget(p)
            configured = enabled(p)
            pause = ""
            if configured:
                if conn.execute("SELECT 1 FROM cti_history WHERE provider=? AND status='rate_limited' AND checked_at>? LIMIT 1", (p, now-86400)).fetchone():
                    pause = "Rate limited"
                elif conn.execute("SELECT 1 FROM cti_history WHERE provider=? AND status='auth_error' AND checked_at>? LIMIT 1", (p, now-AUTH_RETRY)).fetchone():
                    pause = "Authentication failed"
                elif used >= limit:
                    pause = "Daily budget reached"
            result.append({"name": name, "id": p, "enabled": configured, "used": used, "limit": limit,
                           "total": len(ips), "pause": pause, **counts[p]})
        return result
    finally:
        conn.close()


def request_refresh(ip):
    """Schedule existing records for refresh, subject to one-hour cooldown and quotas."""
    if not public_ip(ip):
        return False
    conn = db.connect()
    try:
        now = int(time.time())
        if not conn.execute("SELECT 1 FROM sessions WHERE src_ip=? LIMIT 1", (ip,)).fetchone():
            return False
        for p in PROVIDERS:
            if enabled(p):
                conn.execute("UPDATE cti_cache SET next_check=? WHERE ip=? AND provider=? AND checked_at<=?",
                             (now, ip, p, now - MIN_REFRESH))
        conn.commit()
        return True
    finally:
        conn.close()


def set_watch(ip, watched):
    conn = db.connect()
    try:
        if not conn.execute("SELECT 1 FROM sessions WHERE src_ip=? LIMIT 1", (ip,)).fetchone():
            return False
        if watched:
            conn.execute("INSERT OR IGNORE INTO cti_watchlist(ip) VALUES (?)", (ip,))
        else:
            conn.execute("DELETE FROM cti_watchlist WHERE ip=?", (ip,))
        conn.commit()
        return True
    finally:
        conn.close()


def history(ip):
    conn = db.connect()
    try:
        return [dict(r) for r in conn.execute("""SELECT provider,checked_at,status,data FROM cti_history
                    WHERE ip=? ORDER BY checked_at DESC LIMIT 50""", (ip,))]
    finally:
        conn.close()
