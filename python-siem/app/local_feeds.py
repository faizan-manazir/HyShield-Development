"""Optional offline feed matching. Files are supplied by the operator; no URLs are fetched."""
from functools import lru_cache
import csv
import ipaddress
import json
import os
from pathlib import Path

MAX_BYTES = 5 * 1024 * 1024
MAX_ROWS = 50000


def _configured(name):
    raw = os.environ.get(name)
    if not raw:
        return None
    try:
        path = Path(raw)
        st = path.stat()
        if path.is_file() and st.st_size <= MAX_BYTES:
            return str(path), st.st_mtime_ns
    except OSError:
        pass
    return None


@lru_cache(maxsize=2)
def _networks(filename, mtime):
    networks = []
    try:
        with open(filename, encoding="utf-8") as f:
            for line in f:
                if len(networks) >= MAX_ROWS:
                    break
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                try:
                    # Spamhaus DROP JSONL includes a cidr field; plain CIDR files are accepted.
                    value = json.loads(line).get("cidr") if line.startswith("{") else line.split(";")[0].strip()
                    networks.append(ipaddress.ip_network(value, strict=True))
                except (ValueError, TypeError, AttributeError):
                    continue
    except (OSError, UnicodeError):
        return None
    return tuple(networks)


def drop_match(ip):
    configured = _configured("HYSHIELD_SPAMHAUS_DROP_FILE")
    if not configured:
        return None
    networks = _networks(*configured)
    if not networks:
        return None
    try:
        addr = ipaddress.ip_address(ip)
        return next((str(n) for n in networks if addr.version == n.version and addr in n), "")
    except ValueError:
        return None


@lru_cache(maxsize=2)
def _indicators(filename, mtime):
    result = {}
    try:
        with open(filename, encoding="utf-8", newline="") as f:
            for i, row in enumerate(csv.DictReader(f)):
                if i >= MAX_ROWS:
                    break
                kind = (row.get("type") or "").strip()
                value = (row.get("value") or "").strip()
                label = (row.get("source") or "").strip()[:80]
                if kind not in ("IP","URL","Domain","SHA-256") or not value or len(value)>300 or not label:
                    continue
                # The analyst UI uses defanged values. Normalize feed entries the same way.
                if kind != "SHA-256" and "[.]" not in value:
                    value = value.replace("https://","hxxps://").replace("http://","hxxp://").replace(".","[.]")
                result[(kind, value)] = label
    except (OSError, UnicodeError, csv.Error):
        return {}
    return result


def indicator_matches():
    configured = _configured("HYSHIELD_IOC_FEED_FILE")
    return _indicators(*configured) if configured else {}
