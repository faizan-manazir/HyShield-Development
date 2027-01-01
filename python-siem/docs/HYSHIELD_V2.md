# HyShield 2.0 — lightweight CTI and investigation workspace

## Scope
The development branch preserves SQLite, FastAPI, Cowrie, the Docker bridge and dark theme. It adds no database servers, dependencies, active scanning or container services. Back up SQLite and test in staging before merging/restarting; schema creation is additive.

- Source Countries → source IPs → IP profile → sessions. Search, country/risk/date/watchlist filters, sorting, pagination and CSV export. Source and country windows select sessions by start time; Explorer selects events by timestamp.
- Dedicated IP Reputation, IOC candidates, commands, attempted usernames, SSH clients/HASSH, watchlist, Reports and SIEM Sensor Health views.
- Command, username and client analytics analyze at most the newest 10,000 relevant events, showing up to 50 groups. The IOC inventory defaults to all retained sessions, groups observed source IPs separately (counted in sessions), and scans the latest 10,000 command/file events independently (artifacts counted in events). Searches run before the 250 matching artifact display cap. Authentication-only activity still contributes observed source IPs; no source or artifact is automatically confirmed malicious. URLs are defanged and query strings/fragments stripped. Nothing is fetched or executed. Shared client fingerprints do not identify a person.
- Local behavioral risk stays independent of external reputation. Unknown/no-match/error are not benign.
- Low-confidence potential fingerprinting flag: multiple distinct system-discovery commands without observed subsequent weaponization. This may be ordinary reconnaissance. Existing sessions get the rule on re-evaluation; no automatic replay.
- Sensor Health covers SIEM ingestion and CTI, not independent Cowrie/Docker health.

## Optional external reputation
External enrichment is **off by default**. Enable only after reviewing provider terms and privacy requirements for authorized research. Do not submit sensitive indicators, particularly to VirusTotal (queried indicators may enter its dataset). Never send credentials, raw commands, session content, malware, URLs or files to external providers.

Configure the dashboard's protected systemd environment file (0600; never commit):
```
HYSHIELD_CTI=on
HYSHIELD_ABUSEIPDB_KEY=<your-key>
HYSHIELD_GREYNOISE_KEY=<your-key>
HYSHIELD_OTX_KEY=<your-key>
# Optional, only if provider terms and privacy permit:
# HYSHIELD_VIRUSTOTAL_KEY=<your-key>
```
Each provider is independently enabled by its key. One sequential daemon thread uses SQLite, 30-second cycles, 72-hour cache, 1-hour manual-refresh cooldown, and a 24-hour provider pause after HTTP 429. Rolling local daily ceilings are 200 AbuseIPDB, 5 GreyNoise, 50 OTX and 25 VirusTotal. These are not guarantees of provider allowances; choose safe lower limits using `HYSHIELD_ABUSEIPDB_DAILY_LIMIT`, `HYSHIELD_GREYNOISE_DAILY_LIMIT`, `HYSHIELD_OTX_DAILY_LIMIT`, and `HYSHIELD_VIRUSTOTAL_DAILY_LIMIT`. GreyNoise may also have weekly limits. Use the existing single web-worker deployment; multi-process use requires cross-process quota coordination. Lookups are only for observed globally routable IPs; no arbitrary lookup or auto-blocking. Analysts/admins can watch sources or request refresh, auditors are read-only. CSV formula prefixes are escaped.

### Local feed matching
- `HYSHIELD_SPAMHAUS_DROP_FILE=/path/to/drop.jsonl` — operator-maintained reviewed DROP JSONL (cidr field) or one CIDR per line.
- `HYSHIELD_IOC_FEED_FILE=/path/to/indicators.csv` — operator-normalized CSV with header `type,value,source`. Types: IP, Domain, URL, SHA-256. Use approved exports such as URLhaus or ThreatFox, normalize URLs to omit query/fragment, and name the actual source. Entries are matched locally and never contacted. This does not automatically download feeds. Refresh the files routinely. Files exceeding 5 MiB or 50,000 rows are not fully processed.

## Fingerprinting
A honeypot fingerprinting attempt tries to distinguish a decoy from a genuine server. Review protocol, shell, filesystem and system identity consistency using controlled authorized tests. The new heuristic reports possible probing; it does not alter Cowrie's SSH implementation, Docker bridge, sanitizer, or security restrictions. A separate isolated consistency audit is needed before runtime changes. Do not weaken isolation or expose the real host to achieve realism; undetectability cannot be guaranteed.

## Validation
Run `python tests/check_v2.py` from the SIEM directory for self-contained integration/unit checks with temporary SQLite, synthetic events and mocked CTI (no external requests). Run the existing pytest suite when its sample log fixture and dependencies are available.
