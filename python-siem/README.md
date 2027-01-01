# HyShield Python SIEM

The Python SIEM is HyShield's authenticated monitoring and investigation application. It ingests Cowrie JSON-lines telemetry, stores source events and derived investigation data in SQLite, and provides a FastAPI dashboard and JSON API.

> **Full technical documentation:** [Project Documentation](docs/PROJECT_DOCUMENTATION.md)  
> **Whole-platform deployment:** [Root Deployment Guide](../docs/DEPLOYMENT.md)  
> **Service operation:** [Operations Guide](../docs/OPERATIONS.md)

## Features

- Incremental Cowrie JSON-lines ingestion and SQLite persistence.
- Session correlation, heuristic risk scoring and selected MITRE ATT&CK mappings.
- Security overview, live activity, alerts, event explorer, actor summaries and session investigations.
- Approximate public-IP geolocation and interactive map (can be disabled).
- Role-based access for Super Admin, Security Analyst and Read-Only Auditor.
- Authentication and administrative audit history.
- Standalone HTML exports for a current dashboard snapshot or a custom UTC date range and optional source IP.
- FastAPI OpenAPI interface at `/docs`.

Scores are heuristic indicators, not probabilities. ATT&CK mappings are behavioral references, not attribution. Geolocation is approximate and not a person's precise location.

## Requirements

- Python 3.10 or newer compatible with the dependencies.
- Packages in `requirements.txt`.
- Read access to the Cowrie JSON-lines log.
- Write access to the SIEM data directory.

No Node.js, npm, TypeScript build or separate database server is required.

## Run locally

From this directory:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
python run.py
```

Windows PowerShell:

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python run.py
```

The default bind is `127.0.0.1:8000`. Open `http://127.0.0.1:8000`. On first run, create the initial Super Admin account at `/setup`, then sign in.

Point the SIEM at the Cowrie log before relying on the dashboard:

```bash
COWRIE_LOG_PATH=/path/to/cowrie.json python run.py
```

The deployment can also set `COWRIE_LOG_PATH` in the service environment or select a readable log source through the authorized Settings interface.

## Main pages

| Route | Purpose |
|---|---|
| `/` | Public HyShield homepage (production deployment) |
| `/dashboard` | Authenticated SIEM security overview |
| `/live` | Recent Cowrie activity |
| `/geomap` | Approximate source-IP map |
| `/mitre` | Selected ATT&CK technique matches |
| `/alerts` | Alert triage |
| `/explorer` | Event search and filtering |
| `/actors` | Source-IP activity summaries |
| `/sessions`, `/sessions/{id}` | Session timeline and investigation |
| `/settings` | Supported system settings |
| `/users` | User management for authorized administrators |
| `/audit-logs` | Administrative and authentication audit history |
| `/reports/export.html` | Standalone HTML report download |
| `/reports/custom` | Custom report form with UTC dates and optional source IP |
| `/reports/custom.html` | Download the filtered standalone HTML report |
| `/docs` | FastAPI OpenAPI explorer (authenticated) |

The public HyShield homepage is served by the parent application at `/` in the production Nginx deployment; the SIEM login flow takes users to the dashboard.

## Dashboard and reports

Security Overview shows live telemetry and the collection window in UTC. **Open Sessions** counts session records without a recorded disconnect (including pre-authentication connections); **Total captured** counts all retained session records, open or closed. Missing disconnect events can leave stale sessions marked open. Click either counter to open the Sessions list with the matching status filter. The list shows Open/Closed status and supports All, Open and Closed filters alongside the existing sorts (up to 500 matching sessions in view). The Telemetry Distribution donut and legend refresh together; Connection events counts event records, not unique sessions. Open a session to review its timeline, captured command activity and risk assessment. On narrow screens, swipe horizontally inside the User Management and Audit Logs tables to see additional columns.

On **Security Overview**, select **Export HTML Report** for a current snapshot or **Custom Report** to set the start and end dates in UTC. Both dates are included. Leave **Source IP** blank to include every source in the selected window, or enter one IPv4 or IPv6 address. The download is a standalone HTML file based on telemetry already ingested into SQLite. The collection window shown on the dashboard describes available telemetry and can differ from the requested report dates.

## Authentication and data

The first-run setup is available only while no user accounts exist. Passwords are stored as salted scrypt hashes. Sessions use signed, HttpOnly cookies with an eight-hour expiry. The signing secret is stored in `data/auth_secret` unless `HYSHIELD_AUTH_SECRET` is supplied.

Roles are enforced server-side:
- **Super Admin:** full supported administrative access.
- **Security Analyst:** investigation access and permitted alert actions.
- **Read-Only Auditor:** read-only investigation and audit-log access.

Protect the entire data directory, including the SQLite database, settings and authentication secret. Exported reports may contain IP addresses, usernames and command telemetry.

## Tests

Run from this directory:

```bash
python -m pip install -r requirements.txt
python -m pytest -q
```

Passing automated tests does not replace an end-to-end check using a controlled SSH interaction and the real Cowrie log.

## Configuration

The main environment variables are:

| Variable | Default | Purpose |
|---|---|---|
| `COWRIE_LOG_PATH` | `data/cowrie.json` | Cowrie JSON-lines input |
| `HYSHIELD_DATA` | `data/` | Runtime data directory |
| `HYSHIELD_DB` | Under data directory | Optional explicit SQLite path |
| `HOST` / `PORT` | `127.0.0.1` / `8000` | Application bind |
| `POLL_SECONDS` | `2` | Log ingestion polling interval |
| `HYSHIELD_GEO` | `on` | Set to `off` to disable external IP geolocation |
| `HYSHIELD_COOKIE_SECURE` | `false` | Set to `true` behind HTTPS termination |
| `HYSHIELD_AUTH_SECRET` | Generated in data directory | Persistent session-signing secret |

Do not bind the application to `0.0.0.0` or expose port 8000 publicly in the production deployment. Nginx proxies to the loopback-bound application.

## Implementation and limitations

This Python application is the supported SIEM dashboard in the current project. It is a single Python application with Jinja templates, CSS and plain JavaScript. The SIEM's detailed architecture, routes, ingestion behavior, database handling, security controls, limitations and troubleshooting are documented in [PROJECT_DOCUMENTATION.md](docs/PROJECT_DOCUMENTATION.md).

The dashboard reads and analyzes Cowrie telemetry; it does not itself prove that a remote source compromised another system. Preserve original Cowrie logs for forensic work and validate log rotation, ingestion and retention behavior in the environment where the SIEM is deployed.

## HyShield 2.0 development

See [CTI and investigation workspace](docs/HYSHIELD_V2.md) for configuration, scope, limits and staging validation.
