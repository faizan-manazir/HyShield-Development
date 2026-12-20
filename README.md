# HyShield

**HyShield** is a hybrid SSH honeypot and defensive telemetry platform for controlled security research and digital-forensic investigation. It combines a Cowrie-based SSH/Telnet honeypot, a Docker-backed command-execution environment, a local bridge and output-sanitization layer, optional AI-assisted output refinement, and a Python FastAPI SIEM dashboard.

> **Live demonstration:** [https://hyshield.tech](https://hyshield.tech)  
> The public homepage is available at the root URL. The authenticated SIEM is available through the **SIEM Login** link.  
> **Research use only:** deploy only on infrastructure you own or are explicitly authorized to operate. Keep the honeypot isolated from production assets.

## Project at a glance

| Area | Implementation |
|---|---|
| Honeypot | Cowrie SSH/Telnet honeypot |
| Command execution | Docker container named `fake-ubuntu` |
| Integration bridge | Python TCP bridge, intended to listen on loopback port `5050` |
| Output handling | Sanitization and selected AI-assisted output refinement |
| Telemetry | Cowrie JSON-lines log |
| SIEM | Python, FastAPI, Jinja templates, plain JavaScript and SQLite |
| Analysis | Session correlation, heuristic risk scoring, alert triage and selected MITRE ATT&CK mappings |
| Visualization | Activity dashboards, event/session investigation, actor summaries and approximate IP geolocation |
| Reporting | On-demand standalone HTML security report |
| Public deployment | Azure Ubuntu VM, Nginx reverse proxy and Let's Encrypt TLS |

## Architecture

```text
                 Remote SSH/Telnet interaction
                              |
                              v
                    Cowrie honeypot service
                              |
                              v
                  HyShield command integration
                              |
                 +------------+------------+
                 |                         |
                 v                         v
          Local TCP bridge          Output sanitizer
          127.0.0.1:5050                   |
                 |                         |
                 v                         |
        Docker command container <---------+
             fake-ubuntu
                 |
                 v
        Cowrie JSON-lines telemetry
                 |
                 v
        Python SIEM log ingestor
                 |
                 v
          SQLite data store
                 |
       +---------+----------+
       |                    |
       v                    v
 Correlation/scoring    FastAPI dashboard
 and ATT&CK mapping     pages and API
       |                    |
       +---------+----------+
                 |
                 v
          Analyst browser
```

The exact command flow depends on the active Cowrie protocol/backend configuration. The bridge, Docker executor and Cowrie's own optional LLM integration are distinct components; configuring one does not automatically configure the others.

## SIEM capabilities

- Incremental ingestion of Cowrie JSON-lines telemetry.
- SQLite persistence for events, sessions, alerts, checkpoints, settings and audit records.
- Heuristic session scoring and risk bands.
- Selected MITRE ATT&CK technique associations.
- Security overview, live activity, event explorer, actor and session investigations.
- Alert triage, role-based access and administrative audit history.
- Interactive threat map using approximate public-IP geolocation where enabled.
- Export of a standalone HTML report.
- FastAPI OpenAPI interface at `/docs` when authenticated.

Scores and ATT&CK mappings are investigative aids, not calibrated probabilities or proof of attribution. IP geolocation is approximate and must not be treated as a person's precise location.

## Repository layout

```text
.
├── src/                       # Cowrie source tree
├── etc/                       # Cowrie configuration templates
├── var/                       # Cowrie runtime data and logs (protect; do not publish)
├── bridge_server.py           # Local command bridge
├── docker_executor.py         # Docker-backed command execution
├── sanitizer.py               # Output sanitization
├── ai_refiner.py              # Optional Groq-backed output refinement
├── docker/                    # Cowrie image/build resources
├── python-siem/
│   ├── app/                   # FastAPI app, ingestion, auth, queries and UI
│   ├── docs/                  # Detailed SIEM documentation
│   ├── tests/                 # SIEM tests
│   ├── requirements.txt
│   └── run.py
└── docs/
    ├── DEPLOYMENT.md          # Azure/Nginx/TLS deployment record
    └── OPERATIONS.md          # Service operations and troubleshooting
```

Runtime logs, databases, credentials, API keys, authentication secrets, private keys and local environment files must remain outside source control.

## Documentation

| Document | Description |
|---|---|
| [Deployment guide](docs/DEPLOYMENT.md) | Current Azure deployment, domain, DNS, Nginx, HTTPS, systemd and network exposure |
| [Operations guide](docs/OPERATIONS.md) | Service status, restart, logs, backups, tests and troubleshooting |
| [Python SIEM README](python-siem/README.md) | SIEM installation, pages, roles, testing and configuration |
| [SIEM project documentation](python-siem/docs/PROJECT_DOCUMENTATION.md) | Detailed SIEM architecture, ingestion, data model, scoring, routes, security and limitations |
| [Cowrie documentation](https://docs.cowrie.org/en/latest/) | Upstream Cowrie configuration and reference |

## Development setup

The deployed project checkout uses the `snapshot/current-project` branch of [HyShield-Development](https://github.com/faizan-manazir/HyShield-Development). Keep development changes on that branch unless the maintainers explicitly change the workflow. Do not push development changes to `main`.

For a local development checkout:

```bash
git clone --branch snapshot/current-project --single-branch https://github.com/faizan-manazir/HyShield-Development.git
cd HyShield-Development
```

Create and activate the project's Python environment, then install the Cowrie and custom-component dependencies according to the checked-in requirement files and the Cowrie version in this checkout. The Python SIEM has its own dependency file and can be run independently:

```bash
cd python-siem
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
python run.py
```

By default, the SIEM binds to `127.0.0.1:8000`. Open `http://127.0.0.1:8000` locally. On first run, complete the initial administrator setup. Point `COWRIE_LOG_PATH` or the SIEM Settings page to a readable Cowrie JSON-lines file.

The root-level Cowrie/bridge setup and Groq configuration are described in the repository's development setup notes and source configuration. Keep API keys in protected environment files; never commit them.

## Production deployment summary

The currently verified public deployment uses:

- Azure Ubuntu VM.
- Nginx on public ports `80` and `443`, proxying to the dashboard on `127.0.0.1:8000`.
- Domain names `hyshield.tech` and `www.hyshield.tech`.
- Let's Encrypt certificate managed by Certbot, with HTTP redirected to HTTPS.
- systemd services: `nginx`, `docker`, `cowrie`, `hyshield-bridge` and `hyshield-dashboard`.
- Docker container `fake-ubuntu`, configured with restart policy `unless-stopped`.
- Cowrie JSON log consumed by the dashboard from the deployment's configured log path.

All five services were observed active after a full VM reboot, and both domain names returned successful HTTPS responses. See the [deployment guide](docs/DEPLOYMENT.md) for the verified configuration and the [operations guide](docs/OPERATIONS.md) for commands.

## Testing

Run the Python SIEM test suite from its directory:

```bash
cd python-siem
python -m pytest -q
```

Run the checks relevant to any Cowrie, bridge or Docker-executor changes as well. A passing automated suite does not replace an end-to-end test using a controlled SSH interaction and confirmation that the resulting event appears in the SIEM.

## Security and research limitations

- Use an isolated VM and Docker environment; do not connect the decoy to production systems or sensitive networks.
- Do not expose the bridge port, Docker socket, dashboard application port or database to the public Internet.
- Expose the dashboard only through the configured HTTPS reverse proxy and authentication controls.
- Review Azure Network Security Group rules and host firewall rules; allow only the ports required for administration, web access and the honeypot listener.
- Protect Cowrie logs, session recordings, SQLite data, exported reports and authentication secrets.
- Keep Groq or other API credentials in protected environment files and rotate any credential that is exposed.
- Treat all captured commands, usernames, IP addresses and other telemetry as untrusted and potentially sensitive.
- Preserve original logs when performing forensic analysis. A dashboard record is not a replacement for the source log.
- Do not infer attacker identity or physical location from heuristic scores, ATT&CK labels or geolocation.

## Research context

HyShield is an academic defensive-research platform for observing SSH honeypot telemetry and supporting session reconstruction. Research claims should be tied to the experiment configuration, collected source data, repeatable procedures and documented limitations. Controlled test results must not be described as real-world attack observations unless that is what the data actually represents.
