# HyShield

**HyShield — Hybrid AI-Driven SSH Honeypot Framework with Dockerized Command Execution** is a defensive cybersecurity research platform that captures SSH honeypot activity, provides an isolated environment for command interaction, and turns collected telemetry into searchable security-investigation data.

**Live deployment:** [https://hyshield.tech](https://hyshield.tech)  
The root page is the public project homepage. Use **SIEM sign in** to access the authenticated monitoring dashboard.

> **Authorized research only.** Deploy this platform only on systems and networks you own or are explicitly authorized to monitor. A honeypot is an exposed decoy and must be isolated from production infrastructure.

---

## 1. What the project does

HyShield combines four main capabilities:

1. **SSH honeypot collection:** Cowrie accepts and records inbound SSH/Telnet interactions, including session activity and commands.
2. **Controlled command environment:** HyShield's integration components route supported command execution to a Docker-backed decoy environment rather than a real host shell.
3. **Output handling and optional AI assistance:** Sanitization helps keep responses consistent with the intended decoy environment. Selected system-information commands can use an optional Groq-backed refinement component when configured.
4. **Security monitoring and investigation:** A Python FastAPI SIEM ingests Cowrie JSON-lines telemetry, stores records in SQLite, correlates activity and presents it through an authenticated web dashboard.

The purpose is to study attacker behavior, preserve useful telemetry and support digital-forensic reconstruction in a controlled environment. It is not an endpoint protection product and does not attribute activity to a real-world individual.

## 2. Architecture

### High-level data flow

```text
       Remote SSH/Telnet client
                  |
                  v
          Cowrie honeypot
                  |
          HyShield integration
                  |
          Local bridge service
                  |
          Docker command executor
                  |
             fake-ubuntu
                  |
       Cowrie JSON-lines telemetry
                  |
          Python SIEM ingestor
                  |
             SQLite store
                  |
       FastAPI + Jinja dashboard
                  |
             Analyst
```

The bridge, Docker executor, sanitizer and optional AI-refinement code are separate integration components. The precise command path is determined by the active Cowrie protocol/backend configuration; do not assume that every Cowrie command is executed through the bridge or that the optional AI refiner handles every command.

### Main components

| Component | Responsibility |
|---|---|
| Cowrie | SSH/Telnet honeypot protocol, simulated interaction and session/event logging |
| `bridge_server.py` | Local integration service for supported command requests |
| `docker_executor.py` | Executes supported decoy commands in the Docker environment |
| `fake-ubuntu` | Isolated decoy container presented as a Linux-like environment |
| `sanitizer.py` | Removes or normalizes selected environment details from command output |
| `ai_refiner.py` | Optional AI-assisted refinement for selected system-information responses |
| Cowrie JSON log | Append-oriented JSON-lines source telemetry |
| Python SIEM | Log ingestion, persistence, queries, analysis, authentication and dashboard |
| SQLite | Stores SIEM events and derived application data |

### SIEM processing

The SIEM reads the configured Cowrie JSON-lines log, processes new records and persists information in SQLite. It uses event/session data to support investigation views, risk indicators, alert triage and selected MITRE ATT&CK technique associations. The dashboard is designed to make telemetry easier to explore; the original Cowrie log remains the primary source record for forensic review.

## 3. Features

### Honeypot and decoy

- Cowrie-based SSH/Telnet honeypot.
- Docker-backed decoy command environment using `fake-ubuntu`.
- Local bridge and command-execution integration.
- Output sanitization for selected environment details.
- Optional Groq-backed AI response refinement for selected commands.
- Cowrie JSON-lines telemetry for subsequent analysis.

### Python SIEM dashboard

- Security overview and activity summaries.
- Live activity view.
- Event explorer and filtering.
- Session investigation and timelines.
- Actor/source-IP activity summaries.
- Alert review and triage.
- Selected MITRE ATT&CK mappings.
- Threat-map visualization using approximate IP geolocation when enabled.
- Role-based access and user management.
- Administrative/authentication audit history.
- System settings.
- Standalone HTML report export.

### Web interface

- The responsive public homepage introduces the platform, architecture, technology and research. Its example SSH terminal illustrates how a Cowrie command appears as a SIEM event.
- The HyShield shield appears on the homepage and in the dashboard sidebar. The homepage, dashboard, sign-in and initial-setup pages share the same browser favicon.
- Security Overview uses larger metric values and panel headings, with stronger contrast for alert descriptions, status labels and map legends. Shared dashboard styles improve navigation, table readability and visible keyboard focus. Light and dark appearance modes remain available.

The homepage uses [home.html](python-siem/app/templates/home.html) and [home.css](python-siem/app/static/home.css). Dashboard pages share [base.html](python-siem/app/templates/base.html) and [style.css](python-siem/app/static/style.css). Both stylesheets are served directly by the app.

### Roles

The application includes server-side role controls for:

- **Super Admin:** administrative access, user management and system configuration.
- **Security Analyst:** security investigation and permitted alert-management actions.
- **Read-Only Auditor:** read-only access to permitted investigation and audit information.

The exact permissions are enforced by the application; hiding a navigation link is not a substitute for server-side authorization.

## 4. SIEM pages and routes

| Route | Purpose |
|---|---|
| `/` | Public HyShield homepage in the deployed application |
| `/login` | SIEM sign-in |
| `/setup` | Initial administrator setup when no users exist |
| `/dashboard` | Authenticated security overview |
| `/live` | Recent honeypot activity |
| `/geomap` | Approximate source-IP activity map |
| `/mitre` | Selected MITRE ATT&CK associations |
| `/alerts` | Alert triage |
| `/explorer` | Event exploration and filtering |
| `/actors` | Actor/source-IP summaries |
| `/sessions` | Session list and investigation |
| `/settings` | System settings |
| `/users` | User administration for authorized roles |
| `/audit-logs` | Administrative and authentication audit records |
| `/reports/export.html` | Downloadable standalone HTML report |
| `/docs` | FastAPI OpenAPI documentation, subject to application access controls |

The homepage is public. SIEM pages require authentication according to the application's route and role controls.

## 5. Technology stack

| Layer | Technologies |
|---|---|
| Honeypot | Cowrie, Python |
| Command execution | Docker, Linux |
| Integration | Python bridge and executor |
| Optional AI | Groq API integration |
| Backend | Python, FastAPI, Uvicorn |
| Frontend | Jinja templates, HTML, CSS, JavaScript |
| Persistence | SQLite |
| Web server | Nginx |
| TLS | Let's Encrypt, Certbot |
| Hosting | Microsoft Azure Ubuntu VM |
| Service management | systemd |

The current SIEM frontend is served by the Python application using templates, CSS and JavaScript; it does not require a separate Node.js frontend build for the deployed dashboard.

## 6. Repository structure

```text
HyShield/
├── src/                         # Cowrie source tree
├── etc/                         # Cowrie configuration
├── var/                         # Runtime files and logs; keep private
├── bridge_server.py             # Local command bridge
├── docker_executor.py           # Docker command executor
├── sanitizer.py                 # Output sanitization
├── ai_refiner.py                # Optional AI response refinement
├── docker/                      # Docker-related build/configuration
├── python-siem/
│   ├── app/
│   │   ├── main.py               # FastAPI routes and application setup
│   │   ├── ...                   # Auth, ingestion, queries, charts and helpers
│   │   ├── templates/            # Jinja HTML templates
│   │   └── static/               # CSS, JavaScript and static assets
│   ├── data/                     # Runtime database/settings; do not commit
│   ├── tests/                    # SIEM automated tests
│   ├── requirements.txt
│   └── run.py                    # SIEM application entry point
└── README.md
```

Some paths and files may vary with the checked-out Cowrie revision. Runtime data directories must not be treated as source-code directories.

## 7. Running the Python SIEM locally

The SIEM can be run independently for UI/backend development. From the repository root:

```bash
cd python-siem
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
python run.py
```

By default, the application listens on `127.0.0.1:8000`. Open [http://127.0.0.1:8000](http://127.0.0.1:8000). On a fresh data directory, complete the initial administrator setup.

Point the application to a Cowrie JSON-lines file using the environment variable:

```bash
COWRIE_LOG_PATH=/path/to/cowrie.json python run.py
```

Use the actual log path for your environment. The production deployment uses:

```text
/home/azureuser/hyshield/var/log/cowrie/cowrie.json
```

Do not use the production database or authentication secret for disposable local tests. Keep local secrets and runtime files out of Git.

## 8. Production deployment

The currently verified public instance is deployed on an Azure Ubuntu 24.04 VM.

### Public web path

```text
Internet
   |
   | TCP 80 / 443
   v
 Nginx
   |
   | reverse proxy
   v
127.0.0.1:8000
   |
   v
HyShield FastAPI SIEM
```

- Domain: `hyshield.tech`
- Alternate hostname: `www.hyshield.tech`
- Web server: Nginx
- Application: FastAPI/Uvicorn on loopback port `8000`
- TLS: Let's Encrypt certificate managed by Certbot
- HTTP: redirects to HTTPS
- Public application URL: [https://hyshield.tech](https://hyshield.tech)

The dashboard application port is not intended to be exposed directly to the Internet. Nginx is the public web entry point.

### Persistent services

The following services were enabled and observed active after a full VM reboot:

| systemd service | Purpose |
|---|---|
| `nginx` | HTTP/HTTPS reverse proxy |
| `docker` | Container runtime |
| `cowrie` | SSH/Telnet honeypot |
| `hyshield-bridge` | Local command integration bridge |
| `hyshield-dashboard` | Python SIEM dashboard |

The `fake-ubuntu` container is configured with Docker restart policy `unless-stopped`.

### Deployment verification performed

- Apex and `www` DNS records resolve to the VM.
- TLS certificate covers both hostnames.
- HTTP requests redirect to HTTPS.
- HTTPS homepage requests returned HTTP 200.
- The core services were active after a full VM reboot.
- The honeypot was confirmed working after reboot.

These are deployment checks observed at the time of verification, not a guarantee that the service will remain available indefinitely.

## 9. Configuration and runtime data

The SIEM supports environment-based configuration. Relevant settings include:

| Variable | Purpose |
|---|---|
| `COWRIE_LOG_PATH` | Cowrie JSON-lines input file |
| `HYSHIELD_DATA` | SIEM runtime data directory |
| `HYSHIELD_DB` | Optional explicit SQLite database path |
| `HOST` / `PORT` | Application bind address and port |
| `POLL_SECONDS` | Log polling interval |
| `HYSHIELD_GEO` | Enable/disable external IP geolocation |
| `HYSHIELD_COOKIE_SECURE` | Secure-cookie behavior behind HTTPS |
| `HYSHIELD_AUTH_SECRET` | Optional persistent session-signing secret |

The deployed dashboard service sets its Cowrie log path to `/home/azureuser/hyshield/var/log/cowrie/cowrie.json` and disables geolocation using `HYSHIELD_GEO=off`.

Important runtime data includes:

- Cowrie JSON-lines logs and rotated log files.
- SIEM SQLite database.
- SIEM settings.
- Persistent authentication signing secret.
- Exported reports and investigation artifacts.

Protect these files and back them up securely. Do not overwrite or delete them during application updates. Never commit credentials, API keys, private keys, authentication secrets, databases or raw production logs.

## 10. Time and forensic handling

Use UTC as the reference time standard for server-side event collection and correlation wherever possible. UTC avoids ambiguity when correlating records from services or systems in different time zones. Local-time display can be applied at the presentation layer, provided the timezone is clearly identified.

For forensic work:

- Preserve original Cowrie log files, including rotated files.
- Record the time zone and clock source used by each system.
- Treat captured command strings and other honeypot input as attacker-controlled data.
- Preserve source records before parsing, filtering or exporting derived reports.
- Document collection and analysis steps so another researcher can reproduce them.

The SIEM is an analysis aid; it does not replace preservation and validation of original evidence.

## 11. Testing and validation

Run the Python SIEM tests:

```bash
cd python-siem
python -m pytest -q
```

For a meaningful end-to-end check, also:

1. Confirm Cowrie, bridge, Docker and dashboard services are running.
2. Make a controlled SSH connection to the configured honeypot listener from an authorized test source.
3. Perform harmless test commands in the decoy session.
4. Confirm Cowrie writes the expected JSON-lines events.
5. Confirm the SIEM ingests and displays the session and related events.
6. Review service logs if any stage fails.

A passing unit test suite alone does not prove the complete honeypot-to-dashboard pipeline is functioning.

## 12. Operations quick reference

Run these commands on the deployed Ubuntu VM.

Check core services:

```bash
systemctl is-active nginx docker cowrie hyshield-bridge hyshield-dashboard
systemctl is-enabled nginx docker cowrie hyshield-bridge hyshield-dashboard
```

Check the decoy container:

```bash
sudo docker ps --filter name=fake-ubuntu
sudo docker inspect -f '{{.HostConfig.RestartPolicy.Name}}' fake-ubuntu
```

Inspect listening ports:

```bash
sudo ss -ltnp
```

View logs:

```bash
sudo journalctl -u cowrie -n 100 --no-pager
sudo journalctl -u hyshield-bridge -n 100 --no-pager
sudo journalctl -u hyshield-dashboard -n 100 --no-pager
sudo journalctl -u nginx -n 100 --no-pager
```

Follow the dashboard log:

```bash
sudo journalctl -u hyshield-dashboard -f
```

Restart only the affected service:

```bash
sudo systemctl restart hyshield-dashboard
```

Check certificate and renewal:

```bash
sudo certbot certificates
sudo certbot renew --dry-run
```

Keep TCP 80 available for the HTTP-01 certificate renewal method used by this deployment, and TCP 443 available for HTTPS.

## 13. Security considerations and limitations

- Isolate the honeypot and decoy container from production systems and sensitive networks.
- Do not expose the bridge listener, Docker socket/API, SIEM port `8000`, SQLite database or runtime data directories publicly.
- Restrict administrative SSH access to trusted source addresses wherever practical.
- Review Azure Network Security Group and host firewall rules whenever listeners or services change.
- Keep API keys in protected environment files and rotate any key that is exposed.
- Treat all captured commands, usernames, IP addresses and session data as untrusted and potentially sensitive.
- Heuristic risk scores are indicators for analyst review, not calibrated probabilities.
- ATT&CK associations describe possible behavioral patterns; they do not prove intent or attribution.
- IP geolocation is approximate and must not be used to identify a person's exact location.
- AI-generated or refined command output is not authoritative evidence of the underlying host or attacker.

## 14. Research context

HyShield supports academic research into SSH honeypot telemetry, attacker interaction patterns, digital-forensic reconstruction and evidence integrity. Experimental claims must be tied to the exact code version, configuration, dataset, test procedure and limitations used in the experiment. Controlled fault-injection or simulated activity must be identified as such and must not be presented as real-world attacker behavior.

## 15. Development workflow

The active development branch for this project is `snapshot/current-project`. Do not push project changes to `main` unless the repository maintainers explicitly change this instruction.

Clone the development branch:

```bash
git clone --branch snapshot/current-project --single-branch https://github.com/faizan-manazir/HyShield-Development.git
cd HyShield-Development
```

Before editing or committing:

```bash
git branch --show-current
git status --short
git diff --check
```

Preserve unrelated changes and runtime data. Stage only intended source or documentation files; avoid indiscriminate `git add .` on the deployed VM. Run relevant tests, inspect the diff, commit to `snapshot/current-project`, and verify the affected service after deployment.

---

## Credits and upstream references

- [Cowrie SSH/Telnet Honeypot](https://github.com/cowrie/cowrie)
- [Cowrie Documentation](https://docs.cowrie.org/en/latest/)
- [FastAPI](https://fastapi.tiangolo.com/)
- [Docker](https://docs.docker.com/)
- [MITRE ATT&CK](https://attack.mitre.org/)
