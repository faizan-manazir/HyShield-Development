# HyShield Deployment Guide

This document records the currently verified HyShield deployment. It is specific to the deployed Azure Ubuntu VM and should be reviewed whenever the host, service definitions, ports, domain, or repository layout changes.

## 1. Deployment overview

| Item | Current deployment |
|---|---|
| Cloud | Microsoft Azure |
| Host OS | Ubuntu 24.04 LTS |
| Project directory | `/home/azureuser/hyshield` |
| Linux service account | `azureuser` |
| Public domain | [https://hyshield.tech](https://hyshield.tech) |
| Alternate hostname | [https://www.hyshield.tech](https://www.hyshield.tech) |
| Web ingress | Nginx on TCP 80 and 443 |
| SIEM application | FastAPI/Uvicorn on `127.0.0.1:8000` |
| Cowrie log input | `/home/azureuser/hyshield/var/log/cowrie/cowrie.json` |
| Docker decoy | `fake-ubuntu` |
| Development branch | `snapshot/current-project` |

The public homepage is served at `/`. The dashboard is available through the site's SIEM login flow (the dashboard route is `/dashboard`). Authentication is handled by the Python SIEM application.

## 2. Request and telemetry paths

### Web request path

```text
Browser
  |
  | HTTPS :443 (HTTP :80 redirects to HTTPS)
  v
Nginx
  |
  | reverse proxy
  v
127.0.0.1:8000
  |
  v
HyShield Python SIEM / FastAPI
```

Nginx is the public web entry point. The FastAPI process is bound to loopback and should not be exposed directly through an Azure NSG rule.

### Honeypot telemetry path

```text
Remote SSH client
       |
       v
Cowrie service
       |
       v
Local HyShield bridge <----> Docker container: fake-ubuntu
       |
       v
Cowrie JSON-lines log
       |
       v
Python SIEM ingestor
       |
       v
SQLite + dashboard
```

The bridge is intended to remain local to the VM. Confirm the actual listener address from the service and socket state before changing network rules.

## 3. Domain and DNS

The domain is `hyshield.tech`; `www.hyshield.tech` is configured as an alternate hostname.

The authoritative DNS records were checked directly and both A records returned the Azure VM's public IPv4 address:

| Type | Name | Target |
|---|---|---|
| A | `@` | Azure VM public IPv4 |
| A | `www` | Same Azure VM public IPv4 |

Public resolution was verified using Google Public DNS (`8.8.8.8`) and Cloudflare DNS (`1.1.1.1`). The exact public IP is intentionally not repeated here; confirm the current address in Azure before changing DNS.

Nameserver delegation was also traced to the registrar's Orderbox DNS nameservers. Do not change nameservers or DNSSEC settings unless you are deliberately migrating DNS providers and have verified the replacement zone.

Useful checks:

```bash
dig @8.8.8.8 hyshield.tech A +short
dig @1.1.1.1 hyshield.tech A +short
dig @8.8.8.8 www.hyshield.tech A +short
dig +trace NS hyshield.tech
```

## 4. Nginx reverse proxy

The Nginx site is managed at:

```text
/etc/nginx/sites-available/hyshield
/etc/nginx/sites-enabled/hyshield
```

The site uses the hostnames `hyshield.tech` and `www.hyshield.tech`, and proxies application requests to `http://127.0.0.1:8000`. Certbot manages the HTTPS server blocks and HTTP-to-HTTPS redirect. Inspect the live file before editing because Certbot may add or change server blocks:

```bash
sudo nginx -T
sudo nginx -t
```

For a public-facing Nginx proxy, set these in the HTTPS site's HyShield
`location` block. Replace incoming forwarding headers with the client address
observed by Nginx. Appending the incoming chain would allow a client to choose
its login rate-limit bucket.

```nginx
proxy_set_header X-Forwarded-For $remote_addr;
proxy_set_header X-Real-IP $remote_addr;
proxy_set_header X-Forwarded-Proto $scheme;
```

Keep Uvicorn bound to loopback. The `python run.py` entry point disables Uvicorn's
proxy-header rewriting so the application can check the direct peer.

After a deliberate configuration change:

```bash
sudo nginx -t && sudo systemctl reload nginx
```

Do not replace the entire Nginx file with an old example without first reviewing the active Certbot-managed configuration.

## 5. HTTPS and certificate renewal

A Let's Encrypt certificate was issued for both `hyshield.tech` and `www.hyshield.tech`. The certificate files are managed by Certbot under:

```text
/etc/letsencrypt/live/hyshield.tech/fullchain.pem
/etc/letsencrypt/live/hyshield.tech/privkey.pem
```

The certificate was verified as valid after issuance. Both HTTP hostnames returned `301` and both HTTPS hostnames returned `200` in a GET request check. A Certbot renewal dry-run was also completed successfully.

Check certificate details:

```bash
sudo certbot certificates
sudo certbot renew --dry-run
```

Keep TCP 80 reachable for the HTTP-01 validation/renewal flow used by this deployment. Keep TCP 443 reachable for HTTPS. Do not disable port 80 while relying on HTTP-01 renewal.

## 6. systemd services and Docker

The following services were enabled and observed active after a full VM reboot:

| Service | Responsibility |
|---|---|
| `nginx` | Public HTTP/HTTPS ingress and reverse proxy |
| `docker` | Container runtime |
| `cowrie` | SSH/Telnet honeypot |
| `hyshield-bridge` | Local bridge between Cowrie integration and Docker execution |
| `hyshield-dashboard` | Python SIEM dashboard |

The dashboard service runs from `/home/azureuser/hyshield/python-siem` using the project's `venv` Python interpreter. Its configured Cowrie input is `/home/azureuser/hyshield/var/log/cowrie/cowrie.json`; geolocation is disabled in the service environment (`HYSHIELD_GEO=off`).

Configure the sensor map location in the `hyshield-dashboard` systemd service
environment. Use `sudo systemctl edit hyshield-dashboard` and set these under
`[Service]` using `Environment="NAME=value"` (one line per setting).

| Variable | Value |
|---|---|
| `HONEYPOT_NAME` | Sensor display name |
| `HONEYPOT_LAT` | Latitude in decimal degrees |
| `HONEYPOT_LNG` | Longitude in decimal degrees |
| `HONEYPOT_CITY` | Deployment city |
| `HONEYPOT_COUNTRY` | Deployment country |

The name, city and country default to `Unset`. Set both coordinates to display
a sensor pin and destination arcs. Restart `hyshield-dashboard` after saving.

The `fake-ubuntu` container uses Docker restart policy `unless-stopped`. It is a separately managed container; the upstream Cowrie Docker Compose file is not the control mechanism for this decoy container.

Verify service state:

```bash
systemctl is-active nginx docker cowrie hyshield-bridge hyshield-dashboard
systemctl is-enabled nginx docker cowrie hyshield-bridge hyshield-dashboard
sudo docker ps --filter name=fake-ubuntu
sudo docker inspect -f '{{.HostConfig.RestartPolicy.Name}}' fake-ubuntu
```

All five services returned `active` after the documented reboot test. Repeat these checks after service-definition or host changes.

## 7. Azure network exposure

The deployment requires public web access on TCP 80 and 443. The honeypot listener must be allowed only on the port configured for Cowrie and intended for the demonstration. Administrative SSH access should be restricted to trusted source IPs wherever practical.

Keep these internal application interfaces private:

- SIEM/Uvicorn: `127.0.0.1:8000`
- Bridge: loopback-only listener (expected port `5050`)

Do not add public NSG rules for TCP 8000, TCP 5050, the Docker API/socket, or the SQLite database. Review both the Azure Network Security Group and Ubuntu host firewall when changing exposure. Confirm the active Cowrie listener with `ss -ltnp` and the Azure NSG before documenting or changing the honeypot port.

## 8. Deployment verification

The following checks were completed during the deployment:

- [x] DNS A records for apex and `www` resolve to the Azure VM.
- [x] Nginx recognizes both domain names.
- [x] Let's Encrypt certificate covers both domain names.
- [x] HTTP requests redirect to HTTPS (301).
- [x] HTTPS GET requests return 200 for both hostnames.
- [x] Certbot renewal dry-run completed.
- [x] Docker, Cowrie, bridge, dashboard and Nginx are enabled and active after VM reboot.
- [x] Public homepage loads after reboot.
- [x] Honeypot was confirmed operational after reboot.

These checks establish the state observed during deployment; repeat them after infrastructure or application changes.

## 9. Updating the application

Application code and documentation can continue to be updated without changing DNS or reissuing the certificate.

For a dashboard code/template/static-asset change, run the SIEM tests and then restart only the dashboard service when needed:

```bash
cd /home/azureuser/hyshield/python-siem
/home/azureuser/hyshield/venv/bin/python -m pytest -q
sudo systemctl restart hyshield-dashboard
sudo systemctl status hyshield-dashboard --no-pager
```

For Cowrie, bridge, Docker or Nginx changes, identify the affected component and its service/configuration first. Do not restart unrelated services unnecessarily. Always inspect `git status --short` before staging, and stage only the intended source/documentation files.

## 10. Important operational cautions

- Keep runtime logs, SQLite data, authentication secrets, API keys, private keys and local environment files out of Git.
- Do not overwrite `python-siem/data/` or `var/log/cowrie/` during an update.
- Do not run a broad `git add .` on the live deployment; runtime files and local backups may be present.
- Preserve the existing service definitions and inspect them before modifying startup behavior.
- Keep development work on `snapshot/current-project`; do not push project changes to `main`.
