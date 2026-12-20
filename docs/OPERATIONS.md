# HyShield Operations Guide

This guide covers routine checks and maintenance for the deployed HyShield instance. Run commands on the Azure Ubuntu VM unless a step says otherwise.

## 1. Connect to the VM

Connect using the approved SSH key and the VM's configured management port. Do not publish private keys or paste them into project documentation.

After connecting:

```bash
cd /home/azureuser/hyshield
git branch --show-current
git status --short
```

The expected development branch is `snapshot/current-project`. Review the working tree before changing files.

## 2. Check all services

```bash
systemctl is-active nginx docker cowrie hyshield-bridge hyshield-dashboard
systemctl is-enabled nginx docker cowrie hyshield-bridge hyshield-dashboard
```

The expected state is `active` for the first command and `enabled` for the second.

For detailed status:

```bash
sudo systemctl status nginx --no-pager
sudo systemctl status docker --no-pager
sudo systemctl status cowrie --no-pager
sudo systemctl status hyshield-bridge --no-pager
sudo systemctl status hyshield-dashboard --no-pager
```

## 3. View service logs

Use the journal rather than guessing log-file locations:

```bash
sudo journalctl -u nginx -n 100 --no-pager
sudo journalctl -u docker -n 100 --no-pager
sudo journalctl -u cowrie -n 100 --no-pager
sudo journalctl -u hyshield-bridge -n 100 --no-pager
sudo journalctl -u hyshield-dashboard -n 100 --no-pager
```

Follow a service live:

```bash
sudo journalctl -u hyshield-dashboard -f
```

Cowrie also writes its JSON-lines telemetry to the configured log path:

```text
/home/azureuser/hyshield/var/log/cowrie/cowrie.json
```

Inspect recent records without modifying the log:

```bash
tail -n 20 /home/azureuser/hyshield/var/log/cowrie/cowrie.json
```

Treat logs as untrusted and potentially sensitive. They may contain attacker-controlled commands, IP addresses and usernames.

## 4. Check Docker and the decoy

```bash
sudo docker ps --filter name=fake-ubuntu
sudo docker inspect -f '{{.State.Status}}' fake-ubuntu
sudo docker inspect -f '{{.HostConfig.RestartPolicy.Name}}' fake-ubuntu
```

The expected restart policy is `unless-stopped`.

Do not remove or recreate the container casually: its current state and installed tools may be part of the active honeypot environment. The Cowrie upstream Compose file is not a replacement for the separately managed `fake-ubuntu` container.

## 5. Check listeners and web access

Inspect listening sockets:

```bash
sudo ss -ltnp
```

The intended public web entry points are Nginx on TCP 80 and 443. The SIEM should remain on `127.0.0.1:8000`; the bridge should remain loopback-only on its configured port (expected `5050`).

Check the public site:

```bash
curl -sS -o /dev/null -w 'HTTP %{http_code} -> %{url_effective}\n' http://hyshield.tech
curl -sS -o /dev/null -w 'HTTPS %{http_code}\n' https://hyshield.tech
curl -sS -o /dev/null -w 'HTTP %{http_code} -> %{url_effective}\n' http://www.hyshield.tech
curl -sS -o /dev/null -w 'HTTPS %{http_code}\n' https://www.hyshield.tech
```

Expected behavior: HTTP requests redirect (301) to HTTPS; HTTPS GET requests return 200 for the public homepage.

Check local dashboard response:

```bash
curl -sS -o /dev/null -w 'Dashboard upstream HTTP %{http_code}\n' http://127.0.0.1:8000/dashboard
```

A protected page may redirect to login or setup depending on account state. A response code alone does not prove that authentication and role enforcement work; test those in a browser as well.

## 6. Restart only the affected service

Examples:

```bash
sudo systemctl restart hyshield-dashboard
sudo systemctl restart hyshield-bridge
sudo systemctl restart cowrie
sudo systemctl restart nginx
```

Restart Docker only when the container runtime itself requires it:

```bash
sudo systemctl restart docker
```

Restarting Docker may interrupt the decoy container and honeypot execution. Check service status and `fake-ubuntu` afterward. Do not restart every service as a routine response to a dashboard-only change.

## 7. Test the Python SIEM

```bash
cd /home/azureuser/hyshield/python-siem
/home/azureuser/hyshield/venv/bin/python -m pytest -q
```

Review the actual exit code and test summary. A passing unit suite does not replace an end-to-end check that a controlled SSH interaction creates Cowrie telemetry and that the SIEM ingests and displays it.

## 8. Validate TLS and renewal

```bash
sudo certbot certificates
sudo certbot renew --dry-run
```

Keep TCP 80 open while using Let's Encrypt HTTP-01 renewal. Keep TCP 443 open for public HTTPS. Do not delete files under `/etc/letsencrypt/` manually.

## 9. Reboot verification

A full reboot was performed and the five core services were observed active afterward. To repeat the test during a maintenance window:

```bash
sudo reboot
```

Reconnect after the VM is available, then run:

```bash
systemctl is-active nginx docker cowrie hyshield-bridge hyshield-dashboard
sudo docker ps --filter name=fake-ubuntu
curl -sS -o /dev/null -w '%{http_code}\n' https://hyshield.tech
```

Also perform a controlled SSH honeypot interaction and confirm that a new event reaches the SIEM. Do not assume a successful homepage response proves the honeypot pipeline is healthy.

## 10. Protect and back up runtime data

Important data locations include:

| Data | Location |
|---|---|
| Cowrie JSON log | `/home/azureuser/hyshield/var/log/cowrie/cowrie.json` |
| SIEM SQLite database | `/home/azureuser/hyshield/python-siem/data/hyshield.db` |
| SIEM settings | `/home/azureuser/hyshield/python-siem/data/settings.json` |
| SIEM authentication signing secret | `/home/azureuser/hyshield/python-siem/data/auth_secret` |

The actual configured paths should be checked before backup or restore. Protect backups with restrictive permissions and store them separately from the VM. Preserve Cowrie source logs if they may be used for forensic work. Back up the database, settings and authentication secret together; losing or replacing the signing secret invalidates existing sessions.

Never commit logs, databases, `auth_secret`, API keys, private keys or local environment files.

## 11. Safe update workflow

1. Confirm the current branch and working tree.
2. Preserve unrelated local changes, backups and runtime logs.
3. Make the intended source or documentation change.
4. Run the relevant tests and inspect the diff.
5. Stage only named files; avoid `git add .`.
6. Commit on `snapshot/current-project`.
7. Push only that branch when ready.
8. Restart only the affected service after deployment.
9. Verify service status, public HTTPS and the relevant honeypot/SIEM workflow.

Useful review commands:

```bash
git branch --show-current
git status --short
git diff --check
git diff -- README.md docs/ python-siem/README.md python-siem/docs/
```

Do not push development changes to `main`.

## 12. Troubleshooting quick reference

| Symptom | First checks |
|---|---|
| Homepage unavailable | `systemctl status nginx`, `journalctl -u nginx`, DNS and Azure NSG TCP 80/443 |
| HTTPS/certificate error | `sudo certbot certificates`, `sudo nginx -t`, Nginx journal |
| Dashboard unavailable | `systemctl status hyshield-dashboard`, dashboard journal, local port 8000 |
| Login/session problems | Dashboard logs, persistent `data/auth_secret`, database and settings permissions |
| No new SIEM events | Cowrie log path, file readability, Cowrie journal, dashboard journal and ingestor status |
| Honeypot not accepting connections | Cowrie service, active listener from `ss -ltnp`, Azure NSG rule for configured honeypot port |
| Bridge/executor failure | Bridge journal, bridge listener, Docker service and `fake-ubuntu` state |
| Decoy container stopped | Docker journal, `docker inspect fake-ubuntu`, restart policy |

Make one change at a time and preserve the relevant logs before attempting recovery.
