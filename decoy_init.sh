#!/bin/bash
set -e

mkdir -p /home/ubuntu/{.ssh,projects,backups} /var/www/acme-portal/{public,logs} /opt/acme/{scripts,config} /var/backups/acme /var/log/acme /srv/database

cat > /home/ubuntu/README.txt <<'EOT'
Acme Technologies - Production Server
Environment: production
Hostname: web-prod-01
Owner: Infrastructure Operations
Application: Acme Customer Portal
EOT

cat > /home/ubuntu/projects/deployment_notes.txt <<'EOT'
ACME PRODUCTION DEPLOYMENT NOTES
Application: Customer Portal
Web tier: Apache 2.4
Database: MySQL 8
Cache: Redis
Backup schedule: Daily
Last maintenance: 2026-12-15
EOT

cat > /home/ubuntu/projects/server_inventory.csv <<'EOT'
hostname,role,environment,status
web-prod-01,web-server,production,active
db-prod-01,database,production,active
cache-prod-01,redis-cache,production,active
EOT

cat > /var/www/acme-portal/public/index.html <<'EOT'
<!DOCTYPE html>
<html><head><title>Acme Customer Portal</title></head>
<body><h1>Acme Technologies</h1><p>Customer Portal</p></body></html>
EOT

cat > /opt/acme/config/app.yaml <<'EOT'
application: acme-portal
environment: production
port: 8080
database:
  host: db-prod-01.internal
  name: acme_customers
cache:
  host: cache-prod-01.internal
  port: 6379
EOT

cat > /opt/acme/config/production.env <<'EOT'
APP_NAME=acme-portal
APP_ENV=production
APP_DEBUG=false
DB_HOST=db-prod-01.internal
DB_DATABASE=acme_customers
DB_USERNAME=acme_app
DB_PASSWORD=NOT_A_REAL_PASSWORD
REDIS_HOST=cache-prod-01.internal
EOT

cat > /opt/acme/scripts/backup.sh <<'EOT'
#!/bin/bash
# Acme nightly backup simulation
echo "Starting Acme backup..."
echo "Backup completed successfully."
EOT
chmod 750 /opt/acme/scripts/backup.sh

cat > /var/backups/acme/backup_manifest.txt <<'EOT'
Acme backup manifest
Date: 2026-12-17
Database: acme_customers
Type: Full backup
Status: Completed
Archive: acme_customers_20261217.sql
EOT

cat > /srv/database/users_export.csv <<'EOT'
id,username,department,status
1001,jsmith,engineering,active
1002,amiller,operations,active
1003,rpatel,finance,active
1004,svc_backup,infrastructure,active
EOT

cat > /var/log/acme/application.log <<'EOT'
2026-12-18 08:00:01 INFO Application started
2026-12-18 08:01:14 INFO Database connection established
2026-12-18 08:05:32 INFO Scheduled health check completed
2026-12-18 08:10:08 WARN Failed login attempt for user admin
2026-12-18 08:12:44 INFO Background worker started
EOT

cat > /var/log/acme/backup.log <<'EOT'
2026-12-17 02:00:00 INFO Backup started
2026-12-17 02:04:21 INFO Database export completed
2026-12-17 02:05:10 INFO Backup finished successfully
EOT

touch -d '2026-12-17 02:05:10' /var/backups/acme/backup_manifest.txt
echo "Acme production decoy environment initialized."
