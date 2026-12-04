# MedTrack Production Deployment & Hosting Guide

This document defines the deployment architecture, environment separation, security hardening, persistent storage layout, hosting platform compatibility, and recovery procedures for **MedTrack** (`wsgi:application`).

---

## 1. Development vs. Production Startup Commands

### Local Development (Single Process)
```powershell
cd Medtrack-main
..\.venv\Scripts\flask.exe --app app db upgrade
..\.venv\Scripts\flask.exe --app app run --host 127.0.0.1 --port 5000
```

### Linux Production (Gunicorn — Recommended for PaaS & VPS)
Never run `flask run` or `debug=True` in production. Use the included `gunicorn.conf.py` and `wsgi.py` entrypoint:
```bash
gunicorn -c gunicorn.conf.py wsgi:application
```
*(The included `Procfile` runs `web: gunicorn -c gunicorn.conf.py wsgi:application` automatically on Render/Railway.)*

### Windows Server Production (Waitress)
```powershell
waitress-serve --host=127.0.0.1 --port=8000 --threads=8 wsgi:application
```

---

## 2. Demo vs. Real Hospital Environment Separation

Keep demonstration and production hospital databases, Redis stores, secrets, and persistent storage directories **100% physically separated**:

| Setting | Environment A: Public Demo | Environment B: Hospital Production |
|---|---|---|
| `MEDTRACK_ENV` | `development` (if running demo CLI) or `production` after seeding | `production` |
| `APP_DEPLOYMENT_MODE` | `demo` | `production` |
| `DATABASE_URL` | Dedicated demo PostgreSQL database | Dedicated production PostgreSQL database |
| `PERSISTENT_STORAGE_DIR` | Dedicated demo volume (e.g. `/var/data/medtrack-demo`) | Dedicated production volume (e.g. `/var/data/medtrack-prod`) |
| Demo Seeding CLI (`seed-demo`, `seed-patient-demo`, `seed-demo-feedback`) | Permitted only before locking `MEDTRACK_ENV=production` | **Hard-blocked** by `IS_PRODUCTION` (`ClickException` / `RuntimeError`) |
| Accounts & Data | Synthetic `[DEMO]` hospital, fixtures, & `[DEMO]` feedback badges only | Strictly authorized hospital admins, real equipment, & real feedback |

- **Public demo safety**: Demonstration visitors browse the public patient portal without staff access. Do **not** expose privileged `demo_superadmin` or `demo_hospadmin` passwords on public pages or in source control.

### Controlled One-Time Demonstration Environment Bootstrap (Environment A Only)
Never run demo seeders against a real hospital database. On a brand-new, physically isolated demonstration database (`APP_DEPLOYMENT_MODE=demo`):
```bash
# 1. Start with dedicated isolated demo DATABASE_URL, Redis, and PERSISTENT_STORAGE_DIR
export MEDTRACK_ENV=development
export APP_DEPLOYMENT_MODE=demo
export DEMO_MODE=true
export ALLOW_ONE_TIME_DEMO_BOOTSTRAP=YES_ISOLATED_DEMO_ONLY
export MEDTRACK_DEMO_PASSWORD="<strong-non-repo-demo-password>"

# 2. Apply schema and run the guarded 5-factor demo initializer (refuses non-empty real hospitals)
flask --app app db upgrade
flask --app app bootstrap-demo-env --confirm-isolated-demo --from-env

# 3. Immediately lock runtime security and unset bootstrap variables before starting Gunicorn
unset ALLOW_ONE_TIME_DEMO_BOOTSTRAP
unset MEDTRACK_DEMO_PASSWORD
export MEDTRACK_ENV=production
gunicorn -c gunicorn.conf.py wsgi:application
```

---

## 3. PostgreSQL Setup, SSL & Migrations

Provision a dedicated least-privilege PostgreSQL user (no `SUPERUSER`, `CREATEDB`, or `CREATEROLE`):
```sql
CREATE USER medtrack_user WITH PASSWORD '<strong-generated-password>';
CREATE DATABASE medtrack OWNER medtrack_user;
\c medtrack
GRANT ALL ON SCHEMA public TO medtrack_user;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO medtrack_user;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT USAGE, SELECT ON SEQUENCES TO medtrack_user;
```

Set connection and pooling variables cleanly in your host secret store:
- `DATABASE_URL=postgresql+psycopg2://<user>:<password>@<host>:5432/medtrack`
- `DB_SSLMODE=require` (`verify-full` recommended when CA certificates are provided by the cloud host)
- `DB_POOL_SIZE=5`, `DB_MAX_OVERFLOW=10`, `DB_POOL_TIMEOUT=30`, `DB_POOL_RECYCLE=1800`

Initialize a fresh production database safely:
```bash
flask --app app db upgrade
flask --app app seed
flask --app app create-admin
```
*(Or pass `MEDTRACK_ADMIN_USER` + `MEDTRACK_ADMIN_PASSWORD` transiently during provisioning with `flask --app app create-admin --from-env`, then **immediately unset** those env vars after creation.)*

### Safe Credential Rotation
1. Rotate database credentials in PostgreSQL (`ALTER USER medtrack_user WITH PASSWORD '<new-password>';`), update `DATABASE_URL` in platform secrets, and perform a zero-downtime worker restart.
2. Generate a new Flask session key (`python -c "import secrets; print(secrets.token_hex(32))"`) and update `SECRET_KEY` (note: active browser sessions will be required to sign in again cleanly).
3. Configure a dedicated `MFA_ENCRYPTION_KEY` (`python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"`) in platform secrets so encrypted TOTP secrets remain independent of `SECRET_KEY`.
4. Emergency break-glass MFA recovery for a locked-out administrator: `flask --app app reset-mfa --username <username> --require-password-change`.

---

## 4. Redis Distributed Rate Limiting & Security Headers

- Multi-worker Gunicorn deployments (`WEB_CONCURRENCY > 1` or `GUNICORN_WORKERS > 1`) **must** configure external Redis (`RATELIMIT_STORAGE_URI=redis://:<password>@<host>:6379/0`).
- When `MEDTRACK_ENV=production` and `WEB_CONCURRENCY > 1`, `app.py` refuses to start with `memory://` unless `ALLOW_INMEMORY_RATELIMIT=true` is explicitly forced for single-process diagnostics.
- Configure HTTPS & proxy termination headers:
  - `SESSION_COOKIE_SECURE=true`
  - `TRUST_PROXY_HEADERS=true`
  - `HSTS_SECONDS=31536000`
- Application responses enforce strict CSP (`script-src 'self' https://cdn.jsdelivr.net https://unpkg.com; object-src 'none'; frame-ancestors 'self'; base-uri 'self'; form-action 'self'`), `X-Frame-Options: SAMEORIGIN`, `X-Content-Type-Options: nosniff`, and `Referrer-Policy`.

---

## 5. Persistent Upload Storage Strategy

Do **not** store production uploads on ephemeral container filesystems (`static/uploads` or local `instance/uploads` inside redeployed containers are lost on restart/redeploy).

Configure **`PERSISTENT_STORAGE_DIR`** pointing to your mounted persistent disk/volume (for example `/var/data/medtrack`):
- **`PUBLIC_UPLOAD_ROOT`** (`<PERSISTENT_STORAGE_DIR>/public_uploads`): stores approved equipment photos, doctor photos, and hospital hero photos (`uploads/equipment/`, `uploads/doctors/`). Served safely via `/static/uploads/<path>` (allowing **only** `equipment/` and `doctors/` prefixes, blocking directory traversal).
- **`PRIVATE_UPLOAD_ROOT`** (`<PERSISTENT_STORAGE_DIR>/private_uploads`): stores maintenance work-order documents (`maintenance_docs/`) and calibration certificates (`calibration_certs/`). Served **strictly** behind RBAC + hospital/department authorization checks (`/maintenance/documents/<id>/download`, `/calibrations/<id>/certificate`); never accessible via `/static/`.
- **`LOG_FILE`** (`<PERSISTENT_STORAGE_DIR>/logs/medtrack.log`): rotating logs (`5 MB × 5` backups).

---

## 6. Hosting Compatibility & Resource Requirements

Minimum recommended resources per environment: **1–2 vCPU, 1–2 GB RAM**, **10+ GB persistent storage** (database + uploads/backups), managed **PostgreSQL 16/17**, and managed **Redis**.

| Platform | Configuration Notes | Important Tier Limitations |
|---|---|---|
| **Render** | Web Service running `Procfile` (`gunicorn -c gunicorn.conf.py wsgi:application`), Render Managed PostgreSQL, Render Key Value (Redis), Health Check Path `/health/ready`, Mount **Persistent Disk** at `/var/data/medtrack`. | Free Render Web Services sleep on inactivity, use ephemeral disks (uploads vanish on deploy), and free PostgreSQL expires/lacks backups. Requires paid starter Web + Disk + Managed PG + Redis for reliable production. |
| **Railway** | Deploy from repo (`Procfile`), attach Railway PostgreSQL plugin (`DATABASE_URL` + `DB_SSLMODE=require`), Railway Redis plugin (`RATELIMIT_STORAGE_URI`), attach **Railway Volume** at `/var/data/medtrack`, Healthcheck `/health/ready`. | Free trial credits are time/usage capped; single mounted volume covers uploads & logs, but ensure external/scheduled `pg_dump` backups off-volume. |
| **Linux VPS (Ubuntu + Nginx + systemd)** | Run Gunicorn as a dedicated non-root user bound to `127.0.0.1:8000` managed by `systemd`, local or managed PostgreSQL 17 + Redis, `/var/data/medtrack` with automated `pg_dump` cron + off-site sync, Nginx reverse proxy with Let's Encrypt TLS (`ProxyFix` enabled). | Full OS patching, UFW firewall (`22/80/443` only), TLS renewal, and off-server backup replication are operator-managed. |

---

## 7. Backup & Disaster Recovery

Run verified compressed dumps via `scripts/backup_restore.py` or `pg_dump`:
```bash
# Backup with SHA-256 manifest
python -m scripts.backup_restore backup --output-dir /var/backups/medtrack --retain-days 14

# Verify backup archive & checksum
python -m scripts.backup_restore verify --input-file /var/backups/medtrack/medtrack_backup_YYYYMMDD_HHMMSS.dump

# Restore to an isolated recovery DB first (never overwrite live DB blind)
pg_restore -h 127.0.0.1 -p 5432 -U <privileged_owner> -d <recovery_db> --no-owner --no-privileges medtrack_backup.dump
flask --app app db upgrade
```
Back up **`PERSISTENT_STORAGE_DIR`** (`public_uploads/` and `private_uploads/`) on the same schedule as PostgreSQL backups.

---

## 8. Pre-Deployment Readiness Checklist

- [ ] Repository audited: `.env`, `*.db`, `*.bak`, `*.dump`, `logs/`, `static/uploads/`, `.venv/` excluded via `.gitignore`.
- [ ] Managed PostgreSQL provisioned with least-privilege `medtrack_user` and `DB_SSLMODE=require`.
- [ ] Managed Redis provisioned and `RATELIMIT_STORAGE_URI=redis://...` configured.
- [ ] Persistent disk mounted at `/var/data/medtrack` (`PERSISTENT_STORAGE_DIR` set).
- [ ] Fresh `SECRET_KEY` (>= 32 chars), `MEDTRACK_ENV=production`, `APP_DEPLOYMENT_MODE=production`, `SESSION_COOKIE_SECURE=true`, `TRUST_PROXY_HEADERS=true`.
- [ ] `flask --app app db upgrade`, `flask --app app seed`, and `flask --app app create-admin` executed cleanly.
- [ ] Reverse proxy HTTPS TLS active; `/health` (`200`) and `/health/ready` (`200`) verified.
- [ ] Automated off-host PostgreSQL + upload backup cron tested with isolated restore verification.
