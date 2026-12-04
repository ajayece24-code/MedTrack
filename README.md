# 🏥 MedTrack – Smart Hospital Asset & Biomedical Management Platform

MedTrack is a production-oriented Smart Hospital Asset Management Platform built with **Flask**, **PostgreSQL**, **SQLAlchemy / Alembic**, **Argon2id authentication**, **RBAC**, and **Chart.js / ReportLab / OpenPyXL** reporting.

---

## ✨ Implemented Capabilities

- **Hospital Administration**: Hospital profile & configuration, department CRUD with unique codes, building/floor/location hierarchy, user-to-department assignments, and granular department permissions.
- **Hospital Asset Management (22+ Fields)**: Equipment registration, editing, safe retirement/deletion, department/location transfers, allocation tracking, unique scannable QR codes (`/scan`), image uploads, CSV/Excel bulk import & export, and full lifecycle history.
- **Maintenance & Calibration Workflow**: Preventive maintenance scheduling, corrective work orders, technician assignment, priority & workflow tracking (`Open` -> `Assigned` -> `In Progress` -> `On Hold` -> `Completed` / `Cancelled`), spare parts, service costs, protected document uploads, printable service reports, calibration schedules/certificates, overdue alerts, and safety-critical equipment inspection sign-off before returning to service.
- **Inventory & Supplier (Vendor) Management**: Vendor profiles (contacts, tax ID, products supplied, contract dates), hospital inventory items with min/reorder thresholds, expiry tracking, transaction-safe stock updates (`Purchase`, `Consumption`, `Movement`, `Adjustment`), and negative-stock enforcement.
- **Live Hospital Asset Dashboard**: Real-time KPIs, role-based visibility, department/date filtering, paginated notification center, and 5 real DB-backed Chart.js charts.
- **Professional Reporting System (14 Reports)**: Operational, maintenance, calibration, warranty, stock, procurement, expenditure, and privacy-sanitized user activity audit reports with **PDF** (numbered `Page X of Y` + hospital headers), **Excel (.xlsx)**, and **CSV** exports.
- **Patient Portal & Trust Transparency**: Public hospital profiles (`/hospitals/<id>`), specialist & diagnostic service directories, equipment catalogue with strict redaction, operating hours (`Asia/Kolkata` + overnight windows), live privacy-preserving token queues & 30-day rush-hour analytics, verified-visit patient feedback moderation, and multi-hospital comparison (`/compare-hospitals`).
- **Internal Read-Only Viewer Portal**: Dedicated `/viewer/dashboard` sidebar layout for hospital-scoped read-only monitoring, equipment analytics, and sanitized audit logs.
- **Security & Production Hardening**: Argon2id password hashing, account lockout, Redis-ready distributed rate limiting, strict CSP (`script-src` without `'unsafe-inline'`), persistent upload volume support (`PERSISTENT_STORAGE_DIR`), security headers, immutable audit logs, structured logging, `ProxyFix`, and `/health` + `/health/ready` probes.

---

## 🛠️ Technology Stack

| Layer | Technology |
|---|---|
| Backend | Python 3.12+, Flask, Flask-Login, Flask-WTF, Flask-Limiter |
| Database & Migrations | PostgreSQL 16/17, SQLAlchemy 2.x, Flask-Migrate / Alembic |
| WSGI Server | Waitress (Windows / Cross-Platform) or Gunicorn (Linux) + Nginx/Caddy HTTPS |
| Security | `argon2-cffi`, `CSRFProtect`, RBAC + Hospital/Department Scoping |
| Reporting & Assets | ReportLab, OpenPyXL, `qrcode`, Pillow, Chart.js |

---

## 🐘 1. PostgreSQL Database Setup Instructions

Connect to PostgreSQL as `postgres` (use a dedicated, least-privilege application role in production — **do not** grant `SUPERUSER` to `medtrack_user`):

```sql
CREATE USER medtrack_user WITH PASSWORD '<choose-a-strong-db-password>';
CREATE DATABASE medtrack OWNER medtrack_user;
\c medtrack
GRANT ALL ON SCHEMA public TO medtrack_user;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO medtrack_user;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT USAGE, SELECT ON SEQUENCES TO medtrack_user;
```

---

## ⚙️ 2. Environment & Dependency Setup

1. Activate the project virtual environment inside `Medtrack-main\` (if creating fresh, run `python -m venv .venv` first):

```powershell
cd Medtrack-main
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python -m pip check
```

*(On Linux/macOS: `python3 -m venv .venv && source .venv/bin/activate && pip install -r requirements.txt && pip check`)*

2. Copy `.env.example` to `.env` (never commit `.env`):

```powershell
Copy-Item .env.example .env
```

3. Generate a strong `SECRET_KEY` and configure PostgreSQL in `.env`:

```powershell
python -c "import secrets; print(secrets.token_hex(32))"
```

Key required production variables in `.env`:

| Variable | Description | Production Value |
|---|---|---|
| `MEDTRACK_ENV` | Runtime mode (`production` enforces strict `SECRET_KEY`) | `production` |
| `DATABASE_URL` | PostgreSQL SQLAlchemy URI | `postgresql+psycopg2://medtrack_user:<pwd>@127.0.0.1:5432/medtrack` |
| `DB_SSLMODE` | PostgreSQL TLS mode | `require` (or `prefer` for local Unix socket/loopback) |
| `SECRET_KEY` | Explicit >= 32-char random key | `<generated-64-hex-chars>` |
| `SESSION_COOKIE_SECURE` | Send session/remember cookies over HTTPS only | `true` |
| `TRUST_PROXY_HEADERS` | Enable `ProxyFix` behind TLS-terminating reverse proxy | `true` |
| `RATELIMIT_STORAGE_URI` | Rate-limiter backend (`redis://...` required when `WEB_CONCURRENCY > 1`) | `redis://127.0.0.1:6379/0` |
| `MFA_ENCRYPTION_KEY` | Dedicated Fernet key for encrypting staff TOTP secrets at rest | `<generated-fernet-key>` |
| `MFA_REQUIRED_ROLES` | Comma-separated roles requiring MFA enrollment in production | `Super Admin,Hospital Admin` |
| `PERSISTENT_STORAGE_DIR` | Persistent disk mount for public/private uploads and logs | `/var/data/medtrack` |
| `LOG_FILE` | Rotating application log path (relative to `instance/` or absolute) | `logs/medtrack.log` |

> See [DEPLOYMENT.md](DEPLOYMENT.md) for complete Render, Railway, Linux VPS, demo vs. production environment separation, credential rotation, and disaster recovery instructions.

---

## 🔄 3. Database Migrations & Initial Bootstrap

Apply all Alembic migrations and seed canonical RBAC roles, categories, and baseline reference data:

```powershell
flask --app app db upgrade
flask --app app seed
```

Create the initial Super Admin securely (never stored with hardcoded credentials):

```powershell
flask --app app create-admin
```

*(Optional SQLite-to-PostgreSQL one-time import if upgrading an older SQLite deployment, opening `medtrack.db` strictly read-only):*

```powershell
python -m scripts.migrate_sqlite_to_postgres --sqlite-path medtrack.db
```

---

## 🚀 4. Production Deployment (WSGI + HTTPS + Health Checks)

Never run `flask run` or `app.run(..., debug=True)` in production. Use a production WSGI server behind an HTTPS reverse proxy (Nginx / Caddy / AWS ALB).

### Option A: Windows / Cross-Platform (Waitress)

```powershell
waitress-serve --host=127.0.0.1 --port=8000 --threads=8 wsgi:application
```

### Option B: Linux (Gunicorn)

```bash
gunicorn -c gunicorn.conf.py wsgi:application
```

### Reverse Proxy HTTPS Termination (Nginx Example)

Terminate TLS 1.2/1.3 at Nginx and forward to `127.0.0.1:8000` (with `TRUST_PROXY_HEADERS=true` and `SESSION_COOKIE_SECURE=true` in `.env`):

```nginx
server {
    listen 80;
    server_name medtrack.example.org;
    return 301 https://$host$request_uri;
}

server {
    listen 443 ssl http2;
    server_name medtrack.example.org;

    ssl_certificate     /etc/letsencrypt/live/medtrack.example.org/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/medtrack.example.org/privkey.pem;
    client_max_body_size 16M;

    location / {
        proxy_pass http://127.0.0.1:8000;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}
```

### Health Check Endpoints

- **Liveness**: `GET /health` -> `200 OK` `{"service": "medtrack", "status": "ok"}`
- **Readiness**: `GET /health/ready` -> verifies live PostgreSQL query (`SELECT 1`), returning `200 OK` (`{"database": "connected", "status": "ready"}`) or `503 Service Unavailable`.

---

## 💾 5. Backup & Restore Instructions

MedTrack includes `scripts/backup_restore.py` to create compressed PostgreSQL custom-format dumps (`pg_dump --format=custom`) with SHA-256 integrity manifests (`.sha256`) and automatic retention pruning.

### Create a Verified Backup

```powershell
python -m scripts.backup_restore backup --output-dir backups --retain-days 14
```

*(Also back up persistent uploads in `$PERSISTENT_STORAGE_DIR` or `static/uploads/` and `instance/uploads/`.)*

### Verify Backup Integrity

```powershell
python -m scripts.backup_restore verify --input-file backups/medtrack_backup_YYYYMMDD_HHMMSS.dump
```

### Restore from Backup (Verifies SHA-256 Before Restoring)

```powershell
python -m scripts.backup_restore restore --input-file backups/medtrack_backup_YYYYMMDD_HHMMSS.dump
```

---

## 🧪 6. Test Execution Instructions

Run the complete automated test suite (uses isolated temporary test databases with synthetic non-patient data and runs all Alembic migrations on every suite):

```powershell
python -m unittest discover -s tests -v
```

Run an individual module suite:

```powershell
python -m unittest tests.test_auth_and_rbac -v
python -m unittest tests.test_reports -v
python -m unittest tests.test_phase14d tests.test_phase14e tests.test_phase15a -v
python -m unittest tests.test_production_readiness -v
```
