"""Production-readiness, security headers, health probes, error handling, and backup/restore tests."""

from datetime import date, datetime, timedelta, timezone
from io import BytesIO
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from flask_migrate import upgrade
import sqlalchemy as sa

from app import create_app
from config import Config, build_engine_options, normalize_database_url
from extensions import db
from models import Department, Equipment, Hospital, User
from scripts.backup_restore import (
    _pg_env_and_conn_args,
    backup_postgres,
    create_verified_sqlite_backup,
    prune_expired_backups,
    restore_postgres,
    restore_verified_sqlite_backup,
    verify_backup_checksum,
)
from security import ROLE_HOSPITAL_ADMIN
from seed import ensure_reference_data


class ProductionReadinessTests(unittest.TestCase):
    def setUp(self):
        self.db_fd, self.db_path = tempfile.mkstemp(suffix=".db")
        self.app = create_app(
            {
                "TESTING": True,
                "SQLALCHEMY_DATABASE_URI": f"sqlite:///{self.db_path}",
                "SECRET_KEY": "test-production-readiness-key-32chars!",
                "RATELIMIT_ENABLED": False,
                "TRUST_PROXY_HEADERS": True,
                "SESSION_COOKIE_SECURE": True,
                "MAX_CONTENT_LENGTH": 1024 * 1024,
            }
        )
        with self.app.app_context():
            upgrade()
            role_map, hosp = ensure_reference_data()
            dept_icu = db.session.execute(
                db.select(Department).filter_by(hospital_id=hosp.id, name="ICU")
            ).scalar_one()
            user = User(
                username="prod_test_admin",
                full_name="Synthetic Admin",
                email="synthetic_admin@example.test",
                role_id=role_map[ROLE_HOSPITAL_ADMIN].id,
                hospital_id=hosp.id,
                is_active=True,
            )
            user.set_password("StrongProdTest!2026#99")
            eq = Equipment(
                equipment_code="SYNTH-EQ-100",
                name="Synthetic Monitor X1",
                hospital_id=hosp.id,
                department_id=dept_icu.id,
                status="Available",
                condition="Good",
                maintenance_date=date.today() + timedelta(days=30),
            )
            db.session.add_all([user, eq])
            db.session.commit()
        self.client = self.app.test_client()

    def tearDown(self):
        with self.app.app_context():
            db.session.remove()
            db.engine.dispose()
        os.close(self.db_fd)
        if os.path.exists(self.db_path):
            os.remove(self.db_path)

    def test_production_secret_key_enforcement_and_pg_options(self):
        with self.assertRaises(RuntimeError):
            create_app(
                {
                    "TESTING": False,
                    "IS_PRODUCTION": True,
                    "SECRET_KEY_EXPLICIT": False,
                    "SECRET_KEY": "<replace-with-secure-random-secret>",
                    "SQLALCHEMY_DATABASE_URI": f"sqlite:///{self.db_path}",
                }
            )

        self.assertEqual(
            normalize_database_url("postgres://u:p@db.internal:5432/medtrack"),
            "postgresql://u:p@db.internal:5432/medtrack",
        )
        with patch.dict(os.environ, {"DB_SSLMODE": "require"}):
            opts = build_engine_options("postgresql+psycopg2://u:p@db.internal:5432/medtrack")
        self.assertTrue(opts["pool_pre_ping"])
        self.assertEqual(opts["connect_args"], {"sslmode": "require"})
        self.assertTrue(Config.SESSION_COOKIE_HTTPONLY)
        self.assertEqual(Config.SESSION_COOKIE_SAMESITE, "Lax")

    def test_health_endpoints_security_headers_and_error_handlers(self):
        live = self.client.get("/health")
        self.assertEqual(live.status_code, 200)
        self.assertEqual(live.get_json()["status"], "ok")

        ready = self.client.get("/health/ready", headers={"X-Forwarded-Proto": "https"})
        self.assertEqual(ready.status_code, 200)
        self.assertEqual(ready.get_json()["database"], "connected")
        self.assertEqual(ready.headers.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(ready.headers.get("X-Frame-Options"), "SAMEORIGIN")
        self.assertIn("default-src 'self'", ready.headers.get("Content-Security-Policy", ""))
        self.assertIn("max-age=", ready.headers.get("Strict-Transport-Security", ""))

        # Readiness probe returns clean 503 JSON without DB credentials/tracebacks when DB fails
        with patch.object(db.session, "execute", side_effect=sa.exc.SQLAlchemyError("secret_db_pw_leak")):
            degraded = self.client.get("/health/ready")
            self.assertEqual(degraded.status_code, 503)
            self.assertEqual(degraded.get_json()["status"], "degraded")
            self.assertNotIn(b"secret_db_pw_leak", degraded.data)

        # 404 handler
        not_found = self.client.get("/nonexistent-route-check")
        self.assertEqual(not_found.status_code, 404)

        # 413 Request Entity Too Large handler
        oversized = self.client.post(
            "/login",
            data={"blob": (BytesIO(b"A" * (1100 * 1024)), "big.bin")},
            content_type="multipart/form-data",
        )
        self.assertEqual(oversized.status_code, 413)

    def test_sqli_resilience_and_invalid_upload_rejection(self):
        # Simulate HTTPS client so secure cookies work over test client
        login_page = self.client.get("/login", base_url="https://localhost")
        html = login_page.data.decode("utf-8")
        marker = 'name="csrf_token" value="'
        start = html.index(marker) + len(marker)
        token = html[start : html.index('"', start)]

        resp = self.client.post(
            "/login",
            base_url="https://localhost",
            headers={"Referer": "https://localhost/login"},
            data={
                "csrf_token": token,
                "username": "prod_test_admin",
                "password": "StrongProdTest!2026#99",
            },
            follow_redirects=True,
        )
        self.assertEqual(resp.status_code, 200)
        self.assertIn("no-store", resp.headers.get("Cache-Control", ""))

        # SQL injection payload in dashboard search stays cleanly parameterized
        sqli_resp = self.client.get("/dashboard?q=' OR 1=1; DROP TABLE equipment; --", base_url="https://localhost")
        self.assertEqual(sqli_resp.status_code, 200)
        self.assertNotIn(b"SYNTH-EQ-100", sqli_resp.data)

        # Disguised non-image payload uploaded as equipment image is rejected
        add_page = self.client.get("/equipment", base_url="https://localhost")
        add_html = add_page.data.decode("utf-8")
        a_start = add_html.index(marker) + len(marker)
        a_token = add_html[a_start : add_html.index('"', a_start)]

        bad_img = self.client.post(
            "/equipment",
            base_url="https://localhost",
            headers={"Referer": "https://localhost/equipment"},
            data={
                "csrf_token": a_token,
                "equipment_id": "SYNTH-BADIMG-1",
                "equipment_name": "Bad Image Asset",
                "department": "ICU",
                "status": "Available",
                "condition": "Good",
                "equipment_image": (BytesIO(b"<script>alert(1)</script>"), "evil.png"),
            },
            content_type="multipart/form-data",
            follow_redirects=True,
        )
        self.assertEqual(bad_img.status_code, 400)
        self.assertIn(b"not a valid image", bad_img.data)

    def test_backup_checksum_retention_and_restore_integrity(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            # 1. Create verified SQLite online backup + SHA-256 manifest
            info = create_verified_sqlite_backup(self.db_path, tmp_dir, retain_days=14)
            backup_path = info["backup_path"]
            self.assertTrue(backup_path.is_file())
            self.assertTrue(info["manifest_path"].is_file())
            self.assertTrue(verify_backup_checksum(backup_path))

            # 2. Mutate database (simulate accidental deletion of equipment)
            with self.app.app_context():
                eq = db.session.execute(
                    db.select(Equipment).filter_by(equipment_code="SYNTH-EQ-100")
                ).scalar_one()
                db.session.delete(eq)
                db.session.commit()
                self.assertIsNone(
                    db.session.execute(db.select(Equipment).filter_by(equipment_code="SYNTH-EQ-100")).scalar_one_or_none()
                )
                db.session.remove()
                db.engine.dispose()

            # 3. Restore from verified backup and confirm equipment returns intact
            restore_verified_sqlite_backup(backup_path, self.db_path)
            with self.app.app_context():
                restored = db.session.execute(
                    db.select(Equipment).filter_by(equipment_code="SYNTH-EQ-100")
                ).scalar_one_or_none()
                self.assertIsNotNone(restored)
                self.assertEqual(restored.name, "Synthetic Monitor X1")

            # 4. Tamper detection fails loudly on corrupted backup
            tampered_copy = Path(tmp_dir) / "medtrack_backup_tampered.sqlite3"
            tampered_copy.write_bytes(b"corrupted bytes")
            info["manifest_path"].replace(tampered_copy.with_suffix(".sqlite3.sha256"))
            with self.assertRaises(ValueError):
                verify_backup_checksum(tampered_copy)

            # 5. Retention pruning deletes aged artifacts while preserving fresh ones
            old_file = Path(tmp_dir) / "medtrack_backup_19990101_000000.dump"
            old_file.write_bytes(b"old")
            old_ts = (datetime.now(timezone.utc) - timedelta(days=30)).timestamp()
            os.utime(old_file, (old_ts, old_ts))
            removed = prune_expired_backups(tmp_dir, retain_days=14)
            self.assertIn(old_file, removed)
            self.assertFalse(old_file.exists())
            self.assertTrue(backup_path.exists())

            # 6. PostgreSQL pg_dump / pg_restore wrapper keeps password out of CLI args
            env, args = _pg_env_and_conn_args("postgresql+psycopg2://meduser:TopSecretDB!@db.local:5432/medtrack")
            self.assertEqual(env["PGPASSWORD"], "TopSecretDB!")
            self.assertNotIn("TopSecretDB!", " ".join(args))
            self.assertIn("medtrack", args)


if __name__ == "__main__":
    unittest.main()
