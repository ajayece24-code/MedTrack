"""Phase 15A Deployment Preparation, Hosting Compatibility, CSP, Persistent Storage & Demo Isolation Tests."""

from io import BytesIO
import os
from pathlib import Path
import re
import runpy
import shutil
import tempfile
import unittest

from flask_migrate import upgrade
from PIL import Image

from app import create_app
from extensions import db
from models import Department, Equipment, Hospital, PublicHospitalProfile
from seed import ensure_reference_data
from seed_demo import DEMO_HOSPITAL_CODE, seed_demo_data
from services.maintenance import resolve_protected_document_path, save_protected_document
from werkzeug.datastructures import FileStorage


class Phase15ADeploymentPreparationTests(unittest.TestCase):
    def setUp(self):
        self.db_fd, self.db_path = tempfile.mkstemp(suffix=".db")
        self.pub_dir = tempfile.mkdtemp(prefix="medtrack_15a_pub_")
        self.priv_dir = tempfile.mkdtemp(prefix="medtrack_15a_priv_")
        self.pw = "Phase15A!Test#2026"
        self.app = create_app(
            {
                "TESTING": True,
                "SQLALCHEMY_DATABASE_URI": f"sqlite:///{self.db_path}",
                "SECRET_KEY": "phase15a-test-secret-key-32chars!!",
                "WTF_CSRF_ENABLED": True,
                "RATELIMIT_ENABLED": False,
                "SESSION_COOKIE_SECURE": False,
                "PUBLIC_UPLOAD_ROOT": self.pub_dir,
                "PRIVATE_UPLOAD_ROOT": self.priv_dir,
            }
        )
        with self.app.app_context():
            upgrade()
            ensure_reference_data()
            seed_demo_data(self.pw)
        self.client = self.app.test_client()

    def tearDown(self):
        with self.app.app_context():
            db.session.remove()
            db.engine.dispose()
        os.close(self.db_fd)
        if os.path.exists(self.db_path):
            os.remove(self.db_path)
        shutil.rmtree(self.pub_dir, ignore_errors=True)
        shutil.rmtree(self.priv_dir, ignore_errors=True)

    def _extract_csrf(self, html_bytes):
        text = html_bytes.decode("utf-8", errors="ignore")
        marker = 'name="csrf_token" value="'
        idx = text.find(marker)
        self.assertNotEqual(idx, -1)
        start = idx + len(marker)
        return text[start : text.find('"', start)]

    def _login(self, username):
        page = self.client.get("/login")
        tok = self._extract_csrf(page.data)
        resp = self.client.post(
            "/login",
            data={"csrf_token": tok, "username": username, "password": self.pw},
            follow_redirects=True,
        )
        self.assertEqual(resp.status_code, 200)
        return resp

    def test_strict_csp_no_unsafe_inline_scripts_and_clean_templates(self):
        resp = self.client.get("/health")
        csp = resp.headers.get("Content-Security-Policy", "")
        script_part = next((part.strip() for part in csp.split(";") if "script-src" in part), "")
        self.assertIn("script-src 'self'", script_part)
        self.assertNotIn("'unsafe-inline'", script_part)
        self.assertIn("object-src 'none'", csp)

        # Scan all templates for inline <script> (excluding application/json data blocks) and inline event handlers
        repo_templates = Path(self.app.root_path) / "templates"
        for html_file in repo_templates.rglob("*.html"):
            content = html_file.read_text(encoding="utf-8", errors="ignore")
            self.assertIsNone(
                re.search(r"\bon(?:click|change|submit|load)\s*=", content, re.IGNORECASE),
                f"Inline event handler found in {html_file}",
            )
            for tag in re.findall(r"<script[^>]*>", content, re.IGNORECASE):
                self.assertTrue(
                    "src=" in tag.lower() or 'type="application/json"' in tag.lower(),
                    f"Inline executable <script> found in {html_file}: {tag}",
                )

        self._login("demo_superadmin")
        scan_resp = self.client.get("/scan")
        self.assertEqual(scan_resp.status_code, 200)
        self.assertIn(b"scan_qr.js", scan_resp.data)

    def test_multiworker_redis_enforcement_and_demo_blocked_in_production(self):
        # Multi-worker production with memory:// MUST refuse startup
        with self.assertRaisesRegex(RuntimeError, "Redis"):
            create_app(
                {
                    "TESTING": False,
                    "IS_PRODUCTION": True,
                    "SECRET_KEY_EXPLICIT": True,
                    "SECRET_KEY": "a-very-strong-production-secret-key-32-chars!!",
                    "WEB_CONCURRENCY": 2,
                    "REQUIRE_DISTRIBUTED_RATELIMIT": True,
                    "ALLOW_INMEMORY_RATELIMIT": False,
                    "RATELIMIT_ENABLED": True,
                    "RATELIMIT_STORAGE_URI": "memory://",
                    "SQLALCHEMY_DATABASE_URI": f"sqlite:///{self.db_path}",
                }
            )

        # Explicitly configured production Redis app blocks demo seeding CLI & API
        prod_app = create_app(
            {
                "TESTING": False,
                "IS_PRODUCTION": True,
                "SECRET_KEY_EXPLICIT": True,
                "SECRET_KEY": "a-very-strong-production-secret-key-32-chars!!",
                "WEB_CONCURRENCY": 2,
                "REQUIRE_DISTRIBUTED_RATELIMIT": True,
                "RATELIMIT_ENABLED": True,
                "RATELIMIT_STORAGE_URI": "redis://127.0.0.1:6379/0",
                "SQLALCHEMY_DATABASE_URI": f"sqlite:///{self.db_path}",
            }
        )
        try:
            runner = prod_app.test_cli_runner()
            cli_res = runner.invoke(args=["seed-demo", "--from-env"])
            self.assertNotEqual(cli_res.exit_code, 0)
            self.assertIn("production mode", cli_res.output.lower())

            with prod_app.app_context():
                with self.assertRaisesRegex(RuntimeError, "production mode"):
                    seed_demo_data("Ignored!123456")
        finally:
            with prod_app.app_context():
                db.session.remove()
                db.engine.dispose()

    def test_persistent_upload_storage_public_and_private_isolation(self):
        with self.app.app_context():
            hosp = db.session.execute(db.select(Hospital).filter_by(code=DEMO_HOSPITAL_CODE)).scalar_one()
            hosp_id = hosp.id

        sa = self._login("demo_superadmin")
        csrf_tok = self._extract_csrf(sa.data)

        # Save hero image to PUBLIC_UPLOAD_ROOT outside static/
        img_buf = BytesIO()
        Image.new("RGB", (20, 20), color=(14, 165, 164)).save(img_buf, format="PNG")
        img_buf.seek(0)
        up_resp = self.client.post(
            "/admin/public-portal/profile",
            data={
                "csrf_token": csrf_tok,
                "hospital_id": hosp_id,
                "public_name": "[DEMO] Persistent Storage Hospital",
                "is_published": "1",
                "hero_image": (img_buf, "persist_hero.png"),
            },
            content_type="multipart/form-data",
            follow_redirects=True,
        )
        self.assertEqual(up_resp.status_code, 200)

        with self.app.app_context():
            prof = db.session.execute(db.select(PublicHospitalProfile).filter_by(hospital_id=hosp_id)).scalar_one()
            rel_path = prof.hero_image_path
            self.assertIsNotNone(rel_path)
            expected_on_disk = Path(self.pub_dir) / rel_path
            self.assertTrue(expected_on_disk.is_file())
            self.assertFalse((Path(self.app.static_folder) / rel_path).exists())

        # Public URL /static/uploads/<subpath> serves the persisted file
        fetch_img = self.client.get(f"/static/{rel_path}")
        self.assertEqual(fetch_img.status_code, 200)
        fetch_img.close()

        # Private maintenance doc saves into PRIVATE_UPLOAD_ROOT and is NEVER accessible under /static/uploads/
        priv_file = FileStorage(stream=BytesIO(b"%PDF-1.4\n%fake-pdf"), filename="service.pdf", content_type="application/pdf")
        _, priv_rel, _, _, err = save_protected_document(priv_file, self.priv_dir, subdir="maintenance_docs")
        self.assertIsNone(err)
        self.assertIsNotNone(resolve_protected_document_path(priv_rel, self.priv_dir))
        self.assertEqual(self.client.get(f"/static/uploads/{priv_rel}").status_code, 404)
        self.assertEqual(self.client.get("/static/uploads/../config.py").status_code, 404)

    def test_gunicorn_config_env_example_and_repo_hygiene(self):
        root = Path(self.app.root_path)
        gunicorn_cfg = runpy.run_path(str(root / "gunicorn.conf.py"))
        self.assertEqual(gunicorn_cfg["worker_class"], "gthread")
        self.assertGreaterEqual(gunicorn_cfg["workers"], 1)
        self.assertGreaterEqual(gunicorn_cfg["threads"], 1)

        gitignore = (root / ".gitignore").read_text(encoding="utf-8")
        for pat in (".env", "medtrack.db", "medtrack.db.bak", "*.dump", "backups/", "logs/", "static/uploads/"):
            self.assertIn(pat, gitignore)

        env_ex = (root / ".env.example").read_text(encoding="utf-8")
        self.assertIn("postgresql+psycopg2://<db_user>:<db_password>", env_ex)
        self.assertIn("<replace-with-64-hex-random-secret>", env_ex)
        self.assertIn("PERSISTENT_STORAGE_DIR=/var/data/medtrack", env_ex)
        self.assertIn("RATELIMIT_STORAGE_URI=redis://", env_ex)
        self.assertTrue((root / "DEPLOYMENT.md").is_file())
        self.assertTrue((root / "Procfile").is_file())

    def test_upstash_rediss_tls_limiter_and_ephemeral_logging_resilience(self):
        # Verify rediss:// TLS URI initializes cleanly with timeouts and in-memory fallback
        app_tls = create_app(
            {
                "TESTING": False,
                "IS_PRODUCTION": True,
                "APP_DEPLOYMENT_MODE": "demo",
                "SECRET_KEY_EXPLICIT": True,
                "SECRET_KEY": "a-very-strong-production-secret-key-32-chars!!",
                "MFA_ENCRYPTION_KEY": "b-very-strong-mfa-encryption-key-32-chars!!",
                "WEB_CONCURRENCY": 1,
                "RATELIMIT_ENABLED": True,
                "RATELIMIT_STORAGE_URI": "rediss://default:fake@127.0.0.1:6399",
                "LOG_FILE": "",
                "SQLALCHEMY_DATABASE_URI": f"sqlite:///{self.db_path}",
            }
        )
        try:
            limiter = app_tls.extensions["medtrack_limiter"]
            self.assertTrue(limiter._in_memory_fallback_enabled)
            # Health check still succeeds on Render free-tier single-worker demo configuration
            client = app_tls.test_client()
            ready = client.get("/health/ready")
            self.assertEqual(ready.status_code, 200)
        finally:
            with app_tls.app_context():
                db.session.remove()
                db.engine.dispose()
