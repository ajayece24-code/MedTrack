"""Phase 15B.1 Secure GitHub Repository Prep, Public Media Authorization & Guarded Demo Bootstrap Tests."""

from io import BytesIO
import os
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest.mock import patch

from flask_migrate import upgrade
from PIL import Image
from werkzeug.datastructures import FileStorage

from app import create_app
from extensions import db
from models import (
    Department,
    DoctorProfile,
    Equipment,
    EquipmentCategory,
    Hospital,
    Location,
    PatientAccount,
    PatientFeedback,
    PublicHospitalProfile,
    QueueStatusEvent,
    QueueTicket,
    Role,
    ServiceQueue,
    User,
)
from security import ROLE_DEPARTMENT_HEAD, ROLE_HOSPITAL_ADMIN
from seed import ensure_reference_data
from seed_demo import DEMO_HOSPITAL_CODE
from seed_patient_demo import (
    _run_db_step_with_retry,
    bootstrap_isolated_demo_environment,
    seed_patient_demo_data,
    verify_patient_demo_data,
)
from sqlalchemy.exc import OperationalError
from services.assets import save_equipment_image
from services.maintenance import save_protected_document


def _make_png_filestorage(filename="photo.png", color=(14, 165, 164)):
    buf = BytesIO()
    Image.new("RGB", (24, 24), color=color).save(buf, format="PNG")
    buf.seek(0)
    return FileStorage(stream=buf, filename=filename, content_type="image/png")


class Phase15B1MediaAuthorizationTests(unittest.TestCase):
    def setUp(self):
        self.db_fd, self.db_path = tempfile.mkstemp(suffix=".db")
        self.pub_dir = tempfile.mkdtemp(prefix="medtrack_15b1_pub_")
        self.priv_dir = tempfile.mkdtemp(prefix="medtrack_15b1_priv_")
        self.pw = "Phase15B1!Test#2026"
        self.app = create_app(
            {
                "TESTING": True,
                "SQLALCHEMY_DATABASE_URI": f"sqlite:///{self.db_path}",
                "SECRET_KEY": "phase15b1-test-secret-key-32chars!",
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
            role_map = {r.name: r for r in db.session.execute(db.select(Role)).scalars().all()}

            hosp_a = Hospital(name="Alpha Clinical Center", code="ALPHA-01", country="India", timezone="Asia/Kolkata")
            hosp_b = Hospital(name="Beta General Hospital", code="BETA-02", country="India", timezone="Asia/Kolkata")
            db.session.add_all([hosp_a, hosp_b])
            db.session.flush()

            dept_a1 = Department(hospital_id=hosp_a.id, name="Radiology", code="RAD-A")
            dept_a2 = Department(hospital_id=hosp_a.id, name="Cardiology", code="CARD-A")
            dept_b1 = Department(hospital_id=hosp_b.id, name="Emergency", code="EMER-B")
            db.session.add_all([dept_a1, dept_a2, dept_b1])
            db.session.flush()

            loc_a1 = Location(hospital_id=hosp_a.id, department_id=dept_a1.id, code="A1-LOC", name="MRI Suite")
            loc_a2 = Location(hospital_id=hosp_a.id, department_id=dept_a2.id, code="A2-LOC", name="Cath Lab")
            db.session.add_all([loc_a1, loc_a2])
            db.session.flush()

            cat = db.session.execute(db.select(EquipmentCategory).limit(1)).scalar_one_or_none()
            if cat is None:
                cat = EquipmentCategory(name="Diagnostic Imaging", default_maintenance_interval_days=180)
                db.session.add(cat)
                db.session.flush()
            cat_id = cat.id

            eq_unpub_rel, err1 = save_equipment_image(_make_png_filestorage("mri_priv.png"), self.pub_dir, "equipment")
            eq_retired_rel, err2 = save_equipment_image(_make_png_filestorage("retired.png"), self.pub_dir, "equipment")
            eq_pub_rel, err3 = save_equipment_image(_make_png_filestorage("mri_pub.png"), self.pub_dir, "equipment")
            doc_unpub_rel, err4 = save_equipment_image(_make_png_filestorage("doc_priv.png"), self.pub_dir, "doctors")
            doc_pub_rel, err5 = save_equipment_image(_make_png_filestorage("doc_pub.png"), self.pub_dir, "doctors")
            hero_rel, err6 = save_equipment_image(_make_png_filestorage("hero.png"), self.pub_dir, "doctors")
            for err in (err1, err2, err3, err4, err5, err6):
                self.assertIsNone(err)

            self.eq_unpub_rel = eq_unpub_rel
            self.eq_retired_rel = eq_retired_rel
            self.eq_pub_rel = eq_pub_rel
            self.doc_unpub_rel = doc_unpub_rel
            self.doc_pub_rel = doc_pub_rel
            self.hero_rel = hero_rel

            # Unpublished hospital profile initially
            prof_a = PublicHospitalProfile(
                hospital_id=hosp_a.id,
                public_name="Alpha Clinical Center",
                hero_image_path=hero_rel,
                is_published=False,
            )
            db.session.add(prof_a)

            eq_unpub = Equipment(
                equipment_code="AL-UNPUB-1",
                name="Private MRI",
                category_id=cat_id,
                hospital_id=hosp_a.id,
                department_id=dept_a2.id,
                location_id=loc_a2.id,
                status="In Use",
                is_public_listed=False,
                image_path=eq_unpub_rel,
            )
            eq_retired = Equipment(
                equipment_code="AL-RET-2",
                name="Retired Scanner",
                category_id=cat_id,
                hospital_id=hosp_a.id,
                department_id=dept_a1.id,
                location_id=loc_a1.id,
                status="Retired",
                is_public_listed=True,
                image_path=eq_retired_rel,
            )
            eq_pub = Equipment(
                equipment_code="AL-PUB-3",
                name="Published CT",
                category_id=cat_id,
                hospital_id=hosp_a.id,
                department_id=dept_a1.id,
                location_id=loc_a1.id,
                status="In Use",
                is_public_listed=True,
                image_path=eq_pub_rel,
            )
            db.session.add_all([eq_unpub, eq_retired, eq_pub])

            doc_unpub = DoctorProfile(
                hospital_id=hosp_a.id,
                department_id=dept_a2.id,
                full_name="Dr. Hidden Private",
                specialization="Cardiology",
                is_active=True,
                is_published=False,
                photo_path=doc_unpub_rel,
            )
            doc_pub = DoctorProfile(
                hospital_id=hosp_a.id,
                department_id=dept_a1.id,
                full_name="Dr. Public Visible",
                specialization="Radiology",
                is_active=True,
                is_published=True,
                photo_path=doc_pub_rel,
            )
            db.session.add_all([doc_unpub, doc_pub])

            # Users for RBAC verification
            u_a_admin = User(
                username="alpha_admin",
                email="alpha@medtrack.test",
                full_name="Alpha Admin",
                role_id=role_map[ROLE_HOSPITAL_ADMIN].id,
                hospital_id=hosp_a.id,
            )
            u_a_admin.set_password(self.pw)

            u_a_dept_head = User(
                username="alpha_rad_head",
                email="radhead@medtrack.test",
                full_name="Alpha Rad Head",
                role_id=role_map[ROLE_DEPARTMENT_HEAD].id,
                hospital_id=hosp_a.id,
                department_id=dept_a1.id,
            )
            u_a_dept_head.set_password(self.pw)

            u_b_admin = User(
                username="beta_admin",
                email="beta@medtrack.test",
                full_name="Beta Admin",
                role_id=role_map[ROLE_HOSPITAL_ADMIN].id,
                hospital_id=hosp_b.id,
            )
            u_b_admin.set_password(self.pw)

            patient = PatientAccount(
                display_name="Test Patient",
                email="patient_15b1@medtrack.test",
            )
            patient.set_password(self.pw)

            db.session.add_all([u_a_admin, u_a_dept_head, u_b_admin, patient])
            db.session.commit()
            self.hosp_a_id = hosp_a.id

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

    def test_unpublished_and_guessed_media_blocked_and_authorized_access_allowed(self):
        # 1. Anonymous user cannot guess filenames or view unpublished equipment, doctor, or hero photos
        for rel in (
            "uploads/equipment/nonexistent_guess.png",
            self.eq_unpub_rel,
            self.eq_retired_rel,
            self.eq_pub_rel,  # hospital profile is still unpublished!
            self.doc_unpub_rel,
            self.doc_pub_rel,  # hospital profile is still unpublished!
            self.hero_rel,
        ):
            r = self.client.get(f"/static/{rel}")
            self.assertEqual(r.status_code, 404, f"Expected 404 anonymously for {rel}, got {r.status_code}")

        # 2. Logged-in patient account also cannot view unpublished hospital media
        p_page = self.client.get("/queue/track")
        p_tok = self._extract_csrf(p_page.data)
        p_resp = self.client.post(
            "/patient/account/login",
            data={"csrf_token": p_tok, "email": "patient_15b1@medtrack.test", "password": self.pw},
            follow_redirects=True,
        )
        self.assertEqual(p_resp.status_code, 200)
        self.assertEqual(self.client.get(f"/static/{self.eq_unpub_rel}").status_code, 404)
        self.assertEqual(self.client.get(f"/static/{self.doc_unpub_rel}").status_code, 404)
        self.client.post("/patient/account/logout", data={"csrf_token": self._extract_csrf(p_resp.data)})

        # 3. Cross-hospital Hospital Admin receives 403 on Hospital A unpublished assets, 404 on guessed file
        self._login("beta_admin")
        self.assertEqual(self.client.get("/static/uploads/equipment/guessed.png").status_code, 404)
        self.assertEqual(self.client.get(f"/static/{self.eq_unpub_rel}").status_code, 403)
        self.assertEqual(self.client.get(f"/static/{self.doc_unpub_rel}").status_code, 403)
        self.assertEqual(self.client.get(f"/static/{self.hero_rel}").status_code, 403)
        page = self.client.get("/dashboard")
        self.client.post("/logout", data={"csrf_token": self._extract_csrf(page.data)})

        # 4. Department Head in Radiology gets 403 for Cardiology unpublished eq, 200 for Radiology eq
        self._login("alpha_rad_head")
        self.assertEqual(self.client.get(f"/static/{self.eq_unpub_rel}").status_code, 403)
        ok_rad = self.client.get(f"/static/{self.eq_retired_rel}")
        self.assertEqual(ok_rad.status_code, 200)
        ok_rad.close()
        self.client.post("/logout", data={"csrf_token": self._extract_csrf(self.client.get("/dashboard").data)})

        # 5. Same-hospital Hospital Admin gets 200 for internal unpublished photos
        self._login("alpha_admin")
        for rel in (self.eq_unpub_rel, self.doc_unpub_rel, self.hero_rel):
            resp = self.client.get(f"/static/{rel}")
            self.assertEqual(resp.status_code, 200)
            resp.close()
        self.client.post("/logout", data={"csrf_token": self._extract_csrf(self.client.get("/dashboard").data)})

        # 6. Once Hospital A's PublicHospitalProfile is published, ONLY published/active items are publicly served
        with self.app.app_context():
            prof = db.session.execute(
                db.select(PublicHospitalProfile).filter_by(hospital_id=self.hosp_a_id)
            ).scalar_one()
            prof.is_published = True
            db.session.commit()

        for pub_rel in (self.eq_pub_rel, self.doc_pub_rel, self.hero_rel):
            resp = self.client.get(f"/static/{pub_rel}")
            self.assertEqual(resp.status_code, 200, f"Expected 200 for published {pub_rel}")
            resp.close()

        # Unpublished / Retired items remain hidden even after hospital profile is published
        for hidden_rel in (self.eq_unpub_rel, self.eq_retired_rel, self.doc_unpub_rel):
            self.assertEqual(self.client.get(f"/static/{hidden_rel}").status_code, 404)

        # 7. Private maintenance & calibration documents stay inaccessible under /static/uploads/
        priv_doc = FileStorage(stream=BytesIO(b"%PDF-1.4\n%secret"), filename="cal.pdf", content_type="application/pdf")
        _, priv_rel, _, _, err = save_protected_document(priv_doc, self.priv_dir, subdir="calibration_certs")
        self.assertIsNone(err)
        self.assertEqual(self.client.get(f"/static/uploads/{priv_rel}").status_code, 404)


class Phase15B1ControlledDemoBootstrapTests(unittest.TestCase):
    def setUp(self):
        self.db_fd, self.db_path = tempfile.mkstemp(suffix=".db")
        self.pub_dir = tempfile.mkdtemp(prefix="medtrack_15b1_boot_pub_")
        self.priv_dir = tempfile.mkdtemp(prefix="medtrack_15b1_boot_priv_")
        self.app = create_app(
            {
                "TESTING": True,
                "SQLALCHEMY_DATABASE_URI": f"sqlite:///{self.db_path}",
                "SECRET_KEY": "phase15b1-boot-secret-key-32chars",
                "RATELIMIT_ENABLED": False,
                "APP_DEPLOYMENT_MODE": "demo",
                "DEMO_MODE": True,
                "IS_PRODUCTION": False,
                "PUBLIC_UPLOAD_ROOT": self.pub_dir,
                "PRIVATE_UPLOAD_ROOT": self.priv_dir,
            }
        )
        with self.app.app_context():
            upgrade()
            ensure_reference_data()

    def tearDown(self):
        with self.app.app_context():
            db.session.remove()
            db.engine.dispose()
        os.close(self.db_fd)
        if os.path.exists(self.db_path):
            os.remove(self.db_path)
        shutil.rmtree(self.pub_dir, ignore_errors=True)
        shutil.rmtree(self.priv_dir, ignore_errors=True)

    def test_bootstrap_refuses_production_missing_confirmation_and_real_hospital_data(self):
        # Missing CLI confirmation / missing ALLOW_ONE_TIME_DEMO_BOOTSTRAP token
        runner = self.app.test_cli_runner()
        no_flag = runner.invoke(args=["bootstrap-demo-env", "--from-env"])
        self.assertNotEqual(no_flag.exit_code, 0)
        self.assertIn("--confirm-isolated-demo", no_flag.output)

        with self.app.app_context():
            with self.assertRaisesRegex(RuntimeError, "ALLOW_ONE_TIME_DEMO_BOOTSTRAP"):
                bootstrap_isolated_demo_environment(
                    demo_password="DemoPass!2026#Safe", confirm_isolated_demo=True
                )

            # Production config is strictly blocked
            self.app.config["IS_PRODUCTION"] = True
            with self.assertRaisesRegex(RuntimeError, "production mode"):
                bootstrap_isolated_demo_environment(
                    demo_password="DemoPass!2026#Safe", confirm_isolated_demo=True
                )
            self.app.config["IS_PRODUCTION"] = False

            # Real non-demo hospital with equipment blocks bootstrap even with all flags present
            real_hosp = Hospital(name="Real Hospital", code="REAL-01", country="India", timezone="Asia/Kolkata")
            db.session.add(real_hosp)
            db.session.flush()
            real_dept = Department(hospital_id=real_hosp.id, name="ICU", code="ICU-R")
            db.session.add(real_dept)
            db.session.flush()
            real_loc = Location(hospital_id=real_hosp.id, department_id=real_dept.id, code="L1", name="Bay 1")
            db.session.add(real_loc)
            db.session.flush()
            cat = db.session.execute(db.select(EquipmentCategory).limit(1)).scalar_one_or_none()
            if cat is None:
                cat = EquipmentCategory(name="Life Support", default_maintenance_interval_days=90)
                db.session.add(cat)
                db.session.flush()
            cat_id = cat.id
            db.session.add(
                Equipment(
                    equipment_code="REAL-EQ-1",
                    name="Real Ventilator",
                    category_id=cat_id,
                    hospital_id=real_hosp.id,
                    department_id=real_dept.id,
                    location_id=real_loc.id,
                    status="In Use",
                )
            )
            db.session.commit()

            with patch.dict(
                os.environ,
                {
                    "APP_DEPLOYMENT_MODE": "demo",
                    "DEMO_MODE": "true",
                    "ALLOW_ONE_TIME_DEMO_BOOTSTRAP": "YES_ISOLATED_DEMO_ONLY",
                },
            ):
                with self.assertRaisesRegex(RuntimeError, "real non-demo hospital"):
                    bootstrap_isolated_demo_environment(
                        demo_password="DemoPass!2026#Safe", confirm_isolated_demo=True
                    )

    def test_bootstrap_succeeds_only_on_clean_isolated_demo_env(self):
        runner = self.app.test_cli_runner()
        with patch.dict(
            os.environ,
            {
                "APP_DEPLOYMENT_MODE": "demo",
                "DEMO_MODE": "true",
                "ALLOW_ONE_TIME_DEMO_BOOTSTRAP": "YES_ISOLATED_DEMO_ONLY",
                "MEDTRACK_DEMO_PASSWORD": "IsolatedDemo!2026#Pass",
            },
        ):
            res = runner.invoke(args=["bootstrap-demo-env", "--confirm-isolated-demo", "--from-env"])
        self.assertEqual(res.exit_code, 0, msg=res.output)
        self.assertIn("Isolated demo environment bootstrapped and verified", res.output)
        self.assertIn("timezone=Asia/Kolkata", res.output)

        with self.app.app_context():
            hosp = db.session.execute(db.select(Hospital).filter_by(code=DEMO_HOSPITAL_CODE)).scalar_one()
            self.assertEqual(hosp.timezone, "Asia/Kolkata")
            demo_fb = db.session.execute(
                db.select(PatientFeedback).filter_by(hospital_id=hosp.id, is_demo=True)
            ).scalars().all()
            self.assertGreaterEqual(len(demo_fb), 3)

    def test_interrupted_queue_seeding_resumes_idempotently_and_retries_disconnects(self):
        # 1. Transient OperationalError (e.g. Neon disconnect) retries cleanly and succeeds
        attempts = {"count": 0}

        def _flaky_step():
            attempts["count"] += 1
            if attempts["count"] < 3:
                raise OperationalError(
                    "INSERT INTO queue_status_events ...",
                    {},
                    Exception("consuming input failed: server closed the connection unexpectedly"),
                )
            return "recovered"

        with self.app.app_context():
            with patch("seed_patient_demo._time.sleep", return_value=None):
                self.assertEqual(_run_db_step_with_retry(_flaky_step, max_retries=3), "recovered")
            self.assertEqual(attempts["count"], 3)

        # 2. Run full isolated bootstrap once, then simulate mid-run partial commit:
        #    delete one queue's remaining tickets AND strip QueueStatusEvent from one committed ticket
        env_vars = {
            "APP_DEPLOYMENT_MODE": "demo",
            "DEMO_MODE": "true",
            "ALLOW_ONE_TIME_DEMO_BOOTSTRAP": "YES_ISOLATED_DEMO_ONLY",
            "MEDTRACK_DEMO_PASSWORD": "IsolatedDemo!2026#Pass",
        }
        runner = self.app.test_cli_runner()
        with patch.dict(os.environ, env_vars):
            res1 = runner.invoke(args=["bootstrap-demo-env", "--confirm-isolated-demo", "--from-env"])
        self.assertEqual(res1.exit_code, 0, msg=res1.output)

        with self.app.app_context():
            total_tickets_full = db.session.execute(db.select(db.func.count(QueueTicket.id))).scalar_one()
            total_events_full = db.session.execute(db.select(db.func.count(QueueStatusEvent.id))).scalar_one()
            self.assertEqual(total_tickets_full, total_events_full)

            # Simulate crash after ticket #742 was flushed/committed without its QueueStatusEvent,
            # and the last queue's tail tickets were not yet committed
            last_q = db.session.execute(db.select(ServiceQueue).filter_by(queue_code="Q-ECG")).scalar_one()
            q_tickets = db.session.execute(
                db.select(QueueTicket).filter_by(queue_id=last_q.id).order_by(QueueTicket.id.asc())
            ).scalars().all()
            self.assertGreater(len(q_tickets), 25)
            victim_ticket = q_tickets[10]
            victim_ticket_id = victim_ticket.id
            db.session.execute(db.delete(QueueStatusEvent).where(QueueStatusEvent.ticket_id == victim_ticket_id))
            tail_ids = [t.id for t in q_tickets[15:]]
            db.session.execute(db.delete(QueueStatusEvent).where(QueueStatusEvent.ticket_id.in_(tail_ids)))
            db.session.execute(db.delete(QueueTicket).where(QueueTicket.id.in_(tail_ids)))
            db.session.commit()

        # 3. Re-run bootstrap-demo-env without resetting DB: heals missing event, inserts only missing tickets,
        #    and leaves total counts exact with zero duplicates
        with patch.dict(os.environ, env_vars):
            res2 = runner.invoke(args=["bootstrap-demo-env", "--confirm-isolated-demo", "--from-env"])
        self.assertEqual(res2.exit_code, 0, msg=res2.output)

        with self.app.app_context():
            self.assertEqual(
                db.session.execute(db.select(db.func.count(QueueTicket.id))).scalar_one(),
                total_tickets_full,
            )
            self.assertEqual(
                db.session.execute(db.select(db.func.count(QueueStatusEvent.id))).scalar_one(),
                total_events_full,
            )
            self.assertIsNotNone(
                db.session.execute(
                    db.select(QueueStatusEvent).filter_by(ticket_id=victim_ticket_id)
                ).scalar_one_or_none()
            )
            summary = verify_patient_demo_data()
            self.assertGreaterEqual(summary["published_queues"], 5)

        # 4. Third idempotent run creates 0 duplicate tickets/events
        with self.app.app_context():
            with patch.dict(os.environ, env_vars):
                stats3 = seed_patient_demo_data()
            self.assertNotIn("historical_demo_tickets", stats3["created"])
            self.assertNotIn("today_active_demo_tickets", stats3["created"])
            self.assertEqual(
                db.session.execute(db.select(db.func.count(QueueTicket.id))).scalar_one(),
                total_tickets_full,
            )


class Phase15B1RepoSecurityHygieneTests(unittest.TestCase):
    def test_gitignore_and_env_example_and_source_secrets_clean(self):
        root = Path(__file__).resolve().parent.parent
        gitignore = (root / ".gitignore").read_text(encoding="utf-8")
        for required_ignore in (
            ".venv/",
            "venv/",
            ".env",
            "!.env.example",
            "medtrack.db",
            "medtrack.db.bak",
            "*.dump",
            "backups/",
            "instance/",
            "logs/",
            "static/uploads/",
        ):
            self.assertIn(required_ignore, gitignore)

        env_ex = (root / ".env.example").read_text(encoding="utf-8")
        self.assertIn("<replace-with-64-hex-random-secret>", env_ex)
        self.assertNotIn("C:\\Users", env_ex)

        # Ensure core source/docs contain no hardcoded local desktop paths or live secrets
        for rel in ("app.py", "config.py", "models.py", "seed.py", "seed_demo.py", "seed_patient_demo.py", "DEPLOYMENT.md"):
            text = (root / rel).read_text(encoding="utf-8")
            self.assertNotIn("C:\\Users\\", text)
            self.assertNotIn("c:\\Users\\", text)
            self.assertNotIn("postgresql+psycopg2://postgres:", text)
