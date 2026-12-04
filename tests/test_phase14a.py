"""Phase 14A tests for schema migration, patient portal navigation, public-safe services, and strict privacy."""

from datetime import date, time
from decimal import Decimal
import os
import tempfile
import unittest

from flask_migrate import downgrade, upgrade

from app import create_app
from extensions import db
from models import (
    ConditionKeywordMapping,
    Department,
    DepartmentTiming,
    DoctorProfile,
    Equipment,
    Hospital,
    MedicalService,
    MedicalServiceEquipment,
    PublicHospitalProfile,
    Role,
    User,
)
from seed import ensure_reference_data
from seed_demo import seed_demo_data
from services.patient_portal import evaluate_service_availability, serialize_public_equipment


class Phase14APatientPortalTests(unittest.TestCase):
    def setUp(self):
        self.db_fd, self.db_path = tempfile.mkstemp(suffix=".db")
        self.pw = "Phase14A!Test#2026"
        self.app = create_app(
            {
                "TESTING": True,
                "SQLALCHEMY_DATABASE_URI": f"sqlite:///{self.db_path}",
                "SECRET_KEY": "phase14a-test-secret-key-32chars!!",
                "WTF_CSRF_ENABLED": True,
                "RATELIMIT_ENABLED": False,
                "SESSION_COOKIE_SECURE": False,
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

    def test_migration_downgrade_and_reupgrade_cycle(self):
        with self.app.app_context():
            downgrade(revision="66601be0d9d6")
            upgrade(revision="head")

    def test_patient_navigation_public_routes_and_zero_fabrication(self):
        home_resp = self.client.get("/")
        self.assertEqual(home_resp.status_code, 200)
        html = home_resp.data.decode("utf-8")

        for nav_label in [
            "Home",
            "Find Doctors",
            "Medical Tests",
            "Medical Equipment",
            "Departments",
            "Hospital Timings",
            "Live Queue",
            "Hospital Comparison",
            "Patient Feedback",
            "Contact Hospital",
            "Staff Login",
            "Search doctors, medical conditions, tests or equipment",
        ]:
            self.assertIn(nav_label, html)

        # Unpublished by default: zero fabricated hospital metrics or confidential demo data shown
        self.assertIn("No Hospitals Currently Published", html)
        self.assertNotIn("DEMO-SN-0001", html)
        self.assertNotIn("MedTrack Multi-Speciality Hospital", html)

        for route in [
            "/search",
            "/search?q=Ventilator",
            "/doctors",
            "/services",
            "/public-equipment",
            "/departments-directory",
            "/timings",
            "/queue",
            "/compare-hospitals",
            "/feedback",
        ]:
            r = self.client.get(route)
            self.assertEqual(r.status_code, 200, f"Public route {route} failed")

        # Staff registration routes must remain closed
        self.assertEqual(self.client.get("/register").status_code, 404)
        self.assertEqual(self.client.get("/signup").status_code, 404)

    def test_controlled_publication_redaction_service_availability_and_rbac(self):
        # Create second private hospital + confirm isolation
        with self.app.app_context():
            demo_hosp = db.session.execute(db.select(Hospital).filter_by(code="DEMO-HOSP-01")).scalar_one()
            priv_hosp = Hospital(code="PRIV-HOSP-99", name="Private Unpublished Clinic", timezone="Asia/Kolkata")
            db.session.add(priv_hosp)
            db.session.flush()
            priv_hosp_id = priv_hosp.id
            demo_hosp_id = demo_hosp.id

            icu_dept = db.session.execute(
                db.select(Department).filter_by(hospital_id=demo_hosp_id, name="ICU")
            ).scalar_one()
            eq_pub = db.session.execute(
                db.select(Equipment).filter_by(equipment_code="DEMO-EQ-001")
            ).scalar_one()
            eq_pub.is_public_listed = True
            eq_pub.public_summary = "Critical care ventilation support unit."
            eq_pub.purchase_cost = Decimal("49999.99")
            eq_pub.maintenance_notes = "CONFIDENTIAL_INTERNAL_NOTE_XYZ"

            eq_ret = db.session.execute(
                db.select(Equipment).filter_by(hospital_id=demo_hosp_id, status="Retired")
            ).scalars().first()
            if eq_ret:
                eq_ret.is_public_listed = True

            # Published doctor
            doc = DoctorProfile(
                hospital_id=demo_hosp_id,
                department_id=icu_dept.id,
                full_name="Dr. Demo Specialist",
                qualifications="MD Critical Care",
                specialization="Critical Care",
                availability_status="Schedule Only",
                is_published=True,
                is_active=True,
            )
            db.session.add(doc)

            # Service with Available equipment BUT personnel_confirmed=False -> NOT Available
            svc_pending = MedicalService(
                hospital_id=demo_hosp_id,
                department_id=icu_dept.id,
                service_code="SVC-01",
                name="Ventilator Support Check",
                category="Critical Care",
                operating_hours_summary="09:00-17:00",
                admin_availability_status="Available",
                personnel_confirmed=False,
                is_published=True,
                is_active=True,
            )
            db.session.add(svc_pending)
            db.session.flush()
            db.session.add(MedicalServiceEquipment(medical_service_id=svc_pending.id, equipment_id=eq_pub.id, is_required=True))

            # Reviewed condition mapping with emergency guidance
            db.session.add(
                ConditionKeywordMapping(
                    hospital_id=demo_hosp_id,
                    department_id=icu_dept.id,
                    medical_service_id=svc_pending.id,
                    keyword="breathing difficulty",
                    specialty_name="Critical Care",
                    guidance_note="Discovery only; seek immediate emergency evaluation if acute.",
                    is_emergency_warning=True,
                    is_published=True,
                )
            )
            db.session.commit()

            # Check serializer redacts sensitive keys
            serialized = serialize_public_equipment(eq_pub)
            for secret_key in ("serial_number", "qr_token", "purchase_cost", "maintenance_notes", "vendor"):
                self.assertNotIn(secret_key, serialized)

            # Service availability must NOT infer availability from equipment ownership alone
            ok, label, _, _ = evaluate_service_availability(svc_pending)
            self.assertFalse(ok)
            self.assertEqual(label, "Personnel availability unconfirmed")

        # Viewer must NOT be able to publish hospitals (403)
        v_login = self._login("demo_viewer")
        v_tok = self._extract_csrf(v_login.data)
        self.assertEqual(
            self.client.post(
                "/hospital/public_profile",
                data={"csrf_token": v_tok, "hospital_id": demo_hosp_id, "is_published": "1"},
            ).status_code,
            403,
        )
        self.client.post("/logout", data={"csrf_token": v_tok})

        # Hospital Admin publishes own hospital, blocked from publishing another hospital
        a_login = self._login("demo_hospadmin")
        a_tok = self._extract_csrf(a_login.data)
        self.assertEqual(
            self.client.post(
                "/hospital/public_profile",
                data={"csrf_token": a_tok, "hospital_id": priv_hosp_id, "is_published": "1"},
            ).status_code,
            403,
        )
        pub_ok = self.client.post(
            "/hospital/public_profile",
            data={
                "csrf_token": a_tok,
                "hospital_id": demo_hosp_id,
                "public_name": "MedTrack Multi-Speciality Hospital",
                "is_published": "1",
            },
            follow_redirects=True,
        )
        self.assertEqual(pub_ok.status_code, 200)
        self.client.post("/logout", data={"csrf_token": a_tok})

        # Public discovery search now returns published DEMO hospital results with zero confidential leakage
        eq_page = self.client.get("/public-equipment")
        eq_html = eq_page.data.decode("utf-8")
        self.assertIn("ICU Mechanical Ventilator A1", eq_html)
        self.assertIn("DEMO", eq_html)
        self.assertNotIn("DEMO-SN-0001", eq_html)
        self.assertNotIn("49999.99", eq_html)
        self.assertNotIn("CONFIDENTIAL_INTERNAL_NOTE_XYZ", eq_html)
        self.assertNotIn("Private Unpublished Clinic", eq_html)

        srch = self.client.get("/search?q=breathing")
        s_html = srch.data.decode("utf-8")
        self.assertEqual(srch.status_code, 200)
        self.assertIn("Emergency Guidance", s_html)
        self.assertIn("Critical Care", s_html)
        self.assertIn("do not constitute clinical triage, diagnosis", s_html)

        # Single hospital comparison shows transparent non-fabricated empty notice
        cmp_html = self.client.get("/compare-hospitals").data.decode("utf-8")
        self.assertIn("At least two published hospitals are needed", cmp_html)

        # Existing Super Admin & Viewer dashboards preserved
        sa_login = self._login("demo_superadmin")
        self.assertIn(b"Total Equipment", sa_login.data)
        sa_tok = self._extract_csrf(sa_login.data)
        self.client.post("/logout", data={"csrf_token": sa_tok})

        vd = self._login("demo_viewer")
        self.assertIn(b"Viewer Dashboard (Read-Only)", vd.data)


if __name__ == "__main__":
    unittest.main()
