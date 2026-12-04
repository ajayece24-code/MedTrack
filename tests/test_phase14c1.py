"""Phase 14C.1 regression tests: Patient Portal UI/UX, Demo Equipment Publication, Timings, Rush-Hour & Privacy."""

from datetime import datetime, time, timedelta, timezone
import os
import tempfile
import unittest

from flask_migrate import upgrade

from app import create_app
from extensions import db
from models import (
    Department,
    DepartmentTiming,
    Equipment,
    Hospital,
    MedicalService,
    PublicHospitalProfile,
    QueueTicket,
    ServiceQueue,
    utcnow,
)
from security import hash_reset_token
from seed import ensure_reference_data
from seed_demo import DEMO_HOSPITAL_CODE, seed_demo_data
from seed_patient_demo import publish_demo_equipment_for_hospital, seed_patient_demo_data
from services.patient_portal import (
    _resolve_tz,
    evaluate_service_availability,
    get_hospital_timings_snapshot,
    resolve_currency_for_hospital,
    serialize_public_equipment,
)
from services.queue_analytics import build_rush_hour_analytics


class Phase14C1PatientRefinementTests(unittest.TestCase):
    def setUp(self):
        self.db_fd, self.db_path = tempfile.mkstemp(suffix=".db")
        self.pw = "Phase14C1!Test#2026"
        self.app = create_app(
            {
                "TESTING": True,
                "SQLALCHEMY_DATABASE_URI": f"sqlite:///{self.db_path}",
                "SECRET_KEY": "phase14c1-test-secret-key-32char!",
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

    def test_public_equipment_demo_publication_no_duplicates_and_redaction(self):
        with self.app.app_context():
            eq_total_before = db.session.query(Equipment).count()
            self.assertEqual(db.session.query(Equipment).filter_by(is_public_listed=True).count(), 0)

            s1 = seed_patient_demo_data()
            self.assertGreaterEqual(s1["created"].get("public_equipment_flags", 0), 8)
            s2 = seed_patient_demo_data()
            self.assertEqual(s2["created"], {})
            self.assertEqual(db.session.query(Equipment).count(), eq_total_before)

            # Check public catalogue HTML renders manufacturer, model, representative imagery, no leaks
            resp = self.client.get("/public-equipment")
            self.assertEqual(resp.status_code, 200)
            html = resp.data.decode("utf-8")
            self.assertIn("Manufacturer:", html)
            self.assertIn("Representative Category Image", html)
            self.assertNotIn("DEMO-SN-", html)
            self.assertNotIn("DEMO-QR-", html)
            self.assertNotIn("purchase_price", html)
            self.assertNotIn("MVJ Medical College", html)

            # Direct serializer redaction check
            demo_eq = db.session.execute(
                db.select(Equipment).filter_by(is_public_listed=True).limit(1)
            ).scalar_one()
            pub_dict = serialize_public_equipment(demo_eq)
            for forbidden_key in ("serial_number", "qr_token", "purchase_price", "notes", "location_id"):
                self.assertNotIn(forbidden_key, pub_dict)
            self.assertIn("manufacturer", pub_dict)
            self.assertTrue(pub_dict["image_path"])

    def test_unpublished_production_hospital_protected_from_demo_publication(self):
        with self.app.app_context():
            prod_hosp = Hospital(name="Private Clinical Center", code="PRIV-CLIN-01", country="India", timezone="Asia/Kolkata")
            db.session.add(prod_hosp)
            db.session.flush()
            priv_dept = Department(hospital_id=prod_hosp.id, name="Private Imaging", is_active=True)
            db.session.add(priv_dept)
            db.session.flush()
            priv_eq = Equipment(
                equipment_code="PRIV-EQ-900",
                name="Confidential MRI Unit",
                hospital_id=prod_hosp.id,
                department_id=priv_dept.id,
                manufacturer="PrivVendor",
                serial_number="SECRET-SN-999",
                status="Available",
                is_public_listed=True,
            )
            db.session.add(priv_eq)
            db.session.commit()

            # Demo publication helper refuses non-demo hospital
            with self.assertRaises(ValueError):
                publish_demo_equipment_for_hospital(prod_hosp)

            seed_patient_demo_data()
            # Public route must NOT show equipment from unpublished hospital even if flagged
            resp = self.client.get("/public-equipment")
            self.assertEqual(resp.status_code, 200)
            self.assertNotIn(b"Confidential MRI Unit", resp.data)
            self.assertNotIn(b"SECRET-SN-999", resp.data)

    def test_doctor_and_service_directory_detail_currency_and_conservative_status(self):
        with self.app.app_context():
            seed_patient_demo_data()
            hosp = db.session.execute(db.select(Hospital).filter_by(code=DEMO_HOSPITAL_CODE)).scalar_one()
            hosp.country = "India"
            hosp.timezone = "Asia/Kolkata"
            db.session.commit()

            # Currency resolves cleanly to INR / ₹ for India
            code, sym = resolve_currency_for_hospital(hosp)
            self.assertEqual((code, sym), ("INR", "₹"))

            svc = db.session.execute(
                db.select(MedicalService).filter_by(hospital_id=hosp.id, service_code="DEMO-SVC-ECG")
            ).scalar_one()
            svc_id = svc.id

        # Doctors page shows representative visual + queue wait + consultation hours + disclaimer
        doc_resp = self.client.get("/doctors")
        self.assertEqual(doc_resp.status_code, 200)
        doc_html = doc_resp.data.decode("utf-8")
        self.assertIn("doctor-placeholder.svg", doc_html)
        self.assertIn("Scheduled vs Confirmed Availability", doc_html)
        self.assertIn("View Specialist Profile", doc_html)

        # Services list & detail page show INR price, representative/equipment visual, wait estimate, View Service Details
        svc_resp = self.client.get("/services")
        self.assertEqual(svc_resp.status_code, 200)
        svc_html = svc_resp.data.decode("utf-8")
        self.assertIn("(INR)", svc_html)
        self.assertIn("View Service Details", svc_html)

        detail_resp = self.client.get(f"/services/{svc_id}")
        self.assertEqual(detail_resp.status_code, 200)
        detail_html = detail_resp.data.decode("utf-8")
        self.assertIn("Reviewed Patient Preparation Instructions", detail_html)
        self.assertIn("Clinical Disclaimer:", detail_html)
        self.assertIn("(INR)", detail_html)

        # Missing personnel confirmation prevents "Available" status
        with self.app.app_context():
            svc_obj = db.session.get(MedicalService, svc_id)
            svc_obj.personnel_confirmed = False
            ok_flag, label, _, _ = evaluate_service_availability(svc_obj)
            self.assertFalse(ok_flag)
            self.assertEqual(label, "Personnel availability unconfirmed")

    def test_hospital_timings_timezone_accuracy_and_compact_expandable_cards(self):
        with self.app.app_context():
            seed_patient_demo_data()
            hosp = db.session.execute(db.select(Hospital).filter_by(code=DEMO_HOSPITAL_CODE)).scalar_one()
            hosp.timezone = "Asia/Kolkata"
            db.session.commit()

            ist_tz = _resolve_tz("Asia/Kolkata")
            expected_local = datetime.now(ist_tz).strftime("%Y-%m-%d %H:%M")
            snap = get_hospital_timings_snapshot(hosp)
            self.assertEqual(snap["timezone"], "Asia/Kolkata")
            self.assertEqual(snap["local_time_str"], expected_local)

        t_resp = self.client.get("/timings")
        self.assertEqual(t_resp.status_code, 200)
        t_html = t_resp.data.decode("utf-8")
        self.assertIn("View Full Weekly Schedule (Mon", t_html)
        self.assertIn("Next Open:", t_html)
        self.assertIn("Asia/Kolkata", t_html)

    def test_rush_hour_excludes_closed_hours_and_distinguishes_zero_arrivals(self):
        with self.app.app_context():
            hosp = db.session.execute(db.select(Hospital).filter_by(code=DEMO_HOSPITAL_CODE)).scalar_one()
            hosp.timezone = "UTC"
            dept = db.session.execute(
                db.select(Department).filter_by(hospital_id=hosp.id, name="Cardiology")
            ).scalar_one()
            db.session.add(PublicHospitalProfile(hospital_id=hosp.id, is_published=True, public_name="[DEMO] Rush Test Hosp"))
            # Open 09:00..17:00 Mon-Sun
            for wd in range(7):
                db.session.add(
                    DepartmentTiming(
                        hospital_id=hosp.id,
                        department_id=dept.id,
                        unit_name="Cardiology Clinic",
                        service_unit_type="Specialist Consultation",
                        day_of_week=wd,
                        opens_at=time(9, 0),
                        closes_at=time(17, 0),
                        is_closed=False,
                        is_published=True,
                    )
                )
            sq = ServiceQueue(
                hospital_id=hosp.id,
                department_id=dept.id,
                queue_code="Q-RH",
                name="Cardiology Queue",
                queue_type="Specialist Consultation",
                status="Open",
                is_published=True,
            )
            db.session.add(sq)
            db.session.flush()

            base_day = utcnow().replace(hour=0, minute=0, second=0, microsecond=0) - timedelta(days=1)
            # Stray closed-hour ticket at 19:00 (1 token), open busy peak at 10:00 (8 tokens), open quiet at 15:00 (2 tokens), open zero at 13:00
            specs = [(19, 1)] + [(10, 8)] + [(15, 2)]
            idx = 0
            for hr, cnt in specs:
                for _ in range(cnt):
                    idx += 1
                    iss = base_day + timedelta(hours=hr, minutes=idx)
                    db.session.add(
                        QueueTicket(
                            hospital_id=hosp.id,
                            queue_id=sq.id,
                            department_id=dept.id,
                            operating_date=base_day.date(),
                            token_number=f"RH-{idx:03d}",
                            access_code_hash=hash_reset_token("RH9999"),
                            status="Completed",
                            issued_at=iss,
                            service_started_at=iss + timedelta(minutes=10),
                            completed_at=iss + timedelta(minutes=18),
                        )
                    )
            db.session.commit()

            rush = build_rush_hour_analytics(hospital_id=hosp.id, department_id=dept.id, published_only=True)
            self.assertFalse(rush["insufficient_data"])
            self.assertTrue(rush["has_timing_constraints"])
            # 19:00 closed period MUST NOT be recommended in less_crowded_windows; 15:00 should be recommended
            quiet_text = " ".join(rush["less_crowded_windows"])
            self.assertNotIn("19:00", quiet_text)
            self.assertIn("15:00", quiet_text)
            # Zero-arrival open hour (13:00) surfaced explicitly
            self.assertIn("13:00–14:00", rush["zero_arrival_open_windows"])

    def test_staff_queue_updates_reflect_live_in_public_portal_and_superadmin_viewer_intact(self):
        with self.app.app_context():
            seed_patient_demo_data()
            sq = db.session.execute(db.select(ServiceQueue).filter_by(queue_code="Q-CARD")).scalar_one()
            sq_id = sq.id

        before_api = self.client.get("/api/public/queues").get_json()
        before_card = next(q for q in before_api["queues"] if q["queue_code"] == "Q-CARD")
        before_wait = before_card["waiting_count"]

        # Staff issues a token and updates state -> immediately reflected in /api/public/queues
        ha = self._login("demo_hospadmin")
        csrf_tok = self._extract_csrf(ha.data)
        self.client.post(
            f"/admin/queues/{sq_id}/issue",
            data={"csrf_token": csrf_tok, "priority_level": "Standard", "auto_check_in": "on"},
            follow_redirects=True,
        )
        after_api = self.client.get("/api/public/queues").get_json()
        after_card = next(q for q in after_api["queues"] if q["queue_code"] == "Q-CARD")
        self.assertEqual(after_card["waiting_count"], before_wait + 1)

        # Homepage uses patient-centric hero, keeps Staff Login & separates #features
        home = self.client.get("/")
        self.assertEqual(home.status_code, 200)
        home_html = home.data.decode("utf-8")
        self.assertIn("Plan Your Hospital Visit with Clarity", home_html)
        self.assertIn("For Authorized Hospital Staff &amp; Biomedical Engineers", home_html)

        # Super Admin dashboard preserved
        self.client = self.app.test_client()
        sa_dash = self._login("demo_superadmin")
        self.assertIn(b"Hospital Asset Tracking Dashboard", sa_dash.data)

        # Viewer portal preserved and read-only
        self.client = self.app.test_client()
        vw_dash = self._login("demo_viewer")
        self.assertIn(b"Read-Only", vw_dash.data)
        self.assertEqual(self.client.get("/admin/queues/").status_code, 403)


if __name__ == "__main__":
    unittest.main()
