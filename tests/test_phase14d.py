"""Phase 14D integration and unit tests: Feedback, Verification, Moderation, Trust, Transparency & Comparison."""

from datetime import date, datetime, time, timedelta, timezone
from io import BytesIO
import os
import tempfile
import unittest

from flask_migrate import upgrade
from PIL import Image

from app import create_app
from extensions import db
from models import (
    AuditLog,
    CalibrationRecord,
    Department,
    DepartmentTiming,
    DoctorProfile,
    Equipment,
    EquipmentCategory,
    Hospital,
    MaintenanceWorkOrder,
    MedicalService,
    PatientAccount,
    PatientFeedback,
    PublicHospitalProfile,
    QueueTicket,
    Role,
    ServiceQueue,
    User,
    utcnow,
)
from security import hash_reset_token
from seed import ensure_reference_data
from seed_demo import DEMO_HOSPITAL_CODE, seed_demo_data
from seed_patient_demo import (
    remove_patient_demo_data,
    seed_demo_feedback_data,
    seed_patient_demo_data,
    update_demo_hospital_timezone,
    verify_demo_feedback_data,
)
from services.hospital_trust import (
    build_hospital_comparison_matrix,
    build_hospital_profile_payload,
    compute_hospital_feedback_summary,
    compute_hospital_transparency_metrics,
    submit_patient_feedback,
)
from services.patient_portal import get_hospital_timings_snapshot


class Phase14DTrustAndFeedbackTests(unittest.TestCase):
    def setUp(self):
        self.db_fd, self.db_path = tempfile.mkstemp(suffix=".db")
        self.pw = "Phase14D!Test#2026"
        self.app = create_app(
            {
                "TESTING": True,
                "SQLALCHEMY_DATABASE_URI": f"sqlite:///{self.db_path}",
                "SECRET_KEY": "phase14d-test-secret-key-32chars!!",
                "WTF_CSRF_ENABLED": True,
                "RATELIMIT_ENABLED": False,
                "SESSION_COOKIE_SECURE": False,
            }
        )
        with self.app.app_context():
            upgrade()
            ensure_reference_data()
            seed_demo_data(self.pw)
            seed_patient_demo_data()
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

    def test_feedback_validation_pii_xss_and_csrf_enforced(self):
        with self.app.app_context():
            hosp = db.session.execute(db.select(Hospital).filter_by(code=DEMO_HOSPITAL_CODE)).scalar_one()
            hosp_id = hosp.id

        # Missing CSRF returns 403
        no_csrf = self.client.post(
            "/feedback",
            data={
                "hospital_id": hosp_id,
                "cleanliness_rating": 5,
                "staff_rating": 5,
                "wait_time_rating": 5,
                "equipment_rating": 5,
                "overall_rating": 5,
                "comment": "Good service",
            },
        )
        self.assertEqual(no_csrf.status_code, 403)

        page = self.client.get("/feedback")
        self.assertEqual(page.status_code, 200)
        csrf_tok = self._extract_csrf(page.data)

        # Out-of-range rating blocked
        bad_rating = self.client.post(
            "/feedback",
            data={
                "csrf_token": csrf_tok,
                "hospital_id": hosp_id,
                "cleanliness_rating": 6,
                "staff_rating": 5,
                "wait_time_rating": 5,
                "equipment_rating": 5,
                "overall_rating": 5,
                "comment": "Invalid star count",
            },
            follow_redirects=True,
        )
        self.assertIn(b"whole numbers between 1 and 5", bad_rating.data)

        # PII screening blocks email and phone number
        pii_email = self.client.post(
            "/feedback",
            data={
                "csrf_token": csrf_tok,
                "hospital_id": hosp_id,
                "cleanliness_rating": 4,
                "staff_rating": 4,
                "wait_time_rating": 4,
                "equipment_rating": 4,
                "overall_rating": 4,
                "comment": "Please email me at john.doe@example.com for report copy",
            },
            follow_redirects=True,
        )
        self.assertIn(b"remove any email address", pii_email.data)

        pii_phone = self.client.post(
            "/feedback",
            data={
                "csrf_token": csrf_tok,
                "hospital_id": hosp_id,
                "cleanliness_rating": 4,
                "staff_rating": 4,
                "wait_time_rating": 4,
                "equipment_rating": 4,
                "overall_rating": 4,
                "comment": "Call me back at +91 9876543210 today",
            },
            follow_redirects=True,
        )
        self.assertIn(b"remove any phone number", pii_phone.data)

        # XSS payload submitted & safely escaped on render
        xss_resp = self.client.post(
            "/feedback",
            data={
                "csrf_token": csrf_tok,
                "hospital_id": hosp_id,
                "cleanliness_rating": 4,
                "staff_rating": 5,
                "wait_time_rating": 4,
                "equipment_rating": 5,
                "overall_rating": 5,
                "comment": "<script>alert('xss-test')</script> Prompt care.",
            },
            follow_redirects=True,
        )
        self.assertEqual(xss_resp.status_code, 200)
        self.assertNotIn(b"<script>alert('xss-test')</script>", xss_resp.data)
        self.assertIn(b"&lt;script&gt;alert(&#39;xss-test&#39;)&lt;/script&gt;", xss_resp.data)

    def test_feedback_rate_limit_enforced(self):
        rl_fd, rl_path = tempfile.mkstemp(suffix=".db")
        try:
            rl_app = create_app(
                {
                    "TESTING": True,
                    "SQLALCHEMY_DATABASE_URI": f"sqlite:///{rl_path}",
                    "SECRET_KEY": "phase14d-rl-secret-key-32chars!!",
                    "WTF_CSRF_ENABLED": False,
                    "RATELIMIT_ENABLED": True,
                    "SESSION_COOKIE_SECURE": False,
                }
            )
            with rl_app.app_context():
                upgrade()
                ensure_reference_data()
                seed_demo_data(self.pw)
                seed_patient_demo_data()
                hosp_id = db.session.execute(db.select(Hospital.id).filter_by(code=DEMO_HOSPITAL_CODE)).scalar_one()

            rl_client = rl_app.test_client()
            statuses = []
            for i in range(12):
                r = rl_client.post(
                    "/feedback",
                    data={
                        "hospital_id": hosp_id,
                        "cleanliness_rating": 4,
                        "staff_rating": 4,
                        "wait_time_rating": 4,
                        "equipment_rating": 4,
                        "overall_rating": 4,
                        "comment": f"Helpful queue status update #{i}.",
                    },
                )
                statuses.append(r.status_code)
            self.assertIn(429, statuses)
        finally:
            with rl_app.app_context():
                db.session.remove()
                db.engine.dispose()
            os.close(rl_fd)
            if os.path.exists(rl_path):
                os.remove(rl_path)

    def test_verified_visit_strict_ownership_and_duplicate_prevention(self):
        with self.app.app_context():
            hosp = db.session.execute(db.select(Hospital).filter_by(code=DEMO_HOSPITAL_CODE)).scalar_one()
            dept = db.session.execute(db.select(Department).filter_by(hospital_id=hosp.id).limit(1)).scalar_one()
            queue = db.session.execute(db.select(ServiceQueue).filter_by(hospital_id=hosp.id).limit(1)).scalar_one()

            pa1 = PatientAccount(display_name="Patient One", email="p1@example.test", password_hash="x")
            pa2 = PatientAccount(display_name="Patient Two", email="p2@example.test", password_hash="x")
            db.session.add_all([pa1, pa2])
            db.session.flush()

            completed_tix = QueueTicket(
                hospital_id=hosp.id,
                queue_id=queue.id,
                department_id=dept.id,
                patient_account_id=pa1.id,
                token_number="VER-101",
                access_code_hash=hash_reset_token("AC101Z"),
                operating_date=date.today(),
                status="Completed",
            )
            waiting_tix = QueueTicket(
                hospital_id=hosp.id,
                queue_id=queue.id,
                department_id=dept.id,
                token_number="WAI-102",
                access_code_hash=hash_reset_token("AC102Z"),
                operating_date=date.today(),
                status="Waiting",
            )
            db.session.add_all([completed_tix, waiting_tix])
            db.session.commit()

            # Non-completed token rejected
            with self.assertRaisesRegex(ValueError, "Completed"):
                submit_patient_feedback(
                    hospital_id=hosp.id,
                    cleanliness_rating=5,
                    staff_rating=5,
                    wait_time_rating=5,
                    equipment_rating=5,
                    overall_rating=5,
                    token_number="WAI-102",
                    access_code="AC102Z",
                )

            # Wrong access code rejected
            with self.assertRaisesRegex(ValueError, "No visit token"):
                submit_patient_feedback(
                    hospital_id=hosp.id,
                    cleanliness_rating=5,
                    staff_rating=5,
                    wait_time_rating=5,
                    equipment_rating=5,
                    overall_rating=5,
                    token_number="VER-101",
                    access_code="WRONGC",
                )

            # Different patient account cannot claim pa1's token
            with self.assertRaisesRegex(ValueError, "another patient account"):
                submit_patient_feedback(
                    hospital_id=hosp.id,
                    cleanliness_rating=5,
                    staff_rating=5,
                    wait_time_rating=5,
                    equipment_rating=5,
                    overall_rating=5,
                    token_number="VER-101",
                    access_code="AC101Z",
                    patient_account_id=pa2.id,
                )

            # Valid completed token verifies cleanly
            fb = submit_patient_feedback(
                hospital_id=hosp.id,
                department_id=dept.id,
                cleanliness_rating=5,
                staff_rating=5,
                wait_time_rating=4,
                equipment_rating=5,
                overall_rating=5,
                comment="Verified visit completed on schedule.",
                token_number="VER-101",
                access_code="AC101Z",
                patient_account_id=pa1.id,
            )
            self.assertTrue(fb.is_verified_visit)
            self.assertEqual(fb.queue_ticket_id, completed_tix.id)

            # Duplicate feedback for same token rejected
            with self.assertRaisesRegex(ValueError, "already been submitted"):
                submit_patient_feedback(
                    hospital_id=hosp.id,
                    cleanliness_rating=5,
                    staff_rating=5,
                    wait_time_rating=5,
                    equipment_rating=5,
                    overall_rating=5,
                    token_number="VER-101",
                    access_code="AC101Z",
                    patient_account_id=pa1.id,
                )

            # Unverified submission works cleanly
            unv = submit_patient_feedback(
                hospital_id=hosp.id,
                cleanliness_rating=3,
                staff_rating=4,
                wait_time_rating=3,
                equipment_rating=4,
                overall_rating=4,
                comment="General visitor feedback without queue token.",
            )
            self.assertFalse(unv.is_verified_visit)
            self.assertIsNone(unv.queue_ticket_id)

    def test_rating_calculations_no_reviews_yet_and_demo_isolation(self):
        with self.app.app_context():
            hosp = db.session.execute(db.select(Hospital).filter_by(code=DEMO_HOSPITAL_CODE)).scalar_one()

            # Zero reviews -> honest No Reviews Yet
            empty = compute_hospital_feedback_summary(hosp.id)
            self.assertFalse(empty["has_reviews"])
            self.assertEqual(empty["status_label"], "No Reviews Yet")
            self.assertIsNone(empty["avg_overall"])

            # Seed [DEMO] feedback -> average shown only with is_demo_ratings=True
            seed_demo_feedback_data()
            demo_only = compute_hospital_feedback_summary(hosp.id)
            self.assertTrue(demo_only["has_reviews"])
            self.assertTrue(demo_only["is_demo_ratings"])
            self.assertEqual(demo_only["total_count"], 4)
            self.assertEqual(demo_only["avg_overall"], 3.5)

            # Adding 1 genuine Published review isolates from [DEMO] cohort in primary averages!
            genuine_fb = PatientFeedback(
                hospital_id=hosp.id,
                cleanliness_rating=5,
                staff_rating=5,
                wait_time_rating=5,
                equipment_rating=5,
                overall_rating=5,
                comment="Real patient checkup experience.",
                is_verified_visit=False,
                is_demo=False,
                moderation_status="Published",
            )
            db.session.add(genuine_fb)
            db.session.commit()

            genuine_summary = compute_hospital_feedback_summary(hosp.id)
            self.assertFalse(genuine_summary["is_demo_ratings"])
            self.assertEqual(genuine_summary["total_count"], 1)
            self.assertEqual(genuine_summary["avg_overall"], 5.0)
            self.assertEqual(genuine_summary["category_averages"]["cleanliness"], 5.0)
            self.assertEqual(genuine_summary["distribution"][0]["stars"], 5)
            self.assertEqual(genuine_summary["distribution"][0]["pct"], 100)

    def test_feedback_moderation_rbac_hospital_isolation_and_audit(self):
        with self.app.app_context():
            hosp = db.session.execute(db.select(Hospital).filter_by(code=DEMO_HOSPITAL_CODE)).scalar_one()
            other_hosp = db.session.execute(db.select(Hospital).filter(Hospital.id != hosp.id).limit(1)).scalar_one()
            fb = submit_patient_feedback(
                hospital_id=hosp.id,
                cleanliness_rating=3,
                staff_rating=3,
                wait_time_rating=2,
                equipment_rating=4,
                overall_rating=3,
                comment="Waiting seats were crowded during morning check-in.",
            )
            fb_id = fb.id

            # Create cross-hospital admin on other_hosp
            admin_role = db.session.execute(db.select(Role).filter_by(name="Hospital Admin")).scalar_one()
            other_admin = User(
                username="other_hosp_admin_test",
                email="other_admin@example.test",
                full_name="Other Hospital Admin",
                role_id=admin_role.id,
                hospital_id=other_hosp.id,
                is_active=True,
            )
            other_admin.set_password(self.pw)
            db.session.add(other_admin)
            db.session.commit()

        # Viewer forbidden from moderation/respond
        self._login("demo_viewer")
        page = self.client.get("/viewer/dashboard")
        csrf_tok = self._extract_csrf(page.data)
        self.assertEqual(
            self.client.post(
                f"/admin/public-portal/feedback/{fb_id}/moderate",
                data={"csrf_token": csrf_tok, "moderation_status": "Hidden", "moderation_reason": "Policy violation"},
            ).status_code,
            403,
        )
        self.assertEqual(
            self.client.post(
                f"/admin/public-portal/feedback/{fb_id}/respond",
                data={"csrf_token": csrf_tok, "admin_response": "Unauthorized response"},
            ).status_code,
            403,
        )

        # Cross-hospital admin gets 403
        self.client.post("/logout", data={"csrf_token": csrf_tok})
        self._login("other_hosp_admin_test")
        admin_page = self.client.get("/admin/public-portal/")
        self.assertEqual(admin_page.status_code, 200)
        csrf2 = self._extract_csrf(admin_page.data)
        self.assertEqual(
            self.client.post(
                f"/admin/public-portal/feedback/{fb_id}/moderate",
                data={"csrf_token": csrf2, "moderation_status": "Hidden", "moderation_reason": "Cross hospital test"},
            ).status_code,
            403,
        )

        # Authorized demo_hospadmin moderates and responds
        self.client.post("/logout", data={"csrf_token": csrf2})
        self._login("demo_hospadmin")
        portal = self.client.get("/admin/public-portal/?tab=feedback")
        self.assertEqual(portal.status_code, 200)
        csrf3 = self._extract_csrf(portal.data)

        # Hiding without documented reason fails with 400
        bad_hide = self.client.post(
            f"/admin/public-portal/feedback/{fb_id}/moderate",
            data={"csrf_token": csrf3, "moderation_status": "Hidden", "moderation_reason": "no"},
        )
        self.assertEqual(bad_hide.status_code, 400)

        # Valid official response & moderation
        ok_resp = self.client.post(
            f"/admin/public-portal/feedback/{fb_id}/respond",
            data={"csrf_token": csrf3, "admin_response": "Thank you; we added morning seating signage."},
            follow_redirects=True,
        )
        self.assertEqual(ok_resp.status_code, 200)

        ok_mod = self.client.post(
            f"/admin/public-portal/feedback/{fb_id}/moderate",
            data={"csrf_token": csrf3, "moderation_status": "Hidden", "moderation_reason": "Contains internal dispute pending review."},
            follow_redirects=True,
        )
        self.assertEqual(ok_mod.status_code, 200)

        with self.app.app_context():
            refreshed = db.session.get(PatientFeedback, fb_id)
            self.assertEqual(refreshed.moderation_status, "Hidden")
            self.assertEqual(refreshed.admin_response, "Thank you; we added morning seating signage.")
            self.assertIsNotNone(refreshed.responded_at)
            audit_actions = set(
                db.session.execute(
                    db.select(AuditLog.action).filter(AuditLog.entity_id == fb_id)
                ).scalars().all()
            )
            self.assertIn("FEEDBACK_MODERATED", audit_actions)
            self.assertIn("FEEDBACK_RESPONDED", audit_actions)

    def test_hospital_profile_trust_center_and_transparency_metrics(self):
        with self.app.app_context():
            hosp = Hospital(
                code="TRUST-TEST-HOSP",
                name="Trust Transparency Hospital",
                city="Bengaluru",
                state="Karnataka",
                country="India",
                timezone="Asia/Kolkata",
            )
            db.session.add(hosp)
            db.session.flush()
            prof = PublicHospitalProfile(
                hospital_id=hosp.id,
                is_published=True,
                public_name="Trust Transparency Hospital",
                accreditations_text="NABH Accredited Hospital",
                accreditation_verified=True,
                show_transparency_metrics=True,
                show_feedback_section=True,
                last_verified_at=utcnow(),
            )
            dept = Department(hospital_id=hosp.id, name="Diagnostics", code="DIAG")
            cat = EquipmentCategory(name="Trust Diagnostics Imaging")
            db.session.add_all([prof, dept, cat])
            db.session.flush()

            today = date.today()
            # 1) Active compliant asset (not due, passing calibration)
            eq_ok = Equipment(
                equipment_code="TT-EQ-01",
                name="Digital X-Ray Alpha",
                serial_number="SECRET-SN-9991",
                qr_token="SECRET-QR-TOKEN-1",
                hospital_id=hosp.id,
                department_id=dept.id,
                category_id=cat.id,
                status="Available",
                maintenance_frequency="Quarterly",
                maintenance_date=today + timedelta(days=20),
                next_calibration_date=today + timedelta(days=30),
                is_public_listed=True,
            )
            # 2) Active overdue asset
            eq_overdue = Equipment(
                equipment_code="TT-EQ-02",
                name="Ultrasound Beta",
                serial_number="SECRET-SN-9992",
                qr_token="SECRET-QR-TOKEN-2",
                hospital_id=hosp.id,
                department_id=dept.id,
                category_id=cat.id,
                status="Under Maintenance",
                maintenance_frequency="Quarterly",
                maintenance_date=today - timedelta(days=5),
                next_calibration_date=today + timedelta(days=10),
                is_public_listed=False,
            )
            # 3) Active unknown asset (no schedule date, no calibration) -> MUST remain Unknown!
            eq_unknown = Equipment(
                equipment_code="TT-EQ-03",
                name="Patient Monitor Gamma",
                serial_number="SECRET-SN-9993",
                qr_token="SECRET-QR-TOKEN-3",
                hospital_id=hosp.id,
                department_id=dept.id,
                category_id=cat.id,
                status="In Use",
                is_public_listed=True,
            )
            # 4) Retired asset -> MUST be excluded from active denominator!
            eq_retired = Equipment(
                equipment_code="TT-EQ-04",
                name="Legacy Film Reader",
                serial_number="SECRET-SN-9994",
                qr_token="SECRET-QR-TOKEN-4",
                hospital_id=hosp.id,
                department_id=dept.id,
                category_id=cat.id,
                status="Retired",
                maintenance_date=today - timedelta(days=90),
            )
            db.session.add_all([eq_ok, eq_overdue, eq_unknown, eq_retired])
            db.session.flush()

            db.session.add(
                CalibrationRecord(
                    equipment_id=eq_ok.id,
                    calibration_date=today - timedelta(days=5),
                    next_due_date=today + timedelta(days=30),
                    result="Pass",
                )
            )
            db.session.add(
                CalibrationRecord(
                    equipment_id=eq_overdue.id,
                    calibration_date=today - timedelta(days=5),
                    next_due_date=today + timedelta(days=10),
                    result="Fail",
                )
            )
            db.session.add(
                MaintenanceWorkOrder(
                    work_order_number="WO-TT-001",
                    equipment_id=eq_overdue.id,
                    maintenance_type="Corrective",
                    title="Power module repair",
                    status="Open",
                )
            )
            db.session.commit()

            tr = compute_hospital_transparency_metrics(hosp)
            self.assertEqual(tr["active_asset_count"], 3)
            self.assertEqual(tr["retired_excluded_count"], 1)
            self.assertEqual(tr["maintenance_known_due_count"], 2)
            self.assertEqual(tr["maintenance_compliant_count"], 1)
            self.assertEqual(tr["maintenance_overdue_count"], 1)
            self.assertEqual(tr["maintenance_unknown_count"], 1)
            self.assertEqual(tr["maintenance_compliance_pct"], 50.0)
            self.assertEqual(tr["calibration_tracked_count"], 2)
            self.assertEqual(tr["calibration_compliant_count"], 1)
            self.assertEqual(tr["calibration_overdue_or_failed_count"], 1)
            self.assertEqual(tr["calibration_unknown_count"], 1)
            self.assertEqual(tr["calibration_compliance_pct"], 50.0)
            self.assertEqual(tr["service_interruptions"]["corrective_work_orders_30d"], 1)

            profile_url = f"/hospitals/{hosp.id}"

        resp = self.client.get(profile_url)
        self.assertEqual(resp.status_code, 200)
        self.assertIn(b"Trust Transparency Hospital", resp.data)
        self.assertIn(b"Verified Accreditation", resp.data)
        self.assertIn(b"Why Consider This Hospital", resp.data)
        self.assertIn(b"do not constitute clinical safety certification", resp.data)
        # Ensure sensitive internal identifiers are NEVER leaked publicly
        self.assertNotIn(b"SECRET-SN-9991", resp.data)
        self.assertNotIn(b"SECRET-QR-TOKEN-1", resp.data)
        self.assertNotIn(b"WO-TT-001", resp.data)

    def test_hospital_comparison_single_and_multi_hospital_with_filters(self):
        # Single published hospital initially -> honest single-hospital guidance
        single_resp = self.client.get("/compare-hospitals")
        self.assertEqual(single_resp.status_code, 200)
        self.assertIn(b"Single Published Hospital Available", single_resp.data)

        with self.app.app_context():
            h_demo = db.session.execute(db.select(Hospital).filter_by(code=DEMO_HOSPITAL_CODE)).scalar_one()
            h_main = db.session.execute(db.select(Hospital).filter_by(code="MEDTRACK-MAIN")).scalar_one()
            # Publish MEDTRACK-MAIN cleanly inside this isolated test DB
            main_prof = db.session.execute(db.select(PublicHospitalProfile).filter_by(hospital_id=h_main.id)).scalar_one_or_none()
            if main_prof is None:
                main_prof = PublicHospitalProfile(
                    hospital_id=h_main.id,
                    is_published=True,
                    public_name="MedTrack Central Hospital",
                    show_transparency_metrics=False,
                    show_feedback_section=True,
                )
                db.session.add(main_prof)
            else:
                main_prof.is_published = True
                main_prof.public_name = "MedTrack Central Hospital"
                main_prof.show_transparency_metrics = False
            dept_card = db.session.execute(
                db.select(Department).filter_by(hospital_id=h_main.id, name="Cardiology")
            ).scalar_one_or_none()
            if dept_card is None:
                dept_card = Department(hospital_id=h_main.id, name="Cardiology", code="CARD-M")
                db.session.add(dept_card)
                db.session.flush()
            db.session.add(
                DoctorProfile(
                    hospital_id=h_main.id,
                    department_id=dept_card.id,
                    full_name="Dr. Ananya Rao",
                    specialization="Interventional Cardiology",
                    availability_status="Available",
                    is_published=True,
                    is_active=True,
                )
            )
            db.session.add(
                MedicalService(
                    hospital_id=h_main.id,
                    department_id=dept_card.id,
                    service_code="MAIN-ECG-01",
                    name="Digital 12-Lead ECG",
                    category="Diagnostics",
                    is_published=True,
                    is_active=True,
                    price_published=False,
                )
            )
            db.session.commit()

            matrix = build_hospital_comparison_matrix(
                selected_ids=[h_demo.id, h_main.id],
                department_name="Cardiology",
            )
            self.assertFalse(matrix["single_hospital_state"])
            self.assertEqual(len(matrix["compared"]), 2)
            col_main = next(c for c in matrix["compared"] if c["hospital_id"] == h_main.id)
            self.assertEqual(col_main["transparency_summary"], "Not Published")
            self.assertEqual(col_main["feedback_summary"], "No Reviews Yet")
            self.assertEqual(col_main["accreditations"], "Not Published")
            h_ids_query = f"/compare-hospitals?h={h_demo.id}&h={h_main.id}&department=Cardiology"

        multi_resp = self.client.get(h_ids_query)
        self.assertEqual(multi_resp.status_code, 200)
        self.assertIn(b"MedTrack Central Hospital", multi_resp.data)
        self.assertIn(b"Not Published", multi_resp.data)
        self.assertIn(b"No Reviews Yet", multi_resp.data)

    def test_timezone_asia_kolkata_and_overnight_schedule_support(self):
        with self.app.app_context():
            hosp = db.session.execute(db.select(Hospital).filter_by(code=DEMO_HOSPITAL_CODE)).scalar_one()
            tix_before = db.session.execute(
                db.select(QueueTicket).filter_by(hospital_id=hosp.id).order_by(QueueTicket.id.asc()).limit(1)
            ).scalar_one()
            ts_before = tix_before.issued_at

            tz_res = update_demo_hospital_timezone()
            self.assertEqual(tz_res["new_timezone"], "Asia/Kolkata")

            tix_after = db.session.get(QueueTicket, tix_before.id)
            self.assertEqual(tix_after.issued_at, ts_before)

            # Create an overnight schedule for Emergency unit: 22:00 -> 06:00 IST on all weekdays
            dept = db.session.execute(db.select(Department).filter_by(hospital_id=hosp.id).limit(1)).scalar_one()
            for wd in range(7):
                db.session.add(
                    DepartmentTiming(
                        hospital_id=hosp.id,
                        department_id=dept.id,
                        service_unit_type="Department",
                        unit_name="Night Urgent Care Unit",
                        day_of_week=wd,
                        opens_at=time(22, 0),
                        closes_at=time(6, 0),
                        is_closed=False,
                        is_published=True,
                    )
                )
            db.session.commit()

            # 23:30 IST = 18:00 UTC
            late_night_utc = datetime(2026, 12, 2, 18, 0, tzinfo=timezone.utc)
            snap_night = get_hospital_timings_snapshot(hosp, reference_now=late_night_utc)
            night_unit = next(u for u in snap_night["units"] if u["unit_name"] == "Night Urgent Care Unit")
            self.assertEqual(night_unit["status_label"], "Open now")

            # 02:30 IST = 21:00 UTC previous day (still inside overnight 22:00->06:00 window!)
            early_am_utc = datetime(2026, 12, 1, 21, 0, tzinfo=timezone.utc)
            snap_early = get_hospital_timings_snapshot(hosp, reference_now=early_am_utc)
            early_unit = next(u for u in snap_early["units"] if u["unit_name"] == "Night Urgent Care Unit")
            self.assertEqual(early_unit["status_label"], "Open now")

            # 12:30 IST = 07:00 UTC -> Closed during midday
            midday_utc = datetime(2026, 12, 2, 7, 0, tzinfo=timezone.utc)
            snap_midday = get_hospital_timings_snapshot(hosp, reference_now=midday_utc)
            midday_unit = next(u for u in snap_midday["units"] if u["unit_name"] == "Night Urgent Care Unit")
            self.assertEqual(midday_unit["status_label"], "Closed")

    def test_demo_feedback_seeder_idempotency_verification_and_cleanup_plus_role_preservation(self):
        with self.app.app_context():
            update_demo_hospital_timezone()
            r1 = seed_demo_feedback_data()
            self.assertEqual(r1["created"], 4)
            r2 = seed_demo_feedback_data()
            self.assertEqual(r2["created"], 0)
            self.assertEqual(r2["skipped"], 4)

            summary = verify_demo_feedback_data()
            self.assertEqual(summary["timezone"], "Asia/Kolkata")
            self.assertGreaterEqual(summary["demo_reviews"], 4)

        # Homepage reflects Trust & Patient Reviews safely
        home_resp = self.client.get("/")
        self.assertEqual(home_resp.status_code, 200)
        self.assertIn(b"Hospital Trust &amp; Patient Experience", home_resp.data)
        self.assertIn(b"Write Feedback", home_resp.data)
        self.assertIn(b"Explore Hospital Profile", home_resp.data)

        # Preserve Viewer and Super Admin dashboards
        self._login("demo_viewer")
        v_resp = self.client.get("/viewer/dashboard")
        self.assertEqual(v_resp.status_code, 200)
        csrf_v = self._extract_csrf(v_resp.data)
        self.client.post("/logout", data={"csrf_token": csrf_v})

        self._login("demo_superadmin")
        sa_resp = self.client.get("/dashboard")
        self.assertEqual(sa_resp.status_code, 200)

        # Clean demo removal preserves schema integrity
        with self.app.app_context():
            deleted = remove_patient_demo_data()
            self.assertGreaterEqual(deleted.get("demo_feedback", 0), 4)

    def test_hero_image_upload_accreditation_and_public_privacy_guarantees(self):
        with self.app.app_context():
            hosp = db.session.execute(db.select(Hospital).filter_by(code=DEMO_HOSPITAL_CODE)).scalar_one()
            hosp_id = hosp.id
            dept = db.session.execute(db.select(Department).filter_by(hospital_id=hosp_id).limit(1)).scalar_one()
            queue = db.session.execute(db.select(ServiceQueue).filter_by(hospital_id=hosp_id).limit(1)).scalar_one()
            pa = PatientAccount(display_name="Confidential Patient Name", email="secret-patient@example.test", password_hash="x")
            db.session.add(pa)
            db.session.flush()
            tix = QueueTicket(
                hospital_id=hosp_id,
                queue_id=queue.id,
                department_id=dept.id,
                patient_account_id=pa.id,
                token_number="PRIV-808",
                access_code_hash=hash_reset_token("SECRET99"),
                operating_date=date.today(),
                status="Completed",
            )
            db.session.add(tix)
            db.session.commit()
            submit_patient_feedback(
                hospital_id=hosp_id,
                department_id=dept.id,
                cleanliness_rating=5,
                staff_rating=5,
                wait_time_rating=5,
                equipment_rating=5,
                overall_rating=5,
                comment="Privacy checked verified review.",
                token_number="PRIV-808",
                access_code="SECRET99",
                patient_account_id=pa.id,
            )

        self._login("demo_hospadmin")
        portal_page = self.client.get("/admin/public-portal/")
        csrf_tok = self._extract_csrf(portal_page.data)

        # Reject invalid image upload on public profile
        bad_upload = self.client.post(
            "/admin/public-portal/profile",
            data={
                "csrf_token": csrf_tok,
                "hospital_id": hosp_id,
                "public_name": "[DEMO] MedTrack Multi-Speciality Hospital",
                "is_published": "1",
                "hero_image": (BytesIO(b"not-an-image-binary"), "bad.png"),
            },
            content_type="multipart/form-data",
        )
        self.assertEqual(bad_upload.status_code, 400)

        # Accept valid PNG hero image and remove saved file afterwards
        img_buf = BytesIO()
        Image.new("RGB", (16, 16), color=(13, 110, 253)).save(img_buf, format="PNG")
        img_buf.seek(0)
        saved_rel_path = None
        try:
            good_upload = self.client.post(
                "/admin/public-portal/profile",
                data={
                    "csrf_token": csrf_tok,
                    "hospital_id": hosp_id,
                    "public_name": "[DEMO] MedTrack Multi-Speciality Hospital",
                    "accreditations_text": "[DEMO] NABH Synthetic Demonstration Standard",
                    "accreditation_verified": "1",
                    "show_transparency_metrics": "1",
                    "show_feedback_section": "1",
                    "is_published": "1",
                    "hero_image": (img_buf, "hero_test.png"),
                },
                content_type="multipart/form-data",
                follow_redirects=True,
            )
            self.assertEqual(good_upload.status_code, 200)
            with self.app.app_context():
                prof = db.session.execute(db.select(PublicHospitalProfile).filter_by(hospital_id=hosp_id)).scalar_one()
                saved_rel_path = prof.hero_image_path
                self.assertIsNotNone(saved_rel_path)
                self.assertTrue(prof.accreditation_verified)

            self.client.post("/logout", data={"csrf_token": csrf_tok})

            # Verify public routes return 200 and strictly redact patient/internal data
            for route in (
                "/",
                f"/hospitals/{hosp_id}",
                "/feedback",
                "/compare-hospitals",
                "/doctors",
                "/services",
                "/public-equipment",
                "/timings",
                "/queue",
            ):
                resp = self.client.get(route)
                self.assertEqual(resp.status_code, 200, f"Route failed: {route}")
                self.assertNotIn(b"Confidential Patient Name", resp.data)
                self.assertNotIn(b"secret-patient@example.test", resp.data)
                self.assertNotIn(b"SECRET99", resp.data)
                self.assertNotIn(b"PRIV-808", resp.data)
        finally:
            if saved_rel_path:
                abs_upload = os.path.join(self.app.root_path, "static", saved_rel_path.replace("/", os.sep))
                if os.path.exists(abs_upload):
                    os.remove(abs_upload)
