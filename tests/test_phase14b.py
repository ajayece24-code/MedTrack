"""Phase 14B integration tests for Public Portal Management, doctors, medical services, public equipment, and timings."""

from datetime import date, time, timedelta
from decimal import Decimal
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
    Department,
    DepartmentTiming,
    DoctorProfile,
    Equipment,
    Hospital,
    MedicalService,
    PublicHospitalProfile,
)
from seed import ensure_reference_data
from seed_demo import seed_demo_data


class Phase14BPublicPortalTests(unittest.TestCase):
    def setUp(self):
        self.db_fd, self.db_path = tempfile.mkstemp(suffix=".db")
        self.pw = "Phase14B!Test#2026"
        self.app = create_app(
            {
                "TESTING": True,
                "SQLALCHEMY_DATABASE_URI": f"sqlite:///{self.db_path}",
                "SECRET_KEY": "phase14b-test-secret-key-32chars!!",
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

    def test_public_portal_rbac_and_hospital_isolation(self):
        # Unauthenticated / Viewer / Tech cannot access /admin/public-portal
        self.assertEqual(self.client.get("/admin/public-portal/").status_code, 302)
        for denied_role in ("demo_viewer", "demo_tech", "demo_biomed", "demo_depthead"):
            dash = self._login(denied_role)
            tok = self._extract_csrf(dash.data)
            self.assertNotIn(b"Public Portal Management", dash.data)
            self.assertEqual(self.client.get("/admin/public-portal/").status_code, 403)
            self.assertEqual(
                self.client.post(
                    "/admin/public-portal/profile",
                    data={"csrf_token": tok, "public_name": "Hacked"},
                ).status_code,
                403,
            )
            self.client.post("/logout", data={"csrf_token": tok})

        # Create a second hospital and verify Hospital Admin cannot manage it
        with self.app.app_context():
            other = Hospital(code="OTHER-HOSP", name="Other Hospital", timezone="Asia/Kolkata")
            db.session.add(other)
            db.session.commit()
            other_id = other.id

        ha = self._login("demo_hospadmin")
        ha_tok = self._extract_csrf(ha.data)
        self.assertEqual(self.client.get(f"/admin/public-portal/?hospital_id={other_id}").status_code, 403)
        self.assertEqual(
            self.client.post(
                "/admin/public-portal/profile",
                data={"csrf_token": ha_tok, "hospital_id": other_id, "is_published": "1"},
            ).status_code,
            403,
        )

    def test_end_to_end_doctors_services_equipment_timings_holidays_and_conditions(self):
        with self.app.app_context():
            hosp = db.session.execute(db.select(Hospital).filter_by(code="DEMO-HOSP-01")).scalar_one()
            hosp_id = hosp.id
            cardio = db.session.execute(
                db.select(Department).filter_by(hospital_id=hosp_id, name="Cardiology")
            ).scalar_one()
            cardio_id = cardio.id
            eq_avail = db.session.execute(
                db.select(Equipment).filter_by(hospital_id=hosp_id, status="Available")
            ).scalars().first()
            eq_maint = db.session.execute(
                db.select(Equipment).filter_by(hospital_id=hosp_id, status="Under Maintenance")
            ).scalars().first()
            eq_avail_id = eq_avail.id
            eq_avail_code = eq_avail.equipment_code
            eq_avail_sn = eq_avail.serial_number
            eq_maint_id = eq_maint.id

        # Super Admin sees non-intrusive Public Portal Management link on unchanged dashboard
        sa_dash = self._login("demo_superadmin")
        self.assertIn(b"Total Equipment", sa_dash.data)
        self.assertIn(b"Public Portal Management", sa_dash.data)
        sa_tok = self._extract_csrf(sa_dash.data)

        # 1. Publish Public Hospital Profile
        p_resp = self.client.post(
            "/admin/public-portal/profile",
            data={
                "csrf_token": sa_tok,
                "hospital_id": hosp_id,
                "public_name": "MedTrack Multi-Speciality Hospital",
                "tagline": "Cardiac & Critical Care Discovery",
                "public_summary": "Verified diagnostic & specialist schedules.",
                "is_published": "1",
            },
            follow_redirects=True,
        )
        self.assertEqual(p_resp.status_code, 200)

        # 2. Reject invalid doctor image upload, then create Doctor + photo + consultation schedule
        bad_doc = self.client.post(
            "/admin/public-portal/doctors/save",
            data={
                "csrf_token": sa_tok,
                "hospital_id": hosp_id,
                "full_name": "Dr. Ananya Rao",
                "specialization": "Cardiology",
                "department_id": cardio_id,
                "photo": (BytesIO(b"not-an-image"), "bad.txt"),
            },
            content_type="multipart/form-data",
        )
        self.assertEqual(bad_doc.status_code, 400)

        png_buf = BytesIO()
        Image.new("RGB", (40, 40), color="#0d6efd").save(png_buf, format="PNG")
        png_buf.seek(0)
        good_doc = self.client.post(
            "/admin/public-portal/doctors/save",
            data={
                "csrf_token": sa_tok,
                "hospital_id": hosp_id,
                "full_name": "Dr. Ananya Rao",
                "specialization": "Cardiology",
                "qualifications": "MD, DM Cardiology",
                "experience_years": "12",
                "department_id": cardio_id,
                "consultation_summary": "OPD cardiac consultation and echocardiography review.",
                "availability_status": "Schedule Only",
                "is_published": "1",
                "is_active": "1",
                "photo": (png_buf, "doctor.png"),
            },
            content_type="multipart/form-data",
            follow_redirects=True,
        )
        self.assertEqual(good_doc.status_code, 200)

        with self.app.app_context():
            doc_id = db.session.execute(
                db.select(DoctorProfile.id).filter_by(full_name="Dr. Ananya Rao")
            ).scalar_one()

        self.client.post(
            f"/admin/public-portal/doctors/{doc_id}/schedules/add",
            data={
                "csrf_token": sa_tok,
                "hospital_id": hosp_id,
                "day_of_week": "0",
                "start_time": "09:00",
                "end_time": "13:00",
                "slot_type": "Scheduled OPD",
            },
        )

        # 3. Register 4 Medical Services demonstrating distinct availability states
        # Service A: Available (admin Available, personnel confirmed, available eq, hours)
        self.client.post(
            "/admin/public-portal/services/save",
            data={
                "csrf_token": sa_tok,
                "hospital_id": hosp_id,
                "service_code": "ECG-12",
                "name": "12-Lead Electrocardiogram",
                "category": "Cardiac Diagnostics",
                "department_id": cardio_id,
                "description": "Standard cardiac rhythm recording.",
                "preparation_notes": "Wear comfortable two-piece clothing.",
                "operating_hours_summary": "Mon–Sat 08:00–17:00",
                "published_price": "25.00",
                "price_published": "1",
                "appointment_required": "1",
                "admin_availability_status": "Available",
                "personnel_confirmed": "1",
                "is_published": "1",
                "required_equipment_ids": [str(eq_avail_id)],
            },
        )
        # Service B: Equipment unavailable (linked to Under Maintenance eq)
        self.client.post(
            "/admin/public-portal/services/save",
            data={
                "csrf_token": sa_tok,
                "hospital_id": hosp_id,
                "service_code": "ECHO-01",
                "name": "Transthoracic Echocardiogram",
                "category": "Cardiac Diagnostics",
                "department_id": cardio_id,
                "operating_hours_summary": "Mon–Fri 09:00–16:00",
                "admin_availability_status": "Available",
                "personnel_confirmed": "1",
                "is_published": "1",
                "required_equipment_ids": [str(eq_maint_id)],
            },
        )
        # Service C: Personnel availability unconfirmed (available eq, unconfirmed staff)
        self.client.post(
            "/admin/public-portal/services/save",
            data={
                "csrf_token": sa_tok,
                "hospital_id": hosp_id,
                "service_code": "HOLTER-01",
                "name": "24-Hour Holter Monitor",
                "category": "Cardiac Diagnostics",
                "department_id": cardio_id,
                "operating_hours_summary": "Mon–Fri 09:00–16:00",
                "admin_availability_status": "Available",
                "is_published": "1",
                "required_equipment_ids": [str(eq_avail_id)],
            },
        )
        # Service D: Contact hospital
        self.client.post(
            "/admin/public-portal/services/save",
            data={
                "csrf_token": sa_tok,
                "hospital_id": hosp_id,
                "service_code": "STRESS-01",
                "name": "Treadmill Stress Test",
                "category": "Cardiac Diagnostics",
                "department_id": cardio_id,
                "admin_availability_status": "Contact Hospital",
                "is_published": "1",
            },
        )

        # 4. Publish 1 Public Equipment Item with strict redaction
        self.client.post(
            f"/admin/public-portal/equipment/{eq_avail_id}",
            data={
                "csrf_token": sa_tok,
                "hospital_id": hosp_id,
                "is_public_listed": "1",
                "public_summary": "Approved hospital cardiac diagnostic monitoring unit.",
            },
        )

        # 5. Add Timing (24/7 Emergency unit + Cardiology OPD closed today / open window test) & Holiday & Condition Keyword
        self.client.post(
            "/admin/public-portal/timings/save",
            data={
                "csrf_token": sa_tok,
                "hospital_id": hosp_id,
                "service_unit_type": "Emergency",
                "unit_name": "Emergency Trauma Desk",
                "day_of_week": str(date.today().weekday()),
                "is_24_7": "1",
                "is_published": "1",
            },
        )
        future_hol = (date.today() + timedelta(days=5)).isoformat()
        self.client.post(
            "/admin/public-portal/holidays/save",
            data={
                "csrf_token": sa_tok,
                "hospital_id": hosp_id,
                "holiday_date": future_hol,
                "title": "Founder Maintenance Day",
                "is_published": "1",
            },
        )
        self.client.post(
            "/admin/public-portal/conditions/save",
            data={
                "csrf_token": sa_tok,
                "hospital_id": hosp_id,
                "keyword": "heart palpitations",
                "specialty_name": "Cardiology",
                "department_id": cardio_id,
                "guidance_note": "Service discovery only; consult a cardiologist.",
                "is_emergency_warning": "1",
                "is_published": "1",
            },
        )

        # Verify audit records created for all admin actions
        with self.app.app_context():
            actions = {
                a
                for a in db.session.execute(db.select(AuditLog.action)).scalars().all()
            }
            for expected_act in (
                "PUBLIC_PROFILE_UPDATED",
                "DOCTOR_PROFILE_CREATED",
                "DOCTOR_SCHEDULE_ADDED",
                "MEDICAL_SERVICE_CREATED",
                "PUBLIC_EQUIPMENT_UPDATED",
                "TIMING_CREATED",
                "HOLIDAY_CREATED",
                "CONDITION_MAPPING_CREATED",
            ):
                self.assertIn(expected_act, actions)

        # Log out so public portal is tested unauthenticated
        self.client.post("/logout", data={"csrf_token": sa_tok})

        # Verify Doctor Directory filters + Specialist Detail Page
        docs_all = self.client.get("/doctors?q=heart&day=0&specialization=Cardiology")
        self.assertEqual(docs_all.status_code, 200)
        self.assertIn(b"Dr. Ananya Rao", docs_all.data)
        self.assertIn(b"MD, DM Cardiology", docs_all.data)
        self.assertIn(b"12 yrs exp.", docs_all.data)
        self.assertIn(b"Scheduled vs Confirmed Availability", docs_all.data)

        doc_det = self.client.get(f"/doctors/{doc_id}")
        self.assertEqual(doc_det.status_code, 200)
        self.assertIn(b"Monday", doc_det.data)
        self.assertIn(b"09:00", doc_det.data)
        self.assertIn(b"do not guarantee immediate confirmed appointment slots", doc_det.data)

        # Verify Services Catalogue shows distinct availability states & preparation notes & price
        svc_page = self.client.get("/services?q=Electrocardiogram")
        self.assertEqual(svc_page.status_code, 200)
        self.assertIn(b"12-Lead Electrocardiogram", svc_page.data)
        self.assertIn(b"Available", svc_page.data)
        self.assertIn(b"$25.00", svc_page.data)
        self.assertIn(b"Wear comfortable two-piece clothing.", svc_page.data)

        svc_all = self.client.get("/services").data.decode("utf-8")
        self.assertIn("Equipment unavailable", svc_all)
        self.assertIn("Personnel availability unconfirmed", svc_all)
        self.assertIn("Contact hospital", svc_all)

        # Verify Public Equipment redacts internal secrets completely
        eq_pub_html = self.client.get("/public-equipment").data.decode("utf-8")
        self.assertIn("Approved hospital cardiac diagnostic monitoring unit.", eq_pub_html)
        self.assertNotIn(eq_avail_sn, eq_pub_html)
        self.assertNotIn(eq_avail_code, eq_pub_html)
        self.assertIn("does not represent a guarantee of patient treatment availability", eq_pub_html)

        # Verify Timings + Upcoming Holidays
        tim_html = self.client.get("/timings").data.decode("utf-8")
        self.assertIn("Emergency Trauma Desk", tim_html)
        self.assertIn("Open now (24/7)", tim_html)
        self.assertIn("Founder Maintenance Day", tim_html)

        # Verify Condition Search returns Doctor + Emergency Guidance
        srch = self.client.get("/search?q=heart")
        self.assertIn(b"Dr. Ananya Rao", srch.data)
        self.assertIn(b"Emergency Guidance", srch.data)

        # Verify Viewer Portal & Super Admin Dashboard still untouched & working
        self._login("demo_viewer")
        vd = self.client.get("/viewer/dashboard")
        self.assertEqual(vd.status_code, 200)
        self.assertIn(b"Viewer Dashboard (Read-Only)", vd.data)


if __name__ == "__main__":
    unittest.main()
