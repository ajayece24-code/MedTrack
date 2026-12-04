"""Automated test suite for MedTrack web routes, ORM transactions, and pagination."""

from datetime import date, timedelta
import os
import re
import tempfile
import unittest

from flask_migrate import upgrade
from app import create_app
from config import build_engine_options, normalize_database_url
from constants import DEPARTMENTS
from extensions import db
from models import AuditLog, Department, Equipment, Hospital, MaintenanceRecord, User
from seed import ensure_reference_data


class MedTrackTestCase(unittest.TestCase):
    def setUp(self):
        self.db_fd, self.db_path = tempfile.mkstemp(suffix=".db")
        self.db_uri = f"sqlite:///{self.db_path}"
        self.app = create_app(
            {
                "TESTING": True,
                "SQLALCHEMY_DATABASE_URI": self.db_uri,
                "SECRET_KEY": "test-secret-key",
                "ITEMS_PER_PAGE": 5,
                "RATELIMIT_ENABLED": False,
            }
        )
        with self.app.app_context():
            upgrade()
            role_map, hospital = ensure_reference_data()
            admin = User(
                username="admin",
                full_name="Test Super Admin",
                role_id=role_map["Super Admin"].id,
                hospital_id=hospital.id,
                is_active=True,
                must_change_password=False,
            )
            admin.set_password("StrongTestPass!99")
            db.session.add(admin)
            db.session.commit()

        self.client = self.app.test_client()

    def tearDown(self):
        with self.app.app_context():
            db.session.remove()
            db.engine.dispose()
        os.close(self.db_fd)
        if os.path.exists(self.db_path):
            os.unlink(self.db_path)

    def _extract_csrf(self, html_bytes):
        match = re.search(
            rb'name="csrf_token"\s+value="([^"]+)"',
            html_bytes,
        )
        self.assertIsNotNone(match, "CSRF token should be present in form")
        return match.group(1).decode("utf-8")

    def _login(self, username="admin", password="StrongTestPass!99"):
        resp = self.client.get("/login")
        token = self._extract_csrf(resp.data)
        return self.client.post(
            "/login",
            data={"username": username, "password": password, "csrf_token": token},
            follow_redirects=True,
        )

    def _create_equipment(
        self,
        equipment_id="EQ-101",
        name="Patient Monitor",
        department="Cardiology",
        status="Available",
        maintenance_date="",
        maintenance_notes="",
    ):
        add_page = self.client.get("/equipment")
        token = self._extract_csrf(add_page.data)
        return self.client.post(
            "/equipment",
            data={
                "csrf_token": token,
                "equipment_id": equipment_id,
                "equipment_name": name,
                "department": department,
                "status": status,
                "maintenance_date": maintenance_date,
                "maintenance_notes": maintenance_notes,
            },
            follow_redirects=True,
        )

    def test_postgres_config_helpers_and_missing_database_url(self):
        self.assertEqual(
            normalize_database_url("postgres://user:pass@localhost:5432/medtrack"),
            "postgresql://user:pass@localhost:5432/medtrack",
        )
        pg_opts = build_engine_options("postgresql+psycopg2://user:pass@localhost:5432/medtrack")
        self.assertTrue(pg_opts["pool_pre_ping"])
        self.assertIn("pool_size", pg_opts)
        self.assertIn("max_overflow", pg_opts)

        with self.assertRaises(RuntimeError):
            create_app({"SQLALCHEMY_DATABASE_URI": None})

    def test_landing_page_loads_with_csrf(self):
        resp = self.client.get("/")
        self.assertEqual(resp.status_code, 200)
        self.assertIn(b"Smart Hospital Asset Management", resp.data)
        self.assertIn(b"Access Dashboard", resp.data)
        self.assertIn(b"Explore Features", resp.data)
        self._extract_csrf(resp.data)

    def test_auth_required_login_error_and_logout_flash(self):
        unauth = self.client.get("/dashboard", follow_redirects=True)
        self.assertEqual(unauth.status_code, 200)
        self.assertIn(b"Please log in to continue.", unauth.data)

        login_page = self.client.get("/login")
        token = self._extract_csrf(login_page.data)
        bad_login = self.client.post(
            "/login",
            data={"username": "admin", "password": "wrong", "csrf_token": token},
        )
        self.assertEqual(bad_login.status_code, 401)
        self.assertIn(b"Invalid username or password.", bad_login.data)

        good_login = self._login()
        self.assertEqual(good_login.status_code, 200)
        self.assertIn(b"Welcome back, admin!", good_login.data)

        logout_token = self._extract_csrf(good_login.data)
        logout_resp = self.client.post(
            "/logout",
            data={"csrf_token": logout_token},
            follow_redirects=True,
        )
        self.assertEqual(logout_resp.status_code, 200)
        self.assertIn(b"You have been logged out successfully.", logout_resp.data)

        after_logout = self.client.get("/dashboard")
        self.assertEqual(after_logout.status_code, 302)

    def test_csrf_enforced_on_all_post_routes(self):
        self.assertEqual(
            self.client.post(
                "/contact",
                data={"name": "A", "email": "a@b.com", "subject": "S", "message": "M"},
            ).status_code,
            403,
        )
        self.assertEqual(
            self.client.post("/login", data={"username": "admin", "password": "x"}).status_code,
            403,
        )

        self._login()
        self._create_equipment("EQ-CSRF", "Pump", "ICU", "Available")

        for route, payload in [
            ("/equipment", {"equipment_id": "EQ-2", "equipment_name": "X"}),
            ("/edit_equipment/EQ-CSRF", {"equipment_name": "Y"}),
            ("/add_maintenance/EQ-CSRF", {"maintenance_date": "2026-11-26", "maintenance_notes": "Check"}),
            ("/delete_equipment/EQ-CSRF", {}),
        ]:
            resp = self.client.post(route, data=payload)
            self.assertEqual(resp.status_code, 403, f"Expected 403 CSRF failure on {route}")

        resp = self.client.post(
            "/delete_equipment/EQ-CSRF",
            data={"csrf_token": "invalid-token"},
        )
        self.assertEqual(resp.status_code, 403)

    def test_equipment_creation_validation_edit_and_department_filters(self):
        self._login()

        add_page = self.client.get("/equipment")
        token = self._extract_csrf(add_page.data)
        bad_id = self.client.post(
            "/equipment",
            data={
                "csrf_token": token,
                "equipment_id": "<script>",
                "equipment_name": "Monitor",
                "department": "Cardiology",
                "status": "Available",
            },
        )
        self.assertEqual(bad_id.status_code, 400)
        self.assertIn(b"Equipment ID may only contain", bad_id.data)

        bad_date = self.client.post(
            "/equipment",
            data={
                "csrf_token": token,
                "equipment_id": "EQ-10",
                "equipment_name": "Monitor",
                "department": "Cardiology",
                "status": "Available",
                "maintenance_date": "26-11-2026",
            },
        )
        self.assertEqual(bad_date.status_code, 400)
        self.assertIn(b"Maintenance date must be in YYYY-MM-DD format.", bad_date.data)

        create_resp = self._create_equipment(
            equipment_id="EQ-10",
            name="Defibrillator",
            department="Neurology",
            status="Available",
            maintenance_date=(date.today() + timedelta(days=3)).isoformat(),
            maintenance_notes="Battery check",
        )
        self.assertEqual(create_resp.status_code, 200)
        self.assertIn(b"Equipment &#39;Defibrillator&#39; added successfully.", create_resp.data)

        dup_resp = self.client.post(
            "/equipment",
            data={
                "csrf_token": token,
                "equipment_id": "EQ-10",
                "equipment_name": "Duplicate",
                "department": "Cardiology",
                "status": "Available",
            },
        )
        self.assertEqual(dup_resp.status_code, 409)
        self.assertIn(b"already exists", dup_resp.data)

        edit_page = self.client.get("/edit_equipment/EQ-10")
        self.assertEqual(edit_page.status_code, 200)
        self.assertIn(b"Defibrillator", edit_page.data)
        edit_token = self._extract_csrf(edit_page.data)

        bad_edit = self.client.post(
            "/edit_equipment/EQ-10",
            data={
                "csrf_token": edit_token,
                "equipment_name": "",
                "department": "Neurology",
                "status": "Available",
            },
        )
        self.assertEqual(bad_edit.status_code, 400)
        self.assertIn(b"Equipment name is required.", bad_edit.data)

        good_edit = self.client.post(
            "/edit_equipment/EQ-10",
            data={
                "csrf_token": edit_token,
                "equipment_name": "Defibrillator Pro",
                "department": "Physiotherapy",
                "status": "Under Maintenance",
                "maintenance_date": date.today().isoformat(),
                "maintenance_notes": "Calibration in progress",
            },
            follow_redirects=True,
        )
        self.assertEqual(good_edit.status_code, 200)
        self.assertIn(b"Equipment &#39;Defibrillator Pro&#39; updated successfully.", good_edit.data)
        self.assertIn(b"Defibrillator Pro", good_edit.data)

        dash_html = good_edit.data.decode("utf-8")
        add_html = self.client.get("/equipment").data.decode("utf-8")
        edit_html = self.client.get("/edit_equipment/EQ-10").data.decode("utf-8")
        for dept in DEPARTMENTS:
            option_tag = f'<option value="{dept}"'
            self.assertIn(option_tag, dash_html)
            self.assertIn(option_tag, add_html)
            self.assertIn(option_tag, edit_html)

        with self.app.app_context():
            hospital = db.session.execute(db.select(Hospital)).scalar_one()
            legacy_dept = Department(hospital_id=hospital.id, name="Nuclear Medicine")
            db.session.add(legacy_dept)
            db.session.flush()
            db.session.add(
                Equipment(
                    equipment_code="EQ-LEGACY",
                    name="Legacy Unit",
                    hospital_id=hospital.id,
                    department_id=legacy_dept.id,
                    status="Available",
                )
            )
            db.session.commit()

        legacy_dash = self.client.get("/dashboard").data.decode("utf-8")
        self.assertIn('<option value="Nuclear Medicine">Nuclear Medicine</option>', legacy_dash)
        legacy_edit = self.client.get("/edit_equipment/EQ-LEGACY").data.decode("utf-8")
        self.assertIn('<option value="Nuclear Medicine" selected>Nuclear Medicine</option>', legacy_edit)

    def test_pagination_across_dashboard_details_report_and_messages(self):
        self._login()

        # Create 7 equipment items (per_page=5 -> 2 pages)
        for i in range(1, 8):
            self._create_equipment(
                equipment_id=f"EQ-P{i:02d}",
                name=f"Device {i:02d}",
                department="Cardiology" if i % 2 else "ICU",
                status="Available",
            )

        page1 = self.client.get("/dashboard?page=1")
        self.assertEqual(page1.status_code, 200)
        self.assertIn(b"Page 1 of 2 (7 total record(s))", page1.data)
        self.assertIn(b"Device 01", page1.data)
        self.assertNotIn(b"Device 06", page1.data)

        page2 = self.client.get("/dashboard?page=2")
        self.assertEqual(page2.status_code, 200)
        self.assertIn(b"Page 2 of 2 (7 total record(s))", page2.data)
        self.assertIn(b"Device 06", page2.data)
        self.assertNotIn(b"Device 01", page2.data)

        # Server-side department & search filter across pages
        filtered = self.client.get("/dashboard?department=ICU&q=Device+06")
        self.assertEqual(filtered.status_code, 200)
        self.assertIn(b"Device 06", filtered.data)
        self.assertNotIn(b"Device 01", filtered.data)

        # Add 6 maintenance records on EQ-P01 (per_page=5 -> 2 pages)
        details = self.client.get("/equipment_details/EQ-P01")
        token = self._extract_csrf(details.data)
        for idx in range(1, 7):
            self.client.post(
                "/add_maintenance/EQ-P01",
                data={
                    "csrf_token": token,
                    "maintenance_date": (date.today() - timedelta(days=idx)).isoformat(),
                    "maintenance_notes": f"Routine inspection #{idx}",
                },
            )
        hist_p2 = self.client.get("/equipment_details/EQ-P01?page=2")
        self.assertEqual(hist_p2.status_code, 200)
        self.assertIn(b"Page 2 of 2 (6 total record(s))", hist_p2.data)

        # Report pagination
        report_p2 = self.client.get("/report?eq_page=2&hist_page=2")
        self.assertEqual(report_p2.status_code, 200)
        self.assertIn(b"Device 06", report_p2.data)
        self.assertIn(b"Page 2 of 2 (6 total record(s))", report_p2.data)

    def test_maintenance_validation_duplicate_prevention_and_history_isolation(self):
        self._login()
        self._create_equipment("EQ-A", "Ventilator A", "ICU", "Available")
        self._create_equipment("EQ-B", "Scanner B", "Radiology", "Available")

        details_a = self.client.get("/equipment_details/EQ-A")
        self.assertEqual(details_a.status_code, 200)
        self.assertIn(b'action="/add_maintenance/EQ-A"', details_a.data)
        self.assertIn(b"No maintenance history available for this equipment yet.", details_a.data)
        token = self._extract_csrf(details_a.data)

        bad_date = self.client.post(
            "/add_maintenance/EQ-A",
            data={"csrf_token": token, "maintenance_date": "bad-date", "maintenance_notes": "Check"},
            follow_redirects=True,
        )
        self.assertIn(b"Maintenance date must be in YYYY-MM-DD format.", bad_date.data)

        empty_notes = self.client.post(
            "/add_maintenance/EQ-A",
            data={"csrf_token": token, "maintenance_date": date.today().isoformat(), "maintenance_notes": "   "},
            follow_redirects=True,
        )
        self.assertIn(b"Maintenance notes are required.", empty_notes.data)

        today_str = date.today().isoformat()
        ok_resp = self.client.post(
            "/add_maintenance/EQ-A",
            data={
                "csrf_token": token,
                "maintenance_date": today_str,
                "maintenance_notes": "Replaced valve & tested pressure",
            },
            follow_redirects=True,
        )
        self.assertEqual(ok_resp.status_code, 200)
        self.assertIn(b"Maintenance record added.", ok_resp.data)
        self.assertIn(b"Replaced valve &amp; tested pressure", ok_resp.data)

        dup_resp = self.client.post(
            "/add_maintenance/EQ-A",
            data={
                "csrf_token": token,
                "maintenance_date": today_str,
                "maintenance_notes": "Replaced valve & tested pressure",
            },
            follow_redirects=True,
        )
        self.assertEqual(dup_resp.status_code, 200)
        self.assertIn(b"already exists for this equipment.", dup_resp.data)

        details_b = self.client.get("/equipment_details/EQ-B")
        self.assertEqual(details_b.status_code, 200)
        self.assertNotIn(b"Replaced valve &amp; tested pressure", details_b.data)
        self.assertIn(b"No maintenance history available for this equipment yet.", details_b.data)

    def test_alerts_reports_xss_and_post_only_delete_with_audit_log(self):
        self._login()

        overdue_date = (date.today() - timedelta(days=2)).isoformat()
        today_date = date.today().isoformat()
        soon_date = (date.today() + timedelta(days=7)).isoformat()
        far_date = (date.today() + timedelta(days=15)).isoformat()

        xss_name = '<script>alert("xss")</script>'
        self._create_equipment("EQ-1", xss_name, "ICU", "Available", overdue_date, '<img src=x onerror=alert(1)>')
        self._create_equipment("EQ-2", "ECG", "Cardiology", "Under Maintenance", today_date, "Due today")
        self._create_equipment("EQ-3", "X-Ray", "Radiology", "Missing", soon_date, "Due in 7 days")
        self._create_equipment("EQ-4", "Bed", "General Medicine", "Available", far_date, "Future check")

        dash = self.client.get("/dashboard")
        self.assertEqual(dash.status_code, 200)
        self.assertNotIn(b'<script>alert("xss")</script>', dash.data)
        self.assertNotIn(b"<img src=x onerror=alert(1)>", dash.data)
        self.assertIn(b"&lt;script&gt;alert(&#34;xss&#34;)&lt;/script&gt;", dash.data)
        self.assertIn(b"3 Alert(s)", dash.data)
        self.assertIn(b"data-confirm=", dash.data)

        details = self.client.get("/equipment_details/EQ-1")
        token = self._extract_csrf(details.data)
        self.client.post(
            "/add_maintenance/EQ-1",
            data={
                "csrf_token": token,
                "maintenance_date": today_date,
                "maintenance_notes": "Sensor & <probe> replaced",
            },
            follow_redirects=True,
        )

        report_resp = self.client.get("/report")
        self.assertEqual(report_resp.status_code, 200)
        self.assertNotIn(b'<script>alert("xss")</script>', report_resp.data)
        self.assertIn(b"&lt;script&gt;alert(&#34;xss&#34;)&lt;/script&gt;", report_resp.data)
        self.assertIn(b"Sensor &amp; &lt;probe&gt; replaced", report_resp.data)
        self.assertNotIn(b"Future check", report_resp.data.split(b"Maintenance Alerts")[2].split(b"Maintenance History")[0])

        pdf_resp = self.client.get("/download_report")
        self.assertEqual(pdf_resp.status_code, 200)
        self.assertEqual(pdf_resp.mimetype, "application/pdf")
        self.assertTrue(pdf_resp.data.startswith(b"%PDF"))

        self.assertEqual(self.client.get("/delete_equipment/EQ-1").status_code, 405)

        dash_token = self._extract_csrf(self.client.get("/dashboard").data)
        post_delete = self.client.post(
            "/delete_equipment/EQ-1",
            data={"csrf_token": dash_token},
            follow_redirects=True,
        )
        self.assertEqual(post_delete.status_code, 200)
        self.assertIn(b"1 associated maintenance history record(s) deleted", post_delete.data)

        for missing_url in ["/equipment_details/EQ-1", "/edit_equipment/EQ-1"]:
            missing_resp = self.client.get(missing_url)
            self.assertEqual(missing_resp.status_code, 404)
            self.assertIn(b"was not found.", missing_resp.data)

        for missing_post in ["/add_maintenance/EQ-1", "/delete_equipment/EQ-1"]:
            missing_post_resp = self.client.post(missing_post, data={"csrf_token": dash_token})
            self.assertEqual(missing_post_resp.status_code, 404)
            self.assertIn(b"was not found.", missing_post_resp.data)

        with self.app.app_context():
            remaining = db.session.execute(
                db.select(db.func.count(MaintenanceRecord.id))
            ).scalar_one()
            self.assertEqual(remaining, 0)
            delete_audit = db.session.execute(
                db.select(AuditLog).filter_by(action="DELETE", entity_type="Equipment", entity_id="EQ-1")
            ).scalar_one_or_none()
            self.assertIsNotNone(delete_audit)

    def test_contact_form_persists_message_and_paginates(self):
        page = self.client.get("/contact")
        token = self._extract_csrf(page.data)
        for idx in range(1, 7):
            resp = self.client.post(
                "/contact",
                data={
                    "csrf_token": token,
                    "source": "contact",
                    "name": f"Dr. Priya {idx}",
                    "email": f"priya{idx}@hospital.org",
                    "subject": "Equipment Issue",
                    "message": f"Ventilator check {idx}.",
                },
                follow_redirects=True,
            )
            self.assertEqual(resp.status_code, 200)
            self.assertIn(b"Thank you! Your message has been submitted.", resp.data)

        self._login()
        msgs_p1 = self.client.get("/messages?page=1")
        self.assertEqual(msgs_p1.status_code, 200)
        self.assertIn(b"Dr. Priya 6", msgs_p1.data)
        self.assertIn(b"Page 1 of 2 (6 total record(s))", msgs_p1.data)

        msgs_p2 = self.client.get("/messages?page=2")
        self.assertEqual(msgs_p2.status_code, 200)
        self.assertIn(b"Dr. Priya 1", msgs_p2.data)


if __name__ == "__main__":
    unittest.main()
