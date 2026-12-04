"""Phase 13 integration & security tests for the redesigned MedTrack homepage, contact flow, and auth integration."""

import os
import tempfile
import unittest

from flask_migrate import upgrade

from app import create_app
from extensions import db
from models import ContactMessage
from seed import ensure_reference_data
from seed_demo import seed_demo_data


class HomepageRedesignTests(unittest.TestCase):
    def setUp(self):
        self.db_fd, self.db_path = tempfile.mkstemp(suffix=".db")
        self.demo_pw = "Phase13!HomeTest#99"
        self.app = create_app(
            {
                "TESTING": True,
                "SQLALCHEMY_DATABASE_URI": f"sqlite:///{self.db_path}",
                "SECRET_KEY": "phase13-homepage-test-secret-32chars!!",
                "WTF_CSRF_ENABLED": True,
                "RATELIMIT_ENABLED": False,
                "SESSION_COOKIE_SECURE": False,
                "LOGIN_RATE_LIMIT": "50 per minute",
                "CONTACT_RATE_LIMIT": "20 per minute",
            }
        )
        with self.app.app_context():
            upgrade()
            ensure_reference_data()
            seed_demo_data(self.demo_pw)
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
        self.assertNotEqual(idx, -1, "CSRF token input missing in HTML")
        start = idx + len(marker)
        return text[start : text.find('"', start)]

    def _login(self, username, next_param=None):
        url = f"/login?next={next_param}" if next_param else "/login"
        page = self.client.get(url)
        token = self._extract_csrf(page.data)
        return self.client.post(
            "/login",
            data={
                "csrf_token": token,
                "username": username,
                "password": self.demo_pw,
                **({"next": next_param} if next_param else {}),
            },
            follow_redirects=False,
        )

    def test_public_homepage_assets_sections_privacy_and_zero_data_leak(self):
        resp = self.client.get("/")
        self.assertEqual(resp.status_code, 200)
        html = resp.data.decode("utf-8")

        # Navigation, Hero & Sections
        for expected in [
            "Smart Hospital Asset Management",
            "Track, monitor and manage hospital equipment, maintenance, calibration and inventory through one centralized platform.",
            "Access Dashboard",
            "Explore Features",
            "How It Works",
            "About Us",
            "Contact and Support",
            "Equipment Tracking",
            "Maintenance Management",
            "Calibration Management",
            "Inventory &amp; Spare Parts",
            "QR Asset Identification",
            "Reports &amp; Analytics",
            "Department Management",
            "Audit &amp; Security",
            "Register Hospital Equipment",
            "Generate Reports &amp; Audit Records",
            "Key Operational Benefits",
            "electronic patient health record",
            "medtrack-logo.svg",
            "hero-medical-equipment.jpg",
            "about-hospital-assets.jpg",
        ]:
            self.assertIn(expected, html)

        # Static assets load properly with 200
        for asset in [
            "/static/images/medtrack-logo.svg",
            "/static/images/hero-medical-equipment.jpg",
            "/static/images/about-hospital-assets.jpg",
            "/static/css/style.css",
            "/static/js/script.js",
        ]:
            a_resp = self.client.get(asset)
            self.assertEqual(a_resp.status_code, 200, f"Static asset {asset} failed")
            a_resp.close()

        # Public footer links resolve to real pages (no broken # links)
        self.assertEqual(self.client.get("/privacy").status_code, 200)
        self.assertEqual(self.client.get("/terms").status_code, 200)

        # Zero protected hospital, asset, user, or hash data exposed publicly
        for sensitive_leak in [
            "DEMO-EQ-001",
            "MedTrack Multi-Speciality Hospital",
            "demo_superadmin",
            "demo_viewer",
            "$argon2",
            "MVJ Medical College",
        ]:
            self.assertNotIn(sensitive_leak, html)

    def test_open_redirect_blocked_and_safe_next_honored(self):
        for evil in [
            "https://evil.com/phish",
            "//evil.com/steal",
            "/\\evil.com",
            "javascript:alert(1)",
        ]:
            login_resp = self._login("demo_viewer", next_param=evil)
            self.assertEqual(login_resp.status_code, 302)
            self.assertTrue(login_resp.headers["Location"].endswith("/dashboard"))
            self.client.post("/logout", data={"csrf_token": self._extract_csrf(self.client.get("/").data)})

        safe_resp = self._login("demo_viewer", next_param="/calibrations")
        self.assertEqual(safe_resp.status_code, 302)
        self.assertTrue(safe_resp.headers["Location"].endswith("/calibrations"))

    def test_role_based_homepage_links_and_logout_return_to_public_page(self):
        # Viewer sees Access Dashboard (not Login button), accesses Viewer modules, and sees Role-Restricted on Dept Management
        self._login("demo_viewer")
        v_home = self.client.get("/")
        self.assertEqual(v_home.status_code, 200)
        v_html = v_home.data.decode("utf-8")
        self.assertIn("Access Dashboard", v_html)
        self.assertIn('href="/viewer/maintenance"', v_html)
        self.assertIn('href="/calibrations"', v_html)
        self.assertIn('href="/reports"', v_html)
        self.assertIn("Role-Restricted", v_html)
        self.assertNotIn('href="/hospital/departments" class="btn btn-primary', v_html)
        self.assertEqual(self.client.get("/hospital/departments").status_code, 403)

        # Logout returns cleanly to public homepage with confirmation flash
        logout_resp = self.client.post(
            "/logout",
            data={"csrf_token": self._extract_csrf(v_home.data)},
            follow_redirects=True,
        )
        self.assertEqual(logout_resp.status_code, 200)
        self.assertIn(b"You have been logged out successfully.", logout_resp.data)
        self.assertIn(b"Smart Hospital Asset Management", logout_resp.data)

        # Hospital Admin can access all 8 modules cleanly
        self._login("demo_hospadmin")
        a_home = self.client.get("/")
        a_html = a_home.data.decode("utf-8")
        self.assertIn('href="/hospital/departments"', a_html)
        self.assertIn('href="/admin/audit_logs"', a_html)
        self.assertEqual(self.client.get("/hospital/departments").status_code, 200)

    def test_contact_form_validation_persistence_csrf_and_rate_limit(self):
        home_page = self.client.get("/")
        token = self._extract_csrf(home_page.data)

        # Missing CSRF rejected
        self.assertEqual(
            self.client.post(
                "/contact",
                data={"name": "Test User", "email": "u@hospital.org", "subject": "Help", "message": "Hello world"},
            ).status_code,
            403,
        )

        # Invalid email / short message returns 400 and preserves fields without storing row or faking success
        bad_resp = self.client.post(
            "/contact",
            data={
                "csrf_token": token,
                "source": "home",
                "name": "Biomed Lead",
                "email": "not-an-email",
                "subject": "Support",
                "message": "Calibration check request",
            },
        )
        self.assertEqual(bad_resp.status_code, 400)
        self.assertIn(b"Please enter a valid email address.", bad_resp.data)
        self.assertNotIn(b"Thank you!", bad_resp.data)
        self.assertIn(b"Biomed Lead", bad_resp.data)

        with self.app.app_context():
            self.assertEqual(db.session.execute(db.select(db.func.count(ContactMessage.id))).scalar_one(), 0)

        # Valid submission succeeds and persists
        good_resp = self.client.post(
            "/contact",
            data={
                "csrf_token": token,
                "source": "home",
                "name": "Biomed Lead",
                "email": "biomed@hospital.org",
                "subject": "Calibration Request",
                "message": "Need verification on calibration certificate upload flow.",
            },
            follow_redirects=True,
        )
        self.assertEqual(good_resp.status_code, 200)
        self.assertIn(b"Thank you! Your message has been submitted.", good_resp.data)
        with self.app.app_context():
            saved = db.session.execute(db.select(ContactMessage)).scalar_one()
            self.assertEqual(saved.email, "biomed@hospital.org")

        # Contact page itself loads without leaking MVJ / placeholder phones
        c_page = self.client.get("/contact")
        self.assertEqual(c_page.status_code, 200)
        self.assertNotIn(b"MVJ Medical College", c_page.data)
        self.assertNotIn(b"XXXXX", c_page.data)

        # Rate limiting test on an isolated rate-limited app instance
        rl_fd, rl_path = tempfile.mkstemp(suffix=".db")
        try:
            rl_app = create_app(
                {
                    "TESTING": True,
                    "SQLALCHEMY_DATABASE_URI": f"sqlite:///{rl_path}",
                    "SECRET_KEY": "phase13-rl-test-secret-32chars!!!!!!",
                    "RATELIMIT_ENABLED": True,
                    "CONTACT_RATE_LIMIT": "2 per minute",
                }
            )
            with rl_app.app_context():
                upgrade()
                ensure_reference_data()
            rl_client = rl_app.test_client()
            rl_tok = self._extract_csrf(rl_client.get("/contact").data)
            payload = {
                "csrf_token": rl_tok,
                "source": "contact",
                "name": "Rate Tester",
                "email": "rate@hospital.org",
                "subject": "Equipment Issue",
                "message": "Testing rate limit protection.",
            }
            self.assertEqual(rl_client.post("/contact", data=payload).status_code, 302)
            self.assertEqual(rl_client.post("/contact", data=payload).status_code, 302)
            self.assertEqual(rl_client.post("/contact", data=payload).status_code, 429)
            with rl_app.app_context():
                db.session.remove()
                db.engine.dispose()
        finally:
            os.close(rl_fd)
            if os.path.exists(rl_path):
                os.remove(rl_path)


if __name__ == "__main__":
    unittest.main()
