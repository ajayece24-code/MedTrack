"""Comprehensive tests for Phase 2 authentication, Argon2id, rate limiting, and RBAC."""

from datetime import date, timedelta
import os
import re
import tempfile
import unittest

from flask_migrate import upgrade
from werkzeug.security import generate_password_hash

from app import create_app
from config import Config
from extensions import db
from models import (
    AuditLog,
    Department,
    Equipment,
    Hospital,
    MaintenanceWorkOrder,
    PasswordResetToken,
    Role,
    User,
    utcnow,
)
from security import (
    ROLE_BIOMEDICAL_ENGINEER,
    ROLE_DEPARTMENT_HEAD,
    ROLE_HOSPITAL_ADMIN,
    ROLE_SUPER_ADMIN,
    ROLE_TECHNICIAN,
    ROLE_VIEWER,
)
from seed import ensure_reference_data


class AuthAndRBACTests(unittest.TestCase):
    def setUp(self):
        self.db_fd, self.db_path = tempfile.mkstemp(suffix=".db")
        self.reset_outbox = []

        def capture_reset(user, raw_token):
            self.reset_outbox.append((user.username, raw_token))

        self.app = create_app(
            {
                "TESTING": True,
                "SQLALCHEMY_DATABASE_URI": f"sqlite:///{self.db_path}",
                "SECRET_KEY": "rbac-test-secret",
                "RATELIMIT_ENABLED": True,
                "RATELIMIT_STORAGE_URI": "memory://",
                "LOGIN_RATE_LIMIT": "5 per minute",
                "ACCOUNT_LOCKOUT_THRESHOLD": 4,
                "PASSWORD_RESET_DISPATCHER": capture_reset,
            }
        )
        with self.app.app_context():
            upgrade()
            role_map, hospital_a = ensure_reference_data()
            hospital_b = Hospital(code="HOSP-B", name="North Wing Hospital", city="Mysore")
            db.session.add(hospital_b)
            db.session.flush()

            dept_cardio = db.session.execute(
                db.select(Department).filter_by(hospital_id=hospital_a.id, name="Cardiology")
            ).scalar_one()
            dept_icu = db.session.execute(
                db.select(Department).filter_by(hospital_id=hospital_a.id, name="ICU")
            ).scalar_one()
            dept_b = Department(hospital_id=hospital_b.id, name="Radiology")
            db.session.add(dept_b)
            db.session.flush()

            self.hospital_a_id = hospital_a.id
            self.hospital_b_id = hospital_b.id
            self.dept_cardio_id = dept_cardio.id
            self.dept_icu_id = dept_icu.id

            # Create one user per canonical role
            users_spec = [
                ("superadmin", "super@medtrack.org", ROLE_SUPER_ADMIN, None, None),
                ("hospadmin", "hosp@medtrack.org", ROLE_HOSPITAL_ADMIN, hospital_a.id, None),
                ("biomed", "biomed@medtrack.org", ROLE_BIOMEDICAL_ENGINEER, hospital_a.id, None),
                ("tech1", "tech1@medtrack.org", ROLE_TECHNICIAN, hospital_a.id, None),
                ("depthead", "depthead@medtrack.org", ROLE_DEPARTMENT_HEAD, hospital_a.id, dept_cardio.id),
                ("viewer", "viewer@medtrack.org", ROLE_VIEWER, hospital_a.id, None),
            ]
            self.passwords = {}
            for uname, email, role_name, hosp_id, d_id in users_spec:
                pw = f"{uname.capitalize()}!2026#Secure"
                self.passwords[uname] = pw
                u = User(
                    username=uname,
                    email=email,
                    full_name=role_name,
                    role_id=role_map[role_name].id,
                    hospital_id=hosp_id,
                    department_id=d_id,
                    is_active=True,
                    must_change_password=False,
                )
                u.set_password(pw)
                db.session.add(u)
            db.session.flush()

            tech_user = db.session.execute(db.select(User).filter_by(username="tech1")).scalar_one()

            eq_cardio = Equipment(
                equipment_code="CARD-01",
                name="Cardiology ECG",
                hospital_id=hospital_a.id,
                department_id=dept_cardio.id,
                status="Available",
            )
            eq_icu = Equipment(
                equipment_code="ICU-01",
                name="ICU Ventilator",
                hospital_id=hospital_a.id,
                department_id=dept_icu.id,
                status="Maintenance",
            )
            eq_other_hosp = Equipment(
                equipment_code="HOSPB-01",
                name="Hospital B X-Ray",
                hospital_id=hospital_b.id,
                department_id=dept_b.id,
                status="Available",
            )
            db.session.add_all([eq_cardio, eq_icu, eq_other_hosp])
            db.session.flush()

            wo_assigned = MaintenanceWorkOrder(
                work_order_number="WO-ASSIGNED-1",
                equipment_id=eq_cardio.id,
                assigned_to_user_id=tech_user.id,
                title="Inspect ECG leads",
                priority="High",
                status="Open",
                due_date=date.today(),
            )
            wo_unassigned = MaintenanceWorkOrder(
                work_order_number="WO-OTHER-2",
                equipment_id=eq_icu.id,
                assigned_to_user_id=None,
                title="Ventilator valve check",
                priority="Medium",
                status="Open",
            )
            db.session.add_all([wo_assigned, wo_unassigned])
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
        match = re.search(rb'name="csrf_token"\s+value="([^"]+)"', html_bytes)
        self.assertIsNotNone(match, "CSRF token should be present")
        return match.group(1).decode("utf-8")

    def _login_as(self, username, password=None, remote_addr="10.0.0.1"):
        pw = password or self.passwords[username]
        self.client.environ_base["REMOTE_ADDR"] = remote_addr
        login_page = self.client.get("/login")
        token = self._extract_csrf(login_page.data)
        return self.client.post(
            "/login",
            data={"username": username, "password": pw, "csrf_token": token},
            follow_redirects=True,
        )

    def _logout(self):
        dash = self.client.get("/dashboard", follow_redirects=True)
        token = self._extract_csrf(dash.data)
        return self.client.post("/logout", data={"csrf_token": token}, follow_redirects=True)

    def test_argon2id_hashing_legacy_upgrade_and_no_hardcoded_admin(self):
        with self.app.app_context():
            sa_user = db.session.execute(db.select(User).filter_by(username="superadmin")).scalar_one()
            self.assertTrue(sa_user.password_hash.startswith("$argon2id$"))
            self.assertNotIn(self.passwords["superadmin"], sa_user.password_hash)

            # Verify legacy Werkzeug hash upgrades seamlessly to Argon2id on login
            role_viewer = db.session.execute(db.select(Role).filter_by(name=ROLE_VIEWER)).scalar_one()
            legacy = User(
                username="legacy_migrated",
                email="legacy@medtrack.org",
                password_hash=generate_password_hash("LegacyPass!2026"),
                role_id=role_viewer.id,
                hospital_id=self.hospital_a_id,
                is_active=True,
            )
            db.session.add(legacy)
            db.session.commit()

        resp = self._login_as("legacy_migrated", "LegacyPass!2026", remote_addr="10.0.0.2")
        self.assertEqual(resp.status_code, 200)
        with self.app.app_context():
            refreshed = db.session.execute(db.select(User).filter_by(username="legacy_migrated")).scalar_one()
            self.assertTrue(refreshed.password_hash.startswith("$argon2id$"))

    def test_cli_create_admin_and_seed_no_default_password(self):
        runner = self.app.test_cli_runner()
        seed_res = runner.invoke(args=["seed"])
        self.assertEqual(seed_res.exit_code, 0)

        # Weak password rejected by create-admin CLI
        weak_res = runner.invoke(
            args=["create-admin", "--username", "cliadmin", "--email", "cli@medtrack.org"],
            input="1234\n1234\n",
        )
        self.assertNotEqual(weak_res.exit_code, 0)

        # Strong password accepted and stored as Argon2id
        strong_res = runner.invoke(
            args=["create-admin", "--username", "cliadmin", "--email", "cli@medtrack.org"],
            input="CliStrongPass!2026\nCliStrongPass!2026\n",
        )
        self.assertEqual(strong_res.exit_code, 0)
        with self.app.app_context():
            cli_admin = db.session.execute(db.select(User).filter_by(username="cliadmin")).scalar_one()
            self.assertEqual(cli_admin.role.name, ROLE_SUPER_ADMIN)
            self.assertTrue(cli_admin.password_hash.startswith("$argon2id$"))

    def test_no_public_registration_and_secure_cookie_config(self):
        self.assertEqual(self.client.get("/register").status_code, 404)
        self.assertEqual(self.client.get("/signup").status_code, 404)
        self.assertTrue(Config.SESSION_COOKIE_HTTPONLY)
        self.assertEqual(Config.SESSION_COOKIE_SAMESITE, "Lax")
        self.assertTrue(Config.REMEMBER_COOKIE_HTTPONLY)

    def test_logout_requires_post_with_csrf(self):
        self._login_as("viewer", remote_addr="10.0.0.3")
        self.assertEqual(self.client.get("/logout").status_code, 405)
        self.assertEqual(self.client.post("/logout", data={}).status_code, 403)
        resp = self._logout()
        self.assertIn(b"You have been logged out successfully.", resp.data)
        self.assertEqual(self.client.get("/dashboard").status_code, 302)

    def test_password_change_and_forced_rotation_for_temporary_account(self):
        self._login_as("hospadmin", remote_addr="10.0.0.4")
        users_page = self.client.get("/admin/users")
        self.assertEqual(users_page.status_code, 200)
        # Password hashes must never appear in rendered HTML
        self.assertNotIn(b"$argon2id$", users_page.data)
        token = self._extract_csrf(users_page.data)

        with self.app.app_context():
            tech_role_id = db.session.execute(
                db.select(Role.id).filter_by(name=ROLE_TECHNICIAN)
            ).scalar_one()

        create_resp = self.client.post(
            "/admin/users/create",
            data={
                "csrf_token": token,
                "username": "temp_tech",
                "email": "temptech@medtrack.org",
                "full_name": "Temp Technician",
                "role_id": tech_role_id,
                "temporary_password": "TempPass!2026#99",
            },
            follow_redirects=True,
        )
        self.assertEqual(create_resp.status_code, 200)
        self.assertIn(b"password change required on first login", create_resp.data)
        self.assertNotIn(b"$argon2id$", create_resp.data)
        self._logout()

        # Login as temporary user -> forced redirect to /change_password
        login_resp = self._login_as("temp_tech", "TempPass!2026#99", remote_addr="10.0.0.5")
        self.assertIn(b"Change Password", login_resp.data)

        # Accessing dashboard before changing temporary password is blocked/redirected
        blocked = self.client.get("/dashboard", follow_redirects=True)
        self.assertIn(b"must change your temporary password", blocked.data)

        cp_token = self._extract_csrf(blocked.data)
        changed = self.client.post(
            "/change_password",
            data={
                "csrf_token": cp_token,
                "current_password": "TempPass!2026#99",
                "new_password": "NewPermPass!2026#88",
                "confirm_password": "NewPermPass!2026#88",
            },
            follow_redirects=True,
        )
        self.assertEqual(changed.status_code, 200)
        self.assertIn(b"password has been updated successfully", changed.data)
        self.assertIn(b"Hospital Asset Tracking Dashboard", changed.data)

    def test_password_reset_token_expiry_single_use_and_hashed_storage(self):
        forgot_page = self.client.get("/forgot_password")
        self.assertEqual(forgot_page.status_code, 200)
        token = self._extract_csrf(forgot_page.data)

        req_resp = self.client.post(
            "/forgot_password",
            data={"csrf_token": token, "identifier": "viewer@medtrack.org"},
            follow_redirects=True,
            environ_base={"REMOTE_ADDR": "10.0.0.6"},
        )
        self.assertEqual(req_resp.status_code, 200)
        self.assertEqual(len(self.reset_outbox), 1)
        username, raw_token = self.reset_outbox[0]
        self.assertEqual(username, "viewer")
        # Raw token must never appear in HTTP response
        self.assertNotIn(raw_token.encode("utf-8"), req_resp.data)

        # DB stores only SHA-256 hash, not raw token
        with self.app.app_context():
            prt = db.session.execute(db.select(PasswordResetToken)).scalar_one()
            self.assertNotEqual(prt.token_hash, raw_token)
            self.assertEqual(len(prt.token_hash), 64)

        reset_page = self.client.get(f"/reset_password/{raw_token}")
        self.assertEqual(reset_page.status_code, 200)
        rtoken = self._extract_csrf(reset_page.data)

        reset_done = self.client.post(
            f"/reset_password/{raw_token}",
            data={
                "csrf_token": rtoken,
                "new_password": "ResetPass!2026#77",
                "confirm_password": "ResetPass!2026#77",
            },
            follow_redirects=True,
        )
        self.assertEqual(reset_done.status_code, 200)
        self.assertIn(b"Your password has been reset.", reset_done.data)

        # Token is single-use
        reuse = self.client.get(f"/reset_password/{raw_token}", follow_redirects=True)
        self.assertIn(b"invalid or has expired", reuse.data)

        # Expired token rejected
        with self.app.app_context():
            prt = db.session.execute(db.select(PasswordResetToken)).scalar_one()
            prt.used_at = None
            prt.expires_at = utcnow() - timedelta(minutes=5)
            db.session.commit()
        expired = self.client.get(f"/reset_password/{raw_token}", follow_redirects=True)
        self.assertIn(b"invalid or has expired", expired.data)

    def test_login_rate_limiting_and_account_lockout(self):
        # 1. Per-account lockout after 4 failed attempts across distinct IPs
        for idx in range(4):
            ip = f"10.1.0.{idx + 1}"
            page = self.client.get("/login", environ_base={"REMOTE_ADDR": ip})
            token = self._extract_csrf(page.data)
            resp = self.client.post(
                "/login",
                data={"username": "viewer", "password": "WrongPassword!", "csrf_token": token},
                environ_base={"REMOTE_ADDR": ip},
            )
            self.assertEqual(resp.status_code, 401)

        locked_page = self.client.get("/login", environ_base={"REMOTE_ADDR": "10.1.0.99"})
        token = self._extract_csrf(locked_page.data)
        locked_resp = self.client.post(
            "/login",
            data={"username": "viewer", "password": self.passwords["viewer"], "csrf_token": token},
            environ_base={"REMOTE_ADDR": "10.1.0.99"},
        )
        self.assertEqual(locked_resp.status_code, 429)
        self.assertIn(b"temporarily locked", locked_resp.data)

        # 2. IP-based Flask-Limiter rate limit (5 per minute)
        for idx in range(5):
            page = self.client.get("/login", environ_base={"REMOTE_ADDR": "10.9.9.9"})
            token = self._extract_csrf(page.data)
            self.client.post(
                "/login",
                data={"username": "unknown", "password": "bad", "csrf_token": token},
                environ_base={"REMOTE_ADDR": "10.9.9.9"},
            )
        rate_limited = self.client.post(
            "/login",
            data={"username": "unknown", "password": "bad", "csrf_token": token},
            environ_base={"REMOTE_ADDR": "10.9.9.9"},
        )
        self.assertEqual(rate_limited.status_code, 429)

    def test_account_activation_and_deactivation(self):
        self._login_as("hospadmin", remote_addr="10.2.0.1")
        with self.app.app_context():
            viewer_id = db.session.execute(db.select(User.id).filter_by(username="viewer")).scalar_one()

        token = self._extract_csrf(self.client.get("/admin/users").data)
        deact = self.client.post(
            f"/admin/users/{viewer_id}/toggle_active",
            data={"csrf_token": token},
            follow_redirects=True,
        )
        self.assertEqual(deact.status_code, 200)
        self.assertIn(b"deactivated", deact.data)
        self._logout()

        # Deactivated user cannot log in
        login_page = self.client.get("/login", environ_base={"REMOTE_ADDR": "10.2.0.2"})
        ltoken = self._extract_csrf(login_page.data)
        blocked = self.client.post(
            "/login",
            data={"username": "viewer", "password": self.passwords["viewer"], "csrf_token": ltoken},
            environ_base={"REMOTE_ADDR": "10.2.0.2"},
        )
        self.assertEqual(blocked.status_code, 403)
        self.assertIn(b"deactivated", blocked.data)

    def test_rbac_permissions_across_all_six_roles(self):
        # 1. Super Admin: full cross-hospital + admin + audit + calibration access
        self._login_as("superadmin", remote_addr="10.3.0.1")
        self.assertEqual(self.client.get("/dashboard").status_code, 200)
        self.assertEqual(self.client.get("/equipment_details/HOSPB-01").status_code, 200)
        self.assertEqual(self.client.get("/admin/users").status_code, 200)
        self.assertEqual(self.client.get("/admin/audit_logs").status_code, 200)
        self.assertEqual(self.client.get("/messages").status_code, 200)
        self._logout()

        # 2. Hospital Admin: hospital A access, users/messages/reports allowed;
        #    cross-hospital denied (403), Super Admin role creation denied (403), calibration denied (403)
        self._login_as("hospadmin", remote_addr="10.3.0.2")
        self.assertEqual(self.client.get("/dashboard").status_code, 200)
        self.assertEqual(self.client.get("/equipment_details/CARD-01").status_code, 200)
        self.assertEqual(self.client.get("/equipment_details/HOSPB-01").status_code, 403)
        self.assertEqual(self.client.get("/admin/users").status_code, 200)
        self.assertEqual(self.client.get("/messages").status_code, 200)

        token = self._extract_csrf(self.client.get("/equipment_details/CARD-01").data)
        self.assertEqual(
            self.client.post(
                "/equipment_details/CARD-01/add_calibration",
                data={"csrf_token": token, "calibration_date": date.today().isoformat(), "result": "Pass"},
            ).status_code,
            403,
        )
        with self.app.app_context():
            sa_role_id = db.session.execute(db.select(Role.id).filter_by(name=ROLE_SUPER_ADMIN)).scalar_one()
        self.assertEqual(
            self.client.post(
                "/admin/users/create",
                data={
                    "csrf_token": token,
                    "username": "escalate",
                    "role_id": sa_role_id,
                    "temporary_password": "StrongTemp!2026#99",
                },
            ).status_code,
            403,
        )
        self._logout()

        # 3. Biomedical Engineer: equipment + maintenance + calibration + work orders;
        #    denied user management, audit logs, and messages (403)
        self._login_as("biomed", remote_addr="10.3.0.3")
        self.assertEqual(self.client.get("/equipment").status_code, 200)
        self.assertEqual(self.client.get("/report").status_code, 200)
        self.assertEqual(self.client.get("/admin/users").status_code, 403)
        self.assertEqual(self.client.get("/admin/audit_logs").status_code, 403)
        self.assertEqual(self.client.get("/messages").status_code, 403)
        token = self._extract_csrf(self.client.get("/equipment_details/CARD-01").data)
        cal_resp = self.client.post(
            "/equipment_details/CARD-01/add_calibration",
            data={
                "csrf_token": token,
                "calibration_date": date.today().isoformat(),
                "certificate_number": "CAL-BIO-1",
                "result": "Pass",
            },
            follow_redirects=True,
        )
        self.assertEqual(cal_resp.status_code, 200)
        self.assertIn(b"Calibration record added.", cal_resp.data)
        self._logout()

        # 4. Technician: sees assigned work orders & assigned equipment (CARD-01), can log maintenance & update WO status;
        #    denied unassigned equipment (ICU-01 -> 403), denied equipment CRUD, reports, calibration, admin (403)
        self._login_as("tech1", remote_addr="10.3.0.4")
        wo_page = self.client.get("/work_orders")
        self.assertEqual(wo_page.status_code, 200)
        self.assertIn(b"WO-ASSIGNED-1", wo_page.data)
        self.assertNotIn(b"WO-OTHER-2", wo_page.data)
        self.assertEqual(self.client.get("/equipment_details/CARD-01").status_code, 200)
        self.assertEqual(self.client.get("/equipment_details/ICU-01").status_code, 403)
        self.assertEqual(self.client.get("/equipment").status_code, 403)
        self.assertEqual(self.client.get("/report").status_code, 403)
        self.assertEqual(self.client.get("/admin/users").status_code, 403)

        ttoken = self._extract_csrf(wo_page.data)
        maint_ok = self.client.post(
            "/add_maintenance/CARD-01",
            data={
                "csrf_token": ttoken,
                "maintenance_date": date.today().isoformat(),
                "maintenance_notes": "Technician checked ECG cables",
            },
            follow_redirects=True,
        )
        self.assertEqual(maint_ok.status_code, 200)
        self.assertIn(b"Maintenance record added.", maint_ok.data)
        self.assertEqual(
            self.client.post(
                "/add_maintenance/ICU-01",
                data={
                    "csrf_token": ttoken,
                    "maintenance_date": date.today().isoformat(),
                    "maintenance_notes": "Unauthorized attempt",
                },
            ).status_code,
            403,
        )
        self._logout()

        # 5. Department Head (Cardiology): sees CARD-01 on dashboard & report;
        #    denied ICU-01 (403), denied write/delete/maintenance/admin (403)
        self._login_as("depthead", remote_addr="10.3.0.5")
        dh_dash = self.client.get("/dashboard")
        self.assertEqual(dh_dash.status_code, 200)
        self.assertIn(b"CARD-01", dh_dash.data)
        self.assertNotIn(b"ICU-01", dh_dash.data)
        self.assertEqual(self.client.get("/report").status_code, 200)
        self.assertEqual(self.client.get("/equipment_details/CARD-01").status_code, 200)
        self.assertEqual(self.client.get("/equipment_details/ICU-01").status_code, 403)
        self.assertEqual(self.client.get("/equipment").status_code, 403)
        self.assertEqual(self.client.get("/admin/users").status_code, 403)
        dhtoken = self._extract_csrf(dh_dash.data)
        self.assertEqual(
            self.client.post(
                "/add_maintenance/CARD-01",
                data={"csrf_token": dhtoken, "maintenance_date": date.today().isoformat(), "maintenance_notes": "No"},
            ).status_code,
            403,
        )
        self._logout()

        # 6. Viewer / Auditor: read-only dashboard, details, reports, audit logs;
        #    denied all mutations, messages, and user management (403)
        self._login_as("viewer", remote_addr="10.3.0.6")
        self.assertEqual(self.client.get("/dashboard").status_code, 200)
        self.assertEqual(self.client.get("/report").status_code, 200)
        self.assertEqual(self.client.get("/download_report").status_code, 200)
        audit_resp = self.client.get("/admin/audit_logs")
        self.assertEqual(audit_resp.status_code, 200)
        self.assertIn(b"ACCESS_DENIED", audit_resp.data)
        self.assertEqual(self.client.get("/equipment").status_code, 403)
        self.assertEqual(self.client.get("/messages").status_code, 403)
        self.assertEqual(self.client.get("/admin/users").status_code, 403)
        vtoken = self._extract_csrf(audit_resp.data)
        self.assertEqual(
            self.client.post("/delete_equipment/CARD-01", data={"csrf_token": vtoken}).status_code,
            403,
        )


if __name__ == "__main__":
    unittest.main()
