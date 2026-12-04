"""Phase 15B.1 TOTP Multi-Factor Authentication, Replay Prevention, Recovery & Security Tests."""

import logging
import os
import re
import tempfile
import time
import unittest

from cryptography.fernet import Fernet
from flask_migrate import downgrade, upgrade
import pyotp

from app import create_app
from extensions import db
from models import AuditLog, Department, Hospital, Role, User, UserRecoveryCode
from security import (
    ROLE_BIOMEDICAL_ENGINEER,
    ROLE_HOSPITAL_ADMIN,
    ROLE_SUPER_ADMIN,
    ROLE_TECHNICIAN,
)
from seed import ensure_reference_data
from services.mfa import verify_totp_with_replay_protection


class MedTrackMFATests(unittest.TestCase):
    def setUp(self):
        self.db_fd, self.db_path = tempfile.mkstemp(suffix=".db")
        self.pw = "StrongMfaPass!2026#"
        self.mfa_key = Fernet.generate_key().decode("ascii")
        self.app = self._make_app(ratelimit_enabled=False, enforce_admin_mfa=False)
        with self.app.app_context():
            upgrade()
            role_map, hosp = ensure_reference_data()
            hosp_b = Hospital(name="Beta MFA Clinic", code="BETA-MFA", country="India", timezone="Asia/Kolkata")
            db.session.add(hosp_b)
            db.session.flush()

            dept_a = db.session.execute(
                db.select(Department).filter_by(hospital_id=hosp.id, name="ICU")
            ).scalar_one()

            sa = User(
                username="mfa_superadmin",
                email="sa_mfa@medtrack.test",
                full_name="MFA Super Admin",
                role_id=role_map[ROLE_SUPER_ADMIN].id,
                hospital_id=hosp.id,
            )
            sa.set_password(self.pw)

            ha = User(
                username="mfa_hospadmin",
                email="ha_mfa@medtrack.test",
                full_name="MFA Hospital Admin",
                role_id=role_map[ROLE_HOSPITAL_ADMIN].id,
                hospital_id=hosp.id,
            )
            ha.set_password(self.pw)

            ha_b = User(
                username="mfa_beta_admin",
                email="hb_mfa@medtrack.test",
                full_name="Beta Hospital Admin",
                role_id=role_map[ROLE_HOSPITAL_ADMIN].id,
                hospital_id=hosp_b.id,
            )
            ha_b.set_password(self.pw)

            tech = User(
                username="mfa_tech",
                email="tech_mfa@medtrack.test",
                full_name="MFA Technician",
                role_id=role_map[ROLE_TECHNICIAN].id,
                hospital_id=hosp.id,
                department_id=dept_a.id,
            )
            tech.set_password(self.pw)

            bme = User(
                username="mfa_bme",
                email="bme_mfa@medtrack.test",
                full_name="MFA Biomedical Engineer",
                role_id=role_map[ROLE_BIOMEDICAL_ENGINEER].id,
                hospital_id=hosp.id,
            )
            bme.set_password(self.pw)

            db.session.add_all([sa, ha, ha_b, tech, bme])
            db.session.commit()
            self.ha_id = ha.id
            self.ha_b_id = ha_b.id
            self.sa_id = sa.id
            self.tech_id = tech.id

        self.client = self.app.test_client()

    def _make_app(self, ratelimit_enabled=False, enforce_admin_mfa=False, required_roles=None, mfa_rate_limit="5 per minute"):
        cfg = {
            "TESTING": True,
            "SQLALCHEMY_DATABASE_URI": f"sqlite:///{self.db_path}",
            "SECRET_KEY": "mfa-unit-test-secret-key-32-chars!!",
            "MFA_ENCRYPTION_KEY": self.mfa_key,
            "MFA_ENFORCE_FOR_REQUIRED_ROLES": enforce_admin_mfa,
            "RATELIMIT_ENABLED": ratelimit_enabled,
            "RATELIMIT_STORAGE_URI": "memory://",
            "MFA_RATE_LIMIT": mfa_rate_limit,
            "WTF_CSRF_ENABLED": True,
            "SESSION_COOKIE_SECURE": False,
        }
        if required_roles is not None:
            cfg["MFA_REQUIRED_ROLES"] = tuple(required_roles)
        return create_app(cfg)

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
        self.assertNotEqual(idx, -1, "CSRF token missing from page")
        start = idx + len(marker)
        return text[start : text.find('"', start)]

    def _login_password_only(self, client, username, password=None):
        page = client.get("/login")
        tok = self._extract_csrf(page.data)
        return client.post(
            "/login",
            data={"csrf_token": tok, "username": username, "password": password or self.pw},
            follow_redirects=False,
        )

    def _enroll_user_mfa(self, client, username):
        resp = self._login_password_only(client, username)
        self.assertEqual(resp.status_code, 302)
        setup_page = client.get("/account/mfa/setup")
        self.assertEqual(setup_page.status_code, 200)
        html = setup_page.data.decode("utf-8")
        self.assertIn("data:image/png;base64,", html)

        secret_match = re.search(r'<code[^>]*>([A-Z2-7]{16,})</code>', html)
        self.assertIsNotNone(secret_match, "Base32 setup secret should render in setup UI")
        secret = secret_match.group(1)

        # Wrong password rejected
        tok = self._extract_csrf(setup_page.data)
        bad_pw = client.post(
            "/account/mfa/setup",
            data={"csrf_token": tok, "current_password": "WrongPassword!", "totp_code": pyotp.TOTP(secret).now()},
        )
        self.assertEqual(bad_pw.status_code, 400)

        # Invalid TOTP code rejected before activation
        tok = self._extract_csrf(bad_pw.data)
        bad_code = client.post(
            "/account/mfa/setup",
            data={"csrf_token": tok, "current_password": self.pw, "totp_code": "000000"},
        )
        self.assertEqual(bad_code.status_code, 400)
        with self.app.app_context():
            u = db.session.execute(db.select(User).filter_by(username=username)).scalar_one()
            self.assertFalse(u.mfa_enabled)

        # Valid TOTP code + valid password activates MFA and yields 8 recovery codes once
        tok = self._extract_csrf(bad_code.data)
        valid_code = pyotp.TOTP(secret).now()
        ok_resp = client.post(
            "/account/mfa/setup",
            data={"csrf_token": tok, "current_password": self.pw, "totp_code": valid_code},
        )
        self.assertEqual(ok_resp.status_code, 200)
        codes = re.findall(r"[23456789ABCDEFGHJKLMNPQRSTUVWXYZ]{5}-[23456789ABCDEFGHJKLMNPQRSTUVWXYZ]{5}", ok_resp.data.decode("utf-8"))
        self.assertEqual(len(codes), 8)
        return secret, codes

    def test_enrollment_totp_replay_prevention_recovery_codes_and_bypass_prevention(self):
        # Capture log records to verify secrets/recovery codes are never leaked to logs
        log_messages = []

        class _MemHandler(logging.Handler):
            def emit(self, record):
                log_messages.append(self.format(record))

        mem_h = _MemHandler()
        self.app.logger.addHandler(mem_h)

        secret, recovery_codes = self._enroll_user_mfa(self.client, "mfa_tech")

        # Verify secret stored encrypted at rest (not plaintext Base32)
        with self.app.app_context():
            tech = db.session.execute(db.select(User).filter_by(username="mfa_tech")).scalar_one()
            self.assertTrue(tech.mfa_enabled)
            self.assertIsNotNone(tech.mfa_secret_encrypted)
            self.assertNotIn(secret, tech.mfa_secret_encrypted)
            stored_hashes = db.session.execute(
                db.select(UserRecoveryCode).filter_by(user_id=tech.id)
            ).scalars().all()
            self.assertEqual(len(stored_hashes), 8)
            for rc_row in stored_hashes:
                self.assertTrue(rc_row.code_hash.startswith("$argon2"))

        # Logout
        dash = self.client.get("/dashboard")
        self.client.post("/logout", data={"csrf_token": self._extract_csrf(dash.data)})

        # Step-up login flow: password only MUST NOT authenticate user or allow dashboard bypass
        login_resp = self._login_password_only(self.client, "mfa_tech")
        self.assertEqual(login_resp.status_code, 302)
        self.assertIn("/login/mfa", login_resp.location)

        # Direct URL access during partial auth MUST be blocked (no MFA bypass)
        bypass_dash = self.client.get("/dashboard", follow_redirects=False)
        self.assertEqual(bypass_dash.status_code, 302)
        self.assertIn("/login", bypass_dash.location)
        bypass_eq = self.client.get("/equipment", follow_redirects=False)
        self.assertEqual(bypass_eq.status_code, 302)

        # Public patient portal remains accessible without MFA
        pub_resp = self.client.get("/")
        self.assertEqual(pub_resp.status_code, 200)

        # Invalid TOTP fails with 401
        mfa_page = self.client.get("/login/mfa")
        self.assertEqual(mfa_page.status_code, 200)
        self.assertIn("no-store", mfa_page.headers.get("Cache-Control", ""))
        tok = self._extract_csrf(mfa_page.data)
        bad_mfa = self.client.post("/login/mfa", data={"csrf_token": tok, "totp_code": "999999"})
        self.assertEqual(bad_mfa.status_code, 401)

        # Advance time-step cleanly beyond enrollment step and test valid TOTP + replay block
        future_ts = int(time.time()) + 60
        totp = pyotp.TOTP(secret)
        step_code = totp.at(future_ts)

        # Unit check replay protection across exact time-step
        ok1, matched_step = verify_totp_with_replay_protection(secret, step_code, last_verified_step=None, now_ts=future_ts)
        self.assertTrue(ok1)
        ok_replay, _ = verify_totp_with_replay_protection(secret, step_code, last_verified_step=matched_step, now_ts=future_ts)
        self.assertFalse(ok_replay)

        # Simulate enrollment step was older so current TOTP works on /login/mfa, then replay fails
        with self.app.app_context():
            tech = db.session.execute(db.select(User).filter_by(username="mfa_tech")).scalar_one()
            tech.mfa_last_verified_step = (int(time.time()) // 30) - 2
            db.session.commit()

        current_code = totp.now()
        tok = self._extract_csrf(self.client.get("/login/mfa").data)
        ok_login = self.client.post(
            "/login/mfa",
            data={"csrf_token": tok, "totp_code": current_code},
            follow_redirects=True,
        )
        self.assertEqual(ok_login.status_code, 200)
        self.assertIn(b"MFA verification complete", ok_login.data)

        # Logout and attempt to replay the exact same TOTP code -> MUST be rejected!
        self.client.post("/logout", data={"csrf_token": self._extract_csrf(ok_login.data)})
        self._login_password_only(self.client, "mfa_tech")
        tok = self._extract_csrf(self.client.get("/login/mfa").data)
        replay_resp = self.client.post("/login/mfa", data={"csrf_token": tok, "totp_code": current_code})
        self.assertEqual(replay_resp.status_code, 401)

        # Use single-use recovery code to sign in
        used_code = recovery_codes[0]
        tok = self._extract_csrf(replay_resp.data)
        rec_login = self.client.post(
            "/login/mfa",
            data={"csrf_token": tok, "recovery_code": used_code, "use_recovery": "1"},
            follow_redirects=True,
        )
        self.assertEqual(rec_login.status_code, 200)
        self.assertIn(b"7 unused recovery code(s) remaining", rec_login.data)

        # Regenerate recovery codes (requires current password) -> old unused codes become invalid
        setup_page = self.client.get("/account/mfa/setup")
        tok = self._extract_csrf(setup_page.data)
        regen_resp = self.client.post(
            "/account/mfa/recovery-codes",
            data={"csrf_token": tok, "current_password": self.pw},
        )
        self.assertEqual(regen_resp.status_code, 200)
        new_codes = re.findall(r"[23456789ABCDEFGHJKLMNPQRSTUVWXYZ]{5}-[23456789ABCDEFGHJKLMNPQRSTUVWXYZ]{5}", regen_resp.data.decode("utf-8"))
        self.assertEqual(len(new_codes), 8)
        self.assertNotEqual(new_codes, recovery_codes)

        # Logout and confirm neither used code nor old unused code works, while new code works once
        self.client.post("/logout", data={"csrf_token": self._extract_csrf(regen_resp.data)})
        self._login_password_only(self.client, "mfa_tech")
        tok = self._extract_csrf(self.client.get("/login/mfa").data)
        old_rec = self.client.post(
            "/login/mfa",
            data={"csrf_token": tok, "recovery_code": recovery_codes[1], "use_recovery": "1"},
        )
        self.assertEqual(old_rec.status_code, 401)

        tok = self._extract_csrf(old_rec.data)
        new_rec_ok = self.client.post(
            "/login/mfa",
            data={"csrf_token": tok, "recovery_code": new_codes[0], "use_recovery": "1"},
            follow_redirects=True,
        )
        self.assertEqual(new_rec_ok.status_code, 200)

        # Reusing new_codes[0] fails
        self.client.post("/logout", data={"csrf_token": self._extract_csrf(new_rec_ok.data)})
        self._login_password_only(self.client, "mfa_tech")
        tok = self._extract_csrf(self.client.get("/login/mfa").data)
        reuse_new = self.client.post(
            "/login/mfa",
            data={"csrf_token": tok, "recovery_code": new_codes[0], "use_recovery": "1"},
        )
        self.assertEqual(reuse_new.status_code, 401)

        # Check audit logs & ensure secrets/codes never appear in logs or audit details
        with self.app.app_context():
            actions = {
                a.action
                for a in db.session.execute(db.select(AuditLog)).scalars().all()
            }
            for expected_act in ("MFA_ENROLLED", "MFA_CHALLENGE_ISSUED", "MFA_VERIFIED", "MFA_FAILED", "MFA_RECOVERY_CODE_USED", "MFA_RECOVERY_REGENERATED"):
                self.assertIn(expected_act, actions)
            all_details = " ".join(
                (a.details or "") for a in db.session.execute(db.select(AuditLog)).scalars().all()
            )
            self.assertNotIn(secret, all_details)
            self.assertNotIn(used_code, all_details)

        combined_logs = "\n".join(log_messages)
        self.assertNotIn(secret, combined_logs)
        for c in recovery_codes + new_codes:
            self.assertNotIn(c, combined_logs)
        self.app.logger.removeHandler(mem_h)

    def test_mandatory_mfa_for_admins_and_safe_enrollment_without_lockout(self):
        enforced_app = self._make_app(ratelimit_enabled=False, enforce_admin_mfa=True)
        client = enforced_app.test_client()
        try:
            # Existing Hospital Admin without MFA can sign in, gets guided to /account/mfa/setup,
            # and is blocked from privileged routes until MFA is enrolled
            login_resp = self._login_password_only(client, "mfa_hospadmin")
            self.assertEqual(login_resp.status_code, 302)
            self.assertIn("/account/mfa/setup", login_resp.location)

            for protected in ("/dashboard", "/equipment", "/admin/users", "/hospital/"):
                blocked = client.get(protected, follow_redirects=False)
                self.assertEqual(blocked.status_code, 302)
                self.assertIn("/account/mfa/setup", blocked.location)

            # Complete enrollment safely
            setup_page = client.get("/account/mfa/setup")
            self.assertEqual(setup_page.status_code, 200)
            secret = re.search(r'<code[^>]*>([A-Z2-7]{16,})</code>', setup_page.data.decode("utf-8")).group(1)
            tok = self._extract_csrf(setup_page.data)
            done = client.post(
                "/account/mfa/setup",
                data={"csrf_token": tok, "current_password": self.pw, "totp_code": pyotp.TOTP(secret).now()},
            )
            self.assertEqual(done.status_code, 200)

            # Now privileged access succeeds, and self-disable is blocked for mandatory role
            dash = client.get("/dashboard")
            self.assertEqual(dash.status_code, 200)
            setup_after = client.get("/account/mfa/setup")
            tok = self._extract_csrf(setup_after.data)
            disable_try = client.post(
                "/account/mfa/disable",
                data={"csrf_token": tok, "current_password": self.pw, "totp_code": pyotp.TOTP(secret).now()},
                follow_redirects=True,
            )
            self.assertIn(b"mandatory for your role", disable_try.data)
            with enforced_app.app_context():
                ha = db.session.execute(db.select(User).filter_by(username="mfa_hospadmin")).scalar_one()
                self.assertTrue(ha.mfa_enabled)
        finally:
            with enforced_app.app_context():
                db.session.remove()
                db.engine.dispose()

    def test_rate_limiting_and_admin_assisted_mfa_recovery(self):
        # Enroll mfa_tech first, then test strict 2-per-minute rate limiting on /login/mfa
        self._enroll_user_mfa(self.client, "mfa_tech")
        self.client.post("/logout", data={"csrf_token": self._extract_csrf(self.client.get("/dashboard").data)})

        rl_app = self._make_app(ratelimit_enabled=True, enforce_admin_mfa=False, mfa_rate_limit="2 per minute")
        rl_client = rl_app.test_client()
        try:
            self._login_password_only(rl_client, "mfa_tech")
            tok = self._extract_csrf(rl_client.get("/login/mfa").data)
            r1 = rl_client.post("/login/mfa", data={"csrf_token": tok, "totp_code": "111111"})
            self.assertEqual(r1.status_code, 401)
            tok = self._extract_csrf(r1.data)
            r2 = rl_client.post("/login/mfa", data={"csrf_token": tok, "totp_code": "222222"})
            self.assertEqual(r2.status_code, 401)
            r3 = rl_client.post("/login/mfa", data={"csrf_token": tok, "totp_code": "333333"})
            self.assertEqual(r3.status_code, 429)
        finally:
            with rl_app.app_context():
                db.session.remove()
                db.engine.dispose()

        # 2. Admin-assisted MFA recovery + hospital scoping + CLI reset
        # Beta Hospital Admin cannot reset MFA for Hospital A technician (403)
        self._login_password_only(self.client, "mfa_beta_admin")
        users_page = self.client.get("/admin/users")
        tok = self._extract_csrf(users_page.data)
        cross_reset = self.client.post(
            f"/admin/users/{self.tech_id}/reset_mfa",
            data={"csrf_token": tok, "admin_password": self.pw},
        )
        self.assertEqual(cross_reset.status_code, 403)
        self.client.post("/logout", data={"csrf_token": self._extract_csrf(users_page.data)})

        # Same-hospital Hospital Admin resets mfa_tech with password reconfirmation
        self._login_password_only(self.client, "mfa_hospadmin")
        users_page = self.client.get("/admin/users")
        tok = self._extract_csrf(users_page.data)

        # Wrong admin password rejected
        bad_admin_pw = self.client.post(
            f"/admin/users/{self.tech_id}/reset_mfa",
            data={"csrf_token": tok, "admin_password": "WrongAdminPassword!"},
            follow_redirects=True,
        )
        self.assertIn(b"password confirmation failed", bad_admin_pw.data)

        tok = self._extract_csrf(bad_admin_pw.data)
        ok_reset = self.client.post(
            f"/admin/users/{self.tech_id}/reset_mfa",
            data={"csrf_token": tok, "admin_password": self.pw},
            follow_redirects=True,
        )
        self.assertEqual(ok_reset.status_code, 200)
        self.assertIn(b"MFA reset for", ok_reset.data)

        with self.app.app_context():
            tech = db.session.get(User, self.tech_id)
            self.assertFalse(tech.mfa_enabled)
            self.assertIsNone(tech.mfa_secret_encrypted)
            self.assertTrue(tech.must_change_password)
            self.assertEqual(
                db.session.execute(db.select(UserRecoveryCode).filter_by(user_id=tech.id)).scalars().all(),
                [],
            )

        # Break-glass CLI reset works cleanly on Super Admin
        self.client.post("/logout", data={"csrf_token": self._extract_csrf(ok_reset.data)})
        self._enroll_user_mfa(self.client, "mfa_superadmin")
        runner = self.app.test_cli_runner()
        cli_res = runner.invoke(args=["reset-mfa", "--username", "mfa_superadmin"])
        self.assertEqual(cli_res.exit_code, 0, msg=cli_res.output)
        with self.app.app_context():
            sa = db.session.get(User, self.sa_id)
            self.assertFalse(sa.mfa_enabled)
            actions = {a.action for a in db.session.execute(db.select(AuditLog)).scalars().all()}
            self.assertIn("MFA_RESET_BY_ADMIN", actions)
            self.assertIn("MFA_RESET_BY_CLI", actions)

    def test_mfa_migration_upgrade_and_downgrade_compatibility(self):
        fd, mig_db = tempfile.mkstemp(suffix=".db")
        mig_app = create_app(
            {
                "TESTING": True,
                "SQLALCHEMY_DATABASE_URI": f"sqlite:///{mig_db}",
                "SECRET_KEY": "mig-test-secret-key-32-chars-ok!!",
                "RATELIMIT_ENABLED": False,
            }
        )
        try:
            with mig_app.app_context():
                upgrade()
                downgrade(revision="d4f7e1c2b803")
                upgrade()
                db.session.remove()
                db.engine.dispose()
        finally:
            os.close(fd)
            if os.path.exists(mig_db):
                os.remove(mig_db)


if __name__ == "__main__":
    unittest.main()
