"""Phase 14C integration and unit tests: Live Patient Queues, Wait Estimation, Rush-Hour Analytics & Privacy."""

from datetime import datetime, timedelta, timezone
import os
import tempfile
import unittest

from flask_migrate import upgrade

from app import create_app
from extensions import db
from models import (
    AuditLog,
    Department,
    Equipment,
    Hospital,
    PatientAccount,
    PublicHospitalProfile,
    QueueStatusEvent,
    QueueTicket,
    ServiceQueue,
    User,
    utcnow,
)
from security import hash_reset_token
from seed import ensure_reference_data
from seed_demo import DEMO_HOSPITAL_CODE, seed_demo_data
from seed_patient_demo import (
    remove_patient_demo_data,
    seed_patient_demo_data,
    verify_patient_demo_data,
)
from services.queue_analytics import (
    build_public_queues_payload,
    build_rush_hour_analytics,
    call_next_queue_token,
    compute_queue_wait_estimate,
    issue_queue_token,
    transfer_queue_ticket,
    transition_queue_ticket,
    verify_private_token_lookup,
)


class Phase14CQueueTests(unittest.TestCase):
    def setUp(self):
        self.db_fd, self.db_path = tempfile.mkstemp(suffix=".db")
        self.pw = "Phase14C!Test#2026"
        self.app = create_app(
            {
                "TESTING": True,
                "SQLALCHEMY_DATABASE_URI": f"sqlite:///{self.db_path}",
                "SECRET_KEY": "phase14c-test-secret-key-32chars!!",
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

    def test_queue_state_machine_priority_concurrency_and_transfer(self):
        with self.app.app_context():
            hosp = db.session.execute(db.select(Hospital).filter_by(code=DEMO_HOSPITAL_CODE)).scalar_one()
            dept_card = db.session.execute(
                db.select(Department).filter_by(hospital_id=hosp.id, name="Cardiology")
            ).scalar_one()
            dept_rad = db.session.execute(
                db.select(Department).filter_by(hospital_id=hosp.id, name="Radiology")
            ).scalar_one()

            q_card = ServiceQueue(
                hospital_id=hosp.id,
                department_id=dept_card.id,
                queue_code="Q-TESTCARD",
                name="Test Cardiology Queue",
                queue_type="Specialist Consultation",
                status="Open",
                active_counters=2,
                is_published=True,
            )
            q_rad = ServiceQueue(
                hospital_id=hosp.id,
                department_id=dept_rad.id,
                queue_code="Q-TESTRAD",
                name="Test Radiology Queue",
                queue_type="Radiology",
                status="Open",
                active_counters=1,
                is_published=True,
            )
            db.session.add_all([q_card, q_rad])
            db.session.flush()

            # Issue Standard then Emergency -> Emergency must be called first
            t_std, code_std = issue_queue_token(q_card, priority_level="Standard", auto_check_in=True)
            t_emg, _ = issue_queue_token(q_card, priority_level="Emergency", auto_check_in=True)
            self.assertNotEqual(t_std.token_number, t_emg.token_number)

            called1 = call_next_queue_token(q_card.id)
            self.assertEqual(called1.id, t_emg.id)
            self.assertEqual(called1.status, "Called")

            # Stale transition attempt must fail atomically
            with self.assertRaises(RuntimeError):
                transition_queue_ticket(called1.id, "Called", expected_from_status="Waiting")

            # Advance Emergency token through In Service -> Completed
            transition_queue_ticket(called1.id, "In Service")
            done = transition_queue_ticket(called1.id, "Completed")
            self.assertEqual(done.status, "Completed")
            with self.assertRaises(ValueError):
                transition_queue_ticket(done.id, "Called")

            # Transfer remaining Waiting Standard token to Radiology queue & verify original access code works
            transferred = transfer_queue_ticket(t_std.id, q_rad.id, reason="Needs X-Ray first")
            db.session.commit()
            self.assertEqual(transferred.queue_id, q_rad.id)
            self.assertTrue(transferred.token_number.startswith("TESTR-"))

            ok, _, lookup = verify_private_token_lookup(transferred.token_number, code_std)
            self.assertTrue(ok)
            self.assertEqual(lookup["queue_code"], "Q-TESTRAD")

            # Pausing & closing blocks new token issuance
            q_rad.status = "Paused"
            q_rad.pause_reason = "Daily tube calibration"
            db.session.commit()
            with self.assertRaises(ValueError):
                issue_queue_token(q_rad, priority_level="Standard")

    def test_queue_admin_rbac_hospital_dept_isolation_and_csrf(self):
        with self.app.app_context():
            demo_hosp = db.session.execute(db.select(Hospital).filter_by(code=DEMO_HOSPITAL_CODE)).scalar_one()
            other_hosp = Hospital(name="Isolated Second Hospital", code="ISO-H2")
            db.session.add(other_hosp)
            db.session.flush()
            other_dept = Department(hospital_id=other_hosp.id, name="Other Card", is_active=True)
            db.session.add(other_dept)
            db.session.flush()
            demo_card = db.session.execute(
                db.select(Department).filter_by(hospital_id=demo_hosp.id, name="Cardiology")
            ).scalar_one()
            demo_rad = db.session.execute(
                db.select(Department).filter_by(hospital_id=demo_hosp.id, name="Radiology")
            ).scalar_one()

            # Constrain demo_depthead strictly to demo_card if multiple exist
            dept_head = db.session.execute(db.select(User).filter_by(username="demo_depthead")).scalar_one()
            assigned_dept_id = dept_head.department_id
            other_demo_dept = demo_rad if assigned_dept_id != demo_rad.id else demo_card

            q_own = ServiceQueue(
                hospital_id=demo_hosp.id,
                department_id=assigned_dept_id,
                queue_code="Q-DH-OWN",
                name="Dept Head Own Queue",
                queue_type="Department",
                status="Open",
                is_published=True,
            )
            q_other_dept = ServiceQueue(
                hospital_id=demo_hosp.id,
                department_id=other_demo_dept.id,
                queue_code="Q-DH-OTHER",
                name="Cross Dept Queue",
                queue_type="Department",
                status="Open",
                is_published=True,
            )
            q_other_hosp = ServiceQueue(
                hospital_id=other_hosp.id,
                department_id=other_dept.id,
                queue_code="Q-H2",
                name="Cross Hospital Queue",
                queue_type="Department",
                status="Open",
                is_published=True,
            )
            db.session.add_all([q_own, q_other_dept, q_other_hosp])
            db.session.commit()
            q_own_id, q_other_dept_id, q_other_hosp_id = q_own.id, q_other_dept.id, q_other_hosp.id

        # Unauthenticated blocked
        self.assertEqual(self.client.get("/admin/queues/").status_code, 302)

        # Viewer and Tech strictly forbidden
        for denied in ("demo_viewer", "demo_tech"):
            self.client = self.app.test_client()
            dash = self._login(denied)
            tok = self._extract_csrf(dash.data)
            self.assertEqual(self.client.get("/admin/queues/").status_code, 403)
            self.assertEqual(
                self.client.post(
                    f"/admin/queues/{q_own_id}/issue",
                    data={"csrf_token": tok, "priority_level": "Standard"},
                ).status_code,
                403,
            )

        # Department Head can access own dept queue, 403 on other dept & missing CSRF -> 403
        self.client = self.app.test_client()
        dh_page = self._login("demo_depthead")
        dh_csrf = self._extract_csrf(dh_page.data)
        csrf_fail = self.client.post(f"/admin/queues/{q_own_id}/issue", data={})
        self.assertEqual(csrf_fail.status_code, 403)
        self.assertIn(b"Invalid or missing security token", csrf_fail.data)
        ok_resp = self.client.post(
            f"/admin/queues/{q_own_id}/issue",
            data={"csrf_token": dh_csrf, "priority_level": "Standard"},
            follow_redirects=True,
        )
        self.assertEqual(ok_resp.status_code, 200)
        self.assertIn(b"Token Issued", ok_resp.data)
        self.assertEqual(
            self.client.post(
                f"/admin/queues/{q_other_dept_id}/issue",
                data={"csrf_token": dh_csrf, "priority_level": "Standard"},
            ).status_code,
            403,
        )

        # Hospital Admin 403 on other hospital
        self.client = self.app.test_client()
        ha_page = self._login("demo_hospadmin")
        ha_csrf = self._extract_csrf(ha_page.data)
        self.assertEqual(
            self.client.post(
                f"/admin/queues/{q_other_hosp_id}/issue",
                data={"csrf_token": ha_csrf, "priority_level": "Standard"},
            ).status_code,
            403,
        )

    def test_wait_time_estimation_insufficient_data_and_rush_hour_analytics(self):
        with self.app.app_context():
            hosp = db.session.execute(db.select(Hospital).filter_by(code=DEMO_HOSPITAL_CODE)).scalar_one()
            db.session.add(PublicHospitalProfile(hospital_id=hosp.id, is_published=True, public_name="Demo Pub"))
            sq = ServiceQueue(
                hospital_id=hosp.id,
                queue_code="Q-EST",
                name="Estimate Test Queue",
                queue_type="General OPD",
                status="Open",
                active_counters=2,
                is_published=True,
            )
            db.session.add(sq)
            db.session.flush()

            # < 3 completed durations -> Insufficient Data
            est_low = compute_queue_wait_estimate(sq)
            self.assertTrue(est_low["insufficient_data"])
            self.assertEqual(est_low["estimated_wait_label"], "Insufficient Data")

            # Add 12 historical completed tickets (10 min service duration each) + 6 waiting
            base = utcnow() - timedelta(days=2)
            for idx in range(12):
                started = base + timedelta(hours=idx)
                done = started + timedelta(minutes=10)
                db.session.add(
                    QueueTicket(
                        hospital_id=hosp.id,
                        queue_id=sq.id,
                        operating_date=base.date(),
                        token_number=f"EST-{idx + 1:03d}",
                        access_code_hash=hash_reset_token("CODE12"),
                        status="Completed",
                        issued_at=started - timedelta(minutes=12),
                        service_started_at=started,
                        completed_at=done,
                    )
                )
            for idx in range(6):
                db.session.add(
                    QueueTicket(
                        hospital_id=hosp.id,
                        queue_id=sq.id,
                        operating_date=utcnow().date(),
                        token_number=f"EST-W{idx + 1}",
                        access_code_hash=hash_reset_token("CODE99"),
                        status="Waiting",
                        issued_at=utcnow() - timedelta(minutes=5),
                    )
                )
            db.session.commit()

            est_ready = compute_queue_wait_estimate(sq)
            self.assertFalse(est_ready["insufficient_data"])
            self.assertEqual(est_ready["median_service_minutes"], 10.0)
            # 6 waiting / 2 active counters * 10 min = 30 min
            self.assertEqual(est_ready["estimated_wait_minutes"], 30)
            self.assertEqual(est_ready["crowd_level"], "Moderate")

            rush = build_rush_hour_analytics(hospital_id=hosp.id, published_only=True)
            self.assertFalse(rush["insufficient_data"])
            self.assertGreaterEqual(rush["sample_size"], 12)
            self.assertEqual(len(rush["heatmap_rows"]), 7)

    def test_private_token_lookup_anti_enumeration_patient_account_isolation_and_public_api_zero_pii(self):
        with self.app.app_context():
            hosp = db.session.execute(db.select(Hospital).filter_by(code=DEMO_HOSPITAL_CODE)).scalar_one()
            db.session.add(PublicHospitalProfile(hospital_id=hosp.id, is_published=True, public_name="Demo Hospital"))
            sq = ServiceQueue(
                hospital_id=hosp.id,
                queue_code="Q-PUB1",
                name="Published OPD Queue",
                queue_type="General OPD",
                status="Open",
                active_counters=1,
                is_published=True,
            )
            sq_unpub = ServiceQueue(
                hospital_id=hosp.id,
                queue_code="Q-PRIV1",
                name="Internal Unpub Queue",
                queue_type="Department",
                status="Open",
                active_counters=1,
                is_published=False,
            )
            db.session.add_all([sq, sq_unpub])
            db.session.flush()
            ticket, raw_code = issue_queue_token(
                sq, priority_level="Standard", notes="Secret internal triage diagnosis note", auto_check_in=True
            )
            db.session.commit()
            tok_num = ticket.token_number

        # Staff /register and /signup must remain 404
        self.assertEqual(self.client.get("/register").status_code, 404)
        self.assertEqual(self.client.get("/signup").status_code, 404)

        # Public JSON API exposes ONLY published queue aggregates & zero PII/notes/codes
        api_resp = self.client.get("/api/public/queues")
        self.assertEqual(api_resp.status_code, 200)
        body = api_resp.get_json()
        q_codes = {q["queue_code"] for q in body["queues"]}
        self.assertIn("Q-PUB1", q_codes)
        self.assertNotIn("Q-PRIV1", q_codes)
        serialized_str = str(body)
        self.assertNotIn(tok_num, serialized_str)
        self.assertNotIn(raw_code, serialized_str)
        self.assertNotIn("Secret internal triage diagnosis note", serialized_str)

        # Uniform failure on bad code vs non-existent token
        track_page = self.client.get("/queue/track")
        csrf_tok = self._extract_csrf(track_page.data)
        bad_code_resp = self.client.post(
            "/queue/track",
            data={"csrf_token": csrf_tok, "token_number": tok_num, "access_code": "WRONG9"},
        )
        bad_tok_resp = self.client.post(
            "/queue/track",
            data={"csrf_token": csrf_tok, "token_number": "NONE-999", "access_code": "WRONG9"},
        )
        msg = b"No matching queue token was found"
        self.assertIn(msg, bad_code_resp.data)
        self.assertIn(msg, bad_tok_resp.data)

        # Valid lookup succeeds
        good_resp = self.client.post(
            "/queue/track",
            data={"csrf_token": csrf_tok, "token_number": tok_num, "access_code": raw_code},
        )
        self.assertEqual(good_resp.status_code, 200)
        self.assertIn(tok_num.encode(), good_resp.data)

        # PatientAccount isolated registration & login cannot reach staff dashboard/admin queues
        reg_resp = self.client.post(
            "/patient/account/register",
            data={
                "csrf_token": csrf_tok,
                "display_name": "Test Patient",
                "email": "patient.isolated@example.com",
                "password": self.pw,
            },
            follow_redirects=True,
        )
        self.assertEqual(reg_resp.status_code, 200)
        self.assertIn(b"Patient Account: Test Patient", reg_resp.data)
        self.assertEqual(self.client.get("/dashboard").status_code, 302)
        self.assertEqual(self.client.get("/admin/queues/").status_code, 302)

    def test_seed_patient_demo_idempotency_preserves_equipment_and_blocks_production(self):
        with self.app.app_context():
            eq_before = db.session.query(Equipment).count()
            s1 = seed_patient_demo_data()
            self.assertGreater(s1["created"].get("service_queues", 0), 0)
            s2 = seed_patient_demo_data()
            self.assertEqual(s2["created"], {})

            summary = verify_patient_demo_data()
            self.assertGreaterEqual(summary["published_queues"], 5)
            self.assertEqual(db.session.query(Equipment).count(), eq_before)

            # Public homepage & /queue integrate cleanly
            home_resp = self.client.get("/")
            self.assertEqual(home_resp.status_code, 200)
            self.assertIn(b"Live Published Queue Snapshot", home_resp.data)
            q_resp = self.client.get("/queue")
            self.assertEqual(q_resp.status_code, 200)
            self.assertIn(b"Emergency Guidance:", q_resp.data)

            # Removal cleans ONLY [DEMO] queue/patient records and leaves demo equipment untouched
            remove_patient_demo_data()
            self.assertEqual(db.session.query(ServiceQueue).filter_by(is_demo=True).count(), 0)
            self.assertEqual(db.session.query(Equipment).count(), eq_before)

            # Production guardrail refuses simulated live queues
            self.app.config["IS_PRODUCTION"] = True
            with self.assertRaises(RuntimeError):
                seed_patient_demo_data()
            self.app.config["IS_PRODUCTION"] = False

    def test_public_queues_rate_limit_enforced_when_enabled(self):
        rl_fd, rl_path = tempfile.mkstemp(suffix=".db")
        rl_app = create_app(
            {
                "TESTING": True,
                "SQLALCHEMY_DATABASE_URI": f"sqlite:///{rl_path}",
                "SECRET_KEY": "phase14c-rl-secret-key-32chars!!",
                "WTF_CSRF_ENABLED": True,
                "RATELIMIT_ENABLED": True,
                "SESSION_COOKIE_SECURE": False,
            }
        )
        try:
            with rl_app.app_context():
                upgrade()
                ensure_reference_data()
            client = rl_app.test_client()
            hit_429 = False
            for _ in range(65):
                r = client.get("/api/public/queues")
                if r.status_code == 429:
                    hit_429 = True
                    break
            self.assertTrue(hit_429)
        finally:
            with rl_app.app_context():
                db.session.remove()
                db.engine.dispose()
            os.close(rl_fd)
            if os.path.exists(rl_path):
                os.remove(rl_path)


if __name__ == "__main__":
    unittest.main()
