"""Phase 14E End-to-End Integration, Security, Performance, and Production Readiness Tests."""

from datetime import date, datetime, timedelta, timezone
import logging
import os
import tempfile
import unittest

from flask_migrate import downgrade, upgrade
from sqlalchemy import event

from app import create_app
from extensions import db
from models import (
    Department,
    Equipment,
    EquipmentCategory,
    Hospital,
    MedicalService,
    PatientFeedback,
    PublicHospitalProfile,
    QueueTicket,
    ServiceQueue,
    utcnow,
)
from security import hash_reset_token
from seed import ensure_reference_data
from seed_demo import DEMO_HOSPITAL_CODE, seed_demo_data
from services.queue_analytics import (
    ACCESS_CODE_ALPHABET,
    build_public_queues_payload,
    call_next_queue_token,
    issue_queue_token,
    transition_queue_ticket,
    verify_private_token_lookup,
)


class Phase14EEndToEndAndReadinessTests(unittest.TestCase):
    def setUp(self):
        self.db_fd, self.db_path = tempfile.mkstemp(suffix=".db")
        self.pw = "Phase14E!Test#2026"
        self.app = create_app(
            {
                "TESTING": True,
                "SQLALCHEMY_DATABASE_URI": f"sqlite:///{self.db_path}",
                "SECRET_KEY": "phase14e-test-secret-key-32chars!!",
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

    def test_13_step_admin_to_patient_end_to_end_lifecycle(self):
        with self.app.app_context():
            hosp = db.session.execute(db.select(Hospital).filter_by(code=DEMO_HOSPITAL_CODE)).scalar_one()
            hosp_id = hosp.id
            cardio = db.session.execute(
                db.select(Department).filter_by(hospital_id=hosp_id, name="Cardiology")
            ).scalar_one()
            cardio_id = cardio.id
            eq_avail = db.session.execute(
                db.select(Equipment).filter_by(hospital_id=hosp_id, status="Available")
            ).scalars().first()
            eq_id = eq_avail.id
            eq_name = eq_avail.name

        # Login as Super Admin
        sa = self._login("demo_superadmin")
        csrf_tok = self._extract_csrf(sa.data)

        # Publish Hospital Profile
        self.assertEqual(
            self.client.post(
                "/admin/public-portal/profile",
                data={
                    "csrf_token": csrf_tok,
                    "hospital_id": hosp_id,
                    "public_name": "[DEMO] MedTrack E2E Medical Center",
                    "accreditations_text": "[DEMO] E2E Standard",
                    "accreditation_verified": "1",
                    "show_transparency_metrics": "1",
                    "show_feedback_section": "1",
                    "is_published": "1",
                },
                follow_redirects=True,
            ).status_code,
            200,
        )

        # 1. Admin publishes equipment -> appears in public catalogue
        self.assertEqual(
            self.client.post(
                f"/admin/public-portal/equipment/{eq_id}",
                data={
                    "csrf_token": csrf_tok,
                    "hospital_id": hosp_id,
                    "is_public_listed": "1",
                    "public_summary": "E2E verified cardiac system.",
                },
                follow_redirects=True,
            ).status_code,
            200,
        )
        self.assertIn(eq_name.encode(), self.client.get("/public-equipment").data)

        # 3 & 4. Admin publishes doctor + consultation schedule, then updates doctor availability
        self.assertEqual(
            self.client.post(
                "/admin/public-portal/doctors/save",
                data={
                    "csrf_token": csrf_tok,
                    "hospital_id": hosp_id,
                    "full_name": "Dr. E2E Specialist",
                    "specialization": "Cardiology",
                    "department_id": cardio_id,
                    "availability_status": "Available",
                    "is_published": "1",
                    "is_active": "1",
                },
                follow_redirects=True,
            ).status_code,
            200,
        )
        with self.app.app_context():
            doc = db.session.execute(db.select(DoctorProfile_query := __import__("models").DoctorProfile).filter_by(full_name="Dr. E2E Specialist")).scalar_one()
            doc_id = doc.id

        today_wd = date.today().weekday()
        self.assertEqual(
            self.client.post(
                f"/admin/public-portal/doctors/{doc_id}/schedules/add",
                data={
                    "csrf_token": csrf_tok,
                    "hospital_id": hosp_id,
                    "day_of_week": str(today_wd),
                    "start_time": "00:00",
                    "end_time": "23:59",
                    "slot_type": "Scheduled OPD",
                },
                follow_redirects=True,
            ).status_code,
            200,
        )
        self.assertIn(b"Dr. E2E Specialist", self.client.get("/doctors").data)
        self.assertEqual(self.client.get(f"/doctors/{doc_id}").status_code, 200)

        # Change doctor availability to On Leave
        self.assertEqual(
            self.client.post(
                "/admin/public-portal/doctors/save",
                data={
                    "csrf_token": csrf_tok,
                    "hospital_id": hosp_id,
                    "doctor_id": doc_id,
                    "full_name": "Dr. E2E Specialist",
                    "specialization": "Cardiology",
                    "department_id": cardio_id,
                    "availability_status": "On Leave",
                    "is_published": "1",
                    "is_active": "1",
                },
                follow_redirects=True,
            ).status_code,
            200,
        )
        self.assertIn(b"On Leave", self.client.get("/doctors").data)

        # 5 & 2. Admin publishes medical test + required equipment, then changes equipment status -> service updates
        self.assertEqual(
            self.client.post(
                "/admin/public-portal/services/save",
                data={
                    "csrf_token": csrf_tok,
                    "hospital_id": hosp_id,
                    "service_code": "E2E-ECHO",
                    "name": "E2E Doppler Echo",
                    "category": "Cardiac Diagnostics",
                    "department_id": cardio_id,
                    "admin_availability_status": "Available",
                    "personnel_confirmed": "1",
                    "price_published": "1",
                    "published_price": "1500.00",
                    "is_published": "1",
                    "required_equipment_ids": [str(eq_id)],
                },
                follow_redirects=True,
            ).status_code,
            200,
        )
        # 6. Update hospital timing to 24/7 so service isn't gated by hours
        self.assertEqual(
            self.client.post(
                "/admin/public-portal/timings/save",
                data={
                    "csrf_token": csrf_tok,
                    "hospital_id": hosp_id,
                    "service_unit_type": "Department",
                    "unit_name": "Cardiology Unit",
                    "department_id": cardio_id,
                    "day_of_week": str(today_wd),
                    "is_24_7": "1",
                    "is_published": "1",
                },
                follow_redirects=True,
            ).status_code,
            200,
        )
        self.assertIn(b"24/7", self.client.get("/timings").data)

        with self.app.app_context():
            svc = db.session.execute(db.select(MedicalService).filter_by(service_code="E2E-ECHO")).scalar_one()
            svc_id = svc.id
            eq_obj = db.session.get(Equipment, eq_id)
            eq_obj.status = "Under Maintenance"
            db.session.commit()

        svc_detail_resp = self.client.get(f"/services/{svc_id}")
        self.assertEqual(svc_detail_resp.status_code, 200)
        self.assertIn(b"Equipment unavailable", svc_detail_resp.data)

        # 7 & 8. Create queue, issue token (8-char code), start & complete service
        self.client.post(
            "/admin/queues/create",
            data={
                "csrf_token": csrf_tok,
                "hospital_id": hosp_id,
                "queue_code": "QE2E",
                "name": "E2E Echo Queue",
                "queue_type": "Medical Service",
                "department_id": cardio_id,
                "medical_service_id": svc_id,
                "active_counters": "1",
                "is_published": "1",
            },
            follow_redirects=True,
        )
        with self.app.app_context():
            sq = db.session.execute(db.select(ServiceQueue).filter_by(queue_code="QE2E")).scalar_one()
            q_id = sq.id
            tix, raw_code = issue_queue_token(sq, auto_check_in=True)
            self.assertEqual(len(raw_code), 8)
            self.assertTrue(all(c in ACCESS_CODE_ALPHABET for c in raw_code))
            tok_num = tix.token_number
            db.session.commit()

        self.assertEqual(self.client.get("/api/public/queues").get_json()["total_waiting"], 1)

        with self.app.app_context():
            called = call_next_queue_token(q_id)
            transition_queue_ticket(called.id, "In Service")
            transition_queue_ticket(called.id, "Completed")
            db.session.commit()

        self.assertEqual(self.client.get("/api/public/queues").get_json()["total_waiting"], 0)

        # 9. Patient tracks own token cleanly (and wrong code shows uniform non-enumerating error)
        self.client.post("/logout", data={"csrf_token": csrf_tok})
        trk_page = self.client.get("/queue/track")
        pub_csrf = self._extract_csrf(trk_page.data)
        bad_trk = self.client.post(
            "/queue/track",
            data={"csrf_token": pub_csrf, "token_number": tok_num, "access_code": "WRONG999"},
        )
        self.assertIn(b"No matching queue token", bad_trk.data)
        ok_trk = self.client.post(
            "/queue/track",
            data={"csrf_token": pub_csrf, "token_number": tok_num, "access_code": raw_code},
        )
        self.assertIn(tok_num.encode(), ok_trk.data)
        self.assertIn(b"Completed", ok_trk.data)

        # 10. Patient submits verified feedback
        fb_page = self.client.get("/feedback")
        fb_csrf = self._extract_csrf(fb_page.data)
        sub_fb = self.client.post(
            "/feedback",
            data={
                "csrf_token": fb_csrf,
                "hospital_id": hosp_id,
                "department_id": cardio_id,
                "medical_service_id": svc_id,
                "cleanliness_rating": 5,
                "staff_rating": 5,
                "wait_time_rating": 4,
                "equipment_rating": 5,
                "overall_rating": 5,
                "comment": "E2E verified visit rating worked cleanly.",
                "token_number": tok_num,
                "access_code": raw_code,
            },
            follow_redirects=True,
        )
        self.assertIn(b"Verified Visit Review", sub_fb.data)

        # 11 & 12. Admin moderates (Flagged -> Published) & responds -> public views update
        sa2 = self._login("demo_superadmin")
        sa2_csrf = self._extract_csrf(sa2.data)
        with self.app.app_context():
            fb_id = db.session.execute(
                db.select(PatientFeedback.id).filter_by(hospital_id=hosp_id).order_by(PatientFeedback.id.desc())
            ).scalar_one()

        self.client.post(
            f"/admin/public-portal/feedback/{fb_id}/moderate",
            data={"csrf_token": sa2_csrf, "hospital_id": hosp_id, "moderation_status": "Flagged", "moderation_reason": "Audit check review."},
        )
        self.assertNotIn(b"E2E verified visit rating worked cleanly.", self.client.get("/feedback").data)

        self.client.post(
            f"/admin/public-portal/feedback/{fb_id}/moderate",
            data={"csrf_token": sa2_csrf, "hospital_id": hosp_id, "moderation_status": "Published", "moderation_reason": "Cleared audit check."},
        )
        self.client.post(
            f"/admin/public-portal/feedback/{fb_id}/respond",
            data={"csrf_token": sa2_csrf, "hospital_id": hosp_id, "admin_response": "Thank you from E2E hospital team."},
        )
        self.assertIn(b"Thank you from E2E hospital team.", self.client.get("/feedback").data)
        self.assertIn(b"E2E verified visit rating worked cleanly.", self.client.get(f"/hospitals/{hosp_id}").data)
        self.assertIn(b"E2E verified visit rating worked cleanly.", self.client.get("/").data)

        # 13. Admin unpublishes doctor, service, equipment & hospital profile -> removed from public routes!
        self.client.post(
            f"/admin/public-portal/doctors/{doc_id}/toggle",
            data={"csrf_token": sa2_csrf, "hospital_id": hosp_id, "mode": "publish"},
        )
        self.assertEqual(self.client.get(f"/doctors/{doc_id}").status_code, 404)
        self.client.post(
            "/admin/public-portal/profile",
            data={"csrf_token": sa2_csrf, "hospital_id": hosp_id, "public_name": "[DEMO] MedTrack E2E Medical Center"},
        )
        self.assertEqual(self.client.get(f"/hospitals/{hosp_id}").status_code, 404)
        self.assertEqual(self.client.get(f"/services/{svc_id}").status_code, 404)

    def test_security_headers_health_open_redirect_production_checks_and_legacy_tokens(self):
        # Security headers & health endpoints
        h_live = self.client.get("/health")
        self.assertEqual(h_live.status_code, 200)
        self.assertEqual(h_live.get_json()["status"], "ok")
        self.assertEqual(h_live.headers.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(h_live.headers.get("X-Frame-Options"), "SAMEORIGIN")
        self.assertIn("Content-Security-Policy", h_live.headers)

        h_ready = self.client.get("/health/ready")
        self.assertEqual(h_ready.status_code, 200)
        self.assertEqual(h_ready.get_json()["database"], "connected")

        # Open redirect blocked on login
        login_page = self.client.get("/login")
        csrf_tok = self._extract_csrf(login_page.data)
        redir_resp = self.client.post(
            "/login?next=https://evil.example/phish",
            data={"csrf_token": csrf_tok, "username": "demo_viewer", "password": self.pw},
            follow_redirects=False,
        )
        self.assertIn(redir_resp.status_code, (302, 303))
        self.assertNotIn("evil.example", redir_resp.headers.get("Location", ""))

        # Backward compatibility for existing 6-character queue access codes
        with self.app.app_context():
            hosp = db.session.execute(db.select(Hospital).filter_by(code=DEMO_HOSPITAL_CODE)).scalar_one()
            dept = db.session.execute(db.select(Department).filter_by(hospital_id=hosp.id).limit(1)).scalar_one()
            sq = ServiceQueue(
                hospital_id=hosp.id,
                department_id=dept.id,
                queue_code="QLEG",
                name="Legacy Token Queue",
                queue_type="General OPD",
                status="Open",
                is_published=True,
                is_active=True,
            )
            db.session.add(sq)
            db.session.flush()
            legacy = QueueTicket(
                hospital_id=hosp.id,
                queue_id=sq.id,
                department_id=dept.id,
                operating_date=date.today(),
                token_number="LEG-001",
                access_code_hash=hash_reset_token("AB12CD"),
                status="Waiting",
            )
            db.session.add(legacy)
            db.session.commit()
            ok, err, payload = verify_private_token_lookup("LEG-001", "AB12CD")
            self.assertTrue(ok, err)
            self.assertEqual(payload["token_number"], "LEG-001")

        # Production mode enforces strong explicit SECRET_KEY and warns on memory:// rate limiting
        with self.assertRaisesRegex(RuntimeError, "SECRET_KEY"):
            create_app(
                {
                    "TESTING": False,
                    "IS_PRODUCTION": True,
                    "SECRET_KEY_EXPLICIT": False,
                    "SECRET_KEY": "weak",
                    "SQLALCHEMY_DATABASE_URI": f"sqlite:///{self.db_path}",
                }
            )
        with self.assertLogs("app", level="WARNING") as cm:
            prod_app = create_app(
                {
                    "TESTING": False,
                    "IS_PRODUCTION": True,
                    "SECRET_KEY_EXPLICIT": True,
                    "SECRET_KEY": "a-very-strong-production-secret-key-32-chars!!",
                    "RATELIMIT_STORAGE_URI": "memory://",
                    "SQLALCHEMY_DATABASE_URI": f"sqlite:///{self.db_path}",
                }
            )
            self.assertTrue(any("memory" in msg.lower() for msg in cm.output))
        with prod_app.app_context():
            db.session.remove()
            db.engine.dispose()

    def test_n_plus_one_batch_queue_queries_pagination_and_migration_roundtrip(self):
        with self.app.app_context():
            hosp = db.session.execute(db.select(Hospital).filter_by(code=DEMO_HOSPITAL_CODE)).scalar_one()
            dept = db.session.execute(db.select(Department).filter_by(hospital_id=hosp.id).limit(1)).scalar_one()
            cat = db.session.execute(db.select(EquipmentCategory).limit(1)).scalar_one()
            prof = PublicHospitalProfile(hospital_id=hosp.id, is_published=True, public_name="[DEMO] Scale Hospital", show_feedback_section=True)
            db.session.add(prof)

            # Create 10 published queues -> batch build_public_queues_payload MUST stay <= 6 SQL queries!
            for idx in range(10):
                db.session.add(
                    ServiceQueue(
                        hospital_id=hosp.id,
                        department_id=dept.id,
                        queue_code=f"QSC{idx:02d}",
                        name=f"Scale Queue {idx}",
                        queue_type="General OPD",
                        status="Open",
                        is_published=True,
                        is_active=True,
                    )
                )
            # Add 30 public equipment items and 25 feedback items to verify page=2 pagination
            for idx in range(30):
                db.session.add(
                    Equipment(
                        equipment_code=f"PG-EQ-{idx:03d}",
                        name=f"Paged Analyzer {idx:03d}",
                        hospital_id=hosp.id,
                        department_id=dept.id,
                        category_id=cat.id,
                        status="Available",
                        is_public_listed=True,
                    )
                )
            for idx in range(25):
                db.session.add(
                    PatientFeedback(
                        hospital_id=hosp.id,
                        cleanliness_rating=5,
                        staff_rating=5,
                        wait_time_rating=4,
                        equipment_rating=5,
                        overall_rating=5,
                        comment=f"Paged review entry #{idx:02d}",
                        moderation_status="Published",
                    )
                )
            db.session.commit()

            q_cnt = [0]
            def _cnt(*args, **kwargs):
                q_cnt[0] += 1
            event.listen(db.engine, "before_cursor_execute", _cnt)
            try:
                payload = build_public_queues_payload()
            finally:
                event.remove(db.engine, "before_cursor_execute", _cnt)
            self.assertEqual(payload["queue_count"], 10)
            self.assertLessEqual(q_cnt[0], 6, f"Expected constant O(1) queries for 10 queues, got {q_cnt[0]}")

        # Pagination routes return Page 2 cleanly
        eq_p2 = self.client.get("/public-equipment?page=2")
        self.assertEqual(eq_p2.status_code, 200)
        self.assertIn(b"Page 2 of 2", eq_p2.data)

        fb_p2 = self.client.get("/feedback?page=2")
        self.assertEqual(fb_p2.status_code, 200)
        self.assertIn(b"Page 2 of 2", fb_p2.data)

        # Phase 14E migration downgrade & re-upgrade roundtrip
        with self.app.app_context():
            downgrade(revision="c8e4b2a9d315")
            upgrade()

        # Preserved Super Admin & Viewer dashboards return 200
        self._login("demo_viewer")
        self.assertEqual(self.client.get("/viewer/dashboard").status_code, 200)
        csrf_v = self._extract_csrf(self.client.get("/viewer/dashboard").data)
        self.client.post("/logout", data={"csrf_token": csrf_v})
        self._login("demo_superadmin")
        self.assertEqual(self.client.get("/dashboard").status_code, 200)
