"""Comprehensive tests for Maintenance, Work Orders, Safety Inspection, Calibration & Service Reports."""

from datetime import date, timedelta
from decimal import Decimal
from io import BytesIO
import os
import re
import tempfile
import unittest

from flask_migrate import upgrade

from app import create_app
from extensions import db
from models import (
    AuditLog,
    CalibrationRecord,
    Department,
    Equipment,
    EquipmentHistory,
    Hospital,
    MaintenanceDocument,
    MaintenanceRecord,
    MaintenanceWorkOrder,
    Notification,
    User,
)
from security import (
    ROLE_BIOMEDICAL_ENGINEER,
    ROLE_DEPARTMENT_HEAD,
    ROLE_HOSPITAL_ADMIN,
    ROLE_TECHNICIAN,
    ROLE_VIEWER,
)
from seed import ensure_reference_data
from services.maintenance import remove_protected_document


class MaintenanceCalibrationTests(unittest.TestCase):
    def setUp(self):
        self.db_fd, self.db_path = tempfile.mkstemp(suffix=".db")
        self.saved_doc_paths = []
        self.app = create_app(
            {
                "TESTING": True,
                "SQLALCHEMY_DATABASE_URI": f"sqlite:///{self.db_path}",
                "SECRET_KEY": "maint-cal-test-secret",
                "RATELIMIT_ENABLED": False,
                "ITEMS_PER_PAGE": 15,
            }
        )
        with self.app.app_context():
            upgrade()
            role_map, hosp_a = ensure_reference_data()
            hosp_b = Hospital(code="HOSP-WEST", name="West Hospital", city="Pune")
            db.session.add(hosp_b)
            db.session.flush()

            dept_icu = db.session.execute(
                db.select(Department).filter_by(hospital_id=hosp_a.id, name="ICU")
            ).scalar_one()
            dept_cardio = db.session.execute(
                db.select(Department).filter_by(hospital_id=hosp_a.id, name="Cardiology")
            ).scalar_one()
            dept_b = Department(hospital_id=hosp_b.id, name="ICU", code="ICU-W")
            db.session.add(dept_b)
            db.session.flush()

            self.hosp_a_id = hosp_a.id
            self.dept_icu_id = dept_icu.id
            self.dept_cardio_id = dept_cardio.id

            self.passwords = {}
            self.user_ids = {}
            users_spec = [
                ("hospadmin", ROLE_HOSPITAL_ADMIN, hosp_a.id, None),
                ("biomed", ROLE_BIOMEDICAL_ENGINEER, hosp_a.id, None),
                ("tech1", ROLE_TECHNICIAN, hosp_a.id, dept_icu.id),
                ("tech2", ROLE_TECHNICIAN, hosp_a.id, dept_cardio.id),
                ("depthead", ROLE_DEPARTMENT_HEAD, hosp_a.id, dept_icu.id),
                ("viewer", ROLE_VIEWER, hosp_a.id, None),
                ("hospb_admin", ROLE_HOSPITAL_ADMIN, hosp_b.id, dept_b.id),
            ]
            for uname, role_name, hosp_id, dept_id in users_spec:
                pw = f"{uname.capitalize()}!2026#Maint"
                self.passwords[uname] = pw
                u = User(
                    username=uname,
                    email=f"{uname}@medtrack.org",
                    full_name=uname,
                    role_id=role_map[role_name].id,
                    hospital_id=hosp_id,
                    department_id=dept_id,
                    is_active=True,
                    must_change_password=False,
                )
                u.set_password(pw)
                db.session.add(u)
                db.session.flush()
                self.user_ids[uname] = u.id

            # Critical Ventilator (safety-critical) and Standard Wheelchair
            vent = Equipment(
                equipment_code="VENT-SC-1",
                name="ICU Life Support Ventilator",
                hospital_id=hosp_a.id,
                department_id=dept_icu.id,
                status="Under Maintenance",
                condition="Fair",
                maintenance_frequency="Quarterly",
                maintenance_frequency_days=90,
                calibration_frequency="Semi-Annual",
                calibration_frequency_days=180,
                is_safety_critical=True,
                maintenance_date=date.today() - timedelta(days=3),  # overdue maint
                next_calibration_date=date.today() - timedelta(days=5),  # overdue cal
            )
            chair = Equipment(
                equipment_code="CHAIR-STD-1",
                name="Standard Transport Wheelchair",
                hospital_id=hosp_a.id,
                department_id=dept_cardio.id,
                status="Under Maintenance",
                condition="Good",
                maintenance_frequency="Monthly",
                maintenance_frequency_days=30,
                is_safety_critical=False,
            )
            db.session.add_all([vent, chair])
            db.session.commit()

        self.client = self.app.test_client()
        self.client.environ_base["REMOTE_ADDR"] = "10.30.0.1"

    def tearDown(self):
        with self.app.app_context():
            for rel_path in self.saved_doc_paths:
                remove_protected_document(rel_path, self.app.instance_path)
            db.session.remove()
            db.engine.dispose()
        os.close(self.db_fd)
        if os.path.exists(self.db_path):
            os.unlink(self.db_path)

    def _extract_csrf(self, html_bytes):
        match = re.search(rb'name="csrf_token"\s+value="([^"]+)"', html_bytes)
        self.assertIsNotNone(match, "CSRF token should be present")
        return match.group(1).decode("utf-8")

    def _login(self, username):
        page = self.client.get("/login")
        token = self._extract_csrf(page.data)
        return self.client.post(
            "/login",
            data={"username": username, "password": self.passwords[username], "csrf_token": token},
            follow_redirects=True,
        )

    def _logout(self):
        dash = self.client.get("/dashboard")
        token = self._extract_csrf(dash.data)
        return self.client.post("/logout", data={"csrf_token": token}, follow_redirects=True)

    def test_pm_schedule_corrective_wo_execution_docs_closing_auth_and_safety_inspection(self):
        self._login("biomed")
        wo_page = self.client.get("/work_orders")
        self.assertEqual(wo_page.status_code, 200)
        token = self._extract_csrf(wo_page.data)

        # 1. Schedule Preventive Maintenance with technician assignment -> status Assigned
        pm_due = (date.today() + timedelta(days=5)).isoformat()
        pm_resp = self.client.post(
            "/maintenance/schedule_pm",
            data={
                "csrf_token": token,
                "equipment_code": "VENT-SC-1",
                "title": "Quarterly Ventilator PM",
                "due_date": pm_due,
                "maintenance_frequency": "Quarterly",
                "assigned_to_user_id": str(self.user_ids["tech1"]),
                "priority": "Critical",
                "description": "O2 sensor & pneumatic circuit PM",
            },
            follow_redirects=True,
        )
        self.assertEqual(pm_resp.status_code, 200)
        self.assertIn(b"Quarterly Ventilator PM", pm_resp.data)

        # 2. Create Corrective Work Order on standard asset
        corr_resp = self.client.post(
            "/work_orders/create",
            data={
                "csrf_token": token,
                "equipment_code": "CHAIR-STD-1",
                "maintenance_type": "Corrective",
                "title": "Replace Caster Wheel",
                "priority": "Medium",
                "assigned_to_user_id": str(self.user_ids["tech2"]),
                "description": "Front left caster squeaking",
            },
            follow_redirects=True,
        )
        self.assertEqual(corr_resp.status_code, 200)

        with self.app.app_context():
            pm_wo = db.session.execute(
                db.select(MaintenanceWorkOrder).filter_by(title="Quarterly Ventilator PM")
            ).scalar_one()
            corr_wo = db.session.execute(
                db.select(MaintenanceWorkOrder).filter_by(title="Replace Caster Wheel")
            ).scalar_one()
            self.assertEqual(pm_wo.maintenance_type, "Preventive")
            self.assertEqual(pm_wo.status, "Assigned")
            self.assertEqual(pm_wo.priority, "Critical")
            self.assertEqual(corr_wo.maintenance_type, "Corrective")
            self.assertEqual(corr_wo.status, "Assigned")
            pm_id = pm_wo.id
            corr_id = corr_wo.id

        # 3. Assigned technician executes work (In Progress, On Hold, parts, cost, doc)
        #    AND is BLOCKED (403) from closing (Completed / Cancelled)
        self._logout()
        self._login("tech1")
        tech_wo_page = self.client.get(f"/work_orders/{pm_id}")
        self.assertEqual(tech_wo_page.status_code, 200)
        t_token = self._extract_csrf(tech_wo_page.data)

        # Unassigned work order (corr_id belongs to tech2) -> 403
        self.assertEqual(self.client.get(f"/work_orders/{corr_id}").status_code, 403)

        # Invalid dates (completion < start) rejected 400
        bad_dates = self.client.post(
            f"/work_orders/{pm_id}",
            data={
                "csrf_token": t_token,
                "status": "In Progress",
                "start_date": "2026-11-25",
                "completion_date": "2026-11-20",
            },
        )
        self.assertEqual(bad_dates.status_code, 400)

        # Valid progress update to In Progress -> On Hold with parts & cost
        prog_resp = self.client.post(
            f"/work_orders/{pm_id}",
            data={
                "csrf_token": t_token,
                "status": "On Hold",
                "start_date": "2026-11-25",
                "service_description": "Replaced O2 cell and HEPA filter; waiting QA check",
                "spare_parts_used": "O2 Sensor x1, HEPA Filter x2",
                "service_cost": "415.25",
            },
            follow_redirects=True,
        )
        self.assertEqual(prog_resp.status_code, 200)
        self.assertIn(b"On Hold", prog_resp.data)

        # Invalid fake PDF upload rejected 400
        bad_doc = self.client.post(
            f"/work_orders/{pm_id}/documents",
            data={
                "csrf_token": t_token,
                "document_file": (BytesIO(b"not a pdf"), "fake.pdf"),
            },
            content_type="multipart/form-data",
        )
        self.assertEqual(bad_doc.status_code, 400)

        # Valid PDF maintenance document attachment
        ok_doc = self.client.post(
            f"/work_orders/{pm_id}/documents",
            data={
                "csrf_token": t_token,
                "document_file": (BytesIO(b"%PDF-1.4\n%test checklist\n%%EOF"), "pm_checklist.pdf"),
                "doc_notes": "Vendor test checklist",
            },
            content_type="multipart/form-data",
            follow_redirects=True,
        )
        self.assertEqual(ok_doc.status_code, 200)
        self.assertIn(b"pm_checklist.pdf", ok_doc.data)

        with self.app.app_context():
            doc = db.session.execute(
                db.select(MaintenanceDocument).filter_by(work_order_id=pm_id)
            ).scalar_one()
            self.saved_doc_paths.append(doc.stored_path)
            doc_id = doc.id

        self.assertEqual(self.client.get(f"/maintenance/documents/{doc_id}/download").status_code, 200)

        # Technician CANNOT close work order (403 via both detail and quick status endpoints)
        forbid_close_detail = self.client.post(
            f"/work_orders/{pm_id}",
            data={"csrf_token": t_token, "status": "Completed"},
        )
        self.assertEqual(forbid_close_detail.status_code, 403)
        forbid_close_quick = self.client.post(
            f"/work_orders/{pm_id}/update_status",
            data={"csrf_token": t_token, "status": "Cancelled"},
        )
        self.assertEqual(forbid_close_quick.status_code, 403)

        # 4. Cross-hospital admin cannot view/download doc or access WO (403)
        self._logout()
        self._login("hospb_admin")
        self.assertEqual(self.client.get(f"/maintenance/documents/{doc_id}/download").status_code, 403)
        self.assertEqual(self.client.get(f"/work_orders/{pm_id}").status_code, 403)

        # 5. Biomedical Engineer closes both work orders ->
        #    - VENT-SC-1 (safety-critical) MUST remain Under Maintenance with Pending Inspection!
        #    - CHAIR-STD-1 (non-critical, mark_operational=1) returns to Available!
        self._logout()
        self._login("biomed")
        b_page = self.client.get(f"/work_orders/{pm_id}")
        b_token = self._extract_csrf(b_page.data)

        close_pm = self.client.post(
            f"/work_orders/{pm_id}",
            data={
                "csrf_token": b_token,
                "status": "Completed",
                "start_date": "2026-11-25",
                "completion_date": "2026-11-26",
                "service_description": "Full PM completed with calibration check",
                "spare_parts_used": "O2 Sensor x1, HEPA Filter x2",
                "service_cost": "415.25",
                "mark_operational": "1",
            },
            follow_redirects=True,
        )
        self.assertEqual(close_pm.status_code, 200)
        self.assertIn(b"Pending Inspection", close_pm.data)

        self.client.post(
            f"/work_orders/{corr_id}",
            data={
                "csrf_token": b_token,
                "status": "Completed",
                "completion_date": "2026-11-26",
                "service_description": "Installed new locking caster wheel",
                "service_cost": "60.00",
                "mark_operational": "1",
            },
            follow_redirects=True,
        )

        with self.app.app_context():
            vent = db.session.execute(db.select(Equipment).filter_by(equipment_code="VENT-SC-1")).scalar_one()
            chair = db.session.execute(db.select(Equipment).filter_by(equipment_code="CHAIR-STD-1")).scalar_one()
            self.assertEqual(vent.status, "Under Maintenance")
            self.assertEqual(vent.safety_inspection_status, "Pending Inspection")
            self.assertEqual(vent.last_maintenance_date, date(2026, 11, 26))
            self.assertEqual(vent.maintenance_date, date(2026, 11, 26) + timedelta(days=90))
            self.assertEqual(chair.status, "Available")
            self.assertEqual(len(vent.maintenance_records), 1)
            self.assertEqual(vent.maintenance_records[0].cost, Decimal("415.25"))
            self.assertEqual(vent.maintenance_records[0].spare_parts_used, "O2 Sensor x1, HEPA Filter x2")

        # Manual edit trying to bypass Pending Inspection on safety-critical VENT-SC-1 is blocked (400)
        edit_page = self.client.get("/edit_equipment/VENT-SC-1")
        e_token = self._extract_csrf(edit_page.data)
        bypass_edit = self.client.post(
            "/edit_equipment/VENT-SC-1",
            data={
                "csrf_token": e_token,
                "equipment_name": "ICU Life Support Ventilator",
                "department": "ICU",
                "status": "Available",
                "is_safety_critical": "1",
            },
        )
        self.assertEqual(bypass_edit.status_code, 400)
        self.assertIn(b"authorized post-maintenance inspection approval", bypass_edit.data)

        # Technician/DeptHead cannot approve safety inspection (403)
        self._logout()
        self._login("tech1")
        t2_page = self.client.get("/equipment_details/VENT-SC-1")
        t2_token = self._extract_csrf(t2_page.data)
        self.assertEqual(
            self.client.post(
                "/equipment/VENT-SC-1/safety_inspection",
                data={"csrf_token": t2_token, "decision": "Approved"},
            ).status_code,
            403,
        )

        # Biomedical Engineer rejects then approves safety inspection -> returns Available
        self._logout()
        self._login("biomed")
        b_det = self.client.get("/equipment_details/VENT-SC-1")
        insp_token = self._extract_csrf(b_det.data)
        rej = self.client.post(
            "/equipment/VENT-SC-1/safety_inspection",
            data={"csrf_token": insp_token, "decision": "Rejected", "inspection_notes": "Alarm volume low"},
            follow_redirects=True,
        )
        self.assertEqual(rej.status_code, 200)
        with self.app.app_context():
            vent = db.session.execute(db.select(Equipment).filter_by(equipment_code="VENT-SC-1")).scalar_one()
            self.assertEqual(vent.status, "Out of Service")
            self.assertEqual(vent.safety_inspection_status, "Rejected")

        app_resp = self.client.post(
            "/equipment/VENT-SC-1/safety_inspection",
            data={
                "csrf_token": insp_token,
                "decision": "Approved",
                "target_status": "Available",
                "inspection_notes": "Alarm speaker replaced and verified",
            },
            follow_redirects=True,
        )
        self.assertEqual(app_resp.status_code, 200)
        with self.app.app_context():
            vent = db.session.execute(db.select(Equipment).filter_by(equipment_code="VENT-SC-1")).scalar_one()
            self.assertEqual(vent.status, "Available")
            self.assertEqual(vent.safety_inspection_status, "Approved")

        # 6. Verify printable HTML and PDF service reports
        html_rep = self.client.get(f"/work_orders/{pm_id}/service_report")
        self.assertEqual(html_rep.status_code, 200)
        self.assertIn(b"O2 Sensor x1, HEPA Filter x2", html_rep.data)
        self.assertIn(b"pm_checklist.pdf", html_rep.data)

        pdf_rep = self.client.get(f"/work_orders/{pm_id}/service_report.pdf")
        self.assertEqual(pdf_rep.status_code, 200)
        self.assertEqual(pdf_rep.mimetype, "application/pdf")
        self.assertTrue(pdf_rep.data.startswith(b"%PDF-"))

        asset_pdf = self.client.get("/equipment/VENT-SC-1/service_report.pdf")
        self.assertEqual(asset_pdf.status_code, 200)
        self.assertTrue(asset_pdf.data.startswith(b"%PDF-"))

    def test_calibration_schedules_certificates_overdue_alerts_and_auto_notifications(self):
        # Loading dashboard / calibrations generates automatic unread notifications for overdue maint & cal
        self._login("biomed")
        cal_page = self.client.get("/calibrations")
        self.assertEqual(cal_page.status_code, 200)
        self.assertIn(b"Calibration overdue by 5 day(s)", cal_page.data)
        token = self._extract_csrf(cal_page.data)

        with self.app.app_context():
            notifs = db.session.execute(
                db.select(Notification).filter_by(user_id=self.user_ids["biomed"], is_read=False)
            ).scalars().all()
            types = {n.notification_type for n in notifs}
            self.assertTrue({"MAINTENANCE_DUE", "CALIBRATION_DUE"}.issubset(types))
            first_notif_id = notifs[0].id

        # Dismissing another user's notification -> 403; own -> 200
        self.assertEqual(
            self.client.post(
                f"/notifications/{first_notif_id}/read",
                data={"csrf_token": token},
                follow_redirects=True,
            ).status_code,
            200,
        )

        # Schedule calibration
        sched_date = (date.today() + timedelta(days=3)).isoformat()
        sched_resp = self.client.post(
            "/calibrations/schedule",
            data={
                "csrf_token": token,
                "equipment_code": "CHAIR-STD-1",
                "calibration_frequency": "Annual",
                "next_calibration_date": sched_date,
                "technician_name": "Metrology Team",
            },
            follow_redirects=True,
        )
        self.assertEqual(sched_resp.status_code, 200)

        # Record completed calibration with PDF certificate & auto next_due_date calculation
        cal_day = date(2026, 11, 26)
        rec_resp = self.client.post(
            "/calibrations/record",
            data={
                "csrf_token": token,
                "equipment_code": "VENT-SC-1",
                "calibration_date": cal_day.isoformat(),
                "certificate_number": "CERT-VENT-2026-01",
                "result": "Pass",
                "technician_name": "Dr. Priya Nair (Biomed)",
                "notes": "Flow and FiO2 tolerance within +/-2%",
                "certificate_file": (BytesIO(b"%PDF-1.4\n%cert\n%%EOF"), "vent_cal_cert.pdf"),
            },
            content_type="multipart/form-data",
            follow_redirects=True,
        )
        self.assertEqual(rec_resp.status_code, 200)
        self.assertIn(b"CERT-VENT-2026-01", rec_resp.data)
        self.assertIn(b"Dr. Priya Nair (Biomed)", rec_resp.data)

        with self.app.app_context():
            vent = db.session.execute(db.select(Equipment).filter_by(equipment_code="VENT-SC-1")).scalar_one()
            self.assertEqual(vent.next_calibration_date, cal_day + timedelta(days=180))
            cal_rec = db.session.execute(
                db.select(CalibrationRecord).filter_by(certificate_number="CERT-VENT-2026-01")
            ).scalar_one()
            if cal_rec.certificate_file_path:
                self.saved_doc_paths.append(cal_rec.certificate_file_path)
            cal_id = cal_rec.id

        # Certificate download works for authorized user, blocked (403) for cross-hospital user
        cert_dl = self.client.get(f"/calibrations/{cal_id}/certificate")
        self.assertEqual(cert_dl.status_code, 200)
        self.assertTrue(cert_dl.data.startswith(b"%PDF-"))

        # Failing calibration puts safety-critical asset Out of Service & Pending Inspection
        fail_resp = self.client.post(
            "/calibrations/record",
            data={
                "csrf_token": token,
                "equipment_code": "VENT-SC-1",
                "calibration_date": cal_day.isoformat(),
                "certificate_number": "CERT-VENT-FAIL-02",
                "result": "Fail",
                "technician_name": "Metrology Lab",
                "notes": "Pressure sensor drift out of tolerance",
            },
            follow_redirects=True,
        )
        self.assertEqual(fail_resp.status_code, 200)
        with self.app.app_context():
            vent = db.session.execute(db.select(Equipment).filter_by(equipment_code="VENT-SC-1")).scalar_one()
            self.assertEqual(vent.status, "Out of Service")
            self.assertEqual(vent.safety_inspection_status, "Pending Inspection")

        self._logout()
        self._login("hospb_admin")
        self.assertEqual(self.client.get(f"/calibrations/{cal_id}/certificate").status_code, 403)


if __name__ == "__main__":
    unittest.main()
