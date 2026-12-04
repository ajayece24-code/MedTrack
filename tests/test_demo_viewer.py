"""Phase 12A tests specifically verifying demo_viewer dashboard, read-only permissions, and isolation."""

from datetime import date, timedelta
import json
import os
import re
import tempfile
import unittest

from flask_migrate import upgrade
import sqlalchemy as sa

from app import create_app
from extensions import db
from models import (
    AuditLog,
    Department,
    DepartmentPermission,
    Equipment,
    Hospital,
    InventoryItem,
    MaintenanceWorkOrder,
    Role,
    User,
)
from seed import ensure_reference_data
from seed_demo import seed_demo_data


class DemoViewerDashboardAndSecurityTests(unittest.TestCase):
    def setUp(self):
        self.db_fd, self.db_path = tempfile.mkstemp(suffix=".db")
        self.demo_pw = "DemoViewer!Test2026#99"
        self.app = create_app(
            {
                "TESTING": True,
                "SQLALCHEMY_DATABASE_URI": f"sqlite:///{self.db_path}",
                "SECRET_KEY": "demo-viewer-test-secret-key-32ch!",
                "RATELIMIT_ENABLED": False,
                "ITEMS_PER_PAGE": 15,
            }
        )
        with self.app.app_context():
            upgrade()
            ensure_reference_data()
            seed_demo_data(self.demo_pw)

            # Create an isolated second hospital asset & inventory item that demo_viewer MUST NOT see
            other_hosp = Hospital(code="OTHER-HOSP-ISO", name="External Isolation Clinic")
            db.session.add(other_hosp)
            db.session.flush()
            other_dept = Department(hospital_id=other_hosp.id, name="Oncology", code="EXT-ONC")
            db.session.add(other_dept)
            db.session.flush()
            other_eq = Equipment(
                equipment_code="EXT-HOSP-999",
                name="External Secret Linac",
                hospital_id=other_hosp.id,
                department_id=other_dept.id,
                status="Available",
                condition="Good",
            )
            other_inv = InventoryItem(
                sku="EXT-INV-999",
                name="External Clinic Supply",
                hospital_id=other_hosp.id,
                department_id=other_dept.id,
                quantity=10,
                minimum_stock=2,
                reorder_level=4,
                unit="unit",
            )
            secret_audit = AuditLog(
                user_id=None,
                action="TEST_PROBE",
                entity_type="System",
                entity_id="0",
                details="Audit event token=RawSecretToken123 password=HiddenPw!",
                ip_address="203.0.113.42",
            )
            db.session.add_all([other_eq, other_inv, secret_audit])
            db.session.commit()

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
        token = self._extract_csrf(page.data)
        resp = self.client.post(
            "/login",
            data={"csrf_token": token, "username": username, "password": self.demo_pw},
            follow_redirects=True,
        )
        self.assertEqual(resp.status_code, 200)
        return resp

    def test_demo_viewer_dashboard_stats_equipment_maintenance_search_and_reports(self):
        # 1. Successful login -> lands on dedicated Read-Only Viewer Dashboard
        dash = self._login("demo_viewer")
        html = dash.data.decode("utf-8")
        self.assertIn("Viewer Dashboard (Read-Only)", html)
        self.assertIn("Read-Only Portal", html)
        self.assertIn("MedTrack Multi-Speciality Hospital", html)

        # Viewer sidebar & no write/admin actions exposed
        self.assertIn('id="viewerSidebarMenu"', html)
        self.assertNotIn("+ Add Equipment", html)
        self.assertNotIn('href="/equipment/import"', html)
        self.assertNotIn('href="/admin/users"', html)
        self.assertNotIn('href="/hospital/"', html)
        self.assertNotIn('href="/messages"', html)
        self.assertNotIn("Mark All Read", html)

        # 2. All 11 required KPI labels + live Chart.js JSON payload from DB
        for label in [
            "Total Equipment",
            "Available",
            "In Use",
            "Under Maint.",
            "Out of Service",
            "Missing",
            "Retired",
            "Overdue Maintenance",
            "Upcoming Calibration",
            "Expiring Warranties",
            "Low-Stock Inventory",
        ]:
            self.assertIn(label, html)

        self.assertIn("viewer-chart-box", html)
        self.assertIn('data-viewer-chart="1"', html)
        chart_match = re.search(r'<script type="application/json" id="dashboardChartData">(.*?)</script>', html, re.S)
        self.assertIsNotNone(chart_match)
        charts = json.loads(chart_match.group(1))
        self.assertEqual(sum(charts["status"]["values"]), 50)
        self.assertEqual(sum(charts["department"]["values"]), 50)

        # 3. Equipment listing, total count & cross-hospital isolation
        self.assertIn("Total matching records:", html)
        self.assertIn("50 Matching Asset(s)", html)
        self.assertIn("DEMO-EQ-001", html)
        self.assertIn("ICU Mechanical Ventilator A1", html)
        self.assertNotIn("EXT-HOSP-999", html)
        self.assertNotIn("External Secret Linac", html)

        # Compact Recent Maintenance Preview + Report Shortcuts on main dashboard
        self.assertIn("Recent Maintenance Preview", html)
        self.assertIn("Latest 5 events", html)
        self.assertIn("Quick Report Shortcuts", html)
        self.assertIn("Full Report Center", html)
        self.assertIn("[DEMO]", html)

        # 4. Dedicated /viewer/dashboard & /viewer/maintenance full history pages
        vd = self.client.get("/viewer/dashboard")
        self.assertEqual(vd.status_code, 200)
        self.assertIn(b"Authorized Equipment Directory", vd.data)

        vm = self.client.get("/viewer/maintenance")
        self.assertEqual(vm.status_code, 200)
        self.assertIn(b"Full Maintenance History", vm.data)
        self.assertIn(b"Total matching maintenance records:", vm.data)
        self.assertNotIn(b"EXT-HOSP-999", vm.data)

        # Maintenance filters (search + type) work cleanly
        vm_filt = self.client.get("/viewer/maintenance?type=Preventive&department=ICU")
        self.assertEqual(vm_filt.status_code, 200)
        self.assertIn(b"Preventive", vm_filt.data)

        # 5. Search (by ID, name, serial #) and filters + scoped CSV/XLSX exports
        sn_resp = self.client.get("/dashboard?q=DEMO-SN-0001")
        self.assertEqual(sn_resp.status_code, 200)
        self.assertIn(b"DEMO-EQ-001", sn_resp.data)
        self.assertIn(b"1 Matching Asset(s)", sn_resp.data)

        search_resp = self.client.get("/dashboard?q=Ventilator&department=ICU")
        self.assertEqual(search_resp.status_code, 200)
        self.assertIn(b"DEMO-EQ-001", search_resp.data)
        self.assertNotIn(b"DEMO-EQ-020", search_resp.data)

        csv_filt = self.client.get("/equipment/export/csv?department=ICU&status=Available")
        self.assertEqual(csv_filt.status_code, 200)
        csv_text = csv_filt.data.decode("utf-8")
        self.assertIn("DEMO-EQ-002", csv_text)
        self.assertNotIn("EXT-HOSP-999", csv_text)
        self.assertNotIn("Cardiology", csv_text)

        xlsx_filt = self.client.get("/equipment/export/xlsx?department=ICU")
        self.assertEqual(xlsx_filt.status_code, 200)

        status_resp = self.client.get("/dashboard?status=Out+of+Service")
        self.assertEqual(status_resp.status_code, 200)
        self.assertIn(b"Out of Service", status_resp.data)

        empty_resp = self.client.get("/dashboard?q=NONEXISTENT_DEVICE_XYZ_999")
        self.assertEqual(empty_resp.status_code, 200)
        self.assertIn(b"No equipment records found matching your current filters", empty_resp.data)

        # 6. Equipment details open cleanly in Read-Only mode without write forms
        details = self.client.get("/equipment_details/DEMO-EQ-001")
        self.assertEqual(details.status_code, 200)
        self.assertIn(b"Read-Only Portal", details.data)
        self.assertIn(b"ICU Mechanical Ventilator A1", details.data)
        self.assertNotIn(b"Edit Equipment", details.data)
        self.assertNotIn(b"Delete Equipment", details.data)
        self.assertNotIn(b"Add Maintenance Record", details.data)

        # 7. Authorized reports & audit logs accessible with privacy redaction
        self.assertEqual(self.client.get("/reports").status_code, 200)
        self.assertEqual(self.client.get("/reports/equipment_inventory").status_code, 200)
        self.assertEqual(self.client.get("/reports/maintenance_history").status_code, 200)
        self.assertEqual(self.client.get("/report").status_code, 200)

        audit_resp = self.client.get("/admin/audit_logs")
        self.assertEqual(audit_resp.status_code, 200)
        self.assertNotIn(b"203.0.113.42", audit_resp.data)
        self.assertNotIn(b"RawSecretToken123", audit_resp.data)
        self.assertNotIn(b"HiddenPw!", audit_resp.data)

    def test_demo_viewer_backend_denies_all_mutations_and_unauthorized_urls(self):
        dash = self._login("demo_viewer")
        token = self._extract_csrf(dash.data)

        with self.app.app_context():
            wo_id = db.session.execute(
                db.select(MaintenanceWorkOrder.id).filter_by(work_order_number="DEMO-WO-001")
            ).scalar_one()
            inv_id = db.session.execute(
                db.select(InventoryItem.id).filter_by(sku="DEMO-INV-001")
            ).scalar_one()
            eq = db.session.execute(
                db.select(Equipment).filter_by(equipment_code="DEMO-EQ-001")
            ).scalar_one()
            vendor_id = eq.vendor_id

        # Unauthorized GET URLs
        for forbidden_get in [
            "/equipment",
            "/edit_equipment/DEMO-EQ-001",
            "/equipment/import",
            "/equipment_details/EXT-HOSP-999",
            "/hospital/",
            "/hospital/departments",
            "/hospital/locations",
            "/hospital/assignments",
            "/hospital/permissions",
            "/admin/users",
            "/messages",
        ]:
            resp = self.client.get(forbidden_get)
            self.assertEqual(resp.status_code, 403, f"Expected 403 for GET {forbidden_get}, got {resp.status_code}")

        # All mutating POST URLs denied with 403
        for forbidden_post in [
            "/equipment",
            "/edit_equipment/DEMO-EQ-001",
            "/delete_equipment/DEMO-EQ-001",
            "/retire_equipment/DEMO-EQ-001",
            "/equipment/import",
            "/add_maintenance/DEMO-EQ-001",
            "/equipment_details/DEMO-EQ-001/add_calibration",
            "/calibrations/schedule",
            "/calibrations/record",
            "/work_orders/create",
            f"/work_orders/{wo_id}",
            f"/work_orders/{wo_id}/update_status",
            f"/work_orders/{wo_id}/documents",
            "/inventory/create",
            f"/inventory/{inv_id}",
            f"/inventory/{inv_id}/purchase",
            f"/inventory/{inv_id}/consume",
            f"/inventory/{inv_id}/adjust",
            f"/inventory/{inv_id}/move",
            "/vendors/create",
            f"/vendors/{vendor_id}",
            f"/vendors/{vendor_id}/toggle",
            "/hospital/departments/create",
            "/hospital/assignments/assign",
            "/admin/users/create",
            "/notifications/mark_all_read",
        ]:
            resp = self.client.post(forbidden_post, data={"csrf_token": token})
            self.assertEqual(resp.status_code, 403, f"Expected 403 for POST {forbidden_post}, got {resp.status_code}")

        # Unsupported HTTP methods denied cleanly with 405
        for method in ("put", "patch", "delete"):
            resp = getattr(self.client, method)("/dashboard", data={"csrf_token": token})
            self.assertEqual(resp.status_code, 405)
            resp2 = getattr(self.client, method)("/delete_equipment/DEMO-EQ-001", data={"csrf_token": token})
            self.assertEqual(resp2.status_code, 405)

    def test_demo_viewer_department_restriction_and_other_roles_unchanged(self):
        # Configure explicit ICU-only department restriction on demo_viewer
        with self.app.app_context():
            viewer = db.session.execute(db.select(User).filter_by(username="demo_viewer")).scalar_one()
            icu_dept = db.session.execute(
                db.select(Department).filter_by(hospital_id=viewer.hospital_id, name="ICU")
            ).scalar_one()
            db.session.add(
                DepartmentPermission(
                    user_id=viewer.id,
                    department_id=icu_dept.id,
                    can_view=True,
                    can_edit_equipment=False,
                    can_manage_maintenance=False,
                )
            )
            db.session.commit()

            # Find a Cardiology asset that demo_viewer must NOT see under ICU restriction
            cardio_eq = db.session.execute(
                db.select(Equipment)
                .join(Department)
                .filter(Equipment.hospital_id == viewer.hospital_id, Department.name == "Cardiology")
            ).scalars().first()
            cardio_code = cardio_eq.equipment_code

        dash = self._login("demo_viewer")
        self.assertIn(b"DEMO-EQ-001", dash.data)
        self.assertNotIn(cardio_code.encode("utf-8"), dash.data)
        self.assertEqual(self.client.get(f"/equipment_details/{cardio_code}").status_code, 403)
        self.client.post("/logout", data={"csrf_token": self._extract_csrf(dash.data)})

        # Verify demo_hospadmin & demo_tech existing behavior remains completely unchanged
        admin_dash = self._login("demo_hospadmin")
        self.assertEqual(admin_dash.status_code, 200)
        self.assertIn(b"Monthly Maintenance Expenses", admin_dash.data)
        self.assertIn(b"Notification History", admin_dash.data)
        self.assertNotIn(b"Read-Only Portal", admin_dash.data)
        self.assertEqual(self.client.get("/reports/equipment_purchase").status_code, 200)
        self.client.post("/logout", data={"csrf_token": self._extract_csrf(admin_dash.data)})

        tech_login = self._login("demo_tech")
        self.assertEqual(tech_login.status_code, 200)
        self.assertEqual(self.client.get("/work_orders").status_code, 200)
        self.assertEqual(self.client.get("/reports").status_code, 403)

    def test_phase12c_viewer_portal_refinements(self):
        from models import Notification
        from security import ROLE_HOSPITAL_ADMIN

        dash = self._login("demo_viewer")
        dash_html = dash.data.decode("utf-8")
        csrf_tok = self._extract_csrf(dash.data)

        # 1. Unified sidebar + breadcrumbs present across all Viewer pages
        for route in [
            "/viewer/dashboard",
            "/equipment_details/DEMO-EQ-001",
            "/viewer/maintenance",
            "/calibrations",
            "/inventory",
            "/reports",
            "/admin/audit_logs",
            "/change_password",
        ]:
            resp = self.client.get(route)
            self.assertEqual(resp.status_code, 200, f"GET {route} failed")
            page_html = resp.data.decode("utf-8")
            self.assertIn('id="viewerSidebarMenu"', page_html)
            self.assertIn('aria-label="breadcrumb"', page_html)
            self.assertIn("Read-Only Portal", page_html)

        # 2. Calibration 30-day parity between Dashboard KPI & /calibrations
        cal_page = self.client.get("/calibrations")
        cal_html = cal_page.data.decode("utf-8")
        self.assertIn("30-day alert window", cal_html)
        m_cal = re.search(
            r"Showing overdue items plus calibrations due within the next 30 days \(matches Dashboard total: (\d+)\)",
            cal_html,
        )
        self.assertIsNotNone(m_cal)
        total_cal_alerts = int(m_cal.group(1))
        self.assertGreater(total_cal_alerts, 0)
        m_ov = re.search(r"Overdue \((\d+)\)", cal_html)
        m_up = re.search(r"Upcoming \((\d+)\)", cal_html)
        self.assertIsNotNone(m_ov)
        self.assertIsNotNone(m_up)
        self.assertEqual(int(m_ov.group(1)) + int(m_up.group(1)), total_cal_alerts)

        # Calibration filtering works cleanly
        self.assertEqual(self.client.get("/calibrations?alert_filter=overdue").status_code, 200)
        self.assertEqual(self.client.get("/calibrations?alert_filter=upcoming").status_code, 200)

        # 3. Equipment Details: discrepancy notice (real DB state, no fabricated records),
        #    historical inspection separation, QR & Service PDF exports
        with self.app.app_context():
            eq_obj = db.session.execute(
                db.select(Equipment).filter_by(equipment_code="DEMO-EQ-001")
            ).scalar_one()
            eq_obj.last_maintenance_date = date(2025, 1, 15)
            eq_obj.warranty_expiry_date = date.today() + timedelta(days=20)
            eq_obj.maintenance_date = date.today() - timedelta(days=5)
            db.session.commit()

        det_resp = self.client.get("/equipment_details/DEMO-EQ-001")
        det_html = det_resp.data.decode("utf-8")
        self.assertIn("Maintenance Record Date Discrepancy", det_html)
        self.assertIn("20 day(s) remaining", det_html)
        self.assertIn("Maintenance overdue by 5 day(s)", det_html)
        self.assertIn("Safety Classification &amp; Historical Clearance", det_html)
        self.assertEqual(self.client.get("/equipment/DEMO-EQ-001/qr.png?download=1").status_code, 200)
        self.assertEqual(self.client.get("/equipment/DEMO-EQ-001/service_report.pdf").status_code, 200)

        # 4. Maintenance history separates Outcome column cleanly
        vm_resp = self.client.get("/viewer/maintenance")
        vm_html = vm_resp.data.decode("utf-8")
        self.assertIn("Outcome", vm_html)
        self.assertIn('href="/equipment_details/DEMO-EQ-', vm_html)

        # 5. Inventory: Viewer gets "View Details", no mutating controls, no GET notification writes
        with self.app.app_context():
            before_notifs = db.session.execute(db.select(sa.func.count(Notification.id))).scalar_one()
        inv_resp = self.client.get("/inventory")
        inv_html = inv_resp.data.decode("utf-8")
        self.assertEqual(inv_resp.status_code, 200)
        self.assertIn("View Details", inv_html)
        self.assertNotIn("Restock / View", inv_html)
        self.assertNotIn("Manage Stock", inv_html)
        with self.app.app_context():
            after_notifs = db.session.execute(db.select(sa.func.count(Notification.id))).scalar_one()
        self.assertEqual(before_notifs, after_notifs)

        with self.app.app_context():
            first_inv = db.session.execute(db.select(InventoryItem).order_by(InventoryItem.id)).scalars().first()
        inv_det = self.client.get(f"/inventory/{first_inv.id}")
        self.assertEqual(inv_det.status_code, 200)
        self.assertIn(b"Item Specifications &amp; Stock Policy", inv_det.data)

        # 6. Reporting Center: 11 authorized + 3 financial/vendor reports blocked with 403
        rep_resp = self.client.get("/reports")
        rep_html = rep_resp.data.decode("utf-8")
        self.assertIn("11/14", rep_html)
        self.assertIn("Restricted Financial / Vendor (3)", rep_html)
        for blocked_slug in ("equipment_purchase", "maintenance_expenditure", "vendor_information"):
            self.assertEqual(self.client.get(f"/reports/{blocked_slug}").status_code, 403)
            self.assertEqual(self.client.get(f"/reports/{blocked_slug}/export/pdf").status_code, 403)
            self.assertEqual(self.client.get(f"/reports/{blocked_slug}/export/csv").status_code, 403)
            self.assertEqual(self.client.get(f"/reports/{blocked_slug}/export/xlsx").status_code, 403)
        self.assertEqual(self.client.get("/reports/equipment_inventory/export/csv").status_code, 200)

        # 7. Audit Logs filtering & Viewer privacy redaction
        al_filtered = self.client.get("/admin/audit_logs?action=LOGIN_SUCCESS")
        self.assertEqual(al_filtered.status_code, 200)
        al_html = al_filtered.data.decode("utf-8")
        self.assertIn("Event(s)", al_html)
        self.assertIn("UTC", al_html)
        self.assertNotIn("203.0.113.42", al_html)

        # 8. Profile & self-service Password Security + block privilege escalation
        prof_resp = self.client.get("/change_password")
        prof_html = prof_resp.data.decode("utf-8")
        self.assertIn("Account Profile", prof_html)
        self.assertIn("demo_viewer", prof_html)
        self.assertNotIn("argon2", prof_html.lower())

        # Viewer cannot escalate role/hospital via admin endpoints or extra form fields on /change_password
        with self.app.app_context():
            viewer_id = db.session.execute(db.select(User.id).filter_by(username="demo_viewer")).scalar_one()
            orig_hosp_id = db.session.execute(db.select(User.hospital_id).filter_by(id=viewer_id)).scalar_one()
            hosp_admin_role = db.session.execute(db.select(Role).filter_by(name=ROLE_HOSPITAL_ADMIN)).scalar_one()

        self.assertEqual(
            self.client.post(
                f"/admin/users/{viewer_id}/toggle_active",
                data={"csrf_token": csrf_tok},
            ).status_code,
            403,
        )
        pw_ok = self.client.post(
            "/change_password",
            data={
                "csrf_token": csrf_tok,
                "current_password": self.demo_pw,
                "new_password": "ViewerNewStrong#2026!",
                "confirm_password": "ViewerNewStrong#2026!",
                "role_id": hosp_admin_role.id,
                "hospital_id": 9999,
            },
            follow_redirects=False,
        )
        self.assertEqual(pw_ok.status_code, 302)
        with self.app.app_context():
            updated_viewer = db.session.execute(db.select(User).filter_by(username="demo_viewer")).scalar_one()
            self.assertEqual(updated_viewer.role.name, "Viewer")
            self.assertEqual(updated_viewer.hospital_id, orig_hosp_id)
            self.assertTrue(updated_viewer.verify_password("ViewerNewStrong#2026!"))


if __name__ == "__main__":
    unittest.main()
