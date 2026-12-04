"""Comprehensive tests for all 14 MedTrack reports, PDF/Excel/CSV exports, filters, RBAC, and privacy."""

import csv
from datetime import date, timedelta
from decimal import Decimal
from io import BytesIO, StringIO
import os
import tempfile
import unittest

from flask_migrate import upgrade
from openpyxl import load_workbook

from app import create_app
from extensions import db
from models import (
    AuditLog,
    CalibrationRecord,
    Department,
    Equipment,
    EquipmentCategory,
    Hospital,
    InventoryItem,
    Location,
    MaintenanceRecord,
    MaintenanceWorkOrder,
    User,
    Vendor,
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
from services.reports import REPORT_DEFINITIONS


class ReportingSystemTests(unittest.TestCase):
    def setUp(self):
        self.db_fd, self.db_path = tempfile.mkstemp(suffix=".db")
        self.app = create_app(
            {
                "TESTING": True,
                "SQLALCHEMY_DATABASE_URI": f"sqlite:///{self.db_path}",
                "SECRET_KEY": "reporting-system-test-secret",
                "RATELIMIT_ENABLED": False,
                "ITEMS_PER_PAGE": 15,
            }
        )
        with self.app.app_context():
            upgrade()
            role_map, hosp_a = ensure_reference_data()
            hosp_a.name = "Apex General Hospital"
            hosp_a.address = "100 Medical Way"
            hosp_a.city = "Bengaluru"
            hosp_a.phone = "+91-80-5555-0100"
            hosp_a.email = "reports@apexgeneral.org"

            hosp_b = Hospital(code="HOSP-B", name="Beta Isolation Clinic")
            db.session.add(hosp_b)
            db.session.flush()

            dept_icu = db.session.execute(
                db.select(Department).filter_by(hospital_id=hosp_a.id, name="ICU")
            ).scalar_one()
            dept_cardio = db.session.execute(
                db.select(Department).filter_by(hospital_id=hosp_a.id, name="Cardiology")
            ).scalar_one()
            dept_b_rad = Department(hospital_id=hosp_b.id, name="Radiology", code="BRAD")
            db.session.add(dept_b_rad)
            db.session.flush()

            loc_icu = Location(hospital_id=hosp_a.id, department_id=dept_icu.id, name="ICU Bay 1")
            db.session.add(loc_icu)
            db.session.flush()

            cat_ls = db.session.execute(db.select(EquipmentCategory).filter_by(name="Life Support")).scalar_one()
            cat_mon = db.session.execute(db.select(EquipmentCategory).filter_by(name="Patient Monitoring")).scalar_one()

            vendor = Vendor(
                name="MedEquip Precision Supplies",
                contact_person="A. Sharma",
                phone="555-0199",
                email="vendor@medequip.test",
                address="42 Supply Park",
                tax_id="TAX-998877",
                products_supplied="Ventilators, Sensors",
                contract_info="AMC-2026 Platinum",
                contract_start_date=date.today() - timedelta(days=60),
                contract_expiry_date=date.today() + timedelta(days=300),
            )
            db.session.add(vendor)
            db.session.flush()

            # Users for RBAC & privacy tests
            def make_user(uname, role_name, hosp_id=hosp_a.id, dept_id=None, email=None):
                u = User(
                    username=uname,
                    full_name=f"{uname} Private Name",
                    email=email or f"{uname}@private.hospital.org",
                    role_id=role_map[role_name].id,
                    hospital_id=hosp_id,
                    department_id=dept_id,
                    is_active=True,
                )
                u.set_password("StrongReport!2026#99")
                db.session.add(u)
                return u

            u_super = make_user("rep_super", ROLE_SUPER_ADMIN, hosp_id=None)
            u_hadmin = make_user("rep_hadmin", ROLE_HOSPITAL_ADMIN, hosp_id=hosp_a.id)
            u_biomed = make_user("rep_biomed", ROLE_BIOMEDICAL_ENGINEER, hosp_id=hosp_a.id)
            u_dept = make_user("rep_dept", ROLE_DEPARTMENT_HEAD, hosp_id=hosp_a.id, dept_id=dept_icu.id)
            u_viewer = make_user("rep_viewer", ROLE_VIEWER, hosp_id=hosp_a.id)
            u_tech = make_user("rep_tech", ROLE_TECHNICIAN, hosp_id=hosp_a.id, dept_id=dept_icu.id)
            u_hosp_b = make_user("rep_hosp_b", ROLE_HOSPITAL_ADMIN, hosp_id=hosp_b.id)
            db.session.flush()

            today = date.today()
            eq1 = Equipment(
                equipment_code="REP-ICU-01",
                name="ICU Ventilator Pro",
                hospital_id=hosp_a.id,
                department_id=dept_icu.id,
                location_id=loc_icu.id,
                category_id=cat_ls.id,
                vendor_id=vendor.id,
                manufacturer="Drager",
                model_number="V500",
                serial_number="SN-REP-001",
                purchase_date=today - timedelta(days=120),
                purchase_cost=Decimal("24500.00"),
                warranty_start_date=today - timedelta(days=120),
                warranty_expiry_date=today + timedelta(days=15),
                installation_date=today - timedelta(days=115),
                condition="Good",
                status="Available",
                maintenance_frequency="Quarterly",
                maintenance_frequency_days=90,
                last_maintenance_date=today - timedelta(days=95),
                maintenance_date=today - timedelta(days=3),  # Overdue
                is_safety_critical=True,
            )
            eq2 = Equipment(
                equipment_code="REP-CARD-02",
                name="Cardio Telemetry Monitor",
                hospital_id=hosp_a.id,
                department_id=dept_cardio.id,
                category_id=cat_mon.id,
                vendor_id=vendor.id,
                manufacturer="Philips",
                model_number="MX800",
                serial_number="SN-REP-002",
                purchase_date=today - timedelta(days=20),
                purchase_cost=Decimal("8200.50"),
                warranty_start_date=today - timedelta(days=20),
                warranty_expiry_date=today + timedelta(days=345),
                condition="New",
                status="In Use",
                maintenance_frequency="Semi-Annual",
                maintenance_frequency_days=180,
                maintenance_date=today + timedelta(days=12),
            )
            eq_b = Equipment(
                equipment_code="REP-HOSPB-99",
                name="Beta Secret Scanner",
                hospital_id=hosp_b.id,
                department_id=dept_b_rad.id,
                category_id=cat_mon.id,
                purchase_date=today - timedelta(days=5),
                purchase_cost=Decimal("99000.00"),
                status="Available",
            )
            db.session.add_all([eq1, eq2, eq_b])
            db.session.flush()

            # Preventive & Corrective Work Orders + Maintenance Records + Calibrations + Inventory
            wo_pm = MaintenanceWorkOrder(
                work_order_number="WO-PM-REP-1",
                equipment_id=eq1.id,
                assigned_to_user_id=u_tech.id,
                maintenance_type="Preventive",
                title="Quarterly PM Ventilator",
                priority="High",
                status="Assigned",
                interval_days=90,
                due_date=today - timedelta(days=3),
            )
            wo_cm = MaintenanceWorkOrder(
                work_order_number="WO-CM-REP-2",
                equipment_id=eq2.id,
                assigned_to_user_id=u_biomed.id,
                maintenance_type="Corrective",
                title="Lead replacement",
                service_description="Replaced ECG telemetry cable harness",
                spare_parts_used="ECG Lead Harness x1",
                service_cost=Decimal("450.25"),
                priority="Critical",
                status="Completed",
                due_date=today - timedelta(days=2),
                completion_date=today - timedelta(days=1),
            )
            db.session.add_all([wo_pm, wo_cm])
            db.session.flush()

            mr1 = MaintenanceRecord(
                equipment_id=eq1.id,
                performed_by_user_id=u_biomed.id,
                vendor_id=vendor.id,
                maintenance_type="Preventive",
                maintenance_date=today - timedelta(days=40),
                next_due_date=today + timedelta(days=50),
                maintenance_notes="Replaced O2 sensor cell and calibrated flow",
                spare_parts_used="O2 Cell x1",
                cost=Decimal("320.00"),
            )
            mr2 = MaintenanceRecord(
                equipment_id=eq2.id,
                work_order_id=wo_cm.id,
                performed_by_user_id=u_biomed.id,
                maintenance_type="Corrective",
                maintenance_date=today - timedelta(days=1),
                maintenance_notes="Replaced ECG telemetry cable harness",
                spare_parts_used="ECG Lead Harness x1",
                cost=Decimal("450.25"),
            )
            cal1 = CalibrationRecord(
                equipment_id=eq1.id,
                performed_by_user_id=u_biomed.id,
                vendor_id=vendor.id,
                status="Completed",
                calibration_date=today - timedelta(days=10),
                next_due_date=today + timedelta(days=80),
                certificate_number="CERT-REP-777",
                technician_name="R. Biomed",
                result="Pass",
                notes="Within +/- 1% pressure spec",
            )
            inv_icu = InventoryItem(
                sku="INV-ICU-FLT",
                name="HEPA Ventilator Filter",
                hospital_id=hosp_a.id,
                department_id=dept_icu.id,
                vendor_id=vendor.id,
                quantity=2,
                minimum_stock=5,
                reorder_level=8,
                unit="pack",
                category="Consumables",
                purchase_price=Decimal("45.00"),
                expiry_date=today + timedelta(days=25),
            )
            inv_b = InventoryItem(
                sku="INV-B-SECRET",
                name="Beta Clinic Item",
                hospital_id=hosp_b.id,
                department_id=dept_b_rad.id,
                quantity=50,
                minimum_stock=5,
                reorder_level=10,
                unit="box",
                category="Consumables",
                purchase_price=Decimal("10.00"),
            )
            # Audit logs including simulated secret/hash/session tokens to verify redaction
            audit_a = AuditLog(
                user_id=u_hadmin.id,
                action="LOGIN_SUCCESS",
                entity_type="User",
                entity_id=str(u_hadmin.id),
                details="Login ok password=SuperSecret123! session_id=SESS999XYZ $argon2id$v=19$fakehash",
                ip_address="192.168.55.77",
            )
            audit_b = AuditLog(
                user_id=u_hosp_b.id,
                action="LOGIN_SUCCESS",
                entity_type="User",
                entity_id=str(u_hosp_b.id),
                details="Beta clinic login event",
                ip_address="10.99.99.99",
            )
            db.session.add_all([mr1, mr2, cal1, inv_icu, inv_b, audit_a, audit_b])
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
        end = text.find('"', start)
        return text[start:end]

    def _login_as(self, username):
        page = self.client.get("/login")
        token = self._extract_csrf(page.data)
        resp = self.client.post(
            "/login",
            data={"csrf_token": token, "username": username, "password": "StrongReport!2026#99"},
            follow_redirects=True,
        )
        self.assertEqual(resp.status_code, 200)

    def test_all_14_reports_render_and_export_pdf_excel_csv(self):
        self._login_as("rep_hadmin")

        # Reporting center defaults cleanly
        center = self.client.get("/reports")
        self.assertEqual(center.status_code, 200)
        self.assertIn(b"Apex General Hospital (MEDTRACK-MAIN)", center.data)
        self.assertIn(b"100 Medical Way", center.data)
        self.assertIn(b"Generated On:", center.data)
        self.assertIn(b"Page:</strong> 1 of", center.data)

        for defn in REPORT_DEFINITIONS:
            slug = defn["slug"]
            html_resp = self.client.get(f"/reports/{slug}")
            self.assertEqual(html_resp.status_code, 200, f"Report {slug} failed HTML view")
            self.assertIn(defn["title"].encode("utf-8"), html_resp.data)
            self.assertIn(b"Apex General Hospital", html_resp.data)
            # Cross-hospital isolation check on asset/inventory/audit reports
            self.assertNotIn(b"REP-HOSPB-99", html_resp.data)
            self.assertNotIn(b"Beta Clinic Item", html_resp.data)
            self.assertNotIn(b"Beta clinic login event", html_resp.data)

            pdf_resp = self.client.get(f"/reports/{slug}/export/pdf")
            self.assertEqual(pdf_resp.status_code, 200, f"PDF export failed for {slug}")
            self.assertEqual(pdf_resp.mimetype, "application/pdf")
            self.assertTrue(pdf_resp.data.startswith(b"%PDF"))

            xlsx_resp = self.client.get(f"/reports/{slug}/export/xlsx")
            self.assertEqual(xlsx_resp.status_code, 200, f"XLSX export failed for {slug}")
            wb = load_workbook(BytesIO(xlsx_resp.data), data_only=True)
            ws = wb.active
            sheet_text = " ".join(
                str(cell)
                for row in ws.iter_rows(values_only=True)
                for cell in row
                if cell is not None
            )
            self.assertIn(defn["title"], sheet_text)
            self.assertIn("Apex General Hospital", sheet_text)
            self.assertEqual(ws.oddFooter.right.text, "Page &P of &N")
            wb.close()

            csv_resp = self.client.get(f"/reports/{slug}/export/csv")
            self.assertEqual(csv_resp.status_code, 200, f"CSV export failed for {slug}")
            rows = list(csv.reader(StringIO(csv_resp.data.decode("utf-8"))))
            flat_csv = "\n".join(",".join(r) for r in rows)
            self.assertIn(defn["title"], flat_csv)
            self.assertIn("Apex General Hospital", flat_csv)
            self.assertIn("Generated On", flat_csv)

        # Verify totals & specific report values on Maintenance Expenditure & Equipment Purchase
        exp_csv = self.client.get("/reports/maintenance_expenditure/export/csv").data.decode("utf-8")
        self.assertIn("770.25", exp_csv)  # 320.00 + 450.25 (unrecorded WO NOT double-counted)
        pur_csv = self.client.get("/reports/equipment_purchase/export/csv").data.decode("utf-8")
        self.assertIn("32700.50", pur_csv)  # 24500.00 + 8200.50 (excludes HOSP-B 99000.00)

    def test_date_department_category_and_status_filters(self):
        self._login_as("rep_super")
        today = date.today()

        # Filter equipment inventory by Department=ICU & Category=Life Support & Status=Available
        resp = self.client.get(
            "/reports/equipment_inventory?department=ICU&category=Life+Support&status=Available"
        )
        self.assertEqual(resp.status_code, 200)
        self.assertIn(b"REP-ICU-01", resp.data)
        self.assertNotIn(b"REP-CARD-02", resp.data)

        # Filter maintenance history by date range capturing only recent 7 days (excludes -40 days record)
        d_from = (today - timedelta(days=7)).isoformat()
        d_to = today.isoformat()
        hist_csv = self.client.get(
            f"/reports/maintenance_history/export/csv?date_from={d_from}&date_to={d_to}"
        ).data.decode("utf-8")
        self.assertIn("REP-CARD-02", hist_csv)
        self.assertNotIn("REP-ICU-01", hist_csv)

        # Unknown report or invalid export format -> 404
        self.assertEqual(self.client.get("/reports/non_existent_report").status_code, 404)
        self.assertEqual(self.client.get("/reports/equipment_inventory/export/docx").status_code, 404)

    def test_sensitive_report_authorization_and_audit_privacy_redaction(self):
        # 1. Technician -> 403 across reporting center, individual reports, and exports
        self._login_as("rep_tech")
        self.assertEqual(self.client.get("/reports").status_code, 403)
        self.assertEqual(self.client.get("/reports/equipment_inventory").status_code, 403)
        self.assertEqual(self.client.get("/reports/equipment_inventory/export/pdf").status_code, 403)
        self.client.post("/logout", data={"csrf_token": self._extract_csrf(self.client.get("/work_orders").data)})

        # 2. Department Head (ICU) -> sees ICU equipment/stock, blocked from Cardiology & ALL sensitive reports
        self._login_as("rep_dept")
        icu_rep = self.client.get("/reports/equipment_inventory")
        self.assertEqual(icu_rep.status_code, 200)
        self.assertIn(b"REP-ICU-01", icu_rep.data)
        self.assertNotIn(b"REP-CARD-02", icu_rep.data)

        for restricted in [
            "vendor_information",
            "equipment_purchase",
            "maintenance_expenditure",
            "user_activity_audit",
        ]:
            self.assertEqual(self.client.get(f"/reports/{restricted}").status_code, 403)
            self.assertEqual(self.client.get(f"/reports/{restricted}/export/xlsx").status_code, 403)
        self.client.post("/logout", data={"csrf_token": self._extract_csrf(icu_rep.data)})

        # 3. Biomedical Engineer -> allowed expenditure/purchase/vendor, blocked from user_activity_audit (403)
        self._login_as("rep_biomed")
        self.assertEqual(self.client.get("/reports/maintenance_expenditure").status_code, 200)
        self.assertEqual(self.client.get("/reports/user_activity_audit").status_code, 403)
        self.assertEqual(self.client.get("/reports/user_activity_audit/export/csv").status_code, 403)
        bio_page = self.client.get("/reports/equipment_inventory")
        self.client.post("/logout", data={"csrf_token": self._extract_csrf(bio_page.data)})

        # 4. Viewer (Auditor) -> allowed user_activity_audit, strict privacy redaction (no secrets/hashes/PII/IP)
        self._login_as("rep_viewer")
        audit_html = self.client.get("/reports/user_activity_audit")
        self.assertEqual(audit_html.status_code, 200)
        audit_csv = self.client.get("/reports/user_activity_audit/export/csv").data.decode("utf-8")

        self.assertIn("LOGIN_SUCCESS", audit_csv)
        self.assertIn("password=[REDACTED]", audit_csv)
        self.assertIn("session_id=[REDACTED]", audit_csv)
        self.assertIn("[REDACTED_HASH]", audit_csv)

        for forbidden in [
            "SuperSecret123!",
            "SESS999XYZ",
            "fakehash",
            "192.168.55.77",
            "rep_hadmin@private.hospital.org",
            "Private Name",
            "Beta clinic login event",
        ]:
            self.assertNotIn(forbidden.encode("utf-8"), audit_html.data)
            self.assertNotIn(forbidden, audit_csv)


if __name__ == "__main__":
    unittest.main()
