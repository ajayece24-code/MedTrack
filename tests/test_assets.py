"""Comprehensive tests for the Hospital Asset Management module (22 fields & 15 features)."""

from datetime import date, timedelta
from decimal import Decimal
from io import BytesIO
import os
import re
import tempfile
import unittest

from flask_migrate import upgrade
from openpyxl import Workbook, load_workbook
from PIL import Image

from app import create_app
from extensions import db
from models import (
    Department,
    DepartmentPermission,
    Equipment,
    EquipmentAssignment,
    EquipmentCategory,
    EquipmentHistory,
    Hospital,
    Location,
    MaintenanceRecord,
    User,
    Vendor,
)
from security import (
    ROLE_BIOMEDICAL_ENGINEER,
    ROLE_DEPARTMENT_HEAD,
    ROLE_HOSPITAL_ADMIN,
    ROLE_TECHNICIAN,
    ROLE_VIEWER,
)
from seed import ensure_reference_data
from services.assets import remove_equipment_image


class AssetManagementTests(unittest.TestCase):
    def setUp(self):
        self.db_fd, self.db_path = tempfile.mkstemp(suffix=".db")
        self.uploaded_rel_paths = []
        self.app = create_app(
            {
                "TESTING": True,
                "SQLALCHEMY_DATABASE_URI": f"sqlite:///{self.db_path}",
                "SECRET_KEY": "asset-module-test-secret",
                "RATELIMIT_ENABLED": False,
                "ITEMS_PER_PAGE": 10,
            }
        )
        with self.app.app_context():
            upgrade()
            role_map, hosp_a = ensure_reference_data()
            hosp_b = Hospital(code="HOSP-B", name="West Clinic", city="Pune")
            db.session.add(hosp_b)
            db.session.flush()

            self.hosp_a_id = hosp_a.id
            self.hosp_b_id = hosp_b.id

            dept_icu = db.session.execute(
                db.select(Department).filter_by(hospital_id=hosp_a.id, name="ICU")
            ).scalar_one()
            dept_cardio = db.session.execute(
                db.select(Department).filter_by(hospital_id=hosp_a.id, name="Cardiology")
            ).scalar_one()
            dept_b_er = Department(hospital_id=hosp_b.id, name="Emergency", code="EMER-B")
            db.session.add(dept_b_er)
            db.session.flush()

            self.dept_icu_id = dept_icu.id
            self.dept_cardio_id = dept_cardio.id
            self.dept_b_er_id = dept_b_er.id

            loc1 = Location(
                hospital_id=hosp_a.id,
                department_id=dept_icu.id,
                code="ICU-B1",
                name="ICU Bay 1",
                location_type="ICU Bay",
                room_number="201",
                is_active=True,
            )
            loc2 = Location(
                hospital_id=hosp_a.id,
                department_id=dept_cardio.id,
                code="CARD-R1",
                name="Cardio Lab 1",
                location_type="Lab",
                room_number="305",
                is_active=True,
            )
            db.session.add_all([loc1, loc2])
            db.session.flush()
            self.loc1_id = loc1.id
            self.loc2_id = loc2.id

            self.category_id = db.session.execute(
                db.select(EquipmentCategory.id).filter_by(name="Life Support")
            ).scalar_one()
            self.cat_monitoring_id = db.session.execute(
                db.select(EquipmentCategory.id).filter_by(name="Patient Monitoring")
            ).scalar_one()

            self.passwords = {}
            users_spec = [
                ("hospadmin", ROLE_HOSPITAL_ADMIN, hosp_a.id, None),
                ("biomed", ROLE_BIOMEDICAL_ENGINEER, hosp_a.id, None),
                ("icu_head", ROLE_DEPARTMENT_HEAD, hosp_a.id, dept_icu.id),
                ("tech1", ROLE_TECHNICIAN, hosp_a.id, dept_icu.id),
                ("viewer", ROLE_VIEWER, hosp_a.id, None),
                ("hospb_admin", ROLE_HOSPITAL_ADMIN, hosp_b.id, dept_b_er.id),
            ]
            for uname, role_name, hosp_id, dept_id in users_spec:
                pw = f"{uname.capitalize()}!2026#Test"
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

            # Allow icu_head to edit ICU assets so we can test department-scoped editing vs Cardiology 403
            icu_head = db.session.execute(db.select(User).filter_by(username="icu_head")).scalar_one()
            db.session.add(
                DepartmentPermission(
                    user_id=icu_head.id,
                    department_id=dept_icu.id,
                    can_view=True,
                    can_edit_equipment=True,
                    can_manage_maintenance=True,
                )
            )
            db.session.commit()

        self.client = self.app.test_client()
        self.client.environ_base["REMOTE_ADDR"] = "10.20.0.1"

    def tearDown(self):
        with self.app.app_context():
            for rel_path in self.uploaded_rel_paths:
                remove_equipment_image(rel_path, self.app.static_folder)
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

    @staticmethod
    def _make_png_bytes(filename="asset.png"):
        buf = BytesIO()
        Image.new("RGB", (32, 32), color=(20, 110, 200)).save(buf, format="PNG")
        buf.seek(0)
        return (buf, filename)

    def test_full_22_fields_create_edit_image_validation_and_duplicate_serial(self):
        self._login("hospadmin")
        add_page = self.client.get("/equipment")
        self.assertEqual(add_page.status_code, 200)
        token = self._extract_csrf(add_page.data)

        # Invalid warranty dates and negative cost rejected
        bad_cost = self.client.post(
            "/equipment",
            data={
                "csrf_token": token,
                "equipment_id": "VENT-100",
                "equipment_name": "Ventilator X1",
                "department": "ICU",
                "status": "Available",
                "purchase_cost": "-50.00",
            },
        )
        self.assertEqual(bad_cost.status_code, 400)
        self.assertIn(b"Purchase cost", bad_cost.data)

        bad_warranty = self.client.post(
            "/equipment",
            data={
                "csrf_token": token,
                "equipment_id": "VENT-100",
                "equipment_name": "Ventilator X1",
                "department": "ICU",
                "status": "Available",
                "warranty_start_date": "2026-06-01",
                "warranty_expiry_date": "2026-01-01",
            },
        )
        self.assertEqual(bad_warranty.status_code, 400)
        self.assertIn(b"Warranty expiry date", bad_warranty.data)

        # Reject fake non-image upload
        fake_img = self.client.post(
            "/equipment",
            data={
                "csrf_token": token,
                "equipment_id": "VENT-100",
                "equipment_name": "Ventilator X1",
                "department": "ICU",
                "status": "Available",
                "equipment_image": (BytesIO(b"not-a-real-image"), "malware.png"),
            },
            content_type="multipart/form-data",
        )
        self.assertEqual(fake_img.status_code, 400)

        # Valid full 22-field asset creation
        resp = self.client.post(
            "/equipment",
            data={
                "csrf_token": token,
                "equipment_id": "VENT-100",
                "equipment_name": "Hamilton C6 Ventilator",
                "category_id": str(self.category_id),
                "manufacturer": "Hamilton Medical",
                "model_number": "C6-ICU",
                "serial_number": "SN-HM-9001",
                "department": "ICU",
                "location_id": str(self.loc1_id),
                "purchase_date": "2026-01-10",
                "purchase_cost": "24500.75",
                "supplier": "MedCore Distributors",
                "warranty_start_date": "2026-01-15",
                "warranty_expiry_date": "2029-01-15",
                "installation_date": "2026-01-20",
                "condition": "New",
                "status": "In Use",
                "maintenance_frequency": "Quarterly",
                "last_maintenance_date": "2026-10-01",
                "maintenance_date": "2026-12-30",
                "maintenance_notes": "Initial commissioning check",
                "description": "High-acuity ICU mechanical ventilator",
                "equipment_image": self._make_png_bytes("vent.png"),
            },
            content_type="multipart/form-data",
            follow_redirects=True,
        )
        self.assertEqual(resp.status_code, 200)
        self.assertIn(b"Hamilton C6 Ventilator", resp.data)

        with self.app.app_context():
            eq = db.session.execute(
                db.select(Equipment).filter_by(equipment_code="VENT-100")
            ).scalar_one()
            if eq.image_path:
                self.uploaded_rel_paths.append(eq.image_path)
            self.assertEqual(eq.category_id, self.category_id)
            self.assertEqual(eq.manufacturer, "Hamilton Medical")
            self.assertEqual(eq.model_number, "C6-ICU")
            self.assertEqual(eq.serial_number, "SN-HM-9001")
            self.assertEqual(eq.location_id, self.loc1_id)
            self.assertEqual(eq.purchase_date, date(2026, 1, 10))
            self.assertEqual(eq.purchase_cost, Decimal("24500.75"))
            self.assertEqual(eq.supplier_name, "MedCore Distributors")
            self.assertEqual(eq.warranty_start_date, date(2026, 1, 15))
            self.assertEqual(eq.warranty_expiry_date, date(2029, 1, 15))
            self.assertEqual(eq.installation_date, date(2026, 1, 20))
            self.assertEqual(eq.condition, "New")
            self.assertEqual(eq.status, "In Use")
            self.assertEqual(eq.maintenance_frequency, "Quarterly")
            self.assertEqual(eq.maintenance_frequency_days, 90)
            self.assertEqual(eq.last_maintenance_date, date(2026, 10, 1))
            self.assertEqual(eq.maintenance_date, date(2026, 12, 30))
            self.assertEqual(eq.description, "High-acuity ICU mechanical ventilator")
            self.assertIsNotNone(eq.image_path)
            self.assertIsNotNone(eq.qr_token)
            self.assertEqual(len(eq.assignments), 1)
            self.assertEqual(len(eq.history_entries), 1)
            self.assertEqual(eq.history_entries[0].event_type, "CREATED")

        # Duplicate serial number on create rejected with 409
        add_page_2 = self.client.get("/equipment")
        token2 = self._extract_csrf(add_page_2.data)
        dup_sn = self.client.post(
            "/equipment",
            data={
                "csrf_token": token2,
                "equipment_id": "VENT-101",
                "equipment_name": "Duplicate Serial Machine",
                "department": "ICU",
                "status": "Available",
                "serial_number": "SN-HM-9001",
            },
        )
        self.assertEqual(dup_sn.status_code, 409)
        self.assertIn(b"SN-HM-9001", dup_sn.data)

        # Create another item and verify duplicate serial on edit rejected too
        self.client.post(
            "/equipment",
            data={
                "csrf_token": token2,
                "equipment_id": "ECG-200",
                "equipment_name": "Cardio ECG",
                "department": "Cardiology",
                "status": "Available",
                "serial_number": "SN-ECG-200",
            },
            follow_redirects=True,
        )
        edit_page = self.client.get("/edit_equipment/ECG-200")
        edit_token = self._extract_csrf(edit_page.data)
        dup_edit_sn = self.client.post(
            "/edit_equipment/ECG-200",
            data={
                "csrf_token": edit_token,
                "equipment_name": "Cardio ECG",
                "department": "Cardiology",
                "status": "Out of Service",
                "serial_number": "SN-HM-9001",
            },
        )
        self.assertEqual(dup_edit_sn.status_code, 409)

        # Valid edit of ECG-200 records UPDATED lifecycle entry
        ok_edit = self.client.post(
            "/edit_equipment/ECG-200",
            data={
                "csrf_token": edit_token,
                "equipment_name": "Cardio ECG MK2",
                "category_id": str(self.cat_monitoring_id),
                "department": "Cardiology",
                "status": "Out of Service",
                "condition": "Needs Repair",
                "serial_number": "SN-ECG-200",
            },
            follow_redirects=True,
        )
        self.assertEqual(ok_edit.status_code, 200)
        with self.app.app_context():
            ecg = db.session.execute(db.select(Equipment).filter_by(equipment_code="ECG-200")).scalar_one()
            self.assertEqual(ecg.status, "Out of Service")
            self.assertEqual(ecg.condition, "Needs Repair")
            events = [h.event_type for h in ecg.history_entries]
            self.assertIn("UPDATED", events)

    def test_search_category_status_filters_allocation_transfer_retire_and_history(self):
        self._login("hospadmin")
        add_page = self.client.get("/equipment")
        token = self._extract_csrf(add_page.data)

        self.client.post(
            "/equipment",
            data={
                "csrf_token": token,
                "equipment_id": "AST-01",
                "equipment_name": "Philips Monitor",
                "category_id": str(self.cat_monitoring_id),
                "department": "ICU",
                "serial_number": "SER-PM-7788",
                "status": "Available",
                "maintenance_frequency": "Monthly",
            },
            follow_redirects=True,
        )
        self.client.post(
            "/equipment",
            data={
                "csrf_token": token,
                "equipment_id": "AST-02",
                "equipment_name": "Backup Defib",
                "category_id": str(self.category_id),
                "department": "Cardiology",
                "serial_number": "SER-DF-1122",
                "status": "Missing",
            },
            follow_redirects=True,
        )

        # Search by serial number
        sn_search = self.client.get("/dashboard?q=7788")
        self.assertEqual(sn_search.status_code, 200)
        self.assertIn(b"AST-01", sn_search.data)
        self.assertNotIn(b"AST-02", sn_search.data)

        # Filter by category & status
        cat_filter = self.client.get(f"/dashboard?category={self.cat_monitoring_id}&status=Available")
        self.assertIn(b"AST-01", cat_filter.data)
        self.assertNotIn(b"AST-02", cat_filter.data)

        # Allocate AST-01 to ICU Bay 1, then transfer to Cardiology / Cardio Lab 1
        det = self.client.get("/equipment_details/AST-01")
        det_token = self._extract_csrf(det.data)
        alloc_resp = self.client.post(
            "/hospital/assignments/assign",
            data={
                "csrf_token": det_token,
                "equipment_code": "AST-01",
                "assignment_type": "Allocation",
                "department_id": str(self.dept_icu_id),
                "location_id": str(self.loc1_id),
                "notes": "Placed at ICU Bed 1",
                "next": "details",
            },
            follow_redirects=True,
        )
        self.assertEqual(alloc_resp.status_code, 200)

        trans_resp = self.client.post(
            "/hospital/assignments/assign",
            data={
                "csrf_token": det_token,
                "equipment_code": "AST-01",
                "assignment_type": "Transfer",
                "department_id": str(self.dept_cardio_id),
                "location_id": str(self.loc2_id),
                "notes": "Transferred to Cardiology",
                "next": "details",
            },
            follow_redirects=True,
        )
        self.assertEqual(trans_resp.status_code, 200)

        # Log maintenance and confirm auto-advance of next maintenance date (Monthly = +30 days)
        maint_date = date(2026, 11, 1)
        self.client.post(
            "/add_maintenance/AST-01",
            data={
                "csrf_token": det_token,
                "maintenance_date": maint_date.isoformat(),
                "maintenance_notes": "Replaced battery pack",
            },
            follow_redirects=True,
        )

        # Viewer cannot retire (403)
        self._logout()
        self._login("viewer")
        v_det = self.client.get("/equipment_details/AST-01")
        v_token = self._extract_csrf(v_det.data)
        forbid_retire = self.client.post(
            "/retire_equipment/AST-01",
            data={"csrf_token": v_token, "retirement_reason": "Not allowed"},
        )
        self.assertEqual(forbid_retire.status_code, 403)

        # Hospital Admin safely retires AST-01 while preserving maintenance & assignment history
        self._logout()
        self._login("hospadmin")
        admin_det = self.client.get("/equipment_details/AST-01")
        admin_token = self._extract_csrf(admin_det.data)
        retire_resp = self.client.post(
            "/retire_equipment/AST-01",
            data={"csrf_token": admin_token, "retirement_reason": "End of clinical lifespan"},
            follow_redirects=True,
        )
        self.assertEqual(retire_resp.status_code, 200)
        self.assertIn(b"safely retired", retire_resp.data)
        self.assertIn(b"End of clinical lifespan", retire_resp.data)

        # Cannot assign/transfer retired asset
        retired_assign = self.client.post(
            "/hospital/assignments/assign",
            data={
                "csrf_token": admin_token,
                "equipment_code": "AST-01",
                "department_id": str(self.dept_icu_id),
                "next": "details",
            },
        )
        self.assertEqual(retired_assign.status_code, 400)

        with self.app.app_context():
            ast1 = db.session.execute(db.select(Equipment).filter_by(equipment_code="AST-01")).scalar_one()
            self.assertEqual(ast1.status, "Retired")
            self.assertEqual(ast1.condition, "Decommissioned")
            self.assertIsNotNone(ast1.retired_at)
            self.assertEqual(ast1.last_maintenance_date, maint_date)
            self.assertEqual(ast1.maintenance_date, maint_date + timedelta(days=30))
            self.assertEqual(len(ast1.maintenance_records), 1)
            self.assertEqual(len(ast1.assignments), 2)
            self.assertEqual(ast1.assignments[0].assignment_type, "Transfer")
            self.assertEqual(ast1.assignments[0].from_department_id, self.dept_icu_id)
            self.assertEqual(ast1.assignments[0].department_id, self.dept_cardio_id)
            self.assertIsNotNone(ast1.assignments[1].returned_at)
            event_types = {h.event_type for h in ast1.history_entries}
            self.assertTrue(
                {"CREATED", "ALLOCATED", "TRANSFERRED", "MAINTENANCE_LOGGED", "RETIRED"}.issubset(event_types)
            )

    def test_qr_generation_authorized_scan_import_and_export(self):
        self._login("hospadmin")
        import_page = self.client.get("/equipment/import")
        self.assertEqual(import_page.status_code, 200)
        token = self._extract_csrf(import_page.data)

        # Template download
        tpl_resp = self.client.get("/equipment/import/template.csv")
        self.assertEqual(tpl_resp.status_code, 200)
        self.assertIn(b"Equipment ID,Equipment Name", tpl_resp.data)

        # Invalid CSV import with duplicate serial rolls back atomically (0 inserted)
        bad_csv = (
            "Equipment ID,Equipment Name,Department,Serial Number,Operational Status\n"
            "IMP-01,Pump A,ICU,SN-DUP,Available\n"
            "IMP-02,Pump B,ICU,SN-DUP,Available\n"
        ).encode("utf-8")
        bad_resp = self.client.post(
            "/equipment/import",
            data={"csrf_token": token, "import_file": (BytesIO(bad_csv), "bad.csv")},
            content_type="multipart/form-data",
        )
        self.assertEqual(bad_resp.status_code, 400)
        self.assertIn(b"Duplicate Serial Number", bad_resp.data)
        with self.app.app_context():
            self.assertEqual(db.session.execute(db.select(db.func.count(Equipment.id))).scalar_one(), 0)

        # Valid Excel (.xlsx) import
        wb = Workbook()
        ws = wb.active
        ws.append([
            "Equipment ID",
            "Equipment Name",
            "Category",
            "Department",
            "Location",
            "Serial Number",
            "Operational Status",
            "Purchase Cost",
        ])
        ws.append([
            "XLS-10",
            "Infusion Pump Pro",
            "Life Support",
            "ICU",
            "ICU Bay 1",
            "SN-XLS-10",
            "In Use",
            "1500.50",
        ])
        ws.append([
            "XLS-20",
            "Cardio Defib",
            "Patient Monitoring",
            "Cardiology",
            "Cardio Lab 1",
            "SN-XLS-20",
            "Available",
            "3200.00",
        ])
        xlsx_buf = BytesIO()
        wb.save(xlsx_buf)
        xlsx_buf.seek(0)

        ok_import = self.client.post(
            "/equipment/import",
            data={"csrf_token": token, "import_file": (xlsx_buf, "assets.xlsx")},
            content_type="multipart/form-data",
            follow_redirects=True,
        )
        self.assertEqual(ok_import.status_code, 200)
        self.assertIn(b"Successfully imported 2 equipment asset(s).", ok_import.data)

        # Valid CSV import with formula-like name to verify formula-injection export defense
        ok_csv = (
            "Equipment ID,Equipment Name,Department,Serial Number,Operational Status\n"
            "CSV-30,=SUM(1+2) Syringe Pump,ICU,SN-CSV-30,Available\n"
        ).encode("utf-8")
        csv_import = self.client.post(
            "/equipment/import",
            data={"csrf_token": token, "import_file": (BytesIO(ok_csv), "assets.csv")},
            content_type="multipart/form-data",
            follow_redirects=True,
        )
        self.assertEqual(csv_import.status_code, 200)
        self.assertIn(b"Successfully imported 1 equipment asset(s).", csv_import.data)

        # Verify QR PNG generation & scan URL workflow
        qr_png = self.client.get("/equipment/XLS-10/qr.png")
        self.assertEqual(qr_png.status_code, 200)
        self.assertEqual(qr_png.mimetype, "image/png")
        self.assertTrue(qr_png.data.startswith(b"\x89PNG\r\n\x1a\n"))

        with self.app.app_context():
            xls10 = db.session.execute(db.select(Equipment).filter_by(equipment_code="XLS-10")).scalar_one()
            xls20 = db.session.execute(db.select(Equipment).filter_by(equipment_code="XLS-20")).scalar_one()
            qr_token_icu = xls10.qr_token
            qr_token_cardio = xls20.qr_token
            self.assertEqual(xls10.location_id, self.loc1_id)

        # Authorized user scans QR token -> redirects to equipment_details & records QR_SCANNED
        scan_ok = self.client.get(f"/scan/{qr_token_icu}", follow_redirects=False)
        self.assertEqual(scan_ok.status_code, 302)
        self.assertIn("/equipment_details/XLS-10", scan_ok.location)

        # Manual POST /scan with full URL also works
        scan_page = self.client.get("/scan")
        scan_csrf = self._extract_csrf(scan_page.data)
        post_scan = self.client.post(
            "/scan",
            data={"csrf_token": scan_csrf, "qr_input": f"http://localhost/scan/{qr_token_icu}"},
            follow_redirects=False,
        )
        self.assertEqual(post_scan.status_code, 302)

        # Export CSV and XLSX (and check formula sanitization against Excel formula injection)
        csv_export = self.client.get("/equipment/export/csv?department=ICU")
        self.assertEqual(csv_export.status_code, 200)
        self.assertIn(b"XLS-10", csv_export.data)
        self.assertIn(b"'=SUM(1+2) Syringe Pump", csv_export.data)
        self.assertNotIn(b"XLS-20", csv_export.data)

        xlsx_export = self.client.get("/equipment/export/xlsx")
        self.assertEqual(xlsx_export.status_code, 200)
        exported_wb = load_workbook(BytesIO(xlsx_export.data))
        self.assertEqual(exported_wb.active.max_row, 4)

        # Department Head of ICU cannot scan Cardiology QR or import into Cardiology (403)
        self._logout()
        self._login("icu_head")
        forbid_scan = self.client.get(f"/scan/{qr_token_cardio}")
        self.assertEqual(forbid_scan.status_code, 403)

        icu_import_page = self.client.get("/equipment/import")
        icu_token = self._extract_csrf(icu_import_page.data)
        unauth_csv = b"Equipment ID,Equipment Name,Department\nXLS-99,Cardio Probe,Cardiology\n"
        forbid_import = self.client.post(
            "/equipment/import",
            data={"csrf_token": icu_token, "import_file": (BytesIO(unauth_csv), "cardio.csv")},
            content_type="multipart/form-data",
        )
        self.assertEqual(forbid_import.status_code, 403)

        # Cross-hospital admin cannot access Hospital A's QR or equipment
        self._logout()
        self._login("hospb_admin")
        self.assertEqual(self.client.get(f"/scan/{qr_token_icu}").status_code, 403)
        self.assertEqual(self.client.get("/equipment/XLS-10/qr.png").status_code, 403)


if __name__ == "__main__":
    unittest.main()
