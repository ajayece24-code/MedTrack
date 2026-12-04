"""Comprehensive Phase 11 tests for synthetic demo seeding, idempotency, CLI verification, RBAC, and cleanup."""

from io import BytesIO
import json
import os
import re
import tempfile
import unittest

from flask_migrate import upgrade
from openpyxl import load_workbook

from app import create_app
from extensions import db
from models import (
    CalibrationRecord,
    Department,
    Equipment,
    Hospital,
    InventoryItem,
    MaintenanceRecord,
    MaintenanceWorkOrder,
    Notification,
    User,
    Vendor,
)
from security import ROLE_HOSPITAL_ADMIN
from seed import ensure_reference_data
from seed_demo import DEMO_HOSPITAL_CODE, verify_demo_data


class DemoDataSeedingTests(unittest.TestCase):
    def setUp(self):
        self.db_fd, self.db_path = tempfile.mkstemp(suffix=".db")
        self.demo_pw = "DemoSecure!Pass2026#99"
        self.app = create_app(
            {
                "TESTING": True,
                "SQLALCHEMY_DATABASE_URI": f"sqlite:///{self.db_path}",
                "SECRET_KEY": "demo-seed-test-secret-key-32chars!",
                "RATELIMIT_ENABLED": False,
                "ITEMS_PER_PAGE": 15,
            }
        )
        with self.app.app_context():
            upgrade()
            role_map, base_hosp = ensure_reference_data()
            dept_cardio = db.session.execute(
                db.select(Department).filter_by(hospital_id=base_hosp.id, name="Cardiology")
            ).scalar_one()

            # Pre-existing non-demo records that MUST NEVER be altered or deleted by seed-demo / remove-demo
            non_demo_vendor = Vendor(name="Existing Non-Demo Medical Co", tax_id="REAL-TAX-999")
            non_demo_user = User(
                username="existing_real_admin",
                email="existing_admin@non-demo.example",
                full_name="Existing Non-Demo Admin",
                role_id=role_map[ROLE_HOSPITAL_ADMIN].id,
                hospital_id=base_hosp.id,
                is_active=True,
            )
            non_demo_user.set_password("StrongExisting!2026#11")
            db.session.add_all([non_demo_vendor, non_demo_user])
            db.session.flush()

            non_demo_eq = Equipment(
                equipment_code="ORIG-EQ-001",
                name="Original Non-Demo ECG",
                hospital_id=base_hosp.id,
                department_id=dept_cardio.id,
                vendor_id=non_demo_vendor.id,
                status="Available",
                condition="Good",
            )
            db.session.add(non_demo_eq)
            db.session.commit()

        self.client = self.app.test_client()
        self.runner = self.app.test_cli_runner()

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

    def _login(self, username, password):
        page = self.client.get("/login")
        token = self._extract_csrf(page.data)
        resp = self.client.post(
            "/login",
            data={"csrf_token": token, "username": username, "password": password},
            follow_redirects=True,
        )
        self.assertEqual(resp.status_code, 200)
        return resp

    def test_seed_demo_idempotency_verify_dashboard_reports_and_safe_removal(self):
        # 1. Missing password fails securely (never uses hardcoded password)
        old_env = os.environ.pop("MEDTRACK_DEMO_PASSWORD", None)
        try:
            fail_res = self.runner.invoke(args=["seed-demo", "--from-env"])
            self.assertNotEqual(fail_res.exit_code, 0)

            # 2. First seed-demo run with strong admin-supplied password succeeds
            os.environ["MEDTRACK_DEMO_PASSWORD"] = self.demo_pw
            first_res = self.runner.invoke(args=["seed-demo", "--from-env"])
            self.assertEqual(first_res.exit_code, 0, first_res.output)
            self.assertIn("'equipment': 50", first_res.output)
            self.assertIn("'maintenance_records': 40", first_res.output)
            self.assertIn("'work_orders': 12", first_res.output)
            self.assertIn("'calibration_records': 15", first_res.output)
            self.assertIn("'vendors': 10", first_res.output)
            self.assertIn("'inventory_items': 30", first_res.output)
            self.assertIn("'users': 6", first_res.output)

            # 3. Second seed-demo run is completely idempotent (0 created, existing skipped)
            second_res = self.runner.invoke(args=["seed-demo", "--from-env"])
            self.assertEqual(second_res.exit_code, 0, second_res.output)
            self.assertIn("'notifications': 0", second_res.output)
            self.assertIn("'equipment': 50", second_res.output)
        finally:
            if old_env is not None:
                os.environ["MEDTRACK_DEMO_PASSWORD"] = old_env
            else:
                os.environ.pop("MEDTRACK_DEMO_PASSWORD", None)

        # 4. Run verify-demo CLI command & inspect exact verification summary
        verify_res = self.runner.invoke(args=["verify-demo"])
        self.assertEqual(verify_res.exit_code, 0, verify_res.output)
        self.assertIn("MedTrack Multi-Speciality Hospital", verify_res.output)
        self.assertIn("equipment: 50", verify_res.output)
        self.assertIn("maintenance_records: 40", verify_res.output)
        self.assertIn("work_orders: 12", verify_res.output)
        self.assertIn("calibration_records: 15", verify_res.output)
        self.assertIn("vendors: 10", verify_res.output)
        self.assertIn("inventory_items: 30", verify_res.output)

        # 5. Live Dashboard & Chart.js JSON verification for demo_hospadmin
        dash = self._login("demo_hospadmin", self.demo_pw)
        html = dash.data.decode("utf-8")
        match = re.search(r'<script type="application/json" id="dashboardChartData">(.*?)</script>', html, re.S)
        self.assertIsNotNone(match)
        charts = json.loads(match.group(1))
        self.assertEqual(sum(charts["status"]["values"]), 50)
        self.assertEqual(sum(charts["department"]["values"]), 50)
        self.assertGreater(sum(charts["expenses"]["values"]), 0)
        self.assertEqual(sum(charts["completion"]["values"]), 12)

        # 6. Verify modules & required reports in HTML, PDF, and Excel
        for path in [
            "/work_orders",
            "/calibrations",
            "/inventory",
            "/vendors",
            "/hospital/",
            "/reports/equipment_inventory",
            "/reports/department_equipment",
            "/reports/maintenance_history",
            "/reports/calibration_history",
            "/reports/inventory_stock",
            "/reports/user_activity_audit",
        ]:
            resp = self.client.get(path)
            self.assertEqual(resp.status_code, 200, f"Route failed: {path}")

        pdf_resp = self.client.get("/reports/equipment_inventory/export/pdf")
        self.assertEqual(pdf_resp.status_code, 200)
        self.assertTrue(pdf_resp.data.startswith(b"%PDF"))

        xlsx_resp = self.client.get("/reports/equipment_inventory/export/xlsx")
        self.assertEqual(xlsx_resp.status_code, 200)
        wb = load_workbook(BytesIO(xlsx_resp.data), data_only=True)
        ws = wb.active
        sheet_text = " ".join(str(c) for r in ws.iter_rows(values_only=True) for c in r if c is not None)
        self.assertIn("MedTrack Multi-Speciality Hospital", sheet_text)
        self.assertIn("DEMO-EQ-001", sheet_text)
        wb.close()

        # 7. Verify RBAC separation across demo roles (Technician blocked from reports, Biomed blocked from audit report)
        self.client.post("/logout", data={"csrf_token": self._extract_csrf(dash.data)})
        self._login("demo_tech", self.demo_pw)
        self.assertEqual(self.client.get("/work_orders").status_code, 200)
        self.assertEqual(self.client.get("/reports").status_code, 403)
        tech_wo = self.client.get("/work_orders")
        self.client.post("/logout", data={"csrf_token": self._extract_csrf(tech_wo.data)})

        self._login("demo_biomed", self.demo_pw)
        self.assertEqual(self.client.get("/reports/calibration_history").status_code, 200)
        self.assertEqual(self.client.get("/reports/user_activity_audit").status_code, 403)
        bio_rep = self.client.get("/reports/calibration_history")
        self.client.post("/logout", data={"csrf_token": self._extract_csrf(bio_rep.data)})

        # 8. Safe demo cleanup checks:
        #    a) Refuses in production mode
        self.app.config["IS_PRODUCTION"] = True
        prod_block = self.runner.invoke(args=["remove-demo", "--yes"])
        self.assertNotEqual(prod_block.exit_code, 0)
        self.assertIn("Refusing to run 'remove-demo' in production mode", prod_block.output)
        self.app.config["IS_PRODUCTION"] = False

        #    b) Aborts cleanly if unconfirmed
        abort_res = self.runner.invoke(args=["remove-demo"], input="n\n")
        self.assertNotEqual(abort_res.exit_code, 0)

        #    c) Confirmed remove-demo deletes ALL demo data while preserving non-demo records
        rm_res = self.runner.invoke(args=["remove-demo", "--yes"])
        self.assertEqual(rm_res.exit_code, 0, rm_res.output)

        with self.app.app_context():
            self.assertIsNone(
                db.session.execute(db.select(Hospital).filter_by(code=DEMO_HOSPITAL_CODE)).scalar_one_or_none()
            )
            self.assertEqual(db.session.execute(db.select(User).filter(User.username.like("demo_%"))).scalars().all(), [])
            self.assertEqual(
                db.session.execute(db.select(Equipment).filter(Equipment.equipment_code.like("DEMO-%"))).scalars().all(),
                [],
            )
            self.assertEqual(
                db.session.execute(db.select(Vendor).filter(Vendor.tax_id.like("DEMO-TAX-%"))).scalars().all(),
                [],
            )
            # Non-demo hospital, user, vendor, and equipment must be completely intact
            self.assertIsNotNone(
                db.session.execute(db.select(User).filter_by(username="existing_real_admin")).scalar_one_or_none()
            )
            self.assertIsNotNone(
                db.session.execute(db.select(Equipment).filter_by(equipment_code="ORIG-EQ-001")).scalar_one_or_none()
            )
            self.assertIsNotNone(
                db.session.execute(db.select(Vendor).filter_by(tax_id="REAL-TAX-999")).scalar_one_or_none()
            )


if __name__ == "__main__":
    unittest.main()
