"""Comprehensive tests for Hospital Asset Inventory, Suppliers (Vendors), Stock Transactions & Negative Stock Rules."""

from datetime import date, timedelta
from decimal import Decimal
import os
import re
import tempfile
import unittest

from flask_migrate import upgrade

from app import create_app
from extensions import db
from models import (
    Department,
    Hospital,
    InventoryItem,
    InventoryTransaction,
    MaintenanceWorkOrder,
    Equipment,
    Notification,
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


class InventoryVendorTests(unittest.TestCase):
    def setUp(self):
        self.db_fd, self.db_path = tempfile.mkstemp(suffix=".db")
        self.app = create_app(
            {
                "TESTING": True,
                "SQLALCHEMY_DATABASE_URI": f"sqlite:///{self.db_path}",
                "SECRET_KEY": "inv-vendor-test-secret",
                "RATELIMIT_ENABLED": False,
                "ITEMS_PER_PAGE": 15,
            }
        )
        with self.app.app_context():
            upgrade()
            role_map, hosp_a = ensure_reference_data()
            hosp_b = Hospital(code="HOSP-SOUTH", name="South Clinic", city="Chennai")
            db.session.add(hosp_b)
            db.session.flush()

            dept_icu = db.session.execute(
                db.select(Department).filter_by(hospital_id=hosp_a.id, name="ICU")
            ).scalar_one()
            dept_cardio = db.session.execute(
                db.select(Department).filter_by(hospital_id=hosp_a.id, name="Cardiology")
            ).scalar_one()
            dept_b = Department(hospital_id=hosp_b.id, name="ICU", code="ICU-S")
            db.session.add(dept_b)
            db.session.flush()

            self.hosp_a_id = hosp_a.id
            self.hosp_b_id = hosp_b.id
            self.dept_icu_id = dept_icu.id
            self.dept_cardio_id = dept_cardio.id

            self.passwords = {}
            self.user_ids = {}
            for uname, role_name, hosp_id, dept_id in [
                ("hospadmin", ROLE_HOSPITAL_ADMIN, hosp_a.id, None),
                ("biomed", ROLE_BIOMEDICAL_ENGINEER, hosp_a.id, None),
                ("tech1", ROLE_TECHNICIAN, hosp_a.id, dept_icu.id),
                ("viewer", ROLE_VIEWER, hosp_a.id, None),
                ("hospb_admin", ROLE_HOSPITAL_ADMIN, hosp_b.id, dept_b.id),
            ]:
                pw = f"{uname.capitalize()}!2026#Inv"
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

            eq = Equipment(
                equipment_code="VENT-INV-1",
                name="ICU Ventilator",
                hospital_id=hosp_a.id,
                department_id=dept_icu.id,
                status="Available",
            )
            db.session.add(eq)
            db.session.flush()

            wo = MaintenanceWorkOrder(
                work_order_number="WO-INV-001",
                equipment_id=eq.id,
                title="Replace O2 sensor",
                priority="High",
                status="In Progress",
            )
            db.session.add(wo)
            db.session.commit()
            self.wo_id = wo.id

        self.client = self.app.test_client()
        self.client.environ_base["REMOTE_ADDR"] = "10.40.0.1"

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

    def test_vendor_crud_contract_dates_and_permissions(self):
        self._login("biomed")
        vp = self.client.get("/vendors")
        self.assertEqual(vp.status_code, 200)
        token = self._extract_csrf(vp.data)

        # Invalid contract expiry < start rejected
        bad_dates = self.client.post(
            "/vendors/create",
            data={
                "csrf_token": token,
                "name": "BioParts Ltd",
                "contract_start_date": "2026-10-01",
                "contract_expiry_date": "2026-01-01",
            },
        )
        self.assertEqual(bad_dates.status_code, 400)

        # Create complete vendor record
        ok_resp = self.client.post(
            "/vendors/create",
            data={
                "csrf_token": token,
                "name": "MedSupply Global",
                "contact_person": "Ananya Sharma",
                "phone": "+91-9800011223",
                "email": "orders@medsupply.example",
                "address": "42 MedTech Park, Bengaluru",
                "tax_id": "29ABCDE1234F1Z5",
                "products_supplied": "O2 Sensors, HEPA Filters, Breathing Circuits",
                "contract_info": "MSA-2026-09 (Net 30)",
                "contract_start_date": "2026-01-01",
                "contract_expiry_date": "2028-12-31",
            },
            follow_redirects=True,
        )
        self.assertEqual(ok_resp.status_code, 200)
        self.assertIn(b"29ABCDE1234F1Z5", ok_resp.data)
        self.assertIn(b"MSA-2026-09 (Net 30)", ok_resp.data)

        # Duplicate vendor rejected 409
        dup_resp = self.client.post(
            "/vendors/create",
            data={"csrf_token": token, "name": "MedSupply Global"},
        )
        self.assertEqual(dup_resp.status_code, 409)

        with self.app.app_context():
            v = db.session.execute(db.select(Vendor).filter_by(name="MedSupply Global")).scalar_one()
            vid = v.id

        # Viewer cannot edit or create vendors (403)
        self._logout()
        self._login("viewer")
        v_page = self.client.get(f"/vendors/{vid}")
        self.assertEqual(v_page.status_code, 200)
        v_token = self._extract_csrf(self.client.get("/dashboard").data)
        self.assertEqual(
            self.client.post(
                "/vendors/create",
                data={"csrf_token": v_token, "name": "Unauthorized Vendor"},
            ).status_code,
            403,
        )
        self.assertEqual(
            self.client.post(
                f"/vendors/{vid}",
                data={"csrf_token": v_token, "name": "Tampered"},
            ).status_code,
            403,
        )

    def test_inventory_stock_purchase_consume_move_alerts_expiry_reports_and_negative_rule(self):
        self._login("hospadmin")
        vp = self.client.get("/vendors")
        vtoken = self._extract_csrf(vp.data)
        self.client.post(
            "/vendors/create",
            data={
                "csrf_token": vtoken,
                "name": "Apex Clinical Spares",
                "tax_id": "TAX-APEX-99",
                "products_supplied": "Filters, O2 Cells",
            },
            follow_redirects=True,
        )
        with self.app.app_context():
            vendor_id = db.session.execute(db.select(Vendor.id).filter_by(name="Apex Clinical Spares")).scalar_one()

        inv_page = self.client.get("/inventory")
        self.assertEqual(inv_page.status_code, 200)
        token = self._extract_csrf(inv_page.data)

        exp_soon = (date.today() + timedelta(days=10)).isoformat()
        exp_past = (date.today() - timedelta(days=4)).isoformat()

        # 1. Add inventory item with expiry within 30 days
        add_ok = self.client.post(
            "/inventory/create",
            data={
                "csrf_token": token,
                "sku": "PART-O2-01",
                "name": "Oxygen Sensor Cell",
                "category": "Batteries & Sensors",
                "unit": "piece",
                "quantity": "10",
                "minimum_stock": "3",
                "reorder_level": "6",
                "department_id": str(self.dept_icu_id),
                "vendor_id": str(vendor_id),
                "purchase_price": "120.50",
                "expiry_date": exp_soon,
                "notes": "Fits Hamilton/Drager ventilators",
            },
            follow_redirects=True,
        )
        self.assertEqual(add_ok.status_code, 200)
        self.assertIn(b"PART-O2-01", add_ok.data)

        # Add an already expired low-stock item
        self.client.post(
            "/inventory/create",
            data={
                "csrf_token": token,
                "sku": "GEL-ECG-99",
                "name": "Conductive ECG Gel",
                "category": "Consumables",
                "unit": "bottle",
                "quantity": "2",
                "minimum_stock": "2",
                "reorder_level": "5",
                "department_id": str(self.dept_cardio_id),
                "purchase_price": "15.00",
                "expiry_date": exp_past,
            },
            follow_redirects=True,
        )

        with self.app.app_context():
            item = db.session.execute(db.select(InventoryItem).filter_by(sku="PART-O2-01")).scalar_one()
            item_id = item.id

        # 2. Record Stock Purchase (+5 -> 15)
        purch = self.client.post(
            f"/inventory/{item_id}/purchase",
            data={
                "csrf_token": token,
                "quantity": "5",
                "unit_price": "125.00",
                "reference_number": "PO-2026-441",
                "notes": "Restock batch #2",
            },
            follow_redirects=True,
        )
        self.assertEqual(purch.status_code, 200)
        self.assertIn(b"New stock: 15", purch.data)

        # 3. Technician records consumption (-10 -> 5, triggers low-stock alert!)
        self._logout()
        self._login("tech1")
        t_det = self.client.get(f"/inventory/{item_id}")
        t_token = self._extract_csrf(t_det.data)

        # Technician cannot create or adjust or purchase (403)
        self.assertEqual(
            self.client.post(f"/inventory/{item_id}/purchase", data={"csrf_token": t_token, "quantity": "5"}).status_code,
            403,
        )

        cons = self.client.post(
            f"/inventory/{item_id}/consume",
            data={
                "csrf_token": t_token,
                "quantity": "10",
                "work_order_id": str(self.wo_id),
                "reference_number": "WO-INV-001",
                "notes": "Replaced O2 sensors across ICU beds",
            },
            follow_redirects=True,
        )
        self.assertEqual(cons.status_code, 200)
        self.assertIn(b"Remaining stock: 5", cons.data)

        # 4. Negative stock BLOCKED by default (5 - 8 = -3 -> 400)!
        neg_block = self.client.post(
            f"/inventory/{item_id}/consume",
            data={"csrf_token": t_token, "quantity": "8", "notes": "Over-draw"},
        )
        self.assertEqual(neg_block.status_code, 400)
        self.assertIn(b"Insufficient stock", neg_block.data)

        with self.app.app_context():
            it_check = db.session.get(InventoryItem, item_id)
            self.assertEqual(it_check.quantity, 5)
            # Low stock & expiry automatic notifications generated
            low_notifs = db.session.execute(
                db.select(Notification).filter_by(notification_type="LOW_STOCK", is_read=False)
            ).scalars().all()
            exp_notifs = db.session.execute(
                db.select(Notification).filter_by(notification_type="INVENTORY_EXPIRY", is_read=False)
            ).scalars().all()
            self.assertGreaterEqual(len(low_notifs), 1)
            self.assertGreaterEqual(len(exp_notifs), 1)

        # 5. Hospital Admin: update stock (adjust to 4), move department (ICU -> Cardiology)
        self._logout()
        self._login("hospadmin")
        a_det = self.client.get(f"/inventory/{item_id}")
        a_token = self._extract_csrf(a_det.data)

        # Admin also blocked from negative adjustment unless Hospital allows negative stock rule
        neg_adj_block = self.client.post(
            f"/inventory/{item_id}/adjust",
            data={"csrf_token": a_token, "new_quantity": "-2", "notes": "Negative test"},
        )
        self.assertEqual(neg_adj_block.status_code, 400)

        # Enable documented business rule on hospital & supply override_reason -> authorized negative stock succeeds
        hosp_ov = self.client.get("/hospital/")
        h_token = self._extract_csrf(hosp_ov.data)
        self.client.post(
            "/hospital/config",
            data={
                "csrf_token": h_token,
                "hospital_id": str(self.hosp_a_id),
                "timezone": "Asia/Kolkata",
                "maintenance_alert_days": "7",
                "default_page_size": "15",
                "allow_negative_stock": "1",
            },
            follow_redirects=True,
        )

        # Even with rule enabled, negative without documented override_reason still blocked (400)
        no_reason = self.client.post(
            f"/inventory/{item_id}/adjust",
            data={"csrf_token": a_token, "new_quantity": "-1", "notes": "Cycle count"},
        )
        self.assertEqual(no_reason.status_code, 400)

        # Documented override_reason authorized -> allowed!
        ok_override = self.client.post(
            f"/inventory/{item_id}/adjust",
            data={
                "csrf_token": a_token,
                "new_quantity": "-1",
                "notes": "Emergency ICU draw pending shipment",
                "override_reason": "Emergency loan approved by Med Director #EM-42",
            },
            follow_redirects=True,
        )
        self.assertEqual(ok_override.status_code, 200)

        # Purchase +6 back to positive (+5) then move department
        self.client.post(
            f"/inventory/{item_id}/purchase",
            data={"csrf_token": a_token, "quantity": "6", "notes": "Backorder received"},
            follow_redirects=True,
        )
        move_resp = self.client.post(
            f"/inventory/{item_id}/move",
            data={
                "csrf_token": a_token,
                "to_department_id": str(self.dept_cardio_id),
                "notes": "Reallocated to Cardiology crash cart",
            },
            follow_redirects=True,
        )
        self.assertEqual(move_resp.status_code, 200)

        with self.app.app_context():
            it_final = db.session.get(InventoryItem, item_id)
            self.assertEqual(it_final.quantity, 5)
            self.assertEqual(it_final.department_id, self.dept_cardio_id)
            tx_types = [tx.transaction_type for tx in it_final.transactions]
            self.assertTrue({"Initial", "Purchase", "Consumption", "Adjustment", "Movement"}.issubset(set(tx_types)))

        # 6. Inventory Reports (HTML, PDF, CSV) & Cross-Hospital Isolation (403)
        rep_html = self.client.get("/inventory/report")
        self.assertEqual(rep_html.status_code, 200)
        self.assertIn(b"PART-O2-01", rep_html.data)

        rep_pdf = self.client.get("/inventory/report.pdf")
        self.assertEqual(rep_pdf.status_code, 200)
        self.assertEqual(rep_pdf.mimetype, "application/pdf")
        self.assertTrue(rep_pdf.data.startswith(b"%PDF-"))

        exp_csv = self.client.get("/inventory/export/csv")
        self.assertEqual(exp_csv.status_code, 200)
        self.assertIn(b"PART-O2-01", exp_csv.data)

        tx_page = self.client.get("/inventory/transactions?transaction_type=Movement")
        self.assertEqual(tx_page.status_code, 200)
        self.assertIn(b"PART-O2-01", tx_page.data)

        self._logout()
        self._login("hospb_admin")
        self.assertEqual(self.client.get(f"/inventory/{item_id}").status_code, 403)
        self.assertEqual(
            self.client.post(
                f"/inventory/{item_id}/consume",
                data={"csrf_token": self._extract_csrf(self.client.get("/dashboard").data), "quantity": "1"},
            ).status_code,
            403,
        )


if __name__ == "__main__":
    unittest.main()
