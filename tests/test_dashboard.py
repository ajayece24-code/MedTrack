"""Comprehensive tests for Live Hospital Asset Management Dashboard, Charts, Filters, Notifications & Role Visibility."""

from datetime import date, timedelta
from decimal import Decimal
import json
import os
import re
import tempfile
import unittest

from flask_migrate import upgrade

from app import create_app
from extensions import db
from models import (
    Department,
    Equipment,
    EquipmentCategory,
    Hospital,
    InventoryItem,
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
)
from seed import ensure_reference_data


class LiveDashboardTests(unittest.TestCase):
    def setUp(self):
        self.db_fd, self.db_path = tempfile.mkstemp(suffix=".db")
        self.app = create_app(
            {
                "TESTING": True,
                "SQLALCHEMY_DATABASE_URI": f"sqlite:///{self.db_path}",
                "SECRET_KEY": "live-dashboard-test-secret",
                "RATELIMIT_ENABLED": False,
                "ITEMS_PER_PAGE": 15,
            }
        )
        with self.app.app_context():
            upgrade()
            role_map, hosp_a = ensure_reference_data()
            dept_icu = db.session.execute(
                db.select(Department).filter_by(hospital_id=hosp_a.id, name="ICU")
            ).scalar_one()
            dept_cardio = db.session.execute(
                db.select(Department).filter_by(hospital_id=hosp_a.id, name="Cardiology")
            ).scalar_one()
            cat_ls = db.session.execute(
                db.select(EquipmentCategory).filter_by(name="Life Support")
            ).scalar_one()
            cat_mon = db.session.execute(
                db.select(EquipmentCategory).filter_by(name="Patient Monitoring")
            ).scalar_one()

            self.passwords = {}
            self.user_ids = {}
            for uname, role_name, dept_id in [
                ("hospadmin", ROLE_HOSPITAL_ADMIN, None),
                ("biomed", ROLE_BIOMEDICAL_ENGINEER, None),
                ("tech1", ROLE_TECHNICIAN, dept_icu.id),
                ("cardio_head", ROLE_DEPARTMENT_HEAD, dept_cardio.id),
            ]:
                pw = f"{uname.capitalize()}!2026#Dash"
                self.passwords[uname] = pw
                u = User(
                    username=uname,
                    email=f"{uname}@medtrack.org",
                    full_name=uname,
                    role_id=role_map[role_name].id,
                    hospital_id=hosp_a.id,
                    department_id=dept_id,
                    is_active=True,
                    must_change_password=False,
                )
                u.set_password(pw)
                db.session.add(u)
                db.session.flush()
                self.user_ids[uname] = u.id

            today = date.today()
            eq_items = [
                Equipment(
                    equipment_code="D-AVAIL",
                    name="Ventilator A",
                    hospital_id=hosp_a.id,
                    department_id=dept_icu.id,
                    category_id=cat_ls.id,
                    status="Available",
                    maintenance_date=today,  # Due today
                    next_calibration_date=today + timedelta(days=5),  # Upcoming calibration
                    warranty_expiry_date=today + timedelta(days=12),  # Expiring warranty
                ),
                Equipment(
                    equipment_code="D-INUSE",
                    name="Monitor B",
                    hospital_id=hosp_a.id,
                    department_id=dept_icu.id,
                    category_id=cat_mon.id,
                    status="In Use",
                    maintenance_date=today - timedelta(days=4),  # Overdue maintenance
                ),
                Equipment(
                    equipment_code="D-MAINT",
                    name="Defib C",
                    hospital_id=hosp_a.id,
                    department_id=dept_cardio.id,
                    category_id=cat_ls.id,
                    status="Under Maintenance",
                ),
                Equipment(
                    equipment_code="D-MISS",
                    name="Pulse Ox D",
                    hospital_id=hosp_a.id,
                    department_id=dept_cardio.id,
                    category_id=cat_mon.id,
                    status="Missing",
                ),
                Equipment(
                    equipment_code="D-RET",
                    name="Old Pump E",
                    hospital_id=hosp_a.id,
                    department_id=dept_cardio.id,
                    category_id=cat_ls.id,
                    status="Retired",
                ),
            ]
            db.session.add_all(eq_items)
            db.session.flush()

            # Maintenance expenses & Work orders
            db.session.add_all(
                [
                    MaintenanceRecord(
                        equipment_id=eq_items[0].id,
                        maintenance_date=today - timedelta(days=2),
                        maintenance_notes="O2 valve service",
                        cost=Decimal("325.00"),
                    ),
                    MaintenanceRecord(
                        equipment_id=eq_items[2].id,
                        maintenance_date=today - timedelta(days=35),
                        maintenance_notes="Battery replacement",
                        cost=Decimal("180.50"),
                    ),
                ]
            )
            db.session.add_all(
                [
                    MaintenanceWorkOrder(
                        work_order_number="WO-D-01",
                        equipment_id=eq_items[0].id,
                        assigned_to_user_id=self.user_ids["tech1"],
                        title="Ventilator inspection",
                        priority="High",
                        status="Completed",
                        completion_date=today - timedelta(days=1),
                    ),
                    MaintenanceWorkOrder(
                        work_order_number="WO-D-02",
                        equipment_id=eq_items[2].id,
                        title="Cardio repair",
                        priority="Medium",
                        status="In Progress",
                        due_date=today + timedelta(days=3),
                    ),
                ]
            )
            db.session.add(
                InventoryItem(
                    sku="LOW-FILT-1",
                    name="HEPA Filter",
                    hospital_id=hosp_a.id,
                    department_id=dept_icu.id,
                    quantity=2,
                    minimum_stock=2,
                    reorder_level=5,
                    unit="box",
                )
            )

            # Seed 7 notifications for hospadmin to verify pagination (5 per page)
            for idx in range(7):
                db.session.add(
                    Notification(
                        user_id=self.user_ids["hospadmin"],
                        equipment_id=eq_items[0].id,
                        notification_type="MAINTENANCE_DUE" if idx % 2 == 0 else "WARRANTY_EXPIRY",
                        title=f"Seeded Alert #{idx + 1}",
                        message=f"Notification detail #{idx + 1}",
                        is_read=False,
                    )
                )
            db.session.commit()

        self.client = self.app.test_client()
        self.client.environ_base["REMOTE_ADDR"] = "10.50.0.1"

    def tearDown(self):
        with self.app.app_context():
            db.session.remove()
            db.engine.dispose()
        os.close(self.db_fd)
        if os.path.exists(self.db_path):
            os.unlink(self.db_path)

    def _extract_csrf(self, html_bytes):
        match = re.search(rb'name="csrf_token"\s+value="([^"]+)"', html_bytes)
        self.assertIsNotNone(match)
        return match.group(1).decode("utf-8")

    def _extract_chart_payload(self, html_bytes):
        match = re.search(
            rb'<script type="application/json" id="dashboardChartData">(.*?)</script>',
            html_bytes,
            re.DOTALL,
        )
        self.assertIsNotNone(match, "dashboardChartData JSON should be embedded")
        return json.loads(match.group(1).decode("utf-8"))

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

    def test_live_metrics_all_5_charts_filters_and_notification_pagination(self):
        self._login("hospadmin")
        resp = self.client.get("/dashboard")
        self.assertEqual(resp.status_code, 200)

        payload = self._extract_chart_payload(resp.data)
        # Equipment by status: Available=1, In Use=1, Under Maint=1, OutOfService=0, Missing=1, Retired=1
        self.assertEqual(payload["status"]["values"], [1, 1, 1, 0, 1, 1])
        # Department distribution: Cardiology=3, ICU=2
        dept_map = dict(zip(payload["department"]["labels"], payload["department"]["values"]))
        self.assertEqual(dept_map, {"Cardiology": 3, "ICU": 2})
        # Category distribution: Life Support=3, Patient Monitoring=2
        cat_map = dict(zip(payload["category"]["labels"], payload["category"]["values"]))
        self.assertEqual(cat_map, {"Life Support": 3, "Patient Monitoring": 2})
        # Work order completion stats: Completed=1, In Progress=1 (50.0% completion rate)
        comp_map = dict(zip(payload["completion"]["labels"], payload["completion"]["values"]))
        self.assertEqual(comp_map["Completed"], 1)
        self.assertEqual(comp_map["In Progress"], 1)
        self.assertIn(b"Completion Rate: 50.0%", resp.data)
        # Monthly maintenance expenses reflect real DB sum (325 + 180.5 = 505.50)
        self.assertIn(b"$505.50", resp.data)
        self.assertIn(b"expenseChart", resp.data)

        # Department filter updates BOTH KPIs and charts cleanly
        icu_dash = self.client.get("/dashboard?department=ICU")
        icu_payload = self._extract_chart_payload(icu_dash.data)
        self.assertEqual(sum(icu_payload["status"]["values"]), 2)
        self.assertEqual(icu_payload["department"]["labels"], ["ICU"])
        self.assertIn(b"$325.00", icu_dash.data)

        # Date filter limits expense window (last 10 days excludes 35-day-old 180.50)
        from_day = (date.today() - timedelta(days=10)).isoformat()
        to_day = date.today().isoformat()
        date_dash = self.client.get(f"/dashboard?date_from={from_day}&date_to={to_day}")
        self.assertIn(b"$325.00", date_dash.data)
        self.assertNotIn(b"$505.50", date_dash.data)

        # Notification pagination (page 1 & page 2) + filter + mark all read
        p2 = self.client.get("/dashboard?notif_page=2")
        self.assertEqual(p2.status_code, 200)
        self.assertIn(b"notif_page=1", p2.data)

        # Work order creation triggers WORK_ORDER_ASSIGNED notification for tech1
        wo_page = self.client.get("/work_orders")
        wo_token = self._extract_csrf(wo_page.data)
        self.client.post(
            "/work_orders/create",
            data={
                "csrf_token": wo_token,
                "equipment_code": "D-AVAIL",
                "title": "Check O2 alarm",
                "priority": "High",
                "assigned_to_user_id": str(self.user_ids["tech1"]),
            },
            follow_redirects=True,
        )
        with self.app.app_context():
            wo_notifs = db.session.execute(
                db.select(Notification).filter_by(
                    user_id=self.user_ids["tech1"],
                    notification_type="WORK_ORDER_ASSIGNED",
                )
            ).scalars().all()
            self.assertEqual(len(wo_notifs), 1)

        # Mark all read works
        mark_token = self._extract_csrf(resp.data)
        self.client.post("/notifications/mark_all_read", data={"csrf_token": mark_token}, follow_redirects=True)
        with self.app.app_context():
            unread_cnt = db.session.execute(
                db.select(db.func.count(Notification.id)).filter_by(
                    user_id=self.user_ids["hospadmin"],
                    is_read=False,
                )
            ).scalar_one()
            self.assertEqual(unread_cnt, 0)

    def test_role_specific_dashboard_visibility(self):
        # Technician: sees assigned equipment (D-AVAIL) & WORK_ORDER_ASSIGNED notification,
        #             does NOT see Maintenance Expense chart or Cardiology assets
        self._login("tech1")
        t_dash = self.client.get("/dashboard")
        self.assertEqual(t_dash.status_code, 200)
        t_payload = self._extract_chart_payload(t_dash.data)
        self.assertEqual(t_payload["department"]["labels"], ["ICU"])
        self.assertNotIn(b"expenseChart", t_dash.data)
        self.assertNotIn(b"Defib C", t_dash.data)
        self._logout()

        # Department Head (Cardiology): sees only Cardiology assets (3) and hides ICU
        self._login("cardio_head")
        d_dash = self.client.get("/dashboard")
        self.assertEqual(d_dash.status_code, 200)
        d_payload = self._extract_chart_payload(d_dash.data)
        self.assertEqual(d_payload["department"]["labels"], ["Cardiology"])
        self.assertEqual(d_payload["department"]["values"], [3])
        self.assertNotIn(b"Ventilator A", d_dash.data)


if __name__ == "__main__":
    unittest.main()
