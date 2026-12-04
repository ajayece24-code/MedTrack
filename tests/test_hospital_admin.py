"""Tests for the Hospital Administration module (profiles, config, departments, buildings, floors, locations, assignments, and permissions)."""

from datetime import date
import os
import re
import tempfile
import unittest

from flask_migrate import upgrade

from app import create_app
from constants import SAMPLE_DEPARTMENTS
from extensions import db
from models import (
    Building,
    Department,
    DepartmentPermission,
    Equipment,
    EquipmentAssignment,
    Floor,
    Hospital,
    Location,
    User,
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


class HospitalAdminModuleTests(unittest.TestCase):
    def setUp(self):
        self.db_fd, self.db_path = tempfile.mkstemp(suffix=".db")
        self.app = create_app(
            {
                "TESTING": True,
                "SQLALCHEMY_DATABASE_URI": f"sqlite:///{self.db_path}",
                "SECRET_KEY": "hosp-admin-test-secret",
                "RATELIMIT_ENABLED": False,
                "ITEMS_PER_PAGE": 5,
            }
        )
        with self.app.app_context():
            upgrade()
            role_map, hosp_a = ensure_reference_data()
            hosp_b = Hospital(code="HOSP-NORTH", name="North Medical Center", city="Mysore")
            db.session.add(hosp_b)
            db.session.flush()

            self.hosp_a_id = hosp_a.id
            self.hosp_b_id = hosp_b.id

            self.passwords = {}
            for uname, role_name, hosp_id in [
                ("superadmin", ROLE_SUPER_ADMIN, None),
                ("hospadmin", ROLE_HOSPITAL_ADMIN, hosp_a.id),
                ("biomed", ROLE_BIOMEDICAL_ENGINEER, hosp_a.id),
                ("tech1", ROLE_TECHNICIAN, hosp_a.id),
                ("depthead", ROLE_DEPARTMENT_HEAD, hosp_a.id),
                ("viewer", ROLE_VIEWER, hosp_a.id),
            ]:
                pw = f"{uname.capitalize()}!2026#Admin"
                self.passwords[uname] = pw
                u = User(
                    username=uname,
                    email=f"{uname}@medtrack.org",
                    full_name=role_name,
                    role_id=role_map[role_name].id,
                    hospital_id=hosp_id,
                    is_active=True,
                    must_change_password=False,
                )
                u.set_password(pw)
                db.session.add(u)
            db.session.commit()

        self.client = self.app.test_client()
        self.client.environ_base["REMOTE_ADDR"] = "10.10.0.1"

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
        login_page = self.client.get("/login")
        token = self._extract_csrf(login_page.data)
        return self.client.post(
            "/login",
            data={"username": username, "password": self.passwords[username], "csrf_token": token},
            follow_redirects=True,
        )

    def _logout(self):
        dash = self.client.get("/dashboard")
        token = self._extract_csrf(dash.data)
        return self.client.post("/logout", data={"csrf_token": token}, follow_redirects=True)

    def test_sample_departments_seeded_with_unique_codes(self):
        with self.app.app_context():
            depts = {
                d.name: d.code
                for d in db.session.execute(
                    db.select(Department).filter_by(hospital_id=self.hosp_a_id)
                ).scalars()
            }
            for name, code, _ in SAMPLE_DEPARTMENTS:
                self.assertIn(name, depts)
                self.assertEqual(depts[name], code)

    def test_hospital_profile_config_and_cross_hospital_security(self):
        self._login("hospadmin")
        overview = self.client.get("/hospital/")
        self.assertEqual(overview.status_code, 200)
        token = self._extract_csrf(overview.data)

        # Invalid profile email rejected
        bad_prof = self.client.post(
            "/hospital/profile",
            data={
                "csrf_token": token,
                "hospital_id": self.hosp_a_id,
                "name": "MVJ Hospital",
                "code": "MEDTRACK-MAIN",
                "email": "not-an-email",
            },
            follow_redirects=True,
        )
        self.assertIn(b"valid hospital email address", bad_prof.data)

        # Valid profile update
        ok_prof = self.client.post(
            "/hospital/profile",
            data={
                "csrf_token": token,
                "hospital_id": self.hosp_a_id,
                "name": "MVJ Specialty Hospital",
                "code": "MVJ-MAIN",
                "address": "100 Health Ave",
                "city": "Bangalore",
                "state": "Karnataka",
                "country": "India",
                "phone": "+91-80-55551234",
                "email": "admin@mvj.org",
            },
            follow_redirects=True,
        )
        self.assertEqual(ok_prof.status_code, 200)
        self.assertIn(b"Hospital profile updated successfully.", ok_prof.data)
        self.assertIn(b"MVJ Specialty Hospital", ok_prof.data)

        # Config validation & update
        bad_cfg = self.client.post(
            "/hospital/config",
            data={
                "csrf_token": token,
                "hospital_id": self.hosp_a_id,
                "timezone": "Asia/Kolkata",
                "maintenance_alert_days": 999,
                "default_page_size": 15,
            },
            follow_redirects=True,
        )
        self.assertIn(b"between 1 and 365 days", bad_cfg.data)

        ok_cfg = self.client.post(
            "/hospital/config",
            data={
                "csrf_token": token,
                "hospital_id": self.hosp_a_id,
                "timezone": "Asia/Kolkata",
                "maintenance_alert_days": 14,
                "default_page_size": 10,
                "require_work_order_approval": "1",
                "allow_cross_department_transfer": "1",
            },
            follow_redirects=True,
        )
        self.assertIn(b"Hospital configuration updated successfully.", ok_cfg.data)

        # Hospital Admin cannot access or modify another hospital
        self.assertEqual(self.client.get(f"/hospital/?hospital_id={self.hosp_b_id}").status_code, 403)
        self.assertEqual(
            self.client.post(
                "/hospital/create",
                data={"csrf_token": token, "name": "H3", "code": "H3"},
            ).status_code,
            403,
        )
        self._logout()

        # Super Admin can create a new hospital with sample departments
        self._login("superadmin")
        sa_page = self.client.get("/hospital/")
        sa_token = self._extract_csrf(sa_page.data)
        created = self.client.post(
            "/hospital/create",
            data={
                "csrf_token": sa_token,
                "name": "South Medical Institute",
                "code": "SMI-01",
                "city": "Chennai",
                "seed_sample_departments": "1",
            },
            follow_redirects=True,
        )
        self.assertEqual(created.status_code, 200)
        self.assertIn(b"South Medical Institute", created.data)

    def test_department_crud_duplicate_code_prevention_stats_and_activation(self):
        self._login("hospadmin")
        dept_page = self.client.get("/hospital/departments")
        self.assertEqual(dept_page.status_code, 200)
        token = self._extract_csrf(dept_page.data)

        # Duplicate department code within hospital prevented (case-insensitive: 'icu' matches 'ICU')
        dup_code = self.client.post(
            "/hospital/departments/create",
            data={
                "csrf_token": token,
                "hospital_id": self.hosp_a_id,
                "name": "ICU Annex",
                "code": "icu",
            },
            follow_redirects=True,
        )
        self.assertIn(b"already exists in this hospital", dup_code.data)

        # Create valid custom department
        ok_create = self.client.post(
            "/hospital/departments/create",
            data={
                "csrf_token": token,
                "hospital_id": self.hosp_a_id,
                "name": "Burn Unit",
                "code": "BURN",
                "description": "Critical burn care",
            },
            follow_redirects=True,
        )
        self.assertEqual(ok_create.status_code, 200)
        self.assertIn(b"Department &#39;Burn Unit&#39; (BURN) created.", ok_create.data)

        with self.app.app_context():
            burn = db.session.execute(
                db.select(Department).filter_by(hospital_id=self.hosp_a_id, code="BURN")
            ).scalar_one()
            burn_id = burn.id
            db.session.add(
                Equipment(
                    equipment_code="BURN-EQ-1",
                    name="Fluid Warmer",
                    hospital_id=self.hosp_a_id,
                    department_id=burn_id,
                    status="Available",
                )
            )
            db.session.commit()

        # Search and pagination on departments
        search_resp = self.client.get("/hospital/departments?q=BURN")
        self.assertEqual(search_resp.status_code, 200)
        self.assertIn(b"Burn Unit", search_resp.data)
        self.assertIn(b"(1 / 0 / 0)", search_resp.data)

        # Edit department
        edit_resp = self.client.post(
            f"/hospital/departments/{burn_id}/edit",
            data={
                "csrf_token": token,
                "hospital_id": self.hosp_a_id,
                "name": "Burn & Trauma Unit",
                "code": "BTU",
                "description": "Updated description",
            },
            follow_redirects=True,
        )
        self.assertEqual(edit_resp.status_code, 200)
        self.assertIn(b"Burn &amp; Trauma Unit", edit_resp.data)

        # Cannot delete non-empty department
        del_blocked = self.client.post(
            f"/hospital/departments/{burn_id}/delete",
            data={"csrf_token": token, "hospital_id": self.hosp_a_id},
            follow_redirects=True,
        )
        self.assertIn(b"Cannot delete", del_blocked.data)

        # Deactivate department -> inactive filter shows it & blocks new user/equipment assignment
        deact = self.client.post(
            f"/hospital/departments/{burn_id}/toggle_active",
            data={"csrf_token": token, "hospital_id": self.hosp_a_id},
            follow_redirects=True,
        )
        self.assertIn(b"has been deactivated.", deact.data)
        inactive_list = self.client.get("/hospital/departments?status=inactive")
        self.assertIn(b"Burn &amp; Trauma Unit", inactive_list.data)

        # Reactivate
        react = self.client.post(
            f"/hospital/departments/{burn_id}/toggle_active",
            data={"csrf_token": token, "hospital_id": self.hosp_a_id},
            follow_redirects=True,
        )
        self.assertIn(b"has been activated.", react.data)

    def test_buildings_floors_locations_and_equipment_assignment(self):
        self._login("hospadmin")
        b_page = self.client.get("/hospital/buildings")
        token = self._extract_csrf(b_page.data)

        # Create building
        self.client.post(
            "/hospital/buildings/create",
            data={
                "csrf_token": token,
                "hospital_id": self.hosp_a_id,
                "code": "MAIN-A",
                "name": "Main Surgical Tower",
            },
            follow_redirects=True,
        )
        with self.app.app_context():
            bldg = db.session.execute(db.select(Building).filter_by(code="MAIN-A")).scalar_one()
            bldg_id = bldg.id

        # Create floor
        self.client.post(
            "/hospital/floors/create",
            data={
                "csrf_token": token,
                "hospital_id": self.hosp_a_id,
                "building_id": bldg_id,
                "floor_number": "2",
                "name": "Second Floor",
            },
            follow_redirects=True,
        )
        with self.app.app_context():
            floor = db.session.execute(db.select(Floor).filter_by(building_id=bldg_id)).scalar_one()
            floor_id = floor.id
            icu_dept = db.session.execute(
                db.select(Department).filter_by(hospital_id=self.hosp_a_id, name="ICU")
            ).scalar_one()
            icu_id = icu_dept.id
            cardio_dept = db.session.execute(
                db.select(Department).filter_by(hospital_id=self.hosp_a_id, name="Cardiology")
            ).scalar_one()
            cardio_id = cardio_dept.id

        # Create location
        loc_resp = self.client.post(
            "/hospital/locations/create",
            data={
                "csrf_token": token,
                "hospital_id": self.hosp_a_id,
                "name": "ICU Bay 4",
                "code": "ICU-BAY4",
                "location_type": "ICU Bay",
                "building_id": bldg_id,
                "floor_id": floor_id,
                "department_id": icu_id,
                "room_number": "204B",
            },
            follow_redirects=True,
        )
        self.assertEqual(loc_resp.status_code, 200)
        self.assertIn(b"Location &#39;ICU Bay 4&#39; created.", loc_resp.data)

        with self.app.app_context():
            loc = db.session.execute(db.select(Location).filter_by(code="ICU-BAY4")).scalar_one()
            loc_id = loc.id
            eq = Equipment(
                equipment_code="VENT-77",
                name="Transport Ventilator",
                hospital_id=self.hosp_a_id,
                department_id=cardio_id,
                status="Available",
            )
            db.session.add(eq)
            db.session.commit()

        # Assign equipment to ICU + ICU Bay 4
        assign_resp = self.client.post(
            "/hospital/assignments/assign",
            data={
                "csrf_token": token,
                "hospital_id": self.hosp_a_id,
                "equipment_code": "VENT-77",
                "department_id": icu_id,
                "location_id": loc_id,
                "notes": "Moved to ICU Bay 4",
            },
            follow_redirects=True,
        )
        self.assertEqual(assign_resp.status_code, 200)
        self.assertIn(b"VENT-77", assign_resp.data)
        self.assertIn(b"ICU Bay 4", assign_resp.data)

        # Verify details page shows physical location and Assignment row persisted
        details = self.client.get("/equipment_details/VENT-77")
        self.assertIn(b"ICU Bay 4", details.data)
        self.assertIn(b"Main Surgical Tower", details.data)

        with self.app.app_context():
            eq = db.session.execute(db.select(Equipment).filter_by(equipment_code="VENT-77")).scalar_one()
            self.assertEqual(eq.department_id, icu_id)
            self.assertEqual(eq.location_id, loc_id)
            self.assertEqual(
                db.session.execute(db.select(db.func.count(EquipmentAssignment.id))).scalar_one(),
                1,
            )

        # Disallow cross-department transfer in config -> transfer blocked with 403
        self.client.post(
            "/hospital/config",
            data={
                "csrf_token": token,
                "hospital_id": self.hosp_a_id,
                "timezone": "Asia/Kolkata",
                "maintenance_alert_days": 7,
                "default_page_size": 15,
            },
        )
        blocked_transfer = self.client.post(
            "/hospital/assignments/assign",
            data={
                "csrf_token": token,
                "hospital_id": self.hosp_a_id,
                "equipment_code": "VENT-77",
                "department_id": cardio_id,
            },
        )
        self.assertEqual(blocked_transfer.status_code, 403)

    def test_user_department_assignment_and_department_specific_permissions(self):
        with self.app.app_context():
            dept_icu = db.session.execute(
                db.select(Department).filter_by(hospital_id=self.hosp_a_id, name="ICU")
            ).scalar_one()
            dept_cardio = db.session.execute(
                db.select(Department).filter_by(hospital_id=self.hosp_a_id, name="Cardiology")
            ).scalar_one()
            dept_head = db.session.execute(db.select(User).filter_by(username="depthead")).scalar_one()
            biomed = db.session.execute(db.select(User).filter_by(username="biomed")).scalar_one()

            self.icu_id = dept_icu.id
            self.cardio_id = dept_cardio.id
            self.dept_head_id = dept_head.id
            self.biomed_id = biomed.id

            db.session.add_all(
                [
                    Equipment(
                        equipment_code="ICU-901",
                        name="ICU Monitor",
                        hospital_id=self.hosp_a_id,
                        department_id=self.icu_id,
                        status="Available",
                    ),
                    Equipment(
                        equipment_code="CARD-901",
                        name="Cardio Echo",
                        hospital_id=self.hosp_a_id,
                        department_id=self.cardio_id,
                        status="Available",
                    ),
                ]
            )
            db.session.commit()

        # Assign depthead to Cardiology & restrict biomed to ICU only via DepartmentPermission
        self._login("hospadmin")
        perm_page = self.client.get("/hospital/permissions")
        token = self._extract_csrf(perm_page.data)

        self.client.post(
            "/hospital/permissions/assign_user_department",
            data={
                "csrf_token": token,
                "hospital_id": self.hosp_a_id,
                "user_id": self.dept_head_id,
                "department_id": self.cardio_id,
            },
            follow_redirects=True,
        )
        self.client.post(
            "/hospital/permissions/grant",
            data={
                "csrf_token": token,
                "hospital_id": self.hosp_a_id,
                "user_id": self.biomed_id,
                "department_id": self.icu_id,
                "can_view": "1",
                "can_edit_equipment": "1",
                "can_manage_maintenance": "1",
            },
            follow_redirects=True,
        )
        self._logout()

        # Biomed now has explicit department permission on ICU only -> Cardiology denied (403)
        self._login("biomed")
        self.assertEqual(self.client.get("/equipment_details/ICU-901").status_code, 200)
        self.assertEqual(self.client.get("/equipment_details/CARD-901").status_code, 403)
        self.assertEqual(self.client.get("/hospital/").status_code, 403)
        self.assertEqual(self.client.get("/hospital/departments").status_code, 403)
        self._logout()

        # Non-admin roles cannot access hospital admin management routes
        for role_user in ["tech1", "depthead", "viewer"]:
            self._login(role_user)
            self.assertEqual(self.client.get("/hospital/").status_code, 403)
            self.assertEqual(self.client.get("/hospital/departments").status_code, 403)
            self.assertEqual(self.client.get("/hospital/buildings").status_code, 403)
            self.assertEqual(self.client.get("/hospital/locations").status_code, 403)
            self.assertEqual(self.client.get("/hospital/permissions").status_code, 403)
            self._logout()


if __name__ == "__main__":
    unittest.main()
