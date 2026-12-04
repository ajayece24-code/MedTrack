"""Tests for SQLAlchemy models, Alembic migrations, PostgreSQL DDL, and SQLite import."""

from datetime import date, datetime, timezone
from decimal import Decimal
import os
from pathlib import Path
import sqlite3
import tempfile
import unittest

from flask_migrate import downgrade, upgrade
from sqlalchemy.dialects import postgresql
from sqlalchemy.exc import IntegrityError
from sqlalchemy.schema import CreateTable
from werkzeug.security import generate_password_hash

from app import create_app
from extensions import db
from models import (
    AuditLog,
    CalibrationRecord,
    ContactMessage,
    Department,
    Equipment,
    EquipmentAssignment,
    EquipmentCategory,
    Hospital,
    InventoryItem,
    Location,
    MaintenanceRecord,
    MaintenanceWorkOrder,
    Notification,
    Role,
    User,
    Vendor,
)
from scripts.migrate_sqlite_to_postgres import migrate_sqlite_data


class ModelsMigrationAndImportTests(unittest.TestCase):
    def setUp(self):
        self.db_fd, self.db_path = tempfile.mkstemp(suffix=".db")
        self.app = create_app(
            {
                "TESTING": True,
                "SQLALCHEMY_DATABASE_URI": f"sqlite:///{self.db_path}",
                "SECRET_KEY": "test-secret",
            }
        )
        with self.app.app_context():
            upgrade()

    def tearDown(self):
        with self.app.app_context():
            db.session.remove()
            db.engine.dispose()
        os.close(self.db_fd)
        if os.path.exists(self.db_path):
            os.unlink(self.db_path)

    def test_no_direct_sqlite3_in_application_business_logic(self):
        project_root = Path(__file__).resolve().parent.parent
        app_files = [
            project_root / "app.py",
            project_root / "config.py",
            project_root / "db.py",
            project_root / "extensions.py",
            project_root / "models.py",
            project_root / "security.py",
            project_root / "seed.py",
            *(project_root / "services").glob("*.py"),
        ]
        for path in app_files:
            content = path.read_text(encoding="utf-8")
            self.assertNotIn("sqlite3", content, f"Unexpected sqlite3 usage in {path.name}")

    def test_all_15_models_relationships_constraints_and_timestamps(self):
        with self.app.app_context():
            role = Role(name="biomedical_engineer", description="Biomedical engineering role")
            hospital = Hospital(code="HOSP-01", name="City General Hospital", city="Bangalore")
            vendor = Vendor(name="MedEquip Corp", email="service@medequip.example")
            category = EquipmentCategory(
                name="Life Support",
                default_maintenance_interval_days=90,
            )
            db.session.add_all([role, hospital, vendor, category])
            db.session.flush()

            dept = Department(hospital_id=hospital.id, name="ICU", code="ICU-01")
            db.session.add(dept)
            db.session.flush()

            location = Location(
                hospital_id=hospital.id,
                department_id=dept.id,
                name="ICU Ward A - Bed 1",
                building="Main",
                floor="2",
                room_number="201",
            )
            user = User(
                username="eng1",
                email="eng1@hospital.example",
                full_name="Biomedical Engineer",
                role_id=role.id,
                hospital_id=hospital.id,
                department_id=dept.id,
                password_hash=generate_password_hash("StrongPass!99"),
            )
            db.session.add_all([location, user])
            db.session.flush()

            equipment = Equipment(
                equipment_code="VENT-001",
                name="ICU Ventilator",
                hospital_id=hospital.id,
                department_id=dept.id,
                location_id=location.id,
                category_id=category.id,
                vendor_id=vendor.id,
                serial_number="SN-VENT-999",
                status="Available",
                maintenance_date=date(2026, 12, 1),
                maintenance_notes="Quarterly filter inspection",
            )
            db.session.add(equipment)
            db.session.flush()

            assignment = EquipmentAssignment(
                equipment_id=equipment.id,
                department_id=dept.id,
                location_id=location.id,
                assigned_to_user_id=user.id,
                notes="Assigned to ICU Bed 1",
            )
            maint_rec = MaintenanceRecord(
                equipment_id=equipment.id,
                performed_by_user_id=user.id,
                vendor_id=vendor.id,
                maintenance_date=date(2026, 11, 20),
                maintenance_notes="Replaced O2 sensor",
                cost=Decimal("245.50"),
            )
            work_order = MaintenanceWorkOrder(
                work_order_number="WO-2026-001",
                equipment_id=equipment.id,
                requested_by_user_id=user.id,
                assigned_to_user_id=user.id,
                vendor_id=vendor.id,
                title="Annual preventive maintenance",
                priority="High",
                status="Open",
                due_date=date(2026, 12, 1),
            )
            cal_rec = CalibrationRecord(
                equipment_id=equipment.id,
                performed_by_user_id=user.id,
                vendor_id=vendor.id,
                calibration_date=date(2026, 11, 15),
                next_due_date=date(2027, 11, 15),
                certificate_number="CERT-2026-88",
                result="Pass",
            )
            inv_item = InventoryItem(
                sku="FILTER-HEPA-01",
                name="HEPA Filter Pack",
                hospital_id=hospital.id,
                department_id=dept.id,
                vendor_id=vendor.id,
                quantity=20,
                reorder_level=5,
                unit="box",
            )
            notif = Notification(
                user_id=user.id,
                equipment_id=equipment.id,
                notification_type="MAINTENANCE_DUE",
                title="Ventilator maintenance due soon",
                message="VENT-001 is scheduled for maintenance on 2026-12-01.",
            )
            audit = AuditLog(
                user_id=user.id,
                action="CREATE",
                entity_type="Equipment",
                entity_id=equipment.equipment_code,
                details="Created VENT-001",
            )
            contact = ContactMessage(
                name="Nurse Maya",
                email="maya@hospital.example",
                subject="Calibration Check",
                message="Please verify calibration certificate.",
            )
            db.session.add_all(
                [assignment, maint_rec, work_order, cal_rec, inv_item, notif, audit, contact]
            )
            db.session.commit()

            # Verify relationships & timestamps across models
            fetched = db.session.execute(
                db.select(Equipment).filter_by(equipment_code="VENT-001")
            ).scalar_one()
            self.assertEqual(fetched.hospital.code, "HOSP-01")
            self.assertEqual(fetched.department_name, "ICU")
            self.assertEqual(fetched.location.room_number, "201")
            self.assertEqual(fetched.category.name, "Life Support")
            self.assertEqual(fetched.vendor.name, "MedEquip Corp")
            self.assertEqual(len(fetched.maintenance_records), 1)
            self.assertEqual(len(fetched.work_orders), 1)
            self.assertEqual(len(fetched.calibration_records), 1)
            self.assertEqual(len(fetched.assignments), 1)
            self.assertEqual(len(fetched.notifications), 1)
            self.assertIsNotNone(fetched.created_at)
            self.assertIsNotNone(fetched.updated_at)

            # Verify unique constraint enforcement & transaction rollback
            db.session.add(
                Equipment(
                    equipment_code="VENT-001",
                    name="Duplicate",
                    hospital_id=hospital.id,
                    department_id=dept.id,
                    status="Available",
                )
            )
            with self.assertRaises(IntegrityError):
                db.session.commit()
            db.session.rollback()

    def test_alembic_downgrade_upgrade_and_postgresql_ddl_compilation(self):
        with self.app.app_context():
            # Verify PostgreSQL dialect compiles every model table cleanly with indexes/FKs/TIMESTAMPTZ
            pg_dialect = postgresql.dialect()
            for table in db.metadata.sorted_tables:
                ddl = str(CreateTable(table).compile(dialect=pg_dialect))
                self.assertIn(f"CREATE TABLE {table.name}", ddl)
                self.assertIn("TIMESTAMP WITH TIME ZONE", ddl)

            # Verify Alembic downgrade and re-upgrade roundtrip
            downgrade(revision="base")
            inspector = db.inspect(db.engine)
            self.assertEqual(inspector.get_table_names(), ["alembic_version"])

            upgrade()
            inspector = db.inspect(db.engine)
            tables = set(inspector.get_table_names())
            expected = {
                "roles",
                "hospitals",
                "departments",
                "locations",
                "users",
                "vendors",
                "equipment_categories",
                "equipment",
                "equipment_assignments",
                "maintenance_records",
                "maintenance_work_orders",
                "calibration_records",
                "inventory_items",
                "notifications",
                "audit_logs",
                "contact_messages",
                "password_reset_tokens",
                "buildings",
                "floors",
                "department_permissions",
                "equipment_history",
                "maintenance_documents",
                "inventory_transactions",
            }
            self.assertTrue(expected.issubset(tables))

    def test_sqlite_to_postgres_migration_utility_preserves_data_and_is_idempotent(self):
        src_fd, src_path = tempfile.mkstemp(suffix=".db")
        os.close(src_fd)
        try:
            # Build a realistic legacy SQLite database
            src_conn = sqlite3.connect(src_path)
            src_conn.executescript(
                """
                CREATE TABLE users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT UNIQUE NOT NULL,
                    password_hash TEXT NOT NULL,
                    role TEXT NOT NULL DEFAULT 'admin'
                );
                CREATE TABLE equipment (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    department TEXT NOT NULL,
                    status TEXT NOT NULL,
                    maintenance_date TEXT,
                    maintenance_notes TEXT
                );
                CREATE TABLE maintenance_history (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    equipment_id TEXT NOT NULL,
                    maintenance_date TEXT NOT NULL,
                    maintenance_notes TEXT
                );
                CREATE TABLE contact_messages (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL,
                    email TEXT NOT NULL,
                    subject TEXT NOT NULL,
                    message TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                """
            )
            src_conn.execute(
                "INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
                ("legacy_admin", generate_password_hash("LegacySecret!1"), "admin"),
            )
            src_conn.execute(
                "INSERT INTO equipment (id, name, department, status, maintenance_date, maintenance_notes) VALUES (?, ?, ?, ?, ?, ?)",
                ("OLD-100", "Legacy Ultrasound", "Radiology", "Available", "2026-12-05", "Probe check"),
            )
            src_conn.execute(
                "INSERT INTO equipment (id, name, department, status, maintenance_date, maintenance_notes) VALUES (?, ?, ?, ?, ?, ?)",
                ("OLD-200", "Nuclear Scanner", "Nuclear Medicine", "Maintenance", "", ""),
            )
            src_conn.execute(
                "INSERT INTO maintenance_history (equipment_id, maintenance_date, maintenance_notes) VALUES (?, ?, ?)",
                ("OLD-100", "2026-10-15", "Replaced cable"),
            )
            # Orphaned row that should be skipped gracefully
            src_conn.execute(
                "INSERT INTO maintenance_history (equipment_id, maintenance_date, maintenance_notes) VALUES (?, ?, ?)",
                ("MISSING-999", "2026-10-15", "Orphan row"),
            )
            src_conn.execute(
                "INSERT INTO contact_messages (name, email, subject, message, created_at) VALUES (?, ?, ?, ?, ?)",
                ("Dr. Rao", "rao@hospital.org", "Equipment Issue", "Check scanner", "2026-11-01 09:30"),
            )
            src_conn.commit()
            src_conn.close()

            mtime_before = os.path.getmtime(src_path)
            stats_first = migrate_sqlite_data(src_path, self.app)
            self.assertEqual(stats_first["users_migrated"], 1)
            self.assertEqual(stats_first["equipment_migrated"], 2)
            self.assertEqual(stats_first["maintenance_migrated"], 1)
            self.assertEqual(stats_first["orphaned_maintenance_skipped"], 1)
            self.assertEqual(stats_first["messages_migrated"], 1)
            self.assertEqual(os.path.getmtime(src_path), mtime_before)

            # Running a second time must be idempotent with zero duplicates
            stats_second = migrate_sqlite_data(src_path, self.app)
            self.assertEqual(stats_second["users_migrated"], 0)
            self.assertEqual(stats_second["users_skipped"], 1)
            self.assertEqual(stats_second["equipment_migrated"], 0)
            self.assertEqual(stats_second["equipment_skipped"], 2)
            self.assertEqual(stats_second["maintenance_migrated"], 0)
            self.assertEqual(stats_second["maintenance_skipped"], 1)
            self.assertEqual(stats_second["messages_migrated"], 0)
            self.assertEqual(stats_second["messages_skipped"], 1)

            with self.app.app_context():
                self.assertEqual(db.session.execute(db.select(db.func.count(Equipment.id))).scalar_one(), 2)
                self.assertEqual(db.session.execute(db.select(db.func.count(MaintenanceRecord.id))).scalar_one(), 1)
                self.assertEqual(db.session.execute(db.select(db.func.count(User.id))).scalar_one(), 1)
                self.assertEqual(db.session.execute(db.select(db.func.count(ContactMessage.id))).scalar_one(), 1)
                legacy_eq = db.session.execute(
                    db.select(Equipment).filter_by(equipment_code="OLD-200")
                ).scalar_one()
                self.assertEqual(legacy_eq.department_name, "Nuclear Medicine")
        finally:
            if os.path.exists(src_path):
                os.unlink(src_path)


if __name__ == "__main__":
    unittest.main()
