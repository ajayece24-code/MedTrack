"""Read-only SQLite-to-PostgreSQL data migration utility for MedTrack.

Usage:
    Set DATABASE_URL to your PostgreSQL connection string, run migrations
    (`flask --app app db upgrade`), and run:

        python -m scripts.migrate_sqlite_to_postgres --sqlite-path medtrack.db
"""

import argparse
from datetime import datetime, timezone
import os
from pathlib import Path
import sqlite3

from app import create_app
from extensions import db
from models import (
    AuditLog,
    ContactMessage,
    Department,
    Equipment,
    MaintenanceRecord,
    Role,
    User,
)
from security import ROLE_SUPER_ADMIN
from seed import ensure_reference_data


def _parse_date_safe(raw_value):
    cleaned = (raw_value or "").strip()
    if not cleaned:
        return None
    try:
        return datetime.strptime(cleaned, "%Y-%m-%d").date()
    except ValueError:
        return None


def _parse_timestamp_safe(raw_value):
    cleaned = (raw_value or "").strip()
    if not cleaned:
        return datetime.now(timezone.utc)
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M", "%Y-%m-%d"):
        try:
            return datetime.strptime(cleaned, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return datetime.now(timezone.utc)


def _sqlite_table_exists(sqlite_conn, table_name):
    row = sqlite_conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?",
        (table_name,),
    ).fetchone()
    return row is not None


def migrate_sqlite_data(sqlite_path, flask_app):
    """Import legacy SQLite records into the configured SQLAlchemy database."""
    resolved = Path(sqlite_path).resolve()
    if not resolved.is_file():
        raise FileNotFoundError(f"SQLite database not found: {resolved}")

    uri = f"file:{resolved.as_posix()}?mode=ro"
    sqlite_conn = sqlite3.connect(uri, uri=True)
    sqlite_conn.row_factory = sqlite3.Row

    stats = {
        "users_migrated": 0,
        "users_skipped": 0,
        "equipment_migrated": 0,
        "equipment_skipped": 0,
        "maintenance_migrated": 0,
        "maintenance_skipped": 0,
        "orphaned_maintenance_skipped": 0,
        "messages_migrated": 0,
        "messages_skipped": 0,
    }

    try:
        with flask_app.app_context():
            try:
                role_map, hospital = ensure_reference_data()

                dept_cache = {
                    d.name: d
                    for d in db.session.execute(
                        db.select(Department).filter_by(hospital_id=hospital.id)
                    ).scalars()
                }

                # 1. Users
                if _sqlite_table_exists(sqlite_conn, "users"):
                    for row in sqlite_conn.execute(
                        "SELECT username, password_hash, role FROM users"
                    ):
                        username = (row["username"] or "").strip()
                        if not username:
                            continue
                        existing_user = db.session.execute(
                            db.select(User).filter_by(username=username)
                        ).scalar_one_or_none()
                        if existing_user is not None:
                            stats["users_skipped"] += 1
                            continue

                        raw_role = (row["role"] or "").strip()
                        role_name = ROLE_SUPER_ADMIN if raw_role.lower() in {"", "admin", "super admin"} else raw_role
                        role_obj = role_map.get(role_name)
                        if role_obj is None:
                            role_obj = db.session.execute(
                                db.select(Role).filter_by(name=role_name)
                            ).scalar_one_or_none()
                        if role_obj is None:
                            role_obj = Role(name=role_name, description=f"Migrated role: {role_name}")
                            db.session.add(role_obj)
                            db.session.flush()
                            role_map[role_name] = role_obj

                        db.session.add(
                            User(
                                username=username,
                                password_hash=row["password_hash"],
                                role_id=role_obj.id,
                                hospital_id=hospital.id,
                                is_active=True,
                            )
                        )
                        stats["users_migrated"] += 1

                db.session.flush()

                # 2. Equipment
                equipment_cache = {
                    eq.equipment_code: eq
                    for eq in db.session.execute(db.select(Equipment)).scalars()
                }
                if _sqlite_table_exists(sqlite_conn, "equipment"):
                    for row in sqlite_conn.execute(
                        "SELECT id, name, department, status, maintenance_date, maintenance_notes FROM equipment"
                    ):
                        eq_code = (row["id"] or "").strip()
                        if not eq_code:
                            continue
                        if eq_code in equipment_cache:
                            stats["equipment_skipped"] += 1
                            continue

                        dept_name = (row["department"] or "General Medicine").strip()
                        dept_obj = dept_cache.get(dept_name)
                        if dept_obj is None:
                            dept_obj = Department(hospital_id=hospital.id, name=dept_name)
                            db.session.add(dept_obj)
                            db.session.flush()
                            dept_cache[dept_name] = dept_obj

                        eq = Equipment(
                            equipment_code=eq_code,
                            name=(row["name"] or eq_code).strip(),
                            hospital_id=hospital.id,
                            department_id=dept_obj.id,
                            status=(row["status"] or "Available").strip(),
                            maintenance_date=_parse_date_safe(row["maintenance_date"]),
                            maintenance_notes=(row["maintenance_notes"] or "").strip() or None,
                        )
                        db.session.add(eq)
                        db.session.flush()
                        equipment_cache[eq_code] = eq
                        stats["equipment_migrated"] += 1

                # 3. Maintenance History -> MaintenanceRecord
                if _sqlite_table_exists(sqlite_conn, "maintenance_history"):
                    for row in sqlite_conn.execute(
                        "SELECT equipment_id, maintenance_date, maintenance_notes FROM maintenance_history"
                    ):
                        eq_code = (row["equipment_id"] or "").strip()
                        eq_obj = equipment_cache.get(eq_code)
                        if eq_obj is None:
                            stats["orphaned_maintenance_skipped"] += 1
                            continue

                        m_date = _parse_date_safe(row["maintenance_date"])
                        if m_date is None:
                            stats["maintenance_skipped"] += 1
                            continue

                        notes = (row["maintenance_notes"] or "").strip() or "Migrated maintenance record"
                        existing_rec = db.session.execute(
                            db.select(MaintenanceRecord.id).filter_by(
                                equipment_id=eq_obj.id,
                                maintenance_date=m_date,
                                maintenance_notes=notes,
                            )
                        ).scalar_one_or_none()
                        if existing_rec is not None:
                            stats["maintenance_skipped"] += 1
                            continue

                        db.session.add(
                            MaintenanceRecord(
                                equipment_id=eq_obj.id,
                                maintenance_date=m_date,
                                maintenance_notes=notes,
                            )
                        )
                        stats["maintenance_migrated"] += 1

                # 4. Contact Messages
                if _sqlite_table_exists(sqlite_conn, "contact_messages"):
                    for row in sqlite_conn.execute(
                        "SELECT name, email, subject, message, created_at FROM contact_messages"
                    ):
                        name = (row["name"] or "").strip()
                        email = (row["email"] or "").strip()
                        subject = (row["subject"] or "").strip()
                        message = (row["message"] or "").strip()
                        if not all([name, email, subject, message]):
                            stats["messages_skipped"] += 1
                            continue

                        existing_msg = db.session.execute(
                            db.select(ContactMessage.id).filter_by(
                                name=name,
                                email=email,
                                subject=subject,
                                message=message,
                            )
                        ).scalar_one_or_none()
                        if existing_msg is not None:
                            stats["messages_skipped"] += 1
                            continue

                        created_dt = _parse_timestamp_safe(row["created_at"])
                        db.session.add(
                            ContactMessage(
                                name=name,
                                email=email,
                                subject=subject,
                                message=message,
                                created_at=created_dt,
                                updated_at=created_dt,
                            )
                        )
                        stats["messages_migrated"] += 1

                db.session.add(
                    AuditLog(
                        action="SQLITE_MIGRATION",
                        entity_type="Database",
                        entity_id=resolved.name,
                        details=f"Migrated legacy SQLite data: {stats}",
                    )
                )
                db.session.commit()
            except Exception:
                db.session.rollback()
                raise
    finally:
        sqlite_conn.close()

    return stats


def main():
    default_sqlite = os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        "medtrack.db",
    )
    parser = argparse.ArgumentParser(
        description="Import existing SQLite data into MedTrack's PostgreSQL database."
    )
    parser.add_argument(
        "--sqlite-path",
        default=default_sqlite,
        help="Path to the legacy SQLite database file (opened read-only).",
    )
    parser.add_argument(
        "--database-url",
        default=None,
        help="Target SQLAlchemy database URL (defaults to DATABASE_URL env var).",
    )
    args = parser.parse_args()

    test_cfg = {"SQLALCHEMY_DATABASE_URI": args.database_url} if args.database_url else None
    flask_app = create_app(test_cfg)
    stats = migrate_sqlite_data(args.sqlite_path, flask_app)
    print("SQLite-to-PostgreSQL migration complete:")
    for key, value in stats.items():
        print(f"  {key}: {value}")


if __name__ == "__main__":
    main()
