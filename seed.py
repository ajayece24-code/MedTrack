"""Idempotent reference data seeding and secure CLI admin creation for MedTrack."""

from sqlalchemy.exc import SQLAlchemyError

from constants import DEPARTMENTS, SAMPLE_CATEGORIES, SAMPLE_DEPARTMENTS
from extensions import db
from models import AuditLog, Department, EquipmentCategory, Hospital, Role, User
from security import ALL_ROLES, ROLE_SUPER_ADMIN, validate_password_strength


DEFAULT_HOSPITAL_CODE = "MEDTRACK-MAIN"
DEFAULT_HOSPITAL_NAME = "MVJ Medical College and Research Hospital"


def ensure_reference_data():
    """Ensure canonical RBAC roles, primary hospital, and sample/standard departments exist."""
    role_map = {}
    for role_name, description in ALL_ROLES:
        role = db.session.execute(
            db.select(Role).filter_by(name=role_name)
        ).scalar_one_or_none()
        if role is None:
            role = Role(name=role_name, description=description)
            db.session.add(role)
            db.session.flush()
        role_map[role_name] = role

    hospital = db.session.execute(
        db.select(Hospital).filter_by(code=DEFAULT_HOSPITAL_CODE)
    ).scalar_one_or_none()
    if hospital is None:
        hospital = Hospital(
            code=DEFAULT_HOSPITAL_CODE,
            name=DEFAULT_HOSPITAL_NAME,
            city="Bangalore",
            state="Karnataka",
            country="India",
            email="support@medtrack.com",
        )
        db.session.add(hospital)
        db.session.flush()

    existing_depts = {
        dept.name: dept
        for dept in db.session.execute(
            db.select(Department).filter_by(hospital_id=hospital.id)
        ).scalars()
    }
    sample_by_name = {name: (code, desc) for name, code, desc in SAMPLE_DEPARTMENTS}
    for dept_name in DEPARTMENTS:
        code, desc = sample_by_name.get(dept_name, (None, None))
        if dept_name not in existing_depts:
            db.session.add(
                Department(
                    hospital_id=hospital.id,
                    name=dept_name,
                    code=code,
                    description=desc,
                    is_active=True,
                )
            )
        else:
            existing = existing_depts[dept_name]
            if code and not existing.code:
                existing.code = code
            if desc and not existing.description:
                existing.description = desc

    existing_cats = {
        cat.name: cat
        for cat in db.session.execute(db.select(EquipmentCategory)).scalars()
    }
    for cat_name, cat_desc, interval_days in SAMPLE_CATEGORIES:
        if cat_name not in existing_cats:
            db.session.add(
                EquipmentCategory(
                    name=cat_name,
                    description=cat_desc,
                    default_maintenance_interval_days=interval_days,
                )
            )

    db.session.flush()
    return role_map, hospital


def create_super_admin(username, email, password, full_name=None):
    """Create an initial Super Admin account with Argon2id hashing and complexity validation."""
    cleaned_username = (username or "").strip()
    cleaned_email = (email or "").strip().lower() or None
    if not cleaned_username:
        raise ValueError("Username is required.")

    strength_error = validate_password_strength(password)
    if strength_error:
        raise ValueError(strength_error)

    try:
        role_map, hospital = ensure_reference_data()
        existing = db.session.execute(
            db.select(User).filter_by(username=cleaned_username)
        ).scalar_one_or_none()
        if existing is not None:
            raise ValueError(f"Username '{cleaned_username}' already exists.")

        if cleaned_email:
            existing_email = db.session.execute(
                db.select(User).filter_by(email=cleaned_email)
            ).scalar_one_or_none()
            if existing_email is not None:
                raise ValueError(f"Email '{cleaned_email}' is already in use.")

        admin = User(
            username=cleaned_username,
            email=cleaned_email,
            full_name=(full_name or "MedTrack Super Administrator").strip(),
            role_id=role_map[ROLE_SUPER_ADMIN].id,
            hospital_id=hospital.id,
            is_active=True,
            must_change_password=False,
        )
        admin.set_password(password)
        db.session.add(admin)
        db.session.flush()
        db.session.add(
            AuditLog(
                user_id=admin.id,
                action="CREATE_SUPER_ADMIN_CLI",
                entity_type="User",
                entity_id=admin.id,
                details=f"Initial Super Admin '{admin.username}' created via CLI.",
            )
        )
        db.session.commit()
        return admin
    except SQLAlchemyError:
        db.session.rollback()
        raise


def seed_initial_data():
    """Seed baseline RBAC roles, hospital, and departments without hardcoded user accounts."""
    try:
        ensure_reference_data()
        db.session.commit()
    except SQLAlchemyError:
        db.session.rollback()
        raise
