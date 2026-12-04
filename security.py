"""Authentication, Argon2id password hashing, and RBAC helpers for MedTrack."""

from functools import wraps
import hashlib
import re
import secrets

from argon2 import PasswordHasher, Type
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from flask import abort, current_app, flash, redirect, request, url_for
from flask_login import current_user
from sqlalchemy import exists, or_
from werkzeug.security import check_password_hash as werkzeug_check_hash

from extensions import db

# Argon2id password hasher (OWASP recommended type)
password_hasher = PasswordHasher(
    time_cost=3,
    memory_cost=65536,
    parallelism=4,
    hash_len=32,
    salt_len=16,
    type=Type.ID,
)

# Canonical Role Names
ROLE_SUPER_ADMIN = "Super Admin"
ROLE_HOSPITAL_ADMIN = "Hospital Admin"
ROLE_BIOMEDICAL_ENGINEER = "Biomedical Engineer"
ROLE_TECHNICIAN = "Technician"
ROLE_DEPARTMENT_HEAD = "Department Head"
ROLE_VIEWER = "Viewer"

ALL_ROLES = [
    (ROLE_SUPER_ADMIN, "Full system configuration and access across all hospitals."),
    (ROLE_HOSPITAL_ADMIN, "Manage users, departments, and equipment within the assigned hospital."),
    (ROLE_BIOMEDICAL_ENGINEER, "Manage equipment, maintenance, and calibration."),
    (ROLE_TECHNICIAN, "Access assigned maintenance jobs and update service records."),
    (ROLE_DEPARTMENT_HEAD, "Access authorized department equipment and reports."),
    (ROLE_VIEWER, "Read-only access to authorized information and audit trails."),
]

# Fine-grained permissions
PERM_SYSTEM_ADMIN = "system:admin"
PERM_HOSPITAL_MANAGE = "hospital:manage"
PERM_USERS_MANAGE = "users:manage"
PERM_DEPARTMENTS_MANAGE = "departments:manage"
PERM_LOCATIONS_MANAGE = "locations:manage"
PERM_EQUIPMENT_READ = "equipment:read"
PERM_EQUIPMENT_WRITE = "equipment:write"
PERM_EQUIPMENT_ASSIGN = "equipment:assign"
PERM_EQUIPMENT_DELETE = "equipment:delete"
PERM_EQUIPMENT_INSPECT = "equipment:inspect"
PERM_MAINTENANCE_READ = "maintenance:read"
PERM_MAINTENANCE_WRITE = "maintenance:write"
PERM_CALIBRATION_MANAGE = "calibration:manage"
PERM_WORKORDERS_READ = "workorders:read"
PERM_WORKORDERS_MANAGE = "workorders:manage"
PERM_WORKORDERS_UPDATE = "workorders:update"
PERM_WORKORDERS_CLOSE = "workorders:close"
PERM_INVENTORY_READ = "inventory:read"
PERM_INVENTORY_MANAGE = "inventory:manage"
PERM_INVENTORY_CONSUME = "inventory:consume"
PERM_VENDORS_READ = "vendors:read"
PERM_VENDORS_MANAGE = "vendors:manage"
PERM_REPORTS_READ = "reports:read"
PERM_REPORTS_SENSITIVE = "reports:sensitive"
PERM_MESSAGES_READ = "messages:read"
PERM_AUDIT_READ = "audit:read"
PERM_PUBLIC_PORTAL_MANAGE = "public_portal:manage"
PERM_QUEUE_MANAGE = "queue:manage"

ROLE_PERMISSIONS = {
    ROLE_SUPER_ADMIN: {
        PERM_SYSTEM_ADMIN,
        PERM_HOSPITAL_MANAGE,
        PERM_USERS_MANAGE,
        PERM_DEPARTMENTS_MANAGE,
        PERM_LOCATIONS_MANAGE,
        PERM_EQUIPMENT_READ,
        PERM_EQUIPMENT_WRITE,
        PERM_EQUIPMENT_ASSIGN,
        PERM_EQUIPMENT_DELETE,
        PERM_EQUIPMENT_INSPECT,
        PERM_MAINTENANCE_READ,
        PERM_MAINTENANCE_WRITE,
        PERM_CALIBRATION_MANAGE,
        PERM_WORKORDERS_READ,
        PERM_WORKORDERS_MANAGE,
        PERM_WORKORDERS_UPDATE,
        PERM_WORKORDERS_CLOSE,
        PERM_INVENTORY_READ,
        PERM_INVENTORY_MANAGE,
        PERM_INVENTORY_CONSUME,
        PERM_VENDORS_READ,
        PERM_VENDORS_MANAGE,
        PERM_REPORTS_READ,
        PERM_REPORTS_SENSITIVE,
        PERM_MESSAGES_READ,
        PERM_AUDIT_READ,
        PERM_PUBLIC_PORTAL_MANAGE,
        PERM_QUEUE_MANAGE,
    },
    ROLE_HOSPITAL_ADMIN: {
        PERM_HOSPITAL_MANAGE,
        PERM_USERS_MANAGE,
        PERM_DEPARTMENTS_MANAGE,
        PERM_LOCATIONS_MANAGE,
        PERM_EQUIPMENT_READ,
        PERM_EQUIPMENT_WRITE,
        PERM_EQUIPMENT_ASSIGN,
        PERM_EQUIPMENT_DELETE,
        PERM_EQUIPMENT_INSPECT,
        PERM_MAINTENANCE_READ,
        PERM_MAINTENANCE_WRITE,
        PERM_WORKORDERS_READ,
        PERM_WORKORDERS_MANAGE,
        PERM_WORKORDERS_UPDATE,
        PERM_WORKORDERS_CLOSE,
        PERM_INVENTORY_READ,
        PERM_INVENTORY_MANAGE,
        PERM_INVENTORY_CONSUME,
        PERM_VENDORS_READ,
        PERM_VENDORS_MANAGE,
        PERM_REPORTS_READ,
        PERM_REPORTS_SENSITIVE,
        PERM_MESSAGES_READ,
        PERM_AUDIT_READ,
        PERM_PUBLIC_PORTAL_MANAGE,
        PERM_QUEUE_MANAGE,
    },
    ROLE_BIOMEDICAL_ENGINEER: {
        PERM_EQUIPMENT_READ,
        PERM_EQUIPMENT_WRITE,
        PERM_EQUIPMENT_ASSIGN,
        PERM_EQUIPMENT_DELETE,
        PERM_EQUIPMENT_INSPECT,
        PERM_MAINTENANCE_READ,
        PERM_MAINTENANCE_WRITE,
        PERM_CALIBRATION_MANAGE,
        PERM_WORKORDERS_READ,
        PERM_WORKORDERS_MANAGE,
        PERM_WORKORDERS_UPDATE,
        PERM_WORKORDERS_CLOSE,
        PERM_INVENTORY_READ,
        PERM_INVENTORY_MANAGE,
        PERM_INVENTORY_CONSUME,
        PERM_VENDORS_READ,
        PERM_VENDORS_MANAGE,
        PERM_REPORTS_READ,
        PERM_REPORTS_SENSITIVE,
        PERM_QUEUE_MANAGE,
    },
    ROLE_TECHNICIAN: {
        PERM_EQUIPMENT_READ,
        PERM_MAINTENANCE_READ,
        PERM_MAINTENANCE_WRITE,
        PERM_WORKORDERS_READ,
        PERM_WORKORDERS_UPDATE,
        PERM_INVENTORY_READ,
        PERM_INVENTORY_CONSUME,
    },
    ROLE_DEPARTMENT_HEAD: {
        PERM_EQUIPMENT_READ,
        PERM_MAINTENANCE_READ,
        PERM_WORKORDERS_READ,
        PERM_INVENTORY_READ,
        PERM_VENDORS_READ,
        PERM_REPORTS_READ,
        PERM_QUEUE_MANAGE,
    },
    ROLE_VIEWER: {
        PERM_EQUIPMENT_READ,
        PERM_MAINTENANCE_READ,
        PERM_WORKORDERS_READ,
        PERM_INVENTORY_READ,
        PERM_VENDORS_READ,
        PERM_REPORTS_READ,
        PERM_AUDIT_READ,
    },
}


def hash_password(raw_password):
    """Hash a plaintext password using Argon2id."""
    return password_hasher.hash(raw_password)


def verify_password_with_upgrade(stored_hash, raw_password):
    """Verify password against Argon2id (or legacy Werkzeug hash), returning (ok, new_hash)."""
    if not stored_hash or not raw_password:
        return False, None

    if stored_hash.startswith("$argon2"):
        try:
            password_hasher.verify(stored_hash, raw_password)
        except (VerifyMismatchError, VerificationError, InvalidHashError):
            return False, None
        if password_hasher.check_needs_rehash(stored_hash):
            return True, password_hasher.hash(raw_password)
        return True, None

    # Seamless legacy migration path for users imported from SQLite
    if werkzeug_check_hash(stored_hash, raw_password):
        return True, password_hasher.hash(raw_password)
    return False, None


def validate_password_strength(password):
    """Enforce production password complexity rules; return error string or None."""
    if not password or len(password) < 12:
        return "Password must be at least 12 characters long."
    if not re.search(r"[A-Z]", password):
        return "Password must include at least one uppercase letter."
    if not re.search(r"[a-z]", password):
        return "Password must include at least one lowercase letter."
    if not re.search(r"\d", password):
        return "Password must include at least one digit."
    if not re.search(r"[^A-Za-z0-9]", password):
        return "Password must include at least one special character."
    return None


def generate_reset_token():
    """Return a pair (raw_token, sha256_token_hash) for secure expiring resets."""
    raw_token = secrets.token_urlsafe(32)
    token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
    return raw_token, token_hash


def hash_reset_token(raw_token):
    """Compute SHA-256 hex digest for an incoming reset token."""
    return hashlib.sha256((raw_token or "").encode("utf-8")).hexdigest()


def get_role_name(user):
    """Return canonical role name for a user or None."""
    if not user or not getattr(user, "role", None):
        return None
    return user.role.name


def has_permission(user, permission):
    """Check whether an authenticated, active user holds a specific permission."""
    if not user or not getattr(user, "is_authenticated", False) or not getattr(user, "is_active", False):
        return False
    role_name = get_role_name(user)
    return permission in ROLE_PERMISSIONS.get(role_name, set())


def get_authorized_department_ids(user):
    """Return a set of authorized department IDs for a user, or None if unrestricted."""
    from models import DepartmentPermission

    role_name = get_role_name(user)
    if role_name in {ROLE_SUPER_ADMIN, ROLE_HOSPITAL_ADMIN}:
        return None

    perms = db.session.execute(
        db.select(DepartmentPermission).filter_by(user_id=user.id)
    ).scalars().all()
    explicit_view_ids = {p.department_id for p in perms if p.can_view}

    if role_name == ROLE_DEPARTMENT_HEAD:
        allowed = set(explicit_view_ids)
        if user.department_id is not None:
            allowed.add(user.department_id)
        return allowed

    if perms:
        allowed = set(explicit_view_ids)
        if user.department_id is not None:
            allowed.add(user.department_id)
        return allowed

    if user.department_id is not None:
        return {user.department_id}

    return None


def has_department_permission(user, department_id, action="view"):
    """Verify department-level permission ('view', 'edit_equipment', 'manage_maintenance')."""
    from models import Department, DepartmentPermission

    if not user or not user.is_authenticated or not user.is_active:
        return False

    role_name = get_role_name(user)
    if role_name == ROLE_SUPER_ADMIN:
        return True

    dept = db.session.get(Department, department_id)
    if dept is None:
        return False

    if user.hospital_id is not None and dept.hospital_id != user.hospital_id:
        return False

    if role_name == ROLE_HOSPITAL_ADMIN:
        return True

    explicit = db.session.execute(
        db.select(DepartmentPermission).filter_by(user_id=user.id, department_id=department_id)
    ).scalar_one_or_none()
    if explicit is not None:
        if action == "view":
            return explicit.can_view
        if action == "edit_equipment":
            return explicit.can_view and explicit.can_edit_equipment
        if action == "manage_maintenance":
            return explicit.can_view and explicit.can_manage_maintenance
        return False

    allowed_ids = get_authorized_department_ids(user)
    if allowed_ids is not None and department_id not in allowed_ids:
        return False

    if action == "view":
        return has_permission(user, PERM_EQUIPMENT_READ)
    if action == "edit_equipment":
        return has_permission(user, PERM_EQUIPMENT_WRITE)
    if action == "manage_maintenance":
        return has_permission(user, PERM_MAINTENANCE_WRITE)
    return False


def scope_equipment_query(query, user):
    """Restrict an Equipment SQLAlchemy select statement to the user's authorized scope."""
    from models import Equipment, EquipmentAssignment, MaintenanceWorkOrder

    role_name = get_role_name(user)
    if role_name == ROLE_SUPER_ADMIN:
        return query

    if user.hospital_id is not None:
        query = query.filter(Equipment.hospital_id == user.hospital_id)

    allowed_dept_ids = get_authorized_department_ids(user)
    if allowed_dept_ids is not None:
        if not allowed_dept_ids:
            return query.filter(False)
        query = query.filter(Equipment.department_id.in_(allowed_dept_ids))

    if role_name == ROLE_TECHNICIAN:
        assigned_wo = exists().where(
            MaintenanceWorkOrder.equipment_id == Equipment.id,
            MaintenanceWorkOrder.assigned_to_user_id == user.id,
        )
        assigned_eq = exists().where(
            EquipmentAssignment.equipment_id == Equipment.id,
            EquipmentAssignment.assigned_to_user_id == user.id,
            EquipmentAssignment.returned_at.is_(None),
        )
        return query.filter(or_(assigned_wo, assigned_eq))

    return query


def can_access_equipment(user, equipment):
    """Return True if user is authorized to access the given Equipment record."""
    if not user or not user.is_authenticated or not user.is_active:
        return False

    role_name = get_role_name(user)
    if role_name == ROLE_SUPER_ADMIN:
        return True

    if user.hospital_id is not None and equipment.hospital_id != user.hospital_id:
        return False

    allowed_dept_ids = get_authorized_department_ids(user)
    if allowed_dept_ids is not None and equipment.department_id not in allowed_dept_ids:
        return False

    if role_name == ROLE_TECHNICIAN:
        from models import EquipmentAssignment, MaintenanceWorkOrder

        has_wo = db.session.execute(
            db.select(MaintenanceWorkOrder.id).filter_by(
                equipment_id=equipment.id,
                assigned_to_user_id=user.id,
            )
        ).first()
        if has_wo is not None:
            return True
        has_assignment = db.session.execute(
            db.select(EquipmentAssignment.id).filter(
                EquipmentAssignment.equipment_id == equipment.id,
                EquipmentAssignment.assigned_to_user_id == user.id,
                EquipmentAssignment.returned_at.is_(None),
            )
        ).first()
        return has_assignment is not None

    return role_name in {ROLE_HOSPITAL_ADMIN, ROLE_BIOMEDICAL_ENGINEER, ROLE_DEPARTMENT_HEAD, ROLE_VIEWER}


def record_security_audit(action, entity_type, entity_id, details=None, user_id=None):
    """Persist an audit entry for authentication or authorization events."""
    from models import AuditLog

    uid = user_id if user_id is not None else (
        current_user.id if getattr(current_user, "is_authenticated", False) else None
    )
    db.session.add(
        AuditLog(
            user_id=uid,
            action=action,
            entity_type=entity_type,
            entity_id=str(entity_id),
            details=details,
            ip_address=request.remote_addr if request else None,
        )
    )


def permission_required(permission):
    """Enforce authentication, active status, forced password change, and RBAC permission."""

    def decorator(func):
        @wraps(func)
        def wrapper(*args, **kwargs):
            if not current_user.is_authenticated:
                flash("Please log in to continue.", "warning")
                return redirect(url_for("login"))

            if not current_user.is_active:
                flash("Your account is deactivated. Contact an administrator.", "danger")
                return redirect(url_for("login"))

            if current_user.must_change_password and request.endpoint not in {"change_password", "logout"}:
                flash("You must change your temporary password before accessing MedTrack.", "warning")
                return redirect(url_for("change_password"))

            from services.mfa import is_mfa_required_for_user

            if (
                not current_user.mfa_enabled
                and is_mfa_required_for_user(current_user, current_app.config)
                and request.endpoint not in {"mfa_setup", "change_password", "logout", "static"}
            ):
                flash("Multi-Factor Authentication (MFA) enrollment is required for your role before accessing MedTrack.", "warning")
                return redirect(url_for("mfa_setup"))

            if not has_permission(current_user, permission):
                try:
                    record_security_audit(
                        "ACCESS_DENIED",
                        "Route",
                        request.path,
                        f"User '{current_user.username}' (role={get_role_name(current_user)}) denied permission '{permission}'.",
                    )
                    db.session.commit()
                except Exception:
                    db.session.rollback()
                abort(403)

            return func(*args, **kwargs)

        return wrapper

    return decorator
