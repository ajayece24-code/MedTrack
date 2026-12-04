"""MedTrack Smart Hospital Asset Management Platform (PostgreSQL + Flask-Login + RBAC)."""

from datetime import datetime, timedelta
from decimal import Decimal, InvalidOperation
import logging
from logging.handlers import RotatingFileHandler
import os
from pathlib import Path
import re
import secrets
from urllib.parse import urljoin, urlsplit

import click
from flask import (
    Flask,
    abort,
    flash,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    send_file,
    send_from_directory,
    session,
    url_for,
)
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_login import current_user, login_required, login_user, logout_user
from flask_wtf.csrf import CSRFError
import sqlalchemy as sa
from sqlalchemy import or_
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import joinedload
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.utils import safe_join

from config import Config, build_engine_options, normalize_database_url
from constants import (
    CALIBRATION_RESULTS,
    CONDITIONS,
    CONTACT_ISSUES,
    DEPARTMENTS,
    INVENTORY_CATEGORIES,
    INVENTORY_TRANSACTION_TYPES,
    INVENTORY_UNITS,
    MAINTENANCE_FREQUENCIES,
    STATUSES,
    WORK_ORDER_PRIORITIES,
    WORK_ORDER_STATUSES,
    WORK_ORDER_TYPES,
)
from extensions import csrf, db, login_manager, migrate
from models import (
    AuditLog,
    CalibrationRecord,
    ContactMessage,
    Department,
    DoctorProfile,
    Equipment,
    EquipmentAssignment,
    EquipmentCategory,
    EquipmentHistory,
    Hospital,
    Location,
    MaintenanceDocument,
    MaintenanceRecord,
    MaintenanceWorkOrder,
    Notification,
    PasswordResetToken,
    PublicHospitalProfile,
    Role,
    User,
    Vendor,
    utcnow,
)
from security import (
    PERM_AUDIT_READ,
    PERM_CALIBRATION_MANAGE,
    PERM_DEPARTMENTS_MANAGE,
    PERM_EQUIPMENT_ASSIGN,
    PERM_EQUIPMENT_DELETE,
    PERM_EQUIPMENT_INSPECT,
    PERM_EQUIPMENT_READ,
    PERM_EQUIPMENT_WRITE,
    PERM_HOSPITAL_MANAGE,
    PERM_INVENTORY_CONSUME,
    PERM_INVENTORY_MANAGE,
    PERM_INVENTORY_READ,
    PERM_LOCATIONS_MANAGE,
    PERM_MAINTENANCE_READ,
    PERM_MAINTENANCE_WRITE,
    PERM_MESSAGES_READ,
    PERM_PUBLIC_PORTAL_MANAGE,
    PERM_QUEUE_MANAGE,
    PERM_REPORTS_READ,
    PERM_USERS_MANAGE,
    PERM_VENDORS_MANAGE,
    PERM_VENDORS_READ,
    PERM_WORKORDERS_CLOSE,
    PERM_WORKORDERS_MANAGE,
    PERM_WORKORDERS_READ,
    PERM_WORKORDERS_UPDATE,
    ROLE_BIOMEDICAL_ENGINEER,
    ROLE_DEPARTMENT_HEAD,
    ROLE_HOSPITAL_ADMIN,
    ROLE_SUPER_ADMIN,
    ROLE_TECHNICIAN,
    ROLE_VIEWER,
    can_access_equipment,
    generate_reset_token,
    get_authorized_department_ids,
    get_role_name,
    has_department_permission,
    has_permission,
    hash_reset_token,
    permission_required,
    record_security_audit,
    scope_equipment_query,
    validate_password_strength,
)
from seed import DEFAULT_HOSPITAL_CODE, create_super_admin, ensure_reference_data, seed_initial_data
from seed_demo import (
    demo_users_need_password,
    remove_demo_data,
    seed_demo_data,
    verify_demo_data,
)
from seed_patient_demo import (
    bootstrap_isolated_demo_environment,
    publish_demo_equipment_for_hospital,
    remove_patient_demo_data,
    seed_demo_feedback_data,
    seed_patient_demo_data,
    update_demo_hospital_timezone,
    verify_demo_feedback_data,
    verify_patient_demo_data,
)
from services.alerts import (
    CALIBRATION_ALERT_WINDOW_DAYS,
    WARRANTY_ALERT_WINDOW_DAYS,
    get_calibration_alerts,
    get_calibration_summary_and_alerts,
    get_inventory_summary,
    get_maintenance_alerts,
    get_work_order_alerts,
    notify_work_order_assigned,
    sync_automatic_notifications,
)
from services.assets import (
    build_import_template_csv,
    build_qr_png_bytes,
    export_equipment_csv,
    export_equipment_xlsx,
    parse_equipment_import_file,
    remove_equipment_image,
    save_equipment_image,
)
from services.dashboard import build_dashboard_analytics
from services.maintenance import calculate_next_due_date, save_protected_document
from services.mfa import (
    build_totp_provisioning_uri,
    consume_recovery_code,
    count_unused_recovery_codes,
    decrypt_totp_secret,
    encrypt_totp_secret,
    generate_recovery_codes,
    generate_totp_secret,
    is_mfa_required_for_user,
    render_qr_data_uri,
    replace_user_recovery_codes,
    reset_user_mfa_state,
    verify_totp_with_replay_protection,
)
from services.patient_portal import EXCLUDED_PUBLIC_STATUSES, build_patient_portal_overview
from services.pdf_report import build_report_pdf, build_tabular_report_pdf
from services.report_exports import export_report_csv, export_report_xlsx
from services.reports import (
    REPORT_DEFINITIONS,
    REPORT_MAP,
    build_report_data,
    can_access_report,
    get_report_filter_options,
    list_accessible_reports,
    list_restricted_reports,
    resolve_hospital_info,
    sanitize_audit_text,
)

EQUIPMENT_ID_PATTERN = re.compile(r"^[A-Za-z0-9_-]{1,50}$")
MAX_MAINTENANCE_NOTES_LENGTH = 1000
MAINTENANCE_RETENTION_POLICY = "cascade"
MAINTENANCE_FREQUENCY_MAP = dict(MAINTENANCE_FREQUENCIES)
SERVICE_OUTCOME_RE = re.compile(r"\s*-\s*Outcome:\s*(.+)$")
CONTACT_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def _is_safe_next_url(target):
    """Allow only local, relative same-origin redirect targets (blocks open redirects)."""
    if not target or not isinstance(target, str):
        return False
    cleaned = target.strip()
    if not cleaned or not cleaned.startswith("/") or cleaned.startswith("//") or "\\" in cleaned:
        return False
    if any(ch in cleaned for ch in ("\r", "\n", "\x00")):
        return False
    parsed_target = urlsplit(cleaned)
    if parsed_target.scheme or parsed_target.netloc:
        return False
    ref_url = urlsplit(request.host_url)
    test_url = urlsplit(urljoin(request.host_url, cleaned))
    return test_url.scheme == ref_url.scheme and test_url.netloc == ref_url.netloc


def split_service_outcome(notes):
    """Split trailing '- Outcome: ...' text cleanly without altering DB records."""
    text = (notes or "").strip()
    if not text:
        return "-", None
    match = SERVICE_OUTCOME_RE.search(text)
    if not match:
        return text, None
    description = text[: match.start()].strip() or text
    outcome = match.group(1).strip() or None
    return description, outcome


def _parse_date(date_str):
    """Validate YYYY-MM-DD date strings; return datetime.date or None."""
    cleaned = (date_str or "").strip()
    if not cleaned:
        return None
    return datetime.strptime(cleaned, "%Y-%m-%d").date()


def _parse_decimal(raw_value):
    """Parse non-negative monetary cost to Decimal(0.01) or return None."""
    cleaned = (raw_value or "").strip()
    if not cleaned:
        return None
    value = Decimal(cleaned)
    if value < 0:
        raise ValueError("Cost cannot be negative.")
    return value.quantize(Decimal("0.01"))


def _validate_equipment_fields(form, require_id=False, allowed_departments=None):
    """Validate equipment create/update form fields and return (data, error)."""
    equipment_id = (form.get("equipment_id") or "").strip()
    name = (form.get("equipment_name") or "").strip()
    department = (form.get("department") or "").strip()
    status = (form.get("status") or "").strip()
    raw_maint_date = (form.get("maintenance_date") or "").strip()
    notes = (form.get("maintenance_notes") or "").strip()

    category_id = None
    raw_cat = (form.get("category_id") or "").strip()
    if raw_cat:
        try:
            category_id = int(raw_cat)
        except ValueError:
            return None, "Invalid equipment category selection."

    location_id = None
    raw_loc = (form.get("location_id") or "").strip()
    if raw_loc:
        try:
            location_id = int(raw_loc)
        except ValueError:
            return None, "Invalid location selection."

    vendor_id = None
    raw_vendor = (form.get("vendor_id") or "").strip()
    if raw_vendor:
        try:
            vendor_id = int(raw_vendor)
        except ValueError:
            return None, "Invalid supplier selection."

    manufacturer = (form.get("manufacturer") or "").strip() or None
    model_number = (form.get("model_number") or "").strip() or None
    serial_number = (form.get("serial_number") or "").strip() or None
    supplier = (form.get("supplier") or "").strip() or None
    condition = (form.get("condition") or "Good").strip()
    maintenance_frequency = (form.get("maintenance_frequency") or "").strip() or None
    calibration_frequency = (form.get("calibration_frequency") or "").strip() or None
    is_safety_critical = bool(form.get("is_safety_critical"))
    description = (form.get("description") or "").strip() or None
    valid_departments = set(allowed_departments) if allowed_departments is not None else set(DEPARTMENTS)

    if require_id:
        if not equipment_id:
            return None, "Equipment ID is required."
        if not EQUIPMENT_ID_PATTERN.match(equipment_id):
            return None, "Equipment ID may only contain letters, numbers, hyphens, and underscores."

    if not name or len(name) > 200:
        return None, "Equipment name is required."
    if department not in valid_departments:
        return None, "Please select a valid department."
    if status not in STATUSES:
        return None, "Please select a valid status."
    if condition not in CONDITIONS:
        return None, "Please select a valid equipment condition."
    if manufacturer and len(manufacturer) > 150:
        return None, "Manufacturer must be 150 characters or fewer."
    if model_number and len(model_number) > 120:
        return None, "Model number must be 120 characters or fewer."
    if serial_number and len(serial_number) > 100:
        return None, "Serial number must be 100 characters or fewer."
    if supplier and len(supplier) > 200:
        return None, "Supplier name must be 200 characters or fewer."
    if maintenance_frequency and maintenance_frequency not in MAINTENANCE_FREQUENCY_MAP:
        return None, "Please select a valid maintenance frequency."
    if calibration_frequency and calibration_frequency not in MAINTENANCE_FREQUENCY_MAP:
        return None, "Please select a valid calibration frequency."
    if len(notes) > MAX_MAINTENANCE_NOTES_LENGTH:
        return None, f"Maintenance notes must be {MAX_MAINTENANCE_NOTES_LENGTH} characters or fewer."

    try:
        purchase_cost = _parse_decimal(form.get("purchase_cost"))
    except (InvalidOperation, ValueError):
        return None, "Purchase cost must be a valid non-negative amount."

    try:
        maintenance_date = _parse_date(raw_maint_date)
    except ValueError:
        return None, "Maintenance date must be in YYYY-MM-DD format."

    try:
        purchase_date = _parse_date(form.get("purchase_date"))
        warranty_start_date = _parse_date(form.get("warranty_start_date"))
        warranty_expiry_date = _parse_date(form.get("warranty_expiry_date"))
        installation_date = _parse_date(form.get("installation_date"))
        last_maintenance_date = _parse_date(form.get("last_maintenance_date"))
        next_calibration_date = _parse_date(form.get("next_calibration_date"))
    except ValueError:
        return None, "All date fields must be in YYYY-MM-DD format."

    if warranty_start_date and warranty_expiry_date and warranty_expiry_date < warranty_start_date:
        return None, "Warranty expiry date cannot precede warranty start date."

    freq_days = MAINTENANCE_FREQUENCY_MAP.get(maintenance_frequency) if maintenance_frequency else None
    cal_freq_days = MAINTENANCE_FREQUENCY_MAP.get(calibration_frequency) if calibration_frequency else None
    if maintenance_date is None and last_maintenance_date and freq_days:
        maintenance_date = last_maintenance_date + timedelta(days=freq_days)

    return {
        "equipment_code": equipment_id,
        "name": name,
        "category_id": category_id,
        "manufacturer": manufacturer,
        "model_number": model_number,
        "serial_number": serial_number,
        "department": department,
        "location_id": location_id,
        "purchase_date": purchase_date,
        "purchase_cost": purchase_cost,
        "vendor_id": vendor_id,
        "supplier": supplier,
        "warranty_start_date": warranty_start_date,
        "warranty_expiry_date": warranty_expiry_date,
        "installation_date": installation_date,
        "condition": condition,
        "status": status,
        "maintenance_frequency": maintenance_frequency,
        "maintenance_frequency_days": freq_days,
        "last_maintenance_date": last_maintenance_date,
        "maintenance_date": maintenance_date,
        "maintenance_notes": notes,
        "calibration_frequency": calibration_frequency,
        "calibration_frequency_days": cal_freq_days,
        "next_calibration_date": next_calibration_date,
        "is_safety_critical": is_safety_critical,
        "description": description,
    }, None


def _resolve_equipment_relations(
    hospital,
    category_id=None,
    location_id=None,
    vendor_id=None,
    supplier_name=None,
    category_name=None,
    location_name=None,
):
    """Validate and resolve category, location, and vendor for an equipment asset."""
    category = None
    if category_id:
        category = db.session.get(EquipmentCategory, category_id)
        if category is None:
            return None, None, None, "Selected equipment category was not found."
    elif category_name:
        category = db.session.execute(
            db.select(EquipmentCategory).filter(db.func.lower(EquipmentCategory.name) == category_name.lower())
        ).scalar_one_or_none()
        if category is None:
            category = EquipmentCategory(name=category_name[:120])
            db.session.add(category)
            db.session.flush()

    location = None
    if location_id:
        location = db.session.get(Location, location_id)
        if location is None or location.hospital_id != hospital.id or not location.is_active:
            return None, None, None, "Selected location is invalid or inactive."
    elif location_name:
        location = db.session.execute(
            db.select(Location).filter(
                Location.hospital_id == hospital.id,
                Location.is_active.is_(True),
                or_(
                    db.func.lower(Location.name) == location_name.lower(),
                    db.func.lower(Location.code) == location_name.lower(),
                ),
            )
        ).scalar_one_or_none()
        if location is None:
            return None, None, None, f"Location '{location_name}' was not found or is inactive in {hospital.name}."

    vendor = None
    if vendor_id:
        vendor = db.session.get(Vendor, vendor_id)
        if vendor is None:
            return None, None, None, "Selected supplier was not found."
    elif supplier_name:
        vendor = db.session.execute(
            db.select(Vendor).filter(db.func.lower(Vendor.name) == supplier_name.lower())
        ).scalar_one_or_none()
        if vendor is None:
            vendor = Vendor(name=supplier_name[:200])
            db.session.add(vendor)
            db.session.flush()

    return category, location, vendor, None


def _get_equipment_or_404(equipment_code):
    """Fetch an equipment item by code or flash a warning and abort with 404."""
    item = db.session.execute(
        db.select(Equipment)
        .options(
            joinedload(Equipment.department),
            joinedload(Equipment.hospital),
            joinedload(Equipment.category),
            joinedload(Equipment.vendor),
            joinedload(Equipment.location).joinedload(Location.building_rel),
            joinedload(Equipment.location).joinedload(Location.floor_rel),
        )
        .filter_by(equipment_code=equipment_code)
    ).scalar_one_or_none()
    if item is None:
        flash(f"Equipment '{equipment_code}' was not found.", "warning")
        abort(404)
    return item


def _require_equipment_access(item):
    """Abort with 403 and audit log if current_user cannot access item."""
    if not can_access_equipment(current_user, item):
        try:
            record_security_audit(
                "ACCESS_DENIED",
                "Equipment",
                item.equipment_code,
                f"User '{current_user.username}' attempted unauthorized access to equipment '{item.equipment_code}'.",
            )
            db.session.commit()
        except SQLAlchemyError:
            db.session.rollback()
        abort(403)


def _resolve_department(department_name, hospital_id=None):
    """Resolve a Department (and Hospital), creating baseline rows if absent."""
    if hospital_id is not None:
        hospital = db.session.get(Hospital, hospital_id)
    else:
        hospital = db.session.execute(
            db.select(Hospital).filter_by(code=DEFAULT_HOSPITAL_CODE)
        ).scalar_one_or_none()

    if hospital is None:
        _, hospital = ensure_reference_data()

    dept = db.session.execute(
        db.select(Department).filter_by(hospital_id=hospital.id, name=department_name)
    ).scalar_one_or_none()
    if dept is None:
        dept = Department(hospital_id=hospital.id, name=department_name)
        db.session.add(dept)
        db.session.flush()
    return hospital, dept


def _load_report_summary_and_alerts(user, read_only=False):
    """Fetch scoped inventory list, maintenance/calibration alerts, and summary counts."""
    query = scope_equipment_query(
        db.select(Equipment)
        .options(joinedload(Equipment.department))
        .order_by(Equipment.equipment_code),
        user,
    )
    equipment_list = db.session.execute(query).scalars().all()
    within_days = 7
    if getattr(user, "hospital", None) and user.hospital.maintenance_alert_days:
        within_days = user.hospital.maintenance_alert_days
    maintenance_alerts = get_maintenance_alerts(equipment_list, within_days=within_days)
    calibration_alerts = get_calibration_alerts(equipment_list, within_days=14)
    if not read_only:
        sync_automatic_notifications(equipment_list, within_maint_days=within_days, within_cal_days=14)
    summary = get_inventory_summary(equipment_list, maintenance_alerts)
    summary["calibration_alerts_count"] = len(calibration_alerts)
    summary["calibration_alerts"] = calibration_alerts
    return equipment_list, maintenance_alerts, summary


def _configure_logging(application):
    """Configure structured stream and optional rotating-file application logging."""
    level_name = application.config.get("LOG_LEVEL", "INFO")
    level = getattr(logging, level_name, logging.INFO)
    formatter = logging.Formatter(
        "%(asctime)s %(levelname)s [%(name)s] %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )

    if not application.logger.handlers:
        stream_handler = logging.StreamHandler()
        stream_handler.setFormatter(formatter)
        stream_handler.setLevel(level)
        application.logger.addHandler(stream_handler)

    log_file = application.config.get("LOG_FILE")
    if log_file and not application.config.get("TESTING"):
        try:
            log_path = Path(log_file)
            if not log_path.is_absolute():
                log_path = Path(application.instance_path) / log_path
            log_path.parent.mkdir(parents=True, exist_ok=True)
            existing_paths = {
                getattr(h, "baseFilename", None)
                for h in application.logger.handlers
            }
            resolved_str = str(log_path.resolve())
            if resolved_str not in existing_paths:
                file_handler = RotatingFileHandler(
                    resolved_str,
                    maxBytes=5 * 1024 * 1024,
                    backupCount=5,
                    encoding="utf-8",
                )
                file_handler.setFormatter(formatter)
                file_handler.setLevel(level)
                application.logger.addHandler(file_handler)
        except OSError as exc:
            application.logger.warning(
                "Unable to open LOG_FILE '%s' (%s); continuing with stream logging.",
                log_file,
                exc,
            )

    application.logger.disabled = False
    application.logger.setLevel(level)


def create_app(test_config=None):
    """Create and configure the Flask application."""
    application = Flask(__name__)
    application.config.from_object(Config)

    if test_config:
        application.config.update(test_config)
        if "CSRF_ENABLED" in test_config and "WTF_CSRF_ENABLED" not in test_config:
            application.config["WTF_CSRF_ENABLED"] = test_config["CSRF_ENABLED"]

    if application.config.get("IS_PRODUCTION") and not application.config.get("TESTING"):
        secret = application.config.get("SECRET_KEY", "")
        if not application.config.get("SECRET_KEY_EXPLICIT") or len(secret) < 32:
            raise RuntimeError(
                "In production mode (MEDTRACK_ENV=production), SECRET_KEY must be explicitly "
                "set to a strong secret of at least 32 characters."
            )

    database_uri = normalize_database_url(application.config.get("SQLALCHEMY_DATABASE_URI"))
    if not database_uri:
        raise RuntimeError(
            "DATABASE_URL environment variable is not set. "
            "Example: postgresql+psycopg2://<user>:<password>@localhost:5432/medtrack"
        )
    application.config["SQLALCHEMY_DATABASE_URI"] = database_uri
    application.config["SQLALCHEMY_ENGINE_OPTIONS"] = build_engine_options(database_uri)

    if application.config.get("TRUST_PROXY_HEADERS"):
        application.wsgi_app = ProxyFix(application.wsgi_app, x_for=1, x_proto=1, x_host=1, x_prefix=1)

    _configure_logging(application)
    if application.config.get("IS_PRODUCTION") and not application.config.get("TESTING"):
        if not application.config.get("MFA_ENCRYPTION_KEY"):
            application.logger.warning(
                "MFA_ENCRYPTION_KEY is not explicitly set; using a domain-separated key derived from SECRET_KEY. "
                "Set a dedicated MFA_ENCRYPTION_KEY in production."
            )
        rate_uri = (application.config.get("RATELIMIT_STORAGE_URI") or "memory://").strip()
        if application.config.get("RATELIMIT_ENABLED", True) and rate_uri.startswith("memory://"):
            require_dist = bool(
                application.config.get("REQUIRE_DISTRIBUTED_RATELIMIT")
                or (int(application.config.get("WEB_CONCURRENCY", 1) or 1) > 1)
            )
            if require_dist and not application.config.get("ALLOW_INMEMORY_RATELIMIT"):
                raise RuntimeError(
                    "Multi-worker production deployment requires external Redis rate-limit storage "
                    "(set RATELIMIT_STORAGE_URI=redis://...)."
                )
            application.logger.warning(
                "RATELIMIT_STORAGE_URI uses in-memory storage; configure Redis (redis://...) before running multiple WSGI workers."
            )

    db.init_app(application)
    migrate.init_app(application, db)
    csrf.init_app(application)
    login_manager.init_app(application)
    storage_uri = (application.config.get("RATELIMIT_STORAGE_URI") or "memory://").strip()
    limiter_storage_options = {}
    if storage_uri.startswith(("redis://", "rediss://")):
        limiter_storage_options = {
            "socket_connect_timeout": 5,
            "socket_timeout": 5,
        }
    limiter = Limiter(
        key_func=get_remote_address,
        app=application,
        storage_uri=storage_uri,
        storage_options=limiter_storage_options,
        in_memory_fallback_enabled=True,
    )
    application.extensions["medtrack_limiter"] = limiter

    import models  # noqa: F401
    from hospital_admin import hospital_bp
    from inventory import inventory_bp
    from maintenance import maintenance_bp
    from patient_admin import patient_admin_bp
    from patient_portal import patient_bp
    from queue_management import queue_admin_bp

    application.register_blueprint(hospital_bp)
    application.register_blueprint(maintenance_bp)
    application.register_blueprint(inventory_bp)
    application.register_blueprint(patient_bp)
    application.register_blueprint(patient_admin_bp)
    application.register_blueprint(queue_admin_bp)

    for _ep, _lim, _methods in [
        ("patient.api_public_queues", "60 per minute", ["GET"]),
        ("patient.track_token", "20 per minute", ["POST"]),
        ("patient.patient_feedback", "10 per minute", ["POST"]),
        ("patient.patient_account_register", "20 per minute", ["POST"]),
        ("patient.patient_account_login", "20 per minute", ["POST"]),
        ("patient.patient_account_request_token", "20 per minute", ["POST"]),
    ]:
        if _ep in application.view_functions:
            application.view_functions[_ep] = limiter.limit(_lim, methods=_methods)(
                application.view_functions[_ep]
            )

    @login_manager.user_loader
    def load_user(user_id):
        try:
            uid = int(user_id)
        except (TypeError, ValueError):
            return None
        user = db.session.execute(
            db.select(User)
            .options(joinedload(User.role), joinedload(User.hospital), joinedload(User.department))
            .filter_by(id=uid)
        ).scalar_one_or_none()
        if user is None or not user.is_active:
            return None
        return user

    @application.before_request
    def enforce_active_and_password_rotation():
        if not current_user.is_authenticated:
            return None
        if not current_user.is_active:
            logout_user()
            session.clear()
            flash("Your account has been deactivated. Contact an administrator.", "danger")
            return redirect(url_for("login"))
        if current_user.must_change_password and request.endpoint not in {
            "change_password",
            "logout",
            "static",
            "health_liveness",
            "health_readiness",
        }:
            flash("You must change your temporary password before continuing.", "warning")
            return redirect(url_for("change_password"))
        if (
            not current_user.mfa_enabled
            and is_mfa_required_for_user(current_user, application.config)
            and request.endpoint
            not in {"mfa_setup", "change_password", "logout", "static", "health_liveness", "health_readiness"}
        ):
            flash(
                "Multi-Factor Authentication (MFA) enrollment is required for your role before accessing MedTrack.",
                "warning",
            )
            return redirect(url_for("mfa_setup"))
        return None

    @application.cli.command("seed")
    def seed_command():
        """Seed canonical RBAC roles, default hospital, and standard departments."""
        seed_initial_data()
        click.echo("MedTrack reference data seeded (no hardcoded users created).")

    @application.cli.command("create-admin")
    @click.option("--username", prompt="Super Admin username", help="Username for the Super Admin account.")
    @click.option("--email", prompt="Super Admin email", help="Email address for the Super Admin account.")
    @click.option("--full-name", default="MedTrack Super Administrator", help="Display name.")
    @click.option(
        "--from-env",
        is_flag=True,
        default=False,
        help="Read password from MEDTRACK_ADMIN_PASSWORD instead of prompting.",
    )
    def create_admin_command(username, email, full_name, from_env):
        """Create a Super Admin user securely via CLI (never uses a default password)."""
        if from_env:
            password = os.environ.get("MEDTRACK_ADMIN_PASSWORD", "")
            if not password:
                raise click.ClickException("MEDTRACK_ADMIN_PASSWORD environment variable is not set.")
        else:
            password = click.prompt(
                "Password (min 12 chars, upper, lower, digit, special)",
                hide_input=True,
                confirmation_prompt=True,
            )

        try:
            admin = create_super_admin(
                username=username,
                email=email,
                password=password,
                full_name=full_name,
            )
        except ValueError as exc:
            raise click.ClickException(str(exc)) from exc

        click.echo(f"Super Admin '{admin.username}' created successfully.")

    @application.cli.command("reset-mfa")
    @click.option("--username", prompt="Username to reset MFA", help="Staff username whose MFA will be reset.")
    @click.option(
        "--require-password-change",
        is_flag=True,
        default=False,
        help="Also require the user to change password on next login.",
    )
    def reset_mfa_command(username, require_password_change):
        """Emergency break-glass CLI recovery to clear a user's MFA enrollment."""
        target = db.session.execute(
            db.select(User).filter_by(username=username.strip())
        ).scalar_one_or_none()
        if target is None:
            raise click.ClickException(f"User '{username}' was not found.")
        reset_user_mfa_state(target, require_password_change=require_password_change)
        record_security_audit(
            "MFA_RESET_BY_CLI",
            "User",
            target.id,
            f"Break-glass CLI reset MFA for '{target.username}' (require_password_change={require_password_change}).",
            user_id=target.id,
        )
        db.session.commit()
        click.echo(f"MFA cleared for '{target.username}'.")

    @application.cli.command("seed-demo")
    @click.option(
        "--from-env",
        is_flag=True,
        default=False,
        help="Read demo account password from MEDTRACK_DEMO_PASSWORD instead of prompting.",
    )
    def seed_demo_command(from_env):
        """Idempotently populate synthetic hospital demonstration data (no hardcoded passwords)."""
        if application.config.get("IS_PRODUCTION"):
            raise click.ClickException(
                "Refusing to run 'seed-demo' in production mode (MEDTRACK_ENV/FLASK_ENV=production)."
            )
        demo_password = None
        if demo_users_need_password():
            if from_env:
                demo_password = os.environ.get("MEDTRACK_DEMO_PASSWORD", "")
                if not demo_password:
                    raise click.ClickException("MEDTRACK_DEMO_PASSWORD environment variable is not set.")
            else:
                demo_password = click.prompt(
                    "Password for new demo accounts (min 12 chars, upper, lower, digit, special)",
                    hide_input=True,
                    confirmation_prompt=True,
                )

        try:
            stats = seed_demo_data(demo_password=demo_password)
        except (ValueError, SQLAlchemyError) as exc:
            raise click.ClickException(str(exc)) from exc

        click.echo("Demo dataset seeded safely.")
        click.echo(f"Created counts: {stats['created']}")
        click.echo(f"Skipped counts: {stats['skipped']}")

    @application.cli.command("verify-demo")
    def verify_demo_command():
        """Verify seeded demonstration data, foreign keys, dashboard metrics, and reports."""
        try:
            summary = verify_demo_data()
        except AssertionError as exc:
            raise click.ClickException(f"Demo verification failed: {exc}") from exc

        click.echo(f"Verified Demo Hospital: {summary['hospital']}")
        for key, val in summary.items():
            if key != "hospital":
                click.echo(f"  {key}: {val}")

    @application.cli.command("remove-demo")
    @click.option("--yes", is_flag=True, default=False, help="Skip interactive confirmation prompt.")
    def remove_demo_command(yes):
        """Safely delete ONLY explicitly marked [DEMO] records (blocked in production)."""
        if application.config.get("IS_PRODUCTION"):
            raise click.ClickException(
                "Refusing to run 'remove-demo' in production mode (MEDTRACK_ENV/FLASK_ENV=production)."
            )
        if not yes:
            click.confirm(
                "Remove ONLY explicitly identified [DEMO] hospital, asset, user, vendor, and log records?",
                abort=True,
            )

        deleted = remove_demo_data()
        click.echo("Removed demo records safely (all non-demo records preserved).")
        for key, cnt in deleted.items():
            click.echo(f"  deleted {key}: {cnt}")

    @application.cli.command("seed-patient-demo")
    def seed_patient_demo_command():
        """Idempotently populate non-production [DEMO] patient portal & 14-day queue analytics."""
        if application.config.get("IS_PRODUCTION"):
            raise click.ClickException(
                "Refusing to run 'seed-patient-demo' in production mode (MEDTRACK_ENV=production)."
            )
        try:
            stats = seed_patient_demo_data()
        except (ValueError, RuntimeError, SQLAlchemyError) as exc:
            raise click.ClickException(str(exc)) from exc
        click.echo("Synthetic patient portal & queue demo data seeded.")
        click.echo(f"Created counts: {stats['created']}")
        click.echo(f"Skipped counts: {stats['skipped']}")

    @application.cli.command("publish-demo-equipment")
    def publish_demo_equipment_command():
        """Idempotently publish a curated subset of existing DEMO-HOSP-01 synthetic equipment records."""
        if application.config.get("IS_PRODUCTION"):
            raise click.ClickException(
                "Refusing to run 'publish-demo-equipment' in production mode (MEDTRACK_ENV=production)."
            )
        from seed_demo import DEMO_HOSPITAL_CODE

        hosp = db.session.execute(db.select(Hospital).filter_by(code=DEMO_HOSPITAL_CODE)).scalar_one_or_none()
        if hosp is None:
            raise click.ClickException(f"Demo hospital '{DEMO_HOSPITAL_CODE}' not found.")
        try:
            selected, updated = publish_demo_equipment_for_hospital(hosp)
            db.session.commit()
        except (ValueError, RuntimeError, SQLAlchemyError) as exc:
            db.session.rollback()
            raise click.ClickException(str(exc)) from exc
        click.echo(f"Published {len(selected)} demo equipment records ({updated} newly updated) on {hosp.code}.")

    @application.cli.command("verify-patient-demo")
    def verify_patient_demo_command():
        """Verify synthetic patient discovery, live queues, and rush-hour analytics."""
        try:
            summary = verify_patient_demo_data()
        except AssertionError as exc:
            raise click.ClickException(f"Patient demo verification failed: {exc}") from exc
        click.echo(f"Verified Patient Demo Hospital: {summary['hospital']}")
        for key, val in summary.items():
            if key != "hospital":
                click.echo(f"  {key}: {val}")

    @application.cli.command("remove-patient-demo")
    @click.option("--yes", is_flag=True, default=False, help="Skip interactive confirmation prompt.")
    def remove_patient_demo_command(yes):
        """Safely delete ONLY [DEMO] patient portal & queue records (blocked in production)."""
        if application.config.get("IS_PRODUCTION"):
            raise click.ClickException("Refusing to run 'remove-patient-demo' in production mode.")
        if not yes:
            click.confirm(
                "Remove ONLY [DEMO] patient portal services, doctors, queues, and demo queue tickets?",
                abort=True,
            )
        deleted = remove_patient_demo_data()
        click.echo("Removed synthetic patient/queue demo records cleanly.")
        for key, cnt in deleted.items():
            click.echo(f"  deleted {key}: {cnt}")

    @application.cli.command("update-demo-timezone")
    def update_demo_timezone_command():
        """Set DEMO-HOSP-01 timezone to Asia/Kolkata without altering historical UTC timestamps."""
        if application.config.get("IS_PRODUCTION"):
            raise click.ClickException("Refusing to run 'update-demo-timezone' in production mode.")
        try:
            res = update_demo_hospital_timezone()
        except (ValueError, RuntimeError, SQLAlchemyError) as exc:
            raise click.ClickException(str(exc)) from exc
        click.echo(
            f"Demo hospital {res['hospital_code']} timezone: {res['old_timezone']} -> {res['new_timezone']} "
            f"(country={res['country']}, changed={res['changed']}). Historical UTC timestamps untouched."
        )

    @application.cli.command("seed-demo-feedback")
    def seed_demo_feedback_command():
        """Idempotently populate non-production balanced [DEMO] patient reviews on DEMO-HOSP-01."""
        if application.config.get("IS_PRODUCTION"):
            raise click.ClickException("Refusing to run 'seed-demo-feedback' in production mode.")
        try:
            res = seed_demo_feedback_data()
        except (ValueError, RuntimeError, SQLAlchemyError) as exc:
            raise click.ClickException(str(exc)) from exc
        click.echo(
            f"Seeded synthetic [DEMO] patient reviews on {res['hospital']}: "
            f"created={res['created']}, skipped={res['skipped']}."
        )

    @application.cli.command("verify-demo-feedback")
    def verify_demo_feedback_command():
        """Verify DEMO-HOSP-01 Asia/Kolkata timezone, [DEMO] feedback, and trust/comparison services."""
        try:
            res = verify_demo_feedback_data()
        except AssertionError as exc:
            raise click.ClickException(f"Demo feedback verification failed: {exc}") from exc
        click.echo(f"Verified Trust & Demo Feedback for {res['hospital']}:")
        for key, val in res.items():
            if key != "hospital":
                click.echo(f"  {key}: {val}")

    @application.cli.command("bootstrap-demo-env")
    @click.option(
        "--confirm-isolated-demo",
        is_flag=True,
        default=False,
        help="Explicitly confirm this command is running against an isolated demo database.",
    )
    @click.option(
        "--from-env",
        is_flag=True,
        default=False,
        help="Read demo account password from MEDTRACK_DEMO_PASSWORD instead of prompting.",
    )
    def bootstrap_demo_env_command(confirm_isolated_demo, from_env):
        """Controlled one-time bootstrap for a strictly isolated public demonstration environment."""
        if application.config.get("IS_PRODUCTION"):
            raise click.ClickException(
                "Refusing to run 'bootstrap-demo-env' in production mode (MEDTRACK_ENV/FLASK_ENV=production)."
            )
        if not confirm_isolated_demo:
            raise click.ClickException(
                "Refusing to run 'bootstrap-demo-env' without --confirm-isolated-demo flag."
            )
        demo_password = None
        if demo_users_need_password():
            if from_env:
                demo_password = os.environ.get("MEDTRACK_DEMO_PASSWORD", "")
                if not demo_password:
                    raise click.ClickException("MEDTRACK_DEMO_PASSWORD environment variable is not set.")
            else:
                demo_password = click.prompt(
                    "Password for new isolated demo accounts (min 12 chars, upper, lower, digit, special)",
                    hide_input=True,
                    confirmation_prompt=True,
                )
        try:
            res = bootstrap_isolated_demo_environment(
                demo_password=demo_password,
                confirm_isolated_demo=confirm_isolated_demo,
            )
        except (RuntimeError, ValueError, AssertionError, SQLAlchemyError) as exc:
            raise click.ClickException(str(exc)) from exc
        click.echo(
            f"Isolated demo environment bootstrapped and verified for {res['verified_hospital']} "
            f"(timezone={res['timezone']}, queues={res['verified_queues']}, reviews={res['verified_reviews']})."
        )

    @application.context_processor
    def inject_globals():
        unread_notifications = []
        role_name = get_role_name(current_user) if current_user.is_authenticated else None
        viewer_shell = {}
        if current_user.is_authenticated:
            unread_notifications = db.session.execute(
                db.select(Notification)
                .filter_by(user_id=current_user.id, is_read=False)
                .order_by(Notification.created_at.desc(), Notification.id.desc())
                .limit(5)
            ).scalars().all()
            if role_name == ROLE_VIEWER:
                ep = request.endpoint or ""
                active_map = {
                    "dashboard": ("dashboard", "Dashboard Overview"),
                    "viewer_dashboard": ("dashboard", "Dashboard Overview"),
                    "equipment_details": ("dashboard", "Equipment Details"),
                    "viewer_maintenance": ("maintenance", "Maintenance History"),
                    "maintenance.calibrations": ("calibration", "Calibration"),
                    "maintenance.work_orders": ("maintenance", "Work Orders"),
                    "maintenance.work_order_detail": ("maintenance", "Work Order Details"),
                    "inventory.inventory_list": ("inventory", "Inventory"),
                    "inventory.inventory_detail": ("inventory", "Inventory Item Details"),
                    "inventory.inventory_transactions": ("inventory", "Stock Transactions"),
                    "inventory.inventory_report": ("inventory", "Inventory Report"),
                    "inventory.vendors": ("inventory", "Vendors"),
                    "reports_center": ("reports", "Reporting Center"),
                    "view_report": ("reports", "Reporting Center"),
                    "audit_logs": ("audit", "Audit Logs"),
                    "change_password": ("profile", "Profile & Security"),
                    "mfa_setup": ("profile", "MFA Security"),
                    "mfa_recovery_codes": ("profile", "MFA Recovery Codes"),
                }
                nav_key, page_label = active_map.get(ep, ("dashboard", "Viewer Portal"))
                crumbs = [{"label": "Viewer Portal", "url": url_for("viewer_dashboard")}]
                if ep == "equipment_details":
                    eq_code = (request.view_args or {}).get("equipment_id") or "Asset"
                    crumbs.append({"label": f"Equipment ({eq_code})", "url": None})
                elif nav_key != "dashboard":
                    crumbs.append({"label": page_label, "url": None})
                auth_depts = get_authorized_department_ids(current_user)
                viewer_shell = {
                    "viewer_hospital_info": resolve_hospital_info(current_user),
                    "viewer_dept_scoped": auth_depts is not None,
                    "viewer_active_nav": nav_key,
                    "viewer_page_label": page_label,
                    "viewer_breadcrumbs": crumbs,
                }
        return {
            "DEPARTMENTS": DEPARTMENTS,
            "STATUSES": STATUSES,
            "CONDITIONS": CONDITIONS,
            "MAINTENANCE_FREQUENCIES": MAINTENANCE_FREQUENCIES,
            "CONTACT_ISSUES": CONTACT_ISSUES,
            "WORK_ORDER_STATUSES": WORK_ORDER_STATUSES,
            "WORK_ORDER_PRIORITIES": WORK_ORDER_PRIORITIES,
            "WORK_ORDER_TYPES": WORK_ORDER_TYPES,
            "CALIBRATION_RESULTS": CALIBRATION_RESULTS,
            "INVENTORY_CATEGORIES": INVENTORY_CATEGORIES,
            "INVENTORY_UNITS": INVENTORY_UNITS,
            "INVENTORY_TRANSACTION_TYPES": INVENTORY_TRANSACTION_TYPES,
            "has_permission": lambda perm: has_permission(current_user, perm),
            "current_role_name": role_name,
            "mfa_required_for_current_user": (
                is_mfa_required_for_user(current_user, application.config)
                if current_user.is_authenticated
                else False
            ),
            "is_mfa_required_for_user": lambda u: is_mfa_required_for_user(u, application.config),
            "MFA_REQUIRED_ROLES": set(application.config.get("MFA_REQUIRED_ROLES") or ()),
            "MFA_ENFORCE_ACTIVE": bool(
                application.config.get("MFA_ENFORCE_FOR_REQUIRED_ROLES")
                or application.config.get("IS_PRODUCTION")
            ),
            "unread_notifications": unread_notifications,
            "split_service_outcome": split_service_outcome,
            "PERM_HOSPITAL_MANAGE": PERM_HOSPITAL_MANAGE,
            "PERM_DEPARTMENTS_MANAGE": PERM_DEPARTMENTS_MANAGE,
            "PERM_LOCATIONS_MANAGE": PERM_LOCATIONS_MANAGE,
            "PERM_USERS_MANAGE": PERM_USERS_MANAGE,
            "PERM_EQUIPMENT_READ": PERM_EQUIPMENT_READ,
            "PERM_EQUIPMENT_WRITE": PERM_EQUIPMENT_WRITE,
            "PERM_EQUIPMENT_ASSIGN": PERM_EQUIPMENT_ASSIGN,
            "PERM_EQUIPMENT_DELETE": PERM_EQUIPMENT_DELETE,
            "PERM_EQUIPMENT_INSPECT": PERM_EQUIPMENT_INSPECT,
            "PERM_MAINTENANCE_WRITE": PERM_MAINTENANCE_WRITE,
            "PERM_CALIBRATION_MANAGE": PERM_CALIBRATION_MANAGE,
            "PERM_WORKORDERS_READ": PERM_WORKORDERS_READ,
            "PERM_WORKORDERS_MANAGE": PERM_WORKORDERS_MANAGE,
            "PERM_WORKORDERS_UPDATE": PERM_WORKORDERS_UPDATE,
            "PERM_WORKORDERS_CLOSE": PERM_WORKORDERS_CLOSE,
            "PERM_INVENTORY_READ": PERM_INVENTORY_READ,
            "PERM_INVENTORY_MANAGE": PERM_INVENTORY_MANAGE,
            "PERM_INVENTORY_CONSUME": PERM_INVENTORY_CONSUME,
            "PERM_VENDORS_READ": PERM_VENDORS_READ,
            "PERM_VENDORS_MANAGE": PERM_VENDORS_MANAGE,
            "PERM_REPORTS_READ": PERM_REPORTS_READ,
            "PERM_MESSAGES_READ": PERM_MESSAGES_READ,
            "PERM_AUDIT_READ": PERM_AUDIT_READ,
            "PERM_PUBLIC_PORTAL_MANAGE": PERM_PUBLIC_PORTAL_MANAGE,
            "PERM_QUEUE_MANAGE": PERM_QUEUE_MANAGE,
            **viewer_shell,
        }

    # --------------------------------------------------
    # PUBLIC ROUTES
    # --------------------------------------------------

    def _build_homepage_features():
        role_name = get_role_name(current_user) if current_user.is_authenticated else None
        catalog = [
            {
                "id": "equipment-tracking",
                "title": "Equipment Tracking",
                "icon": "bi-hdd-stack-fill",
                "badge": "Core Registry",
                "summary": "Track hospital equipment IDs, serial numbers, departments, locations, and operational status in real time.",
                "details": [
                    "Centralized registry across Available, In Use, Under Maintenance, Out of Service, Missing, and Retired assets.",
                    "Track department allocations, transfers, warranty coverage windows, and complete asset lifecycle history.",
                    "Export scoped asset registers cleanly in CSV and Excel formats.",
                ],
                "target_url": url_for("dashboard"),
                "perm": PERM_EQUIPMENT_READ,
                "restricted_hint": "Requires an authenticated account with equipment read permissions.",
            },
            {
                "id": "maintenance-management",
                "title": "Maintenance Management",
                "icon": "bi-wrench-adjustable-circle-fill",
                "badge": "Service Workflows",
                "summary": "Schedule preventive maintenance, manage corrective work orders, record costs, and log authorized inspections.",
                "details": [
                    "Track Open, Assigned, In Progress, On Hold, Completed, and Cancelled work orders with technician assignments.",
                    "Maintain complete service descriptions, spare parts usage, attached documents, and service reports.",
                    "Enforce safety-critical equipment inspection approval workflows prior to returning assets to operation.",
                ],
                "target_url": url_for("viewer_maintenance") if role_name == ROLE_VIEWER else url_for("work_orders"),
                "perm": PERM_MAINTENANCE_READ if role_name == ROLE_VIEWER else PERM_WORKORDERS_READ,
                "restricted_hint": "Available to authorized biomedical, technical, admin, and viewer audit roles.",
            },
            {
                "id": "calibration-management",
                "title": "Calibration Management",
                "icon": "bi-rulers",
                "badge": "Compliance",
                "summary": "Monitor calibration schedules, certificates, tolerance results, and 30-day overdue or upcoming alerts.",
                "details": [
                    "Track calibration due dates, pass/fail outcomes, and technician or external lab attributions.",
                    "Attach and download signed calibration certificates linked directly to each asset.",
                    "Highlight overdue and 30-day upcoming calibration actions consistently across dashboards and schedules.",
                ],
                "target_url": url_for("maintenance.calibrations"),
                "perm": PERM_EQUIPMENT_READ,
                "restricted_hint": "Requires authentication with equipment compliance visibility.",
            },
            {
                "id": "inventory-spare-parts",
                "title": "Inventory & Spare Parts",
                "icon": "bi-box-seam-fill",
                "badge": "Stock Control",
                "summary": "Monitor biomedical consumables and spare parts stock levels, low-stock alerts, expiry dates, and ledger movements.",
                "details": [
                    "Transaction-safe purchase, consumption, department transfer, and stock adjustment ledgers.",
                    "Proactive low-stock threshold alerts and upcoming expiry tracking within a 30-day window.",
                    "Strict server-side read-only enforcement for audit viewers and department-scoped stock views.",
                ],
                "target_url": url_for("inventory.inventory_list"),
                "perm": PERM_INVENTORY_READ,
                "restricted_hint": "Requires Inventory visibility permissions for your assigned role.",
            },
            {
                "id": "qr-asset-identification",
                "title": "QR Asset Identification",
                "icon": "bi-qr-code-scan",
                "badge": "Rapid Lookup",
                "summary": "Generate unique cryptographic QR codes per asset and scan tags on mobile or desktop to open verified records.",
                "details": [
                    "Unique downloadable QR code PNG tags linked directly to each piece of medical equipment.",
                    "Instant token lookup verifies user authentication and hospital/department authorization before displaying details.",
                    "Accelerates bedside maintenance checks, calibration verification, and physical asset audits.",
                ],
                "target_url": url_for("scan_qr"),
                "perm": PERM_EQUIPMENT_READ,
                "restricted_hint": "Login required before scanning or resolving hospital asset QR codes.",
            },
            {
                "id": "reports-analytics",
                "title": "Reports & Analytics",
                "icon": "bi-file-earmark-bar-graph-fill",
                "badge": "Exports",
                "summary": "Generate filtered equipment, maintenance, calibration, inventory, and audit reports across PDF, Excel, and CSV.",
                "details": [
                    "Filter institutional reports dynamically by date range, department, equipment category, and status.",
                    "Strict authorization blocks restricted financial and vendor cost reports from non-financial roles.",
                    "Print-ready layouts and timestamped headers with hospital code metadata.",
                ],
                "target_url": url_for("reports_center"),
                "perm": PERM_REPORTS_READ,
                "restricted_hint": "Restricted to Hospital Admin, Biomedical Engineer, Department Head, and Audit Viewer roles.",
            },
            {
                "id": "department-management",
                "title": "Department Management",
                "icon": "bi-building-fill-gear",
                "badge": "Facility Scope",
                "summary": "Organize hospital buildings, floors, clinical departments, physical rooms, and per-department user access.",
                "details": [
                    "Structured facility hierarchy linking hospitals, departments, buildings, floors, and room locations.",
                    "Assign and transfer equipment across clinical units while preserving location audit trails.",
                    "Configure granular department-level permissions enforced on every route and query.",
                ],
                "target_url": url_for("hospital_admin.departments"),
                "perm": PERM_DEPARTMENTS_MANAGE,
                "restricted_hint": "Restricted to Super Admin and Hospital Admin facility management accounts.",
            },
            {
                "id": "audit-security",
                "title": "Audit & Security",
                "icon": "bi-shield-lock-fill",
                "badge": "RBAC & Logs",
                "summary": "Protect hospital operations with Argon2id passwords, CSRF tokens, RBAC scopes, and immutable audit logging.",
                "details": [
                    "Records logins, lockouts, password changes, asset lifecycle transitions, and report exports in UTC.",
                    "Enforces multi-hospital isolation, method safety, and privacy redaction for read-only auditors.",
                    "Blocks privilege escalation and cross-department unauthorized data exposure server-side.",
                ],
                "target_url": url_for("audit_logs"),
                "perm": PERM_AUDIT_READ,
                "restricted_hint": "Restricted to Super Admin, Hospital Admin, and authorized Audit Viewer roles.",
            },
        ]

        is_auth = current_user.is_authenticated
        for item in catalog:
            allowed = bool(is_auth and has_permission(current_user, item["perm"]))
            item["can_access"] = allowed
            item["requires_login"] = not is_auth
            item["action_url"] = (
                item["target_url"]
                if allowed
                else (url_for("login", next=item["target_url"]) if not is_auth else None)
            )
        return catalog

    @application.route("/")
    def home():
        return render_template(
            "index.html",
            homepage_features=_build_homepage_features(),
            patient_overview=build_patient_portal_overview(),
            contact_form_data={},
        )

    @application.route("/privacy")
    def privacy():
        return render_template("privacy.html")

    @application.route("/terms")
    def terms():
        return render_template("terms.html")

    @application.route("/contact", methods=["GET", "POST"])
    @limiter.limit(lambda: application.config.get("CONTACT_RATE_LIMIT", "20 per minute"), methods=["POST"])
    def contact():
        if request.method == "POST":
            name = (request.form.get("name") or "").strip()
            email = (request.form.get("email") or "").strip()
            subject = (request.form.get("subject") or "").strip()
            message = (request.form.get("message") or "").strip()
            source = (request.form.get("source") or "contact").strip().lower()
            if source not in {"home", "contact"}:
                source = "contact"

            error_msg = None
            if not all([name, email, subject, message]):
                error_msg = "Please fill out all fields before sending your message."
            elif len(name) < 2 or len(name) > 150:
                error_msg = "Name must be between 2 and 150 characters."
            elif len(email) > 255 or not CONTACT_EMAIL_RE.match(email):
                error_msg = "Please enter a valid email address."
            elif len(subject) < 2 or len(subject) > 200:
                error_msg = "Subject must be between 2 and 200 characters."
            elif len(message) < 5 or len(message) > 4000:
                error_msg = "Message must be between 5 and 4,000 characters."

            if error_msg:
                flash(error_msg, "danger")
                preserved = {
                    "name": name,
                    "email": email,
                    "subject": subject,
                    "message": message,
                }
                if source == "home":
                    return (
                        render_template(
                            "index.html",
                            homepage_features=_build_homepage_features(),
                            patient_overview=build_patient_portal_overview(),
                            contact_form_data=preserved,
                        ),
                        400,
                    )
                return render_template("contact.html", contact_form_data=preserved), 400

            try:
                db.session.add(
                    ContactMessage(
                        name=name,
                        email=email,
                        subject=subject,
                        message=message,
                    )
                )
                db.session.commit()
                flash("Thank you! Your message has been submitted.", "success")
            except SQLAlchemyError:
                db.session.rollback()
                flash("Unable to submit your message right now. Please try again.", "danger")

            if source == "home":
                return redirect(url_for("home") + "#contact")
            return redirect(url_for("contact"))

        return render_template("contact.html", contact_form_data={})

    # --------------------------------------------------
    # AUTHENTICATION & PASSWORD MANAGEMENT
    # --------------------------------------------------

    @application.route("/login", methods=["GET", "POST"])
    @limiter.limit(lambda: application.config["LOGIN_RATE_LIMIT"], methods=["POST"])
    def login():
        raw_next = request.values.get("next") or ""
        safe_next = raw_next.strip() if _is_safe_next_url(raw_next) else ""

        if current_user.is_authenticated:
            return redirect(safe_next or url_for("dashboard"))

        if request.method == "POST":
            username = (request.form.get("username") or "").strip()
            password = request.form.get("password") or ""
            remember = bool(request.form.get("remember"))

            user = db.session.execute(
                db.select(User)
                .options(joinedload(User.role))
                .filter_by(username=username)
            ).scalar_one_or_none()

            now = utcnow()
            if user is not None and not user.is_active:
                try:
                    record_security_audit(
                        "LOGIN_BLOCKED_INACTIVE",
                        "User",
                        user.id,
                        f"Deactivated user '{user.username}' attempted login.",
                        user_id=user.id,
                    )
                    db.session.commit()
                except SQLAlchemyError:
                    db.session.rollback()
                flash("Your account has been deactivated. Contact an administrator.", "danger")
                return render_template("login.html", username=username, next_url=safe_next), 403

            if user is not None and user.locked_until is not None:
                locked_until = user.locked_until
                if locked_until.tzinfo is None:
                    locked_until = locked_until.replace(tzinfo=now.tzinfo)
                if locked_until > now:
                    try:
                        record_security_audit(
                            "LOGIN_LOCKED",
                            "User",
                            user.id,
                            f"Locked user '{user.username}' attempted login.",
                            user_id=user.id,
                        )
                        db.session.commit()
                    except SQLAlchemyError:
                        db.session.rollback()
                    flash("Account temporarily locked due to repeated failed logins. Please try again later.", "danger")
                    return render_template("login.html", username=username, next_url=safe_next), 429

            if user is not None and user.verify_password(password):
                if user.mfa_enabled:
                    if user.mfa_locked_until is not None:
                        mfa_locked_until = user.mfa_locked_until
                        if mfa_locked_until.tzinfo is None:
                            mfa_locked_until = mfa_locked_until.replace(tzinfo=now.tzinfo)
                        if mfa_locked_until > now:
                            try:
                                record_security_audit(
                                    "MFA_LOCKED",
                                    "User",
                                    user.id,
                                    f"MFA-locked user '{user.username}' attempted login.",
                                    user_id=user.id,
                                )
                                db.session.commit()
                            except SQLAlchemyError:
                                db.session.rollback()
                            flash(
                                "Account temporarily locked due to repeated failed verification attempts. Please try again later.",
                                "danger",
                            )
                            return render_template("login.html", username=username, next_url=safe_next), 429

                    ttl = int(application.config.get("MFA_PENDING_TTL_SECONDS", 300))
                    session.clear()
                    session["pending_mfa_user_id"] = user.id
                    session["pending_mfa_expires"] = int(now.timestamp()) + ttl
                    session["pending_mfa_remember"] = remember
                    session["pending_mfa_next"] = safe_next
                    try:
                        record_security_audit(
                            "MFA_CHALLENGE_ISSUED",
                            "User",
                            user.id,
                            f"MFA step-up challenge issued for '{user.username}'.",
                            user_id=user.id,
                        )
                        db.session.commit()
                    except SQLAlchemyError:
                        db.session.rollback()
                    return redirect(url_for("mfa_verify"))

                user.failed_login_attempts = 0
                user.locked_until = None
                user.last_login_at = now
                session.clear()
                login_user(user, remember=remember)
                session.permanent = not remember
                try:
                    record_security_audit(
                        "LOGIN_SUCCESS",
                        "User",
                        user.id,
                        f"User '{user.username}' logged in (role={get_role_name(user)}).",
                        user_id=user.id,
                    )
                    db.session.commit()
                except SQLAlchemyError:
                    db.session.rollback()

                if user.must_change_password:
                    flash("Please set a new permanent password before continuing.", "warning")
                    return redirect(url_for("change_password"))

                if not user.mfa_enabled and is_mfa_required_for_user(user, application.config):
                    flash(
                        "Multi-Factor Authentication (MFA) enrollment is required for your role before accessing MedTrack.",
                        "warning",
                    )
                    return redirect(url_for("mfa_setup"))

                flash(f"Welcome back, {user.username}! You have logged in successfully.", "success")
                return redirect(safe_next or url_for("dashboard"))

            if user is not None:
                user.failed_login_attempts = (user.failed_login_attempts or 0) + 1
                threshold = application.config.get("ACCOUNT_LOCKOUT_THRESHOLD", 5)
                if user.failed_login_attempts >= threshold:
                    lock_mins = application.config.get("ACCOUNT_LOCKOUT_MINUTES", 15)
                    user.locked_until = now + timedelta(minutes=lock_mins)
                try:
                    record_security_audit(
                        "LOGIN_FAILED",
                        "User",
                        user.id,
                        f"Failed password attempt #{user.failed_login_attempts} for '{user.username}'.",
                        user_id=user.id,
                    )
                    db.session.commit()
                except SQLAlchemyError:
                    db.session.rollback()
            else:
                try:
                    record_security_audit(
                        "LOGIN_FAILED",
                        "User",
                        username or "anonymous",
                        "Failed login attempt for unknown username.",
                        user_id=None,
                    )
                    db.session.commit()
                except SQLAlchemyError:
                    db.session.rollback()

            flash("Invalid username or password.", "danger")
            return render_template("login.html", username=username, next_url=safe_next), 401

        return render_template("login.html", next_url=safe_next)

    @application.route("/logout", methods=["POST"])
    @login_required
    def logout():
        uid = current_user.id
        uname = current_user.username
        try:
            record_security_audit(
                "LOGOUT",
                "User",
                uid,
                f"User '{uname}' logged out.",
                user_id=uid,
            )
            db.session.commit()
        except SQLAlchemyError:
            db.session.rollback()
        logout_user()
        session.clear()
        flash("You have been logged out successfully.", "info")
        return redirect(url_for("home"))

    @application.route("/login/mfa", methods=["GET", "POST"])
    @limiter.limit(lambda: application.config.get("MFA_RATE_LIMIT", "5 per minute"), methods=["POST"])
    def mfa_verify():
        if current_user.is_authenticated:
            return redirect(url_for("dashboard"))

        pending_uid = session.get("pending_mfa_user_id")
        pending_exp = session.get("pending_mfa_expires")
        now = utcnow()
        now_ts = int(now.timestamp())

        if not pending_uid or not pending_exp or now_ts > int(pending_exp):
            session.pop("pending_mfa_user_id", None)
            session.pop("pending_mfa_expires", None)
            session.pop("pending_mfa_remember", None)
            session.pop("pending_mfa_next", None)
            flash("Your MFA verification session expired or is invalid. Please log in again.", "warning")
            return redirect(url_for("login"))

        user = db.session.execute(
            db.select(User).options(joinedload(User.role)).filter_by(id=pending_uid)
        ).scalar_one_or_none()
        if user is None or not user.is_active or not user.mfa_enabled:
            session.clear()
            flash("Your account requires re-authentication. Please log in again.", "danger")
            return redirect(url_for("login"))

        if user.mfa_locked_until is not None:
            mfa_locked = user.mfa_locked_until
            if mfa_locked.tzinfo is None:
                mfa_locked = mfa_locked.replace(tzinfo=now.tzinfo)
            if mfa_locked > now:
                session.clear()
                flash("Too many failed MFA attempts. Account verification is temporarily locked.", "danger")
                return redirect(url_for("login"))

        if request.method == "POST":
            totp_code = (request.form.get("totp_code") or "").strip()
            recovery_code = (request.form.get("recovery_code") or "").strip()
            use_recovery = bool(request.form.get("use_recovery")) or (not totp_code and bool(recovery_code))

            verified = False
            audit_action = "MFA_VERIFIED"
            used_recovery = False

            if use_recovery:
                candidate = recovery_code or totp_code
                if consume_recovery_code(user, candidate):
                    verified = True
                    audit_action = "MFA_RECOVERY_CODE_USED"
                    used_recovery = True
            else:
                secret = decrypt_totp_secret(user.mfa_secret_encrypted, application.config)
                if secret:
                    ok, matched_step = verify_totp_with_replay_protection(
                        secret,
                        totp_code,
                        last_verified_step=user.mfa_last_verified_step,
                        now_ts=now_ts,
                    )
                    if ok:
                        verified = True
                        user.mfa_last_verified_step = matched_step

            if verified:
                remember = bool(session.get("pending_mfa_remember"))
                raw_next = session.get("pending_mfa_next") or ""
                safe_next = raw_next if _is_safe_next_url(raw_next) else ""

                user.failed_login_attempts = 0
                user.locked_until = None
                user.mfa_failed_attempts = 0
                user.mfa_locked_until = None
                user.last_login_at = now

                session.clear()
                login_user(user, remember=remember)
                session.permanent = not remember

                try:
                    record_security_audit(
                        audit_action,
                        "User",
                        user.id,
                        f"MFA verification succeeded for '{user.username}' via {'recovery code' if used_recovery else 'TOTP'}.",
                        user_id=user.id,
                    )
                    record_security_audit(
                        "LOGIN_SUCCESS",
                        "User",
                        user.id,
                        f"User '{user.username}' logged in after MFA (role={get_role_name(user)}).",
                        user_id=user.id,
                    )
                    db.session.commit()
                except SQLAlchemyError:
                    db.session.rollback()

                if used_recovery:
                    remaining = count_unused_recovery_codes(user)
                    flash(
                        f"Logged in using a one-time recovery code ({remaining} unused recovery code(s) remaining).",
                        "warning",
                    )
                else:
                    flash(f"Welcome back, {user.username}! MFA verification complete.", "success")

                if user.must_change_password:
                    flash("Please set a new permanent password before continuing.", "warning")
                    return redirect(url_for("change_password"))
                return redirect(safe_next or url_for("dashboard"))

            user.mfa_failed_attempts = (user.mfa_failed_attempts or 0) + 1
            threshold = application.config.get("ACCOUNT_LOCKOUT_THRESHOLD", 5)
            status_code = 401
            if user.mfa_failed_attempts >= threshold:
                lock_mins = application.config.get("ACCOUNT_LOCKOUT_MINUTES", 15)
                user.mfa_locked_until = now + timedelta(minutes=lock_mins)
                status_code = 429
            try:
                record_security_audit(
                    "MFA_FAILED",
                    "User",
                    user.id,
                    f"Failed MFA attempt #{user.mfa_failed_attempts} for '{user.username}'.",
                    user_id=user.id,
                )
                db.session.commit()
            except SQLAlchemyError:
                db.session.rollback()

            if status_code == 429:
                session.clear()
                flash("Too many failed MFA attempts. Account verification is temporarily locked.", "danger")
                return render_template("mfa_verify.html", username=user.username, locked=True), 429

            flash("Invalid or already-used verification code. Please try again.", "danger")
            return render_template("mfa_verify.html", username=user.username, locked=False), 401

        return render_template("mfa_verify.html", username=user.username, locked=False)

    @application.route("/login/mfa/cancel", methods=["POST"])
    def mfa_verify_cancel():
        session.pop("pending_mfa_user_id", None)
        session.pop("pending_mfa_expires", None)
        session.pop("pending_mfa_remember", None)
        session.pop("pending_mfa_next", None)
        flash("MFA sign-in cancelled.", "info")
        return redirect(url_for("login"))

    @application.route("/account/mfa/setup", methods=["GET", "POST"])
    @login_required
    @limiter.limit(lambda: application.config.get("MFA_RATE_LIMIT", "5 per minute"), methods=["POST"])
    def mfa_setup():
        mfa_required = is_mfa_required_for_user(current_user, application.config)
        issuer = application.config.get("MFA_ISSUER_NAME", "MedTrack")

        def _render_setup(secret_for_qr=None, status_code=200):
            qr_uri = None
            manual_secret = None
            if not current_user.mfa_enabled:
                active_secret = secret_for_qr or session.get("mfa_enroll_secret")
                if not active_secret:
                    active_secret = generate_totp_secret()
                    session["mfa_enroll_secret"] = active_secret
                prov_uri = build_totp_provisioning_uri(active_secret, current_user.username, issuer_name=issuer)
                qr_uri = render_qr_data_uri(prov_uri)
                manual_secret = active_secret
            return (
                render_template(
                    "mfa_setup.html",
                    qr_data_uri=qr_uri,
                    manual_secret=manual_secret,
                    mfa_required=mfa_required,
                    unused_recovery_count=count_unused_recovery_codes(current_user),
                ),
                status_code,
            )

        if request.method == "POST":
            if current_user.mfa_enabled:
                flash("MFA is already active on your account.", "info")
                return _render_setup(status_code=200)

            current_pw = request.form.get("current_password") or ""
            totp_code = (request.form.get("totp_code") or "").strip()
            pending_secret = session.get("mfa_enroll_secret")

            if not pending_secret:
                flash("Your MFA enrollment session expired. Please scan the new QR code.", "warning")
                return _render_setup(status_code=400)

            if not current_user.verify_password(current_pw):
                flash("Current password confirmation is incorrect.", "danger")
                return _render_setup(secret_for_qr=pending_secret, status_code=400)

            ok, matched_step = verify_totp_with_replay_protection(pending_secret, totp_code)
            if not ok:
                flash("Invalid 6-digit authenticator code. Ensure your device clock is accurate and try again.", "danger")
                return _render_setup(secret_for_qr=pending_secret, status_code=400)

            raw_codes = generate_recovery_codes()
            try:
                current_user.mfa_secret_encrypted = encrypt_totp_secret(pending_secret, application.config)
                current_user.mfa_enabled = True
                current_user.mfa_enrolled_at = utcnow()
                current_user.mfa_last_verified_step = matched_step
                current_user.mfa_failed_attempts = 0
                current_user.mfa_locked_until = None
                replace_user_recovery_codes(current_user, raw_codes)
                record_security_audit(
                    "MFA_ENROLLED",
                    "User",
                    current_user.id,
                    f"User '{current_user.username}' enrolled in TOTP MFA.",
                    user_id=current_user.id,
                )
                db.session.commit()
            except SQLAlchemyError:
                db.session.rollback()
                flash("Unable to activate MFA right now. Please try again.", "danger")
                return _render_setup(secret_for_qr=pending_secret, status_code=500)

            session.pop("mfa_enroll_secret", None)
            flash("Multi-Factor Authentication is now active. Save your one-time recovery codes below.", "success")
            return render_template("mfa_recovery_codes.html", recovery_codes=raw_codes, regenerated=False)

        return _render_setup(status_code=200)

    @application.route("/account/mfa/recovery-codes", methods=["POST"])
    @login_required
    @limiter.limit(lambda: application.config.get("MFA_RATE_LIMIT", "5 per minute"), methods=["POST"])
    def mfa_recovery_codes():
        if not current_user.mfa_enabled:
            flash("Enable MFA before generating recovery codes.", "warning")
            return redirect(url_for("mfa_setup"))

        current_pw = request.form.get("current_password") or ""
        if not current_user.verify_password(current_pw):
            flash("Current password confirmation is incorrect.", "danger")
            return redirect(url_for("mfa_setup"))

        raw_codes = generate_recovery_codes()
        try:
            replace_user_recovery_codes(current_user, raw_codes)
            record_security_audit(
                "MFA_RECOVERY_REGENERATED",
                "User",
                current_user.id,
                f"User '{current_user.username}' regenerated MFA recovery codes (prior codes invalidated).",
                user_id=current_user.id,
            )
            db.session.commit()
        except SQLAlchemyError:
            db.session.rollback()
            flash("Unable to regenerate recovery codes right now.", "danger")
            return redirect(url_for("mfa_setup"))

        flash("New one-time recovery codes generated. Previous codes are now invalid.", "success")
        return render_template("mfa_recovery_codes.html", recovery_codes=raw_codes, regenerated=True)

    @application.route("/account/mfa/disable", methods=["POST"])
    @login_required
    @limiter.limit(lambda: application.config.get("MFA_RATE_LIMIT", "5 per minute"), methods=["POST"])
    def mfa_disable():
        if not current_user.mfa_enabled:
            flash("MFA is not currently enabled on your account.", "info")
            return redirect(url_for("mfa_setup"))

        if is_mfa_required_for_user(current_user, application.config):
            flash("MFA is mandatory for your role and cannot be self-disabled.", "danger")
            return redirect(url_for("mfa_setup"))

        current_pw = request.form.get("current_password") or ""
        totp_code = (request.form.get("totp_code") or "").strip()

        if not current_user.verify_password(current_pw):
            flash("Current password confirmation is incorrect.", "danger")
            return redirect(url_for("mfa_setup"))

        secret = decrypt_totp_secret(current_user.mfa_secret_encrypted, application.config)
        ok, _ = verify_totp_with_replay_protection(
            secret,
            totp_code,
            last_verified_step=current_user.mfa_last_verified_step,
        )
        if not ok:
            flash("Valid 6-digit authenticator code is required to disable MFA.", "danger")
            return redirect(url_for("mfa_setup"))

        try:
            reset_user_mfa_state(current_user, require_password_change=False)
            record_security_audit(
                "MFA_DISABLED",
                "User",
                current_user.id,
                f"User '{current_user.username}' disabled TOTP MFA.",
                user_id=current_user.id,
            )
            db.session.commit()
        except SQLAlchemyError:
            db.session.rollback()
            flash("Unable to disable MFA right now.", "danger")
            return redirect(url_for("mfa_setup"))

        flash("Multi-Factor Authentication has been disabled for your account.", "info")
        return redirect(url_for("change_password"))

    @application.route("/change_password", methods=["GET", "POST"])
    @login_required
    def change_password():
        role_name = get_role_name(current_user)
        account_hospital = resolve_hospital_info(current_user)
        account_department = current_user.department.name if current_user.department else "All Authorized Departments"
        if role_name == ROLE_VIEWER and current_user.department is None:
            auth_depts = get_authorized_department_ids(current_user)
            if auth_depts is not None:
                account_department = f"{len(auth_depts)} Scoped Department(s)"

        def _render_profile(status_code=200):
            return (
                render_template(
                    "change_password.html",
                    account_role=role_name,
                    account_hospital=account_hospital,
                    account_department=account_department,
                    is_viewer_profile=(role_name == ROLE_VIEWER),
                ),
                status_code,
            )

        if request.method == "POST":
            current_pw = request.form.get("current_password") or ""
            new_pw = request.form.get("new_password") or ""
            confirm_pw = request.form.get("confirm_password") or ""

            if not current_user.verify_password(current_pw):
                flash("Current password is incorrect.", "danger")
                return _render_profile(400)

            if new_pw != confirm_pw:
                flash("New password and confirmation do not match.", "danger")
                return _render_profile(400)

            if new_pw == current_pw:
                flash("New password must be different from your current password.", "danger")
                return _render_profile(400)

            strength_err = validate_password_strength(new_pw)
            if strength_err:
                flash(strength_err, "danger")
                return _render_profile(400)

            try:
                current_user.set_password(new_pw)
                current_user.must_change_password = False
                record_security_audit(
                    "PASSWORD_CHANGED",
                    "User",
                    current_user.id,
                    f"User '{current_user.username}' changed password.",
                    user_id=current_user.id,
                )
                db.session.commit()
                login_user(current_user)
            except SQLAlchemyError:
                db.session.rollback()
                flash("Unable to update password right now. Please try again.", "danger")
                return _render_profile(500)

            flash("Your password has been updated successfully.", "success")
            return redirect(url_for("dashboard"))

        return _render_profile(200)

        return render_template("change_password.html")

    @application.route("/forgot_password", methods=["GET", "POST"])
    @limiter.limit(lambda: application.config["LOGIN_RATE_LIMIT"], methods=["POST"])
    def forgot_password():
        if current_user.is_authenticated:
            return redirect(url_for("dashboard"))

        if request.method == "POST":
            identifier = (request.form.get("identifier") or "").strip()
            if not identifier:
                flash("Please enter your username or email address.", "danger")
                return render_template("forgot_password.html"), 400

            user = db.session.execute(
                db.select(User).filter(
                    or_(User.username == identifier, User.email == identifier.lower())
                )
            ).scalar_one_or_none()

            if user is not None and user.is_active:
                raw_token, token_hash = generate_reset_token()
                expiry_minutes = application.config.get("PASSWORD_RESET_EXPIRY_MINUTES", 30)
                now = utcnow()
                try:
                    # Invalidate any prior unused tokens for this user
                    db.session.execute(
                        db.update(PasswordResetToken)
                        .where(
                            PasswordResetToken.user_id == user.id,
                            PasswordResetToken.used_at.is_(None),
                        )
                        .values(used_at=now)
                    )
                    db.session.add(
                        PasswordResetToken(
                            user_id=user.id,
                            token_hash=token_hash,
                            expires_at=now + timedelta(minutes=expiry_minutes),
                        )
                    )
                    record_security_audit(
                        "PASSWORD_RESET_REQUESTED",
                        "User",
                        user.id,
                        f"Password reset token issued for '{user.username}'.",
                        user_id=user.id,
                    )
                    db.session.commit()

                    dispatcher = application.config.get("PASSWORD_RESET_DISPATCHER")
                    if callable(dispatcher):
                        dispatcher(user, raw_token)
                except SQLAlchemyError:
                    db.session.rollback()

            flash(
                "If an active account matches that username or email, a password reset link has been issued.",
                "info",
            )
            return redirect(url_for("login"))

        return render_template("forgot_password.html")

    @application.route("/reset_password/<raw_token>", methods=["GET", "POST"])
    def reset_password(raw_token):
        if current_user.is_authenticated:
            return redirect(url_for("dashboard"))

        token_digest = hash_reset_token(raw_token)
        token_record = db.session.execute(
            db.select(PasswordResetToken)
            .options(joinedload(PasswordResetToken.user))
            .filter_by(token_hash=token_digest)
        ).scalar_one_or_none()

        if token_record is None or not token_record.is_valid() or not token_record.user.is_active:
            flash("This password reset link is invalid or has expired.", "danger")
            return redirect(url_for("forgot_password"))

        if request.method == "POST":
            new_pw = request.form.get("new_password") or ""
            confirm_pw = request.form.get("confirm_password") or ""

            if new_pw != confirm_pw:
                flash("New password and confirmation do not match.", "danger")
                return render_template("reset_password.html", raw_token=raw_token), 400

            strength_err = validate_password_strength(new_pw)
            if strength_err:
                flash(strength_err, "danger")
                return render_template("reset_password.html", raw_token=raw_token), 400

            now = utcnow()
            try:
                user = token_record.user
                user.set_password(new_pw)
                user.must_change_password = False
                user.failed_login_attempts = 0
                user.locked_until = None
                token_record.used_at = now
                record_security_audit(
                    "PASSWORD_RESET_COMPLETED",
                    "User",
                    user.id,
                    f"Password reset completed for '{user.username}'.",
                    user_id=user.id,
                )
                db.session.commit()
            except SQLAlchemyError:
                db.session.rollback()
                flash("Unable to reset password right now. Please try again.", "danger")
                return render_template("reset_password.html", raw_token=raw_token), 500

            flash("Your password has been reset. Please log in with your new password.", "success")
            return redirect(url_for("login"))

        return render_template("reset_password.html", raw_token=raw_token)

    # --------------------------------------------------
    # DASHBOARD & REPORTS
    # --------------------------------------------------

    def _load_scoped_filtered_equipment(
        user,
        search_query="",
        selected_department="",
        selected_category_id=None,
        selected_status="",
    ):
        query = scope_equipment_query(
            db.select(Equipment)
            .join(Department)
            .options(
                joinedload(Equipment.department),
                joinedload(Equipment.category),
                joinedload(Equipment.location),
                joinedload(Equipment.vendor),
            ),
            user,
        )
        if search_query:
            pattern = f"%{search_query}%"
            query = query.filter(
                or_(
                    Equipment.equipment_code.ilike(pattern),
                    Equipment.name.ilike(pattern),
                    Equipment.serial_number.ilike(pattern),
                )
            )
        if selected_department:
            query = query.filter(Department.name == selected_department)
        if selected_category_id:
            query = query.filter(Equipment.category_id == selected_category_id)
        if selected_status:
            query = query.filter(Equipment.status == selected_status)
        return query.order_by(Equipment.equipment_code)

    def _render_dashboard_for_user():
        page = request.args.get("page", 1, type=int)
        notif_page = request.args.get("notif_page", 1, type=int)
        maint_page = request.args.get("maint_page", 1, type=int)
        per_page = application.config.get("ITEMS_PER_PAGE", 15)
        search_query = (request.args.get("q") or "").strip()
        selected_department = (request.args.get("department") or "").strip()
        selected_category_id = request.args.get("category", type=int)
        selected_status = (request.args.get("status") or "").strip()
        notif_type = (request.args.get("notif_type") or "").strip()
        raw_date_from = (request.args.get("date_from") or "").strip()
        raw_date_to = (request.args.get("date_to") or "").strip()

        date_from = None
        date_to = None
        try:
            date_from = _parse_date(raw_date_from)
            date_to = _parse_date(raw_date_to)
            if date_from and date_to and date_to < date_from:
                flash("End date cannot precede start date; date filter ignored.", "warning")
                date_from = None
                date_to = None
                raw_date_from = ""
                raw_date_to = ""
        except ValueError:
            flash("Date filters must be in YYYY-MM-DD format.", "warning")
            raw_date_from = ""
            raw_date_to = ""

        role_name = get_role_name(current_user)
        is_viewer = role_name == ROLE_VIEWER

        all_equipment, _, _ = _load_report_summary_and_alerts(current_user, read_only=is_viewer)
        summary, maintenance_alerts, charts_payload, role_visibility = build_dashboard_analytics(
            current_user,
            all_equipment,
            selected_department=selected_department,
            date_from=date_from,
            date_to=date_to,
            read_only=is_viewer,
        )

        auth_dept_ids = get_authorized_department_ids(current_user)
        if role_name == ROLE_DEPARTMENT_HEAD or (is_viewer and auth_dept_ids is not None):
            if auth_dept_ids:
                filter_departments = list(
                    db.session.execute(
                        db.select(Department.name)
                        .filter(Department.id.in_(auth_dept_ids), Department.is_active.is_(True))
                        .order_by(Department.name)
                    ).scalars()
                )
            elif current_user.department:
                filter_departments = [current_user.department.name]
            else:
                filter_departments = []
        else:
            extra_departments = sorted(
                {
                    eq.department_name
                    for eq in all_equipment
                    if eq.department_name and eq.department_name not in DEPARTMENTS
                }
            )
            hospital_dept_names = []
            if current_user.hospital_id is not None:
                hospital_dept_names = list(
                    db.session.execute(
                        db.select(Department.name)
                        .filter_by(hospital_id=current_user.hospital_id, is_active=True)
                        .order_by(Department.name)
                    ).scalars()
                )
            combined = list(DEPARTMENTS)
            for name in hospital_dept_names + extra_departments:
                if name not in combined:
                    combined.append(name)
            filter_departments = combined

        categories = db.session.execute(
            db.select(EquipmentCategory).order_by(EquipmentCategory.name)
        ).scalars().all()

        filtered_query = _load_scoped_filtered_equipment(
            current_user,
            search_query=search_query,
            selected_department=selected_department,
            selected_category_id=selected_category_id,
            selected_status=selected_status,
        )
        pagination = db.paginate(
            filtered_query,
            page=max(page, 1),
            per_page=per_page,
            error_out=False,
        )

        if is_viewer:
            filtered_eq_ids = [eq.id for eq in db.session.execute(filtered_query).scalars().all()]
            maint_query = (
                db.select(MaintenanceRecord)
                .options(
                    joinedload(MaintenanceRecord.equipment).joinedload(Equipment.department),
                    joinedload(MaintenanceRecord.performed_by_user),
                )
                .order_by(MaintenanceRecord.maintenance_date.desc(), MaintenanceRecord.id.desc())
            )
            if filtered_eq_ids:
                maint_query = maint_query.filter(MaintenanceRecord.equipment_id.in_(filtered_eq_ids))
            else:
                maint_query = maint_query.filter(False)
            if date_from:
                maint_query = maint_query.filter(MaintenanceRecord.maintenance_date >= date_from)
            if date_to:
                maint_query = maint_query.filter(MaintenanceRecord.maintenance_date <= date_to)
            recent_maintenance = db.session.execute(maint_query.limit(5)).scalars().all()
            total_maintenance_count = db.session.execute(
                db.select(sa.func.count()).select_from(maint_query.order_by(None).subquery())
            ).scalar_one()
            hospital_info = resolve_hospital_info(current_user)
            authorized_reports = list_accessible_reports(current_user)
            shortcut_slugs = {
                "equipment_inventory",
                "department_equipment",
                "maintenance_history",
                "calibration_history",
                "user_activity_audit",
            }
            report_shortcuts = [r for r in authorized_reports if r["slug"] in shortcut_slugs]
            return render_template(
                "viewer_dashboard.html",
                active_nav="dashboard",
                hospital=hospital_info,
                auth_dept_scoped=auth_dept_ids is not None,
                equipment_list=pagination.items,
                pagination=pagination,
                recent_maintenance=recent_maintenance,
                total_maintenance_count=total_maintenance_count,
                authorized_reports=authorized_reports,
                report_shortcuts=report_shortcuts,
                maintenance_alerts=maintenance_alerts,
                summary=summary,
                charts_payload=charts_payload,
                filter_departments=filter_departments,
                categories=categories,
                search_query=search_query,
                selected_department=selected_department,
                selected_category=selected_category_id or "",
                selected_status=selected_status,
                date_from=raw_date_from,
                date_to=raw_date_to,
            )

        # Paginated Notification History (scoped strictly to current_user)
        notif_query = db.select(Notification).filter_by(user_id=current_user.id)
        if notif_type:
            notif_query = notif_query.filter(Notification.notification_type == notif_type)
        if date_from:
            notif_query = notif_query.filter(Notification.created_at >= datetime.combine(date_from, datetime.min.time()))
        if date_to:
            notif_query = notif_query.filter(Notification.created_at <= datetime.combine(date_to, datetime.max.time()))
        notif_query = notif_query.order_by(
            Notification.is_read.asc(),
            Notification.created_at.desc(),
            Notification.id.desc(),
        )
        notif_pagination = db.paginate(
            notif_query,
            page=max(notif_page, 1),
            per_page=5,
            error_out=False,
        )

        return render_template(
            "dashboard.html",
            equipment_list=pagination.items,
            pagination=pagination,
            notif_history=notif_pagination.items,
            notif_pagination=notif_pagination,
            notif_type=notif_type,
            maintenance_alerts=maintenance_alerts,
            summary=summary,
            charts_payload=charts_payload,
            role_visibility=role_visibility,
            filter_departments=filter_departments,
            categories=categories,
            search_query=search_query,
            selected_department=selected_department,
            selected_category=selected_category_id or "",
            selected_status=selected_status,
            date_from=raw_date_from,
            date_to=raw_date_to,
            overdue_count=summary["overdue_count"],
            today_count=summary["today_count"],
            soon_count=summary["soon_count"],
            total_alerts=summary["total_alerts"],
        )

    @application.route("/dashboard")
    @login_required
    @permission_required(PERM_EQUIPMENT_READ)
    def dashboard():
        return _render_dashboard_for_user()

    @application.route("/viewer/dashboard")
    @login_required
    @permission_required(PERM_EQUIPMENT_READ)
    def viewer_dashboard():
        if get_role_name(current_user) != ROLE_VIEWER:
            return redirect(url_for("dashboard"))
        return _render_dashboard_for_user()

    @application.route("/viewer/maintenance")
    @login_required
    @permission_required(PERM_MAINTENANCE_READ)
    def viewer_maintenance():
        if get_role_name(current_user) != ROLE_VIEWER:
            return redirect(url_for("work_orders"))

        page = request.args.get("page", 1, type=int)
        per_page = application.config.get("ITEMS_PER_PAGE", 15)
        search_query = (request.args.get("q") or "").strip()
        selected_department = (request.args.get("department") or "").strip()
        selected_category_id = request.args.get("category", type=int)
        selected_type = (request.args.get("type") or "").strip()
        raw_date_from = (request.args.get("date_from") or "").strip()
        raw_date_to = (request.args.get("date_to") or "").strip()

        date_from = None
        date_to = None
        try:
            date_from = _parse_date(raw_date_from)
            date_to = _parse_date(raw_date_to)
            if date_from and date_to and date_to < date_from:
                flash("End date cannot precede start date; date filter ignored.", "warning")
                date_from = None
                date_to = None
                raw_date_from = ""
                raw_date_to = ""
        except ValueError:
            flash("Date filters must be in YYYY-MM-DD format.", "warning")
            raw_date_from = ""
            raw_date_to = ""

        scoped_eq = db.session.execute(
            _load_scoped_filtered_equipment(
                current_user,
                selected_department=selected_department,
                selected_category_id=selected_category_id,
            )
        ).scalars().all()
        scoped_eq_ids = [eq.id for eq in scoped_eq]

        maint_query = (
            db.select(MaintenanceRecord)
            .join(Equipment)
            .options(
                joinedload(MaintenanceRecord.equipment).joinedload(Equipment.department),
                joinedload(MaintenanceRecord.equipment).joinedload(Equipment.category),
                joinedload(MaintenanceRecord.performed_by_user),
                joinedload(MaintenanceRecord.work_order),
            )
            .order_by(MaintenanceRecord.maintenance_date.desc(), MaintenanceRecord.id.desc())
        )
        if scoped_eq_ids:
            maint_query = maint_query.filter(MaintenanceRecord.equipment_id.in_(scoped_eq_ids))
        else:
            maint_query = maint_query.filter(False)

        if search_query:
            pat = f"%{search_query}%"
            maint_query = maint_query.filter(
                or_(
                    Equipment.equipment_code.ilike(pat),
                    Equipment.name.ilike(pat),
                    MaintenanceRecord.maintenance_notes.ilike(pat),
                    MaintenanceRecord.spare_parts_used.ilike(pat),
                )
            )
        if selected_type:
            maint_query = maint_query.filter(MaintenanceRecord.maintenance_type == selected_type)
        if date_from:
            maint_query = maint_query.filter(MaintenanceRecord.maintenance_date >= date_from)
        if date_to:
            maint_query = maint_query.filter(MaintenanceRecord.maintenance_date <= date_to)

        pagination = db.paginate(
            maint_query,
            page=max(page, 1),
            per_page=per_page,
            error_out=False,
        )

        auth_dept_ids = get_authorized_department_ids(current_user)
        dept_query = db.select(Department.name).filter_by(is_active=True).order_by(Department.name)
        if current_user.hospital_id is not None:
            dept_query = dept_query.filter_by(hospital_id=current_user.hospital_id)
        if auth_dept_ids is not None:
            dept_query = dept_query.filter(Department.id.in_(auth_dept_ids)) if auth_dept_ids else dept_query.filter(False)
        filter_departments = list(db.session.execute(dept_query).scalars())

        categories = db.session.execute(db.select(EquipmentCategory).order_by(EquipmentCategory.name)).scalars().all()
        maintenance_types = [
            t
            for t in db.session.execute(db.select(MaintenanceRecord.maintenance_type).distinct()).scalars()
            if t
        ]
        if not maintenance_types:
            maintenance_types = ["Preventive", "Corrective", "Inspection", "Calibration Service"]

        return render_template(
            "viewer_maintenance.html",
            active_nav="maintenance",
            hospital=resolve_hospital_info(current_user),
            auth_dept_scoped=auth_dept_ids is not None,
            records=pagination.items,
            pagination=pagination,
            filter_departments=filter_departments,
            categories=categories,
            maintenance_types=sorted(maintenance_types),
            search_query=search_query,
            selected_department=selected_department,
            selected_category=selected_category_id or "",
            selected_type=selected_type,
            date_from=raw_date_from,
            date_to=raw_date_to,
        )

    @application.route("/report")
    @login_required
    @permission_required(PERM_REPORTS_READ)
    def report():
        eq_page = request.args.get("eq_page", 1, type=int)
        hist_page = request.args.get("hist_page", 1, type=int)
        per_page = application.config.get("ITEMS_PER_PAGE", 15)

        scoped_equipment, maintenance_alerts, summary = _load_report_summary_and_alerts(current_user)
        scoped_ids = [eq.id for eq in scoped_equipment]

        equipment_pagination = db.paginate(
            scope_equipment_query(
                db.select(Equipment)
                .options(joinedload(Equipment.department))
                .order_by(Equipment.equipment_code),
                current_user,
            ),
            page=max(eq_page, 1),
            per_page=per_page,
            error_out=False,
        )
        history_query = (
            db.select(MaintenanceRecord)
            .options(joinedload(MaintenanceRecord.equipment))
            .order_by(MaintenanceRecord.maintenance_date.desc(), MaintenanceRecord.id.desc())
        )
        if scoped_ids:
            history_query = history_query.filter(MaintenanceRecord.equipment_id.in_(scoped_ids))
        else:
            history_query = history_query.filter(False)

        history_pagination = db.paginate(
            history_query,
            page=max(hist_page, 1),
            per_page=per_page,
            error_out=False,
        )

        hospital_info = resolve_hospital_info(current_user)
        return render_template(
            "report.html",
            hospital=hospital_info,
            equipment_list=equipment_pagination.items,
            equipment_pagination=equipment_pagination,
            maintenance_history=history_pagination.items,
            history_pagination=history_pagination,
            maintenance_alerts=maintenance_alerts,
            total_equipment=summary["total_equipment"],
            available_count=summary["available_count"],
            in_use_count=summary.get("in_use_count", 0),
            maintenance_count=summary["maintenance_count"],
            out_of_service_count=summary.get("out_of_service_count", 0),
            missing_count=summary["missing_count"],
            retired_count=summary.get("retired_count", 0),
            overdue_count=summary["overdue_count"],
            today_count=summary["today_count"],
            soon_count=summary["soon_count"],
            report_date=datetime.now().strftime("%d-%m-%Y %H:%M"),
        )

    @application.route("/download_report")
    @login_required
    @permission_required(PERM_REPORTS_READ)
    def download_report():
        equipment_list, _, summary = _load_report_summary_and_alerts(current_user)
        scoped_ids = [eq.id for eq in equipment_list]
        history_query = (
            db.select(MaintenanceRecord)
            .options(joinedload(MaintenanceRecord.equipment))
            .order_by(MaintenanceRecord.maintenance_date.desc(), MaintenanceRecord.id.desc())
        )
        if scoped_ids:
            history_query = history_query.filter(MaintenanceRecord.equipment_id.in_(scoped_ids))
        else:
            history_query = history_query.filter(False)

        maintenance_history = db.session.execute(history_query).scalars().all()
        hospital_info = resolve_hospital_info(current_user)
        buffer = build_report_pdf(
            equipment_list,
            maintenance_history,
            summary,
            hospital_info=hospital_info,
        )
        return send_file(
            buffer,
            as_attachment=True,
            download_name="MedTrack_Report.pdf",
            mimetype="application/pdf",
        )

    def _parse_report_filters():
        date_from = None
        date_to = None
        raw_from = (request.args.get("date_from") or "").strip()
        raw_to = (request.args.get("date_to") or "").strip()
        if raw_from:
            try:
                date_from = _parse_date(raw_from)
            except ValueError:
                flash("Invalid 'From' date filter. Use YYYY-MM-DD format.", "warning")
                raw_from = ""
        if raw_to:
            try:
                date_to = _parse_date(raw_to)
            except ValueError:
                flash("Invalid 'To' date filter. Use YYYY-MM-DD format.", "warning")
                raw_to = ""
        if date_from and date_to and date_from > date_to:
            date_from, date_to = date_to, date_from
            raw_from, raw_to = date_from.isoformat(), date_to.isoformat()
        return {
            "date_from": date_from,
            "date_to": date_to,
            "raw_from": raw_from,
            "raw_to": raw_to,
            "department": (request.args.get("department") or "").strip(),
            "category": (request.args.get("category") or "").strip(),
            "status": (request.args.get("status") or "").strip(),
        }

    def _authorize_and_build_report(report_type, filters):
        if report_type not in REPORT_MAP:
            abort(404)
        if not can_access_report(current_user, report_type):
            record_security_audit(
                "ACCESS_DENIED",
                "Report",
                report_type,
                f"User '{current_user.username}' denied access to restricted report '{report_type}'.",
            )
            db.session.commit()
            abort(403)
        return build_report_data(
            current_user,
            report_type,
            date_from=filters["date_from"],
            date_to=filters["date_to"],
            department=filters["department"],
            category=filters["category"],
            status=filters["status"],
        )

    @application.route("/reports")
    @login_required
    @permission_required(PERM_REPORTS_READ)
    def reports_center():
        accessible = list_accessible_reports(current_user)
        default_slug = accessible[0]["slug"] if accessible else "equipment_inventory"
        report_type = (request.args.get("type") or default_slug).strip()
        return view_report(report_type)

    @application.route("/reports/<report_type>")
    @login_required
    @permission_required(PERM_REPORTS_READ)
    def view_report(report_type):
        filters = _parse_report_filters()
        report_data = _authorize_and_build_report(report_type, filters)

        page = max(request.args.get("page", 1, type=int), 1)
        per_page = application.config.get("ITEMS_PER_PAGE", 15)
        all_rows = report_data["rows"]
        total_rows = len(all_rows)
        total_pages = max((total_rows + per_page - 1) // per_page, 1)
        if page > total_pages:
            page = total_pages
        start = (page - 1) * per_page
        paged_rows = all_rows[start : start + per_page]

        accessible = list_accessible_reports(current_user)
        restricted = list_restricted_reports(current_user)
        grouped_reports = {}
        for item in accessible:
            grouped_reports.setdefault(item["group"], []).append(item)

        return render_template(
            "reports.html",
            report_data=report_data,
            paged_rows=paged_rows,
            page=page,
            per_page=per_page,
            total_rows=total_rows,
            total_pages=total_pages,
            grouped_reports=grouped_reports,
            accessible_reports=accessible,
            restricted_reports=restricted,
            total_report_count=len(REPORT_DEFINITIONS),
            filter_options=get_report_filter_options(current_user),
            active_filters=filters,
        )

    @application.route("/reports/<report_type>/export/<fmt>")
    @login_required
    @permission_required(PERM_REPORTS_READ)
    def export_report(report_type, fmt):
        fmt_clean = (fmt or "").strip().lower()
        if fmt_clean not in {"pdf", "xlsx", "csv"}:
            abort(404)

        filters = _parse_report_filters()
        report_data = _authorize_and_build_report(report_type, filters)

        record_security_audit(
            "REPORT_EXPORT",
            "Report",
            report_type,
            f"Exported '{report_type}' as {fmt_clean.upper()} ({len(report_data['rows'])} row(s)).",
        )
        db.session.commit()

        safe_slug = report_data["definition"]["slug"]
        if fmt_clean == "pdf":
            return send_file(
                build_tabular_report_pdf(report_data),
                as_attachment=True,
                download_name=f"medtrack_{safe_slug}.pdf",
                mimetype="application/pdf",
            )
        if fmt_clean == "xlsx":
            return send_file(
                export_report_xlsx(report_data),
                as_attachment=True,
                download_name=f"medtrack_{safe_slug}.xlsx",
                mimetype="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            )
        return send_file(
            export_report_csv(report_data),
            as_attachment=True,
            download_name=f"medtrack_{safe_slug}.csv",
            mimetype="text/csv; charset=utf-8",
        )

    @application.route("/messages")
    @login_required
    @permission_required(PERM_MESSAGES_READ)
    def messages():
        page = request.args.get("page", 1, type=int)
        per_page = application.config.get("ITEMS_PER_PAGE", 15)
        pagination = db.paginate(
            db.select(ContactMessage).order_by(ContactMessage.id.desc()),
            page=max(page, 1),
            per_page=per_page,
            error_out=False,
        )
        return render_template(
            "messages.html",
            messages=pagination.items,
            pagination=pagination,
        )

    # --------------------------------------------------
    # EQUIPMENT CRUD, MAINTENANCE & CALIBRATION
    # --------------------------------------------------

    def _active_department_names_for_user():
        hid = current_user.hospital_id
        if hid is None:
            hosp = db.session.execute(
                db.select(Hospital).filter_by(code=DEFAULT_HOSPITAL_CODE)
            ).scalar_one_or_none()
            hid = hosp.id if hosp else None
        names = list(DEPARTMENTS)
        if hid is not None:
            db_depts = db.session.execute(
                db.select(Department).filter_by(hospital_id=hid).order_by(Department.name)
            ).scalars().all()
            inactive_names = {d.name for d in db_depts if not d.is_active}
            names = [n for n in names if n not in inactive_names]
            for d in db_depts:
                if d.is_active and d.name not in names:
                    names.append(d.name)
        return names

    def _asset_form_context(hospital_id=None):
        hid = hospital_id or current_user.hospital_id
        if hid is None:
            hosp = db.session.execute(
                db.select(Hospital).filter_by(code=DEFAULT_HOSPITAL_CODE)
            ).scalar_one_or_none()
            hid = hosp.id if hosp else None
        categories = db.session.execute(
            db.select(EquipmentCategory).order_by(EquipmentCategory.name)
        ).scalars().all()
        loc_query = db.select(Location).filter_by(is_active=True)
        if hid is not None:
            loc_query = loc_query.filter_by(hospital_id=hid)
        locations = db.session.execute(loc_query.order_by(Location.name)).scalars().all()
        vendors = db.session.execute(db.select(Vendor).order_by(Vendor.name)).scalars().all()
        return {
            "available_departments": _active_department_names_for_user(),
            "categories": categories,
            "locations": locations,
            "vendors": vendors,
        }

    @application.route("/equipment", methods=["GET", "POST"])
    @login_required
    @permission_required(PERM_EQUIPMENT_WRITE)
    def equipment():
        target_hospital_id = (
            current_user.hospital_id
            if get_role_name(current_user) != ROLE_SUPER_ADMIN and current_user.hospital_id
            else None
        )
        ctx = _asset_form_context(hospital_id=target_hospital_id)
        allowed_depts = ctx["available_departments"]

        if request.method == "POST":
            data, error = _validate_equipment_fields(
                request.form,
                require_id=True,
                allowed_departments=allowed_depts,
            )
            if error:
                flash(error, "danger")
                return render_template("equipment.html", form_data=request.form, **ctx), 400

            saved_image_path = None
            try:
                hospital, dept = _resolve_department(data["department"], hospital_id=target_hospital_id)
                if not dept.is_active:
                    flash(f"Department '{dept.name}' is inactive and cannot accept equipment.", "danger")
                    return render_template("equipment.html", form_data=request.form, **ctx), 400
                if not has_department_permission(current_user, dept.id, "edit_equipment"):
                    abort(403)

                existing_code = db.session.execute(
                    db.select(Equipment.id).filter_by(equipment_code=data["equipment_code"])
                ).scalar_one_or_none()
                if existing_code is not None:
                    flash(f"Equipment ID '{data['equipment_code']}' already exists.", "danger")
                    return render_template("equipment.html", form_data=request.form, **ctx), 409

                if data["serial_number"]:
                    existing_sn = db.session.execute(
                        db.select(Equipment.id).filter_by(serial_number=data["serial_number"])
                    ).scalar_one_or_none()
                    if existing_sn is not None:
                        flash(
                            f"Serial number '{data['serial_number']}' is already assigned to another asset.",
                            "danger",
                        )
                        return render_template("equipment.html", form_data=request.form, **ctx), 409

                category, location, vendor, rel_error = _resolve_equipment_relations(
                    hospital,
                    category_id=data["category_id"],
                    location_id=data["location_id"],
                    vendor_id=data["vendor_id"],
                    supplier_name=data["supplier"],
                )
                if rel_error:
                    flash(rel_error, "danger")
                    return render_template("equipment.html", form_data=request.form, **ctx), 400

                public_upload_root = application.config.get("PUBLIC_UPLOAD_ROOT") or application.static_folder
                image_file = request.files.get("equipment_image")
                if image_file and image_file.filename:
                    saved_image_path, img_error = save_equipment_image(image_file, public_upload_root)
                    if img_error:
                        flash(img_error, "danger")
                        return render_template("equipment.html", form_data=request.form, **ctx), 400

                item = Equipment(
                    equipment_code=data["equipment_code"],
                    name=data["name"],
                    hospital_id=hospital.id,
                    department_id=dept.id,
                    location_id=location.id if location else None,
                    category_id=category.id if category else None,
                    vendor_id=vendor.id if vendor else None,
                    manufacturer=data["manufacturer"],
                    model_number=data["model_number"],
                    serial_number=data["serial_number"],
                    purchase_date=data["purchase_date"],
                    purchase_cost=data["purchase_cost"],
                    warranty_start_date=data["warranty_start_date"],
                    warranty_expiry_date=data["warranty_expiry_date"],
                    installation_date=data["installation_date"],
                    condition=data["condition"],
                    status=data["status"],
                    maintenance_frequency=data["maintenance_frequency"],
                    maintenance_frequency_days=data["maintenance_frequency_days"],
                    last_maintenance_date=data["last_maintenance_date"],
                    maintenance_date=data["maintenance_date"],
                    maintenance_notes=data["maintenance_notes"] or None,
                    calibration_frequency=data["calibration_frequency"],
                    calibration_frequency_days=data["calibration_frequency_days"],
                    next_calibration_date=data["next_calibration_date"],
                    is_safety_critical=data["is_safety_critical"],
                    description=data["description"],
                    image_path=saved_image_path,
                    qr_token=secrets.token_urlsafe(16),
                    retired_at=utcnow() if data["status"] == "Retired" else None,
                )
                db.session.add(item)
                db.session.flush()

                if location is not None:
                    db.session.add(
                        EquipmentAssignment(
                            equipment_id=item.id,
                            assignment_type="Allocation",
                            department_id=dept.id,
                            location_id=location.id,
                            performed_by_user_id=current_user.id,
                            notes="Initial location assignment upon registration.",
                        )
                    )

                db.session.add(
                    EquipmentHistory(
                        equipment_id=item.id,
                        actor_user_id=current_user.id,
                        event_type="CREATED",
                        summary=f"Asset '{item.name}' registered in {dept.name} (status: {item.status}).",
                        details=data["description"] or data["maintenance_notes"] or None,
                    )
                )
                record_security_audit(
                    "CREATE",
                    "Equipment",
                    item.equipment_code,
                    f"Created equipment '{item.name}' in department '{dept.name}'.",
                )
                db.session.commit()
            except IntegrityError:
                db.session.rollback()
                if saved_image_path:
                    remove_equipment_image(saved_image_path, public_upload_root)
                flash("Equipment ID or serial number already exists.", "danger")
                return render_template("equipment.html", form_data=request.form, **ctx), 409
            except SQLAlchemyError:
                db.session.rollback()
                if saved_image_path:
                    remove_equipment_image(saved_image_path, public_upload_root)
                flash("A database error occurred while adding the equipment.", "danger")
                return render_template("equipment.html", form_data=request.form, **ctx), 500

            flash(f"Equipment '{data['name']}' added successfully.", "success")
            return redirect(url_for("dashboard"))

        return render_template("equipment.html", form_data={}, **ctx)

    @application.route("/edit_equipment/<equipment_id>", methods=["GET", "POST"])
    @login_required
    @permission_required(PERM_EQUIPMENT_WRITE)
    def edit_equipment(equipment_id):
        item = _get_equipment_or_404(equipment_id)
        _require_equipment_access(item)
        if not has_department_permission(current_user, item.department_id, "edit_equipment"):
            abort(403)
        ctx = _asset_form_context(hospital_id=item.hospital_id)
        allowed_depts = ctx["available_departments"]

        if request.method == "POST":
            data, error = _validate_equipment_fields(
                request.form,
                require_id=False,
                allowed_departments=allowed_depts,
            )
            if error:
                flash(error, "danger")
                return render_template("edit_equipment.html", equipment=item, **ctx), 400

            new_image_path = None
            old_image_to_remove = None
            try:
                hospital, dept = _resolve_department(data["department"], hospital_id=item.hospital_id)
                if not dept.is_active:
                    flash(f"Department '{dept.name}' is inactive.", "danger")
                    return render_template("edit_equipment.html", equipment=item, **ctx), 400
                if not has_department_permission(current_user, dept.id, "edit_equipment"):
                    abort(403)

                if data["serial_number"]:
                    dup_sn = db.session.execute(
                        db.select(Equipment.id).filter(
                            Equipment.serial_number == data["serial_number"],
                            Equipment.id != item.id,
                        )
                    ).scalar_one_or_none()
                    if dup_sn is not None:
                        flash(
                            f"Serial number '{data['serial_number']}' is already assigned to another asset.",
                            "danger",
                        )
                        return render_template("edit_equipment.html", equipment=item, **ctx), 409

                category, location, vendor, rel_error = _resolve_equipment_relations(
                    hospital,
                    category_id=data["category_id"],
                    location_id=data["location_id"],
                    vendor_id=data["vendor_id"],
                    supplier_name=data["supplier"],
                )
                if rel_error:
                    flash(rel_error, "danger")
                    return render_template("edit_equipment.html", equipment=item, **ctx), 400

                public_upload_root = application.config.get("PUBLIC_UPLOAD_ROOT") or application.static_folder
                image_file = request.files.get("equipment_image")
                if image_file and image_file.filename:
                    new_image_path, img_error = save_equipment_image(image_file, public_upload_root)
                    if img_error:
                        flash(img_error, "danger")
                        return render_template("edit_equipment.html", equipment=item, **ctx), 400
                    old_image_to_remove = item.image_path
                    item.image_path = new_image_path
                elif request.form.get("remove_image") == "1" and item.image_path:
                    old_image_to_remove = item.image_path
                    item.image_path = None

                changes = []
                if item.name != data["name"]:
                    changes.append(f"name -> '{data['name']}'")
                if item.department_id != dept.id:
                    changes.append(f"department -> '{dept.name}'")
                if item.location_id != (location.id if location else None):
                    changes.append(f"location -> '{location.name if location else 'Unassigned'}'")
                if item.status != data["status"]:
                    changes.append(f"status '{item.status}' -> '{data['status']}'")
                if item.condition != data["condition"]:
                    changes.append(f"condition -> '{data['condition']}'")
                if item.serial_number != data["serial_number"]:
                    changes.append(f"serial -> '{data['serial_number'] or 'None'}'")

                if (
                    item.is_safety_critical
                    and item.safety_inspection_status == "Pending Inspection"
                    and data["status"] in {"Available", "In Use"}
                ):
                    flash(
                        "Safety-critical equipment requires authorized post-maintenance inspection approval before returning to operational status.",
                        "danger",
                    )
                    return render_template("edit_equipment.html", equipment=item, **ctx), 400

                item.name = data["name"]
                item.department_id = dept.id
                item.location_id = location.id if location else None
                item.category_id = category.id if category else None
                item.vendor_id = vendor.id if vendor else None
                item.manufacturer = data["manufacturer"]
                item.model_number = data["model_number"]
                item.serial_number = data["serial_number"]
                item.purchase_date = data["purchase_date"]
                item.purchase_cost = data["purchase_cost"]
                item.warranty_start_date = data["warranty_start_date"]
                item.warranty_expiry_date = data["warranty_expiry_date"]
                item.installation_date = data["installation_date"]
                item.condition = data["condition"]
                item.status = data["status"]
                if data["status"] == "Retired" and item.retired_at is None:
                    item.retired_at = utcnow()
                elif data["status"] != "Retired":
                    item.retired_at = None
                    item.retirement_reason = None
                item.maintenance_frequency = data["maintenance_frequency"]
                item.maintenance_frequency_days = data["maintenance_frequency_days"]
                item.last_maintenance_date = data["last_maintenance_date"]
                item.maintenance_date = data["maintenance_date"]
                item.maintenance_notes = data["maintenance_notes"] or None
                item.calibration_frequency = data["calibration_frequency"]
                item.calibration_frequency_days = data["calibration_frequency_days"]
                item.next_calibration_date = data["next_calibration_date"]
                item.is_safety_critical = data["is_safety_critical"]
                item.description = data["description"]
                if not item.qr_token:
                    item.qr_token = secrets.token_urlsafe(16)

                change_summary = (
                    "Updated fields: " + ", ".join(changes)
                    if changes
                    else f"Updated asset details for '{item.name}'."
                )
                db.session.add(
                    EquipmentHistory(
                        equipment_id=item.id,
                        actor_user_id=current_user.id,
                        event_type="UPDATED",
                        summary=change_summary[:255],
                        details=data["maintenance_notes"] or None,
                    )
                )
                record_security_audit(
                    "UPDATE",
                    "Equipment",
                    item.equipment_code,
                    f"Updated equipment '{item.name}' (status={item.status}, dept={dept.name}).",
                )
                db.session.commit()
                if old_image_to_remove:
                    remove_equipment_image(old_image_to_remove, public_upload_root)
                    if public_upload_root != application.static_folder:
                        remove_equipment_image(old_image_to_remove, application.static_folder)
            except IntegrityError:
                db.session.rollback()
                if new_image_path:
                    remove_equipment_image(new_image_path, public_upload_root)
                flash("Serial number is already assigned to another asset.", "danger")
                return render_template("edit_equipment.html", equipment=item, **ctx), 409
            except SQLAlchemyError:
                db.session.rollback()
                if new_image_path:
                    remove_equipment_image(new_image_path, public_upload_root)
                flash("A database error occurred while updating the equipment.", "danger")
                return render_template("edit_equipment.html", equipment=item, **ctx), 500

            flash(f"Equipment '{data['name']}' updated successfully.", "success")
            return redirect(url_for("dashboard"))

        return render_template("edit_equipment.html", equipment=item, **ctx)

    @application.route("/equipment_details/<equipment_id>")
    @login_required
    @permission_required(PERM_EQUIPMENT_READ)
    def equipment_details(equipment_id):
        item = _get_equipment_or_404(equipment_id)
        _require_equipment_access(item)

        page = request.args.get("page", 1, type=int)
        per_page = application.config.get("ITEMS_PER_PAGE", 15)

        history_pagination = db.paginate(
            db.select(MaintenanceRecord)
            .filter_by(equipment_id=item.id)
            .order_by(MaintenanceRecord.maintenance_date.desc(), MaintenanceRecord.id.desc()),
            page=max(page, 1),
            per_page=per_page,
            error_out=False,
        )

        calibrations = db.session.execute(
            db.select(CalibrationRecord)
            .filter_by(equipment_id=item.id)
            .order_by(CalibrationRecord.calibration_date.desc(), CalibrationRecord.id.desc())
            .limit(10)
        ).scalars().all()

        assignments = db.session.execute(
            db.select(EquipmentAssignment)
            .options(
                joinedload(EquipmentAssignment.from_department),
                joinedload(EquipmentAssignment.from_location),
                joinedload(EquipmentAssignment.department),
                joinedload(EquipmentAssignment.location),
                joinedload(EquipmentAssignment.assigned_to_user),
            )
            .filter_by(equipment_id=item.id)
            .order_by(EquipmentAssignment.assigned_at.desc(), EquipmentAssignment.id.desc())
            .limit(20)
        ).scalars().all()

        history_entries = db.session.execute(
            db.select(EquipmentHistory)
            .options(joinedload(EquipmentHistory.actor_user))
            .filter_by(equipment_id=item.id)
            .order_by(EquipmentHistory.created_at.desc(), EquipmentHistory.id.desc())
            .limit(50)
        ).scalars().all()

        departments_list = []
        locations_list = []
        users_list = []
        if has_permission(current_user, PERM_EQUIPMENT_ASSIGN):
            departments_list = db.session.execute(
                db.select(Department)
                .filter_by(hospital_id=item.hospital_id, is_active=True)
                .order_by(Department.name)
            ).scalars().all()
            locations_list = db.session.execute(
                db.select(Location)
                .filter_by(hospital_id=item.hospital_id, is_active=True)
                .order_by(Location.name)
            ).scalars().all()
            users_list = db.session.execute(
                db.select(User)
                .filter_by(hospital_id=item.hospital_id, is_active=True)
                .order_by(User.username)
            ).scalars().all()

        today_date = datetime.now().date()
        latest_maint_record_date = db.session.execute(
            db.select(sa.func.max(MaintenanceRecord.maintenance_date)).filter_by(equipment_id=item.id)
        ).scalar_one_or_none()
        maint_date_discrepancy = (
            item.last_maintenance_date is not None
            and latest_maint_record_date != item.last_maintenance_date
        )

        maint_status_info = None
        if item.maintenance_date is not None and item.status != "Retired":
            m_delta = (item.maintenance_date - today_date).days
            if m_delta < 0:
                maint_status_info = {
                    "state": "overdue",
                    "days": abs(m_delta),
                    "due_date": item.maintenance_date,
                    "label": f"Maintenance overdue by {abs(m_delta)} day(s)",
                }
            elif m_delta == 0:
                maint_status_info = {
                    "state": "today",
                    "days": 0,
                    "due_date": item.maintenance_date,
                    "label": "Maintenance due today",
                }
            elif m_delta <= 7:
                maint_status_info = {
                    "state": "soon",
                    "days": m_delta,
                    "due_date": item.maintenance_date,
                    "label": f"Maintenance due in {m_delta} day(s)",
                }
            else:
                maint_status_info = {
                    "state": "scheduled",
                    "days": m_delta,
                    "due_date": item.maintenance_date,
                    "label": f"Next maintenance in {m_delta} day(s)",
                }

        cal_status_info = None
        if item.next_calibration_date is not None and item.status != "Retired":
            c_delta = (item.next_calibration_date - today_date).days
            if c_delta < 0:
                cal_status_info = {
                    "state": "overdue",
                    "days": abs(c_delta),
                    "due_date": item.next_calibration_date,
                    "label": f"Calibration overdue by {abs(c_delta)} day(s)",
                }
            elif c_delta == 0:
                cal_status_info = {
                    "state": "today",
                    "days": 0,
                    "due_date": item.next_calibration_date,
                    "label": "Calibration due today",
                }
            elif c_delta <= CALIBRATION_ALERT_WINDOW_DAYS:
                cal_status_info = {
                    "state": "soon",
                    "days": c_delta,
                    "due_date": item.next_calibration_date,
                    "label": f"Calibration due in {c_delta} day(s)",
                }
            else:
                cal_status_info = {
                    "state": "scheduled",
                    "days": c_delta,
                    "due_date": item.next_calibration_date,
                    "label": f"Calibration compliant ({c_delta} day(s) remaining)",
                }

        warranty_status_info = None
        if item.warranty_expiry_date is not None:
            w_delta = (item.warranty_expiry_date - today_date).days
            if w_delta < 0:
                warranty_status_info = {
                    "state": "expired",
                    "days": abs(w_delta),
                    "label": f"Expired {abs(w_delta)} day(s) ago",
                }
            elif w_delta <= WARRANTY_ALERT_WINDOW_DAYS:
                warranty_status_info = {
                    "state": "soon",
                    "days": w_delta,
                    "label": f"{w_delta} day(s) remaining",
                }
            else:
                warranty_status_info = {
                    "state": "active",
                    "days": w_delta,
                    "label": f"{w_delta} day(s) remaining",
                }

        return render_template(
            "equipment_details.html",
            equipment=item,
            maintenance_history=history_pagination.items,
            pagination=history_pagination,
            calibration_records=calibrations,
            assignments=assignments,
            history_entries=history_entries,
            departments=departments_list,
            locations=locations_list,
            users=users_list,
            latest_maint_record_date=latest_maint_record_date,
            maint_date_discrepancy=maint_date_discrepancy,
            maint_status_info=maint_status_info,
            cal_status_info=cal_status_info,
            warranty_status_info=warranty_status_info,
            cal_alert_window_days=CALIBRATION_ALERT_WINDOW_DAYS,
        )

    @application.route("/add_maintenance/<equipment_id>", methods=["POST"])
    @login_required
    @permission_required(PERM_MAINTENANCE_WRITE)
    def add_maintenance(equipment_id):
        item = _get_equipment_or_404(equipment_id)
        _require_equipment_access(item)

        if not has_department_permission(current_user, item.department_id, "manage_maintenance"):
            abort(403)
        raw_date = (request.form.get("maintenance_date") or "").strip()
        notes = (request.form.get("maintenance_notes") or "").strip()
        mtype = (request.form.get("maintenance_type") or "Preventive").strip()
        spare_parts = (request.form.get("spare_parts_used") or "").strip() or None
        raw_cost = (request.form.get("cost") or "").strip()

        if mtype not in WORK_ORDER_TYPES:
            mtype = "Preventive"

        if not raw_date:
            flash("Maintenance date is required.", "danger")
            return redirect(url_for("equipment_details", equipment_id=equipment_id))

        try:
            maintenance_date = _parse_date(raw_date)
            start_date = _parse_date(request.form.get("start_date"))
        except ValueError:
            flash("Maintenance date must be in YYYY-MM-DD format.", "danger")
            return redirect(url_for("equipment_details", equipment_id=equipment_id))

        try:
            cost_val = _parse_decimal(raw_cost)
        except (InvalidOperation, ValueError):
            flash("Service cost must be a valid non-negative amount.", "danger")
            return redirect(url_for("equipment_details", equipment_id=equipment_id))

        if not notes:
            flash("Maintenance notes are required.", "danger")
            return redirect(url_for("equipment_details", equipment_id=equipment_id))

        if len(notes) > MAX_MAINTENANCE_NOTES_LENGTH:
            flash(
                f"Maintenance notes must be {MAX_MAINTENANCE_NOTES_LENGTH} characters or fewer.",
                "danger",
            )
            return redirect(url_for("equipment_details", equipment_id=equipment_id))

        duplicate = db.session.execute(
            db.select(MaintenanceRecord.id).filter_by(
                equipment_id=item.id,
                maintenance_date=maintenance_date,
                maintenance_notes=notes,
            )
        ).scalar_one_or_none()
        if duplicate is not None:
            flash(
                "A maintenance record with the same date and notes already exists for this equipment.",
                "warning",
            )
            return redirect(url_for("equipment_details", equipment_id=equipment_id))

        try:
            next_due = calculate_next_due_date(
                maintenance_date,
                fallback_days=item.maintenance_frequency_days,
            )
            record = MaintenanceRecord(
                equipment_id=item.id,
                performed_by_user_id=current_user.id,
                maintenance_type=mtype,
                start_date=start_date or maintenance_date,
                completion_date=maintenance_date,
                maintenance_date=maintenance_date,
                next_due_date=next_due,
                maintenance_notes=notes,
                spare_parts_used=spare_parts,
                cost=cost_val,
            )
            db.session.add(record)
            if item.last_maintenance_date is None or maintenance_date >= item.last_maintenance_date:
                item.last_maintenance_date = maintenance_date
                if next_due is not None:
                    item.maintenance_date = next_due
            if item.is_safety_critical and item.status in {"Under Maintenance", "Out of Service"}:
                item.safety_inspection_status = "Pending Inspection"
            db.session.add(
                EquipmentHistory(
                    equipment_id=item.id,
                    actor_user_id=current_user.id,
                    event_type="MAINTENANCE_LOGGED",
                    summary=f"{mtype} maintenance logged on {maintenance_date.isoformat()}.",
                    details=notes,
                )
            )
            db.session.flush()
            record_security_audit(
                "CREATE",
                "MaintenanceRecord",
                record.id,
                f"Added maintenance record on {maintenance_date.isoformat()} for '{item.equipment_code}'.",
            )
            db.session.commit()
        except IntegrityError:
            db.session.rollback()
            flash(
                "A maintenance record with the same date and notes already exists for this equipment.",
                "warning",
            )
            return redirect(url_for("equipment_details", equipment_id=equipment_id))
        except SQLAlchemyError:
            db.session.rollback()
            flash("A database error occurred while saving the maintenance record.", "danger")
            return redirect(url_for("equipment_details", equipment_id=equipment_id))

        flash("Maintenance record added.", "success")
        return redirect(url_for("equipment_details", equipment_id=equipment_id))

    @application.route("/equipment_details/<equipment_id>/add_calibration", methods=["POST"])
    @login_required
    @permission_required(PERM_CALIBRATION_MANAGE)
    def add_calibration(equipment_id):
        item = _get_equipment_or_404(equipment_id)
        _require_equipment_access(item)

        raw_cal_date = (request.form.get("calibration_date") or "").strip()
        raw_next_due = (request.form.get("next_due_date") or "").strip()
        cert_no = (request.form.get("certificate_number") or "").strip() or None
        result = (request.form.get("result") or "Pass").strip()
        technician_name = (request.form.get("technician_name") or "").strip() or (
            current_user.full_name or current_user.username
        )
        notes = (request.form.get("notes") or "").strip() or None

        try:
            cal_date = _parse_date(raw_cal_date)
            next_due = _parse_date(raw_next_due) if raw_next_due else None
        except ValueError:
            flash("Calibration dates must be in YYYY-MM-DD format.", "danger")
            return redirect(url_for("equipment_details", equipment_id=equipment_id))

        if cal_date is None or result not in CALIBRATION_RESULTS:
            flash("Valid calibration date and result are required.", "danger")
            return redirect(url_for("equipment_details", equipment_id=equipment_id))

        if next_due is None and item.calibration_frequency_days:
            next_due = calculate_next_due_date(cal_date, interval_days=item.calibration_frequency_days)

        try:
            cal = CalibrationRecord(
                equipment_id=item.id,
                performed_by_user_id=current_user.id,
                status="Completed",
                calibration_date=cal_date,
                next_due_date=next_due,
                interval_days=item.calibration_frequency_days,
                certificate_number=cert_no,
                technician_name=technician_name,
                result=result,
                notes=notes,
            )
            db.session.add(cal)
            if next_due is not None:
                item.next_calibration_date = next_due
            if result == "Fail":
                item.status = "Out of Service"
                if item.is_safety_critical:
                    item.safety_inspection_status = "Pending Inspection"
            db.session.add(
                EquipmentHistory(
                    equipment_id=item.id,
                    actor_user_id=current_user.id,
                    event_type="CALIBRATION_LOGGED",
                    summary=f"Calibration recorded ({result}) on {cal_date.isoformat()}.",
                    details=notes,
                )
            )
            db.session.flush()
            record_security_audit(
                "CREATE",
                "CalibrationRecord",
                cal.id,
                f"Recorded calibration ({result}) for '{item.equipment_code}'.",
            )
            db.session.commit()
        except IntegrityError:
            db.session.rollback()
            flash("Certificate number already exists.", "danger")
            return redirect(url_for("equipment_details", equipment_id=equipment_id))
        except SQLAlchemyError:
            db.session.rollback()
            flash("Database error while saving calibration record.", "danger")
            return redirect(url_for("equipment_details", equipment_id=equipment_id))

        flash("Calibration record added.", "success")
        return redirect(url_for("equipment_details", equipment_id=equipment_id))

    @application.route("/retire_equipment/<equipment_id>", methods=["POST"])
    @login_required
    @permission_required(PERM_EQUIPMENT_DELETE)
    def retire_equipment(equipment_id):
        item = _get_equipment_or_404(equipment_id)
        _require_equipment_access(item)
        if not has_department_permission(current_user, item.department_id, "edit_equipment"):
            abort(403)

        if item.status == "Retired":
            flash(f"Equipment '{item.equipment_code}' is already retired.", "info")
            return redirect(url_for("equipment_details", equipment_id=item.equipment_code))

        reason = (request.form.get("retirement_reason") or "").strip() or "Decommissioned / Retired"
        now = utcnow()
        try:
            open_assignments = db.session.execute(
                db.select(EquipmentAssignment).filter(
                    EquipmentAssignment.equipment_id == item.id,
                    EquipmentAssignment.returned_at.is_(None),
                )
            ).scalars().all()
            for asn in open_assignments:
                asn.returned_at = now

            item.status = "Retired"
            item.condition = "Decommissioned"
            item.retired_at = now
            item.retirement_reason = reason
            db.session.add(
                EquipmentHistory(
                    equipment_id=item.id,
                    actor_user_id=current_user.id,
                    event_type="RETIRED",
                    summary=f"Equipment '{item.equipment_code}' safely retired.",
                    details=reason,
                )
            )
            record_security_audit(
                "RETIRE",
                "Equipment",
                item.equipment_code,
                f"Retired equipment '{item.name}' (reason: {reason}).",
            )
            db.session.commit()
        except SQLAlchemyError:
            db.session.rollback()
            flash("A database error occurred while retiring the equipment.", "danger")
            return redirect(url_for("equipment_details", equipment_id=item.equipment_code)), 500

        flash(f"Equipment '{item.name}' has been safely retired.", "info")
        return redirect(url_for("equipment_details", equipment_id=item.equipment_code))

    @application.route("/delete_equipment/<equipment_id>", methods=["POST"])
    @login_required
    @permission_required(PERM_EQUIPMENT_DELETE)
    def delete_equipment(equipment_id):
        item = _get_equipment_or_404(equipment_id)
        _require_equipment_access(item)
        item_name = item.name
        item_code = item.equipment_code
        old_image = item.image_path

        history_count = db.session.execute(
            db.select(db.func.count(MaintenanceRecord.id)).filter_by(equipment_id=item.id)
        ).scalar_one()

        try:
            db.session.delete(item)
            record_security_audit(
                "DELETE",
                "Equipment",
                item_code,
                f"Deleted equipment '{item_name}' and {history_count} maintenance record(s).",
            )
            db.session.commit()
            if old_image:
                public_upload_root = application.config.get("PUBLIC_UPLOAD_ROOT") or application.static_folder
                remove_equipment_image(old_image, public_upload_root)
                if public_upload_root != application.static_folder:
                    remove_equipment_image(old_image, application.static_folder)
        except SQLAlchemyError:
            db.session.rollback()
            flash("A database error occurred while deleting the equipment.", "danger")
            return redirect(url_for("dashboard"))

        if history_count > 0 and MAINTENANCE_RETENTION_POLICY == "cascade":
            flash(
                f"Equipment '{item_name}' and {history_count} associated maintenance history record(s) deleted.",
                "info",
            )
        else:
            flash(f"Equipment '{item_name}' deleted.", "info")
        return redirect(url_for("dashboard"))

    # --------------------------------------------------
    # QR CODES, IMPORT & EXPORT
    # --------------------------------------------------

    @application.route("/equipment/<equipment_id>/qr.png")
    @login_required
    @permission_required(PERM_EQUIPMENT_READ)
    def equipment_qr_png(equipment_id):
        item = _get_equipment_or_404(equipment_id)
        _require_equipment_access(item)
        if not item.qr_token:
            item.qr_token = secrets.token_urlsafe(16)
            db.session.commit()
        scan_url = url_for("scan_qr_token", qr_token=item.qr_token, _external=True)
        png_bytes = build_qr_png_bytes(scan_url)
        download = request.args.get("download") == "1"
        return send_file(
            png_bytes,
            mimetype="image/png",
            as_attachment=download,
            download_name=f"{item.equipment_code}_qr.png",
        )

    @application.route("/scan/<qr_token>")
    @login_required
    @permission_required(PERM_EQUIPMENT_READ)
    def scan_qr_token(qr_token):
        item = db.session.execute(
            db.select(Equipment).filter_by(qr_token=qr_token)
        ).scalar_one_or_none()
        if item is None:
            flash("Invalid or unknown equipment QR code.", "warning")
            abort(404)
        _require_equipment_access(item)

        try:
            db.session.add(
                EquipmentHistory(
                    equipment_id=item.id,
                    actor_user_id=current_user.id,
                    event_type="QR_SCANNED",
                    summary=f"QR code scanned by '{current_user.username}'.",
                )
            )
            record_security_audit(
                "QR_SCAN",
                "Equipment",
                item.equipment_code,
                f"User '{current_user.username}' scanned QR code for '{item.equipment_code}'.",
            )
            db.session.commit()
        except SQLAlchemyError:
            db.session.rollback()

        return redirect(url_for("equipment_details", equipment_id=item.equipment_code))

    @application.route("/scan", methods=["GET", "POST"])
    @login_required
    @permission_required(PERM_EQUIPMENT_READ)
    def scan_qr():
        if request.method == "POST":
            raw_val = (request.form.get("qr_input") or "").strip()
            if not raw_val:
                flash("Please scan or enter a QR token or Equipment ID.", "danger")
                return render_template("scan_qr.html"), 400

            token_candidate = raw_val
            if "/scan/" in raw_val:
                token_candidate = raw_val.rsplit("/scan/", 1)[-1].split("?")[0].strip("/")

            item = db.session.execute(
                db.select(Equipment).filter(
                    or_(
                        Equipment.qr_token == token_candidate,
                        Equipment.equipment_code == raw_val,
                    )
                )
            ).scalar_one_or_none()
            if item is None:
                flash("No matching equipment found for that QR code or ID.", "warning")
                return render_template("scan_qr.html"), 404

            _require_equipment_access(item)
            return redirect(url_for("scan_qr_token", qr_token=item.qr_token))

        return render_template("scan_qr.html")

    @application.route("/equipment/import/template.csv")
    @login_required
    @permission_required(PERM_EQUIPMENT_WRITE)
    def download_import_template():
        return send_file(
            build_import_template_csv(),
            mimetype="text/csv",
            as_attachment=True,
            download_name="medtrack_equipment_import_template.csv",
        )

    @application.route("/equipment/import", methods=["GET", "POST"])
    @login_required
    @permission_required(PERM_EQUIPMENT_WRITE)
    def import_equipment():
        if request.method == "POST":
            parsed_rows, parse_errors = parse_equipment_import_file(request.files.get("import_file"))
            if parse_errors:
                return render_template("equipment_import.html", import_errors=parse_errors), 400

            target_hospital_id = (
                current_user.hospital_id
                if get_role_name(current_user) != ROLE_SUPER_ADMIN and current_user.hospital_id
                else None
            )
            allowed_depts = set(_active_department_names_for_user())
            row_errors = []
            created_count = 0

            try:
                for row in parsed_rows:
                    row_num = row["row_number"]
                    if row["department"] not in allowed_depts:
                        row_errors.append(
                            f"Row {row_num}: Department '{row['department']}' is inactive or unavailable."
                        )
                        continue

                    hospital, dept = _resolve_department(row["department"], hospital_id=target_hospital_id)
                    if not dept.is_active:
                        row_errors.append(f"Row {row_num}: Department '{dept.name}' is inactive.")
                        continue
                    if not has_department_permission(current_user, dept.id, "edit_equipment"):
                        db.session.rollback()
                        abort(403)

                    if db.session.execute(
                        db.select(Equipment.id).filter_by(equipment_code=row["equipment_code"])
                    ).scalar_one_or_none():
                        row_errors.append(
                            f"Row {row_num}: Equipment ID '{row['equipment_code']}' already exists."
                        )
                        continue

                    if row["serial_number"] and db.session.execute(
                        db.select(Equipment.id).filter_by(serial_number=row["serial_number"])
                    ).scalar_one_or_none():
                        row_errors.append(
                            f"Row {row_num}: Serial Number '{row['serial_number']}' already exists."
                        )
                        continue

                    category, location, vendor, rel_err = _resolve_equipment_relations(
                        hospital,
                        category_name=row["category"],
                        location_name=row["location"],
                        supplier_name=row["supplier"],
                    )
                    if rel_err:
                        row_errors.append(f"Row {row_num}: {rel_err}")
                        continue

                    if row_errors:
                        continue

                    item = Equipment(
                        equipment_code=row["equipment_code"],
                        name=row["name"],
                        hospital_id=hospital.id,
                        department_id=dept.id,
                        location_id=location.id if location else None,
                        category_id=category.id if category else None,
                        vendor_id=vendor.id if vendor else None,
                        manufacturer=row["manufacturer"],
                        model_number=row["model_number"],
                        serial_number=row["serial_number"],
                        purchase_date=row["purchase_date"],
                        purchase_cost=row["purchase_cost"],
                        warranty_start_date=row["warranty_start_date"],
                        warranty_expiry_date=row["warranty_expiry_date"],
                        installation_date=row["installation_date"],
                        condition=row["condition"],
                        status=row["status"],
                        maintenance_frequency=row["maintenance_frequency"],
                        maintenance_frequency_days=row["maintenance_frequency_days"],
                        last_maintenance_date=row["last_maintenance_date"],
                        maintenance_date=row["maintenance_date"],
                        description=row["description"],
                        qr_token=secrets.token_urlsafe(16),
                        retired_at=utcnow() if row["status"] == "Retired" else None,
                    )
                    db.session.add(item)
                    db.session.flush()
                    if location is not None:
                        db.session.add(
                            EquipmentAssignment(
                                equipment_id=item.id,
                                assignment_type="Allocation",
                                department_id=dept.id,
                                location_id=location.id,
                                performed_by_user_id=current_user.id,
                                notes="Initial assignment via bulk import.",
                            )
                        )
                    db.session.add(
                        EquipmentHistory(
                            equipment_id=item.id,
                            actor_user_id=current_user.id,
                            event_type="IMPORTED",
                            summary=f"Asset imported into {dept.name} (status: {item.status}).",
                        )
                    )
                    created_count += 1

                if row_errors:
                    db.session.rollback()
                    return render_template("equipment_import.html", import_errors=row_errors), 400

                record_security_audit(
                    "IMPORT",
                    "Equipment",
                    f"batch:{created_count}",
                    f"Imported {created_count} equipment asset(s).",
                )
                db.session.commit()
            except IntegrityError:
                db.session.rollback()
                return render_template(
                    "equipment_import.html",
                    import_errors=["Database uniqueness error (duplicate Equipment ID or Serial Number)."],
                ), 409
            except SQLAlchemyError:
                db.session.rollback()
                return render_template(
                    "equipment_import.html",
                    import_errors=["Database error while importing equipment."],
                ), 500

            flash(f"Successfully imported {created_count} equipment asset(s).", "success")
            return redirect(url_for("dashboard"))

        return render_template("equipment_import.html", import_errors=[])

    def _export_equipment_items():
        return db.session.execute(
            _load_scoped_filtered_equipment(
                current_user,
                search_query=(request.args.get("q") or "").strip(),
                selected_department=(request.args.get("department") or "").strip(),
                selected_category_id=request.args.get("category", type=int),
                selected_status=(request.args.get("status") or "").strip(),
            )
        ).scalars().all()

    @application.route("/equipment/export/csv")
    @login_required
    @permission_required(PERM_EQUIPMENT_READ)
    def export_equipment_csv_route():
        items = _export_equipment_items()
        record_security_audit("EXPORT", "Equipment", "csv", f"Exported {len(items)} equipment item(s) as CSV.")
        db.session.commit()
        return send_file(
            export_equipment_csv(items),
            mimetype="text/csv",
            as_attachment=True,
            download_name="medtrack_equipment_export.csv",
        )

    @application.route("/equipment/export/xlsx")
    @login_required
    @permission_required(PERM_EQUIPMENT_READ)
    def export_equipment_xlsx_route():
        items = _export_equipment_items()
        record_security_audit("EXPORT", "Equipment", "xlsx", f"Exported {len(items)} equipment item(s) as Excel.")
        db.session.commit()
        return send_file(
            export_equipment_xlsx(items),
            mimetype="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            as_attachment=True,
            download_name="medtrack_equipment_export.xlsx",
        )

    # --------------------------------------------------
    # WORK ORDERS (TECHNICIAN & MAINTENANCE MANAGEMENT)
    # --------------------------------------------------

    @application.route("/work_orders")
    @login_required
    @permission_required(PERM_WORKORDERS_READ)
    def work_orders():
        page = request.args.get("page", 1, type=int)
        per_page = application.config.get("ITEMS_PER_PAGE", 15)
        role_name = get_role_name(current_user)
        search_query = (request.args.get("q") or "").strip()
        selected_status = (request.args.get("status") or "").strip()
        selected_type = (request.args.get("maintenance_type") or "").strip()
        selected_priority = (request.args.get("priority") or "").strip()

        base_query = (
            db.select(MaintenanceWorkOrder)
            .join(Equipment)
            .options(
                joinedload(MaintenanceWorkOrder.equipment).joinedload(Equipment.department),
                joinedload(MaintenanceWorkOrder.assigned_to_user),
            )
        )
        if role_name == ROLE_TECHNICIAN:
            base_query = base_query.filter(MaintenanceWorkOrder.assigned_to_user_id == current_user.id)
        elif role_name == ROLE_DEPARTMENT_HEAD:
            if current_user.department_id:
                base_query = base_query.filter(Equipment.department_id == current_user.department_id)
            else:
                base_query = base_query.filter(False)
        elif role_name != ROLE_SUPER_ADMIN and current_user.hospital_id is not None:
            base_query = base_query.filter(Equipment.hospital_id == current_user.hospital_id)

        all_scoped_wos = db.session.execute(base_query).scalars().all()
        wo_alerts = get_work_order_alerts(all_scoped_wos, within_days=7)

        query = base_query
        if search_query:
            pattern = f"%{search_query}%"
            query = query.filter(
                or_(
                    MaintenanceWorkOrder.work_order_number.ilike(pattern),
                    MaintenanceWorkOrder.title.ilike(pattern),
                    Equipment.equipment_code.ilike(pattern),
                    Equipment.name.ilike(pattern),
                )
            )
        if selected_status:
            query = query.filter(MaintenanceWorkOrder.status == selected_status)
        if selected_type:
            query = query.filter(MaintenanceWorkOrder.maintenance_type == selected_type)
        if selected_priority:
            query = query.filter(MaintenanceWorkOrder.priority == selected_priority)

        query = query.order_by(MaintenanceWorkOrder.id.desc())
        pagination = db.paginate(query, page=max(page, 1), per_page=per_page, error_out=False)

        scoped_equipment = db.session.execute(
            scope_equipment_query(
                db.select(Equipment).order_by(Equipment.equipment_code),
                current_user,
            )
        ).scalars().all()

        technicians = []
        if has_permission(current_user, PERM_WORKORDERS_MANAGE):
            tech_query = (
                db.select(User)
                .join(Role)
                .filter(
                    Role.name.in_([ROLE_TECHNICIAN, ROLE_BIOMEDICAL_ENGINEER]),
                    User.is_active.is_(True),
                )
            )
            if role_name != ROLE_SUPER_ADMIN and current_user.hospital_id is not None:
                tech_query = tech_query.filter(User.hospital_id == current_user.hospital_id)
            technicians = db.session.execute(tech_query.order_by(User.username)).scalars().all()

        return render_template(
            "work_orders.html",
            work_orders=pagination.items,
            pagination=pagination,
            equipment_options=scoped_equipment,
            technicians=technicians,
            wo_alerts=wo_alerts,
            search_query=search_query,
            selected_status=selected_status,
            selected_type=selected_type,
            selected_priority=selected_priority,
        )

    @application.route("/work_orders/create", methods=["POST"])
    @login_required
    @permission_required(PERM_WORKORDERS_MANAGE)
    def create_work_order():
        eq_code = (request.form.get("equipment_code") or "").strip()
        title = (request.form.get("title") or "").strip()
        description = (request.form.get("description") or "").strip() or None
        priority = (request.form.get("priority") or "Medium").strip()
        maintenance_type = (request.form.get("maintenance_type") or "Corrective").strip()
        raw_due_date = (request.form.get("due_date") or "").strip()
        assigned_user_id = request.form.get("assigned_to_user_id", type=int) or None
        interval_days = request.form.get("interval_days", type=int) or None

        item = _get_equipment_or_404(eq_code)
        _require_equipment_access(item)

        if maintenance_type not in WORK_ORDER_TYPES:
            maintenance_type = "Corrective"
        if not title or priority not in WORK_ORDER_PRIORITIES:
            flash("Work order title and valid priority are required.", "danger")
            return redirect(url_for("work_orders"))

        try:
            due_date = _parse_date(raw_due_date) if raw_due_date else None
        except ValueError:
            flash("Due date must be in YYYY-MM-DD format.", "danger")
            return redirect(url_for("work_orders"))

        if assigned_user_id:
            tech = db.session.get(User, assigned_user_id)
            if tech is None or not tech.is_active or (
                get_role_name(current_user) != ROLE_SUPER_ADMIN
                and tech.hospital_id is not None
                and tech.hospital_id != item.hospital_id
            ):
                flash("Invalid technician selected for this hospital.", "danger")
                return redirect(url_for("work_orders")), 400

        wo_number = f"WO-{datetime.now().strftime('%Y%m%d')}-{secrets.token_hex(3).upper()}"
        try:
            wo = MaintenanceWorkOrder(
                work_order_number=wo_number,
                equipment_id=item.id,
                requested_by_user_id=current_user.id,
                assigned_to_user_id=assigned_user_id,
                maintenance_type=maintenance_type,
                title=title,
                description=description,
                priority=priority,
                status="Assigned" if assigned_user_id else "Open",
                interval_days=interval_days or item.maintenance_frequency_days,
                due_date=due_date,
            )
            db.session.add(wo)
            if maintenance_type == "Preventive" and due_date and (
                item.maintenance_date is None or due_date < item.maintenance_date
            ):
                item.maintenance_date = due_date
            db.session.add(
                EquipmentHistory(
                    equipment_id=item.id,
                    actor_user_id=current_user.id,
                    event_type="WORK_ORDER_CREATED",
                    summary=f"Created {maintenance_type.lower()} work order {wo_number}: {title}."[:255],
                    details=description,
                )
            )
            db.session.flush()
            notify_work_order_assigned(wo, equipment=item)
            record_security_audit(
                "CREATE",
                "MaintenanceWorkOrder",
                wo.work_order_number,
                f"Created {maintenance_type} work order '{wo.title}' for '{item.equipment_code}'.",
            )
            db.session.commit()
        except SQLAlchemyError:
            db.session.rollback()
            flash("Unable to create work order.", "danger")
            return redirect(url_for("work_orders"))

        flash(f"Work order '{wo_number}' created.", "success")
        return redirect(url_for("work_orders"))

    @application.route("/work_orders/<int:wo_id>/update_status", methods=["POST"])
    @login_required
    @permission_required(PERM_WORKORDERS_UPDATE)
    def update_work_order_status(wo_id):
        from maintenance import apply_work_order_completion

        wo = (
            db.session.execute(
                db.select(MaintenanceWorkOrder)
                .options(joinedload(MaintenanceWorkOrder.equipment), joinedload(MaintenanceWorkOrder.documents))
                .filter_by(id=wo_id)
            )
            .unique()
            .scalar_one_or_none()
        )
        if wo is None:
            abort(404)

        role_name = get_role_name(current_user)
        if role_name == ROLE_TECHNICIAN and wo.assigned_to_user_id != current_user.id:
            abort(403)
        if not can_access_equipment(current_user, wo.equipment):
            abort(403)

        new_status = (request.form.get("status") or "").strip()
        if new_status not in WORK_ORDER_STATUSES:
            flash("Invalid work order status.", "danger")
            return redirect(url_for("work_orders"))

        if new_status in {"Completed", "Cancelled"} and not has_permission(current_user, PERM_WORKORDERS_CLOSE):
            record_security_audit(
                "ACCESS_DENIED",
                "MaintenanceWorkOrder",
                wo.work_order_number,
                f"Unauthorized user '{current_user.username}' attempted to close work order.",
            )
            db.session.commit()
            abort(403)

        try:
            wo.status = new_status
            if new_status == "In Progress" and wo.start_date is None:
                wo.start_date = datetime.now().date()
            elif new_status == "Completed":
                apply_work_order_completion(
                    wo,
                    current_user,
                    mark_operational=request.form.get("mark_operational") == "1",
                )
            elif new_status == "Cancelled":
                wo.closed_by_user_id = current_user.id
            record_security_audit(
                "UPDATE",
                "MaintenanceWorkOrder",
                wo.work_order_number,
                f"Updated work order status to '{new_status}'.",
            )
            db.session.commit()
        except SQLAlchemyError:
            db.session.rollback()
            flash("Unable to update work order status.", "danger")
            return redirect(url_for("work_orders"))

        flash(f"Work order '{wo.work_order_number}' updated to {new_status}.", "success")
        return redirect(url_for("work_orders"))

    # --------------------------------------------------
    # ADMIN: USER MANAGEMENT & AUDIT LOGS (NO PUBLIC REGISTRATION)
    # --------------------------------------------------

    @application.route("/admin/users")
    @login_required
    @permission_required(PERM_USERS_MANAGE)
    def admin_users():
        page = request.args.get("page", 1, type=int)
        per_page = application.config.get("ITEMS_PER_PAGE", 15)
        role_name = get_role_name(current_user)

        query = (
            db.select(User)
            .join(Role)
            .options(joinedload(User.role), joinedload(User.department), joinedload(User.hospital))
        )
        if role_name == ROLE_HOSPITAL_ADMIN:
            query = query.filter(Role.name != ROLE_SUPER_ADMIN)
            if current_user.hospital_id is not None:
                query = query.filter(User.hospital_id == current_user.hospital_id)

        query = query.order_by(User.id.asc())
        pagination = db.paginate(query, page=max(page, 1), per_page=per_page, error_out=False)

        roles_query = db.select(Role).order_by(Role.id)
        if role_name == ROLE_HOSPITAL_ADMIN:
            roles_query = roles_query.filter(Role.name != ROLE_SUPER_ADMIN)
        available_roles = db.session.execute(roles_query).scalars().all()

        dept_query = db.select(Department).order_by(Department.name)
        if role_name == ROLE_HOSPITAL_ADMIN and current_user.hospital_id is not None:
            dept_query = dept_query.filter(Department.hospital_id == current_user.hospital_id)
        departments = db.session.execute(dept_query).scalars().all()

        return render_template(
            "admin_users.html",
            users=pagination.items,
            pagination=pagination,
            available_roles=available_roles,
            departments=departments,
        )

    @application.route("/admin/users/create", methods=["POST"])
    @login_required
    @permission_required(PERM_USERS_MANAGE)
    def admin_create_user():
        username = (request.form.get("username") or "").strip()
        email = (request.form.get("email") or "").strip().lower() or None
        full_name = (request.form.get("full_name") or "").strip() or None
        role_id = request.form.get("role_id", type=int)
        department_id = request.form.get("department_id", type=int) or None
        temp_password = request.form.get("temporary_password") or ""

        if not username or not role_id:
            flash("Username and role are required.", "danger")
            return redirect(url_for("admin_users"))

        strength_err = validate_password_strength(temp_password)
        if strength_err:
            flash(strength_err, "danger")
            return redirect(url_for("admin_users"))

        target_role = db.session.get(Role, role_id)
        if target_role is None:
            flash("Invalid role selected.", "danger")
            return redirect(url_for("admin_users"))

        if get_role_name(current_user) == ROLE_HOSPITAL_ADMIN and target_role.name == ROLE_SUPER_ADMIN:
            abort(403)

        if target_role.name == ROLE_DEPARTMENT_HEAD and department_id is None:
            flash("Department Head accounts must be assigned to a department.", "danger")
            return redirect(url_for("admin_users"))

        hospital_id = current_user.hospital_id
        if hospital_id is None:
            hospital = db.session.execute(
                db.select(Hospital).filter_by(code=DEFAULT_HOSPITAL_CODE)
            ).scalar_one_or_none()
            hospital_id = hospital.id if hospital else None

        try:
            new_user = User(
                username=username,
                email=email,
                full_name=full_name,
                role_id=target_role.id,
                hospital_id=hospital_id,
                department_id=department_id,
                is_active=True,
                must_change_password=True,
            )
            new_user.set_password(temp_password)
            db.session.add(new_user)
            db.session.flush()
            record_security_audit(
                "USER_CREATED_TEMP",
                "User",
                new_user.id,
                f"Created temporary account '{new_user.username}' with role '{target_role.name}'.",
            )
            db.session.commit()
        except IntegrityError:
            db.session.rollback()
            flash("Username or email already exists.", "danger")
            return redirect(url_for("admin_users"))
        except SQLAlchemyError:
            db.session.rollback()
            flash("Database error while creating user.", "danger")
            return redirect(url_for("admin_users"))

        flash(
            f"User '{username}' created with a temporary password (password change required on first login).",
            "success",
        )
        return redirect(url_for("admin_users"))

    @application.route("/admin/users/<int:user_id>/toggle_active", methods=["POST"])
    @login_required
    @permission_required(PERM_USERS_MANAGE)
    def admin_toggle_user_active(user_id):
        target = db.session.execute(
            db.select(User).options(joinedload(User.role)).filter_by(id=user_id)
        ).scalar_one_or_none()
        if target is None:
            abort(404)

        if target.id == current_user.id:
            flash("You cannot deactivate your own account.", "warning")
            return redirect(url_for("admin_users"))

        if get_role_name(current_user) == ROLE_HOSPITAL_ADMIN:
            if target.role.name == ROLE_SUPER_ADMIN or (
                current_user.hospital_id is not None and target.hospital_id != current_user.hospital_id
            ):
                abort(403)

        try:
            target.is_active = not target.is_active
            action = "USER_ACTIVATED" if target.is_active else "USER_DEACTIVATED"
            record_security_audit(
                action,
                "User",
                target.id,
                f"Set user '{target.username}' is_active={target.is_active}.",
            )
            db.session.commit()
        except SQLAlchemyError:
            db.session.rollback()
            flash("Unable to update user status.", "danger")
            return redirect(url_for("admin_users"))

        state_label = "activated" if target.is_active else "deactivated"
        flash(f"User '{target.username}' has been {state_label}.", "info")
        return redirect(url_for("admin_users"))

    @application.route("/admin/users/<int:user_id>/reset_mfa", methods=["POST"])
    @login_required
    @permission_required(PERM_USERS_MANAGE)
    @limiter.limit(lambda: application.config.get("MFA_RATE_LIMIT", "5 per minute"), methods=["POST"])
    def admin_reset_user_mfa(user_id):
        target = db.session.execute(
            db.select(User).options(joinedload(User.role)).filter_by(id=user_id)
        ).scalar_one_or_none()
        if target is None:
            abort(404)

        if get_role_name(current_user) == ROLE_HOSPITAL_ADMIN:
            if target.role.name == ROLE_SUPER_ADMIN or (
                current_user.hospital_id is not None and target.hospital_id != current_user.hospital_id
            ):
                abort(403)

        admin_pw = request.form.get("admin_password") or ""
        if not current_user.verify_password(admin_pw):
            flash("Administrator password confirmation failed. MFA reset aborted.", "danger")
            return redirect(url_for("admin_users"))

        try:
            reset_user_mfa_state(target, require_password_change=True)
            record_security_audit(
                "MFA_RESET_BY_ADMIN",
                "User",
                target.id,
                f"Admin '{current_user.username}' reset MFA and cleared recovery codes for '{target.username}'.",
            )
            db.session.commit()
        except SQLAlchemyError:
            db.session.rollback()
            flash("Unable to reset user MFA right now.", "danger")
            return redirect(url_for("admin_users"))

        flash(
            f"MFA reset for '{target.username}'. Password change and fresh MFA enrollment will be required on next login.",
            "info",
        )
        return redirect(url_for("admin_users"))

    @application.route("/admin/audit_logs")
    @login_required
    @permission_required(PERM_AUDIT_READ)
    def audit_logs():
        page = request.args.get("page", 1, type=int)
        per_page = application.config.get("ITEMS_PER_PAGE", 15)
        role_name = get_role_name(current_user)
        hide_sensitive_columns = role_name == ROLE_VIEWER

        search_query = (request.args.get("q") or "").strip()
        selected_actor = (request.args.get("actor") or "").strip()
        selected_action = (request.args.get("action") or "").strip()
        raw_date_from = (request.args.get("date_from") or "").strip()
        raw_date_to = (request.args.get("date_to") or "").strip()

        date_from = None
        date_to = None
        try:
            date_from = _parse_date(raw_date_from)
            date_to = _parse_date(raw_date_to)
            if date_from and date_to and date_to < date_from:
                flash("End date cannot precede start date; date filter ignored.", "warning")
                date_from = None
                date_to = None
                raw_date_from = ""
                raw_date_to = ""
        except ValueError:
            flash("Audit date filters must be in YYYY-MM-DD format.", "warning")
            raw_date_from = ""
            raw_date_to = ""

        base_query = db.select(AuditLog).options(joinedload(AuditLog.user))
        if role_name != ROLE_SUPER_ADMIN and current_user.hospital_id is not None:
            base_query = base_query.outerjoin(User, AuditLog.user_id == User.id).filter(
                or_(User.hospital_id == current_user.hospital_id, AuditLog.user_id.is_(None))
            )

        action_options = [
            act
            for act in db.session.execute(
                base_query.with_only_columns(AuditLog.action).distinct().order_by(AuditLog.action)
            ).scalars()
            if act
        ]

        actor_rows_q = db.select(User.id, User.username).filter(User.is_active.is_(True))
        if role_name != ROLE_SUPER_ADMIN and current_user.hospital_id is not None:
            actor_rows_q = actor_rows_q.filter(User.hospital_id == current_user.hospital_id)
        actor_options = db.session.execute(actor_rows_q.order_by(User.username)).all()

        query = base_query
        if selected_actor == "system":
            query = query.filter(AuditLog.user_id.is_(None))
        elif selected_actor.isdigit():
            query = query.filter(AuditLog.user_id == int(selected_actor))
        if selected_action:
            query = query.filter(AuditLog.action == selected_action)
        if date_from:
            query = query.filter(AuditLog.created_at >= datetime.combine(date_from, datetime.min.time()))
        if date_to:
            query = query.filter(AuditLog.created_at <= datetime.combine(date_to, datetime.max.time()))
        if search_query:
            pat = f"%{search_query}%"
            filters = [
                AuditLog.action.ilike(pat),
                AuditLog.entity_type.ilike(pat),
                AuditLog.entity_id.ilike(pat),
                AuditLog.details.ilike(pat),
            ]
            query = query.filter(or_(*filters))

        query = query.order_by(AuditLog.id.desc())
        pagination = db.paginate(query, page=max(page, 1), per_page=per_page, error_out=False)

        return render_template(
            "audit_logs.html",
            logs=pagination.items,
            pagination=pagination,
            total_count=pagination.total,
            hide_sensitive_columns=hide_sensitive_columns,
            sanitize_audit_text=sanitize_audit_text,
            search_query=search_query,
            selected_actor=selected_actor,
            selected_action=selected_action,
            date_from=raw_date_from,
            date_to=raw_date_to,
            actor_options=actor_options,
            action_options=action_options,
        )

    # --------------------------------------------------
    # ERROR HANDLERS
    # --------------------------------------------------

    @application.after_request
    def apply_security_headers(response):
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        response.headers.setdefault("Permissions-Policy", "camera=(self), microphone=(), geolocation=()")
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; "
            "script-src 'self' https://cdn.jsdelivr.net https://unpkg.com; "
            "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
            "img-src 'self' data:; "
            "font-src 'self' https://cdn.jsdelivr.net; "
            "object-src 'none'; "
            "frame-ancestors 'self'; base-uri 'self'; form-action 'self'",
        )
        if application.config.get("SESSION_COOKIE_SECURE") and (
            request.is_secure or request.headers.get("X-Forwarded-Proto") == "https"
        ):
            response.headers.setdefault(
                "Strict-Transport-Security",
                f"max-age={application.config.get('HSTS_SECONDS', 31536000)}; includeSubDomains",
            )
        cached_user = getattr(g, "_login_user", None)
        sensitive_auth_endpoints = {
            "login",
            "mfa_verify",
            "mfa_setup",
            "mfa_recovery_codes",
            "mfa_disable",
            "change_password",
            "forgot_password",
            "reset_password",
        }
        if (
            (cached_user and getattr(cached_user, "is_authenticated", False))
            or request.endpoint in sensitive_auth_endpoints
            or "pending_mfa_user_id" in session
        ) and request.endpoint not in {"static", "serve_public_upload"}:
            response.headers.setdefault("Cache-Control", "no-store, no-cache, must-revalidate, max-age=0")
            response.headers.setdefault("Pragma", "no-cache")
        return response

    def _is_authenticated_staff():
        return current_user.is_authenticated and hasattr(current_user, "role_id")

    def _can_access_public_upload(normalized_subpath):
        rel_path = f"uploads/{normalized_subpath}"
        user_is_staff = _is_authenticated_staff()
        is_super = user_is_staff and get_role_name(current_user) == ROLE_SUPER_ADMIN

        if normalized_subpath.startswith("equipment/"):
            eq = db.session.execute(
                db.select(Equipment)
                .options(joinedload(Equipment.hospital).joinedload(Hospital.public_profile))
                .filter(Equipment.image_path == rel_path)
            ).scalar_one_or_none()
            if eq is None:
                # Never allow unauthenticated/unauthorized probing of orphan or guessed filenames.
                return (True, None) if is_super else (False, 404)
            prof = eq.hospital.public_profile if eq.hospital else None
            is_publicly_visible = bool(
                prof
                and prof.is_published
                and eq.is_public_listed
                and eq.status not in EXCLUDED_PUBLIC_STATUSES
            )
            if is_publicly_visible:
                return True, None
            if not user_is_staff:
                return False, 404
            if can_access_equipment(current_user, eq) or (
                has_permission(current_user, PERM_PUBLIC_PORTAL_MANAGE)
                and (is_super or current_user.hospital_id == eq.hospital_id)
            ):
                return True, None
            return False, 403

        if normalized_subpath.startswith("doctors/"):
            doc = db.session.execute(
                db.select(DoctorProfile)
                .options(joinedload(DoctorProfile.hospital).joinedload(Hospital.public_profile))
                .filter(DoctorProfile.photo_path == rel_path)
            ).scalar_one_or_none()
            if doc is not None:
                prof = doc.hospital.public_profile if doc.hospital else None
                is_publicly_visible = bool(
                    prof and prof.is_published and doc.is_published and doc.is_active
                )
                if is_publicly_visible:
                    return True, None
                if not user_is_staff:
                    return False, 404
                if is_super or (
                    current_user.hospital_id == doc.hospital_id
                    and (
                        has_permission(current_user, PERM_PUBLIC_PORTAL_MANAGE)
                        or has_permission(current_user, PERM_EQUIPMENT_READ)
                    )
                ):
                    return True, None
                return False, 403

            hero_prof = db.session.execute(
                db.select(PublicHospitalProfile).filter(PublicHospitalProfile.hero_image_path == rel_path)
            ).scalar_one_or_none()
            if hero_prof is not None:
                if hero_prof.is_published:
                    return True, None
                if not user_is_staff:
                    return False, 404
                if is_super or (
                    current_user.hospital_id == hero_prof.hospital_id
                    and (
                        has_permission(current_user, PERM_PUBLIC_PORTAL_MANAGE)
                        or has_permission(current_user, PERM_EQUIPMENT_READ)
                    )
                ):
                    return True, None
                return False, 403

            return (True, None) if is_super else (False, 404)

        return False, 404

    @application.route("/static/uploads/<path:subpath>")
    @limiter.exempt
    def serve_public_upload(subpath):
        """Serve authorized public/staff equipment, doctor, and hospital photos without exposing private docs."""
        normalized = (subpath or "").replace("\\", "/").lstrip("/")
        if not (normalized.startswith("equipment/") or normalized.startswith("doctors/")):
            abort(404)
        allowed, deny_code = _can_access_public_upload(normalized)
        if not allowed:
            abort(deny_code or 404)
        public_root = application.config.get("PUBLIC_UPLOAD_ROOT")
        for base in (public_root, application.static_folder):
            if not base:
                continue
            uploads_base = os.path.abspath(os.path.join(base, "uploads"))
            target = safe_join(uploads_base, normalized)
            if target and os.path.isfile(target):
                return send_from_directory(uploads_base, normalized)
        abort(404)

    @application.route("/health")
    @limiter.exempt
    def health_liveness():
        """Lightweight process liveness probe."""
        return jsonify({"status": "ok", "service": "medtrack"}), 200

    @application.route("/health/ready")
    @limiter.exempt
    def health_readiness():
        """Database connectivity readiness probe for PostgreSQL/load balancers."""
        try:
            db.session.execute(sa.text("SELECT 1"))
            return jsonify({"status": "ready", "database": "connected"}), 200
        except SQLAlchemyError:
            application.logger.exception("Readiness database check failed.")
            return jsonify({"status": "degraded", "database": "unavailable"}), 503

    @application.errorhandler(404)
    def not_found(error):
        return render_template("error.html", code=404, message="The requested resource was not found."), 404

    @application.errorhandler(CSRFError)
    def handle_csrf_error(error):
        flash("Invalid or missing security token. Please refresh and try again.", "danger")
        return render_template("error.html", code=403, message="Invalid or missing security token. Please refresh and try again."), 403

    @application.errorhandler(403)
    def forbidden(error):
        return render_template("error.html", code=403, message="You do not have permission to access this resource."), 403

    @application.errorhandler(429)
    def ratelimit_handler(error):
        try:
            record_security_audit(
                "RATE_LIMIT_EXCEEDED",
                "Route",
                request.path,
                "Too many authentication/reset attempts.",
                user_id=None,
            )
            db.session.commit()
        except SQLAlchemyError:
            db.session.rollback()
        return render_template("error.html", code=429, message="Too many requests. Please wait a minute before trying again."), 429

    @application.errorhandler(413)
    def payload_too_large(error):
        return (
            render_template(
                "error.html",
                code=413,
                message="Uploaded file or request exceeds the maximum allowed size limit.",
            ),
            413,
        )

    @application.errorhandler(500)
    def server_error(error):
        db.session.rollback()
        application.logger.exception("Unhandled server error on %s", request.path)
        return render_template("error.html", code=500, message="An unexpected server error occurred. Please try again."), 500

    return application


if __name__ == "__main__":
    app = create_app()
    app.run(
        host=os.environ.get("HOST", "127.0.0.1"),
        port=int(os.environ.get("PORT", 5000)),
        debug=os.environ.get("FLASK_DEBUG", "").lower() == "true",
    )
