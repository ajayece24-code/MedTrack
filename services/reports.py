"""Professional multi-report query, authorization, filtering, and sanitization engine."""

from collections import Counter
from datetime import date, datetime
from decimal import Decimal
import re

from sqlalchemy import or_
from sqlalchemy.orm import joinedload

from constants import STATUSES
from extensions import db
from models import (
    AuditLog,
    CalibrationRecord,
    Department,
    Equipment,
    EquipmentCategory,
    Hospital,
    InventoryItem,
    MaintenanceRecord,
    MaintenanceWorkOrder,
    User,
    Vendor,
)
from security import (
    PERM_AUDIT_READ,
    PERM_EQUIPMENT_READ,
    PERM_INVENTORY_READ,
    PERM_MAINTENANCE_READ,
    PERM_REPORTS_READ,
    PERM_REPORTS_SENSITIVE,
    PERM_VENDORS_READ,
    ROLE_DEPARTMENT_HEAD,
    ROLE_SUPER_ADMIN,
    get_authorized_department_ids,
    get_role_name,
    has_permission,
    scope_equipment_query,
)

SENSITIVE_TEXT_PATTERN = re.compile(
    r"(?i)\b(password(?:_hash)?|passwd|secret|token(?:_hash)?|session(?:_id)?|csrf_token|cookie|api_key)\s*[:=]\s*\S+"
)
ARGON_HASH_PATTERN = re.compile(r"\$argon2[a-z]*\$[^\s,;]+", re.IGNORECASE)
PBKDF2_HASH_PATTERN = re.compile(r"pbkdf2:[^\s,;]+|scrypt:[^\s,;]+", re.IGNORECASE)

REPORT_DEFINITIONS = [
    {
        "slug": "equipment_inventory",
        "title": "Complete Equipment Inventory Report",
        "short_title": "Equipment Inventory",
        "group": "Asset Reports",
        "description": "Full registry of hospital medical equipment with model, serial, location, condition, and status.",
        "required_permissions": [PERM_REPORTS_READ, PERM_EQUIPMENT_READ],
        "is_sensitive": False,
    },
    {
        "slug": "department_equipment",
        "title": "Department-Wise Equipment Report",
        "short_title": "Department Equipment",
        "group": "Asset Reports",
        "description": "Equipment allocation and distribution broken down across clinical and operational departments.",
        "required_permissions": [PERM_REPORTS_READ, PERM_EQUIPMENT_READ],
        "is_sensitive": False,
    },
    {
        "slug": "equipment_status",
        "title": "Equipment Status Report",
        "short_title": "Equipment Status",
        "group": "Asset Reports",
        "description": "Operational readiness breakdown across Available, In Use, Maintenance, Out of Service, Missing, and Retired assets.",
        "required_permissions": [PERM_REPORTS_READ, PERM_EQUIPMENT_READ],
        "is_sensitive": False,
    },
    {
        "slug": "maintenance_history",
        "title": "Maintenance History Report",
        "short_title": "Maintenance History",
        "group": "Maintenance & Calibration",
        "description": "Complete log of performed preventive and corrective maintenance services, parts, and notes.",
        "required_permissions": [PERM_REPORTS_READ, PERM_MAINTENANCE_READ],
        "is_sensitive": False,
    },
    {
        "slug": "preventive_maintenance_schedule",
        "title": "Preventive Maintenance Schedule Report",
        "short_title": "PM Schedule",
        "group": "Maintenance & Calibration",
        "description": "Scheduled preventive maintenance tasks, intervals, due dates, and assigned biomedical staff.",
        "required_permissions": [PERM_REPORTS_READ, PERM_MAINTENANCE_READ],
        "is_sensitive": False,
    },
    {
        "slug": "corrective_maintenance_history",
        "title": "Corrective Maintenance History Report",
        "short_title": "Corrective Maintenance",
        "group": "Maintenance & Calibration",
        "description": "Reactive repair work orders and corrective service history with priorities, downtime dates, and parts used.",
        "required_permissions": [PERM_REPORTS_READ, PERM_MAINTENANCE_READ],
        "is_sensitive": False,
    },
    {
        "slug": "calibration_history",
        "title": "Calibration History Report",
        "short_title": "Calibration History",
        "group": "Maintenance & Calibration",
        "description": "Device calibration records, certificate numbers, pass/fail outcomes, technicians, and next due dates.",
        "required_permissions": [PERM_REPORTS_READ, PERM_MAINTENANCE_READ],
        "is_sensitive": False,
    },
    {
        "slug": "overdue_maintenance",
        "title": "Overdue Maintenance Report",
        "short_title": "Overdue Maintenance",
        "group": "Maintenance & Calibration",
        "description": "Equipment and open work orders past their scheduled maintenance due date requiring immediate action.",
        "required_permissions": [PERM_REPORTS_READ, PERM_MAINTENANCE_READ],
        "is_sensitive": False,
    },
    {
        "slug": "warranty_expiry",
        "title": "Warranty Expiry Report",
        "short_title": "Warranty Expiry",
        "group": "Asset Reports",
        "description": "Equipment warranty coverage timeline highlighting expired and upcoming warranty expirations.",
        "required_permissions": [PERM_REPORTS_READ, PERM_EQUIPMENT_READ],
        "is_sensitive": False,
    },
    {
        "slug": "inventory_stock",
        "title": "Inventory Stock Report",
        "short_title": "Inventory Stock",
        "group": "Procurement & Inventory",
        "description": "Consumables and spare parts stock balances, minimum/reorder thresholds, stock values, and expiry dates.",
        "required_permissions": [PERM_REPORTS_READ, PERM_INVENTORY_READ],
        "is_sensitive": False,
    },
    {
        "slug": "vendor_information",
        "title": "Vendor Information Report",
        "short_title": "Vendor Information",
        "group": "Procurement & Inventory",
        "description": "Supplier contacts, tax identifiers, products supplied, contract dates, and hospital asset linkages.",
        "required_permissions": [PERM_REPORTS_READ, PERM_VENDORS_READ, PERM_REPORTS_SENSITIVE],
        "is_sensitive": True,
    },
    {
        "slug": "equipment_purchase",
        "title": "Equipment Purchase Information Report",
        "short_title": "Equipment Purchases",
        "group": "Procurement & Inventory",
        "description": "Asset acquisition ledger with purchase dates, suppliers, warranty coverage, and capital purchase costs.",
        "required_permissions": [PERM_REPORTS_READ, PERM_EQUIPMENT_READ, PERM_REPORTS_SENSITIVE],
        "is_sensitive": True,
    },
    {
        "slug": "maintenance_expenditure",
        "title": "Maintenance Expenditure Report",
        "short_title": "Maintenance Expenditure",
        "group": "Procurement & Inventory",
        "description": "Financial breakdown of preventive and corrective service costs across equipment and departments.",
        "required_permissions": [PERM_REPORTS_READ, PERM_MAINTENANCE_READ, PERM_REPORTS_SENSITIVE],
        "is_sensitive": True,
    },
    {
        "slug": "user_activity_audit",
        "title": "User Activity Audit Report",
        "short_title": "User Activity Audit",
        "group": "Governance & Audit",
        "description": "Sanitized security and operational audit trail for authorized administrators and auditors.",
        "required_permissions": [PERM_REPORTS_READ, PERM_AUDIT_READ],
        "is_sensitive": True,
    },
]

REPORT_MAP = {item["slug"]: item for item in REPORT_DEFINITIONS}


def sanitize_audit_text(text):
    """Strip any credential, hash, token, or session strings from free-form text."""
    if not text:
        return "-"
    cleaned = SENSITIVE_TEXT_PATTERN.sub(lambda m: f"{m.group(1)}=[REDACTED]", str(text))
    cleaned = ARGON_HASH_PATTERN.sub("[REDACTED_HASH]", cleaned)
    cleaned = PBKDF2_HASH_PATTERN.sub("[REDACTED_HASH]", cleaned)
    return cleaned


def can_access_report(user, report_slug):
    """Return True if user holds every permission required for the requested report."""
    definition = REPORT_MAP.get(report_slug)
    if definition is None:
        return False
    return all(has_permission(user, perm) for perm in definition["required_permissions"])


def list_accessible_reports(user):
    """Return all report definitions the current user is authorized to open."""
    return [defn for defn in REPORT_DEFINITIONS if can_access_report(user, defn["slug"])]


def list_restricted_reports(user):
    """Return report definitions restricted from the current user (display-only lock list)."""
    return [defn for defn in REPORT_DEFINITIONS if not can_access_report(user, defn["slug"])]


def resolve_hospital_info(user):
    """Fetch Hospital metadata for official report headers."""
    hospital = None
    if getattr(user, "hospital_id", None):
        hospital = db.session.get(Hospital, user.hospital_id)
    if hospital is None:
        hospital = db.session.execute(db.select(Hospital).order_by(Hospital.id.asc())).scalars().first()

    if hospital is None:
        return {
            "name": "MedTrack Hospital Network",
            "code": "MEDTRACK",
            "address": "",
            "city": "",
            "state": "",
            "country": "",
            "phone": "",
            "email": "",
            "full_address": "Smart Hospital Asset Tracking System",
            "scope_label": "System-Wide",
        }

    addr_parts = [p for p in [hospital.address, hospital.city, hospital.state, hospital.country] if p]
    scope_label = (
        f"All Hospitals (Primary Profile: {hospital.name})"
        if get_role_name(user) == ROLE_SUPER_ADMIN and not getattr(user, "hospital_id", None)
        else f"{hospital.name} ({hospital.code})"
    )
    return {
        "name": hospital.name,
        "code": hospital.code,
        "address": hospital.address or "",
        "city": hospital.city or "",
        "state": hospital.state or "",
        "country": hospital.country or "",
        "phone": hospital.phone or "",
        "email": hospital.email or "",
        "full_address": ", ".join(addr_parts) if addr_parts else "Address not configured",
        "scope_label": scope_label,
    }


def _in_date_range(day_value, date_from, date_to):
    if not date_from and not date_to:
        return True
    if day_value is None:
        return False
    if isinstance(day_value, datetime):
        day_value = day_value.date()
    if date_from and day_value < date_from:
        return False
    if date_to and day_value > date_to:
        return False
    return True


def _format_money(val):
    if val is None:
        return "-"
    return f"${Decimal(val):.2f}"


def _equipment_in_filters(eq, department="", category="", status=""):
    if department and eq.department_name != department:
        return False
    if category and (eq.category_name or "") != category:
        return False
    if status and eq.status != status:
        return False
    return True


def _scoped_equipment_rows(user, department="", category="", status=""):
    query = scope_equipment_query(
        db.select(Equipment).options(
            joinedload(Equipment.department),
            joinedload(Equipment.category),
            joinedload(Equipment.location),
            joinedload(Equipment.vendor),
        ),
        user,
    ).order_by(Equipment.equipment_code.asc())
    items = db.session.execute(query).scalars().all()
    return [eq for eq in items if _equipment_in_filters(eq, department, category, status)]


def _scoped_inventory_items(user, department="", category=""):
    role_name = get_role_name(user)
    query = db.select(InventoryItem).options(
        joinedload(InventoryItem.department),
        joinedload(InventoryItem.vendor),
    )
    if role_name != ROLE_SUPER_ADMIN and user.hospital_id is not None:
        query = query.filter(InventoryItem.hospital_id == user.hospital_id)
    if role_name == ROLE_DEPARTMENT_HEAD:
        auth_ids = get_authorized_department_ids(user)
        if auth_ids is not None:
            query = (
                query.filter(
                    or_(InventoryItem.department_id.in_(auth_ids), InventoryItem.department_id.is_(None))
                )
                if auth_ids
                else query.filter(False)
            )
    items = db.session.execute(query.order_by(InventoryItem.name.asc())).scalars().all()
    filtered = []
    for it in items:
        dept_name = it.department.name if it.department else ""
        if department and dept_name != department:
            continue
        if category and (it.category or "") != category:
            continue
        filtered.append(it)
    return filtered


def _filter_summary_text(date_from, date_to, department, category, status):
    parts = []
    if date_from or date_to:
        parts.append(
            f"Date: {date_from.isoformat() if date_from else '...'} to {date_to.isoformat() if date_to else '...'}"
        )
    if department:
        parts.append(f"Department: {department}")
    if category:
        parts.append(f"Category: {category}")
    if status:
        parts.append(f"Status: {status}")
    return " | ".join(parts) if parts else "All records within authorized scope"


def _col(key, label, pdf_width, align="left", is_currency=False):
    return {
        "key": key,
        "label": label,
        "pdf_width": pdf_width,
        "align": align,
        "is_currency": is_currency,
    }


def _build_equipment_inventory(user, filters):
    items = _scoped_equipment_rows(
        user,
        filters["department"],
        filters["category"],
        filters["status"],
    )
    if filters["date_from"] or filters["date_to"]:
        items = [
            eq
            for eq in items
            if _in_date_range(
                eq.purchase_date or eq.installation_date or eq.maintenance_date or eq.created_at,
                filters["date_from"],
                filters["date_to"],
            )
        ]
    columns = [
        _col("equipment_code", "Equipment ID", 62),
        _col("name", "Equipment Name", 110),
        _col("category", "Category", 74),
        _col("manufacturer", "Manufacturer", 76),
        _col("model_number", "Model #", 62),
        _col("serial_number", "Serial #", 72),
        _col("department", "Department", 82),
        _col("location", "Location", 72),
        _col("condition", "Condition", 55),
        _col("status", "Status", 65),
        _col("next_maintenance", "Next Maint.", 52),
    ]
    rows = [
        {
            "equipment_code": eq.equipment_code,
            "name": eq.name,
            "category": eq.category_name or "-",
            "manufacturer": eq.manufacturer or "-",
            "model_number": eq.model_number or "-",
            "serial_number": eq.serial_number or "-",
            "department": eq.department_name or "-",
            "location": eq.location.name if eq.location else "-",
            "condition": eq.condition,
            "status": eq.status,
            "next_maintenance": eq.maintenance_date_str or "-",
        }
        for eq in items
    ]
    status_counts = Counter(eq.status for eq in items)
    kpis = [
        ("Total Equipment", len(items), "primary"),
        ("Available", status_counts.get("Available", 0), "success"),
        ("In Use", status_counts.get("In Use", 0), "info"),
        ("Under Maintenance", status_counts.get("Under Maintenance", 0), "warning"),
        ("Safety-Critical", sum(1 for eq in items if eq.is_safety_critical), "danger"),
    ]
    return {"columns": columns, "rows": rows, "kpis": kpis, "totals_row": None}


def _build_department_equipment(user, filters):
    items = _scoped_equipment_rows(
        user,
        filters["department"],
        filters["category"],
        filters["status"],
    )
    if filters["date_from"] or filters["date_to"]:
        items = [
            eq
            for eq in items
            if _in_date_range(
                eq.purchase_date or eq.installation_date or eq.maintenance_date or eq.created_at,
                filters["date_from"],
                filters["date_to"],
            )
        ]
    items.sort(key=lambda eq: (eq.department_name or "ZZZ", eq.equipment_code))
    columns = [
        _col("department", "Department", 105),
        _col("equipment_code", "Equipment ID", 70),
        _col("name", "Equipment Name", 130),
        _col("category", "Category", 90),
        _col("location", "Location", 90),
        _col("status", "Status", 75),
        _col("condition", "Condition", 65),
        _col("warranty_expiry", "Warranty Expiry", 78),
        _col("next_maintenance", "Next Maint.", 79),
    ]
    rows = [
        {
            "department": eq.department_name or "Unassigned",
            "equipment_code": eq.equipment_code,
            "name": eq.name,
            "category": eq.category_name or "-",
            "location": eq.location.name if eq.location else "-",
            "status": eq.status,
            "condition": eq.condition,
            "warranty_expiry": eq.warranty_expiry_date.isoformat() if eq.warranty_expiry_date else "-",
            "next_maintenance": eq.maintenance_date_str or "-",
        }
        for eq in items
    ]
    dept_counts = Counter(eq.department_name or "Unassigned" for eq in items)
    top_dept = dept_counts.most_common(1)[0][0] if dept_counts else "-"
    kpis = [
        ("Departments Covered", len(dept_counts), "primary"),
        ("Total Equipment", len(items), "success"),
        ("Largest Department", top_dept, "info"),
        ("Retired Assets", sum(1 for eq in items if eq.status == "Retired"), "secondary"),
    ]
    return {"columns": columns, "rows": rows, "kpis": kpis, "totals_row": None}


def _build_equipment_status(user, filters):
    items = _scoped_equipment_rows(
        user,
        filters["department"],
        filters["category"],
        filters["status"],
    )
    if filters["date_from"] or filters["date_to"]:
        items = [
            eq
            for eq in items
            if _in_date_range(
                eq.purchase_date or eq.installation_date or eq.maintenance_date or eq.created_at,
                filters["date_from"],
                filters["date_to"],
            )
        ]
    status_order = {name: idx for idx, name in enumerate(STATUSES)}
    items.sort(key=lambda eq: (status_order.get(eq.status, 99), eq.department_name, eq.equipment_code))
    columns = [
        _col("status", "Operational Status", 85),
        _col("equipment_code", "Equipment ID", 70),
        _col("name", "Equipment Name", 125),
        _col("category", "Category", 82),
        _col("department", "Department", 90),
        _col("location", "Location", 80),
        _col("condition", "Condition", 65),
        _col("safety_critical", "Safety Critical", 60),
        _col("last_maintenance", "Last Maint.", 62),
        _col("next_maintenance", "Next Maint.", 63),
    ]
    rows = [
        {
            "status": eq.status,
            "equipment_code": eq.equipment_code,
            "name": eq.name,
            "category": eq.category_name or "-",
            "department": eq.department_name or "-",
            "location": eq.location.name if eq.location else "-",
            "condition": eq.condition,
            "safety_critical": "Yes" if eq.is_safety_critical else "No",
            "last_maintenance": eq.last_maintenance_date_str or "-",
            "next_maintenance": eq.maintenance_date_str or "-",
        }
        for eq in items
    ]
    counts = Counter(eq.status for eq in items)
    kpis = [
        ("Total Equipment", len(items), "primary"),
        ("Available", counts.get("Available", 0), "success"),
        ("In Use", counts.get("In Use", 0), "info"),
        ("Under Maintenance", counts.get("Under Maintenance", 0), "warning"),
        ("Out of Service / Missing", counts.get("Out of Service", 0) + counts.get("Missing", 0), "danger"),
        ("Retired", counts.get("Retired", 0), "secondary"),
    ]
    return {"columns": columns, "rows": rows, "kpis": kpis, "totals_row": None}


def _build_maintenance_history(user, filters):
    eq_list = _scoped_equipment_rows(user, filters["department"], filters["category"], filters["status"])
    eq_ids = [eq.id for eq in eq_list]
    records = []
    if eq_ids:
        records = db.session.execute(
            db.select(MaintenanceRecord)
            .options(
                joinedload(MaintenanceRecord.equipment).joinedload(Equipment.department),
                joinedload(MaintenanceRecord.equipment).joinedload(Equipment.category),
                joinedload(MaintenanceRecord.performed_by_user),
                joinedload(MaintenanceRecord.work_order),
            )
            .filter(MaintenanceRecord.equipment_id.in_(eq_ids))
            .order_by(MaintenanceRecord.maintenance_date.desc(), MaintenanceRecord.id.desc())
        ).scalars().all()
    if filters["date_from"] or filters["date_to"]:
        records = [r for r in records if _in_date_range(r.maintenance_date, filters["date_from"], filters["date_to"])]

    columns = [
        _col("maintenance_date", "Service Date", 65),
        _col("equipment_code", "Equipment ID", 65),
        _col("equipment_name", "Equipment Name", 110),
        _col("department", "Department", 80),
        _col("maintenance_type", "Type", 65),
        _col("work_order", "Work Order #", 75),
        _col("performed_by", "Performed By", 75),
        _col("spare_parts", "Spare Parts Used", 95),
        _col("notes", "Service Notes", 152),
    ]
    rows = [
        {
            "maintenance_date": r.maintenance_date_str,
            "equipment_code": r.equipment.equipment_code if r.equipment else "-",
            "equipment_name": r.equipment.name if r.equipment else "-",
            "department": r.equipment.department_name if r.equipment else "-",
            "maintenance_type": r.maintenance_type,
            "work_order": r.work_order.work_order_number if r.work_order else "-",
            "performed_by": r.performed_by_user.username if r.performed_by_user else "-",
            "spare_parts": r.spare_parts_used or "-",
            "notes": r.maintenance_notes or "-",
        }
        for r in records
    ]
    kpis = [
        ("Total Services", len(rows), "primary"),
        ("Preventive", sum(1 for r in records if r.maintenance_type == "Preventive"), "success"),
        ("Corrective", sum(1 for r in records if r.maintenance_type == "Corrective"), "warning"),
        ("Unique Assets", len({r.equipment_id for r in records}), "info"),
    ]
    return {"columns": columns, "rows": rows, "kpis": kpis, "totals_row": None}


def _build_preventive_maintenance_schedule(user, filters):
    today = date.today()
    eq_list = _scoped_equipment_rows(user, filters["department"], filters["category"], filters["status"])
    eq_ids = [eq.id for eq in eq_list]
    pm_wos = []
    if eq_ids:
        pm_wos = db.session.execute(
            db.select(MaintenanceWorkOrder)
            .options(
                joinedload(MaintenanceWorkOrder.equipment).joinedload(Equipment.department),
                joinedload(MaintenanceWorkOrder.equipment).joinedload(Equipment.category),
                joinedload(MaintenanceWorkOrder.assigned_to_user),
            )
            .filter(
                MaintenanceWorkOrder.equipment_id.in_(eq_ids),
                MaintenanceWorkOrder.maintenance_type == "Preventive",
            )
            .order_by(MaintenanceWorkOrder.due_date.asc().nulls_last(), MaintenanceWorkOrder.id.desc())
        ).scalars().all()

    covered_pairs = {(wo.equipment_id, wo.due_date) for wo in pm_wos if wo.due_date}
    entries = []
    for wo in pm_wos:
        due = wo.due_date
        if not _in_date_range(due, filters["date_from"], filters["date_to"]):
            continue
        entries.append(
            {
                "sort_date": due or date.max,
                "due_date": due.isoformat() if due else "Unscheduled",
                "equipment_code": wo.equipment.equipment_code,
                "equipment_name": wo.equipment.name,
                "department": wo.equipment.department_name or "-",
                "category": wo.equipment.category_name or "-",
                "frequency": f"Every {wo.interval_days}d" if wo.interval_days else (wo.equipment.maintenance_frequency or "-"),
                "source_ref": wo.work_order_number,
                "wo_status": wo.status,
                "assigned_to": wo.assigned_to_user.username if wo.assigned_to_user else "Unassigned",
                "equip_status": wo.equipment.status,
                "is_overdue": bool(due and due < today and wo.status not in {"Completed", "Cancelled"}),
            }
        )

    for eq in eq_list:
        if eq.status == "Retired" or not eq.maintenance_date:
            continue
        if (eq.id, eq.maintenance_date) in covered_pairs:
            continue
        if not _in_date_range(eq.maintenance_date, filters["date_from"], filters["date_to"]):
            continue
        entries.append(
            {
                "sort_date": eq.maintenance_date,
                "due_date": eq.maintenance_date.isoformat(),
                "equipment_code": eq.equipment_code,
                "equipment_name": eq.name,
                "department": eq.department_name or "-",
                "category": eq.category_name or "-",
                "frequency": eq.maintenance_frequency or "-",
                "source_ref": "Asset PM Plan",
                "wo_status": "Overdue" if eq.maintenance_date < today else "Scheduled",
                "assigned_to": "-",
                "equip_status": eq.status,
                "is_overdue": eq.maintenance_date < today,
            }
        )

    entries.sort(key=lambda item: (item["sort_date"], item["equipment_code"]))
    columns = [
        _col("due_date", "Scheduled Due", 70),
        _col("source_ref", "Work Order / Plan", 85),
        _col("equipment_code", "Equipment ID", 68),
        _col("equipment_name", "Equipment Name", 118),
        _col("department", "Department", 82),
        _col("category", "Category", 76),
        _col("frequency", "Interval", 68),
        _col("wo_status", "Schedule Status", 72),
        _col("assigned_to", "Technician", 72),
        _col("equip_status", "Asset Status", 71),
    ]
    rows = [{k: v for k, v in item.items() if k not in {"sort_date", "is_overdue"}} for item in entries]
    kpis = [
        ("Scheduled PM Tasks", len(rows), "primary"),
        ("Overdue PM", sum(1 for item in entries if item["is_overdue"]), "danger"),
        ("Open / Active", sum(1 for item in entries if item["wo_status"] not in {"Completed", "Cancelled"}), "warning"),
        ("Completed", sum(1 for item in entries if item["wo_status"] == "Completed"), "success"),
    ]
    return {"columns": columns, "rows": rows, "kpis": kpis, "totals_row": None}


def _build_corrective_maintenance_history(user, filters):
    eq_list = _scoped_equipment_rows(user, filters["department"], filters["category"], filters["status"])
    eq_ids = [eq.id for eq in eq_list]
    records = []
    wos = []
    if eq_ids:
        records = db.session.execute(
            db.select(MaintenanceRecord)
            .options(
                joinedload(MaintenanceRecord.equipment).joinedload(Equipment.department),
                joinedload(MaintenanceRecord.equipment).joinedload(Equipment.category),
                joinedload(MaintenanceRecord.work_order),
                joinedload(MaintenanceRecord.performed_by_user),
            )
            .filter(
                MaintenanceRecord.equipment_id.in_(eq_ids),
                MaintenanceRecord.maintenance_type == "Corrective",
            )
            .order_by(MaintenanceRecord.maintenance_date.desc())
        ).scalars().all()
        wos = db.session.execute(
            db.select(MaintenanceWorkOrder)
            .options(
                joinedload(MaintenanceWorkOrder.equipment).joinedload(Equipment.department),
                joinedload(MaintenanceWorkOrder.equipment).joinedload(Equipment.category),
                joinedload(MaintenanceWorkOrder.assigned_to_user),
            )
            .filter(
                MaintenanceWorkOrder.equipment_id.in_(eq_ids),
                MaintenanceWorkOrder.maintenance_type == "Corrective",
            )
            .order_by(MaintenanceWorkOrder.id.desc())
        ).scalars().all()

    recorded_wo_ids = {r.work_order_id for r in records if r.work_order_id}
    entries = []
    for r in records:
        if not _in_date_range(r.maintenance_date, filters["date_from"], filters["date_to"]):
            continue
        entries.append(
            {
                "sort_date": r.maintenance_date,
                "service_date": r.maintenance_date_str,
                "work_order": r.work_order.work_order_number if r.work_order else "Direct Log",
                "equipment_code": r.equipment.equipment_code if r.equipment else "-",
                "equipment_name": r.equipment.name if r.equipment else "-",
                "department": r.equipment.department_name if r.equipment else "-",
                "priority": r.work_order.priority if r.work_order else "Standard",
                "status": r.work_order.status if r.work_order else "Completed",
                "technician": r.performed_by_user.username if r.performed_by_user else "-",
                "spare_parts": r.spare_parts_used or "-",
                "summary": r.maintenance_notes or "-",
            }
        )

    for wo in wos:
        if wo.id in recorded_wo_ids:
            continue
        ref_date = wo.completion_date or wo.due_date or (wo.created_at.date() if wo.created_at else date.today())
        if not _in_date_range(ref_date, filters["date_from"], filters["date_to"]):
            continue
        entries.append(
            {
                "sort_date": ref_date,
                "service_date": ref_date.isoformat(),
                "work_order": wo.work_order_number,
                "equipment_code": wo.equipment.equipment_code,
                "equipment_name": wo.equipment.name,
                "department": wo.equipment.department_name or "-",
                "priority": wo.priority,
                "status": wo.status,
                "technician": wo.assigned_to_user.username if wo.assigned_to_user else "Unassigned",
                "spare_parts": wo.spare_parts_used or "-",
                "summary": wo.service_description or wo.description or wo.title,
            }
        )

    entries.sort(key=lambda item: item["sort_date"], reverse=True)
    columns = [
        _col("service_date", "Date", 65),
        _col("work_order", "Work Order #", 78),
        _col("equipment_code", "Equipment ID", 68),
        _col("equipment_name", "Equipment Name", 110),
        _col("department", "Department", 78),
        _col("priority", "Priority", 56),
        _col("status", "Status", 65),
        _col("technician", "Technician", 68),
        _col("spare_parts", "Spare Parts", 82),
        _col("summary", "Repair Summary", 112),
    ]
    rows = [{k: v for k, v in item.items() if k != "sort_date"} for item in entries]
    kpis = [
        ("Corrective Events", len(rows), "primary"),
        ("Completed", sum(1 for item in entries if item["status"] == "Completed"), "success"),
        ("Open / In Progress", sum(1 for item in entries if item["status"] not in {"Completed", "Cancelled"}), "warning"),
        ("Critical Priority", sum(1 for item in entries if item["priority"] == "Critical"), "danger"),
    ]
    return {"columns": columns, "rows": rows, "kpis": kpis, "totals_row": None}


def _build_calibration_history(user, filters):
    eq_list = _scoped_equipment_rows(user, filters["department"], filters["category"], filters["status"])
    eq_ids = [eq.id for eq in eq_list]
    cals = []
    if eq_ids:
        cals = db.session.execute(
            db.select(CalibrationRecord)
            .options(
                joinedload(CalibrationRecord.equipment).joinedload(Equipment.department),
                joinedload(CalibrationRecord.equipment).joinedload(Equipment.category),
                joinedload(CalibrationRecord.performed_by_user),
                joinedload(CalibrationRecord.vendor),
            )
            .filter(CalibrationRecord.equipment_id.in_(eq_ids))
            .order_by(CalibrationRecord.calibration_date.desc(), CalibrationRecord.id.desc())
        ).scalars().all()
    if filters["date_from"] or filters["date_to"]:
        cals = [c for c in cals if _in_date_range(c.calibration_date, filters["date_from"], filters["date_to"])]

    columns = [
        _col("calibration_date", "Cal. Date", 65),
        _col("equipment_code", "Equipment ID", 65),
        _col("equipment_name", "Equipment Name", 108),
        _col("department", "Department", 78),
        _col("certificate_number", "Certificate #", 82),
        _col("result", "Result", 58),
        _col("status", "Status", 62),
        _col("technician", "Technician / Vendor", 92),
        _col("next_due_date", "Next Due", 65),
        _col("notes", "Notes", 107),
    ]
    rows = []
    for c in cals:
        tech_label = c.technician_name or (c.performed_by_user.username if c.performed_by_user else "")
        if c.vendor:
            tech_label = f"{tech_label} ({c.vendor.name})" if tech_label else c.vendor.name
        rows.append(
            {
                "calibration_date": c.calibration_date.isoformat(),
                "equipment_code": c.equipment.equipment_code,
                "equipment_name": c.equipment.name,
                "department": c.equipment.department_name or "-",
                "certificate_number": c.certificate_number or "-",
                "result": c.result,
                "status": c.status,
                "technician": tech_label or "-",
                "next_due_date": c.next_due_date.isoformat() if c.next_due_date else "-",
                "notes": c.notes or "-",
            }
        )
    kpis = [
        ("Calibration Records", len(rows), "primary"),
        ("Pass", sum(1 for c in cals if c.result == "Pass"), "success"),
        ("Fail / Out of Tol.", sum(1 for c in cals if c.result != "Pass"), "danger"),
        ("With Certificates", sum(1 for c in cals if c.certificate_number), "info"),
    ]
    return {"columns": columns, "rows": rows, "kpis": kpis, "totals_row": None}


def _build_overdue_maintenance(user, filters):
    today = date.today()
    eq_list = _scoped_equipment_rows(user, filters["department"], filters["category"], filters["status"])
    eq_ids = [eq.id for eq in eq_list]
    overdue_wos = []
    if eq_ids:
        overdue_wos = db.session.execute(
            db.select(MaintenanceWorkOrder)
            .options(
                joinedload(MaintenanceWorkOrder.equipment).joinedload(Equipment.department),
                joinedload(MaintenanceWorkOrder.equipment).joinedload(Equipment.category),
                joinedload(MaintenanceWorkOrder.assigned_to_user),
            )
            .filter(
                MaintenanceWorkOrder.equipment_id.in_(eq_ids),
                MaintenanceWorkOrder.due_date < today,
                MaintenanceWorkOrder.status.notin_(["Completed", "Cancelled"]),
            )
            .order_by(MaintenanceWorkOrder.due_date.asc())
        ).scalars().all()

    covered_eq_ids = {wo.equipment_id for wo in overdue_wos}
    entries = []
    for wo in overdue_wos:
        if not _in_date_range(wo.due_date, filters["date_from"], filters["date_to"]):
            continue
        days_late = (today - wo.due_date).days
        entries.append(
            {
                "days_overdue": days_late,
                "due_date": wo.due_date.isoformat(),
                "source_ref": wo.work_order_number,
                "equipment_code": wo.equipment.equipment_code,
                "equipment_name": wo.equipment.name,
                "department": wo.equipment.department_name or "-",
                "category": wo.equipment.category_name or "-",
                "priority": wo.priority,
                "equip_status": wo.equipment.status,
                "assigned_to": wo.assigned_to_user.username if wo.assigned_to_user else "Unassigned",
            }
        )

    for eq in eq_list:
        if eq.status == "Retired" or not eq.maintenance_date or eq.maintenance_date >= today:
            continue
        if eq.id in covered_eq_ids:
            continue
        if not _in_date_range(eq.maintenance_date, filters["date_from"], filters["date_to"]):
            continue
        days_late = (today - eq.maintenance_date).days
        entries.append(
            {
                "days_overdue": days_late,
                "due_date": eq.maintenance_date.isoformat(),
                "source_ref": "Asset Schedule",
                "equipment_code": eq.equipment_code,
                "equipment_name": eq.name,
                "department": eq.department_name or "-",
                "category": eq.category_name or "-",
                "priority": "High" if eq.is_safety_critical else "Medium",
                "equip_status": eq.status,
                "assigned_to": "-",
            }
        )

    entries.sort(key=lambda item: (-item["days_overdue"], item["equipment_code"]))
    columns = [
        _col("days_overdue", "Days Overdue", 62, align="right"),
        _col("due_date", "Due Date", 68),
        _col("source_ref", "Work Order / Source", 85),
        _col("equipment_code", "Equipment ID", 68),
        _col("equipment_name", "Equipment Name", 122),
        _col("department", "Department", 82),
        _col("category", "Category", 76),
        _col("priority", "Priority", 58),
        _col("equip_status", "Asset Status", 78),
        _col("assigned_to", "Assigned To", 83),
    ]
    max_overdue = max((e["days_overdue"] for e in entries), default=0)
    kpis = [
        ("Total Overdue", len(entries), "danger"),
        ("Open Overdue WOs", len([e for e in entries if e["source_ref"] != "Asset Schedule"]), "warning"),
        ("Max Days Overdue", max_overdue, "dark"),
        ("Departments Impacted", len({e["department"] for e in entries}), "info"),
    ]
    return {"columns": columns, "rows": entries, "kpis": kpis, "totals_row": None}


def _build_warranty_expiry(user, filters):
    today = date.today()
    items = _scoped_equipment_rows(user, filters["department"], filters["category"], filters["status"])
    items = [eq for eq in items if eq.warranty_expiry_date is not None]
    if filters["date_from"] or filters["date_to"]:
        items = [eq for eq in items if _in_date_range(eq.warranty_expiry_date, filters["date_from"], filters["date_to"])]
    items.sort(key=lambda eq: (eq.warranty_expiry_date, eq.equipment_code))

    columns = [
        _col("warranty_expiry", "Warranty Expiry", 74),
        _col("days_remaining", "Days Left", 58, align="right"),
        _col("warranty_state", "Warranty Status", 78),
        _col("equipment_code", "Equipment ID", 68),
        _col("equipment_name", "Equipment Name", 122),
        _col("department", "Department", 82),
        _col("category", "Category", 78),
        _col("supplier", "Supplier", 95),
        _col("warranty_start", "Warranty Start", 72),
        _col("equip_status", "Asset Status", 55),
    ]
    rows = []
    expired_cnt = 0
    soon_cnt = 0
    for eq in items:
        delta = (eq.warranty_expiry_date - today).days
        if delta < 0:
            state = "Expired"
            expired_cnt += 1
        elif delta <= 30:
            state = "Expiring Soon"
            soon_cnt += 1
        else:
            state = "Active"
        rows.append(
            {
                "warranty_expiry": eq.warranty_expiry_date.isoformat(),
                "days_remaining": delta,
                "warranty_state": state,
                "equipment_code": eq.equipment_code,
                "equipment_name": eq.name,
                "department": eq.department_name or "-",
                "category": eq.category_name or "-",
                "supplier": eq.supplier_name or "-",
                "warranty_start": eq.warranty_start_date.isoformat() if eq.warranty_start_date else "-",
                "equip_status": eq.status,
            }
        )
    kpis = [
        ("Tracked Warranties", len(rows), "primary"),
        ("Expired", expired_cnt, "danger"),
        ("Expiring <= 30 Days", soon_cnt, "warning"),
        ("Active Coverage", len(rows) - expired_cnt - soon_cnt, "success"),
    ]
    return {"columns": columns, "rows": rows, "kpis": kpis, "totals_row": None}


def _build_inventory_stock(user, filters):
    today = date.today()
    items = _scoped_inventory_items(user, filters["department"], filters["category"])
    if filters["date_from"] or filters["date_to"]:
        items = [
            it
            for it in items
            if _in_date_range(it.expiry_date or it.created_at, filters["date_from"], filters["date_to"])
        ]

    columns = [
        _col("sku", "Item ID", 64),
        _col("name", "Item Name", 112),
        _col("category", "Category", 74),
        _col("department", "Department", 74),
        _col("quantity", "Qty", 44, align="right"),
        _col("unit", "Unit", 46),
        _col("min_reorder", "Min / Reorder", 62, align="center"),
        _col("stock_status", "Stock Status", 70),
        _col("unit_price", "Unit Price", 58, align="right", is_currency=True),
        _col("stock_value", "Stock Value", 64, align="right", is_currency=True),
        _col("supplier", "Supplier", 64),
        _col("expiry_date", "Expiry Date", 54),
    ]
    rows = []
    total_val = Decimal("0.00")
    low_cnt = 0
    expired_cnt = 0
    for it in items:
        if it.expiry_date and it.expiry_date < today:
            s_status = "Expired"
            expired_cnt += 1
        elif it.is_low_stock:
            s_status = "Low Stock"
            low_cnt += 1
        else:
            s_status = "Healthy"
        qty = int(it.quantity or 0)
        val = (Decimal(max(qty, 0)) * Decimal(it.purchase_price or 0)).quantize(Decimal("0.01"))
        total_val += val
        rows.append(
            {
                "sku": it.sku,
                "name": it.name,
                "category": it.category or "-",
                "department": it.department.name if it.department else "General",
                "quantity": qty,
                "unit": it.unit,
                "min_reorder": f"{it.minimum_stock} / {it.reorder_level}",
                "stock_status": s_status,
                "unit_price": f"{Decimal(it.purchase_price):.2f}" if it.purchase_price is not None else "-",
                "stock_value": f"{val:.2f}",
                "supplier": it.vendor.name if it.vendor else "-",
                "expiry_date": it.expiry_date.isoformat() if it.expiry_date else "-",
            }
        )
    totals_row = {
        "sku": "TOTAL",
        "name": f"{len(rows)} Inventory Item(s)",
        "quantity": sum(int(it.quantity or 0) for it in items),
        "stock_value": f"{total_val:.2f}",
    }
    kpis = [
        ("Inventory Items", len(rows), "primary"),
        ("Total Units", totals_row["quantity"], "info"),
        ("Low Stock Alerts", low_cnt, "warning"),
        ("Expired Items", expired_cnt, "danger"),
        ("Total Stock Value", f"${total_val:.2f}", "success"),
    ]
    return {"columns": columns, "rows": rows, "kpis": kpis, "totals_row": totals_row}


def _build_vendor_information(user, filters):
    scoped_eq = _scoped_equipment_rows(user, filters["department"], filters["category"], filters["status"])
    scoped_inv = _scoped_inventory_items(user, filters["department"], filters["category"])
    eq_by_vendor = Counter(eq.vendor_id for eq in scoped_eq if eq.vendor_id)
    inv_by_vendor = Counter(it.vendor_id for it in scoped_inv if it.vendor_id)

    vendors = db.session.execute(db.select(Vendor).order_by(Vendor.name.asc())).scalars().all()
    if filters["date_from"] or filters["date_to"]:
        vendors = [
            v
            for v in vendors
            if _in_date_range(v.contract_expiry_date or v.contract_start_date or v.created_at, filters["date_from"], filters["date_to"])
        ]
    # If department/category/status filter is explicitly applied, keep vendors supplying matching scoped equipment/items
    if filters["department"] or filters["category"] or filters["status"]:
        active_vendor_ids = set(eq_by_vendor.keys()) | set(inv_by_vendor.keys())
        vendors = [v for v in vendors if v.id in active_vendor_ids]

    columns = [
        _col("name", "Vendor Name", 95),
        _col("contact_person", "Contact Person", 76),
        _col("phone", "Phone", 68),
        _col("email", "Email", 96),
        _col("tax_id", "Tax ID", 68),
        _col("products_supplied", "Products Supplied", 98),
        _col("contract_dates", "Contract Period", 82),
        _col("contract_info", "Contract Info", 98),
        _col("linked_assets", "Assets / Stock", 55, align="center"),
        _col("status", "Status", 46),
    ]
    rows = []
    for v in vendors:
        c_start = v.contract_start_date.isoformat() if v.contract_start_date else "-"
        c_end = v.contract_expiry_date.isoformat() if v.contract_expiry_date else "-"
        contract_period = f"{c_start} to {c_end}" if (v.contract_start_date or v.contract_expiry_date) else "-"
        rows.append(
            {
                "name": v.name,
                "contact_person": v.contact_person or "-",
                "phone": v.phone or "-",
                "email": v.email or "-",
                "tax_id": v.tax_id or "-",
                "products_supplied": v.products_supplied or "-",
                "contract_dates": contract_period,
                "contract_info": v.contract_info or "-",
                "linked_assets": f"{eq_by_vendor.get(v.id, 0)} / {inv_by_vendor.get(v.id, 0)}",
                "status": "Active" if v.is_active else "Inactive",
            }
        )
    kpis = [
        ("Total Vendors", len(rows), "primary"),
        ("Active Vendors", sum(1 for v in vendors if v.is_active), "success"),
        ("With Tax ID", sum(1 for v in vendors if v.tax_id), "info"),
        ("With Active Contract", sum(1 for v in vendors if v.contract_expiry_date and v.contract_expiry_date >= date.today()), "warning"),
    ]
    return {"columns": columns, "rows": rows, "kpis": kpis, "totals_row": None}


def _build_equipment_purchase(user, filters):
    items = _scoped_equipment_rows(user, filters["department"], filters["category"], filters["status"])
    if filters["date_from"] or filters["date_to"]:
        items = [
            eq
            for eq in items
            if _in_date_range(eq.purchase_date or eq.installation_date or eq.created_at, filters["date_from"], filters["date_to"])
        ]
    items.sort(key=lambda eq: (eq.purchase_date or date.min, eq.equipment_code), reverse=True)

    columns = [
        _col("equipment_code", "Equipment ID", 66),
        _col("name", "Equipment Name", 114),
        _col("category", "Category", 74),
        _col("department", "Department", 78),
        _col("manufacturer", "Manufacturer", 76),
        _col("supplier", "Supplier", 86),
        _col("purchase_date", "Purchase Date", 68),
        _col("installation_date", "Install Date", 68),
        _col("warranty_expiry", "Warranty Expiry", 68),
        _col("purchase_cost", "Purchase Cost", 84, align="right", is_currency=True),
    ]
    total_cost = Decimal("0.00")
    priced_count = 0
    rows = []
    for eq in items:
        if eq.purchase_cost is not None:
            total_cost += Decimal(eq.purchase_cost)
            priced_count += 1
        rows.append(
            {
                "equipment_code": eq.equipment_code,
                "name": eq.name,
                "category": eq.category_name or "-",
                "department": eq.department_name or "-",
                "manufacturer": eq.manufacturer or "-",
                "supplier": eq.supplier_name or "-",
                "purchase_date": eq.purchase_date.isoformat() if eq.purchase_date else "-",
                "installation_date": eq.installation_date.isoformat() if eq.installation_date else "-",
                "warranty_expiry": eq.warranty_expiry_date.isoformat() if eq.warranty_expiry_date else "-",
                "purchase_cost": f"{Decimal(eq.purchase_cost):.2f}" if eq.purchase_cost is not None else "-",
            }
        )
    avg_cost = (total_cost / priced_count).quantize(Decimal("0.01")) if priced_count else Decimal("0.00")
    totals_row = {
        "equipment_code": "TOTAL",
        "name": f"{len(rows)} Asset(s) ({priced_count} Priced)",
        "purchase_cost": f"{total_cost:.2f}",
    }
    kpis = [
        ("Total Assets", len(rows), "primary"),
        ("Priced Acquisitions", priced_count, "info"),
        ("Total Capital Spend", f"${total_cost:.2f}", "success"),
        ("Average Cost", f"${avg_cost:.2f}", "warning"),
    ]
    return {"columns": columns, "rows": rows, "kpis": kpis, "totals_row": totals_row}


def _build_maintenance_expenditure(user, filters):
    eq_list = _scoped_equipment_rows(user, filters["department"], filters["category"], filters["status"])
    eq_ids = [eq.id for eq in eq_list]
    maint_recs = []
    wos = []
    if eq_ids:
        maint_recs = db.session.execute(
            db.select(MaintenanceRecord)
            .options(
                joinedload(MaintenanceRecord.equipment).joinedload(Equipment.department),
                joinedload(MaintenanceRecord.equipment).joinedload(Equipment.category),
                joinedload(MaintenanceRecord.work_order),
                joinedload(MaintenanceRecord.vendor),
            )
            .filter(MaintenanceRecord.equipment_id.in_(eq_ids))
            .order_by(MaintenanceRecord.maintenance_date.desc())
        ).scalars().all()
        wos = db.session.execute(
            db.select(MaintenanceWorkOrder)
            .options(
                joinedload(MaintenanceWorkOrder.equipment).joinedload(Equipment.department),
                joinedload(MaintenanceWorkOrder.equipment).joinedload(Equipment.category),
                joinedload(MaintenanceWorkOrder.vendor),
            )
            .filter(
                MaintenanceWorkOrder.equipment_id.in_(eq_ids),
                MaintenanceWorkOrder.service_cost.isnot(None),
            )
        ).scalars().all()

    recorded_wo_ids = {r.work_order_id for r in maint_recs if r.work_order_id}
    entries = []
    for r in maint_recs:
        if r.cost is None:
            continue
        if not _in_date_range(r.maintenance_date, filters["date_from"], filters["date_to"]):
            continue
        entries.append(
            {
                "sort_date": r.maintenance_date,
                "service_date": r.maintenance_date_str,
                "ref": r.work_order.work_order_number if r.work_order else f"MR-{r.id}",
                "maintenance_type": r.maintenance_type,
                "equipment_code": r.equipment.equipment_code if r.equipment else "-",
                "equipment_name": r.equipment.name if r.equipment else "-",
                "department": r.equipment.department_name if r.equipment else "-",
                "category": r.equipment.category_name if r.equipment else "-",
                "vendor": r.vendor.name if r.vendor else "In-House",
                "spare_parts": r.spare_parts_used or "-",
                "cost_dec": Decimal(r.cost).quantize(Decimal("0.01")),
                "service_cost": f"{Decimal(r.cost):.2f}",
                "notes": r.maintenance_notes or "-",
            }
        )

    for wo in wos:
        if wo.id in recorded_wo_ids or wo.service_cost is None:
            continue
        ref_date = wo.completion_date or wo.due_date or (wo.created_at.date() if wo.created_at else date.today())
        if not _in_date_range(ref_date, filters["date_from"], filters["date_to"]):
            continue
        entries.append(
            {
                "sort_date": ref_date,
                "service_date": ref_date.isoformat(),
                "ref": wo.work_order_number,
                "maintenance_type": wo.maintenance_type,
                "equipment_code": wo.equipment.equipment_code,
                "equipment_name": wo.equipment.name,
                "department": wo.equipment.department_name or "-",
                "category": wo.equipment.category_name or "-",
                "vendor": wo.vendor.name if wo.vendor else "In-House",
                "spare_parts": wo.spare_parts_used or "-",
                "cost_dec": Decimal(wo.service_cost).quantize(Decimal("0.01")),
                "service_cost": f"{Decimal(wo.service_cost):.2f}",
                "notes": wo.service_description or wo.description or wo.title,
            }
        )

    entries.sort(key=lambda item: item["sort_date"], reverse=True)
    total_spend = sum((e["cost_dec"] for e in entries), Decimal("0.00"))
    pm_spend = sum((e["cost_dec"] for e in entries if e["maintenance_type"] == "Preventive"), Decimal("0.00"))
    cm_spend = sum((e["cost_dec"] for e in entries if e["maintenance_type"] == "Corrective"), Decimal("0.00"))

    columns = [
        _col("service_date", "Service Date", 62),
        _col("ref", "Ref / WO #", 72),
        _col("maintenance_type", "Type", 60),
        _col("equipment_code", "Equipment ID", 64),
        _col("equipment_name", "Equipment Name", 104),
        _col("department", "Department", 74),
        _col("vendor", "Vendor / Team", 76),
        _col("spare_parts", "Spare Parts", 82),
        _col("service_cost", "Cost", 64, align="right", is_currency=True),
        _col("notes", "Service Description", 124),
    ]
    rows = [{k: v for k, v in e.items() if k not in {"sort_date", "cost_dec", "category"}} for e in entries]
    totals_row = {
        "service_date": "TOTAL",
        "ref": f"{len(rows)} Entry(s)",
        "service_cost": f"{total_spend:.2f}",
    }
    kpis = [
        ("Costed Services", len(rows), "primary"),
        ("Total Expenditure", f"${total_spend:.2f}", "danger"),
        ("Preventive Spend", f"${pm_spend:.2f}", "success"),
        ("Corrective Spend", f"${cm_spend:.2f}", "warning"),
    ]
    return {"columns": columns, "rows": rows, "kpis": kpis, "totals_row": totals_row}


def _build_user_activity_audit(user, filters):
    """Build sanitized user activity audit report without passwords, hashes, sessions, or unnecessary PII."""
    role_name = get_role_name(user)
    query = db.select(AuditLog).options(
        joinedload(AuditLog.user).joinedload(User.role),
        joinedload(AuditLog.user).joinedload(User.hospital),
        joinedload(AuditLog.user).joinedload(User.department),
    )
    if role_name != ROLE_SUPER_ADMIN and user.hospital_id is not None:
        query = query.outerjoin(User).filter(
            or_(User.hospital_id == user.hospital_id, AuditLog.user_id.is_(None))
        )
    logs = db.session.execute(query.order_by(AuditLog.id.desc())).scalars().all()

    filtered = []
    for log in logs:
        if (filters["date_from"] or filters["date_to"]) and not _in_date_range(
            log.created_at, filters["date_from"], filters["date_to"]
        ):
            continue
        dept_name = log.user.department.name if (log.user and log.user.department) else ""
        if filters["department"] and dept_name != filters["department"]:
            continue
        filtered.append(log)

    columns = [
        _col("audit_id", "Audit #", 46, align="right"),
        _col("timestamp", "Timestamp (UTC)", 92),
        _col("username", "Username", 76),
        _col("role", "Role", 86),
        _col("hospital", "Hospital", 82),
        _col("department", "Department", 72),
        _col("action", "Action", 82),
        _col("entity_type", "Entity", 68),
        _col("entity_id", "Entity ID", 62),
        _col("details", "Activity Summary", 116),
    ]
    rows = []
    for log in filtered:
        u = log.user
        ts_str = log.created_at.strftime("%Y-%m-%d %H:%M:%S") if log.created_at else "-"
        rows.append(
            {
                "audit_id": log.id,
                "timestamp": ts_str,
                "username": u.username if u else "System / Anonymous",
                "role": u.role.name if (u and u.role) else "-",
                "hospital": u.hospital.code if (u and u.hospital) else "-",
                "department": u.department.name if (u and u.department) else "-",
                "action": log.action,
                "entity_type": log.entity_type,
                "entity_id": sanitize_audit_text(log.entity_id),
                "details": sanitize_audit_text(log.details),
            }
        )
    kpis = [
        ("Audit Events", len(rows), "primary"),
        ("Unique Actors", len({r["username"] for r in rows}), "info"),
        ("Security / Denied Events", sum(1 for r in rows if "DENIED" in r["action"] or "FAIL" in r["action"]), "danger"),
        ("Export Events", sum(1 for r in rows if "EXPORT" in r["action"]), "success"),
    ]
    return {"columns": columns, "rows": rows, "kpis": kpis, "totals_row": None}


REPORT_BUILDERS = {
    "equipment_inventory": _build_equipment_inventory,
    "department_equipment": _build_department_equipment,
    "equipment_status": _build_equipment_status,
    "maintenance_history": _build_maintenance_history,
    "preventive_maintenance_schedule": _build_preventive_maintenance_schedule,
    "corrective_maintenance_history": _build_corrective_maintenance_history,
    "calibration_history": _build_calibration_history,
    "overdue_maintenance": _build_overdue_maintenance,
    "warranty_expiry": _build_warranty_expiry,
    "inventory_stock": _build_inventory_stock,
    "vendor_information": _build_vendor_information,
    "equipment_purchase": _build_equipment_purchase,
    "maintenance_expenditure": _build_maintenance_expenditure,
    "user_activity_audit": _build_user_activity_audit,
}


def build_report_data(
    user,
    report_slug,
    *,
    date_from=None,
    date_to=None,
    department="",
    category="",
    status="",
):
    """Build complete report payload with headers, hospital info, filters, KPIs, and rows."""
    definition = REPORT_MAP.get(report_slug)
    if definition is None:
        raise LookupError(f"Unknown report type '{report_slug}'.")
    builder = REPORT_BUILDERS[report_slug]

    filters = {
        "date_from": date_from,
        "date_to": date_to,
        "department": (department or "").strip(),
        "category": (category or "").strip(),
        "status": (status or "").strip(),
    }
    payload = builder(user, filters)
    hospital = resolve_hospital_info(user)
    generated_at = datetime.now().strftime("%Y-%m-%d %H:%M")

    return {
        "definition": definition,
        "hospital": hospital,
        "generated_at": generated_at,
        "generated_by": f"{user.username} ({get_role_name(user) or 'User'})",
        "filters": filters,
        "filter_summary": _filter_summary_text(
            date_from,
            date_to,
            filters["department"],
            filters["category"],
            filters["status"],
        ),
        "columns": payload["columns"],
        "rows": payload["rows"],
        "kpis": payload["kpis"],
        "totals_row": payload["totals_row"],
    }


def get_report_filter_options(user):
    """Return authorized department names, categories, and operational statuses for report filters."""
    role_name = get_role_name(user)
    dept_query = db.select(Department).filter_by(is_active=True).order_by(Department.name.asc())
    if role_name != ROLE_SUPER_ADMIN and user.hospital_id is not None:
        dept_query = dept_query.filter(Department.hospital_id == user.hospital_id)
    auth_dept_ids = get_authorized_department_ids(user)
    if auth_dept_ids is not None:
        if auth_dept_ids:
            dept_query = dept_query.filter(Department.id.in_(auth_dept_ids))
        else:
            dept_query = dept_query.filter(False)
    departments = [d.name for d in db.session.execute(dept_query).scalars().all()]

    eq_cats = db.session.execute(db.select(EquipmentCategory.name).order_by(EquipmentCategory.name.asc())).scalars().all()
    inv_cats = [
        c
        for c in db.session.execute(db.select(InventoryItem.category).distinct()).scalars().all()
        if c and c not in eq_cats
    ]
    categories = sorted(set(eq_cats) | set(inv_cats))
    return {
        "departments": departments,
        "categories": categories,
        "statuses": list(STATUSES),
    }
