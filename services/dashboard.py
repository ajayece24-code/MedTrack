"""Live database-backed dashboard metrics, role visibility, and Chart.js datasets."""

from collections import Counter, defaultdict
from datetime import date, timedelta

from sqlalchemy import or_
from sqlalchemy.orm import joinedload

from constants import WORK_ORDER_STATUSES
from extensions import db
from models import (
    Department,
    Equipment,
    InventoryItem,
    MaintenanceRecord,
    MaintenanceWorkOrder,
)
from security import (
    PERM_INVENTORY_READ,
    PERM_REPORTS_READ,
    PERM_WORKORDERS_MANAGE,
    PERM_WORKORDERS_READ,
    ROLE_DEPARTMENT_HEAD,
    ROLE_SUPER_ADMIN,
    ROLE_TECHNICIAN,
    ROLE_VIEWER,
    get_authorized_department_ids,
    get_role_name,
    has_permission,
)
from services.alerts import (
    CALIBRATION_ALERT_WINDOW_DAYS,
    WARRANTY_ALERT_WINDOW_DAYS,
    get_calibration_summary_and_alerts,
    get_inventory_alerts,
    get_inventory_summary,
    get_maintenance_alerts,
    get_warranty_alerts,
    sync_inventory_notifications,
)


def _recent_month_keys(end_day, months=6):
    year, month = end_day.year, end_day.month
    keys = []
    for _ in range(months):
        keys.append(f"{year:04d}-{month:02d}")
        month -= 1
        if month == 0:
            month = 12
            year -= 1
    keys.reverse()
    return keys


def _in_date_window(day_value, date_from, date_to):
    if day_value is None:
        return False
    if hasattr(day_value, "date"):
        day_value = day_value.date()
    if date_from and day_value < date_from:
        return False
    if date_to and day_value > date_to:
        return False
    return True


def build_dashboard_analytics(
    user,
    scoped_equipment,
    selected_department="",
    date_from=None,
    date_to=None,
    read_only=False,
):
    """Compute all 12 live KPI metrics, 5 real Chart.js datasets, and role visibility flags."""
    today = date.today()
    role_name = get_role_name(user)

    # Filter equipment slice by optional department selection (still strictly within RBAC scope)
    analytics_equipment = [
        eq
        for eq in scoped_equipment
        if not selected_department or eq.department_name == selected_department
    ]
    eq_ids = [eq.id for eq in analytics_equipment]

    within_maint = 7
    if getattr(user, "hospital", None) and user.hospital.maintenance_alert_days:
        within_maint = user.hospital.maintenance_alert_days

    maintenance_alerts = get_maintenance_alerts(analytics_equipment, today=today, within_days=within_maint)
    cal_summary = get_calibration_summary_and_alerts(
        analytics_equipment, today=today, within_days=CALIBRATION_ALERT_WINDOW_DAYS
    )
    calibration_alerts = cal_summary["alerts"]
    warranty_alerts = get_warranty_alerts(
        analytics_equipment, today=today, within_days=WARRANTY_ALERT_WINDOW_DAYS
    )

    if date_from or date_to:
        maintenance_alerts = [
            a
            for a in maintenance_alerts
            if _in_date_window(date.fromisoformat(a["maintenance_date"]), date_from, date_to)
        ]
        calibration_alerts = [
            a
            for a in calibration_alerts
            if _in_date_window(date.fromisoformat(a["calibration_date"]), date_from, date_to)
        ]
        warranty_alerts = [
            a
            for a in warranty_alerts
            if _in_date_window(date.fromisoformat(a["warranty_expiry_date"]), date_from, date_to)
        ]

    summary = get_inventory_summary(analytics_equipment, maintenance_alerts)
    upcoming_calibrations = [a for a in calibration_alerts if a["days_offset"] >= 0]
    overdue_calibrations = [a for a in calibration_alerts if a["days_offset"] < 0]
    expiring_warranties = [a for a in warranty_alerts if a["days_offset"] >= 0]

    # Low-stock inventory metric (role-scoped)
    can_view_inventory = has_permission(user, PERM_INVENTORY_READ)
    low_stock_items = []
    if can_view_inventory:
        inv_query = db.select(InventoryItem).options(joinedload(InventoryItem.department))
        if role_name != ROLE_SUPER_ADMIN and user.hospital_id is not None:
            inv_query = inv_query.filter(InventoryItem.hospital_id == user.hospital_id)
        if role_name in {ROLE_DEPARTMENT_HEAD, ROLE_VIEWER}:
            auth_ids = get_authorized_department_ids(user)
            if auth_ids is not None:
                inv_query = (
                    inv_query.filter(
                        or_(InventoryItem.department_id.in_(auth_ids), InventoryItem.department_id.is_(None))
                    )
                    if auth_ids
                    else inv_query.filter(False)
                )
        inv_items = db.session.execute(inv_query).scalars().all()
        if selected_department:
            inv_items = [
                it for it in inv_items if it.department and it.department.name == selected_department
            ]
        if not read_only:
            sync_inventory_notifications(inv_items)
        inv_alerts = get_inventory_alerts(inv_items, today=today)
        low_stock_items = inv_alerts["low_stock"]

    # Department-wise distribution
    dept_counter = Counter(eq.department_name or "Unassigned" for eq in analytics_equipment)
    department_distribution = sorted(
        [{"name": k, "count": v} for k, v in dept_counter.items()],
        key=lambda row: (-row["count"], row["name"]),
    )

    # Category distribution
    cat_counter = Counter(eq.category_name or "Uncategorized" for eq in analytics_equipment)
    category_distribution = sorted(
        [{"name": k, "count": v} for k, v in cat_counter.items()],
        key=lambda row: (-row["count"], row["name"]),
    )

    # Work order completion statistics (role-scoped)
    can_view_workorders = has_permission(user, PERM_WORKORDERS_READ)
    wo_status_counts = {st: 0 for st in WORK_ORDER_STATUSES}
    total_work_orders = 0
    completion_rate = 0.0
    scoped_wos = []
    if can_view_workorders and eq_ids:
        wo_query = db.select(MaintenanceWorkOrder).filter(MaintenanceWorkOrder.equipment_id.in_(eq_ids))
        if role_name == ROLE_TECHNICIAN:
            wo_query = wo_query.filter(MaintenanceWorkOrder.assigned_to_user_id == user.id)
        scoped_wos = db.session.execute(wo_query).scalars().all()
        if date_from or date_to:
            scoped_wos = [
                wo
                for wo in scoped_wos
                if _in_date_window(wo.completion_date or wo.due_date or wo.created_at, date_from, date_to)
            ]
        for wo in scoped_wos:
            if wo.status in wo_status_counts:
                wo_status_counts[wo.status] += 1
        total_work_orders = len(scoped_wos)
        if total_work_orders > 0:
            completion_rate = round((wo_status_counts["Completed"] / total_work_orders) * 100.0, 1)

    # Monthly maintenance expenses (role-gated: hidden from Technician, visible to Admins, Biomed, Dept Head, Viewer)
    can_view_expenses = has_permission(user, PERM_REPORTS_READ) or has_permission(user, PERM_WORKORDERS_MANAGE)
    expense_months = _recent_month_keys(date_to or today, months=6)
    monthly_expenses = defaultdict(float)
    total_maintenance_expense = 0.0
    if can_view_expenses and eq_ids:
        maint_recs = db.session.execute(
            db.select(MaintenanceRecord).filter(MaintenanceRecord.equipment_id.in_(eq_ids))
        ).scalars().all()
        recorded_wo_ids = set()
        for rec in maint_recs:
            if rec.work_order_id:
                recorded_wo_ids.add(rec.work_order_id)
            if rec.cost is None:
                continue
            if (date_from or date_to) and not _in_date_window(rec.maintenance_date, date_from, date_to):
                continue
            mkey = rec.maintenance_date.strftime("%Y-%m")
            val = float(rec.cost)
            monthly_expenses[mkey] += val
            total_maintenance_expense += val

        # Include completed/priced work orders that do not yet have a matching MaintenanceRecord
        for wo in scoped_wos:
            if wo.id in recorded_wo_ids or wo.service_cost is None:
                continue
            ref_day = wo.completion_date or wo.due_date or (wo.created_at.date() if wo.created_at else today)
            if (date_from or date_to) and not _in_date_window(ref_day, date_from, date_to):
                continue
            mkey = ref_day.strftime("%Y-%m")
            val = float(wo.service_cost)
            monthly_expenses[mkey] += val
            total_maintenance_expense += val

    for extra_m in sorted(monthly_expenses.keys()):
        if extra_m not in expense_months and (date_from or date_to):
            expense_months.append(extra_m)
    expense_months = sorted(set(expense_months)) if (date_from or date_to) else expense_months

    summary.update(
        {
            "calibration_alerts_count": len(calibration_alerts),
            "calibration_alerts": calibration_alerts,
            "upcoming_calibration_count": len(upcoming_calibrations),
            "overdue_calibration_count": len(overdue_calibrations),
            "warranty_alerts": warranty_alerts,
            "expiring_warranty_count": len(expiring_warranties),
            "low_stock_count": len(low_stock_items),
            "low_stock_items": low_stock_items,
            "department_distribution": department_distribution,
            "total_work_orders": total_work_orders,
            "wo_completed_count": wo_status_counts["Completed"],
            "completion_rate": completion_rate,
            "total_maintenance_expense": round(total_maintenance_expense, 2),
        }
    )

    charts_payload = {
        "status": {
            "labels": ["Available", "In Use", "Under Maintenance", "Out of Service", "Missing", "Retired"],
            "values": [
                summary["available_count"],
                summary["in_use_count"],
                summary["maintenance_count"],
                summary["out_of_service_count"],
                summary["missing_count"],
                summary["retired_count"],
            ],
        },
        "department": {
            "labels": [row["name"] for row in department_distribution],
            "values": [row["count"] for row in department_distribution],
        },
        "expenses": {
            "labels": expense_months,
            "values": [round(monthly_expenses[m], 2) for m in expense_months],
        },
        "completion": {
            "labels": list(WORK_ORDER_STATUSES),
            "values": [wo_status_counts[st] for st in WORK_ORDER_STATUSES],
        },
        "category": {
            "labels": [row["name"] for row in category_distribution],
            "values": [row["count"] for row in category_distribution],
        },
    }

    visibility = {
        "can_view_expenses": can_view_expenses,
        "can_view_inventory": can_view_inventory,
        "can_view_workorders": can_view_workorders,
        "role_name": role_name,
    }

    return summary, maintenance_alerts, charts_payload, visibility
