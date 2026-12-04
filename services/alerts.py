"""Maintenance alert calculation and inventory summary helpers."""

from datetime import date, datetime


def _extract_equipment_fields(equipment):
    """Normalize dict or Equipment ORM object into plain values."""
    if isinstance(equipment, dict):
        return (
            equipment.get("equipment_code") or equipment.get("id"),
            equipment.get("name"),
            equipment.get("department"),
            equipment.get("status"),
            equipment.get("maintenance_date"),
        )
    return (
        equipment.equipment_code,
        equipment.name,
        equipment.department_name,
        equipment.status,
        equipment.maintenance_date,
    )


def _coerce_date(value):
    """Parse YYYY-MM-DD strings or pass through datetime.date objects."""
    if not value:
        return None
    if isinstance(value, datetime):
        return value.date()
    if isinstance(value, date):
        return value
    try:
        return datetime.strptime(str(value), "%Y-%m-%d").date()
    except ValueError:
        return None


def get_maintenance_alerts(equipment_list, today=None, within_days=7):
    """Build sorted maintenance alerts for overdue, due today, and due within N days."""
    alerts = []
    reference_day = today or date.today()
    window = max(int(within_days or 7), 1)

    for equipment in equipment_list:
        equipment_id, equipment_name, department_name, status, raw_date = _extract_equipment_fields(equipment)
        if status == "Retired":
            continue
        maintenance_day = _coerce_date(raw_date)
        if maintenance_day is None:
            continue

        days_difference = (maintenance_day - reference_day).days

        if days_difference < 0:
            overdue_days = abs(days_difference)
            alert_type = "overdue"
            message = f"Maintenance overdue by {overdue_days} day(s)."
            days_value = overdue_days
        elif days_difference == 0:
            alert_type = "today"
            message = "Maintenance is due today."
            days_value = 0
        elif days_difference <= window:
            alert_type = "soon"
            message = f"Maintenance due in {days_difference} day(s)."
            days_value = days_difference
        else:
            continue

        alerts.append(
            {
                "equipment_id": equipment_id,
                "equipment_name": equipment_name,
                "department": department_name,
                "maintenance_date": maintenance_day.isoformat(),
                "days": days_value,
                "days_offset": days_difference,
                "type": alert_type,
                "message": message,
            }
        )

    alerts.sort(key=lambda item: item["days_offset"])
    return alerts


def get_inventory_summary(equipment_list, maintenance_alerts):
    """Compute status and alert counts once for dashboard, report, and PDF export."""
    statuses = [
        e["status"] if isinstance(e, dict) else e.status
        for e in equipment_list
    ]
    return {
        "total_equipment": len(equipment_list),
        "available_count": sum(1 for s in statuses if s == "Available"),
        "in_use_count": sum(1 for s in statuses if s == "In Use"),
        "maintenance_count": sum(1 for s in statuses if s in {"Under Maintenance", "Maintenance"}),
        "out_of_service_count": sum(1 for s in statuses if s == "Out of Service"),
        "missing_count": sum(1 for s in statuses if s == "Missing"),
        "retired_count": sum(1 for s in statuses if s == "Retired"),
        "overdue_count": sum(1 for a in maintenance_alerts if a["type"] == "overdue"),
        "today_count": sum(1 for a in maintenance_alerts if a["type"] == "today"),
        "soon_count": sum(1 for a in maintenance_alerts if a["type"] == "soon"),
        "total_alerts": len(maintenance_alerts),
    }


CALIBRATION_ALERT_WINDOW_DAYS = 30
WARRANTY_ALERT_WINDOW_DAYS = 30


def get_calibration_alerts(equipment_list, today=None, within_days=CALIBRATION_ALERT_WINDOW_DAYS):
    """Build sorted calibration alerts for overdue, due today, and upcoming calibrations."""
    alerts = []
    reference_day = today or date.today()
    window = max(int(within_days or CALIBRATION_ALERT_WINDOW_DAYS), 1)

    for equipment in equipment_list:
        if isinstance(equipment, dict):
            equipment_id = equipment.get("equipment_code") or equipment.get("id")
            equipment_name = equipment.get("name")
            department_name = equipment.get("department")
            status = equipment.get("status")
            raw_date = equipment.get("next_calibration_date")
        else:
            equipment_id = equipment.equipment_code
            equipment_name = equipment.name
            department_name = equipment.department_name
            status = equipment.status
            raw_date = equipment.next_calibration_date

        if status == "Retired":
            continue
        due_day = _coerce_date(raw_date)
        if due_day is None:
            continue

        days_difference = (due_day - reference_day).days
        if days_difference < 0:
            overdue_days = abs(days_difference)
            alert_type = "overdue"
            message = f"Calibration overdue by {overdue_days} day(s)."
            days_value = overdue_days
        elif days_difference == 0:
            alert_type = "today"
            message = "Calibration is due today."
            days_value = 0
        elif days_difference <= window:
            alert_type = "soon"
            message = f"Calibration due in {days_difference} day(s)."
            days_value = days_difference
        else:
            continue

        alerts.append(
            {
                "equipment_id": equipment_id,
                "equipment_name": equipment_name,
                "department": department_name,
                "calibration_date": due_day.isoformat(),
                "days": days_value,
                "days_offset": days_difference,
                "type": alert_type,
                "message": message,
            }
        )

    alerts.sort(key=lambda item: item["days_offset"])
    return alerts


def get_calibration_summary_and_alerts(
    equipment_list,
    today=None,
    within_days=CALIBRATION_ALERT_WINDOW_DAYS,
):
    """Centralized calibration alert list and breakdown counts across identical criteria."""
    window = max(int(within_days or CALIBRATION_ALERT_WINDOW_DAYS), 1)
    alerts = get_calibration_alerts(equipment_list, today=today, within_days=window)
    overdue_count = sum(1 for a in alerts if a["days_offset"] < 0)
    today_count = sum(1 for a in alerts if a["days_offset"] == 0)
    due_soon_count = sum(1 for a in alerts if a["days_offset"] > 0)
    upcoming_count = today_count + due_soon_count
    return {
        "alerts": alerts,
        "overdue_count": overdue_count,
        "today_count": today_count,
        "due_soon_count": due_soon_count,
        "upcoming_count": upcoming_count,
        "total_count": len(alerts),
        "window_days": window,
    }


def get_warranty_alerts(equipment_list, today=None, within_days=30):
    """Build sorted alerts for expired or expiring-soon equipment warranties."""
    alerts = []
    reference_day = today or date.today()
    window = max(int(within_days or 30), 1)

    for equipment in equipment_list:
        if isinstance(equipment, dict):
            equipment_id = equipment.get("equipment_code") or equipment.get("id")
            equipment_name = equipment.get("name")
            department_name = equipment.get("department")
            status = equipment.get("status")
            raw_date = equipment.get("warranty_expiry_date")
        else:
            equipment_id = equipment.equipment_code
            equipment_name = equipment.name
            department_name = equipment.department_name
            status = equipment.status
            raw_date = equipment.warranty_expiry_date

        if status == "Retired":
            continue
        exp_day = _coerce_date(raw_date)
        if exp_day is None:
            continue

        days_difference = (exp_day - reference_day).days
        if days_difference < 0:
            alert_type = "expired"
            message = f"Warranty expired {abs(days_difference)} day(s) ago ({exp_day.isoformat()})."
            days_value = abs(days_difference)
        elif days_difference <= window:
            alert_type = "soon"
            message = f"Warranty expires in {days_difference} day(s) ({exp_day.isoformat()})."
            days_value = days_difference
        else:
            continue

        alerts.append(
            {
                "equipment_id": equipment_id,
                "equipment_name": equipment_name,
                "department": department_name,
                "warranty_expiry_date": exp_day.isoformat(),
                "days": days_value,
                "days_offset": days_difference,
                "type": alert_type,
                "message": message,
            }
        )

    alerts.sort(key=lambda item: item["days_offset"])
    return alerts


def get_work_order_alerts(work_orders, today=None, within_days=7):
    """Build alerts for open/active work orders that are overdue or due soon."""
    alerts = []
    reference_day = today or date.today()
    window = max(int(within_days or 7), 1)

    for wo in work_orders:
        if wo.status in {"Completed", "Cancelled"} or not wo.due_date:
            continue
        diff = (wo.due_date - reference_day).days
        if diff < 0:
            alert_type = "overdue"
            msg = f"Work order {wo.work_order_number} overdue by {abs(diff)} day(s)."
        elif diff == 0:
            alert_type = "today"
            msg = f"Work order {wo.work_order_number} is due today."
        elif diff <= window:
            alert_type = "soon"
            msg = f"Work order {wo.work_order_number} due in {diff} day(s)."
        else:
            continue

        alerts.append(
            {
                "work_order_id": wo.id,
                "work_order_number": wo.work_order_number,
                "equipment_id": wo.equipment.equipment_code if wo.equipment else "",
                "equipment_name": wo.equipment.name if wo.equipment else "",
                "due_date": wo.due_date.isoformat(),
                "days_offset": diff,
                "type": alert_type,
                "message": msg,
            }
        )

    alerts.sort(key=lambda item: item["days_offset"])
    return alerts


def sync_automatic_notifications(equipment_list, within_maint_days=7, within_cal_days=14, within_warranty_days=30):
    """Persist deduplicated unread Notification records for maintenance, calibration & warranty expiry."""
    from extensions import db
    from models import Notification, Role, User
    from security import ROLE_BIOMEDICAL_ENGINEER, ROLE_HOSPITAL_ADMIN

    if not equipment_list:
        return 0

    maint_alerts = get_maintenance_alerts(equipment_list, within_days=within_maint_days)
    cal_alerts = get_calibration_alerts(equipment_list, within_days=within_cal_days)
    warranty_alerts = get_warranty_alerts(equipment_list, within_days=within_warranty_days)
    if not maint_alerts and not cal_alerts and not warranty_alerts:
        return 0

    eq_by_code = {eq.equipment_code: eq for eq in equipment_list if hasattr(eq, "equipment_code")}
    hospital_ids = {eq.hospital_id for eq in eq_by_code.values() if eq.hospital_id is not None}
    if not hospital_ids:
        return 0

    target_users = db.session.execute(
        db.select(User)
        .join(Role)
        .filter(
            User.is_active.is_(True),
            User.hospital_id.in_(hospital_ids),
            Role.name.in_([ROLE_HOSPITAL_ADMIN, ROLE_BIOMEDICAL_ENGINEER]),
        )
    ).scalars().all()
    if not target_users:
        return 0

    users_by_hosp = {}
    for u in target_users:
        users_by_hosp.setdefault(u.hospital_id, []).append(u)

    existing_keys = set(
        db.session.execute(
            db.select(
                Notification.user_id,
                Notification.equipment_id,
                Notification.notification_type,
                Notification.title,
            )
        ).all()
    )

    created = 0
    alert_specs = (
        [
            ("MAINTENANCE_DUE", a["equipment_id"], f"Maintenance {a['type'].upper()}: {a['equipment_id']} ({a['maintenance_date']})", a["message"])
            for a in maint_alerts
        ]
        + [
            ("CALIBRATION_DUE", a["equipment_id"], f"Calibration {a['type'].upper()}: {a['equipment_id']} ({a['calibration_date']})", a["message"])
            for a in cal_alerts
        ]
        + [
            ("WARRANTY_EXPIRY", a["equipment_id"], f"Warranty {a['type'].upper()}: {a['equipment_id']} ({a['warranty_expiry_date']})", a["message"])
            for a in warranty_alerts
        ]
    )

    for ntype, eq_code, title, msg in alert_specs:
        eq = eq_by_code.get(eq_code)
        if not eq:
            continue
        for u in users_by_hosp.get(eq.hospital_id, []):
            key = (u.id, eq.id, ntype, title[:200])
            if key in existing_keys:
                continue
            db.session.add(
                Notification(
                    user_id=u.id,
                    equipment_id=eq.id,
                    notification_type=ntype,
                    title=title[:200],
                    message=msg,
                    is_read=False,
                )
            )
            existing_keys.add(key)
            created += 1

    if created:
        db.session.commit()
    return created


def notify_work_order_assigned(work_order, equipment=None):
    """Create a notification for the technician/engineer assigned to a work order."""
    from extensions import db
    from models import Notification

    if not work_order or not work_order.assigned_to_user_id:
        return None
    eq = equipment or work_order.equipment
    eq_label = f"{eq.equipment_code} ({eq.name})" if eq else f"Equipment #{work_order.equipment_id}"
    due_str = f" — due {work_order.due_date.isoformat()}" if work_order.due_date else ""
    title = f"Work Order Assigned: {work_order.work_order_number}"[:200]
    message = f"{work_order.maintenance_type} job '{work_order.title}' ({work_order.priority} priority) on {eq_label}{due_str}."

    existing = db.session.execute(
        db.select(Notification.id).filter_by(
            user_id=work_order.assigned_to_user_id,
            equipment_id=work_order.equipment_id,
            notification_type="WORK_ORDER_ASSIGNED",
            title=title,
            is_read=False,
        )
    ).scalar_one_or_none()
    if existing is not None:
        return None

    notif = Notification(
        user_id=work_order.assigned_to_user_id,
        equipment_id=work_order.equipment_id,
        notification_type="WORK_ORDER_ASSIGNED",
        title=title,
        message=message,
        is_read=False,
    )
    db.session.add(notif)
    return notif


def get_inventory_alerts(items, today=None, expiry_within_days=30):
    """Compute low-stock, expired, and expiring-soon alerts for active inventory items."""
    reference_day = today or date.today()
    window = max(int(expiry_within_days or 30), 1)
    low_stock = []
    expired = []
    expiring_soon = []

    for item in items:
        if hasattr(item, "is_active") and not item.is_active:
            continue
        threshold = max(int(item.reorder_level or 0), int(item.minimum_stock or 0))
        if item.quantity <= threshold:
            severity = "critical" if item.quantity <= int(item.minimum_stock or 0) else "low"
            low_stock.append(
                {
                    "item_id": item.id,
                    "sku": item.sku,
                    "name": item.name,
                    "quantity": item.quantity,
                    "unit": item.unit,
                    "minimum_stock": item.minimum_stock,
                    "reorder_level": item.reorder_level,
                    "severity": severity,
                    "message": f"{item.sku} ({item.name}) stock is {item.quantity} {item.unit}(s) (reorder at {threshold}).",
                }
            )

        if item.expiry_date:
            diff = (item.expiry_date - reference_day).days
            if diff < 0:
                expired.append(
                    {
                        "item_id": item.id,
                        "sku": item.sku,
                        "name": item.name,
                        "expiry_date": item.expiry_date.isoformat(),
                        "days": abs(diff),
                        "message": f"{item.sku} ({item.name}) expired {abs(diff)} day(s) ago on {item.expiry_date.isoformat()}.",
                    }
                )
            elif diff <= window:
                expiring_soon.append(
                    {
                        "item_id": item.id,
                        "sku": item.sku,
                        "name": item.name,
                        "expiry_date": item.expiry_date.isoformat(),
                        "days": diff,
                        "message": f"{item.sku} ({item.name}) expires in {diff} day(s) ({item.expiry_date.isoformat()}).",
                    }
                )

    low_stock.sort(key=lambda x: x["quantity"])
    expired.sort(key=lambda x: x["expiry_date"])
    expiring_soon.sort(key=lambda x: x["expiry_date"])
    return {
        "low_stock": low_stock,
        "expired": expired,
        "expiring_soon": expiring_soon,
        "total_alerts": len(low_stock) + len(expired) + len(expiring_soon),
    }


def sync_inventory_notifications(items):
    """Persist deduplicated unread Notification records for low stock & expiry alerts."""
    from extensions import db
    from models import Notification, Role, User
    from security import ROLE_BIOMEDICAL_ENGINEER, ROLE_HOSPITAL_ADMIN

    if not items:
        return 0
    alerts = get_inventory_alerts(items)
    if alerts["total_alerts"] == 0:
        return 0

    by_id = {it.id: it for it in items}
    hospital_ids = {it.hospital_id for it in items if it.hospital_id is not None}
    if not hospital_ids:
        return 0

    target_users = db.session.execute(
        db.select(User)
        .join(Role)
        .filter(
            User.is_active.is_(True),
            User.hospital_id.in_(hospital_ids),
            Role.name.in_([ROLE_HOSPITAL_ADMIN, ROLE_BIOMEDICAL_ENGINEER]),
        )
    ).scalars().all()
    if not target_users:
        return 0

    users_by_hosp = {}
    for u in target_users:
        users_by_hosp.setdefault(u.hospital_id, []).append(u)

    existing_keys = set(
        db.session.execute(
            db.select(
                Notification.user_id,
                Notification.notification_type,
                Notification.title,
            )
        ).all()
    )

    specs = (
        [("LOW_STOCK", a["item_id"], f"Low Stock: {a['sku']} ({a['quantity']} left)", a["message"]) for a in alerts["low_stock"]]
        + [("INVENTORY_EXPIRY", a["item_id"], f"Expired Item: {a['sku']} ({a['expiry_date']})", a["message"]) for a in alerts["expired"]]
        + [("INVENTORY_EXPIRY", a["item_id"], f"Expiring Soon: {a['sku']} ({a['expiry_date']})", a["message"]) for a in alerts["expiring_soon"]]
    )

    created = 0
    for ntype, item_id, title, msg in specs:
        it = by_id.get(item_id)
        if not it:
            continue
        for u in users_by_hosp.get(it.hospital_id, []):
            key = (u.id, ntype, title[:200])
            if key in existing_keys:
                continue
            db.session.add(
                Notification(
                    user_id=u.id,
                    notification_type=ntype,
                    title=title[:200],
                    message=msg,
                    is_read=False,
                )
            )
            existing_keys.add(key)
            created += 1

    if created:
        db.session.commit()
    return created
