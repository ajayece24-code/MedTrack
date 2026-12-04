"""Maintenance, Work Order Execution, Safety Inspection, Calibration & Service Report Blueprint."""

from datetime import date, datetime
from decimal import Decimal, InvalidOperation
from io import BytesIO
import secrets

from flask import (
    Blueprint,
    abort,
    current_app,
    flash,
    redirect,
    render_template,
    request,
    send_file,
    url_for,
)
from flask_login import current_user, login_required
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import joinedload

from constants import (
    CALIBRATION_RESULTS,
    MAINTENANCE_FREQUENCIES,
    WORK_ORDER_PRIORITIES,
    WORK_ORDER_STATUSES,
    WORK_ORDER_TYPES,
)
from extensions import db
from models import (
    CalibrationRecord,
    Equipment,
    EquipmentHistory,
    MaintenanceDocument,
    MaintenanceRecord,
    MaintenanceWorkOrder,
    Notification,
    Role,
    User,
    utcnow,
)
from security import (
    PERM_CALIBRATION_MANAGE,
    PERM_EQUIPMENT_INSPECT,
    PERM_EQUIPMENT_READ,
    PERM_MAINTENANCE_WRITE,
    PERM_WORKORDERS_CLOSE,
    PERM_WORKORDERS_MANAGE,
    PERM_WORKORDERS_READ,
    PERM_WORKORDERS_UPDATE,
    ROLE_BIOMEDICAL_ENGINEER,
    ROLE_SUPER_ADMIN,
    ROLE_TECHNICIAN,
    ROLE_VIEWER,
    can_access_equipment,
    get_role_name,
    has_department_permission,
    has_permission,
    permission_required,
    record_security_audit,
    scope_equipment_query,
)
from services.alerts import (
    CALIBRATION_ALERT_WINDOW_DAYS,
    get_calibration_alerts,
    get_calibration_summary_and_alerts,
    get_maintenance_alerts,
    get_work_order_alerts,
    notify_work_order_assigned,
    sync_automatic_notifications,
)
from services.maintenance import (
    build_equipment_service_history_pdf,
    build_work_order_service_report_pdf,
    calculate_next_due_date,
    remove_protected_document,
    resolve_protected_document_path,
    save_protected_document,
)

maintenance_bp = Blueprint("maintenance", __name__)
FREQ_DAYS_MAP = dict(MAINTENANCE_FREQUENCIES)


def _parse_optional_date(raw_val):
    cleaned = (raw_val or "").strip()
    if not cleaned:
        return None
    return datetime.strptime(cleaned, "%Y-%m-%d").date()


def _parse_optional_cost(raw_val):
    cleaned = (raw_val or "").strip()
    if not cleaned:
        return None
    val = Decimal(cleaned)
    if val < 0:
        raise ValueError("Cost cannot be negative.")
    return val.quantize(Decimal("0.01"))


def _get_equipment_or_404(equipment_code):
    item = db.session.execute(
        db.select(Equipment)
        .options(
            joinedload(Equipment.department),
            joinedload(Equipment.location),
            joinedload(Equipment.hospital),
        )
        .filter_by(equipment_code=equipment_code)
    ).scalar_one_or_none()
    if item is None:
        abort(404)
    return item


def _require_equipment_access(item):
    if not can_access_equipment(current_user, item):
        try:
            record_security_audit(
                "ACCESS_DENIED",
                "Equipment",
                item.equipment_code,
                f"User '{current_user.username}' attempted unauthorized access to '{item.equipment_code}'.",
            )
            db.session.commit()
        except SQLAlchemyError:
            db.session.rollback()
        abort(403)


def _load_work_order_and_authorize(wo_id, require_write=False, require_close=False):
    wo = (
        db.session.execute(
            db.select(MaintenanceWorkOrder)
            .options(
                joinedload(MaintenanceWorkOrder.equipment).joinedload(Equipment.department),
                joinedload(MaintenanceWorkOrder.equipment).joinedload(Equipment.location),
                joinedload(MaintenanceWorkOrder.assigned_to_user),
                joinedload(MaintenanceWorkOrder.requested_by_user),
                joinedload(MaintenanceWorkOrder.closed_by_user),
                joinedload(MaintenanceWorkOrder.inspected_by_user),
                joinedload(MaintenanceWorkOrder.documents).joinedload(MaintenanceDocument.uploaded_by_user),
            )
            .filter_by(id=wo_id)
        )
        .unique()
        .scalar_one_or_none()
    )
    if wo is None:
        abort(404)

    role_name = get_role_name(current_user)
    if not can_access_equipment(current_user, wo.equipment):
        record_security_audit(
            "ACCESS_DENIED",
            "MaintenanceWorkOrder",
            wo.work_order_number,
            f"Unauthorized work order access attempt by '{current_user.username}'.",
        )
        db.session.commit()
        abort(403)

    if role_name == ROLE_TECHNICIAN and wo.assigned_to_user_id != current_user.id:
        record_security_audit(
            "ACCESS_DENIED",
            "MaintenanceWorkOrder",
            wo.work_order_number,
            f"Technician '{current_user.username}' attempted access to unassigned work order.",
        )
        db.session.commit()
        abort(403)

    if require_write and not has_permission(current_user, PERM_WORKORDERS_UPDATE):
        abort(403)

    if require_close and not has_permission(current_user, PERM_WORKORDERS_CLOSE):
        record_security_audit(
            "ACCESS_DENIED",
            "MaintenanceWorkOrder",
            wo.work_order_number,
            f"User '{current_user.username}' attempted unauthorized work order closure.",
        )
        db.session.commit()
        abort(403)

    return wo


def apply_work_order_completion(wo, actor_user, mark_operational=False):
    """Persist service history record, next due date, and safety-critical inspection state."""
    eq = wo.equipment
    completion_day = wo.completion_date or date.today()
    wo.completion_date = completion_day
    if wo.start_date is None:
        wo.start_date = completion_day
    if wo.completed_at is None:
        wo.completed_at = utcnow()
    wo.closed_by_user_id = actor_user.id

    next_due = calculate_next_due_date(
        completion_day,
        interval_days=wo.interval_days,
        fallback_days=eq.maintenance_frequency_days,
    )

    notes_text = (wo.service_description or wo.description or wo.title or "Maintenance completed").strip()
    existing_rec = db.session.execute(
        db.select(MaintenanceRecord).filter_by(work_order_id=wo.id)
    ).scalar_one_or_none()
    if existing_rec is None:
        # Respect unique constraint (equipment_id, maintenance_date, maintenance_notes)
        dup_rec = db.session.execute(
            db.select(MaintenanceRecord).filter_by(
                equipment_id=eq.id,
                maintenance_date=completion_day,
                maintenance_notes=notes_text,
            )
        ).scalar_one_or_none()
        if dup_rec is None:
            rec = MaintenanceRecord(
                equipment_id=eq.id,
                work_order_id=wo.id,
                performed_by_user_id=wo.assigned_to_user_id or actor_user.id,
                vendor_id=wo.vendor_id,
                maintenance_type=wo.maintenance_type or "Corrective",
                start_date=wo.start_date,
                completion_date=completion_day,
                maintenance_date=completion_day,
                next_due_date=next_due,
                maintenance_notes=notes_text,
                spare_parts_used=wo.spare_parts_used,
                cost=wo.service_cost,
            )
            db.session.add(rec)
            db.session.flush()
            for doc in wo.documents:
                if doc.maintenance_record_id is None:
                    doc.maintenance_record_id = rec.id
        else:
            dup_rec.work_order_id = wo.id
            dup_rec.spare_parts_used = wo.spare_parts_used or dup_rec.spare_parts_used
            dup_rec.cost = wo.service_cost if wo.service_cost is not None else dup_rec.cost
            dup_rec.next_due_date = next_due or dup_rec.next_due_date

    if eq.last_maintenance_date is None or completion_day >= eq.last_maintenance_date:
        eq.last_maintenance_date = completion_day
    if next_due is not None:
        eq.maintenance_date = next_due

    if eq.is_safety_critical:
        # Never automatically mark safety-critical equipment as operational.
        wo.inspection_required = True
        wo.inspection_status = "Pending Inspection"
        eq.safety_inspection_status = "Pending Inspection"
        if eq.status in {"Available", "In Use"}:
            eq.status = "Under Maintenance"
    else:
        if mark_operational and eq.status in {"Under Maintenance", "Out of Service"}:
            eq.status = "Available"

    summary_parts = [f"Completed {wo.maintenance_type.lower()} work order {wo.work_order_number}"]
    if next_due:
        summary_parts.append(f"next due {next_due.isoformat()}")
    if eq.is_safety_critical:
        summary_parts.append("pending authorized safety inspection")
    db.session.add(
        EquipmentHistory(
            equipment_id=eq.id,
            actor_user_id=actor_user.id,
            event_type="WORK_ORDER_COMPLETED",
            summary=", ".join(summary_parts)[:255],
            details=notes_text,
        )
    )


# --------------------------------------------------
# PREVENTIVE SCHEDULING & WORK ORDER DETAIL
# --------------------------------------------------


@maintenance_bp.route("/maintenance/schedule_pm", methods=["POST"])
@login_required
@permission_required(PERM_WORKORDERS_MANAGE)
def schedule_preventive_maintenance():
    eq_code = (request.form.get("equipment_code") or "").strip()
    title = (request.form.get("title") or "").strip() or "Scheduled Preventive Maintenance"
    priority = (request.form.get("priority") or "Medium").strip()
    raw_due = (request.form.get("due_date") or "").strip()
    frequency_label = (request.form.get("maintenance_frequency") or "").strip()
    raw_interval = request.form.get("interval_days", type=int)
    assigned_user_id = request.form.get("assigned_to_user_id", type=int) or None
    description = (request.form.get("description") or "").strip() or None

    item = _get_equipment_or_404(eq_code)
    _require_equipment_access(item)
    if item.status == "Retired":
        flash("Cannot schedule maintenance for retired equipment.", "warning")
        return redirect(url_for("work_orders")), 400

    if priority not in WORK_ORDER_PRIORITIES:
        flash("Invalid priority selected.", "danger")
        return redirect(url_for("work_orders")), 400

    try:
        due_date = _parse_optional_date(raw_due)
    except ValueError:
        flash("Due date must be in YYYY-MM-DD format.", "danger")
        return redirect(url_for("work_orders")), 400

    if due_date is None:
        flash("Scheduled preventive maintenance date is required.", "danger")
        return redirect(url_for("work_orders")), 400

    interval_days = raw_interval
    if frequency_label and frequency_label in FREQ_DAYS_MAP:
        interval_days = FREQ_DAYS_MAP[frequency_label] or interval_days
        item.maintenance_frequency = frequency_label
        item.maintenance_frequency_days = FREQ_DAYS_MAP[frequency_label]
    elif interval_days and interval_days > 0:
        item.maintenance_frequency_days = interval_days

    if assigned_user_id:
        tech = db.session.get(User, assigned_user_id)
        if tech is None or not tech.is_active or (
            get_role_name(current_user) != ROLE_SUPER_ADMIN
            and tech.hospital_id is not None
            and tech.hospital_id != item.hospital_id
        ):
            flash("Invalid technician selected for this hospital.", "danger")
            return redirect(url_for("work_orders")), 400

    wo_number = f"PM-{datetime.now().strftime('%Y%m%d')}-{secrets.token_hex(3).upper()}"
    try:
        wo = MaintenanceWorkOrder(
            work_order_number=wo_number,
            equipment_id=item.id,
            requested_by_user_id=current_user.id,
            assigned_to_user_id=assigned_user_id,
            maintenance_type="Preventive",
            title=title,
            description=description,
            priority=priority,
            status="Assigned" if assigned_user_id else "Open",
            interval_days=interval_days or item.maintenance_frequency_days,
            due_date=due_date,
        )
        db.session.add(wo)
        db.session.flush()
        notify_work_order_assigned(wo, equipment=item)
        item.maintenance_date = due_date
        db.session.add(
            EquipmentHistory(
                equipment_id=item.id,
                actor_user_id=current_user.id,
                event_type="PM_SCHEDULED",
                summary=f"Scheduled preventive maintenance {wo_number} for {due_date.isoformat()}.",
                details=description,
            )
        )
        record_security_audit(
            "CREATE",
            "MaintenanceWorkOrder",
            wo_number,
            f"Scheduled preventive maintenance '{title}' due {due_date.isoformat()} for '{item.equipment_code}'.",
        )
        db.session.commit()
    except SQLAlchemyError:
        db.session.rollback()
        flash("Unable to schedule preventive maintenance.", "danger")
        return redirect(url_for("work_orders")), 500

    flash(f"Preventive maintenance '{wo_number}' scheduled for {due_date.isoformat()}.", "success")
    return redirect(url_for("maintenance.work_order_detail", wo_id=wo.id))


@maintenance_bp.route("/work_orders/<int:wo_id>", methods=["GET", "POST"])
@login_required
@permission_required(PERM_WORKORDERS_READ)
def work_order_detail(wo_id):
    wo = _load_work_order_and_authorize(wo_id, require_write=False)
    role_name = get_role_name(current_user)

    if request.method == "POST":
        if not has_permission(current_user, PERM_WORKORDERS_UPDATE):
            abort(403)
        if role_name == ROLE_TECHNICIAN and wo.assigned_to_user_id != current_user.id:
            abort(403)

        new_status = (request.form.get("status") or wo.status).strip()
        if new_status not in WORK_ORDER_STATUSES:
            flash("Invalid work order status.", "danger")
            return redirect(url_for("maintenance.work_order_detail", wo_id=wo.id)), 400

        if new_status in {"Completed", "Cancelled"} and not has_permission(current_user, PERM_WORKORDERS_CLOSE):
            record_security_audit(
                "ACCESS_DENIED",
                "MaintenanceWorkOrder",
                wo.work_order_number,
                f"Unauthorized closure attempt by '{current_user.username}'.",
            )
            db.session.commit()
            abort(403)

        try:
            start_date = _parse_optional_date(request.form.get("start_date"))
            completion_date = _parse_optional_date(request.form.get("completion_date"))
        except ValueError:
            flash("Start and completion dates must be in YYYY-MM-DD format.", "danger")
            return redirect(url_for("maintenance.work_order_detail", wo_id=wo.id)), 400

        if start_date and completion_date and completion_date < start_date:
            flash("Completion date cannot precede start date.", "danger")
            return redirect(url_for("maintenance.work_order_detail", wo_id=wo.id)), 400

        try:
            service_cost = _parse_optional_cost(request.form.get("service_cost"))
        except (InvalidOperation, ValueError):
            flash("Service cost must be a valid non-negative number.", "danger")
            return redirect(url_for("maintenance.work_order_detail", wo_id=wo.id)), 400

        service_description = (request.form.get("service_description") or "").strip() or None
        spare_parts_used = (request.form.get("spare_parts_used") or "").strip() or None

        if has_permission(current_user, PERM_WORKORDERS_MANAGE):
            new_priority = (request.form.get("priority") or wo.priority).strip()
            if new_priority in WORK_ORDER_PRIORITIES:
                wo.priority = new_priority
            raw_assign = (request.form.get("assigned_to_user_id") or "").strip()
            if raw_assign == "":
                if "assigned_to_user_id" in request.form:
                    wo.assigned_to_user_id = None
            else:
                try:
                    tech_id = int(raw_assign)
                except ValueError:
                    tech_id = None
                tech = db.session.get(User, tech_id) if tech_id else None
                if tech and tech.is_active and (
                    role_name == ROLE_SUPER_ADMIN
                    or tech.hospital_id is None
                    or tech.hospital_id == wo.equipment.hospital_id
                ):
                    prev_assign = wo.assigned_to_user_id
                    wo.assigned_to_user_id = tech.id
                    if wo.status == "Open" and new_status == "Open":
                        new_status = "Assigned"
                    if prev_assign != tech.id:
                        notify_work_order_assigned(wo, equipment=wo.equipment)
            try:
                due_override = _parse_optional_date(request.form.get("due_date"))
                if "due_date" in request.form:
                    wo.due_date = due_override
            except ValueError:
                flash("Due date must be in YYYY-MM-DD format.", "danger")
                return redirect(url_for("maintenance.work_order_detail", wo_id=wo.id)), 400
            raw_interval = request.form.get("interval_days", type=int)
            if raw_interval and raw_interval > 0:
                wo.interval_days = raw_interval

        try:
            if start_date is not None:
                wo.start_date = start_date
            elif new_status == "In Progress" and wo.start_date is None:
                wo.start_date = date.today()
            if completion_date is not None:
                wo.completion_date = completion_date

            wo.service_description = service_description
            wo.spare_parts_used = spare_parts_used
            wo.service_cost = service_cost
            wo.status = new_status

            if new_status == "Completed":
                mark_operational = request.form.get("mark_operational") == "1"
                apply_work_order_completion(wo, current_user, mark_operational=mark_operational)
            elif new_status == "Cancelled":
                wo.closed_by_user_id = current_user.id
                db.session.add(
                    EquipmentHistory(
                        equipment_id=wo.equipment_id,
                        actor_user_id=current_user.id,
                        event_type="WORK_ORDER_CANCELLED",
                        summary=f"Work order {wo.work_order_number} cancelled.",
                    )
                )

            record_security_audit(
                "UPDATE",
                "MaintenanceWorkOrder",
                wo.work_order_number,
                f"Updated work order {wo.work_order_number} (status={wo.status}).",
            )
            db.session.commit()
        except SQLAlchemyError:
            db.session.rollback()
            flash("Unable to update work order.", "danger")
            return redirect(url_for("maintenance.work_order_detail", wo_id=wo.id)), 500

        flash(f"Work order '{wo.work_order_number}' updated ({wo.status}).", "success")
        return redirect(url_for("maintenance.work_order_detail", wo_id=wo.id))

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
        "work_order_detail.html",
        wo=wo,
        equipment=wo.equipment,
        technicians=technicians,
        can_close=has_permission(current_user, PERM_WORKORDERS_CLOSE),
        can_inspect=has_permission(current_user, PERM_EQUIPMENT_INSPECT),
        can_manage=has_permission(current_user, PERM_WORKORDERS_MANAGE),
        can_update=has_permission(current_user, PERM_WORKORDERS_UPDATE),
    )


@maintenance_bp.route("/work_orders/<int:wo_id>/documents", methods=["POST"])
@login_required
@permission_required(PERM_WORKORDERS_UPDATE)
def upload_work_order_document(wo_id):
    wo = _load_work_order_and_authorize(wo_id, require_write=True)
    notes = (request.form.get("doc_notes") or "").strip() or None
    file_storage = request.files.get("document_file")

    private_root = current_app.config.get("PRIVATE_UPLOAD_ROOT") or current_app.instance_path
    orig_name, rel_path, content_type, file_size, err = save_protected_document(
        file_storage,
        private_root,
        subdir="maintenance_docs",
    )
    if err:
        flash(err, "danger")
        return redirect(url_for("maintenance.work_order_detail", wo_id=wo.id)), 400

    try:
        doc = MaintenanceDocument(
            equipment_id=wo.equipment_id,
            work_order_id=wo.id,
            uploaded_by_user_id=current_user.id,
            file_name=orig_name,
            stored_path=rel_path,
            content_type=content_type,
            file_size=file_size,
            notes=notes,
        )
        db.session.add(doc)
        db.session.add(
            EquipmentHistory(
                equipment_id=wo.equipment_id,
                actor_user_id=current_user.id,
                event_type="DOCUMENT_ATTACHED",
                summary=f"Attached maintenance document '{orig_name}' to {wo.work_order_number}.",
                details=notes,
            )
        )
        record_security_audit(
            "UPLOAD",
            "MaintenanceDocument",
            wo.work_order_number,
            f"Attached document '{orig_name}' to work order {wo.work_order_number}.",
        )
        db.session.commit()
    except SQLAlchemyError:
        db.session.rollback()
        remove_protected_document(rel_path, private_root)
        flash("Database error while saving document.", "danger")
        return redirect(url_for("maintenance.work_order_detail", wo_id=wo.id)), 500

    flash(f"Document '{orig_name}' attached.", "success")
    return redirect(url_for("maintenance.work_order_detail", wo_id=wo.id))


@maintenance_bp.route("/maintenance/documents/<int:doc_id>/download")
@login_required
@permission_required(PERM_EQUIPMENT_READ)
def download_maintenance_document(doc_id):
    doc = db.session.execute(
        db.select(MaintenanceDocument)
        .options(joinedload(MaintenanceDocument.equipment))
        .filter_by(id=doc_id)
    ).scalar_one_or_none()
    if doc is None:
        abort(404)
    _require_equipment_access(doc.equipment)

    private_root = current_app.config.get("PRIVATE_UPLOAD_ROOT") or current_app.instance_path
    abs_path = resolve_protected_document_path(doc.stored_path, private_root)
    if abs_path is None:
        abs_path = resolve_protected_document_path(doc.stored_path, current_app.instance_path)
    if abs_path is None:
        abort(404)

    return send_file(
        BytesIO(abs_path.read_bytes()),
        mimetype=doc.content_type or "application/octet-stream",
        as_attachment=True,
        download_name=doc.file_name,
    )


# --------------------------------------------------
# SAFETY-CRITICAL POST-MAINTENANCE INSPECTION APPROVAL
# --------------------------------------------------


@maintenance_bp.route("/equipment/<equipment_id>/safety_inspection", methods=["POST"])
@login_required
@permission_required(PERM_EQUIPMENT_INSPECT)
def safety_inspection(equipment_id):
    item = _get_equipment_or_404(equipment_id)
    _require_equipment_access(item)
    if not has_department_permission(current_user, item.department_id, "edit_equipment"):
        abort(403)

    decision = (request.form.get("decision") or "").strip()
    notes = (request.form.get("inspection_notes") or "").strip() or None
    target_status = (request.form.get("target_status") or "Available").strip()
    wo_id = request.form.get("work_order_id", type=int)

    if decision not in {"Approved", "Rejected"}:
        flash("Valid inspection decision (Approved or Rejected) is required.", "danger")
        return redirect(url_for("equipment_details", equipment_id=item.equipment_code)), 400

    if decision == "Rejected" and not notes:
        flash("Inspection notes are required when rejecting safety clearance.", "danger")
        return redirect(url_for("equipment_details", equipment_id=item.equipment_code)), 400

    if target_status not in {"Available", "In Use"}:
        target_status = "Available"

    now = utcnow()
    try:
        item.safety_inspection_status = decision
        item.last_inspection_by_user_id = current_user.id
        item.last_inspection_at = now
        item.last_inspection_notes = notes
        if decision == "Approved":
            item.status = target_status
            ev_type = "SAFETY_INSPECTION_APPROVED"
            ev_summary = f"Safety inspection approved by '{current_user.username}'; status set to {target_status}."
        else:
            item.status = "Out of Service"
            ev_type = "SAFETY_INSPECTION_REJECTED"
            ev_summary = f"Safety inspection rejected by '{current_user.username}'; asset marked Out of Service."

        pending_wos = db.session.execute(
            db.select(MaintenanceWorkOrder).filter_by(
                equipment_id=item.id,
                inspection_status="Pending Inspection",
            )
        ).scalars().all()
        for wo in pending_wos:
            wo.inspection_status = decision
            wo.inspected_by_user_id = current_user.id
            wo.inspected_at = now
            wo.inspection_notes = notes

        db.session.add(
            EquipmentHistory(
                equipment_id=item.id,
                actor_user_id=current_user.id,
                event_type=ev_type,
                summary=ev_summary[:255],
                details=notes,
            )
        )
        record_security_audit("INSPECT", "Equipment", item.equipment_code, ev_summary)
        db.session.commit()
    except SQLAlchemyError:
        db.session.rollback()
        flash("Database error while recording safety inspection.", "danger")
        return redirect(url_for("equipment_details", equipment_id=item.equipment_code)), 500

    flash(f"Safety inspection recorded: {decision}.", "success" if decision == "Approved" else "warning")
    if wo_id:
        return redirect(url_for("maintenance.work_order_detail", wo_id=wo_id))
    return redirect(url_for("equipment_details", equipment_id=item.equipment_code))


# --------------------------------------------------
# PRINTABLE SERVICE REPORTS (HTML & PDF)
# --------------------------------------------------


@maintenance_bp.route("/work_orders/<int:wo_id>/service_report")
@login_required
@permission_required(PERM_WORKORDERS_READ)
def work_order_service_report(wo_id):
    wo = _load_work_order_and_authorize(wo_id)
    return render_template(
        "service_report.html",
        wo=wo,
        equipment=wo.equipment,
        generated_at=datetime.now().strftime("%Y-%m-%d %H:%M"),
    )


@maintenance_bp.route("/work_orders/<int:wo_id>/service_report.pdf")
@login_required
@permission_required(PERM_WORKORDERS_READ)
def work_order_service_report_pdf(wo_id):
    wo = _load_work_order_and_authorize(wo_id)
    pdf_buf = build_work_order_service_report_pdf(wo)
    return send_file(
        pdf_buf,
        mimetype="application/pdf",
        as_attachment=True,
        download_name=f"{wo.work_order_number}_service_report.pdf",
    )


@maintenance_bp.route("/equipment/<equipment_id>/service_report")
@login_required
@permission_required(PERM_EQUIPMENT_READ)
def equipment_service_report(equipment_id):
    item = _get_equipment_or_404(equipment_id)
    _require_equipment_access(item)
    maint_records = db.session.execute(
        db.select(MaintenanceRecord)
        .options(joinedload(MaintenanceRecord.performed_by_user))
        .filter_by(equipment_id=item.id)
        .order_by(MaintenanceRecord.maintenance_date.desc(), MaintenanceRecord.id.desc())
    ).scalars().all()
    cal_records = db.session.execute(
        db.select(CalibrationRecord)
        .options(joinedload(CalibrationRecord.performed_by_user))
        .filter_by(equipment_id=item.id)
        .order_by(CalibrationRecord.calibration_date.desc(), CalibrationRecord.id.desc())
    ).scalars().all()
    wos = db.session.execute(
        db.select(MaintenanceWorkOrder)
        .options(joinedload(MaintenanceWorkOrder.assigned_to_user))
        .filter_by(equipment_id=item.id)
        .order_by(MaintenanceWorkOrder.id.desc())
    ).scalars().all()
    return render_template(
        "equipment_service_report.html",
        equipment=item,
        maintenance_records=maint_records,
        calibration_records=cal_records,
        work_orders=wos,
        generated_at=datetime.now().strftime("%Y-%m-%d %H:%M"),
    )


@maintenance_bp.route("/equipment/<equipment_id>/service_report.pdf")
@login_required
@permission_required(PERM_EQUIPMENT_READ)
def equipment_service_report_pdf(equipment_id):
    item = _get_equipment_or_404(equipment_id)
    _require_equipment_access(item)
    maint_records = db.session.execute(
        db.select(MaintenanceRecord)
        .options(joinedload(MaintenanceRecord.performed_by_user))
        .filter_by(equipment_id=item.id)
        .order_by(MaintenanceRecord.maintenance_date.desc(), MaintenanceRecord.id.desc())
    ).scalars().all()
    cal_records = db.session.execute(
        db.select(CalibrationRecord)
        .options(joinedload(CalibrationRecord.performed_by_user))
        .filter_by(equipment_id=item.id)
        .order_by(CalibrationRecord.calibration_date.desc(), CalibrationRecord.id.desc())
    ).scalars().all()
    wos = db.session.execute(
        db.select(MaintenanceWorkOrder)
        .options(joinedload(MaintenanceWorkOrder.assigned_to_user))
        .filter_by(equipment_id=item.id)
        .order_by(MaintenanceWorkOrder.id.desc())
    ).scalars().all()
    pdf_buf = build_equipment_service_history_pdf(item, maint_records, cal_records, wos)
    return send_file(
        pdf_buf,
        mimetype="application/pdf",
        as_attachment=True,
        download_name=f"{item.equipment_code}_service_history.pdf",
    )


# --------------------------------------------------
# CALIBRATION MANAGEMENT & CERTIFICATE DOWNLOADS
# --------------------------------------------------


@maintenance_bp.route("/calibrations")
@login_required
@permission_required(PERM_EQUIPMENT_READ)
def calibrations():
    scoped_eq = db.session.execute(
        scope_equipment_query(
            db.select(Equipment)
            .options(joinedload(Equipment.department))
            .order_by(Equipment.equipment_code),
            current_user,
        )
    ).scalars().all()
    if get_role_name(current_user) != ROLE_VIEWER:
        sync_automatic_notifications(scoped_eq)
    cal_summary = get_calibration_summary_and_alerts(
        scoped_eq, within_days=CALIBRATION_ALERT_WINDOW_DAYS
    )
    calibration_alerts = cal_summary["alerts"]
    maintenance_alerts = get_maintenance_alerts(scoped_eq, within_days=7)

    alert_filter = (request.args.get("alert_filter") or "all").strip().lower()
    cal_search = (request.args.get("q") or "").strip()
    filtered_calibration_alerts = calibration_alerts
    if alert_filter == "overdue":
        filtered_calibration_alerts = [a for a in filtered_calibration_alerts if a["type"] == "overdue"]
    elif alert_filter == "upcoming":
        filtered_calibration_alerts = [a for a in filtered_calibration_alerts if a["days_offset"] >= 0]
    elif alert_filter == "today":
        filtered_calibration_alerts = [a for a in filtered_calibration_alerts if a["type"] == "today"]
    if cal_search:
        q_lower = cal_search.lower()
        filtered_calibration_alerts = [
            a
            for a in filtered_calibration_alerts
            if q_lower in (a.get("equipment_id") or "").lower()
            or q_lower in (a.get("equipment_name") or "").lower()
            or q_lower in (a.get("department") or "").lower()
        ]

    tracked_cal_count = sum(
        1 for eq in scoped_eq if eq.status != "Retired" and eq.next_calibration_date is not None
    )
    compliant_cal_count = max(tracked_cal_count - cal_summary["total_count"], 0)

    scoped_ids = [eq.id for eq in scoped_eq]
    cal_query = (
        db.select(CalibrationRecord)
        .join(Equipment)
        .options(
            joinedload(CalibrationRecord.equipment).joinedload(Equipment.department),
            joinedload(CalibrationRecord.performed_by_user),
        )
        .order_by(CalibrationRecord.calibration_date.desc(), CalibrationRecord.id.desc())
    )
    if scoped_ids:
        cal_query = cal_query.filter(CalibrationRecord.equipment_id.in_(scoped_ids))
    else:
        cal_query = cal_query.filter(False)
    if cal_search:
        pat = f"%{cal_search}%"
        cal_query = cal_query.filter(
            or_(
                Equipment.equipment_code.ilike(pat),
                Equipment.name.ilike(pat),
                CalibrationRecord.certificate_number.ilike(pat),
                CalibrationRecord.technician_name.ilike(pat),
            )
        )
    cal_records = db.session.execute(cal_query.limit(50)).scalars().all()

    technicians = []
    if has_permission(current_user, PERM_CALIBRATION_MANAGE):
        role_name = get_role_name(current_user)
        tech_query = (
            db.select(User)
            .join(Role)
            .filter(
                Role.name.in_([ROLE_BIOMEDICAL_ENGINEER, ROLE_TECHNICIAN]),
                User.is_active.is_(True),
            )
        )
        if role_name != ROLE_SUPER_ADMIN and current_user.hospital_id is not None:
            tech_query = tech_query.filter(User.hospital_id == current_user.hospital_id)
        technicians = db.session.execute(tech_query.order_by(User.username)).scalars().all()

    return render_template(
        "calibrations.html",
        equipment_options=scoped_eq,
        calibration_records=cal_records,
        calibration_alerts=calibration_alerts,
        filtered_calibration_alerts=filtered_calibration_alerts,
        cal_summary=cal_summary,
        tracked_cal_count=tracked_cal_count,
        compliant_cal_count=compliant_cal_count,
        alert_filter=alert_filter,
        cal_search=cal_search,
        maintenance_alerts=maintenance_alerts,
        technicians=technicians,
        can_manage_calibration=has_permission(current_user, PERM_CALIBRATION_MANAGE),
    )


@maintenance_bp.route("/calibrations/schedule", methods=["POST"])
@login_required
@permission_required(PERM_CALIBRATION_MANAGE)
def schedule_calibration():
    eq_code = (request.form.get("equipment_code") or "").strip()
    freq_label = (request.form.get("calibration_frequency") or "").strip()
    raw_due = (request.form.get("next_calibration_date") or "").strip()
    technician_name = (request.form.get("technician_name") or "").strip() or None
    notes = (request.form.get("notes") or "").strip() or None

    item = _get_equipment_or_404(eq_code)
    _require_equipment_access(item)
    if item.status == "Retired":
        flash("Cannot schedule calibration for retired equipment.", "warning")
        return redirect(url_for("maintenance.calibrations")), 400

    try:
        due_date = _parse_optional_date(raw_due)
    except ValueError:
        flash("Calibration due date must be in YYYY-MM-DD format.", "danger")
        return redirect(url_for("maintenance.calibrations")), 400

    if due_date is None:
        flash("Calibration due date is required.", "danger")
        return redirect(url_for("maintenance.calibrations")), 400

    if freq_label and freq_label not in FREQ_DAYS_MAP:
        flash("Invalid calibration frequency.", "danger")
        return redirect(url_for("maintenance.calibrations")), 400

    interval_days = FREQ_DAYS_MAP.get(freq_label) if freq_label else None
    try:
        item.calibration_frequency = freq_label or item.calibration_frequency
        item.calibration_frequency_days = interval_days or item.calibration_frequency_days
        item.next_calibration_date = due_date

        sched = CalibrationRecord(
            equipment_id=item.id,
            performed_by_user_id=current_user.id,
            status="Scheduled",
            scheduled_date=due_date,
            calibration_date=due_date,
            next_due_date=due_date,
            interval_days=interval_days or item.calibration_frequency_days,
            technician_name=technician_name,
            result="Pass",
            notes=notes or "Scheduled calibration due date",
        )
        db.session.add(sched)
        db.session.add(
            EquipmentHistory(
                equipment_id=item.id,
                actor_user_id=current_user.id,
                event_type="CALIBRATION_SCHEDULED",
                summary=f"Scheduled calibration due on {due_date.isoformat()}.",
                details=notes,
            )
        )
        record_security_audit(
            "SCHEDULE",
            "CalibrationRecord",
            item.equipment_code,
            f"Scheduled calibration for '{item.equipment_code}' due {due_date.isoformat()}.",
        )
        db.session.commit()
    except SQLAlchemyError:
        db.session.rollback()
        flash("Unable to schedule calibration.", "danger")
        return redirect(url_for("maintenance.calibrations")), 500

    flash(f"Calibration scheduled for '{item.equipment_code}' on {due_date.isoformat()}.", "success")
    return redirect(url_for("maintenance.calibrations"))


@maintenance_bp.route("/calibrations/record", methods=["POST"])
@login_required
@permission_required(PERM_CALIBRATION_MANAGE)
def record_calibration():
    eq_code = (request.form.get("equipment_code") or "").strip()
    item = _get_equipment_or_404(eq_code)
    _require_equipment_access(item)

    raw_cal_date = (request.form.get("calibration_date") or "").strip()
    raw_next_due = (request.form.get("next_due_date") or "").strip()
    cert_no = (request.form.get("certificate_number") or "").strip() or None
    result = (request.form.get("result") or "Pass").strip()
    technician_name = (request.form.get("technician_name") or "").strip() or None
    tech_user_id = request.form.get("performed_by_user_id", type=int) or current_user.id
    interval_days = request.form.get("interval_days", type=int) or item.calibration_frequency_days
    notes = (request.form.get("notes") or "").strip() or None

    try:
        cal_date = _parse_optional_date(raw_cal_date)
        next_due = _parse_optional_date(raw_next_due)
    except ValueError:
        flash("Calibration dates must be in YYYY-MM-DD format.", "danger")
        return redirect(url_for("maintenance.calibrations")), 400

    if cal_date is None or result not in CALIBRATION_RESULTS:
        flash("Valid calibration date and result are required.", "danger")
        return redirect(url_for("maintenance.calibrations")), 400

    if next_due is None and interval_days:
        next_due = calculate_next_due_date(cal_date, interval_days=interval_days)

    private_root = current_app.config.get("PRIVATE_UPLOAD_ROOT") or current_app.instance_path
    cert_rel_path = None
    cert_file = request.files.get("certificate_file")
    if cert_file and cert_file.filename:
        _, cert_rel_path, _, _, file_err = save_protected_document(
            cert_file,
            private_root,
            subdir="calibration_certs",
        )
        if file_err:
            flash(file_err, "danger")
            return redirect(url_for("maintenance.calibrations")), 400

    try:
        cal = CalibrationRecord(
            equipment_id=item.id,
            performed_by_user_id=tech_user_id,
            status="Completed",
            calibration_date=cal_date,
            next_due_date=next_due,
            interval_days=interval_days,
            certificate_number=cert_no,
            certificate_file_path=cert_rel_path,
            technician_name=technician_name or current_user.full_name or current_user.username,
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
                summary=f"Calibration recorded ({result}) on {cal_date.isoformat()}"
                + (f", next due {next_due.isoformat()}" if next_due else ""),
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
        if cert_rel_path:
            remove_protected_document(cert_rel_path, private_root)
        flash("Certificate number already exists.", "danger")
        return redirect(url_for("maintenance.calibrations")), 409
    except SQLAlchemyError:
        db.session.rollback()
        if cert_rel_path:
            remove_protected_document(cert_rel_path, private_root)
        flash("Database error while saving calibration record.", "danger")
        return redirect(url_for("maintenance.calibrations")), 500

    flash(f"Calibration record ({result}) saved for '{item.equipment_code}'.", "success")
    return redirect(url_for("maintenance.calibrations"))


@maintenance_bp.route("/calibrations/<int:cal_id>/certificate")
@login_required
@permission_required(PERM_EQUIPMENT_READ)
def download_calibration_certificate(cal_id):
    cal = db.session.execute(
        db.select(CalibrationRecord)
        .options(joinedload(CalibrationRecord.equipment))
        .filter_by(id=cal_id)
    ).scalar_one_or_none()
    if cal is None or not cal.certificate_file_path:
        abort(404)
    _require_equipment_access(cal.equipment)
    private_root = current_app.config.get("PRIVATE_UPLOAD_ROOT") or current_app.instance_path
    abs_path = resolve_protected_document_path(cal.certificate_file_path, private_root)
    if abs_path is None:
        abs_path = resolve_protected_document_path(cal.certificate_file_path, current_app.instance_path)
    if abs_path is None:
        abort(404)
    return send_file(
        BytesIO(abs_path.read_bytes()),
        as_attachment=True,
        download_name=abs_path.name,
    )


# --------------------------------------------------
# AUTOMATIC ALERTS & NOTIFICATIONS
# --------------------------------------------------


@maintenance_bp.route("/notifications/<int:notif_id>/read", methods=["POST"])
@login_required
def mark_notification_read(notif_id):
    if get_role_name(current_user) == ROLE_VIEWER:
        abort(403)
    notif = db.session.get(Notification, notif_id)
    if notif is None:
        abort(404)
    if notif.user_id != current_user.id:
        abort(403)
    notif.is_read = True
    notif.read_at = utcnow()
    db.session.commit()
    return redirect(request.referrer or url_for("dashboard"))


@maintenance_bp.route("/notifications/mark_all_read", methods=["POST"])
@login_required
def mark_all_notifications_read():
    if get_role_name(current_user) == ROLE_VIEWER:
        abort(403)
    unread = db.session.execute(
        db.select(Notification).filter_by(user_id=current_user.id, is_read=False)
    ).scalars().all()
    now = utcnow()
    for n in unread:
        n.is_read = True
        n.read_at = now
    if unread:
        db.session.commit()
    flash(f"Marked {len(unread)} notification(s) as read.", "info")
    return redirect(request.referrer or url_for("dashboard"))
