"""Phase 14C Administrative Queue Management Blueprint (RBAC + Hospital + Department scoped)."""

from datetime import datetime

from flask import Blueprint, abort, flash, redirect, render_template, request, session, url_for
from flask_login import current_user, login_required
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import joinedload

from extensions import db
from models import Department, Hospital, MedicalService, QueueTicket, ServiceQueue, utcnow
from security import (
    PERM_QUEUE_MANAGE,
    ROLE_SUPER_ADMIN,
    get_authorized_department_ids,
    get_role_name,
    permission_required,
    record_security_audit,
)
from services.queue_analytics import (
    ACTIVE_TICKET_STATUSES,
    PRIORITY_LEVELS,
    PRIORITY_ORDER_MAP,
    QUEUE_OPERATIONAL_STATUSES,
    QUEUE_TYPES,
    WAITING_TICKET_STATUSES,
    build_rush_hour_analytics,
    call_next_queue_token,
    compute_queue_wait_estimate,
    issue_queue_token,
    transfer_queue_ticket,
    transition_queue_ticket,
)

queue_admin_bp = Blueprint("queue_admin", __name__, url_prefix="/admin/queues")


def _resolve_target_hospital():
    role_name = get_role_name(current_user)
    req_hid = request.args.get("hospital_id", type=int) or request.form.get("hospital_id", type=int)
    if role_name == ROLE_SUPER_ADMIN:
        hosp = db.session.get(Hospital, req_hid) if req_hid else None
        if hosp is None:
            hosp = db.session.execute(db.select(Hospital).order_by(Hospital.id)).scalars().first()
        if hosp is None:
            abort(404)
        return hosp

    if current_user.hospital_id is None:
        abort(403)
    if req_hid and req_hid != current_user.hospital_id:
        abort(403)
    hosp = db.session.get(Hospital, current_user.hospital_id)
    if hosp is None:
        abort(404)
    return hosp


def _enforce_queue_scope(queue):
    """Ensure user has hospital and department authorization over the target queue."""
    role_name = get_role_name(current_user)
    if role_name != ROLE_SUPER_ADMIN and queue.hospital_id != current_user.hospital_id:
        abort(403)
    auth_depts = get_authorized_department_ids(current_user)
    if auth_depts is not None:
        if queue.department_id is None or queue.department_id not in auth_depts:
            abort(403)


def _enforce_department_scope(hospital_id, department_id):
    auth_depts = get_authorized_department_ids(current_user)
    if auth_depts is not None:
        if department_id is None or department_id not in auth_depts:
            abort(403)
    if department_id is not None:
        dept = db.session.get(Department, department_id)
        if dept is None or dept.hospital_id != hospital_id:
            abort(400)


def _authorized_queues_for_hospital(hospital_id):
    auth_depts = get_authorized_department_ids(current_user)
    stmt = (
        db.select(ServiceQueue)
        .options(
            joinedload(ServiceQueue.department),
            joinedload(ServiceQueue.medical_service),
            joinedload(ServiceQueue.hospital),
        )
        .filter(ServiceQueue.hospital_id == hospital_id, ServiceQueue.is_active.is_(True))
        .order_by(ServiceQueue.name.asc(), ServiceQueue.id.asc())
    )
    if auth_depts is not None:
        if not auth_depts:
            return []
        stmt = stmt.filter(ServiceQueue.department_id.in_(auth_depts))
    return db.session.execute(stmt).scalars().all()


@queue_admin_bp.route("", methods=["GET"])
@queue_admin_bp.route("/", methods=["GET"])
@login_required
@permission_required(PERM_QUEUE_MANAGE)
def console():
    hospital = _resolve_target_hospital()
    role_name = get_role_name(current_user)
    all_hospitals = (
        db.session.execute(db.select(Hospital).order_by(Hospital.name)).scalars().all()
        if role_name == ROLE_SUPER_ADMIN
        else []
    )
    auth_depts = get_authorized_department_ids(current_user)

    dept_stmt = db.select(Department).filter_by(hospital_id=hospital.id, is_active=True).order_by(Department.name)
    if auth_depts is not None:
        dept_stmt = dept_stmt.filter(Department.id.in_(auth_depts)) if auth_depts else dept_stmt.filter(False)
    departments = db.session.execute(dept_stmt).scalars().all()

    svc_stmt = db.select(MedicalService).filter_by(hospital_id=hospital.id, is_active=True).order_by(MedicalService.name)
    if auth_depts is not None:
        svc_stmt = svc_stmt.filter(MedicalService.department_id.in_(auth_depts)) if auth_depts else svc_stmt.filter(False)
    services = db.session.execute(svc_stmt).scalars().all()

    queues = _authorized_queues_for_hospital(hospital.id)
    selected_queue_id = request.args.get("queue_id", type=int)
    selected_queue = next((q for q in queues if q.id == selected_queue_id), None) if selected_queue_id else None
    if selected_queue is None and queues:
        selected_queue = queues[0]

    queue_cards = []
    for q in queues:
        est = compute_queue_wait_estimate(q)
        queue_cards.append({"queue": q, "estimate": est})

    active_tickets = []
    recent_tickets = []
    if selected_queue is not None:
        raw_active = db.session.execute(
            db.select(QueueTicket)
            .filter(
                QueueTicket.queue_id == selected_queue.id,
                QueueTicket.status.in_(ACTIVE_TICKET_STATUSES),
            )
            .order_by(QueueTicket.issued_at.asc(), QueueTicket.id.asc())
        ).scalars().all()
        active_tickets = sorted(
            raw_active,
            key=lambda t: (
                0 if t.status == "In Service" else (1 if t.status == "Called" else 2),
                PRIORITY_ORDER_MAP.get(t.priority_level, 2),
                t.issued_at or utcnow(),
                t.id,
            ),
        )
        recent_tickets = db.session.execute(
            db.select(QueueTicket)
            .filter(
                QueueTicket.queue_id == selected_queue.id,
                ~QueueTicket.status.in_(ACTIVE_TICKET_STATUSES),
            )
            .order_by(QueueTicket.completed_at.desc(), QueueTicket.id.desc())
            .limit(12)
        ).scalars().all()

    open_transfer_targets = [
        q for q in queues if q.status == "Open" and (selected_queue is None or q.id != selected_queue.id)
    ]
    rush_summary = build_rush_hour_analytics(
        hospital_id=hospital.id,
        queue_id=selected_queue.id if selected_queue else None,
        published_only=False,
    )
    issued_flash = session.pop("last_issued_token_flash", None)

    return render_template(
        "admin_queues.html",
        hospital=hospital,
        all_hospitals=all_hospitals,
        departments=departments,
        services=services,
        queues=queues,
        queue_cards=queue_cards,
        selected_queue=selected_queue,
        active_tickets=active_tickets,
        recent_tickets=recent_tickets,
        open_transfer_targets=open_transfer_targets,
        rush_summary=rush_summary,
        issued_flash=issued_flash,
        queue_types=QUEUE_TYPES,
        queue_statuses=QUEUE_OPERATIONAL_STATUSES,
        priority_levels=PRIORITY_LEVELS,
        is_dept_scoped=auth_depts is not None,
    )


@queue_admin_bp.route("/create", methods=["POST"])
@login_required
@permission_required(PERM_QUEUE_MANAGE)
def create_queue():
    hospital = _resolve_target_hospital()
    name = (request.form.get("name") or "").strip()
    queue_code = (request.form.get("queue_code") or "").strip().upper()
    queue_type = (request.form.get("queue_type") or "General OPD").strip()
    department_id = request.form.get("department_id", type=int)
    medical_service_id = request.form.get("medical_service_id", type=int)
    active_counters = request.form.get("active_counters", type=int) or 1
    operating_hours_summary = (request.form.get("operating_hours_summary") or "").strip() or None
    is_published = bool(request.form.get("is_published"))

    if not name or not queue_code or queue_type not in QUEUE_TYPES:
        flash("Queue name, unique code, and valid queue type are required.", "danger")
        return redirect(url_for("queue_admin.console", hospital_id=hospital.id))

    _enforce_department_scope(hospital.id, department_id)
    if medical_service_id:
        svc = db.session.get(MedicalService, medical_service_id)
        if svc is None or svc.hospital_id != hospital.id:
            abort(400)

    queue = ServiceQueue(
        hospital_id=hospital.id,
        department_id=department_id,
        medical_service_id=medical_service_id,
        queue_code=queue_code[:30],
        name=name[:120],
        queue_type=queue_type,
        status="Open",
        active_counters=max(1, min(active_counters, 50)),
        operating_hours_summary=operating_hours_summary,
        is_published=is_published,
        is_active=True,
        last_status_changed_at=utcnow(),
    )
    try:
        db.session.add(queue)
        db.session.flush()
        record_security_audit(
            "QUEUE_CREATED",
            "ServiceQueue",
            queue.id,
            f"Created queue '{queue.name}' ({queue.queue_code}, {queue.queue_type}) in hospital {hospital.code}.",
        )
        db.session.commit()
        flash(f"Queue '{queue.name}' created and opened.", "success")
    except IntegrityError:
        db.session.rollback()
        flash(f"Queue code '{queue_code}' already exists for this hospital.", "danger")
        return redirect(url_for("queue_admin.console", hospital_id=hospital.id))

    return redirect(url_for("queue_admin.console", hospital_id=hospital.id, queue_id=queue.id))


@queue_admin_bp.route("/<int:queue_id>/state", methods=["POST"])
@login_required
@permission_required(PERM_QUEUE_MANAGE)
def update_queue_state(queue_id):
    queue = db.session.get(ServiceQueue, queue_id)
    if queue is None:
        abort(404)
    _enforce_queue_scope(queue)

    new_status = (request.form.get("status") or queue.status).strip()
    if new_status not in QUEUE_OPERATIONAL_STATUSES:
        flash("Invalid queue operational status.", "danger")
        return redirect(url_for("queue_admin.console", hospital_id=queue.hospital_id, queue_id=queue.id))

    counters = request.form.get("active_counters", type=int) or queue.active_counters or 1
    pause_reason = (request.form.get("pause_reason") or "").strip() or None
    is_published = bool(request.form.get("is_published")) if "is_published_present" in request.form else queue.is_published
    hours_summary = (request.form.get("operating_hours_summary") or "").strip() or queue.operating_hours_summary

    old_status = queue.status
    old_counters = queue.active_counters
    queue.status = new_status
    queue.active_counters = max(1, min(counters, 50))
    queue.pause_reason = pause_reason if new_status == "Paused" else None
    queue.is_published = is_published
    queue.operating_hours_summary = hours_summary
    queue.last_status_changed_at = utcnow()

    record_security_audit(
        "QUEUE_CONFIG_UPDATED",
        "ServiceQueue",
        queue.id,
        f"Queue {queue.queue_code} status {old_status}->{queue.status}, counters {old_counters}->{queue.active_counters}, published={queue.is_published}.",
    )
    db.session.commit()
    flash(f"Updated '{queue.name}' ({queue.status}, {queue.active_counters} counter(s)).", "success")
    return redirect(url_for("queue_admin.console", hospital_id=queue.hospital_id, queue_id=queue.id))


@queue_admin_bp.route("/<int:queue_id>/issue", methods=["POST"])
@login_required
@permission_required(PERM_QUEUE_MANAGE)
def issue_token(queue_id):
    queue = db.session.get(ServiceQueue, queue_id)
    if queue is None:
        abort(404)
    _enforce_queue_scope(queue)

    priority_level = (request.form.get("priority_level") or "Standard").strip()
    auto_check_in = bool(request.form.get("auto_check_in"))
    notes = (request.form.get("notes") or "").strip() or None

    try:
        ticket, raw_code = issue_queue_token(
            queue,
            priority_level=priority_level,
            issued_by_user_id=current_user.id,
            notes=notes,
            auto_check_in=auto_check_in,
        )
        record_security_audit(
            "QUEUE_TOKEN_ISSUED",
            "QueueTicket",
            ticket.id,
            f"Issued {ticket.priority_level} token {ticket.token_number} for queue {queue.queue_code}.",
        )
        db.session.commit()
        session["last_issued_token_flash"] = {
            "token_number": ticket.token_number,
            "access_code": raw_code,
            "queue_name": queue.name,
            "priority_level": ticket.priority_level,
            "operating_date": ticket.operating_date.isoformat(),
        }
        flash(
            f"Issued token {ticket.token_number} ({ticket.priority_level}). Share the one-time access code with the patient.",
            "success",
        )
    except (ValueError, RuntimeError) as exc:
        db.session.rollback()
        flash(str(exc), "danger")

    return redirect(url_for("queue_admin.console", hospital_id=queue.hospital_id, queue_id=queue.id))


@queue_admin_bp.route("/<int:queue_id>/call-next", methods=["POST"])
@login_required
@permission_required(PERM_QUEUE_MANAGE)
def call_next(queue_id):
    queue = db.session.get(ServiceQueue, queue_id)
    if queue is None:
        abort(404)
    _enforce_queue_scope(queue)

    try:
        called = call_next_queue_token(queue.id, changed_by_user_id=current_user.id)
        if called is None:
            flash(f"No waiting tokens in '{queue.name}'.", "info")
        else:
            record_security_audit(
                "QUEUE_TOKEN_CALLED",
                "QueueTicket",
                called.id,
                f"Called token {called.token_number} ({called.priority_level}) in queue {queue.queue_code}.",
            )
            db.session.commit()
            flash(f"Called next token: {called.token_number} ({called.priority_level}).", "success")
    except (ValueError, RuntimeError) as exc:
        db.session.rollback()
        flash(str(exc), "danger")

    return redirect(url_for("queue_admin.console", hospital_id=queue.hospital_id, queue_id=queue.id))


@queue_admin_bp.route("/tickets/<int:ticket_id>/transition", methods=["POST"])
@login_required
@permission_required(PERM_QUEUE_MANAGE)
def ticket_transition(ticket_id):
    ticket = db.session.get(QueueTicket, ticket_id)
    if ticket is None:
        abort(404)
    queue = db.session.get(ServiceQueue, ticket.queue_id) if ticket.queue_id else None
    if queue is None:
        abort(404)
    _enforce_queue_scope(queue)

    to_status = (request.form.get("to_status") or "").strip()
    notes = (request.form.get("notes") or "").strip() or None
    try:
        updated = transition_queue_ticket(
            ticket.id,
            to_status,
            changed_by_user_id=current_user.id,
            notes=notes,
        )
        record_security_audit(
            "QUEUE_TOKEN_UPDATED",
            "QueueTicket",
            updated.id,
            f"Transitioned token {updated.token_number} to '{updated.status}' in queue {queue.queue_code}.",
        )
        db.session.commit()
        flash(f"Token {updated.token_number} marked '{updated.status}'.", "success")
    except (ValueError, RuntimeError) as exc:
        db.session.rollback()
        flash(str(exc), "danger")

    return redirect(url_for("queue_admin.console", hospital_id=queue.hospital_id, queue_id=queue.id))


@queue_admin_bp.route("/tickets/<int:ticket_id>/transfer", methods=["POST"])
@login_required
@permission_required(PERM_QUEUE_MANAGE)
def ticket_transfer(ticket_id):
    ticket = db.session.get(QueueTicket, ticket_id)
    if ticket is None:
        abort(404)
    source_queue = db.session.get(ServiceQueue, ticket.queue_id) if ticket.queue_id else None
    if source_queue is None:
        abort(404)
    _enforce_queue_scope(source_queue)

    target_queue_id = request.form.get("target_queue_id", type=int)
    target_queue = db.session.get(ServiceQueue, target_queue_id) if target_queue_id else None
    if target_queue is None:
        flash("Select a valid destination queue.", "danger")
        return redirect(url_for("queue_admin.console", hospital_id=source_queue.hospital_id, queue_id=source_queue.id))
    _enforce_queue_scope(target_queue)

    reason = (request.form.get("reason") or "").strip() or None
    try:
        transferred = transfer_queue_ticket(
            ticket.id,
            target_queue.id,
            changed_by_user_id=current_user.id,
            reason=reason,
        )
        record_security_audit(
            "QUEUE_TOKEN_TRANSFERRED",
            "QueueTicket",
            transferred.id,
            f"Transferred token to queue {target_queue.queue_code} as {transferred.token_number}.",
        )
        db.session.commit()
        flash(f"Token transferred to '{target_queue.name}' as {transferred.token_number}.", "success")
        return redirect(url_for("queue_admin.console", hospital_id=target_queue.hospital_id, queue_id=target_queue.id))
    except (ValueError, RuntimeError) as exc:
        db.session.rollback()
        flash(str(exc), "danger")
        return redirect(url_for("queue_admin.console", hospital_id=source_queue.hospital_id, queue_id=source_queue.id))
