"""Phase 14C Live Queue State Machine, Wait-Time Estimation, and Rush-Hour Analytics."""

from datetime import datetime, timedelta, timezone
import hmac
import secrets
from statistics import median
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from sqlalchemy import case, func
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import joinedload

from extensions import db
from models import (
    Department,
    DepartmentTiming,
    Hospital,
    MedicalService,
    PublicHospitalProfile,
    QueueStatusEvent,
    QueueTicket,
    ServiceQueue,
    utcnow,
)
from security import hash_reset_token

QUEUE_TYPES = [
    "General OPD",
    "Department",
    "Specialist Consultation",
    "Diagnostic Lab",
    "Radiology",
    "Medical Service",
]

QUEUE_OPERATIONAL_STATUSES = ["Open", "Paused", "Closed"]

PRIORITY_LEVELS = ["Standard", "Priority", "Emergency"]
PRIORITY_ORDER_MAP = {"Emergency": 0, "Priority": 1, "Standard": 2}

TICKET_STATUSES = [
    "Token Issued",
    "Checked In",
    "Waiting",
    "Called",
    "In Service",
    "Completed",
    "Cancelled",
    "No Show",
]

ALLOWED_TICKET_TRANSITIONS = {
    "Token Issued": {"Checked In", "Waiting", "Called", "Cancelled", "No Show"},
    "Checked In": {"Waiting", "Called", "Cancelled", "No Show"},
    "Waiting": {"Called", "Cancelled", "No Show"},
    "Called": {"In Service", "Waiting", "Cancelled", "No Show"},
    "In Service": {"Completed", "Cancelled"},
    "Completed": set(),
    "Cancelled": set(),
    "No Show": set(),
}

WAITING_TICKET_STATUSES = {"Token Issued", "Checked In", "Waiting", "Called"}
PRE_SERVICE_QUEUE_STATUSES = {"Token Issued", "Checked In", "Waiting"}
ACTIVE_TICKET_STATUSES = {"Token Issued", "Checked In", "Waiting", "Called", "In Service"}

MIN_WAIT_SAMPLE_SIZE = 3
MIN_RUSH_SAMPLE_SIZE = 10
CROWD_THRESHOLD_DOC = (
    "Low: waiting <= max(2, 3 x active counters) and est. wait <= 15 min; "
    "Moderate: waiting <= max(6, 7 x active counters) and est. wait <= 35 min; "
    "High: above Moderate thresholds."
)
ACCESS_CODE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"


def _resolve_tz(tz_name):
    from services.patient_portal import _resolve_tz as _portal_resolve_tz

    return _portal_resolve_tz(tz_name)


def get_hospital_local_now(hospital):
    tz = _resolve_tz(hospital.timezone if hospital else "Asia/Kolkata")
    return datetime.now(tz)


def generate_access_code(length=8):
    """Generate a high-entropy alphanumeric private lookup code (shown once on token issuance)."""
    return "".join(secrets.choice(ACCESS_CODE_ALPHABET) for _ in range(length))


def compute_crowd_level(waiting_count, active_counters, estimated_wait_minutes=None):
    """Classify crowd intensity using explicit counter-normalized load and wait thresholds."""
    counters = max(1, int(active_counters or 1))
    low_cap = max(2, counters * 3)
    mod_cap = max(6, counters * 7)
    wait = estimated_wait_minutes

    if waiting_count <= low_cap and (wait is None or wait <= 15):
        return ("Low", "success")
    if waiting_count <= mod_cap and (wait is None or wait <= 35):
        return ("Moderate", "warning")
    return ("High", "danger")


def _queue_token_prefix(queue):
    code = "".join(ch for ch in (queue.queue_code or "Q").upper() if ch.isalnum())
    if code.startswith("Q") and len(code) >= 3:
        code = code[1:]
    return (code[:5] or "TOK")


def _next_token_number(hospital_id, queue, operating_date):
    prefix = _queue_token_prefix(queue)
    existing_tokens = db.session.execute(
        db.select(QueueTicket.token_number).filter(
            QueueTicket.hospital_id == hospital_id,
            QueueTicket.queue_id == queue.id,
            QueueTicket.operating_date == operating_date,
        )
    ).scalars().all()
    max_seq = 0
    expected_head = f"{prefix}-"
    for tok in existing_tokens:
        if tok and tok.startswith(expected_head):
            tail = tok[len(expected_head):]
            if tail.isdigit():
                max_seq = max(max_seq, int(tail))
    return f"{prefix}-{max_seq + 1:03d}"


def _build_ticket_number_for_attempt(hospital_id, queue, operating_date, attempt_offset=0):
    prefix = _queue_token_prefix(queue)
    base_tok = _next_token_number(hospital_id, queue, operating_date)
    if attempt_offset == 0:
        return base_tok
    seq = int(base_tok.split("-")[-1]) + attempt_offset
    return f"{prefix}-{seq:03d}"


def issue_queue_token(
    queue,
    *,
    priority_level="Standard",
    patient_account_id=None,
    issued_by_user_id=None,
    notes=None,
    is_demo=False,
    auto_check_in=False,
):
    """Atomically issue a new token for an Open queue with unique retry protection."""
    if queue is None or not queue.is_active:
        raise ValueError("Selected queue does not exist or is inactive.")
    if queue.status != "Open":
        reason = f" ({queue.pause_reason})" if queue.pause_reason else ""
        raise ValueError(f"Queue '{queue.name}' is currently {queue.status}{reason} and not accepting new tokens.")
    if priority_level not in PRIORITY_LEVELS:
        raise ValueError("Invalid priority level selected.")

    hospital = queue.hospital or db.session.get(Hospital, queue.hospital_id)
    local_now = get_hospital_local_now(hospital)
    op_date = local_now.date()

    raw_access_code = generate_access_code(8)
    access_hash = hash_reset_token(raw_access_code)
    now_utc = utcnow()
    initial_status = "Waiting" if auto_check_in else "Token Issued"

    last_exc = None
    for attempt in range(5):
        token_number = _build_ticket_number_for_attempt(
            queue.hospital_id, queue, op_date, attempt_offset=attempt
        )
        ticket = QueueTicket(
            hospital_id=queue.hospital_id,
            queue_id=queue.id,
            department_id=queue.department_id,
            medical_service_id=queue.medical_service_id,
            patient_account_id=patient_account_id,
            operating_date=op_date,
            token_number=token_number,
            access_code_hash=access_hash,
            priority_level=priority_level,
            status=initial_status,
            is_demo=bool(is_demo or queue.is_demo),
            issued_at=now_utc,
            checked_in_at=now_utc if auto_check_in else None,
            issued_by_user_id=issued_by_user_id,
        )
        try:
            with db.session.begin_nested():
                db.session.add(ticket)
                db.session.flush()
                db.session.add(
                    QueueStatusEvent(
                        ticket_id=ticket.id,
                        from_status=None,
                        to_status=initial_status,
                        changed_by_user_id=issued_by_user_id,
                        occurred_at=now_utc,
                        notes=notes or f"Issued {priority_level} token in queue {queue.queue_code}.",
                    )
                )
            return ticket, raw_access_code
        except IntegrityError as exc:
            last_exc = exc

    raise RuntimeError("Could not allocate a unique queue token number due to concurrent updates.") from last_exc


def transition_queue_ticket(
    ticket_id,
    to_status,
    *,
    changed_by_user_id=None,
    notes=None,
    expected_from_status=None,
):
    """Atomically transition a ticket state with conditional WHERE guard + audit event."""
    if to_status not in TICKET_STATUSES:
        raise ValueError(f"Unsupported ticket status '{to_status}'.")

    ticket = db.session.get(QueueTicket, ticket_id)
    if ticket is None:
        raise ValueError("Queue token not found.")

    from_status = expected_from_status or ticket.status
    if to_status not in ALLOWED_TICKET_TRANSITIONS.get(from_status, set()):
        raise ValueError(f"Invalid queue transition from '{from_status}' to '{to_status}'.")

    now_utc = utcnow()
    update_vals = {"status": to_status}
    if to_status in {"Checked In", "Waiting"} and ticket.checked_in_at is None:
        update_vals["checked_in_at"] = now_utc
    elif to_status == "Called":
        update_vals["called_at"] = now_utc
    elif to_status == "In Service":
        update_vals["service_started_at"] = now_utc
    elif to_status == "Completed":
        if ticket.service_started_at is None:
            update_vals["service_started_at"] = now_utc
        update_vals["completed_at"] = now_utc

    result = db.session.execute(
        db.update(QueueTicket)
        .where(QueueTicket.id == ticket_id, QueueTicket.status == from_status)
        .values(**update_vals)
    )
    if result.rowcount != 1:
        raise RuntimeError(
            "Concurrent queue update detected: token state changed before this action could be saved."
        )

    db.session.add(
        QueueStatusEvent(
            ticket_id=ticket_id,
            from_status=from_status,
            to_status=to_status,
            changed_by_user_id=changed_by_user_id,
            occurred_at=now_utc,
            notes=notes,
        )
    )
    db.session.flush()
    db.session.expire(ticket)
    return db.session.get(QueueTicket, ticket_id)


def call_next_queue_token(queue_id, *, changed_by_user_id=None):
    """Safely select and call the next eligible token without duplicate dispatch."""
    queue = db.session.get(ServiceQueue, queue_id)
    if queue is None or not queue.is_active:
        raise ValueError("Queue not found.")
    if queue.status != "Open":
        raise ValueError(f"Cannot call next token while queue is {queue.status}.")

    priority_rank = case(
        (QueueTicket.priority_level == "Emergency", 0),
        (QueueTicket.priority_level == "Priority", 1),
        else_=2,
    )
    dialect_name = db.session.get_bind().dialect.name if db.session.get_bind() else "sqlite"

    for _ in range(3):
        stmt = (
            db.select(QueueTicket)
            .filter(
                QueueTicket.queue_id == queue.id,
                QueueTicket.status.in_(PRE_SERVICE_QUEUE_STATUSES),
            )
            .order_by(priority_rank.asc(), QueueTicket.issued_at.asc(), QueueTicket.id.asc())
            .limit(1)
        )
        if dialect_name == "postgresql":
            stmt = stmt.with_for_update(skip_locked=True)

        candidate = db.session.execute(stmt).scalar_one_or_none()
        if candidate is None:
            return None

        try:
            return transition_queue_ticket(
                candidate.id,
                "Called",
                changed_by_user_id=changed_by_user_id,
                expected_from_status=candidate.status,
                notes=f"Called next eligible token in queue {queue.queue_code}.",
            )
        except RuntimeError:
            continue

    raise RuntimeError("Concurrent dispatch collision: please retry calling next token.")


def transfer_queue_ticket(ticket_id, target_queue_id, *, changed_by_user_id=None, reason=None):
    """Transfer an active pre-service token to another Open queue within the same hospital."""
    ticket = db.session.get(QueueTicket, ticket_id)
    if ticket is None:
        raise ValueError("Queue token not found.")
    if ticket.status not in WAITING_TICKET_STATUSES:
        raise ValueError("Only waiting or called tokens can be transferred to another queue.")

    target_queue = db.session.get(ServiceQueue, target_queue_id)
    if target_queue is None or not target_queue.is_active:
        raise ValueError("Destination queue not found.")
    if target_queue.hospital_id != ticket.hospital_id:
        raise ValueError("Tokens cannot be transferred across hospitals.")
    if target_queue.id == ticket.queue_id:
        raise ValueError("Token is already assigned to the selected queue.")
    if target_queue.status != "Open":
        raise ValueError(f"Destination queue '{target_queue.name}' is currently {target_queue.status}.")

    from_queue_id = ticket.queue_id
    from_status = ticket.status
    op_date = ticket.operating_date or get_hospital_local_now(target_queue.hospital).date()
    now_utc = utcnow()

    for attempt in range(5):
        new_token_number = _build_ticket_number_for_attempt(
            target_queue.hospital_id, target_queue, op_date, attempt_offset=attempt
        )
        try:
            with db.session.begin_nested():
                res = db.session.execute(
                    db.update(QueueTicket)
                    .where(QueueTicket.id == ticket_id, QueueTicket.status == from_status)
                    .values(
                        queue_id=target_queue.id,
                        department_id=target_queue.department_id,
                        medical_service_id=target_queue.medical_service_id,
                        operating_date=op_date,
                        token_number=new_token_number,
                        status="Waiting",
                        called_at=None,
                    )
                )
                if res.rowcount != 1:
                    raise RuntimeError("Token changed state concurrently during transfer.")
                db.session.add(
                    QueueStatusEvent(
                        ticket_id=ticket_id,
                        from_status=from_status,
                        to_status="Waiting",
                        changed_by_user_id=changed_by_user_id,
                        occurred_at=now_utc,
                        notes=(
                            f"Transferred from queue ID {from_queue_id} to '{target_queue.name}' "
                            f"({target_queue.queue_code}); new token {new_token_number}."
                            + (f" Reason: {reason}" if reason else "")
                        ),
                    )
                )
            db.session.flush()
            db.session.expire(ticket)
            return db.session.get(QueueTicket, ticket_id)
        except IntegrityError:
            continue

    raise RuntimeError("Could not allocate a unique token number during transfer.")


def compute_queue_wait_estimate(
    queue,
    *,
    waiting_count=None,
    ahead_count=None,
    serving_count=None,
    durations_min=None,
):
    """Estimate waiting time strictly from historical median service duration and active counters."""
    if durations_min is None:
        cutoff = utcnow() - timedelta(days=30)
        rows = db.session.execute(
            db.select(QueueTicket.service_started_at, QueueTicket.completed_at).filter(
                QueueTicket.queue_id == queue.id,
                QueueTicket.status == "Completed",
                QueueTicket.service_started_at.isnot(None),
                QueueTicket.completed_at.isnot(None),
                QueueTicket.completed_at >= cutoff,
            )
        ).all()

        durations_min = []
        for started_at, completed_at in rows:
            delta = (completed_at - started_at).total_seconds() / 60.0
            if 0.5 <= delta <= 480.0:
                durations_min.append(delta)

    sample_size = len(durations_min)
    counters = max(1, int(queue.active_counters or 1))

    if waiting_count is None:
        waiting_count = db.session.execute(
            db.select(func.count(QueueTicket.id)).filter(
                QueueTicket.queue_id == queue.id,
                QueueTicket.status.in_(WAITING_TICKET_STATUSES),
            )
        ).scalar_one()

    if serving_count is None:
        serving_count = db.session.execute(
            db.select(func.count(QueueTicket.id)).filter(
                QueueTicket.queue_id == queue.id,
                QueueTicket.status == "In Service",
            )
        ).scalar_one()

    if sample_size < MIN_WAIT_SAMPLE_SIZE:
        crowd_label, crowd_tone = compute_crowd_level(waiting_count, counters, None)
        return {
            "sample_size": sample_size,
            "median_service_minutes": None,
            "estimated_wait_minutes": None,
            "estimated_wait_label": "Insufficient Data",
            "insufficient_data": True,
            "waiting_count": int(waiting_count or 0),
            "serving_count": int(serving_count or 0),
            "crowd_level": crowd_label,
            "crowd_tone": crowd_tone,
            "formula_text": (
                f"Requires at least {MIN_WAIT_SAMPLE_SIZE} completed service samples in the past 30 days "
                f"(currently {sample_size})."
            ),
        }

    med_min = round(float(median(durations_min)), 1)
    effective_ahead = ahead_count if ahead_count is not None else max(0, int(waiting_count or 0))
    if effective_ahead == 0 and ahead_count is None:
        est_minutes = 0
    else:
        position_factor = (effective_ahead + 1) if ahead_count is not None else effective_ahead
        est_minutes = max(1, int(round((position_factor / counters) * med_min)))

    crowd_label, crowd_tone = compute_crowd_level(waiting_count, counters, est_minutes)
    return {
        "sample_size": sample_size,
        "median_service_minutes": med_min,
        "estimated_wait_minutes": est_minutes,
        "estimated_wait_label": f"~{est_minutes} min",
        "insufficient_data": False,
        "waiting_count": int(waiting_count or 0),
        "serving_count": int(serving_count or 0),
        "crowd_level": crowd_label,
        "crowd_tone": crowd_tone,
        "formula_text": (
            f"({effective_ahead} waiting / {counters} active counter(s)) x {med_min} min median service duration "
            f"(from {sample_size} completed tokens over 30 days)."
        ),
    }


def get_queue_ahead_count(ticket):
    """Count how many active waiting tokens precede this ticket by priority and arrival."""
    if ticket.status not in PRE_SERVICE_QUEUE_STATUSES:
        return 0
    my_rank = PRIORITY_ORDER_MAP.get(ticket.priority_level, 2)
    candidates = db.session.execute(
        db.select(QueueTicket.id, QueueTicket.priority_level, QueueTicket.issued_at).filter(
            QueueTicket.queue_id == ticket.queue_id,
            QueueTicket.status.in_(PRE_SERVICE_QUEUE_STATUSES),
            QueueTicket.id != ticket.id,
        )
    ).all()
    ahead = 0
    for cid, c_prio, c_issued in candidates:
        c_rank = PRIORITY_ORDER_MAP.get(c_prio, 2)
        if c_rank < my_rank:
            ahead += 1
        elif c_rank == my_rank and (
            (c_issued is not None and ticket.issued_at is not None and c_issued < ticket.issued_at)
            or (c_issued == ticket.issued_at and cid < ticket.id)
        ):
            ahead += 1
    return ahead


def build_public_queues_payload(hospital_id=None, department_name=None, service_id=None):
    """Build strictly anonymized live queue payload for /queue and /api/public/queues."""
    profiles_query = (
        db.select(PublicHospitalProfile)
        .join(Hospital)
        .options(joinedload(PublicHospitalProfile.hospital))
        .filter(PublicHospitalProfile.is_published.is_(True))
    )
    if hospital_id is not None:
        profiles_query = profiles_query.filter(PublicHospitalProfile.hospital_id == hospital_id)
    pub_profiles = db.session.execute(profiles_query).scalars().all()
    pub_hosp_map = {p.hospital_id: p for p in pub_profiles}
    pub_ids = list(pub_hosp_map.keys())

    queue_cards = []
    if pub_ids:
        q_stmt = (
            db.select(ServiceQueue)
            .outerjoin(Department, ServiceQueue.department_id == Department.id)
            .options(
                joinedload(ServiceQueue.hospital).joinedload(Hospital.public_profile),
                joinedload(ServiceQueue.department),
                joinedload(ServiceQueue.medical_service),
            )
            .filter(
                ServiceQueue.hospital_id.in_(pub_ids),
                ServiceQueue.is_published.is_(True),
                ServiceQueue.is_active.is_(True),
            )
            .order_by(ServiceQueue.hospital_id.asc(), ServiceQueue.name.asc())
        )
        if department_name:
            q_stmt = q_stmt.filter(Department.name == department_name)
        if service_id is not None:
            q_stmt = q_stmt.filter(ServiceQueue.medical_service_id == service_id)

        queues = db.session.execute(q_stmt).scalars().all()
        now_utc = utcnow()
        q_ids = [q.id for q in queues]
        durations_by_q = {qid: [] for qid in q_ids}
        waiting_by_q = {qid: 0 for qid in q_ids}
        serving_by_q = {qid: 0 for qid in q_ids}

        if q_ids:
            cutoff_30d = now_utc - timedelta(days=30)
            dur_rows = db.session.execute(
                db.select(
                    QueueTicket.queue_id,
                    QueueTicket.service_started_at,
                    QueueTicket.completed_at,
                ).filter(
                    QueueTicket.queue_id.in_(q_ids),
                    QueueTicket.status == "Completed",
                    QueueTicket.service_started_at.isnot(None),
                    QueueTicket.completed_at.isnot(None),
                    QueueTicket.completed_at >= cutoff_30d,
                )
            ).all()
            for qid, started_at, completed_at in dur_rows:
                delta = (completed_at - started_at).total_seconds() / 60.0
                if 0.5 <= delta <= 480.0:
                    durations_by_q[qid].append(delta)

            cnt_rows = db.session.execute(
                db.select(
                    QueueTicket.queue_id,
                    QueueTicket.status,
                    func.count(QueueTicket.id),
                )
                .filter(
                    QueueTicket.queue_id.in_(q_ids),
                    QueueTicket.status.in_(ACTIVE_TICKET_STATUSES),
                )
                .group_by(QueueTicket.queue_id, QueueTicket.status)
            ).all()
            for qid, st, cnt in cnt_rows:
                if st in WAITING_TICKET_STATUSES:
                    waiting_by_q[qid] += int(cnt or 0)
                elif st == "In Service":
                    serving_by_q[qid] += int(cnt or 0)

        for q in queues:
            est = compute_queue_wait_estimate(
                q,
                waiting_count=waiting_by_q.get(q.id, 0),
                serving_count=serving_by_q.get(q.id, 0),
                durations_min=durations_by_q.get(q.id, []),
            )
            prof = pub_hosp_map.get(q.hospital_id)
            hosp = q.hospital
            display_hosp = (prof.public_name if prof and prof.public_name else hosp.name)
            short_title = (q.name or "").replace("[DEMO]", "").strip() or q.name
            tz_obj = _resolve_tz(hosp.timezone if hosp else "Asia/Kolkata")
            local_time_label = now_utc.astimezone(tz_obj).strftime("%Y-%m-%d %H:%M")
            queue_cards.append(
                {
                    "queue_id": q.id,
                    "queue_code": q.queue_code,
                    "queue_name": q.name,
                    "short_title": short_title,
                    "queue_type": q.queue_type,
                    "hospital_id": q.hospital_id,
                    "hospital_name": display_hosp,
                    "hospital_timezone": hosp.timezone if hosp else "Asia/Kolkata",
                    "local_updated_at": local_time_label,
                    "department_id": q.department_id,
                    "department_name": q.department.name if q.department else "General / Hospital-Wide",
                    "medical_service_id": q.medical_service_id,
                    "medical_service_name": q.medical_service.name if q.medical_service else None,
                    "status": q.status,
                    "pause_reason": q.pause_reason if q.status == "Paused" else None,
                    "active_counters": int(q.active_counters or 1),
                    "operating_hours_summary": q.operating_hours_summary or "Follows hospital timings",
                    "waiting_count": est["waiting_count"],
                    "serving_count": est["serving_count"],
                    "estimated_wait_minutes": est["estimated_wait_minutes"],
                    "estimated_wait_label": est["estimated_wait_label"],
                    "median_service_minutes": est["median_service_minutes"],
                    "sample_size": est["sample_size"],
                    "insufficient_data": est["insufficient_data"],
                    "crowd_level": est["crowd_level"],
                    "crowd_tone": est["crowd_tone"],
                    "formula_text": est["formula_text"],
                    "is_demo": bool(q.is_demo or "[DEMO]" in (q.name or "").upper() or "[DEMO]" in display_hosp.upper()),
                    "last_status_changed_at": (
                        q.last_status_changed_at.isoformat() if q.last_status_changed_at else None
                    ),
                }
            )

    grouped_map = {}
    for card in queue_cards:
        hid = card["hospital_id"]
        if hid not in grouped_map:
            grouped_map[hid] = {
                "hospital_id": hid,
                "hospital_name": card["hospital_name"],
                "hospital_timezone": card["hospital_timezone"],
                "local_updated_at": card["local_updated_at"],
                "is_demo": card["is_demo"],
                "queues": [],
            }
        grouped_map[hid]["queues"].append(card)

    total_waiting = sum(c["waiting_count"] for c in queue_cards)
    total_serving = sum(c["serving_count"] for c in queue_cards)
    open_queues = sum(1 for c in queue_cards if c["status"] == "Open")
    return {
        "generated_at_utc": utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"),
        "generated_epoch_ms": int(utcnow().timestamp() * 1000),
        "queue_count": len(queue_cards),
        "open_queue_count": open_queues,
        "total_waiting": total_waiting,
        "total_serving": total_serving,
        "crowd_threshold_doc": CROWD_THRESHOLD_DOC,
        "queues": queue_cards,
        "hospitals_grouped": list(grouped_map.values()),
    }


def build_rush_hour_analytics(
    hospital_id=None,
    department_id=None,
    queue_id=None,
    day_of_week=None,
    *,
    published_only=True,
):
    """Aggregate 30-day hourly arrivals, typical waiting counts, median wait times, and weekly heatmap."""
    cutoff = utcnow() - timedelta(days=30)
    hours = list(range(7, 21))  # 07:00 .. 20:00
    hour_labels = [f"{h:02d}:00" for h in hours]
    day_names = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"]

    stmt = (
        db.select(QueueTicket)
        .join(Hospital, QueueTicket.hospital_id == Hospital.id)
        .outerjoin(PublicHospitalProfile, PublicHospitalProfile.hospital_id == Hospital.id)
        .options(joinedload(QueueTicket.hospital))
        .filter(QueueTicket.issued_at >= cutoff)
    )
    if published_only:
        stmt = stmt.filter(PublicHospitalProfile.is_published.is_(True))
    if hospital_id is not None:
        stmt = stmt.filter(QueueTicket.hospital_id == hospital_id)
    if department_id is not None:
        stmt = stmt.filter(QueueTicket.department_id == department_id)
    if queue_id is not None:
        stmt = stmt.filter(QueueTicket.queue_id == queue_id)

    tickets = db.session.execute(stmt).scalars().all()
    sample_size = len(tickets)
    includes_demo = any(t.is_demo for t in tickets)

    hourly_arrivals = {h: 0 for h in hours}
    today_hourly_arrivals = {h: 0 for h in hours}
    hourly_wait_samples = {h: [] for h in hours}
    hourly_distinct_days = {h: set() for h in hours}
    weekday_hour_counts = {(wd, h): 0 for wd in range(7) for h in hours}
    weekday_dates = {wd: set() for wd in range(7)}

    for t in tickets:
        tz = _resolve_tz(t.hospital.timezone if t.hospital else "Asia/Kolkata")
        issued_utc = t.issued_at if t.issued_at.tzinfo else t.issued_at.replace(tzinfo=timezone.utc)
        issued_local = issued_utc.astimezone(tz)
        today_local = datetime.now(tz).date()

        wd = issued_local.weekday()
        hr = issued_local.hour
        weekday_dates[wd].add(issued_local.date())

        if day_of_week is not None and wd != day_of_week:
            continue

        if hr in hourly_arrivals:
            hourly_arrivals[hr] += 1
            hourly_distinct_days[hr].add(issued_local.date())
            if issued_local.date() == today_local:
                today_hourly_arrivals[hr] += 1
            if t.service_started_at is not None:
                started_utc = (
                    t.service_started_at
                    if t.service_started_at.tzinfo
                    else t.service_started_at.replace(tzinfo=timezone.utc)
                )
                wait_min = (started_utc - issued_utc).total_seconds() / 60.0
                if 0.0 <= wait_min <= 360.0:
                    hourly_wait_samples[hr].append(wait_min)

        if hr in hours:
            weekday_hour_counts[(wd, hr)] += 1

    # Re-accumulate weekday_hour_counts cleanly without day_of_week filter for the full weekly heatmap
    if day_of_week is not None:
        weekday_hour_counts = {(wd, h): 0 for wd in range(7) for h in hours}
        for t in tickets:
            tz = _resolve_tz(t.hospital.timezone if t.hospital else "Asia/Kolkata")
            issued_utc = t.issued_at if t.issued_at.tzinfo else t.issued_at.replace(tzinfo=timezone.utc)
            issued_local = issued_utc.astimezone(tz)
            if issued_local.hour in hours:
                weekday_hour_counts[(issued_local.weekday(), issued_local.hour)] += 1

    arrivals_series = [hourly_arrivals[h] for h in hours]
    today_series = [today_hourly_arrivals[h] for h in hours]
    avg_crowd_series = [
        round(hourly_arrivals[h] / max(1, len(hourly_distinct_days[h])), 1) if hourly_arrivals[h] else 0.0
        for h in hours
    ]
    median_wait_series = [
        round(float(median(hourly_wait_samples[h])), 1) if len(hourly_wait_samples[h]) >= 2 else None
        for h in hours
    ]

    insufficient_data = sample_size < MIN_RUSH_SAMPLE_SIZE
    busiest_windows = []
    less_crowded_windows = []
    zero_arrival_open_windows = []
    wait_trend_summary = "Insufficient waiting duration samples to summarize hourly wait trends."

    # Query published DepartmentTiming rows so CLOSED operating hours are NEVER recommended
    timing_q = (
        db.select(DepartmentTiming)
        .join(Hospital, DepartmentTiming.hospital_id == Hospital.id)
        .outerjoin(PublicHospitalProfile, PublicHospitalProfile.hospital_id == Hospital.id)
        .filter(DepartmentTiming.is_published.is_(True))
    )
    if published_only:
        timing_q = timing_q.filter(PublicHospitalProfile.is_published.is_(True))
    if hospital_id is not None:
        timing_q = timing_q.filter(DepartmentTiming.hospital_id == hospital_id)
    if department_id is not None:
        timing_q = timing_q.filter(
            (DepartmentTiming.department_id == department_id) | (DepartmentTiming.department_id.is_(None))
        )
    if day_of_week is not None:
        timing_q = timing_q.filter(DepartmentTiming.day_of_week == day_of_week)

    timing_rows = db.session.execute(timing_q).scalars().all()
    open_hours_set = set()
    if timing_rows:
        for tr in timing_rows:
            if tr.is_closed:
                continue
            if tr.is_24_7:
                open_hours_set.update(hours)
            elif tr.opens_at and tr.closes_at:
                start_h = tr.opens_at.hour
                end_h = tr.closes_at.hour if tr.closes_at.minute > 0 else max(0, tr.closes_at.hour - 1)
                if tr.opens_at <= tr.closes_at:
                    for hr_candidate in hours:
                        if start_h <= hr_candidate <= end_h:
                            open_hours_set.add(hr_candidate)
                else:
                    for hr_candidate in hours:
                        if hr_candidate >= start_h or hr_candidate <= end_h:
                            open_hours_set.add(hr_candidate)

    if not insufficient_data:
        active_hours = [(h, avg_crowd_series[idx]) for idx, h in enumerate(hours) if hourly_arrivals[h] > 0]
        if active_hours:
            desc_hours = sorted(active_hours, key=lambda x: (-x[1], x[0]))
            busiest_windows = [f"{h:02d}:00–{h + 1:02d}:00 ({val} avg arrivals/day)" for h, val in desc_hours[:2]]

            eligible_quiet_pool = [
                (h, avg_crowd_series[idx])
                for idx, h in enumerate(hours)
                if hourly_arrivals[h] > 0 and (not open_hours_set or h in open_hours_set)
            ]
            asc_hours = sorted(eligible_quiet_pool, key=lambda x: (x[1], x[0]))
            less_crowded_windows = [f"{h:02d}:00–{h + 1:02d}:00 ({val} avg arrivals/day)" for h, val in asc_hours[:2]]

        if open_hours_set:
            zero_arrival_open_windows = [
                f"{h:02d}:00–{h + 1:02d}:00"
                for h in sorted(open_hours_set)
                if hourly_arrivals.get(h, 0) == 0
            ]

        valid_waits = [
            (hours[idx], w)
            for idx, w in enumerate(median_wait_series)
            if w is not None and (not open_hours_set or hours[idx] in open_hours_set)
        ]
        if valid_waits:
            peak_w = max(valid_waits, key=lambda x: x[1])
            low_w = min(valid_waits, key=lambda x: x[1])
            wait_trend_summary = (
                f"Longest median wait near {peak_w[0]:02d}:00 (~{peak_w[1]} min); "
                f"shortest open-hour median wait near {low_w[0]:02d}:00 (~{low_w[1]} min)."
            )

    max_cell = max(weekday_hour_counts.values()) if weekday_hour_counts else 0
    heatmap_rows = []
    for wd in range(7):
        cells = []
        for h in hours:
            cnt = weekday_hour_counts[(wd, h)]
            if insufficient_data or cnt == 0 or max_cell == 0:
                level = "none" if cnt == 0 else "low"
            else:
                ratio = cnt / max_cell
                if ratio >= 0.67:
                    level = "high"
                elif ratio >= 0.34:
                    level = "moderate"
                else:
                    level = "low"
            cells.append({"hour": h, "label": f"{h:02d}:00", "count": cnt, "level": level})
        heatmap_rows.append({"day": day_names[wd], "day_index": wd, "cells": cells})

    return {
        "sample_size": sample_size,
        "insufficient_data": insufficient_data,
        "min_sample_required": MIN_RUSH_SAMPLE_SIZE,
        "period_label": "Last 30 days",
        "includes_demo_data": includes_demo,
        "hour_labels": hour_labels,
        "arrivals_series": arrivals_series,
        "today_series": today_series,
        "avg_crowd_series": avg_crowd_series,
        "median_wait_series": median_wait_series,
        "busiest_windows": busiest_windows,
        "less_crowded_windows": less_crowded_windows,
        "zero_arrival_open_windows": zero_arrival_open_windows,
        "wait_trend_summary": wait_trend_summary,
        "has_timing_constraints": bool(open_hours_set),
        "heatmap_rows": heatmap_rows,
        "selected_day": day_of_week,
    }


def serialize_private_token_status(ticket):
    """Build full private status details for the authenticated token holder only."""
    queue = ticket.queue
    ahead = get_queue_ahead_count(ticket)
    est = compute_queue_wait_estimate(queue, ahead_count=ahead) if queue else None

    if ticket.status == "In Service":
        wait_display = "Currently In Service"
    elif ticket.status == "Called":
        wait_display = "Called — Proceed to Counter Now"
    elif ticket.status in {"Completed", "Cancelled", "No Show"}:
        wait_display = ticket.status
    elif est and not est["insufficient_data"]:
        wait_display = est["estimated_wait_label"]
    else:
        wait_display = "Insufficient Data"

    events = sorted(ticket.events or [], key=lambda e: (e.occurred_at or utcnow(), e.id))
    hosp = ticket.hospital
    hosp_name = (
        hosp.public_profile.public_name
        if hosp and hosp.public_profile and hosp.public_profile.public_name
        else (hosp.name if hosp else "Hospital")
    )
    return {
        "ticket_id": ticket.id,
        "token_number": ticket.token_number,
        "priority_level": ticket.priority_level,
        "status": ticket.status,
        "hospital_name": hosp_name,
        "queue_name": queue.name if queue else "Hospital Queue",
        "queue_code": queue.queue_code if queue else None,
        "queue_status": queue.status if queue else "Unknown",
        "pause_reason": queue.pause_reason if (queue and queue.status == "Paused") else None,
        "department_name": ticket.department.name if ticket.department else None,
        "medical_service_name": ticket.medical_service.name if ticket.medical_service else None,
        "operating_date": ticket.operating_date.isoformat() if ticket.operating_date else None,
        "ahead_count": ahead,
        "estimated_wait_display": wait_display,
        "issued_at": ticket.issued_at.strftime("%Y-%m-%d %H:%M UTC") if ticket.issued_at else None,
        "is_demo": bool(ticket.is_demo),
        "events": [
            {
                "from_status": ev.from_status,
                "to_status": ev.to_status,
                "occurred_at": ev.occurred_at.strftime("%Y-%m-%d %H:%M UTC") if ev.occurred_at else None,
                "notes": ev.notes,
            }
            for ev in events
        ],
    }


def verify_private_token_lookup(token_number, raw_access_code, hospital_id=None):
    """Constant-time token + access_code lookup with uniform anti-enumeration failure message."""
    uniform_error = (
        "No matching queue token was found for the provided token number and access code."
    )
    tok = (token_number or "").strip().upper()
    code = (raw_access_code or "").strip().upper()
    if not tok or not code:
        return False, "Both token number and private access code are required.", None

    candidate_hash = hash_reset_token(code)
    stmt = (
        db.select(QueueTicket)
        .options(
            joinedload(QueueTicket.queue),
            joinedload(QueueTicket.department),
            joinedload(QueueTicket.medical_service),
            joinedload(QueueTicket.hospital).joinedload(Hospital.public_profile),
            joinedload(QueueTicket.events),
        )
        .filter(QueueTicket.token_number == tok)
        .order_by(QueueTicket.operating_date.desc(), QueueTicket.id.desc())
    )
    if hospital_id is not None:
        stmt = stmt.filter(QueueTicket.hospital_id == hospital_id)

    matches = db.session.execute(stmt).unique().scalars().all()
    matched_ticket = None
    for candidate in matches:
        if hmac.compare_digest(candidate.access_code_hash or "", candidate_hash):
            matched_ticket = candidate
            break

    if matched_ticket is None:
        return False, uniform_error, None

    return True, None, serialize_private_token_status(matched_ticket)
