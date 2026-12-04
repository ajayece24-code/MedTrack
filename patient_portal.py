"""Phase 14 Public Patient Portal Blueprint (discovery, doctors, services, timings, live queues, and token tracking)."""

from flask import Blueprint, abort, flash, jsonify, redirect, render_template, request, session, url_for
from flask_login import current_user, login_required
from sqlalchemy import func
from sqlalchemy.orm import joinedload

from extensions import db
from models import (
    ConditionKeywordMapping,
    Department,
    DoctorProfile,
    DoctorSchedule,
    Equipment,
    Hospital,
    MedicalService,
    MedicalServiceEquipment,
    PatientAccount,
    PatientFeedback,
    PublicHospitalProfile,
    QueueTicket,
    ServiceQueue,
    utcnow,
)
from security import (
    PERM_PUBLIC_PORTAL_MANAGE,
    ROLE_SUPER_ADMIN,
    get_role_name,
    permission_required,
    record_security_audit,
    validate_password_strength,
)
from services.hospital_trust import (
    build_hospital_comparison_matrix,
    build_hospital_profile_payload,
    compute_hospital_feedback_summary,
    submit_patient_feedback,
)
from services.patient_portal import (
    DOCTOR_AVAILABILITY_STATUSES,
    EXCLUDED_PUBLIC_STATUSES,
    WEEKDAY_NAMES,
    build_patient_portal_overview,
    compute_doctor_next_slot,
    evaluate_service_availability,
    get_hospital_timings_snapshot,
    get_published_hospital_profiles,
    resolve_currency_for_hospital,
    search_public_discovery,
    serialize_public_equipment,
)
from services.queue_analytics import (
    build_public_queues_payload,
    build_rush_hour_analytics,
    issue_queue_token,
    serialize_private_token_status,
    verify_private_token_lookup,
)

patient_bp = Blueprint("patient", __name__)


def _published_hospital_ids(hospital_id=None):
    return [p.hospital_id for p in get_published_hospital_profiles(hospital_id=hospital_id)]


def _paginate_items(items, page, per_page=24):
    total = len(items)
    pages = max(1, (total + per_page - 1) // per_page)
    safe_page = min(max(1, int(page or 1)), pages)
    start = (safe_page - 1) * per_page
    end = start + per_page
    return items[start:end], {
        "page": safe_page,
        "per_page": per_page,
        "total": total,
        "pages": pages,
        "has_prev": safe_page > 1,
        "has_next": safe_page < pages,
        "prev_num": safe_page - 1,
        "next_num": safe_page + 1,
    }


@patient_bp.route("/search")
def public_search():
    q = (request.args.get("q") or "").strip()
    hospital_id = request.args.get("hospital_id", type=int)
    department = (request.args.get("department") or "").strip()
    overview = build_patient_portal_overview(hospital_id=hospital_id, include_heavy_sections=False)
    results = search_public_discovery(q, hospital_id=hospital_id, department_name=department or None)
    return render_template(
        "patient/search_results.html",
        overview=overview,
        search_results=results,
        selected_hospital_id=hospital_id,
        selected_department=department,
    )


@patient_bp.route("/doctors")
def find_doctors():
    q = (request.args.get("q") or "").strip()
    specialization = (request.args.get("specialization") or "").strip()
    department = (request.args.get("department") or "").strip()
    day = request.args.get("day", type=int)
    availability = (request.args.get("availability") or "").strip()
    hospital_id = request.args.get("hospital_id", type=int)

    pub_profiles = get_published_hospital_profiles(hospital_id=hospital_id)
    pub_ids = [p.hospital_id for p in pub_profiles]
    doctor_cards = []
    specializations = []
    departments_list = []

    if pub_ids:
        all_docs = db.session.execute(
            db.select(DoctorProfile)
            .join(Department)
            .options(joinedload(DoctorProfile.department), joinedload(DoctorProfile.hospital), joinedload(DoctorProfile.schedules))
            .filter(
                DoctorProfile.hospital_id.in_(pub_ids),
                DoctorProfile.is_published.is_(True),
                DoctorProfile.is_active.is_(True),
            )
            .order_by(DoctorProfile.full_name)
        ).unique().scalars().all()
        specializations = sorted({d.specialization for d in all_docs if d.specialization})
        departments_list = sorted({d.department.name for d in all_docs if d.department})

        mapped_dept_ids = set()
        if q:
            pat = f"%{q}%"
            mapped_dept_ids = set(
                db.session.execute(
                    db.select(ConditionKeywordMapping.department_id).filter(
                        ConditionKeywordMapping.hospital_id.in_(pub_ids),
                        ConditionKeywordMapping.is_published.is_(True),
                        db.or_(
                            ConditionKeywordMapping.keyword.ilike(pat),
                            ConditionKeywordMapping.specialty_name.ilike(pat),
                        ),
                    )
                ).scalars().all()
            )

        q_lower = q.lower()
        q_payload = build_public_queues_payload(hospital_id=hospital_id)
        dept_queue_map = {}
        for qc in q_payload["queues"]:
            if qc["department_id"]:
                dept_queue_map.setdefault(qc["department_id"], []).append(qc)

        for doc in all_docs:
            if specialization and doc.specialization != specialization:
                continue
            if department and (doc.department is None or doc.department.name != department):
                continue
            if availability and doc.availability_status != availability:
                continue
            active_days = {s.day_of_week for s in (doc.schedules or []) if s.is_active}
            if day is not None and day not in active_days:
                continue
            if q:
                haystack = " ".join(
                    [
                        doc.full_name or "",
                        doc.specialization or "",
                        doc.qualifications or "",
                        doc.department.name if doc.department else "",
                        doc.consultation_summary or "",
                    ]
                ).lower()
                if q_lower not in haystack and doc.department_id not in mapped_dept_ids:
                    continue

            next_slot = compute_doctor_next_slot(doc, doc.hospital.timezone if doc.hospital else None)
            active_scheds = sorted([s for s in (doc.schedules or []) if s.is_active], key=lambda s: s.day_of_week)
            hours_summary = (
                f"{WEEKDAY_NAMES[active_scheds[0].day_of_week][:3]}–{WEEKDAY_NAMES[active_scheds[-1].day_of_week][:3]} "
                f"{active_scheds[0].start_time.strftime('%H:%M')}–{active_scheds[0].end_time.strftime('%H:%M')}"
                if active_scheds
                else "Contact hospital for OPD hours"
            )
            matching_queues = dept_queue_map.get(doc.department_id, [])
            doctor_cards.append(
                {
                    "doctor": doc,
                    "next_slot": next_slot,
                    "hours_summary": hours_summary,
                    "live_queue": matching_queues[0] if matching_queues else None,
                    "is_demo": bool("[DEMO]" in (doc.full_name or "").upper() or (doc.hospital and "DEMO" in (doc.hospital.code or "").upper())),
                }
            )

    page = request.args.get("page", type=int) or 1
    paged_doctors, pagination = _paginate_items(doctor_cards, page, per_page=24)

    return render_template(
        "patient/directory_section.html",
        section_title="Find Doctors & Specialists",
        section_subtitle="Verified specialist directory. Scheduled consultation hours do not guarantee confirmed appointment slots.",
        section_kind="doctors",
        doctor_cards=paged_doctors,
        pagination=pagination,
        specializations=specializations,
        departments_list=departments_list,
        availability_options=DOCTOR_AVAILABILITY_STATUSES,
        weekday_names=WEEKDAY_NAMES,
        search_query=q,
        selected_specialization=specialization,
        selected_department=department,
        selected_day=day,
        selected_availability=availability,
        overview=build_patient_portal_overview(hospital_id=hospital_id, include_heavy_sections=False),
    )


@patient_bp.route("/doctors/<int:doctor_id>")
def doctor_profile(doctor_id):
    pub_ids = _published_hospital_ids()
    doctor = db.session.execute(
        db.select(DoctorProfile)
        .options(
            joinedload(DoctorProfile.department),
            joinedload(DoctorProfile.hospital).joinedload(Hospital.public_profile),
            joinedload(DoctorProfile.schedules),
        )
        .filter_by(id=doctor_id, is_published=True, is_active=True)
    ).unique().scalar_one_or_none()
    if doctor is None or doctor.hospital_id not in pub_ids:
        abort(404)
    next_slot = compute_doctor_next_slot(doctor, doctor.hospital.timezone if doctor.hospital else None)
    return render_template(
        "patient/doctor_detail.html",
        doctor=doctor,
        next_slot=next_slot,
        weekday_names=WEEKDAY_NAMES,
    )


@patient_bp.route("/services")
def medical_tests():
    q = (request.args.get("q") or "").strip()
    category = (request.args.get("category") or "").strip()
    department = (request.args.get("department") or "").strip()
    availability_filter = (request.args.get("availability") or "").strip()
    hospital_id = request.args.get("hospital_id", type=int)

    pub_profiles = get_published_hospital_profiles(hospital_id=hospital_id)
    pub_ids = [p.hospital_id for p in pub_profiles]
    timings_by_hosp = {p.hospital_id: get_hospital_timings_snapshot(p.hospital) for p in pub_profiles}
    services_view = []
    categories_list = []
    departments_list = []
    availability_states = [
        "Available",
        "Outside operating hours",
        "Temporarily unavailable",
        "Equipment unavailable",
        "Personnel availability unconfirmed",
        "Contact hospital",
    ]

    if pub_ids:
        all_svcs = db.session.execute(
            db.select(MedicalService)
            .join(Department)
            .options(
                joinedload(MedicalService.department),
                joinedload(MedicalService.hospital),
                joinedload(MedicalService.equipment_links).joinedload(MedicalServiceEquipment.equipment).joinedload(Equipment.department),
                joinedload(MedicalService.equipment_links).joinedload(MedicalServiceEquipment.equipment).joinedload(Equipment.category),
                joinedload(MedicalService.equipment_links).joinedload(MedicalServiceEquipment.equipment).joinedload(Equipment.hospital).joinedload(Hospital.public_profile),
            )
            .filter(
                MedicalService.hospital_id.in_(pub_ids),
                MedicalService.is_published.is_(True),
                MedicalService.is_active.is_(True),
            )
            .order_by(MedicalService.name)
        ).unique().scalars().all()
        categories_list = sorted({s.category for s in all_svcs if s.category})
        departments_list = sorted({s.department.name for s in all_svcs if s.department})

        q_payload = build_public_queues_payload(hospital_id=hospital_id)
        svc_queue_map = {qc["medical_service_id"]: qc for qc in q_payload["queues"] if qc["medical_service_id"]}
        dept_queue_map = {}
        for qc in q_payload["queues"]:
            if qc["department_id"]:
                dept_queue_map.setdefault(qc["department_id"], qc)

        q_lower = q.lower()
        for svc in all_svcs:
            if category and svc.category != category:
                continue
            if department and (svc.department is None or svc.department.name != department):
                continue
            avail = evaluate_service_availability(svc, timings_snapshot=timings_by_hosp.get(svc.hospital_id))
            if availability_filter and avail[1] != availability_filter:
                continue
            if q:
                haystack = " ".join(
                    [
                        svc.name or "",
                        svc.service_code or "",
                        svc.category or "",
                        svc.description or "",
                        svc.department.name if svc.department else "",
                    ]
                ).lower()
                if q_lower not in haystack:
                    continue

            req_eq = [
                serialize_public_equipment(link.equipment)
                for link in (svc.equipment_links or [])
                if link.is_required and link.equipment and link.equipment.status not in EXCLUDED_PUBLIC_STATUSES
            ]
            sup_eq = [
                serialize_public_equipment(link.equipment)
                for link in (svc.equipment_links or [])
                if (not link.is_required) and link.equipment and link.equipment.status not in EXCLUDED_PUBLIC_STATUSES
            ]
            lead_eq = req_eq[0] if req_eq else (sup_eq[0] if sup_eq else None)
            linked_q = svc_queue_map.get(svc.id) or dept_queue_map.get(svc.department_id)
            curr_code, curr_sym = resolve_currency_for_hospital(svc.hospital)
            services_view.append(
                {
                    "service": svc,
                    "availability": avail,
                    "required_equipment": req_eq,
                    "supporting_equipment": sup_eq,
                    "lead_equipment": lead_eq,
                    "linked_queue": linked_q,
                    "currency_code": curr_code,
                    "currency_symbol": curr_sym,
                    "is_demo": bool("[DEMO]" in (svc.name or "").upper() or (svc.service_code or "").upper().startswith("DEMO-")),
                }
            )

    page = request.args.get("page", type=int) or 1
    paged_services, pagination = _paginate_items(services_view, page, per_page=24)

    return render_template(
        "patient/directory_section.html",
        section_title="Medical Tests & Diagnostic Services",
        section_subtitle="Service availability reflects administrative status, personnel confirmation, operating hours, and required equipment status.",
        section_kind="services",
        services=paged_services,
        pagination=pagination,
        categories_list=categories_list,
        departments_list=departments_list,
        availability_states=availability_states,
        search_query=q,
        selected_category=category,
        selected_department=department,
        selected_availability=availability_filter,
        overview=build_patient_portal_overview(hospital_id=hospital_id, include_heavy_sections=False),
    )


@patient_bp.route("/services/<int:service_id>")
def service_detail(service_id):
    pub_ids = _published_hospital_ids()
    svc = db.session.execute(
        db.select(MedicalService)
        .options(
            joinedload(MedicalService.department),
            joinedload(MedicalService.hospital).joinedload(Hospital.public_profile),
            joinedload(MedicalService.equipment_links).joinedload(MedicalServiceEquipment.equipment).joinedload(Equipment.department),
            joinedload(MedicalService.equipment_links).joinedload(MedicalServiceEquipment.equipment).joinedload(Equipment.category),
            joinedload(MedicalService.equipment_links).joinedload(MedicalServiceEquipment.equipment).joinedload(Equipment.hospital).joinedload(Hospital.public_profile),
        )
        .filter_by(id=service_id, is_published=True, is_active=True)
    ).unique().scalar_one_or_none()
    if svc is None or svc.hospital_id not in pub_ids:
        abort(404)

    timings_snap = get_hospital_timings_snapshot(svc.hospital)
    avail = evaluate_service_availability(svc, timings_snapshot=timings_snap)
    req_eq = [
        serialize_public_equipment(link.equipment)
        for link in (svc.equipment_links or [])
        if link.is_required and link.equipment and link.equipment.status not in EXCLUDED_PUBLIC_STATUSES
    ]
    sup_eq = [
        serialize_public_equipment(link.equipment)
        for link in (svc.equipment_links or [])
        if (not link.is_required) and link.equipment and link.equipment.status not in EXCLUDED_PUBLIC_STATUSES
    ]
    lead_eq = req_eq[0] if req_eq else (sup_eq[0] if sup_eq else None)

    q_payload = build_public_queues_payload(hospital_id=svc.hospital_id)
    linked_q = next((qc for qc in q_payload["queues"] if qc["medical_service_id"] == svc.id), None)
    if linked_q is None:
        linked_q = next((qc for qc in q_payload["queues"] if qc["department_id"] == svc.department_id), None)

    curr_code, curr_sym = resolve_currency_for_hospital(svc.hospital)
    hosp_name = (
        svc.hospital.public_profile.public_name
        if svc.hospital and svc.hospital.public_profile and svc.hospital.public_profile.public_name
        else svc.hospital.name
    )
    return render_template(
        "patient/service_detail.html",
        service=svc,
        hospital_name=hosp_name,
        availability=avail,
        required_equipment=req_eq,
        supporting_equipment=sup_eq,
        lead_equipment=lead_eq,
        linked_queue=linked_q,
        currency_code=curr_code,
        currency_symbol=curr_sym,
    )


@patient_bp.route("/public-equipment")
def public_equipment():
    q = (request.args.get("q") or "").strip()
    category = (request.args.get("category") or "").strip()
    department = (request.args.get("department") or "").strip()
    status_filter = (request.args.get("status") or "").strip()
    hospital_id = request.args.get("hospital_id", type=int)

    pub_ids = _published_hospital_ids(hospital_id=hospital_id)
    items = []
    categories_list = []
    departments_list = []
    if pub_ids:
        raw_items = db.session.execute(
            db.select(Equipment)
            .join(Department)
            .options(
                joinedload(Equipment.department),
                joinedload(Equipment.category),
                joinedload(Equipment.hospital).joinedload(Hospital.public_profile),
            )
            .filter(
                Equipment.hospital_id.in_(pub_ids),
                Equipment.is_public_listed.is_(True),
                ~Equipment.status.in_(EXCLUDED_PUBLIC_STATUSES),
            )
            .order_by(Equipment.name)
        ).scalars().all()
        serialized = [serialize_public_equipment(eq) for eq in raw_items]
        categories_list = sorted({it["category_name"] for it in serialized if it["category_name"]})
        departments_list = sorted({it["department_name"] for it in serialized if it["department_name"]})
        q_lower = q.lower()
        for it in serialized:
            if category and it["category_name"] != category:
                continue
            if department and it["department_name"] != department:
                continue
            if status_filter and it["status_label"] != status_filter:
                continue
            if q and q_lower not in f"{it['equipment_name']} {it['manufacturer']} {it['model_number']} {it['category_name']} {it['department_name']} {it['clinical_purpose']}".lower():
                continue
            items.append(it)

    page = request.args.get("page", type=int) or 1
    paged_items, pagination = _paginate_items(items, page, per_page=24)

    return render_template(
        "patient/directory_section.html",
        section_title="Public Equipment Transparency Catalogue",
        section_subtitle="Approved hospital equipment categories, operational status, maintenance & calibration transparency (internal serials, QR tokens, locations, and costs redacted).",
        section_kind="equipment",
        equipment_items=paged_items,
        pagination=pagination,
        categories_list=categories_list,
        departments_list=departments_list,
        search_query=q,
        selected_category=category,
        selected_department=department,
        selected_status=status_filter,
        overview=build_patient_portal_overview(hospital_id=hospital_id, include_heavy_sections=False),
    )


@patient_bp.route("/departments-directory")
def departments_directory():
    pub_ids = _published_hospital_ids()
    depts = []
    dept_queue_map = {}
    if pub_ids:
        depts = db.session.execute(
            db.select(Department)
            .options(joinedload(Department.hospital))
            .filter(Department.hospital_id.in_(pub_ids), Department.is_active.is_(True))
            .order_by(Department.name)
        ).scalars().all()
        q_payload = build_public_queues_payload()
        for q_card in q_payload["queues"]:
            if q_card["department_id"]:
                dept_queue_map.setdefault(q_card["department_id"], []).append(q_card)
    return render_template(
        "patient/directory_section.html",
        section_title="Hospital Departments Directory",
        section_subtitle="Clinical and diagnostic units published by participating hospitals.",
        section_kind="departments",
        departments=depts,
        dept_queue_map=dept_queue_map,
        overview=build_patient_portal_overview(include_heavy_sections=False),
    )


@patient_bp.route("/timings")
def hospital_timings():
    profiles = get_published_hospital_profiles()
    snapshots = [
        {"hospital_name": p.public_name or p.hospital.name, "snapshot": get_hospital_timings_snapshot(p.hospital)}
        for p in profiles
    ]
    return render_template(
        "patient/directory_section.html",
        section_title="Hospital & Department Timings",
        section_subtitle="Real-time Open/Closed status, next available operating periods, and holidays in each hospital's configured timezone.",
        section_kind="timings",
        timing_snapshots=snapshots,
        overview=build_patient_portal_overview(include_heavy_sections=False),
    )


def _current_patient_account():
    acct_id = session.get("patient_account_id")
    if not acct_id:
        return None
    acct = db.session.get(PatientAccount, acct_id)
    if acct is None or not acct.is_active:
        session.pop("patient_account_id", None)
        return None
    return acct


@patient_bp.route("/queue")
def live_queue():
    hospital_id = request.args.get("hospital_id", type=int)
    department = (request.args.get("department") or "").strip()
    service_id = request.args.get("service_id", type=int)
    day_of_week = request.args.get("day", type=int)
    if day_of_week is not None and not (0 <= day_of_week <= 6):
        day_of_week = None

    pub_profiles = get_published_hospital_profiles()
    pub_ids = [p.hospital_id for p in pub_profiles]
    departments_list = []
    services_list = []
    dept_id_filter = None

    if pub_ids:
        dept_rows = db.session.execute(
            db.select(Department)
            .filter(Department.hospital_id.in_(pub_ids), Department.is_active.is_(True))
            .order_by(Department.name)
        ).scalars().all()
        departments_list = sorted({d.name for d in dept_rows})
        if department:
            matched_dept = next(
                (
                    d
                    for d in dept_rows
                    if d.name == department and (hospital_id is None or d.hospital_id == hospital_id)
                ),
                None,
            )
            dept_id_filter = matched_dept.id if matched_dept else -1

        services_list = db.session.execute(
            db.select(MedicalService)
            .filter(
                MedicalService.hospital_id.in_(pub_ids),
                MedicalService.is_published.is_(True),
                MedicalService.is_active.is_(True),
            )
            .order_by(MedicalService.name)
        ).scalars().all()

    queues_payload = build_public_queues_payload(
        hospital_id=hospital_id,
        department_name=department or None,
        service_id=service_id,
    )
    rush_analytics = build_rush_hour_analytics(
        hospital_id=hospital_id,
        department_id=dept_id_filter if dept_id_filter != -1 else None,
        day_of_week=day_of_week,
        published_only=True,
    )

    return render_template(
        "patient/queue.html",
        queues_payload=queues_payload,
        rush_analytics=rush_analytics,
        published_hospitals=[
            {"id": p.hospital_id, "name": p.public_name or p.hospital.name} for p in pub_profiles
        ],
        departments_list=departments_list,
        services_list=services_list,
        weekday_names=WEEKDAY_NAMES,
        selected_hospital_id=hospital_id,
        selected_department=department,
        selected_service_id=service_id,
        selected_day=day_of_week,
        patient_account=_current_patient_account(),
        overview=build_patient_portal_overview(hospital_id=hospital_id, include_heavy_sections=False),
    )


@patient_bp.route("/api/public/queues")
def api_public_queues():
    hospital_id = request.args.get("hospital_id", type=int)
    department = (request.args.get("department") or "").strip() or None
    service_id = request.args.get("service_id", type=int)
    payload = build_public_queues_payload(
        hospital_id=hospital_id,
        department_name=department,
        service_id=service_id,
    )
    resp = jsonify(payload)
    resp.headers["Cache-Control"] = "no-store, max-age=0"
    return resp


@patient_bp.route("/queue/track", methods=["GET", "POST"])
def track_token():
    lookup_error = None
    tracked_token = None
    token_input = (request.form.get("token_number") or request.args.get("token_number") or "").strip()
    access_code_input = (request.form.get("access_code") or "").strip()

    if request.method == "POST":
        ok, err_msg, result_data = verify_private_token_lookup(token_input, access_code_input)
        if ok:
            tracked_token = result_data
        else:
            lookup_error = err_msg

    acct = _current_patient_account()
    account_tickets = []
    open_queues = []
    if acct is not None:
        raw_tickets = db.session.execute(
            db.select(QueueTicket)
            .options(
                joinedload(QueueTicket.queue),
                joinedload(QueueTicket.department),
                joinedload(QueueTicket.medical_service),
                joinedload(QueueTicket.hospital).joinedload(Hospital.public_profile),
                joinedload(QueueTicket.events),
            )
            .filter(QueueTicket.patient_account_id == acct.id)
            .order_by(QueueTicket.issued_at.desc(), QueueTicket.id.desc())
            .limit(15)
        ).unique().scalars().all()
        account_tickets = [serialize_private_token_status(t) for t in raw_tickets]

        pub_ids = _published_hospital_ids()
        if pub_ids:
            open_queues = db.session.execute(
                db.select(ServiceQueue)
                .options(joinedload(ServiceQueue.hospital), joinedload(ServiceQueue.department))
                .filter(
                    ServiceQueue.hospital_id.in_(pub_ids),
                    ServiceQueue.is_published.is_(True),
                    ServiceQueue.is_active.is_(True),
                    ServiceQueue.status == "Open",
                )
                .order_by(ServiceQueue.name)
            ).scalars().all()

    issued_patient_receipt = session.pop("patient_issued_receipt", None)
    return render_template(
        "patient/token_status.html",
        token_input=token_input,
        lookup_error=lookup_error,
        tracked_token=tracked_token,
        patient_account=acct,
        account_tickets=account_tickets,
        open_queues=open_queues,
        issued_patient_receipt=issued_patient_receipt,
    )


@patient_bp.route("/patient/account/register", methods=["POST"])
def patient_account_register():
    email = (request.form.get("email") or "").strip().lower()
    display_name = (request.form.get("display_name") or "").strip()
    password = request.form.get("password") or ""

    if not email or "@" not in email or not display_name:
        flash("Valid email address and display name are required for a patient account.", "danger")
        return redirect(url_for("patient.track_token"))

    pw_err = validate_password_strength(password)
    if pw_err:
        flash(pw_err, "danger")
        return redirect(url_for("patient.track_token"))

    existing = db.session.execute(
        db.select(PatientAccount).filter(func.lower(PatientAccount.email) == email)
    ).scalar_one_or_none()
    if existing is not None:
        flash("If that email already belongs to a patient account, please sign in instead.", "warning")
        return redirect(url_for("patient.track_token"))

    acct = PatientAccount(email=email, display_name=display_name[:120], is_active=True, last_login_at=utcnow())
    acct.set_password(password)
    db.session.add(acct)
    db.session.commit()
    session["patient_account_id"] = acct.id
    flash("Optional patient portal account created and signed in.", "success")
    return redirect(url_for("patient.track_token"))


@patient_bp.route("/patient/account/login", methods=["POST"])
def patient_account_login():
    email = (request.form.get("email") or "").strip().lower()
    password = request.form.get("password") or ""
    acct = db.session.execute(
        db.select(PatientAccount).filter(func.lower(PatientAccount.email) == email)
    ).scalar_one_or_none()
    if acct is None or not acct.is_active or not acct.verify_password(password):
        flash("Invalid patient account credentials.", "danger")
        return redirect(url_for("patient.track_token"))

    acct.last_login_at = utcnow()
    db.session.commit()
    session["patient_account_id"] = acct.id
    flash(f"Signed in to Patient Account ({acct.display_name}).", "success")
    return redirect(url_for("patient.track_token"))


@patient_bp.route("/patient/account/logout", methods=["POST"])
def patient_account_logout():
    session.pop("patient_account_id", None)
    session.pop("patient_issued_receipt", None)
    flash("Signed out of your patient portal session.", "info")
    return redirect(url_for("patient.track_token"))


@patient_bp.route("/patient/account/request-token", methods=["POST"])
def patient_account_request_token():
    acct = _current_patient_account()
    if acct is None:
        flash("Sign in to your patient account to generate a self-check-in token.", "warning")
        return redirect(url_for("patient.track_token"))

    queue_id = request.form.get("queue_id", type=int)
    queue = db.session.get(ServiceQueue, queue_id) if queue_id else None
    pub_ids = _published_hospital_ids()
    if queue is None or not queue.is_published or queue.hospital_id not in pub_ids:
        flash("Selected public service queue was not found.", "danger")
        return redirect(url_for("patient.track_token"))

    try:
        ticket, raw_code = issue_queue_token(
            queue,
            priority_level="Standard",
            patient_account_id=acct.id,
            notes="Self-issued via Patient Account Portal.",
            auto_check_in=False,
        )
        db.session.commit()
        session["patient_issued_receipt"] = {
            "token_number": ticket.token_number,
            "access_code": raw_code,
            "queue_name": queue.name,
            "operating_date": ticket.operating_date.isoformat(),
        }
        flash(
            f"Queue token {ticket.token_number} issued. Check in on arrival at the hospital desk.",
            "success",
        )
    except (ValueError, RuntimeError) as exc:
        db.session.rollback()
        flash(str(exc), "danger")

    return redirect(url_for("patient.track_token"))


@patient_bp.route("/hospitals/<int:hospital_id>")
@patient_bp.route("/hospital/<int:hospital_id>")
def hospital_profile(hospital_id):
    pkg = build_hospital_profile_payload(hospital_id)
    if pkg is None:
        abort(404)
    return render_template("patient/hospital_profile.html", pkg=pkg)


@patient_bp.route("/compare-hospitals")
def compare_hospitals():
    raw_ids = request.args.getlist("hospital_id") or request.args.getlist("h")
    selected_ids = []
    for raw in raw_ids:
        try:
            val = int(raw)
            if val not in selected_ids:
                selected_ids.append(val)
        except (TypeError, ValueError):
            continue

    department = (request.args.get("department") or "").strip() or None
    specialization = (request.args.get("specialization") or "").strip() or None
    service_q = (request.args.get("service_q") or "").strip() or None

    matrix = build_hospital_comparison_matrix(
        selected_ids=selected_ids or None,
        department_name=department,
        specialization=specialization,
        service_query=service_q,
    )
    pub_ids = _published_hospital_ids()
    dept_options = []
    spec_options = []
    if pub_ids:
        dept_options = sorted(
            {
                d.name
                for d in db.session.execute(
                    db.select(Department).filter(Department.hospital_id.in_(pub_ids), Department.is_active.is_(True))
                ).scalars().all()
            }
        )
        spec_options = sorted(
            {
                doc.specialization
                for doc in db.session.execute(
                    db.select(DoctorProfile).filter(
                        DoctorProfile.hospital_id.in_(pub_ids),
                        DoctorProfile.is_published.is_(True),
                        DoctorProfile.is_active.is_(True),
                    )
                ).scalars().all()
                if doc.specialization
            }
        )

    return render_template(
        "patient/compare.html",
        matrix=matrix,
        dept_options=dept_options,
        spec_options=spec_options,
        selected_department=department or "",
        selected_specialization=specialization or "",
        selected_service_q=service_q or "",
    )


@patient_bp.route("/feedback", methods=["GET", "POST"])
def patient_feedback():
    pub_profiles = get_published_hospital_profiles()
    pub_ids = [p.hospital_id for p in pub_profiles if p.show_feedback_section]
    acct = _current_patient_account()

    if request.method == "POST":
        hosp_id = request.form.get("hospital_id", type=int)
        if not hosp_id and len(pub_ids) == 1:
            hosp_id = pub_ids[0]
        dept_id = request.form.get("department_id", type=int)
        svc_id = request.form.get("medical_service_id", type=int)
        cleanliness = request.form.get("cleanliness_rating", type=int)
        staff = request.form.get("staff_rating", type=int)
        wait_r = request.form.get("wait_time_rating", type=int)
        eq_r = request.form.get("equipment_rating", type=int)
        overall = request.form.get("overall_rating", type=int)
        comment = request.form.get("comment") or ""
        token_num = request.form.get("token_number") or ""
        access_code = request.form.get("access_code") or ""

        try:
            fb = submit_patient_feedback(
                hospital_id=hosp_id,
                cleanliness_rating=cleanliness,
                staff_rating=staff,
                wait_time_rating=wait_r,
                equipment_rating=eq_r,
                overall_rating=overall,
                comment=comment,
                department_id=dept_id,
                medical_service_id=svc_id,
                token_number=token_num,
                access_code=access_code,
                patient_account_id=acct.id if acct else None,
            )
            verified_msg = " as a Verified Visit Review" if fb.is_verified_visit else ""
            flash(f"Thank you! Your anonymous feedback has been submitted{verified_msg}.", "success")
            return redirect(url_for("patient.patient_feedback", hospital_id=hosp_id))
        except ValueError as exc:
            flash(str(exc), "danger")

    selected_hospital_id = request.args.get("hospital_id", type=int)
    if selected_hospital_id is None and len(pub_ids) == 1:
        selected_hospital_id = pub_ids[0]
    selected_department_id = request.args.get("department_id", type=int)
    verified_only = bool(request.args.get("verified_only"))
    sort_by = (request.args.get("sort") or "newest").strip().lower()
    if sort_by not in {"newest", "highest", "lowest", "verified"}:
        sort_by = "newest"

    summary = (
        compute_hospital_feedback_summary(selected_hospital_id)
        if selected_hospital_id and selected_hospital_id in pub_ids
        else {
            "has_reviews": False,
            "status_label": "No Reviews Yet",
            "total_count": 0,
            "verified_count": 0,
            "unverified_count": 0,
            "demo_excluded_count": 0,
            "is_demo_ratings": False,
            "avg_overall": None,
            "category_averages": {"cleanliness": None, "staff": None, "wait_time": None, "equipment": None},
            "distribution": [{"stars": s, "count": 0, "pct": 0} for s in (5, 4, 3, 2, 1)],
            "reviews": [],
        }
    )

    reviews = []
    if pub_ids:
        rev_q = (
            db.select(PatientFeedback)
            .options(
                joinedload(PatientFeedback.hospital).joinedload(Hospital.public_profile),
                joinedload(PatientFeedback.department),
                joinedload(PatientFeedback.medical_service),
            )
            .filter(
                PatientFeedback.hospital_id.in_(pub_ids),
                PatientFeedback.moderation_status == "Published",
            )
        )
        if selected_hospital_id and selected_hospital_id in pub_ids:
            rev_q = rev_q.filter(PatientFeedback.hospital_id == selected_hospital_id)
        if selected_department_id:
            rev_q = rev_q.filter(PatientFeedback.department_id == selected_department_id)
        if verified_only:
            rev_q = rev_q.filter(PatientFeedback.is_verified_visit.is_(True))

        if sort_by == "highest":
            rev_q = rev_q.order_by(PatientFeedback.overall_rating.desc(), PatientFeedback.created_at.desc())
        elif sort_by == "lowest":
            rev_q = rev_q.order_by(PatientFeedback.overall_rating.asc(), PatientFeedback.created_at.desc())
        elif sort_by == "verified":
            rev_q = rev_q.order_by(PatientFeedback.is_verified_visit.desc(), PatientFeedback.created_at.desc())
        else:
            rev_q = rev_q.order_by(PatientFeedback.created_at.desc(), PatientFeedback.id.desc())

        reviews = db.session.execute(rev_q.limit(500)).scalars().all()

        # Recompute aggregate across all published hospitals if no single hospital was selected
        if selected_hospital_id is None and len(pub_ids) > 1:
            # Summarize across all published feedback-enabled hospitals combined if multiple exist
            all_h_reviews = [r for r in reviews]
            genuine_all = [r for r in all_h_reviews if not r.is_demo]
            cohort = genuine_all if genuine_all else all_h_reviews
            if cohort:
                tot = len(cohort)
                summary = {
                    "has_reviews": True,
                    "status_label": f"{round(sum(r.overall_rating for r in cohort)/tot, 1)} / 5 ({tot} reviews)",
                    "total_count": tot,
                    "verified_count": sum(1 for r in cohort if r.is_verified_visit),
                    "unverified_count": sum(1 for r in cohort if not r.is_verified_visit),
                    "demo_excluded_count": len(all_h_reviews) - len(genuine_all) if genuine_all else 0,
                    "is_demo_ratings": not bool(genuine_all),
                    "avg_overall": round(sum(r.overall_rating for r in cohort) / tot, 1),
                    "category_averages": {
                        "cleanliness": round(sum(r.cleanliness_rating for r in cohort) / tot, 1),
                        "staff": round(sum(r.staff_rating for r in cohort) / tot, 1),
                        "wait_time": round(sum(r.wait_time_rating for r in cohort) / tot, 1),
                        "equipment": round(sum(r.equipment_rating for r in cohort) / tot, 1),
                    },
                    "distribution": [
                        {
                            "stars": s,
                            "count": sum(1 for r in cohort if r.overall_rating == s),
                            "pct": round((sum(1 for r in cohort if r.overall_rating == s) / tot) * 100),
                        }
                        for s in (5, 4, 3, 2, 1)
                    ],
                    "reviews": cohort,
                }

    total_reviews_count = len(reviews)
    page = request.args.get("page", type=int) or 1
    paged_reviews, fb_pagination = _paginate_items(reviews, page, per_page=20)

    departments_options = []
    services_options = []
    if pub_ids:
        target_hosp_ids = [selected_hospital_id] if (selected_hospital_id and selected_hospital_id in pub_ids) else pub_ids
        departments_options = db.session.execute(
            db.select(Department)
            .filter(Department.hospital_id.in_(target_hosp_ids), Department.is_active.is_(True))
            .order_by(Department.name)
        ).scalars().all()
        services_options = db.session.execute(
            db.select(MedicalService)
            .filter(
                MedicalService.hospital_id.in_(target_hosp_ids),
                MedicalService.is_published.is_(True),
                MedicalService.is_active.is_(True),
            )
            .order_by(MedicalService.name)
        ).scalars().all()

    return render_template(
        "patient/feedback.html",
        feedback_hospitals=[
            {"id": p.hospital_id, "name": p.public_name or p.hospital.name}
            for p in pub_profiles
            if p.show_feedback_section
        ],
        departments_options=departments_options,
        services_options=services_options,
        summary=summary,
        reviews=paged_reviews,
        total_reviews_count=total_reviews_count,
        pagination=fb_pagination,
        selected_hospital_id=selected_hospital_id,
        selected_department_id=selected_department_id,
        verified_only=verified_only,
        sort_by=sort_by,
        patient_account=acct,
    )


@patient_bp.route("/hospital/public_profile", methods=["POST"])
@login_required
@permission_required(PERM_PUBLIC_PORTAL_MANAGE)
def update_public_profile():
    hospital_id = request.form.get("hospital_id", type=int) or current_user.hospital_id
    if get_role_name(current_user) != ROLE_SUPER_ADMIN and hospital_id != current_user.hospital_id:
        abort(403)
    hospital = db.session.get(Hospital, hospital_id) if hospital_id else None
    if hospital is None:
        flash("Hospital record not found.", "danger")
        return redirect(url_for("hospital_admin.overview"))

    profile = db.session.execute(
        db.select(PublicHospitalProfile).filter_by(hospital_id=hospital.id)
    ).scalar_one_or_none()
    if profile is None:
        profile = PublicHospitalProfile(hospital_id=hospital.id)
        db.session.add(profile)

    profile.is_published = bool(request.form.get("is_published"))
    profile.public_name = (request.form.get("public_name") or "").strip() or hospital.name
    profile.tagline = (request.form.get("tagline") or "").strip() or None
    profile.public_summary = (request.form.get("public_summary") or "").strip() or None
    profile.accreditations_text = (request.form.get("accreditations_text") or "").strip() or None
    profile.last_verified_at = utcnow()

    record_security_audit(
        "PUBLIC_PROFILE_UPDATED",
        "Hospital",
        hospital.id,
        f"Updated public publication state (is_published={profile.is_published}) for '{hospital.code}'.",
    )
    db.session.commit()
    flash("Public hospital publication settings updated.", "success")
    return redirect(url_for("hospital_admin.overview"))
