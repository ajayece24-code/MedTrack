"""Phase 14D Patient Feedback, Equipment Transparency, Hospital Profile, and Comparison Services."""

from datetime import timedelta
import hmac
import re

from sqlalchemy import func
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import joinedload

from extensions import db
from models import (
    CalibrationRecord,
    Department,
    DoctorProfile,
    Equipment,
    Hospital,
    MaintenanceRecord,
    MaintenanceWorkOrder,
    MedicalService,
    MedicalServiceEquipment,
    PatientFeedback,
    PublicHospitalProfile,
    QueueTicket,
    utcnow,
)
from security import hash_reset_token
from services.patient_portal import (
    EXCLUDED_PUBLIC_STATUSES,
    compute_doctor_next_slot,
    evaluate_service_availability,
    get_hospital_timings_snapshot,
    get_published_hospital_profiles,
    resolve_currency_for_hospital,
    serialize_public_equipment,
)
from services.queue_analytics import build_public_queues_payload, build_rush_hour_analytics

EMAIL_PII_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
PHONE_PII_RE = re.compile(r"(?:\+?\d[\s\-().]*){8,15}")
MODERATION_STATUSES = ["Published", "Hidden", "Flagged"]


def validate_feedback_comment_privacy(comment_text):
    """Prevent accidental submission of emails, phone numbers, or excessive free text in public reviews."""
    cleaned = (comment_text or "").strip()
    if not cleaned:
        return None, None
    if len(cleaned) > 1500:
        return None, "Written feedback cannot exceed 1500 characters."
    if EMAIL_PII_RE.search(cleaned):
        return None, "For your privacy, remove any email address from public written feedback."
    if PHONE_PII_RE.search(cleaned):
        return None, "For your privacy, remove any phone number or multi-digit personal ID from public written feedback."
    return cleaned, None


def compute_hospital_transparency_metrics(hospital):
    """Calculate public-safe aggregate equipment maintenance & calibration indicators (excluding Retired assets)."""
    today = utcnow().date()
    cutoff_30d = utcnow() - timedelta(days=30)

    all_eq = db.session.execute(
        db.select(Equipment)
        .options(joinedload(Equipment.category), joinedload(Equipment.department))
        .filter(Equipment.hospital_id == hospital.id)
    ).scalars().all()

    retired_count = sum(1 for e in all_eq if e.status == "Retired")
    active_eq = [e for e in all_eq if e.status != "Retired"]
    active_ids = [e.id for e in active_eq]
    active_total = len(active_eq)

    published_eq = [
        e for e in active_eq if e.is_public_listed and e.status not in EXCLUDED_PUBLIC_STATUSES
    ]
    published_categories = sorted({e.category_name for e in published_eq if e.category_name})

    # Condition breakdown strictly in public-safe categories
    operational_cnt = sum(1 for e in active_eq if e.status in {"Available", "In Use"})
    under_maint_cnt = sum(1 for e in active_eq if e.status in {"Under Maintenance", "Maintenance"})
    out_service_cnt = sum(1 for e in active_eq if e.status == "Out of Service")
    missing_cnt = sum(1 for e in active_eq if e.status == "Missing")

    # Maintenance schedule coverage & compliance (missing schedule/date treated strictly as Unknown)
    latest_maint_by_eq = {}
    if active_ids:
        maint_rows = db.session.execute(
            db.select(MaintenanceRecord.equipment_id, func.max(MaintenanceRecord.maintenance_date))
            .filter(MaintenanceRecord.equipment_id.in_(active_ids))
            .group_by(MaintenanceRecord.equipment_id)
        ).all()
        latest_maint_by_eq = {eid: dt for eid, dt in maint_rows}

    sched_tracked = 0
    maint_known_due = 0
    maint_compliant = 0
    maint_overdue = 0
    for eq in active_eq:
        has_sched = bool(eq.maintenance_frequency or eq.maintenance_date is not None)
        if has_sched:
            sched_tracked += 1
        due_date = eq.maintenance_date
        if due_date is not None:
            maint_known_due += 1
            if due_date >= today and eq.status not in {"Under Maintenance", "Out of Service"}:
                maint_compliant += 1
            else:
                maint_overdue += 1
        elif eq.id in latest_maint_by_eq and latest_maint_by_eq[eq.id] is not None:
            # Has maintenance history without next due date: count as unknown compliance, not auto-compliant
            pass

    maint_unknown = active_total - maint_known_due
    schedule_coverage_pct = round((sched_tracked / active_total) * 100, 1) if active_total > 0 else None
    maint_compliance_pct = round((maint_compliant / maint_known_due) * 100, 1) if maint_known_due > 0 else None

    # Calibration compliance (latest CalibrationRecord result or next_calibration_date >= today)
    latest_cal_by_eq = {}
    if active_ids:
        cal_rows = db.session.execute(
            db.select(CalibrationRecord)
            .filter(CalibrationRecord.equipment_id.in_(active_ids))
            .order_by(CalibrationRecord.calibration_date.desc(), CalibrationRecord.id.desc())
        ).scalars().all()
        for cr in cal_rows:
            if cr.equipment_id not in latest_cal_by_eq:
                latest_cal_by_eq[cr.equipment_id] = cr

    cal_tracked = 0
    cal_compliant = 0
    cal_overdue_or_failed = 0
    for eq in active_eq:
        latest_cal = latest_cal_by_eq.get(eq.id)
        due_cal = eq.next_calibration_date or (latest_cal.next_due_date if latest_cal else None)
        if due_cal is not None or latest_cal is not None:
            cal_tracked += 1
            failed = latest_cal is not None and (latest_cal.result or "").lower() == "fail"
            if (due_cal is not None and due_cal >= today) and not failed:
                cal_compliant += 1
            else:
                cal_overdue_or_failed += 1
    cal_unknown = active_total - cal_tracked
    cal_compliance_pct = round((cal_compliant / cal_tracked) * 100, 1) if cal_tracked > 0 else None

    corrective_wo_30d = 0
    if active_ids:
        corrective_wo_30d = db.session.execute(
            db.select(func.count(MaintenanceWorkOrder.id)).filter(
                MaintenanceWorkOrder.equipment_id.in_(active_ids),
                MaintenanceWorkOrder.maintenance_type == "Corrective",
                MaintenanceWorkOrder.created_at >= cutoff_30d,
            )
        ).scalar_one()

    return {
        "active_asset_count": active_total,
        "retired_excluded_count": retired_count,
        "published_equipment_count": len(published_eq),
        "published_categories": published_categories,
        "published_category_count": len(published_categories),
        "condition_summary": {
            "operational": operational_cnt,
            "under_maintenance": under_maint_cnt,
            "out_of_service": out_service_cnt,
            "other_or_missing": missing_cnt,
        },
        "schedule_tracked_count": sched_tracked,
        "schedule_unknown_count": active_total - sched_tracked,
        "maintenance_schedule_coverage_pct": schedule_coverage_pct,
        "maintenance_known_due_count": maint_known_due,
        "maintenance_compliant_count": maint_compliant,
        "maintenance_overdue_count": maint_overdue,
        "maintenance_unknown_count": maint_unknown,
        "maintenance_compliance_pct": maint_compliance_pct,
        "calibration_tracked_count": cal_tracked,
        "calibration_compliant_count": cal_compliant,
        "calibration_overdue_or_failed_count": cal_overdue_or_failed,
        "calibration_unknown_count": cal_unknown,
        "calibration_compliance_pct": cal_compliance_pct,
        "service_interruptions": {
            "current_assets_interrupted": under_maint_cnt + out_service_cnt,
            "corrective_work_orders_30d": int(corrective_wo_30d or 0),
        },
        "reporting_period": "Current active non-retired fleet & 30-day corrective work-order window",
        "last_updated_utc": utcnow().strftime("%Y-%m-%d %H:%M UTC"),
        "definitions": [
            "Eligible Population: Active hospital equipment owned by the hospital (Retired assets are excluded).",
            "Maintenance Schedule Coverage: Share of active non-retired assets with an assigned maintenance frequency or scheduled date.",
            "Maintenance Compliance: Share of schedule-dated active assets not overdue and not currently interrupted; assets missing schedule dates are classified as Unknown/Incomplete and never marked compliant.",
            "Calibration Compliance: Share of calibration-tracked assets passing their latest calibration and not overdue; untracked assets remain Unknown/Incomplete.",
        ],
        "clinical_safety_disclaimer": (
            "These governance indicators track internal maintenance and calibration schedules and do not constitute clinical safety certification or guarantee medical treatment outcomes."
        ),
    }


def compute_hospital_feedback_summary(hospital_id):
    """Aggregate Published reviews strictly separating genuine patient ratings from [DEMO] reviews."""
    published = db.session.execute(
        db.select(PatientFeedback)
        .options(
            joinedload(PatientFeedback.department),
            joinedload(PatientFeedback.medical_service),
        )
        .filter(
            PatientFeedback.hospital_id == hospital_id,
            PatientFeedback.moderation_status == "Published",
        )
        .order_by(PatientFeedback.created_at.desc(), PatientFeedback.id.desc())
    ).scalars().all()

    genuine = [r for r in published if not r.is_demo]
    demo_only_rows = [r for r in published if r.is_demo]

    # Do not mix synthetic feedback into genuine hospital ratings!
    if genuine:
        cohort = genuine
        is_demo_ratings = False
    elif demo_only_rows:
        cohort = demo_only_rows
        is_demo_ratings = True
    else:
        cohort = []
        is_demo_ratings = False

    total_count = len(cohort)
    if total_count == 0:
        return {
            "has_reviews": False,
            "status_label": "No Reviews Yet",
            "total_count": 0,
            "verified_count": 0,
            "unverified_count": 0,
            "demo_excluded_count": len(demo_only_rows),
            "is_demo_ratings": False,
            "avg_overall": None,
            "category_averages": {
                "cleanliness": None,
                "staff": None,
                "wait_time": None,
                "equipment": None,
            },
            "distribution": [
                {"stars": s, "count": 0, "pct": 0} for s in (5, 4, 3, 2, 1)
            ],
            "reviews": [],
        }

    verified_count = sum(1 for r in cohort if r.is_verified_visit)
    avg_overall = round(sum(r.overall_rating for r in cohort) / total_count, 1)
    cat_avgs = {
        "cleanliness": round(sum(r.cleanliness_rating for r in cohort) / total_count, 1),
        "staff": round(sum(r.staff_rating for r in cohort) / total_count, 1),
        "wait_time": round(sum(r.wait_time_rating for r in cohort) / total_count, 1),
        "equipment": round(sum(r.equipment_rating for r in cohort) / total_count, 1),
    }
    dist = []
    for s in (5, 4, 3, 2, 1):
        cnt = sum(1 for r in cohort if r.overall_rating == s)
        dist.append({"stars": s, "count": cnt, "pct": round((cnt / total_count) * 100)})

    return {
        "has_reviews": True,
        "status_label": f"{avg_overall} / 5 ({total_count} review{'s' if total_count != 1 else ''})",
        "total_count": total_count,
        "verified_count": verified_count,
        "unverified_count": total_count - verified_count,
        "demo_excluded_count": len(demo_only_rows) if genuine else 0,
        "is_demo_ratings": is_demo_ratings,
        "avg_overall": avg_overall,
        "category_averages": cat_avgs,
        "distribution": dist,
        "reviews": cohort,
    }


def submit_patient_feedback(
    *,
    hospital_id,
    cleanliness_rating,
    staff_rating,
    wait_time_rating,
    equipment_rating,
    overall_rating,
    comment=None,
    department_id=None,
    medical_service_id=None,
    token_number=None,
    access_code=None,
    patient_account_id=None,
):
    """Validate ratings, block PII, and assign is_verified_visit ONLY with Completed token proof."""
    hosp_profile = db.session.execute(
        db.select(PublicHospitalProfile)
        .options(joinedload(PublicHospitalProfile.hospital))
        .filter_by(hospital_id=hospital_id, is_published=True)
    ).scalar_one_or_none()
    if hosp_profile is None or not hosp_profile.show_feedback_section:
        raise ValueError("Selected hospital does not exist or has not enabled public patient feedback.")

    ratings = [cleanliness_rating, staff_rating, wait_time_rating, equipment_rating, overall_rating]
    for r in ratings:
        if r is None or not (1 <= int(r) <= 5):
            raise ValueError("All five feedback ratings must be whole numbers between 1 and 5.")

    cleaned_comment, pii_err = validate_feedback_comment_privacy(comment)
    if pii_err:
        raise ValueError(pii_err)

    if department_id is not None:
        dept = db.session.get(Department, department_id)
        if dept is None or dept.hospital_id != hospital_id or not dept.is_active:
            raise ValueError("Selected department does not belong to the chosen hospital.")

    if medical_service_id is not None:
        svc = db.session.get(MedicalService, medical_service_id)
        if svc is None or svc.hospital_id != hospital_id or not svc.is_published or not svc.is_active:
            raise ValueError("Selected medical service does not belong to the chosen hospital.")

    tok = (token_number or "").strip().upper()
    code = (access_code or "").strip().upper()
    queue_ticket_id = None
    is_verified = False

    if tok or code:
        if not (tok and code):
            raise ValueError("To verify a hospital visit, provide BOTH your token number and private access code (or leave both blank for an unverified review).")
        candidate_hash = hash_reset_token(code)
        matches = db.session.execute(
            db.select(QueueTicket)
            .filter(QueueTicket.hospital_id == hospital_id, QueueTicket.token_number == tok)
            .order_by(QueueTicket.operating_date.desc(), QueueTicket.id.desc())
        ).scalars().all()
        matched_ticket = None
        for t in matches:
            if hmac.compare_digest(t.access_code_hash or "", candidate_hash):
                matched_ticket = t
                break
        if matched_ticket is None:
            raise ValueError("No visit token in this hospital matched the supplied token number and private access code.")
        if patient_account_id and matched_ticket.patient_account_id and matched_ticket.patient_account_id != patient_account_id:
            raise ValueError("That visit token belongs to another patient account and cannot be claimed.")
        if matched_ticket.status != "Completed":
            raise ValueError("Verified-visit feedback can only be attached to a Completed hospital queue visit token.")

        existing_dup = db.session.execute(
            db.select(PatientFeedback.id).filter_by(queue_ticket_id=matched_ticket.id)
        ).scalar_one_or_none()
        if existing_dup is not None:
            raise ValueError("Verified feedback has already been submitted for this completed visit token.")

        queue_ticket_id = matched_ticket.id
        is_verified = True

    is_demo_flag = bool("[DEMO]" in (hosp_profile.public_name or "").upper() or (hosp_profile.hospital and hosp_profile.hospital.code == "DEMO-HOSP-01"))
    fb = PatientFeedback(
        hospital_id=hospital_id,
        department_id=department_id,
        medical_service_id=medical_service_id,
        patient_account_id=patient_account_id,
        queue_ticket_id=queue_ticket_id,
        cleanliness_rating=int(cleanliness_rating),
        staff_rating=int(staff_rating),
        wait_time_rating=int(wait_time_rating),
        equipment_rating=int(equipment_rating),
        overall_rating=int(overall_rating),
        comment=cleaned_comment,
        is_verified_visit=is_verified,
        is_demo=is_demo_flag,
        moderation_status="Published",
    )
    try:
        db.session.add(fb)
        db.session.commit()
    except IntegrityError as exc:
        db.session.rollback()
        raise ValueError("Verified feedback has already been recorded for that completed visit token.") from exc

    return fb


def build_why_consider_section(hospital, profile, dept_count, doc_count, svc_count, transparency, feedback_summary, rush_overview):
    """Build strictly database-backed factual strengths without fabricated claims or clinical outcome guarantees."""
    points = []
    if profile and profile.accreditation_verified and profile.accreditations_text:
        points.append(f"Verified Accreditation Listed: {profile.accreditations_text}.")
    if dept_count > 0 and doc_count > 0:
        points.append(f"Published Staffing & Scope: {doc_count} published specialist(s) across {dept_count} active clinical department(s).")
    if svc_count > 0:
        points.append(f"Diagnostic Transparency: {svc_count} published test/service listing(s) with preparation guidance.")
    if transparency["published_equipment_count"] > 0:
        cov = transparency["maintenance_schedule_coverage_pct"]
        cov_str = f"{cov}% preventive schedule coverage across {transparency['active_asset_count']} active non-retired assets" if cov is not None else f"{transparency['published_equipment_count']} public equipment item(s)"
        points.append(f"Medical Technology Governance: {cov_str}.")
    if rush_overview and not rush_overview["insufficient_data"] and rush_overview["less_crowded_windows"]:
        points.append(f"Historical Visiting Insights: {rush_overview['less_crowded_windows'][0]} typically experiences lower arrival traffic during open hours.")
    if feedback_summary["has_reviews"]:
        tag = " (Synthetic Demo)" if feedback_summary["is_demo_ratings"] else ""
        points.append(f"Patient Ratings{tag}: {feedback_summary['avg_overall']} / 5 average across {feedback_summary['total_count']} published review(s).")
    return points


def build_hospital_profile_payload(hospital_id):
    """Build complete Hospital Profile & Trust Center data package for a published hospital."""
    prof = db.session.execute(
        db.select(PublicHospitalProfile)
        .options(joinedload(PublicHospitalProfile.hospital))
        .filter_by(hospital_id=hospital_id, is_published=True)
    ).scalar_one_or_none()
    if prof is None:
        return None

    hosp = prof.hospital
    curr_code, curr_sym = resolve_currency_for_hospital(hosp)
    timings = get_hospital_timings_snapshot(hosp)
    transparency = compute_hospital_transparency_metrics(hosp)
    feedback_summary = compute_hospital_feedback_summary(hosp.id)
    queues_payload = build_public_queues_payload(hospital_id=hosp.id)
    rush_overview = build_rush_hour_analytics(hospital_id=hosp.id, published_only=True)

    departments = db.session.execute(
        db.select(Department).filter_by(hospital_id=hosp.id, is_active=True).order_by(Department.name)
    ).scalars().all()
    doctors = db.session.execute(
        db.select(DoctorProfile)
        .options(joinedload(DoctorProfile.department), joinedload(DoctorProfile.schedules))
        .filter_by(hospital_id=hosp.id, is_published=True, is_active=True)
        .order_by(DoctorProfile.full_name)
    ).unique().scalars().all()
    doctor_items = [
        {"doctor": d, "next_slot": compute_doctor_next_slot(d, hosp.timezone)}
        for d in doctors
    ]
    services = db.session.execute(
        db.select(MedicalService)
        .options(
            joinedload(MedicalService.department),
            joinedload(MedicalService.equipment_links).joinedload(MedicalServiceEquipment.equipment),
        )
        .filter_by(hospital_id=hosp.id, is_published=True, is_active=True)
        .order_by(MedicalService.name)
    ).unique().scalars().all()
    service_items = [
        {
            "service": s,
            "availability": evaluate_service_availability(s, timings_snapshot=timings),
            "currency_code": curr_code,
            "currency_symbol": curr_sym,
        }
        for s in services
    ]
    raw_eq = db.session.execute(
        db.select(Equipment)
        .options(joinedload(Equipment.department), joinedload(Equipment.category), joinedload(Equipment.hospital).joinedload(Hospital.public_profile))
        .filter(
            Equipment.hospital_id == hosp.id,
            Equipment.is_public_listed.is_(True),
            ~Equipment.status.in_(EXCLUDED_PUBLIC_STATUSES),
        )
        .order_by(Equipment.name)
    ).scalars().all()
    equipment_items = [serialize_public_equipment(e) for e in raw_eq]

    why_consider = build_why_consider_section(
        hosp,
        prof,
        len(departments),
        len(doctor_items),
        len(service_items),
        transparency,
        feedback_summary,
        rush_overview,
    )

    is_demo = bool("[DEMO]" in (prof.public_name or "").upper() or hosp.code == "DEMO-HOSP-01")
    return {
        "hospital": hosp,
        "profile": prof,
        "display_name": prof.public_name or hosp.name,
        "is_demo": is_demo,
        "hero_image_path": prof.hero_image_path or "images/about-hospital-assets.jpg",
        "is_representative_hero": not bool(prof.hero_image_path),
        "currency_code": curr_code,
        "currency_symbol": curr_sym,
        "timings": timings,
        "transparency": transparency,
        "feedback": feedback_summary,
        "queues_payload": queues_payload,
        "rush_overview": rush_overview,
        "departments": departments,
        "doctors": doctor_items,
        "services": service_items,
        "equipment_items": equipment_items,
        "why_consider": why_consider,
        "last_verified_at": prof.last_verified_at.strftime("%Y-%m-%d %H:%M UTC") if prof.last_verified_at else "Not Verified",
    }


def build_hospital_comparison_matrix(selected_ids=None, department_name=None, specialization=None, service_query=None):
    """Compare up to 3 published hospitals side-by-side with consistent definitions and zero arbitrary rankings."""
    all_profiles = get_published_hospital_profiles()
    available_hospitals = [
        {"id": p.hospital_id, "name": p.public_name or p.hospital.name}
        for p in all_profiles
    ]
    if not all_profiles:
        return {
            "available_hospitals": [],
            "selected_ids": [],
            "compared": [],
            "single_hospital_state": True,
            "published_count": 0,
        }

    chosen_ids = []
    valid_id_set = {p.hospital_id for p in all_profiles}
    if selected_ids:
        for hid in selected_ids:
            if hid in valid_id_set and hid not in chosen_ids:
                chosen_ids.append(hid)
            if len(chosen_ids) >= 3:
                break
    if not chosen_ids:
        chosen_ids = [p.hospital_id for p in all_profiles[:3]]

    compared_columns = []
    for hid in chosen_ids:
        pkg = build_hospital_profile_payload(hid)
        if pkg is None:
            continue

        depts = pkg["departments"]
        docs = pkg["doctors"]
        svcs = pkg["services"]
        queues = pkg["queues_payload"]["queues"]

        if department_name:
            depts_filtered = [d for d in depts if d.name == department_name]
            docs = [d for d in docs if d["doctor"].department and d["doctor"].department.name == department_name]
            svcs = [s for s in svcs if s["service"].department and s["service"].department.name == department_name]
            queues = [q for q in queues if q["department_name"] == department_name]
        else:
            depts_filtered = depts

        if specialization:
            docs = [d for d in docs if specialization.lower() in (d["doctor"].specialization or "").lower()]

        if service_query:
            ql = service_query.lower()
            svcs = [
                s
                for s in svcs
                if ql in (s["service"].name or "").lower()
                or ql in (s["service"].category or "").lower()
                or ql in (s["service"].description or "").lower()
            ]

        priced_svcs = [
            f"{s['service'].name}: {s['currency_symbol']}{s['service'].published_price:.2f} ({s['currency_code']})"
            for s in svcs
            if s["service"].price_published and s["service"].published_price is not None
        ]
        avail_summary = ", ".join(sorted({s["availability"][1] for s in svcs})) if svcs else "Not Available"

        open_units = sum(1 for u in pkg["timings"]["units"] if "Open" in u["status_label"])
        hours_summary = (
            f"{open_units}/{len(pkg['timings']['units'])} unit(s) open now ({pkg['timings']['local_time_str']} {pkg['timings']['timezone']})"
            if pkg["timings"]["units"]
            else "Not Published"
        )

        wait_labels = [
            f"{q['short_title']}: {q['estimated_wait_label']} ({q['waiting_count']} waiting)"
            for q in queues[:3]
        ]
        tr = pkg["transparency"]
        fb = pkg["feedback"]
        prof = pkg["profile"]
        maint_str = f"{tr['maintenance_compliance_pct']}% tracked compliant" if tr["maintenance_compliance_pct"] is not None else "Not Available"
        cal_str = f"{tr['calibration_compliance_pct']}% tracked compliant" if tr["calibration_compliance_pct"] is not None else "Not Available"

        compared_columns.append(
            {
                "hospital_id": hid,
                "name": pkg["display_name"],
                "is_demo": pkg["is_demo"],
                "specialties_list": [d.name for d in depts_filtered[:8]] or ["Not Available"],
                "specialties_count": len(depts_filtered),
                "doctors_count": len(docs),
                "doctor_names": [d["doctor"].full_name for d in docs[:4]],
                "services_count": len(svcs),
                "service_names": [s["service"].name for s in svcs[:4]],
                "service_availability": avail_summary,
                "prices_summary": priced_svcs[:3] if priced_svcs else ["Not Published"],
                "equipment_categories": tr["published_categories"] or ["Not Published"],
                "operating_hours_summary": hours_summary,
                "current_waits": wait_labels or ["Not Available"],
                "quiet_hours": (
                    pkg["rush_overview"]["less_crowded_windows"]
                    if not pkg["rush_overview"]["insufficient_data"] and pkg["rush_overview"]["less_crowded_windows"]
                    else ["Insufficient Data"]
                ),
                "feedback_summary": (
                    f"{fb['avg_overall']} / 5 ({fb['total_count']} review{'s' if fb['total_count'] != 1 else ''}, {fb['verified_count']} verified)"
                    if fb["has_reviews"]
                    else "No Reviews Yet"
                ),
                "feedback_is_demo": fb["is_demo_ratings"],
                "transparency_summary": (
                    f"Maint: {maint_str} | Cal: {cal_str}"
                    if prof.show_transparency_metrics
                    else "Not Published"
                ),
                "accreditations": (
                    f"{prof.accreditations_text} ({'Verified' if prof.accreditation_verified else 'Not Verified'})"
                    if prof.accreditations_text
                    else "Not Published"
                ),
                "data_freshness": pkg["last_verified_at"],
            }
        )

    return {
        "available_hospitals": available_hospitals,
        "selected_ids": chosen_ids,
        "compared": compared_columns,
        "single_hospital_state": len(all_profiles) < 2,
        "published_count": len(all_profiles),
    }
