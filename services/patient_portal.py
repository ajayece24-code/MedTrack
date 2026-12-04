"""Public-safe data aggregation, timings, service availability, and search services for MedTrack Phase 14."""

from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from flask import current_app
from sqlalchemy import func, or_
from sqlalchemy.orm import joinedload

from extensions import db
from models import (
    ConditionKeywordMapping,
    Department,
    DepartmentTiming,
    DoctorProfile,
    DoctorSchedule,
    Equipment,
    Hospital,
    HospitalHoliday,
    MedicalService,
    MedicalServiceEquipment,
    PatientFeedback,
    PublicHospitalProfile,
    QueueTicket,
    ServiceQueue,
)

EXCLUDED_PUBLIC_STATUSES = {"Missing", "Retired"}
ACTIVE_QUEUE_WAITING_STATUSES = {"Token Issued", "Checked In", "Waiting", "Called"}
ACTIVE_QUEUE_SERVING_STATUSES = {"In Service"}
WEEKDAY_NAMES = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"]

TZ_FALLBACK_OFFSETS = {
    "UTC": timezone.utc,
    "ETC/UTC": timezone.utc,
    "ASIA/KOLKATA": timezone(timedelta(hours=5, minutes=30), "IST"),
    "ASIA/CALCUTTA": timezone(timedelta(hours=5, minutes=30), "IST"),
    "ASIA/DUBAI": timezone(timedelta(hours=4), "GST"),
    "ASIA/SINGAPORE": timezone(timedelta(hours=8), "SGT"),
    "EUROPE/LONDON": timezone.utc,
    "AMERICA/NEW_YORK": timezone(timedelta(hours=-5), "EST"),
    "AMERICA/CHICAGO": timezone(timedelta(hours=-6), "CST"),
    "AMERICA/LOS_ANGELES": timezone(timedelta(hours=-8), "PST"),
}

COUNTRY_CURRENCY_MAP = {
    "INDIA": ("INR", "₹"),
    "UNITED STATES": ("USD", "$"),
    "USA": ("USD", "$"),
    "UNITED KINGDOM": ("GBP", "£"),
    "UK": ("GBP", "£"),
    "UAE": ("AED", "AED "),
    "SINGAPORE": ("SGD", "S$"),
    "EUROPEAN UNION": ("EUR", "€"),
}


def resolve_currency_for_hospital(hospital=None):
    """Return configured currency (code, symbol) from app config or hospital country."""
    cfg_code = None
    cfg_symbol = None
    try:
        if current_app:
            cfg_code = (current_app.config.get("DEFAULT_CURRENCY_CODE") or "").strip().upper() or None
            cfg_symbol = (current_app.config.get("DEFAULT_CURRENCY_SYMBOL") or "").strip() or None
    except RuntimeError:
        pass
    if cfg_code and cfg_symbol:
        return (cfg_code, cfg_symbol)
    country = (hospital.country or "").strip().upper() if hospital else ""
    if country in COUNTRY_CURRENCY_MAP:
        return COUNTRY_CURRENCY_MAP[country]
    tz = (hospital.timezone or "").strip().upper() if hospital else ""
    if tz in {"ASIA/KOLKATA", "ASIA/CALCUTTA"}:
        return ("INR", "₹")
    return (cfg_code or "USD", cfg_symbol or "$")


def _representative_equipment_image(eq):
    """Return a category-matched representative SVG path and flag when no uploaded image exists."""
    if eq.image_path:
        return (eq.image_path, False)
    cat = (eq.category_name or "").lower()
    name = (eq.name or "").lower()
    if any(k in cat or k in name for k in ("imaging", "x-ray", "xray", "ultrasound", "ecg", "ct", "mri")):
        return ("images/equipment/imaging.svg", True)
    if any(k in cat or k in name for k in ("life support", "ventilator", "defibrillator", "infusion")):
        return ("images/equipment/ventilator.svg", True)
    if any(k in cat or k in name for k in ("monitor", "telemetry", "oximeter")):
        return ("images/equipment/monitoring.svg", True)
    if any(k in cat or k in name for k in ("laboratory", "centrifuge", "analyzer", "blood")):
        return ("images/equipment/laboratory.svg", True)
    if any(k in cat or k in name for k in ("surgical", "autoclave", "anaesthesia", "anesthesia")):
        return ("images/equipment/surgical.svg", True)
    return ("images/equipment/medical-general.svg", True)
SERVICE_UNIT_TYPES = [
    "General OPD",
    "Department",
    "Diagnostic Lab",
    "Radiology",
    "Specialist Consultation",
    "Emergency",
]
DOCTOR_AVAILABILITY_STATUSES = [
    "Available",
    "Schedule Only",
    "On Leave",
    "Unavailable",
]
SERVICE_ADMIN_STATUSES = [
    "Available",
    "Temporarily Unavailable",
    "Contact Hospital",
    "Limited",
    "Suspended",
    "Maintenance",
]


def _is_demo_marker(*values):
    for val in values:
        text = (val or "").upper()
        if "[DEMO]" in text or text.startswith("DEMO-"):
            return True
    return False


def _resolve_tz(tz_name):
    cleaned = (tz_name or "Asia/Kolkata").strip()
    try:
        return ZoneInfo(cleaned)
    except ZoneInfoNotFoundError:
        return TZ_FALLBACK_OFFSETS.get(cleaned.upper(), timezone.utc)


def serialize_public_equipment(eq):
    """Strict allowlist serializer: omits serial numbers, QR tokens, exact rooms, purchase price, vendor, and notes."""
    status_map = {
        "Available": ("Operational", "success"),
        "In Use": ("Operational", "success"),
        "Under Maintenance": ("Under Maintenance", "warning"),
        "Maintenance": ("Under Maintenance", "warning"),
        "Out of Service": ("Temporarily Out of Service", "danger"),
    }
    status_label, status_tone = status_map.get(eq.status, ("Status Under Review", "secondary"))

    today = datetime.now(timezone.utc).date()
    if eq.status in {"Under Maintenance", "Maintenance", "Out of Service"}:
        maint_text = "Service / Inspection Active"
    elif eq.maintenance_date and eq.maintenance_date < today:
        maint_text = "Preventive Maintenance Due"
    elif eq.maintenance_date:
        maint_text = f"Next Scheduled: {eq.maintenance_date.isoformat()}"
    else:
        maint_text = "Schedule Tracked Internally"

    if eq.next_calibration_date and eq.next_calibration_date < today:
        cal_text = "Calibration Due"
    elif eq.next_calibration_date:
        cal_text = f"Next Due: {eq.next_calibration_date.isoformat()}"
    else:
        cal_text = "Not Required / Unspecified"

    hospital_name = (
        eq.hospital.public_profile.public_name
        if eq.hospital and eq.hospital.public_profile and eq.hospital.public_profile.public_name
        else (eq.hospital.name if eq.hospital else "Published Hospital")
    )

    last_verified = eq.last_maintenance_date
    if last_verified is None and eq.updated_at is not None:
        last_verified = eq.updated_at.date()

    img_path, is_rep_img = _representative_equipment_image(eq)
    dept_label = eq.department_name or "General Clinical Unit"
    fallback_purpose = f"Hospital {eq.category_name or 'clinical'} equipment supporting {dept_label} diagnostics and patient care."

    return {
        "id": eq.id,
        "hospital_id": eq.hospital_id,
        "hospital_name": hospital_name,
        "equipment_name": eq.name,
        "manufacturer": eq.manufacturer or "Standard Medical Manufacturer",
        "model_number": eq.model_number or "Standard Configuration",
        "category_name": eq.category_name or "Clinical Equipment",
        "department_id": eq.department_id,
        "department_name": dept_label,
        "clinical_purpose": (eq.public_summary or eq.description or fallback_purpose).strip(),
        "status_label": status_label,
        "status_tone": status_tone,
        "maintenance_transparency": maint_text,
        "calibration_transparency": cal_text,
        "last_verified_date": last_verified.isoformat() if last_verified else "Pending verification",
        "image_path": img_path,
        "is_representative_image": is_rep_img,
        "is_demo": _is_demo_marker(eq.equipment_code, eq.name, eq.hospital.code if eq.hospital else ""),
    }


def _find_next_open_period(unit_rows, holidays_by_date, local_now):
    """Find next open window within the next 7 days handling overnight shifts and holidays."""
    by_day = {r.day_of_week: r for r in unit_rows}
    today_date = local_now.date()
    now_time = local_now.time().replace(tzinfo=None)

    # Check if an overnight shift started yesterday and is still active early this morning
    yday_date = today_date - timedelta(days=1)
    yday_row = by_day.get(yday_date.weekday())
    yday_holiday = holidays_by_date.get(yday_date)
    if (
        yday_row is not None
        and not yday_row.is_closed
        and not yday_row.is_24_7
        and yday_row.opens_at is not None
        and yday_row.closes_at is not None
        and yday_row.opens_at > yday_row.closes_at
        and not (yday_holiday and not (yday_row.service_unit_type == "Emergency" and not yday_holiday.affects_emergency))
        and now_time <= yday_row.closes_at
    ):
        return f"Currently open (overnight) until {yday_row.closes_at.strftime('%H:%M')}"

    for offset in range(0, 8):
        target_date = today_date + timedelta(days=offset)
        weekday = target_date.weekday()
        row = by_day.get(weekday)
        if row is None or row.is_closed:
            continue
        holiday = holidays_by_date.get(target_date)
        if holiday and not (row.service_unit_type == "Emergency" and not holiday.affects_emergency):
            continue
        if row.is_24_7:
            return f"{WEEKDAY_NAMES[weekday]} (24/7)" if offset > 0 else "Open 24/7 now"
        if row.opens_at is None or row.closes_at is None:
            continue
        is_overnight = row.opens_at > row.closes_at
        if offset == 0:
            if is_overnight:
                if now_time >= row.opens_at:
                    return f"Currently open (overnight) until {row.closes_at.strftime('%H:%M')}"
                return f"Today at {row.opens_at.strftime('%H:%M')} (overnight)"
            if now_time < row.opens_at:
                return f"Today at {row.opens_at.strftime('%H:%M')}"
            if row.opens_at <= now_time <= row.closes_at:
                return f"Currently open until {row.closes_at.strftime('%H:%M')}"
            continue
        day_label = "Tomorrow" if offset == 1 else WEEKDAY_NAMES[weekday]
        overnight_tag = " (overnight)" if is_overnight else ""
        return f"{day_label} at {row.opens_at.strftime('%H:%M')}–{row.closes_at.strftime('%H:%M')}{overnight_tag}"
    return "Schedule not listed in the next 7 days"


def get_hospital_timings_snapshot(hospital, reference_now=None):
    """Evaluate Open/Closed state and weekly schedules in hospital.timezone (supports overnight shifts)."""
    tz = _resolve_tz(hospital.timezone)
    local_now = reference_now.astimezone(tz) if reference_now else datetime.now(tz)
    today_date = local_now.date()
    yday_date = today_date - timedelta(days=1)
    weekday = local_now.weekday()
    yday_weekday = yday_date.weekday()
    now_time = local_now.time().replace(tzinfo=None)

    holidays = db.session.execute(
        db.select(HospitalHoliday)
        .filter(
            HospitalHoliday.hospital_id == hospital.id,
            HospitalHoliday.is_published.is_(True),
            HospitalHoliday.holiday_date >= yday_date,
        )
        .order_by(HospitalHoliday.holiday_date)
    ).scalars().all()
    holidays_by_date = {h.holiday_date: h for h in holidays}
    today_holiday = holidays_by_date.get(today_date)
    yday_holiday = holidays_by_date.get(yday_date)

    timings = db.session.execute(
        db.select(DepartmentTiming)
        .options(joinedload(DepartmentTiming.department))
        .filter_by(hospital_id=hospital.id, is_published=True)
        .order_by(DepartmentTiming.service_unit_type, DepartmentTiming.unit_name, DepartmentTiming.day_of_week)
    ).scalars().all()

    grouped_units = {}
    for row in timings:
        key = (row.service_unit_type, row.unit_name, row.department_id)
        grouped_units.setdefault(key, []).append(row)

    units = []
    weekly_rows = []
    for (unit_type, unit_name, dept_id), unit_rows in grouped_units.items():
        next_period = _find_next_open_period(unit_rows, holidays_by_date, local_now)
        today_row = next((r for r in unit_rows if r.day_of_week == weekday), None)
        yday_row = next((r for r in unit_rows if r.day_of_week == yday_weekday), None)

        yday_overnight_active = bool(
            yday_row is not None
            and not yday_row.is_closed
            and not yday_row.is_24_7
            and yday_row.opens_at is not None
            and yday_row.closes_at is not None
            and yday_row.opens_at > yday_row.closes_at
            and not (yday_holiday and not (unit_type == "Emergency" and not yday_holiday.affects_emergency))
            and now_time <= yday_row.closes_at
        )

        if yday_overnight_active:
            opens_str = yday_row.opens_at.strftime("%H:%M")
            closes_str = yday_row.closes_at.strftime("%H:%M")
            state = ("Open now", "success", f"Overnight shift active until {closes_str}")
        elif today_holiday and not (unit_type == "Emergency" and not today_holiday.affects_emergency):
            state = ("Closed (Holiday)", "danger", f"Closed for {today_holiday.title}")
            opens_str = today_row.opens_at.strftime("%H:%M") if (today_row and today_row.opens_at) else "—"
            closes_str = today_row.closes_at.strftime("%H:%M") if (today_row and today_row.closes_at) else "—"
        elif today_row is None or today_row.is_closed:
            state = ("Closed", "secondary", f"Closed today ({WEEKDAY_NAMES[weekday]})")
            opens_str = "—"
            closes_str = "—"
        elif today_row.is_24_7:
            state = ("Open now (24/7)", "success", "Open continuously")
            opens_str = "00:00"
            closes_str = "23:59"
        elif today_row.opens_at is None or today_row.closes_at is None:
            state = ("Closed", "secondary", "Hours not published for today")
            opens_str = "—"
            closes_str = "—"
        else:
            opens_str = today_row.opens_at.strftime("%H:%M")
            closes_str = today_row.closes_at.strftime("%H:%M")
            is_overnight = today_row.opens_at > today_row.closes_at
            if is_overnight:
                if now_time >= today_row.opens_at:
                    state = ("Open now", "success", f"Overnight shift until {closes_str} tomorrow")
                else:
                    state = ("Closed", "warning", f"Opens tonight at {opens_str}")
            else:
                if today_row.opens_at <= now_time <= today_row.closes_at:
                    state = ("Open now", "success", f"Closes at {closes_str}")
                elif now_time < today_row.opens_at:
                    state = ("Closed", "warning", f"Opens at {opens_str}")
                else:
                    state = ("Closed", "secondary", f"Closed (Today's hours: {opens_str}–{closes_str})")

        unit_weekly = [
            {
                "day_name": WEEKDAY_NAMES[wr.day_of_week],
                "day_of_week": wr.day_of_week,
                "is_closed": bool(wr.is_closed),
                "hours": "24/7" if wr.is_24_7 else ("Closed" if wr.is_closed or not wr.opens_at or not wr.closes_at else f"{wr.opens_at.strftime('%H:%M')} – {wr.closes_at.strftime('%H:%M')}"),
            }
            for wr in sorted(unit_rows, key=lambda r: r.day_of_week)
        ]

        units.append(
            {
                "department_id": dept_id,
                "unit_name": unit_name,
                "service_unit_type": unit_type,
                "opens_at": opens_str,
                "closes_at": closes_str,
                "status_label": state[0],
                "status_tone": state[1],
                "status_note": state[2],
                "next_period": next_period,
                "weekly_schedule": unit_weekly,
            }
        )
        for wr_item in unit_weekly:
            weekly_rows.append(
                {
                    "unit_name": unit_name,
                    "service_unit_type": unit_type,
                    **wr_item,
                }
            )

    upcoming_holidays = [h for h in holidays if h.holiday_date >= today_date]
    return {
        "timezone": hospital.timezone or "Asia/Kolkata",
        "local_time_str": local_now.strftime("%Y-%m-%d %H:%M"),
        "weekday": WEEKDAY_NAMES[weekday],
        "holiday": today_holiday,
        "upcoming_holidays": upcoming_holidays[:10],
        "units": units,
        "weekly_rows": weekly_rows,
        "has_configured_timings": bool(timings),
    }


def evaluate_service_availability(service, timings_snapshot=None):
    """Evaluate all 6 service availability states without inferring availability from equipment ownership alone."""
    if not service.is_active or not service.is_published:
        return (
            False,
            "Temporarily unavailable",
            "secondary",
            "This service is not currently published for patient scheduling.",
        )

    admin_st = (service.admin_availability_status or "").strip()
    if admin_st == "Contact Hospital":
        return (
            False,
            "Contact hospital",
            "info",
            "Please contact the hospital help desk directly to confirm current scheduling and clinical prerequisites.",
        )

    if admin_st != "Available":
        return (
            False,
            "Temporarily unavailable",
            "warning" if admin_st == "Limited" else "danger",
            f"Administrative availability is currently marked as '{admin_st}'.",
        )

    if not service.personnel_confirmed:
        return (
            False,
            "Personnel availability unconfirmed",
            "warning",
            "Required clinical or diagnostic personnel availability has not yet been confirmed.",
        )

    required_links = [link for link in (service.equipment_links or []) if link.is_required]
    for link in required_links:
        eq = link.equipment
        if eq is None or eq.status not in {"Available", "In Use"}:
            return (
                False,
                "Equipment unavailable",
                "danger",
                "Required diagnostic equipment is currently offline, under maintenance, or awaiting clearance.",
            )

    if not service.operating_hours_summary:
        return (
            False,
            "Contact hospital",
            "info",
            "Operating schedule is not published; contact the hospital desk to verify test hours.",
        )

    # Check configured DepartmentTiming / HospitalHoliday when present
    if timings_snapshot and timings_snapshot.get("has_configured_timings"):
        dept_units = [u for u in timings_snapshot.get("units", []) if u.get("department_id") == service.department_id]
        if dept_units:
            if not any(u["status_label"].startswith("Open now") for u in dept_units):
                note = dept_units[0]["next_period"]
                return (
                    False,
                    "Outside operating hours",
                    "secondary",
                    f"Department is currently outside published operating hours ({dept_units[0]['status_note']}; Next: {note}).",
                )
        elif timings_snapshot.get("holiday"):
            return (
                False,
                "Outside operating hours",
                "secondary",
                f"Closed for published holiday: {timings_snapshot['holiday'].title}.",
            )

    return (
        True,
        "Available",
        "success",
        "Administrative schedule, operational required equipment, and personnel availability confirmed.",
    )


def compute_doctor_next_slot(doctor, tz_name=None):
    """Compute the doctor's next upcoming weekly consultation slot label (never implies confirmed booking)."""
    active_scheds = [s for s in (doctor.schedules or []) if s.is_active]
    if not active_scheds or doctor.availability_status in {"On Leave", "Unavailable"}:
        return None
    local_now = datetime.now(_resolve_tz(tz_name))
    today_wd = local_now.weekday()
    now_t = local_now.time().replace(tzinfo=None)

    for offset in range(0, 7):
        wd = (today_wd + offset) % 7
        day_slots = sorted([s for s in active_scheds if s.day_of_week == wd], key=lambda s: s.start_time)
        for slot in day_slots:
            if offset == 0 and slot.end_time < now_t:
                continue
            day_prefix = "Today" if offset == 0 else ("Tomorrow" if offset == 1 else WEEKDAY_NAMES[wd])
            return f"{day_prefix}, {slot.start_time.strftime('%H:%M')}–{slot.end_time.strftime('%H:%M')} ({slot.slot_type})"
    return None


def get_published_hospital_profiles(hospital_id=None):
    """Return all published PublicHospitalProfile entries with their Hospital."""
    query = (
        db.select(PublicHospitalProfile)
        .join(Hospital, PublicHospitalProfile.hospital_id == Hospital.id)
        .options(joinedload(PublicHospitalProfile.hospital))
        .filter(PublicHospitalProfile.is_published.is_(True))
        .order_by(Hospital.name)
    )
    if hospital_id is not None:
        query = query.filter(PublicHospitalProfile.hospital_id == hospital_id)
    return db.session.execute(query).scalars().all()


def build_patient_portal_overview(hospital_id=None, *, include_heavy_sections=True):
    """Build strictly database-backed summary for published hospitals without fabricating any values."""
    from services.hospital_trust import (
        compute_hospital_feedback_summary,
        compute_hospital_transparency_metrics,
    )

    profiles = get_published_hospital_profiles(hospital_id=hospital_id)
    hospital_cards = []
    totals = {
        "published_hospitals": len(profiles),
        "departments": 0,
        "doctors": 0,
        "services": 0,
        "public_equipment": 0,
        "queue_waiting": 0,
        "open_queues": 0,
        "published_reviews": 0,
    }

    if not include_heavy_sections:
        for prof in profiles:
            hosp = prof.hospital
            display_name = (prof.public_name or hosp.name).strip()
            curr_code, curr_sym = resolve_currency_for_hospital(hosp)
            hospital_cards.append(
                {
                    "hospital_id": hosp.id,
                    "name": display_name,
                    "tagline": prof.tagline or "Hospital Asset & Clinical Service Discovery",
                    "summary": prof.public_summary or "",
                    "city_state": ", ".join(p for p in [hosp.city, hosp.state] if p),
                    "accreditations": prof.accreditations_text,
                    "accreditation_verified": bool(prof.accreditation_verified and prof.accreditations_text),
                    "show_transparency_metrics": bool(prof.show_transparency_metrics),
                    "show_feedback_section": bool(prof.show_feedback_section),
                    "hero_image_path": prof.hero_image_path,
                    "timezone": hosp.timezone or "Asia/Kolkata",
                    "currency_code": curr_code,
                    "currency_symbol": curr_sym,
                    "is_demo": _is_demo_marker(hosp.code, hosp.name, display_name),
                    "departments_count": 0,
                    "doctors_count": 0,
                    "services_count": 0,
                    "public_equipment_count": 0,
                    "queue_waiting": 0,
                    "queue_serving": 0,
                    "open_queues_count": 0,
                    "review_count": 0,
                    "avg_rating": None,
                    "is_demo_ratings": False,
                }
            )
        return {
            "hospitals": hospital_cards,
            "totals": totals,
            "trust_summary": {
                "has_reviews": False,
                "status_label": "No Reviews Yet",
                "avg_overall": None,
                "published_reviews": 0,
                "is_demo_ratings": False,
                "verified_accreditations_count": 0,
                "maintenance_compliance_pct": None,
                "calibration_compliance_pct": None,
                "transparency_published_count": 0,
                "recent_reviews": [],
            },
            "live_queues": [],
            "queue_snapshot": {"queues": []},
            "rush_overview": {"insufficient_data": True, "sample_size": 0},
            "featured_doctors": [],
            "featured_services": [],
            "featured_equipment": [],
            "featured_departments": [],
        }

    for prof in profiles:
        hosp = prof.hospital
        dept_count = db.session.execute(
            db.select(func.count(Department.id)).filter_by(hospital_id=hosp.id, is_active=True)
        ).scalar_one()
        doc_count = db.session.execute(
            db.select(func.count(DoctorProfile.id)).filter_by(
                hospital_id=hosp.id, is_published=True, is_active=True
            )
        ).scalar_one()
        svc_count = db.session.execute(
            db.select(func.count(MedicalService.id)).filter_by(
                hospital_id=hosp.id, is_published=True, is_active=True
            )
        ).scalar_one()
        eq_count = db.session.execute(
            db.select(func.count(Equipment.id)).filter(
                Equipment.hospital_id == hosp.id,
                Equipment.is_public_listed.is_(True),
                ~Equipment.status.in_(EXCLUDED_PUBLIC_STATUSES),
            )
        ).scalar_one()
        wait_count = db.session.execute(
            db.select(func.count(QueueTicket.id)).filter(
                QueueTicket.hospital_id == hosp.id,
                QueueTicket.status.in_(ACTIVE_QUEUE_WAITING_STATUSES),
            )
        ).scalar_one()
        serving_count = db.session.execute(
            db.select(func.count(QueueTicket.id)).filter(
                QueueTicket.hospital_id == hosp.id,
                QueueTicket.status.in_(ACTIVE_QUEUE_SERVING_STATUSES),
            )
        ).scalar_one()
        open_q_count = db.session.execute(
            db.select(func.count(ServiceQueue.id)).filter_by(
                hospital_id=hosp.id,
                is_published=True,
                is_active=True,
                status="Open",
            )
        ).scalar_one()
        fb_summary = compute_hospital_feedback_summary(hosp.id)
        transp = compute_hospital_transparency_metrics(hosp) if prof.show_transparency_metrics else None
        review_count = fb_summary["total_count"]
        avg_rating = fb_summary["avg_overall"]

        timings_snap = get_hospital_timings_snapshot(hosp)
        display_name = (prof.public_name or hosp.name).strip()
        is_demo = _is_demo_marker(hosp.code, hosp.name, display_name)
        curr_code, curr_sym = resolve_currency_for_hospital(hosp)

        totals["departments"] += dept_count
        totals["doctors"] += doc_count
        totals["services"] += svc_count
        totals["public_equipment"] += eq_count
        totals["queue_waiting"] += wait_count
        totals["open_queues"] += open_q_count
        totals["published_reviews"] += review_count

        hospital_cards.append(
            {
                "hospital_id": hosp.id,
                "name": display_name,
                "tagline": prof.tagline or "Hospital Asset & Clinical Service Discovery",
                "summary": prof.public_summary or "Published hospital directory profile verified by hospital administration.",
                "city_state": ", ".join(p for p in [hosp.city, hosp.state] if p),
                "accreditations": prof.accreditations_text,
                "accreditation_verified": bool(prof.accreditation_verified and prof.accreditations_text),
                "show_transparency_metrics": bool(prof.show_transparency_metrics),
                "show_feedback_section": bool(prof.show_feedback_section),
                "hero_image_path": prof.hero_image_path,
                "emergency_guidance": prof.emergency_guidance
                or "For medical emergencies or severe chest pain, breathing difficulty, or trauma, visit the nearest Emergency Department or call emergency services immediately.",
                "timezone": hosp.timezone or "Asia/Kolkata",
                "currency_code": curr_code,
                "currency_symbol": curr_sym,
                "last_verified_at": prof.last_verified_at.strftime("%Y-%m-%d %H:%M UTC") if prof.last_verified_at else "Pending timestamp",
                "is_demo": is_demo,
                "departments_count": dept_count,
                "doctors_count": doc_count,
                "services_count": svc_count,
                "public_equipment_count": eq_count,
                "queue_waiting": wait_count,
                "queue_serving": serving_count,
                "open_queues_count": open_q_count,
                "review_count": review_count,
                "avg_rating": avg_rating,
                "is_demo_ratings": fb_summary["is_demo_ratings"],
                "feedback_summary": fb_summary,
                "transparency": transp,
                "timings": timings_snap,
            }
        )

    from services.queue_analytics import build_public_queues_payload, build_rush_hour_analytics

    queue_snapshot = build_public_queues_payload(hospital_id=hospital_id)
    rush_overview = build_rush_hour_analytics(hospital_id=hospital_id, published_only=True)

    pub_ids = [p.hospital_id for p in profiles]
    featured_doctors = []
    featured_services = []
    featured_equipment = []
    featured_departments = []
    if pub_ids:
        raw_docs = db.session.execute(
            db.select(DoctorProfile)
            .options(joinedload(DoctorProfile.department), joinedload(DoctorProfile.hospital), joinedload(DoctorProfile.schedules))
            .filter(DoctorProfile.hospital_id.in_(pub_ids), DoctorProfile.is_published.is_(True), DoctorProfile.is_active.is_(True))
            .order_by(DoctorProfile.full_name)
            .limit(4)
        ).unique().scalars().all()
        for doc in raw_docs:
            featured_doctors.append(
                {
                    "doctor": doc,
                    "next_slot": compute_doctor_next_slot(doc, doc.hospital.timezone if doc.hospital else None),
                    "is_demo": _is_demo_marker(doc.full_name, doc.hospital.code if doc.hospital else ""),
                }
            )

        timings_by_hosp = {hc["hospital_id"]: hc["timings"] for hc in hospital_cards}
        raw_svcs = db.session.execute(
            db.select(MedicalService)
            .options(
                joinedload(MedicalService.department),
                joinedload(MedicalService.hospital),
                joinedload(MedicalService.equipment_links).joinedload(MedicalServiceEquipment.equipment).joinedload(Equipment.department),
                joinedload(MedicalService.equipment_links).joinedload(MedicalServiceEquipment.equipment).joinedload(Equipment.category),
                joinedload(MedicalService.equipment_links).joinedload(MedicalServiceEquipment.equipment).joinedload(Equipment.hospital).joinedload(Hospital.public_profile),
            )
            .filter(MedicalService.hospital_id.in_(pub_ids), MedicalService.is_published.is_(True), MedicalService.is_active.is_(True))
            .order_by(MedicalService.name)
            .limit(4)
        ).unique().scalars().all()
        for svc in raw_svcs:
            c_code, c_sym = resolve_currency_for_hospital(svc.hospital)
            featured_services.append(
                {
                    "service": svc,
                    "availability": evaluate_service_availability(svc, timings_snapshot=timings_by_hosp.get(svc.hospital_id)),
                    "currency_code": c_code,
                    "currency_symbol": c_sym,
                }
            )

        raw_eq = db.session.execute(
            db.select(Equipment)
            .options(joinedload(Equipment.department), joinedload(Equipment.category), joinedload(Equipment.hospital).joinedload(Hospital.public_profile))
            .filter(Equipment.hospital_id.in_(pub_ids), Equipment.is_public_listed.is_(True), ~Equipment.status.in_(EXCLUDED_PUBLIC_STATUSES))
            .order_by(Equipment.name)
            .limit(4)
        ).scalars().all()
        featured_equipment = [serialize_public_equipment(e) for e in raw_eq]

        featured_departments = db.session.execute(
            db.select(Department)
            .options(joinedload(Department.hospital))
            .filter(Department.hospital_id.in_(pub_ids), Department.is_active.is_(True))
            .order_by(Department.name)
            .limit(6)
        ).scalars().all()

    feedback_cards = [hc for hc in hospital_cards if hc["show_feedback_section"] and hc["review_count"] > 0]
    genuine_cards = [hc for hc in feedback_cards if not hc["is_demo_ratings"]]
    cohort_cards = genuine_cards if genuine_cards else feedback_cards
    cohort_reviews_total = sum(hc["review_count"] for hc in cohort_cards)
    if cohort_reviews_total > 0:
        avg_overall_rating = round(
            sum((hc["avg_rating"] or 0.0) * hc["review_count"] for hc in cohort_cards) / cohort_reviews_total,
            1,
        )
        has_reviews = True
        is_demo_ratings = not bool(genuine_cards)
        review_status_label = f"{avg_overall_rating} / 5"
    else:
        avg_overall_rating = None
        has_reviews = False
        is_demo_ratings = False
        review_status_label = "No Reviews Yet"

    recent_reviews = []
    for hc in cohort_cards:
        for rev in hc["feedback_summary"]["reviews"][:3]:
            recent_reviews.append(
                {
                    "hospital_id": hc["hospital_id"],
                    "hospital_name": hc["name"],
                    "review": rev,
                }
            )
    recent_reviews.sort(
        key=lambda item: (item["review"].created_at or datetime.min, item["review"].id),
        reverse=True,
    )
    recent_reviews = recent_reviews[:3]

    transp_cards = [hc["transparency"] for hc in hospital_cards if hc["transparency"] is not None]
    maint_num = sum(t["maintenance_compliant_count"] for t in transp_cards)
    maint_den = sum(t["maintenance_known_due_count"] for t in transp_cards)
    cal_num = sum(t["calibration_compliant_count"] for t in transp_cards)
    cal_den = sum(t["calibration_tracked_count"] for t in transp_cards)

    trust_summary = {
        "has_reviews": has_reviews,
        "status_label": review_status_label,
        "avg_overall": avg_overall_rating,
        "published_reviews": cohort_reviews_total,
        "is_demo_ratings": is_demo_ratings,
        "verified_accreditations_count": sum(1 for hc in hospital_cards if hc["accreditation_verified"]),
        "maintenance_compliance_pct": round(100.0 * maint_num / maint_den, 1) if maint_den else None,
        "calibration_compliance_pct": round(100.0 * cal_num / cal_den, 1) if cal_den else None,
        "transparency_published_count": len(transp_cards),
        "recent_reviews": recent_reviews,
    }

    return {
        "hospitals": hospital_cards,
        "totals": totals,
        "trust_summary": trust_summary,
        "live_queues": queue_snapshot["queues"],
        "queue_snapshot": queue_snapshot,
        "rush_overview": rush_overview,
        "featured_doctors": featured_doctors,
        "featured_services": featured_services,
        "featured_equipment": featured_equipment,
        "featured_departments": featured_departments,
    }


def search_public_discovery(query_text, hospital_id=None, department_name=None):
    """Search published doctors, medical conditions, diagnostic services, and public-safe equipment."""
    cleaned = (query_text or "").strip()
    published_profiles = get_published_hospital_profiles(hospital_id=hospital_id)
    pub_hosp_ids = [p.hospital_id for p in published_profiles]
    timings_by_hosp = {p.hospital_id: get_hospital_timings_snapshot(p.hospital) for p in published_profiles}

    result = {
        "query": cleaned,
        "published_hospital_count": len(pub_hosp_ids),
        "doctors": [],
        "services": [],
        "conditions": [],
        "equipment": [],
        "has_emergency_guidance": False,
        "disclaimer": (
            "Search results support hospital service discovery only and do not constitute clinical triage, diagnosis, or medical advice."
        ),
    }

    if not pub_hosp_ids or not cleaned:
        return result

    pattern = f"%{cleaned}%"

    # 1. Condition keyword mappings (also feed department IDs into doctor & service discovery)
    cond_q = (
        db.select(ConditionKeywordMapping)
        .join(Department)
        .options(
            joinedload(ConditionKeywordMapping.department),
            joinedload(ConditionKeywordMapping.medical_service),
            joinedload(ConditionKeywordMapping.hospital),
        )
        .filter(
            ConditionKeywordMapping.hospital_id.in_(pub_hosp_ids),
            ConditionKeywordMapping.is_published.is_(True),
            or_(
                ConditionKeywordMapping.keyword.ilike(pattern),
                ConditionKeywordMapping.specialty_name.ilike(pattern),
                Department.name.ilike(pattern),
                ConditionKeywordMapping.guidance_note.ilike(pattern),
            ),
        )
        .order_by(ConditionKeywordMapping.keyword)
    )
    if department_name:
        cond_q = cond_q.filter(Department.name == department_name)
    conds = db.session.execute(cond_q.limit(20)).scalars().all()
    result["conditions"] = conds
    result["has_emergency_guidance"] = any(c.is_emergency_warning for c in conds)
    mapped_dept_ids = {c.department_id for c in conds}

    # 2. Doctors (match direct terms OR reviewed condition-mapped departments)
    doc_filters = [
        DoctorProfile.full_name.ilike(pattern),
        DoctorProfile.specialization.ilike(pattern),
        DoctorProfile.qualifications.ilike(pattern),
        Department.name.ilike(pattern),
        DoctorProfile.consultation_summary.ilike(pattern),
    ]
    if mapped_dept_ids:
        doc_filters.append(DoctorProfile.department_id.in_(mapped_dept_ids))

    doc_q = (
        db.select(DoctorProfile)
        .join(Department)
        .options(
            joinedload(DoctorProfile.department),
            joinedload(DoctorProfile.hospital),
            joinedload(DoctorProfile.schedules),
        )
        .filter(
            DoctorProfile.hospital_id.in_(pub_hosp_ids),
            DoctorProfile.is_published.is_(True),
            DoctorProfile.is_active.is_(True),
            or_(*doc_filters),
        )
        .order_by(DoctorProfile.full_name)
    )
    if department_name:
        doc_q = doc_q.filter(Department.name == department_name)
    result["doctors"] = db.session.execute(doc_q.limit(20)).unique().scalars().all()

    # 3. Medical Services
    svc_filters = [
        MedicalService.name.ilike(pattern),
        MedicalService.category.ilike(pattern),
        MedicalService.description.ilike(pattern),
        Department.name.ilike(pattern),
    ]
    if mapped_dept_ids:
        svc_filters.append(MedicalService.department_id.in_(mapped_dept_ids))
    mapped_svc_ids = {c.medical_service_id for c in conds if c.medical_service_id}
    if mapped_svc_ids:
        svc_filters.append(MedicalService.id.in_(mapped_svc_ids))

    svc_q = (
        db.select(MedicalService)
        .join(Department)
        .options(
            joinedload(MedicalService.department),
            joinedload(MedicalService.hospital),
            joinedload(MedicalService.equipment_links).joinedload(MedicalServiceEquipment.equipment),
        )
        .filter(
            MedicalService.hospital_id.in_(pub_hosp_ids),
            MedicalService.is_published.is_(True),
            MedicalService.is_active.is_(True),
            or_(*svc_filters),
        )
        .order_by(MedicalService.name)
    )
    if department_name:
        svc_q = svc_q.filter(Department.name == department_name)
    svcs = db.session.execute(svc_q.limit(20)).unique().scalars().all()
    result["services"] = [
        {
            "service": s,
            "availability": evaluate_service_availability(s, timings_snapshot=timings_by_hosp.get(s.hospital_id)),
        }
        for s in svcs
    ]

    # 4. Public-safe Equipment Catalogue
    eq_q = (
        db.select(Equipment)
        .join(Department)
        .options(
            joinedload(Equipment.department),
            joinedload(Equipment.category),
            joinedload(Equipment.hospital).joinedload(Hospital.public_profile),
        )
        .filter(
            Equipment.hospital_id.in_(pub_hosp_ids),
            Equipment.is_public_listed.is_(True),
            ~Equipment.status.in_(EXCLUDED_PUBLIC_STATUSES),
            or_(
                Equipment.name.ilike(pattern),
                Equipment.model_number.ilike(pattern),
                Equipment.public_summary.ilike(pattern),
                Department.name.ilike(pattern),
            ),
        )
        .order_by(Equipment.name)
    )
    if department_name:
        eq_q = eq_q.filter(Department.name == department_name)
    eq_rows = db.session.execute(eq_q.limit(24)).scalars().all()
    result["equipment"] = [serialize_public_equipment(eq) for eq in eq_rows]

    return result
