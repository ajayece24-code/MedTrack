"""Admin Public Portal Management Blueprint (Phase 14B) — strictly RBAC-protected and hospital-isolated."""

import os
from datetime import datetime
from decimal import Decimal, InvalidOperation

from flask import Blueprint, abort, current_app, flash, redirect, render_template, request, url_for
from flask_login import current_user, login_required
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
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
    utcnow,
)
from security import (
    PERM_PUBLIC_PORTAL_MANAGE,
    ROLE_SUPER_ADMIN,
    get_role_name,
    permission_required,
    record_security_audit,
)
from services.assets import remove_equipment_image, save_equipment_image
from services.hospital_trust import MODERATION_STATUSES, compute_hospital_feedback_summary
from services.patient_portal import (
    DOCTOR_AVAILABILITY_STATUSES,
    SERVICE_ADMIN_STATUSES,
    SERVICE_UNIT_TYPES,
    WEEKDAY_NAMES,
)

patient_admin_bp = Blueprint("patient_admin", __name__, url_prefix="/admin/public-portal")


def _resolve_target_hospital(requested_id=None):
    role_name = get_role_name(current_user)
    if role_name == ROLE_SUPER_ADMIN:
        hid = requested_id or request.args.get("hospital_id", type=int) or request.form.get("hospital_id", type=int)
        hosp = db.session.get(Hospital, hid) if hid else None
        if hosp is None:
            hosp = db.session.execute(db.select(Hospital).order_by(Hospital.id)).scalars().first()
        if hosp is None:
            abort(404)
        return hosp

    if current_user.hospital_id is None:
        abort(403)
    req_hid = requested_id or request.args.get("hospital_id", type=int) or request.form.get("hospital_id", type=int)
    if req_hid and req_hid != current_user.hospital_id:
        abort(403)
    hosp = db.session.get(Hospital, current_user.hospital_id)
    if hosp is None:
        abort(404)
    return hosp


def _require_same_hospital(record_hospital_id, hospital):
    if record_hospital_id != hospital.id:
        abort(403)


def _portal_redirect(hospital_id, tab):
    return redirect(url_for("patient_admin.portal_management", hospital_id=hospital_id, tab=tab))


def _parse_hhmm(raw_val):
    cleaned = (raw_val or "").strip()
    if not cleaned:
        return None
    for fmt in ("%H:%M", "%H:%M:%S"):
        try:
            return datetime.strptime(cleaned, fmt).time()
        except ValueError:
            continue
    raise ValueError("Time must be formatted as HH:MM.")


@patient_admin_bp.route("/")
@login_required
@permission_required(PERM_PUBLIC_PORTAL_MANAGE)
def portal_management():
    hospital = _resolve_target_hospital()
    active_tab = (request.args.get("tab") or "profile").strip().lower()
    if active_tab not in {"profile", "doctors", "services", "equipment", "timings", "holidays", "conditions", "feedback"}:
        active_tab = "profile"

    all_hospitals = []
    if get_role_name(current_user) == ROLE_SUPER_ADMIN:
        all_hospitals = db.session.execute(db.select(Hospital).order_by(Hospital.name)).scalars().all()

    departments = db.session.execute(
        db.select(Department).filter_by(hospital_id=hospital.id, is_active=True).order_by(Department.name)
    ).scalars().all()

    doctors = db.session.execute(
        db.select(DoctorProfile)
        .options(joinedload(DoctorProfile.department), joinedload(DoctorProfile.schedules))
        .filter_by(hospital_id=hospital.id)
        .order_by(DoctorProfile.full_name)
    ).unique().scalars().all()

    services = db.session.execute(
        db.select(MedicalService)
        .options(
            joinedload(MedicalService.department),
            joinedload(MedicalService.equipment_links).joinedload(MedicalServiceEquipment.equipment),
        )
        .filter_by(hospital_id=hospital.id)
        .order_by(MedicalService.name)
    ).unique().scalars().all()

    equipment_items = db.session.execute(
        db.select(Equipment)
        .options(joinedload(Equipment.department), joinedload(Equipment.category))
        .filter(Equipment.hospital_id == hospital.id, Equipment.status != "Retired")
        .order_by(Equipment.equipment_code)
    ).scalars().all()

    timings = db.session.execute(
        db.select(DepartmentTiming)
        .options(joinedload(DepartmentTiming.department))
        .filter_by(hospital_id=hospital.id)
        .order_by(DepartmentTiming.service_unit_type, DepartmentTiming.unit_name, DepartmentTiming.day_of_week)
    ).scalars().all()

    holidays = db.session.execute(
        db.select(HospitalHoliday).filter_by(hospital_id=hospital.id).order_by(HospitalHoliday.holiday_date.desc())
    ).scalars().all()

    conditions = db.session.execute(
        db.select(ConditionKeywordMapping)
        .options(joinedload(ConditionKeywordMapping.department), joinedload(ConditionKeywordMapping.medical_service))
        .filter_by(hospital_id=hospital.id)
        .order_by(ConditionKeywordMapping.keyword)
    ).scalars().all()

    fb_dept_id = request.args.get("fb_department_id", type=int)
    fb_rating = request.args.get("fb_rating", type=int)
    fb_status = (request.args.get("fb_status") or "").strip()

    all_hospital_feedback = db.session.execute(
        db.select(PatientFeedback)
        .options(joinedload(PatientFeedback.department), joinedload(PatientFeedback.medical_service))
        .filter_by(hospital_id=hospital.id)
        .order_by(PatientFeedback.created_at.desc(), PatientFeedback.id.desc())
    ).scalars().all()

    filtered_feedback = []
    for f in all_hospital_feedback:
        if fb_dept_id and f.department_id != fb_dept_id:
            continue
        if fb_rating and f.overall_rating != fb_rating:
            continue
        if fb_status and f.moderation_status != fb_status:
            continue
        filtered_feedback.append(f)

    complaint_trends = {
        "Cleanliness (<= 2)": sum(1 for f in all_hospital_feedback if f.cleanliness_rating <= 2),
        "Staff Behaviour (<= 2)": sum(1 for f in all_hospital_feedback if f.staff_rating <= 2),
        "Waiting Time (<= 2)": sum(1 for f in all_hospital_feedback if f.wait_time_rating <= 2),
        "Equipment & Facilities (<= 2)": sum(1 for f in all_hospital_feedback if f.equipment_rating <= 2),
    }
    feedback_summary = compute_hospital_feedback_summary(hospital.id)

    return render_template(
        "admin_public_portal.html",
        hospital=hospital,
        all_hospitals=all_hospitals,
        active_tab=active_tab,
        departments=departments,
        doctors=doctors,
        services=services,
        equipment_items=equipment_items,
        timings=timings,
        holidays=holidays,
        conditions=conditions,
        feedback_rows=filtered_feedback,
        feedback_total_count=len(all_hospital_feedback),
        feedback_summary=feedback_summary,
        complaint_trends=complaint_trends,
        moderation_statuses=MODERATION_STATUSES,
        fb_department_id=fb_dept_id,
        fb_rating=fb_rating,
        fb_status=fb_status,
        weekday_names=WEEKDAY_NAMES,
        unit_types=SERVICE_UNIT_TYPES,
        doctor_availability_statuses=DOCTOR_AVAILABILITY_STATUSES,
        service_admin_statuses=SERVICE_ADMIN_STATUSES,
    )


@patient_admin_bp.route("/profile", methods=["POST"])
@login_required
@permission_required(PERM_PUBLIC_PORTAL_MANAGE)
def save_public_profile():
    hospital = _resolve_target_hospital()
    profile = db.session.execute(
        db.select(PublicHospitalProfile).filter_by(hospital_id=hospital.id)
    ).scalar_one_or_none()
    if profile is None:
        profile = PublicHospitalProfile(hospital_id=hospital.id)
        db.session.add(profile)

    hero_file = request.files.get("hero_image")
    if hero_file and hero_file.filename:
        public_root = current_app.config.get("PUBLIC_UPLOAD_ROOT") or current_app.static_folder
        saved_path, img_err = save_equipment_image(hero_file, static_root=public_root)
        if img_err:
            flash(f"Hospital photo rejected: {img_err}", "danger")
            return _portal_redirect(hospital.id, "profile"), 400
        if saved_path:
            if profile.hero_image_path and profile.hero_image_path != saved_path:
                remove_equipment_image(profile.hero_image_path, static_root=public_root)
            profile.hero_image_path = saved_path

    profile.is_published = bool(request.form.get("is_published"))
    profile.public_name = (request.form.get("public_name") or "").strip() or hospital.name
    profile.tagline = (request.form.get("tagline") or "").strip() or None
    profile.public_summary = (request.form.get("public_summary") or "").strip() or None
    profile.accreditations_text = (request.form.get("accreditations_text") or "").strip() or None
    profile.accreditation_verified = bool(request.form.get("accreditation_verified")) and bool(profile.accreditations_text)
    profile.show_transparency_metrics = bool(request.form.get("show_transparency_metrics"))
    profile.show_feedback_section = bool(request.form.get("show_feedback_section"))
    profile.emergency_guidance = (request.form.get("emergency_guidance") or "").strip() or None
    profile.public_phone = (request.form.get("public_phone") or "").strip() or None
    profile.public_email = (request.form.get("public_email") or "").strip() or None
    profile.public_address = (request.form.get("public_address") or "").strip() or None
    profile.last_verified_at = utcnow()

    record_security_audit(
        "PUBLIC_PROFILE_UPDATED",
        "PublicHospitalProfile",
        hospital.id,
        (
            f"Updated public hospital profile for '{hospital.code}' "
            f"(published={profile.is_published}, accreditation_verified={profile.accreditation_verified}, "
            f"transparency={profile.show_transparency_metrics}, feedback={profile.show_feedback_section})."
        ),
    )
    db.session.commit()
    flash("Public hospital profile, trust, and transparency settings updated.", "success")
    return _portal_redirect(hospital.id, "profile")


@patient_admin_bp.route("/feedback/<int:fb_id>/moderate", methods=["POST"])
@login_required
@permission_required(PERM_PUBLIC_PORTAL_MANAGE)
def moderate_feedback(fb_id):
    hospital = _resolve_target_hospital()
    fb = db.session.get(PatientFeedback, fb_id)
    if fb is None:
        abort(404)
    _require_same_hospital(fb.hospital_id, hospital)

    new_status = (request.form.get("moderation_status") or "").strip()
    reason = (request.form.get("moderation_reason") or "").strip()
    if new_status not in MODERATION_STATUSES:
        flash("Invalid moderation status selected.", "danger")
        return _portal_redirect(hospital.id, "feedback"), 400
    if new_status in {"Hidden", "Flagged"} and len(reason) < 5:
        flash("A documented policy reason (min 5 characters) is required before hiding or flagging a review.", "danger")
        return _portal_redirect(hospital.id, "feedback"), 400

    old_status = fb.moderation_status
    fb.moderation_status = new_status
    fb.moderation_reason = reason or f"Set to {new_status} by hospital administrator."
    fb.moderated_by_user_id = current_user.id

    record_security_audit(
        "FEEDBACK_MODERATED",
        "PatientFeedback",
        fb.id,
        f"Moderated feedback #{fb.id} ({old_status} -> {new_status}) in hospital '{hospital.code}'. Reason: {fb.moderation_reason}",
    )
    db.session.commit()
    flash(f"Feedback #{fb.id} moderation updated to '{new_status}'.", "success")
    return _portal_redirect(hospital.id, "feedback")


@patient_admin_bp.route("/feedback/<int:fb_id>/respond", methods=["POST"])
@login_required
@permission_required(PERM_PUBLIC_PORTAL_MANAGE)
def respond_feedback(fb_id):
    hospital = _resolve_target_hospital()
    fb = db.session.get(PatientFeedback, fb_id)
    if fb is None:
        abort(404)
    _require_same_hospital(fb.hospital_id, hospital)

    response_text = (request.form.get("admin_response") or "").strip()
    if not response_text or len(response_text) > 1500:
        flash("Official hospital response must be between 1 and 1500 characters.", "danger")
        return _portal_redirect(hospital.id, "feedback"), 400

    fb.admin_response = response_text
    fb.responded_by_user_id = current_user.id
    fb.responded_at = utcnow()

    record_security_audit(
        "FEEDBACK_RESPONDED",
        "PatientFeedback",
        fb.id,
        f"Published official hospital response to feedback #{fb.id} in hospital '{hospital.code}'.",
    )
    db.session.commit()
    flash(f"Published hospital response to feedback #{fb.id}.", "success")
    return _portal_redirect(hospital.id, "feedback")


@patient_admin_bp.route("/doctors/save", methods=["POST"])
@login_required
@permission_required(PERM_PUBLIC_PORTAL_MANAGE)
def save_doctor():
    hospital = _resolve_target_hospital()
    doctor_id = request.form.get("doctor_id", type=int)
    full_name = (request.form.get("full_name") or "").strip()
    specialization = (request.form.get("specialization") or "").strip()
    qualifications = (request.form.get("qualifications") or "").strip() or None
    raw_exp = (request.form.get("experience_years") or "").strip()
    department_id = request.form.get("department_id", type=int)
    consultation_summary = (request.form.get("consultation_summary") or "").strip() or None
    availability_status = (request.form.get("availability_status") or "Schedule Only").strip()
    is_published = bool(request.form.get("is_published"))
    is_active = bool(request.form.get("is_active", "1"))

    if not full_name or not specialization or not department_id:
        flash("Doctor name, specialization, and department are required.", "danger")
        return _portal_redirect(hospital.id, "doctors"), 400
    if availability_status not in DOCTOR_AVAILABILITY_STATUSES:
        flash("Invalid doctor availability status.", "danger")
        return _portal_redirect(hospital.id, "doctors"), 400

    dept = db.session.get(Department, department_id)
    if dept is None or dept.hospital_id != hospital.id:
        flash("Selected department does not belong to this hospital.", "danger")
        return _portal_redirect(hospital.id, "doctors"), 400

    exp_years = None
    if raw_exp:
        try:
            exp_years = int(raw_exp)
            if exp_years < 0 or exp_years > 80:
                raise ValueError
        except ValueError:
            flash("Verified experience must be between 0 and 80 years.", "danger")
            return _portal_redirect(hospital.id, "doctors"), 400

    if doctor_id:
        doctor = db.session.get(DoctorProfile, doctor_id)
        if doctor is None:
            abort(404)
        _require_same_hospital(doctor.hospital_id, hospital)
        action = "DOCTOR_PROFILE_UPDATED"
    else:
        doctor = DoctorProfile(hospital_id=hospital.id)
        db.session.add(doctor)
        action = "DOCTOR_PROFILE_CREATED"

    photo_file = request.files.get("photo")
    if photo_file and photo_file.filename:
        public_root = current_app.config.get("PUBLIC_UPLOAD_ROOT") or current_app.static_folder
        new_photo, img_err = save_equipment_image(photo_file, public_root, subfolder="doctors")
        if img_err:
            flash(img_err, "danger")
            return _portal_redirect(hospital.id, "doctors"), 400
        if doctor.photo_path:
            remove_equipment_image(doctor.photo_path, public_root, subfolder="doctors")
        doctor.photo_path = new_photo

    doctor.department_id = dept.id
    doctor.full_name = full_name
    doctor.specialization = specialization
    doctor.qualifications = qualifications
    doctor.experience_years = exp_years
    doctor.consultation_summary = consultation_summary
    doctor.availability_status = availability_status
    doctor.is_published = is_published
    doctor.is_active = is_active
    if is_published:
        doctor.verified_at = utcnow()

    db.session.flush()
    record_security_audit(
        action,
        "DoctorProfile",
        doctor.id,
        f"Saved doctor '{doctor.full_name}' ({doctor.specialization}, published={doctor.is_published}, active={doctor.is_active}).",
    )
    db.session.commit()
    flash(f"Doctor profile '{doctor.full_name}' saved.", "success")
    return _portal_redirect(hospital.id, "doctors")


@patient_admin_bp.route("/doctors/<int:doctor_id>/toggle", methods=["POST"])
@login_required
@permission_required(PERM_PUBLIC_PORTAL_MANAGE)
def toggle_doctor(doctor_id):
    hospital = _resolve_target_hospital()
    doctor = db.session.get(DoctorProfile, doctor_id)
    if doctor is None:
        abort(404)
    _require_same_hospital(doctor.hospital_id, hospital)

    mode = (request.form.get("mode") or "publish").strip()
    if mode == "active":
        doctor.is_active = not doctor.is_active
        if not doctor.is_active:
            doctor.is_published = False
        detail = f"Toggled doctor '{doctor.full_name}' is_active={doctor.is_active}."
    else:
        doctor.is_published = not doctor.is_published
        if doctor.is_published:
            doctor.verified_at = utcnow()
        detail = f"Toggled doctor '{doctor.full_name}' is_published={doctor.is_published}."

    record_security_audit("DOCTOR_PROFILE_TOGGLED", "DoctorProfile", doctor.id, detail)
    db.session.commit()
    flash(detail, "success")
    return _portal_redirect(hospital.id, "doctors")


@patient_admin_bp.route("/doctors/<int:doctor_id>/schedules/add", methods=["POST"])
@login_required
@permission_required(PERM_PUBLIC_PORTAL_MANAGE)
def add_doctor_schedule(doctor_id):
    hospital = _resolve_target_hospital()
    doctor = db.session.get(DoctorProfile, doctor_id)
    if doctor is None:
        abort(404)
    _require_same_hospital(doctor.hospital_id, hospital)

    day_of_week = request.form.get("day_of_week", type=int)
    slot_type = (request.form.get("slot_type") or "Scheduled OPD").strip()
    try:
        start_time = _parse_hhmm(request.form.get("start_time"))
        end_time = _parse_hhmm(request.form.get("end_time"))
    except ValueError as exc:
        flash(str(exc), "danger")
        return _portal_redirect(hospital.id, "doctors"), 400

    if day_of_week is None or day_of_week < 0 or day_of_week > 6 or not start_time or not end_time or end_time <= start_time:
        flash("Please provide a valid weekday and start/end consultation window.", "danger")
        return _portal_redirect(hospital.id, "doctors"), 400

    sched = DoctorSchedule(
        doctor_id=doctor.id,
        day_of_week=day_of_week,
        start_time=start_time,
        end_time=end_time,
        slot_type=slot_type[:40],
        is_active=True,
    )
    db.session.add(sched)
    db.session.flush()
    record_security_audit(
        "DOCTOR_SCHEDULE_ADDED",
        "DoctorSchedule",
        sched.id,
        f"Added {WEEKDAY_NAMES[day_of_week]} {start_time.strftime('%H:%M')}-{end_time.strftime('%H:%M')} for '{doctor.full_name}'.",
    )
    db.session.commit()
    flash("Doctor consultation schedule added.", "success")
    return _portal_redirect(hospital.id, "doctors")


@patient_admin_bp.route("/doctors/<int:doctor_id>/schedules/<int:sched_id>/delete", methods=["POST"])
@login_required
@permission_required(PERM_PUBLIC_PORTAL_MANAGE)
def delete_doctor_schedule(doctor_id, sched_id):
    hospital = _resolve_target_hospital()
    sched = db.session.get(DoctorSchedule, sched_id)
    if sched is None or sched.doctor_id != doctor_id:
        abort(404)
    _require_same_hospital(sched.doctor.hospital_id, hospital)
    db.session.delete(sched)
    record_security_audit("DOCTOR_SCHEDULE_REMOVED", "DoctorProfile", doctor_id, f"Removed schedule #{sched_id}.")
    db.session.commit()
    flash("Consultation schedule removed.", "info")
    return _portal_redirect(hospital.id, "doctors")


@patient_admin_bp.route("/services/save", methods=["POST"])
@login_required
@permission_required(PERM_PUBLIC_PORTAL_MANAGE)
def save_service():
    hospital = _resolve_target_hospital()
    service_id = request.form.get("service_id", type=int)
    service_code = (request.form.get("service_code") or "").strip().upper()
    name = (request.form.get("name") or "").strip()
    category = (request.form.get("category") or "").strip()
    department_id = request.form.get("department_id", type=int)
    admin_status = (request.form.get("admin_availability_status") or "Temporarily Unavailable").strip()

    if not service_code or not name or not category or not department_id:
        flash("Service code, name, category, and department are required.", "danger")
        return _portal_redirect(hospital.id, "services"), 400
    if admin_status not in SERVICE_ADMIN_STATUSES:
        flash("Invalid administrative availability status.", "danger")
        return _portal_redirect(hospital.id, "services"), 400

    dept = db.session.get(Department, department_id)
    if dept is None or dept.hospital_id != hospital.id:
        flash("Selected department does not belong to this hospital.", "danger")
        return _portal_redirect(hospital.id, "services"), 400

    published_price = None
    raw_price = (request.form.get("published_price") or "").strip()
    if raw_price:
        try:
            published_price = Decimal(raw_price)
            if published_price < 0:
                raise InvalidOperation
        except (InvalidOperation, ValueError):
            flash("Published price must be a valid non-negative amount.", "danger")
            return _portal_redirect(hospital.id, "services"), 400

    if service_id:
        service = db.session.get(MedicalService, service_id)
        if service is None:
            abort(404)
        _require_same_hospital(service.hospital_id, hospital)
        action = "MEDICAL_SERVICE_UPDATED"
    else:
        service = MedicalService(hospital_id=hospital.id)
        db.session.add(service)
        action = "MEDICAL_SERVICE_CREATED"

    service.department_id = dept.id
    service.service_code = service_code
    service.name = name
    service.category = category
    service.description = (request.form.get("description") or "").strip() or None
    service.preparation_notes = (request.form.get("preparation_notes") or "").strip() or None
    service.operating_hours_summary = (request.form.get("operating_hours_summary") or "").strip() or None
    service.appointment_required = bool(request.form.get("appointment_required"))
    service.published_price = published_price
    service.price_published = bool(request.form.get("price_published")) and (published_price is not None)
    service.admin_availability_status = admin_status
    service.personnel_confirmed = bool(request.form.get("personnel_confirmed"))
    service.is_published = bool(request.form.get("is_published"))
    service.is_active = bool(request.form.get("is_active", "1"))

    try:
        db.session.flush()
    except IntegrityError:
        db.session.rollback()
        flash(f"Service code '{service_code}' already exists in this hospital.", "danger")
        return _portal_redirect(hospital.id, "services"), 409

    # Replace equipment links safely within hospital scope
    req_ids = {int(x) for x in request.form.getlist("required_equipment_ids") if x.isdigit()}
    sup_ids = {int(x) for x in request.form.getlist("supporting_equipment_ids") if x.isdigit()} - req_ids
    for old_link in list(service.equipment_links):
        db.session.delete(old_link)
    db.session.flush()

    all_eq_ids = req_ids | sup_ids
    if all_eq_ids:
        valid_eq = db.session.execute(
            db.select(Equipment).filter(Equipment.hospital_id == hospital.id, Equipment.id.in_(all_eq_ids))
        ).scalars().all()
        for eq in valid_eq:
            db.session.add(
                MedicalServiceEquipment(
                    medical_service_id=service.id,
                    equipment_id=eq.id,
                    is_required=(eq.id in req_ids),
                )
            )

    record_security_audit(
        action,
        "MedicalService",
        service.id,
        f"Saved medical service '{service.service_code}: {service.name}' (status={service.admin_availability_status}, published={service.is_published}).",
    )
    db.session.commit()
    flash(f"Medical service '{service.name}' saved.", "success")
    return _portal_redirect(hospital.id, "services")


@patient_admin_bp.route("/services/<int:service_id>/toggle", methods=["POST"])
@login_required
@permission_required(PERM_PUBLIC_PORTAL_MANAGE)
def toggle_service(service_id):
    hospital = _resolve_target_hospital()
    service = db.session.get(MedicalService, service_id)
    if service is None:
        abort(404)
    _require_same_hospital(service.hospital_id, hospital)
    mode = (request.form.get("mode") or "publish").strip()
    if mode == "active":
        service.is_active = not service.is_active
        if not service.is_active:
            service.is_published = False
        detail = f"Toggled medical service '{service.name}' is_active={service.is_active}."
    else:
        service.is_published = not service.is_published
        detail = f"Toggled medical service '{service.name}' is_published={service.is_published}."
    record_security_audit("MEDICAL_SERVICE_TOGGLED", "MedicalService", service.id, detail)
    db.session.commit()
    flash(detail, "success")
    return _portal_redirect(hospital.id, "services")


@patient_admin_bp.route("/equipment/<int:eq_id>", methods=["POST"])
@login_required
@permission_required(PERM_PUBLIC_PORTAL_MANAGE)
def update_public_equipment(eq_id):
    hospital = _resolve_target_hospital()
    eq = db.session.get(Equipment, eq_id)
    if eq is None:
        abort(404)
    _require_same_hospital(eq.hospital_id, hospital)
    if eq.status == "Retired":
        flash("Retired equipment cannot be published to the public portal.", "warning")
        return _portal_redirect(hospital.id, "equipment"), 400

    eq.is_public_listed = bool(request.form.get("is_public_listed"))
    eq.public_summary = (request.form.get("public_summary") or "").strip() or None
    record_security_audit(
        "PUBLIC_EQUIPMENT_UPDATED",
        "Equipment",
        eq.equipment_code,
        f"Updated public equipment visibility (listed={eq.is_public_listed}) for '{eq.equipment_code}'.",
    )
    db.session.commit()
    flash(f"Updated public listing for '{eq.equipment_code}'.", "success")
    return _portal_redirect(hospital.id, "equipment")


@patient_admin_bp.route("/timings/save", methods=["POST"])
@login_required
@permission_required(PERM_PUBLIC_PORTAL_MANAGE)
def save_timing():
    hospital = _resolve_target_hospital()
    unit_type = (request.form.get("service_unit_type") or "").strip()
    unit_name = (request.form.get("unit_name") or "").strip()
    department_id = request.form.get("department_id", type=int) or None
    day_of_week = request.form.get("day_of_week", type=int)
    is_closed = bool(request.form.get("is_closed"))
    is_24_7 = bool(request.form.get("is_24_7"))
    is_published = bool(request.form.get("is_published"))

    if unit_type not in SERVICE_UNIT_TYPES or not unit_name or day_of_week is None or day_of_week < 0 or day_of_week > 6:
        flash("Valid unit type, unit name, and day of week are required.", "danger")
        return _portal_redirect(hospital.id, "timings"), 400

    if department_id:
        dept = db.session.get(Department, department_id)
        if dept is None or dept.hospital_id != hospital.id:
            flash("Invalid department selection.", "danger")
            return _portal_redirect(hospital.id, "timings"), 400

    opens_at = None
    closes_at = None
    if not is_closed and not is_24_7:
        try:
            opens_at = _parse_hhmm(request.form.get("opens_at"))
            closes_at = _parse_hhmm(request.form.get("closes_at"))
        except ValueError as exc:
            flash(str(exc), "danger")
            return _portal_redirect(hospital.id, "timings"), 400
        if not opens_at or not closes_at or closes_at <= opens_at:
            flash("Open time must precede close time unless marked Closed or 24/7.", "danger")
            return _portal_redirect(hospital.id, "timings"), 400

    timing = DepartmentTiming(
        hospital_id=hospital.id,
        department_id=department_id,
        service_unit_type=unit_type,
        unit_name=unit_name,
        day_of_week=day_of_week,
        opens_at=opens_at,
        closes_at=closes_at,
        is_closed=is_closed,
        is_24_7=is_24_7,
        is_published=is_published,
    )
    db.session.add(timing)
    db.session.flush()
    record_security_audit(
        "TIMING_CREATED",
        "DepartmentTiming",
        timing.id,
        f"Added timing for '{unit_name}' ({WEEKDAY_NAMES[day_of_week]}, published={is_published}).",
    )
    db.session.commit()
    flash("Operating timing saved.", "success")
    return _portal_redirect(hospital.id, "timings")


@patient_admin_bp.route("/timings/<int:timing_id>/toggle", methods=["POST"])
@login_required
@permission_required(PERM_PUBLIC_PORTAL_MANAGE)
def toggle_timing(timing_id):
    hospital = _resolve_target_hospital()
    timing = db.session.get(DepartmentTiming, timing_id)
    if timing is None:
        abort(404)
    _require_same_hospital(timing.hospital_id, hospital)
    timing.is_published = not timing.is_published
    record_security_audit(
        "TIMING_TOGGLED",
        "DepartmentTiming",
        timing.id,
        f"Toggled timing #{timing.id} published={timing.is_published}.",
    )
    db.session.commit()
    flash("Timing publication updated.", "success")
    return _portal_redirect(hospital.id, "timings")


@patient_admin_bp.route("/timings/<int:timing_id>/delete", methods=["POST"])
@login_required
@permission_required(PERM_PUBLIC_PORTAL_MANAGE)
def delete_timing(timing_id):
    hospital = _resolve_target_hospital()
    timing = db.session.get(DepartmentTiming, timing_id)
    if timing is None:
        abort(404)
    _require_same_hospital(timing.hospital_id, hospital)
    db.session.delete(timing)
    record_security_audit("TIMING_DELETED", "DepartmentTiming", timing_id, f"Deleted timing #{timing_id}.")
    db.session.commit()
    flash("Timing entry deleted.", "info")
    return _portal_redirect(hospital.id, "timings")


@patient_admin_bp.route("/holidays/save", methods=["POST"])
@login_required
@permission_required(PERM_PUBLIC_PORTAL_MANAGE)
def save_holiday():
    hospital = _resolve_target_hospital()
    title = (request.form.get("title") or "").strip()
    raw_date = (request.form.get("holiday_date") or "").strip()
    try:
        holiday_date = datetime.strptime(raw_date, "%Y-%m-%d").date()
    except ValueError:
        flash("Valid holiday date (YYYY-MM-DD) is required.", "danger")
        return _portal_redirect(hospital.id, "holidays"), 400
    if not title:
        flash("Holiday title is required.", "danger")
        return _portal_redirect(hospital.id, "holidays"), 400

    holiday = HospitalHoliday(
        hospital_id=hospital.id,
        holiday_date=holiday_date,
        title=title,
        affects_emergency=bool(request.form.get("affects_emergency")),
        notes=(request.form.get("notes") or "").strip() or None,
        is_published=bool(request.form.get("is_published")),
    )
    db.session.add(holiday)
    db.session.flush()
    record_security_audit(
        "HOLIDAY_CREATED",
        "HospitalHoliday",
        holiday.id,
        f"Added holiday '{title}' on {holiday_date.isoformat()} (published={holiday.is_published}).",
    )
    db.session.commit()
    flash("Hospital holiday saved.", "success")
    return _portal_redirect(hospital.id, "holidays")


@patient_admin_bp.route("/holidays/<int:holiday_id>/toggle", methods=["POST"])
@login_required
@permission_required(PERM_PUBLIC_PORTAL_MANAGE)
def toggle_holiday(holiday_id):
    hospital = _resolve_target_hospital()
    holiday = db.session.get(HospitalHoliday, holiday_id)
    if holiday is None:
        abort(404)
    _require_same_hospital(holiday.hospital_id, hospital)
    holiday.is_published = not holiday.is_published
    record_security_audit("HOLIDAY_TOGGLED", "HospitalHoliday", holiday.id, f"Toggled holiday #{holiday.id} published={holiday.is_published}.")
    db.session.commit()
    flash("Holiday publication updated.", "success")
    return _portal_redirect(hospital.id, "holidays")


@patient_admin_bp.route("/holidays/<int:holiday_id>/delete", methods=["POST"])
@login_required
@permission_required(PERM_PUBLIC_PORTAL_MANAGE)
def delete_holiday(holiday_id):
    hospital = _resolve_target_hospital()
    holiday = db.session.get(HospitalHoliday, holiday_id)
    if holiday is None:
        abort(404)
    _require_same_hospital(holiday.hospital_id, hospital)
    db.session.delete(holiday)
    record_security_audit("HOLIDAY_DELETED", "HospitalHoliday", holiday_id, f"Deleted holiday #{holiday_id}.")
    db.session.commit()
    flash("Hospital holiday removed.", "info")
    return _portal_redirect(hospital.id, "holidays")


@patient_admin_bp.route("/conditions/save", methods=["POST"])
@login_required
@permission_required(PERM_PUBLIC_PORTAL_MANAGE)
def save_condition_mapping():
    hospital = _resolve_target_hospital()
    keyword = (request.form.get("keyword") or "").strip().lower()
    specialty_name = (request.form.get("specialty_name") or "").strip()
    department_id = request.form.get("department_id", type=int)
    medical_service_id = request.form.get("medical_service_id", type=int) or None

    if not keyword or not specialty_name or not department_id:
        flash("Keyword, specialty name, and department are required.", "danger")
        return _portal_redirect(hospital.id, "conditions"), 400

    dept = db.session.get(Department, department_id)
    if dept is None or dept.hospital_id != hospital.id:
        flash("Selected department does not belong to this hospital.", "danger")
        return _portal_redirect(hospital.id, "conditions"), 400

    if medical_service_id:
        svc = db.session.get(MedicalService, medical_service_id)
        if svc is None or svc.hospital_id != hospital.id:
            flash("Selected medical service does not belong to this hospital.", "danger")
            return _portal_redirect(hospital.id, "conditions"), 400

    mapping = ConditionKeywordMapping(
        hospital_id=hospital.id,
        department_id=dept.id,
        medical_service_id=medical_service_id,
        keyword=keyword,
        specialty_name=specialty_name,
        guidance_note=(request.form.get("guidance_note") or "").strip() or None,
        is_emergency_warning=bool(request.form.get("is_emergency_warning")),
        is_published=bool(request.form.get("is_published")),
        reviewed_by_user_id=current_user.id,
    )
    db.session.add(mapping)
    db.session.flush()
    record_security_audit(
        "CONDITION_MAPPING_CREATED",
        "ConditionKeywordMapping",
        mapping.id,
        f"Added condition keyword '{keyword}' -> '{specialty_name}' (published={mapping.is_published}).",
    )
    db.session.commit()
    flash(f"Condition keyword mapping '{keyword}' saved.", "success")
    return _portal_redirect(hospital.id, "conditions")


@patient_admin_bp.route("/conditions/<int:cond_id>/toggle", methods=["POST"])
@login_required
@permission_required(PERM_PUBLIC_PORTAL_MANAGE)
def toggle_condition_mapping(cond_id):
    hospital = _resolve_target_hospital()
    mapping = db.session.get(ConditionKeywordMapping, cond_id)
    if mapping is None:
        abort(404)
    _require_same_hospital(mapping.hospital_id, hospital)
    mapping.is_published = not mapping.is_published
    mapping.reviewed_by_user_id = current_user.id
    record_security_audit("CONDITION_MAPPING_TOGGLED", "ConditionKeywordMapping", mapping.id, f"Toggled mapping #{mapping.id} published={mapping.is_published}.")
    db.session.commit()
    flash("Condition mapping publication updated.", "success")
    return _portal_redirect(hospital.id, "conditions")


@patient_admin_bp.route("/conditions/<int:cond_id>/delete", methods=["POST"])
@login_required
@permission_required(PERM_PUBLIC_PORTAL_MANAGE)
def delete_condition_mapping(cond_id):
    hospital = _resolve_target_hospital()
    mapping = db.session.get(ConditionKeywordMapping, cond_id)
    if mapping is None:
        abort(404)
    _require_same_hospital(mapping.hospital_id, hospital)
    db.session.delete(mapping)
    record_security_audit("CONDITION_MAPPING_DELETED", "ConditionKeywordMapping", cond_id, f"Deleted mapping #{cond_id}.")
    db.session.commit()
    flash("Condition keyword mapping deleted.", "info")
    return _portal_redirect(hospital.id, "conditions")
