"""Hospital Administration Blueprint for MedTrack.

Covers:
- Hospital profile & operational configuration
- Department CRUD, activation/deactivation, statistics, search & pagination
- Building & floor CRUD
- Location CRUD, search & pagination
- Equipment department/location assignment with history tracking
- User-to-department assignment & department-specific access permissions
"""

import re

from flask import (
    Blueprint,
    abort,
    current_app,
    flash,
    redirect,
    render_template,
    request,
    url_for,
)
from flask_login import current_user, login_required
from sqlalchemy import case, or_
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import joinedload

from constants import LOCATION_TYPES, SAMPLE_DEPARTMENTS
from extensions import db
from models import (
    Building,
    Department,
    DepartmentPermission,
    Equipment,
    EquipmentAssignment,
    EquipmentHistory,
    Floor,
    Hospital,
    Location,
    MaintenanceWorkOrder,
    Role,
    User,
    utcnow,
)
from security import (
    PERM_DEPARTMENTS_MANAGE,
    PERM_EQUIPMENT_ASSIGN,
    PERM_HOSPITAL_MANAGE,
    PERM_LOCATIONS_MANAGE,
    PERM_SYSTEM_ADMIN,
    PERM_USERS_MANAGE,
    ROLE_SUPER_ADMIN,
    can_access_equipment,
    get_role_name,
    permission_required,
    record_security_audit,
    scope_equipment_query,
)
from seed import DEFAULT_HOSPITAL_CODE

hospital_bp = Blueprint("hospital_admin", __name__, url_prefix="/hospital")

CODE_PATTERN = re.compile(r"^[A-Za-z0-9_-]{2,50}$")
EMAIL_PATTERN = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def _get_managed_hospital(requested_hospital_id=None):
    """Resolve the hospital current_user is authorized to administer."""
    role_name = get_role_name(current_user)
    if role_name == ROLE_SUPER_ADMIN:
        target_id = requested_hospital_id or request.args.get("hospital_id", type=int) or request.form.get("hospital_id", type=int)
        if target_id:
            hosp = db.session.get(Hospital, target_id)
            if hosp is None:
                abort(404)
            return hosp
        hosp = db.session.execute(
            db.select(Hospital).filter_by(code=DEFAULT_HOSPITAL_CODE)
        ).scalar_one_or_none()
        if hosp is None:
            hosp = db.session.execute(db.select(Hospital).order_by(Hospital.id)).scalars().first()
        if hosp is None:
            abort(404)
        return hosp

    if current_user.hospital_id is None:
        abort(403)
    requested = requested_hospital_id or request.args.get("hospital_id", type=int) or request.form.get("hospital_id", type=int)
    if requested and requested != current_user.hospital_id:
        abort(403)
    hosp = db.session.get(Hospital, current_user.hospital_id)
    if hosp is None:
        abort(404)
    return hosp


def _require_same_hospital(record_hospital_id, hospital):
    """Abort with 403 if a record does not belong to the active managed hospital."""
    if record_hospital_id != hospital.id:
        abort(403)


# --------------------------------------------------
# 1 & 2. HOSPITAL PROFILE & CONFIGURATION
# --------------------------------------------------


@hospital_bp.route("/")
@login_required
@permission_required(PERM_HOSPITAL_MANAGE)
def overview():
    hospital = _get_managed_hospital()
    all_hospitals = []
    if get_role_name(current_user) == ROLE_SUPER_ADMIN:
        all_hospitals = db.session.execute(db.select(Hospital).order_by(Hospital.name)).scalars().all()

    total_depts = db.session.execute(
        db.select(db.func.count(Department.id)).filter_by(hospital_id=hospital.id)
    ).scalar_one()
    active_depts = db.session.execute(
        db.select(db.func.count(Department.id)).filter_by(hospital_id=hospital.id, is_active=True)
    ).scalar_one()
    total_buildings = db.session.execute(
        db.select(db.func.count(Building.id)).filter_by(hospital_id=hospital.id)
    ).scalar_one()
    total_floors = db.session.execute(
        db.select(db.func.count(Floor.id)).filter_by(hospital_id=hospital.id)
    ).scalar_one()
    total_locations = db.session.execute(
        db.select(db.func.count(Location.id)).filter_by(hospital_id=hospital.id)
    ).scalar_one()
    total_equipment = db.session.execute(
        db.select(db.func.count(Equipment.id)).filter_by(hospital_id=hospital.id)
    ).scalar_one()
    total_users = db.session.execute(
        db.select(db.func.count(User.id)).filter_by(hospital_id=hospital.id)
    ).scalar_one()

    return render_template(
        "hospital/overview.html",
        hospital=hospital,
        all_hospitals=all_hospitals,
        stats={
            "total_depts": total_depts,
            "active_depts": active_depts,
            "total_buildings": total_buildings,
            "total_floors": total_floors,
            "total_locations": total_locations,
            "total_equipment": total_equipment,
            "total_users": total_users,
        },
    )


@hospital_bp.route("/profile", methods=["POST"])
@login_required
@permission_required(PERM_HOSPITAL_MANAGE)
def update_profile():
    hospital = _get_managed_hospital()
    name = (request.form.get("name") or "").strip()
    code = (request.form.get("code") or "").strip().upper()
    address = (request.form.get("address") or "").strip() or None
    city = (request.form.get("city") or "").strip() or None
    state = (request.form.get("state") or "").strip() or None
    country = (request.form.get("country") or "").strip() or None
    phone = (request.form.get("phone") or "").strip() or None
    email = (request.form.get("email") or "").strip() or None

    if not name or len(name) > 200:
        flash("Hospital name is required (max 200 characters).", "danger")
        return redirect(url_for("hospital_admin.overview", hospital_id=hospital.id))
    if not CODE_PATTERN.match(code):
        flash("Hospital code must be 2–50 characters (letters, numbers, hyphens, underscores).", "danger")
        return redirect(url_for("hospital_admin.overview", hospital_id=hospital.id))
    if email and not EMAIL_PATTERN.match(email):
        flash("Please provide a valid hospital email address.", "danger")
        return redirect(url_for("hospital_admin.overview", hospital_id=hospital.id))

    try:
        hospital.name = name
        hospital.code = code
        hospital.address = address
        hospital.city = city
        hospital.state = state
        hospital.country = country
        hospital.phone = phone
        hospital.email = email
        record_security_audit(
            "HOSPITAL_PROFILE_UPDATED",
            "Hospital",
            hospital.id,
            f"Updated hospital profile '{hospital.name}' ({hospital.code}).",
        )
        db.session.commit()
    except IntegrityError:
        db.session.rollback()
        flash("Hospital code or name already exists.", "danger")
        return redirect(url_for("hospital_admin.overview", hospital_id=hospital.id))
    except SQLAlchemyError:
        db.session.rollback()
        flash("Unable to update hospital profile.", "danger")
        return redirect(url_for("hospital_admin.overview", hospital_id=hospital.id))

    flash("Hospital profile updated successfully.", "success")
    return redirect(url_for("hospital_admin.overview", hospital_id=hospital.id))


@hospital_bp.route("/config", methods=["POST"])
@login_required
@permission_required(PERM_HOSPITAL_MANAGE)
def update_config():
    hospital = _get_managed_hospital()
    timezone_str = (request.form.get("timezone") or "").strip() or "Asia/Kolkata"
    alert_days = request.form.get("maintenance_alert_days", type=int)
    page_size = request.form.get("default_page_size", type=int)
    require_wo_approval = bool(request.form.get("require_work_order_approval"))
    allow_transfer = bool(request.form.get("allow_cross_department_transfer"))
    allow_negative_stock = bool(request.form.get("allow_negative_stock"))

    if len(timezone_str) > 64:
        flash("Timezone must be 64 characters or fewer.", "danger")
        return redirect(url_for("hospital_admin.overview", hospital_id=hospital.id))
    if alert_days is None or not (1 <= alert_days <= 365):
        flash("Maintenance alert window must be between 1 and 365 days.", "danger")
        return redirect(url_for("hospital_admin.overview", hospital_id=hospital.id))
    if page_size is None or not (5 <= page_size <= 100):
        flash("Default pagination size must be between 5 and 100.", "danger")
        return redirect(url_for("hospital_admin.overview", hospital_id=hospital.id))

    try:
        hospital.timezone = timezone_str
        hospital.maintenance_alert_days = alert_days
        hospital.default_page_size = page_size
        hospital.require_work_order_approval = require_wo_approval
        hospital.allow_cross_department_transfer = allow_transfer
        hospital.allow_negative_stock = allow_negative_stock
        record_security_audit(
            "HOSPITAL_CONFIG_UPDATED",
            "Hospital",
            hospital.id,
            f"Updated config (alert_days={alert_days}, page_size={page_size}, tz={timezone_str}).",
        )
        db.session.commit()
    except SQLAlchemyError:
        db.session.rollback()
        flash("Unable to update hospital configuration.", "danger")
        return redirect(url_for("hospital_admin.overview", hospital_id=hospital.id))

    flash("Hospital configuration updated successfully.", "success")
    return redirect(url_for("hospital_admin.overview", hospital_id=hospital.id))


@hospital_bp.route("/create", methods=["POST"])
@login_required
@permission_required(PERM_SYSTEM_ADMIN)
def create_hospital():
    name = (request.form.get("name") or "").strip()
    code = (request.form.get("code") or "").strip().upper()
    city = (request.form.get("city") or "").strip() or None
    seed_samples = bool(request.form.get("seed_sample_departments"))

    if not name or not CODE_PATTERN.match(code):
        flash("Valid hospital name and code (2–50 alphanumeric/hyphen/underscore chars) are required.", "danger")
        return redirect(url_for("hospital_admin.overview"))

    try:
        hosp = Hospital(code=code, name=name, city=city)
        db.session.add(hosp)
        db.session.flush()
        if seed_samples:
            for d_name, d_code, d_desc in SAMPLE_DEPARTMENTS:
                db.session.add(
                    Department(
                        hospital_id=hosp.id,
                        name=d_name,
                        code=d_code,
                        description=d_desc,
                        is_active=True,
                    )
                )
        record_security_audit(
            "HOSPITAL_CREATED",
            "Hospital",
            hosp.id,
            f"Created hospital '{hosp.name}' ({hosp.code}).",
        )
        db.session.commit()
    except IntegrityError:
        db.session.rollback()
        flash("Hospital code or name already exists.", "danger")
        return redirect(url_for("hospital_admin.overview"))
    except SQLAlchemyError:
        db.session.rollback()
        flash("Unable to create hospital.", "danger")
        return redirect(url_for("hospital_admin.overview"))

    flash(f"Hospital '{hosp.name}' created.", "success")
    return redirect(url_for("hospital_admin.overview", hospital_id=hosp.id))


# --------------------------------------------------
# 3, 4 & 5. DEPARTMENT CRUD, STATS & ACTIVATION
# --------------------------------------------------


@hospital_bp.route("/departments")
@login_required
@permission_required(PERM_DEPARTMENTS_MANAGE)
def departments():
    hospital = _get_managed_hospital()
    page = request.args.get("page", 1, type=int)
    per_page = hospital.default_page_size or current_app.config.get("ITEMS_PER_PAGE", 15)
    search_query = (request.args.get("q") or "").strip()
    status_filter = (request.args.get("status") or "all").strip().lower()

    query = db.select(Department).filter_by(hospital_id=hospital.id)
    if search_query:
        pattern = f"%{search_query}%"
        query = query.filter(
            or_(Department.name.ilike(pattern), Department.code.ilike(pattern))
        )
    if status_filter == "active":
        query = query.filter(Department.is_active.is_(True))
    elif status_filter == "inactive":
        query = query.filter(Department.is_active.is_(False))

    query = query.order_by(Department.name.asc())
    pagination = db.paginate(query, page=max(page, 1), per_page=per_page, error_out=False)

    dept_ids = [d.id for d in pagination.items]
    eq_stats_map = {}
    user_counts_map = {}
    loc_counts_map = {}

    if dept_ids:
        eq_rows = db.session.execute(
            db.select(
                Equipment.department_id,
                db.func.count(Equipment.id).label("total"),
                db.func.sum(case((Equipment.status == "Available", 1), else_=0)).label("available"),
                db.func.sum(case((Equipment.status == "Maintenance", 1), else_=0)).label("maintenance"),
                db.func.sum(case((Equipment.status == "Missing", 1), else_=0)).label("missing"),
            )
            .filter(Equipment.department_id.in_(dept_ids))
            .group_by(Equipment.department_id)
        ).all()
        for row in eq_rows:
            eq_stats_map[row.department_id] = {
                "total": int(row.total or 0),
                "available": int(row.available or 0),
                "maintenance": int(row.maintenance or 0),
                "missing": int(row.missing or 0),
            }

        user_rows = db.session.execute(
            db.select(User.department_id, db.func.count(User.id))
            .filter(User.department_id.in_(dept_ids))
            .group_by(User.department_id)
        ).all()
        user_counts_map = {dept_id: int(cnt) for dept_id, cnt in user_rows}

        loc_rows = db.session.execute(
            db.select(Location.department_id, db.func.count(Location.id))
            .filter(Location.department_id.in_(dept_ids))
            .group_by(Location.department_id)
        ).all()
        loc_counts_map = {dept_id: int(cnt) for dept_id, cnt in loc_rows}

    return render_template(
        "hospital/departments.html",
        hospital=hospital,
        departments=pagination.items,
        pagination=pagination,
        search_query=search_query,
        status_filter=status_filter,
        eq_stats_map=eq_stats_map,
        user_counts_map=user_counts_map,
        loc_counts_map=loc_counts_map,
    )


@hospital_bp.route("/departments/create", methods=["POST"])
@login_required
@permission_required(PERM_DEPARTMENTS_MANAGE)
def create_department():
    hospital = _get_managed_hospital()
    name = (request.form.get("name") or "").strip()
    code = (request.form.get("code") or "").strip().upper()
    description = (request.form.get("description") or "").strip() or None

    if not name or len(name) > 120:
        flash("Department name is required (max 120 characters).", "danger")
        return redirect(url_for("hospital_admin.departments", hospital_id=hospital.id))
    if not CODE_PATTERN.match(code):
        flash("Department code must be 2–50 characters (letters, numbers, hyphens, underscores).", "danger")
        return redirect(url_for("hospital_admin.departments", hospital_id=hospital.id))

    dup_code = db.session.execute(
        db.select(Department.id).filter(
            Department.hospital_id == hospital.id,
            db.func.upper(Department.code) == code,
        )
    ).scalar_one_or_none()
    if dup_code is not None:
        flash(f"Department code '{code}' already exists in this hospital.", "danger")
        return redirect(url_for("hospital_admin.departments", hospital_id=hospital.id))

    dup_name = db.session.execute(
        db.select(Department.id).filter(
            Department.hospital_id == hospital.id,
            db.func.lower(Department.name) == name.lower(),
        )
    ).scalar_one_or_none()
    if dup_name is not None:
        flash(f"Department '{name}' already exists in this hospital.", "danger")
        return redirect(url_for("hospital_admin.departments", hospital_id=hospital.id))

    try:
        dept = Department(
            hospital_id=hospital.id,
            name=name,
            code=code,
            description=description,
            is_active=True,
        )
        db.session.add(dept)
        db.session.flush()
        record_security_audit(
            "DEPARTMENT_CREATED",
            "Department",
            dept.id,
            f"Created department '{dept.name}' ({dept.code}) in hospital '{hospital.code}'.",
        )
        db.session.commit()
    except IntegrityError:
        db.session.rollback()
        flash("Department name or code already exists in this hospital.", "danger")
        return redirect(url_for("hospital_admin.departments", hospital_id=hospital.id))
    except SQLAlchemyError:
        db.session.rollback()
        flash("Unable to create department.", "danger")
        return redirect(url_for("hospital_admin.departments", hospital_id=hospital.id))

    flash(f"Department '{dept.name}' ({dept.code}) created.", "success")
    return redirect(url_for("hospital_admin.departments", hospital_id=hospital.id))


@hospital_bp.route("/departments/<int:dept_id>/edit", methods=["GET", "POST"])
@login_required
@permission_required(PERM_DEPARTMENTS_MANAGE)
def edit_department(dept_id):
    hospital = _get_managed_hospital()
    dept = db.session.get(Department, dept_id)
    if dept is None:
        abort(404)
    _require_same_hospital(dept.hospital_id, hospital)

    if request.method == "POST":
        name = (request.form.get("name") or "").strip()
        code = (request.form.get("code") or "").strip().upper()
        description = (request.form.get("description") or "").strip() or None

        if not name or len(name) > 120:
            flash("Department name is required (max 120 characters).", "danger")
            return render_template("hospital/edit_department.html", hospital=hospital, dept=dept), 400
        if not CODE_PATTERN.match(code):
            flash("Department code must be 2–50 characters (letters, numbers, hyphens, underscores).", "danger")
            return render_template("hospital/edit_department.html", hospital=hospital, dept=dept), 400

        dup_code = db.session.execute(
            db.select(Department.id).filter(
                Department.hospital_id == hospital.id,
                db.func.upper(Department.code) == code,
                Department.id != dept.id,
            )
        ).scalar_one_or_none()
        if dup_code is not None:
            flash(f"Department code '{code}' already exists in this hospital.", "danger")
            return render_template("hospital/edit_department.html", hospital=hospital, dept=dept), 409

        try:
            dept.name = name
            dept.code = code
            dept.description = description
            record_security_audit(
                "DEPARTMENT_UPDATED",
                "Department",
                dept.id,
                f"Updated department '{dept.name}' ({dept.code}).",
            )
            db.session.commit()
        except IntegrityError:
            db.session.rollback()
            flash("Department name or code already exists in this hospital.", "danger")
            return render_template("hospital/edit_department.html", hospital=hospital, dept=dept), 409
        except SQLAlchemyError:
            db.session.rollback()
            flash("Unable to update department.", "danger")
            return render_template("hospital/edit_department.html", hospital=hospital, dept=dept), 500

        flash(f"Department '{dept.name}' updated.", "success")
        return redirect(url_for("hospital_admin.departments", hospital_id=hospital.id))

    return render_template("hospital/edit_department.html", hospital=hospital, dept=dept)


@hospital_bp.route("/departments/<int:dept_id>/toggle_active", methods=["POST"])
@login_required
@permission_required(PERM_DEPARTMENTS_MANAGE)
def toggle_department_active(dept_id):
    hospital = _get_managed_hospital()
    dept = db.session.get(Department, dept_id)
    if dept is None:
        abort(404)
    _require_same_hospital(dept.hospital_id, hospital)

    try:
        dept.is_active = not dept.is_active
        action = "DEPARTMENT_ACTIVATED" if dept.is_active else "DEPARTMENT_DEACTIVATED"
        record_security_audit(
            action,
            "Department",
            dept.id,
            f"Set department '{dept.name}' is_active={dept.is_active}.",
        )
        db.session.commit()
    except SQLAlchemyError:
        db.session.rollback()
        flash("Unable to update department status.", "danger")
        return redirect(url_for("hospital_admin.departments", hospital_id=hospital.id))

    state = "activated" if dept.is_active else "deactivated"
    flash(f"Department '{dept.name}' has been {state}.", "info")
    return redirect(url_for("hospital_admin.departments", hospital_id=hospital.id))


@hospital_bp.route("/departments/<int:dept_id>/delete", methods=["POST"])
@login_required
@permission_required(PERM_DEPARTMENTS_MANAGE)
def delete_department(dept_id):
    hospital = _get_managed_hospital()
    dept = db.session.get(Department, dept_id)
    if dept is None:
        abort(404)
    _require_same_hospital(dept.hospital_id, hospital)

    eq_count = db.session.execute(
        db.select(db.func.count(Equipment.id)).filter_by(department_id=dept.id)
    ).scalar_one()
    user_count = db.session.execute(
        db.select(db.func.count(User.id)).filter_by(department_id=dept.id)
    ).scalar_one()
    if eq_count > 0 or user_count > 0:
        flash(
            f"Cannot delete '{dept.name}' while {eq_count} equipment item(s) and {user_count} user(s) are assigned. Deactivate or reassign them first.",
            "warning",
        )
        return redirect(url_for("hospital_admin.departments", hospital_id=hospital.id))

    dept_name = dept.name
    try:
        db.session.delete(dept)
        record_security_audit(
            "DEPARTMENT_DELETED",
            "Department",
            dept_id,
            f"Deleted empty department '{dept_name}'.",
        )
        db.session.commit()
    except SQLAlchemyError:
        db.session.rollback()
        flash("Unable to delete department.", "danger")
        return redirect(url_for("hospital_admin.departments", hospital_id=hospital.id))

    flash(f"Department '{dept_name}' deleted.", "info")
    return redirect(url_for("hospital_admin.departments", hospital_id=hospital.id))


# --------------------------------------------------
# 6 & 7. BUILDINGS, FLOORS & LOCATIONS MANAGEMENT
# --------------------------------------------------


@hospital_bp.route("/buildings")
@login_required
@permission_required(PERM_LOCATIONS_MANAGE)
def buildings():
    hospital = _get_managed_hospital()
    page = request.args.get("page", 1, type=int)
    per_page = hospital.default_page_size or current_app.config.get("ITEMS_PER_PAGE", 15)
    search_query = (request.args.get("q") or "").strip()

    query = (
        db.select(Building)
        .options(joinedload(Building.floors))
        .filter_by(hospital_id=hospital.id)
    )
    if search_query:
        pattern = f"%{search_query}%"
        query = query.filter(or_(Building.name.ilike(pattern), Building.code.ilike(pattern)))

    query = query.order_by(Building.name.asc())
    pagination = db.paginate(query, page=max(page, 1), per_page=per_page, error_out=False)

    all_buildings = db.session.execute(
        db.select(Building).filter_by(hospital_id=hospital.id).order_by(Building.name)
    ).scalars().all()

    return render_template(
        "hospital/buildings.html",
        hospital=hospital,
        buildings=pagination.items,
        pagination=pagination,
        all_buildings=all_buildings,
        search_query=search_query,
    )


@hospital_bp.route("/buildings/create", methods=["POST"])
@login_required
@permission_required(PERM_LOCATIONS_MANAGE)
def create_building():
    hospital = _get_managed_hospital()
    code = (request.form.get("code") or "").strip().upper()
    name = (request.form.get("name") or "").strip()
    description = (request.form.get("description") or "").strip() or None

    if not name or len(name) > 120 or not CODE_PATTERN.match(code):
        flash("Valid building name and code (2–50 alphanumeric/hyphen/underscore chars) are required.", "danger")
        return redirect(url_for("hospital_admin.buildings", hospital_id=hospital.id))

    try:
        building = Building(
            hospital_id=hospital.id,
            code=code,
            name=name,
            description=description,
            is_active=True,
        )
        db.session.add(building)
        db.session.flush()
        record_security_audit(
            "BUILDING_CREATED",
            "Building",
            building.id,
            f"Created building '{building.name}' ({building.code}).",
        )
        db.session.commit()
    except IntegrityError:
        db.session.rollback()
        flash("Building code or name already exists in this hospital.", "danger")
        return redirect(url_for("hospital_admin.buildings", hospital_id=hospital.id))
    except SQLAlchemyError:
        db.session.rollback()
        flash("Unable to create building.", "danger")
        return redirect(url_for("hospital_admin.buildings", hospital_id=hospital.id))

    flash(f"Building '{building.name}' created.", "success")
    return redirect(url_for("hospital_admin.buildings", hospital_id=hospital.id))


@hospital_bp.route("/buildings/<int:building_id>/edit", methods=["POST"])
@login_required
@permission_required(PERM_LOCATIONS_MANAGE)
def edit_building(building_id):
    hospital = _get_managed_hospital()
    building = db.session.get(Building, building_id)
    if building is None:
        abort(404)
    _require_same_hospital(building.hospital_id, hospital)

    code = (request.form.get("code") or "").strip().upper()
    name = (request.form.get("name") or "").strip()
    description = (request.form.get("description") or "").strip() or None
    is_active = bool(request.form.get("is_active"))

    if not name or len(name) > 120 or not CODE_PATTERN.match(code):
        flash("Valid building name and code are required.", "danger")
        return redirect(url_for("hospital_admin.buildings", hospital_id=hospital.id))

    try:
        building.code = code
        building.name = name
        building.description = description
        building.is_active = is_active
        record_security_audit(
            "BUILDING_UPDATED",
            "Building",
            building.id,
            f"Updated building '{building.name}' ({building.code}).",
        )
        db.session.commit()
    except IntegrityError:
        db.session.rollback()
        flash("Building code or name already exists.", "danger")
        return redirect(url_for("hospital_admin.buildings", hospital_id=hospital.id))
    except SQLAlchemyError:
        db.session.rollback()
        flash("Unable to update building.", "danger")
        return redirect(url_for("hospital_admin.buildings", hospital_id=hospital.id))

    flash(f"Building '{building.name}' updated.", "success")
    return redirect(url_for("hospital_admin.buildings", hospital_id=hospital.id))


@hospital_bp.route("/buildings/<int:building_id>/delete", methods=["POST"])
@login_required
@permission_required(PERM_LOCATIONS_MANAGE)
def delete_building(building_id):
    hospital = _get_managed_hospital()
    building = db.session.get(Building, building_id)
    if building is None:
        abort(404)
    _require_same_hospital(building.hospital_id, hospital)

    loc_count = db.session.execute(
        db.select(db.func.count(Location.id)).filter_by(building_id=building.id)
    ).scalar_one()
    if loc_count > 0:
        flash(f"Cannot delete '{building.name}' while {loc_count} location(s) reference it.", "warning")
        return redirect(url_for("hospital_admin.buildings", hospital_id=hospital.id))

    bname = building.name
    try:
        db.session.delete(building)
        record_security_audit("BUILDING_DELETED", "Building", building_id, f"Deleted building '{bname}'.")
        db.session.commit()
    except SQLAlchemyError:
        db.session.rollback()
        flash("Unable to delete building.", "danger")
        return redirect(url_for("hospital_admin.buildings", hospital_id=hospital.id))

    flash(f"Building '{bname}' deleted.", "info")
    return redirect(url_for("hospital_admin.buildings", hospital_id=hospital.id))


@hospital_bp.route("/floors/create", methods=["POST"])
@login_required
@permission_required(PERM_LOCATIONS_MANAGE)
def create_floor():
    hospital = _get_managed_hospital()
    building_id = request.form.get("building_id", type=int)
    floor_number = (request.form.get("floor_number") or "").strip().upper()
    name = (request.form.get("name") or "").strip()

    building = db.session.get(Building, building_id) if building_id else None
    if building is None:
        flash("Valid building is required.", "danger")
        return redirect(url_for("hospital_admin.buildings", hospital_id=hospital.id))
    _require_same_hospital(building.hospital_id, hospital)

    if not floor_number or len(floor_number) > 30 or not name or len(name) > 120:
        flash("Floor number and name are required.", "danger")
        return redirect(url_for("hospital_admin.buildings", hospital_id=hospital.id))

    try:
        floor = Floor(
            hospital_id=hospital.id,
            building_id=building.id,
            floor_number=floor_number,
            name=name,
            is_active=True,
        )
        db.session.add(floor)
        db.session.flush()
        record_security_audit(
            "FLOOR_CREATED",
            "Floor",
            floor.id,
            f"Created floor '{floor.floor_number}: {floor.name}' in building '{building.code}'.",
        )
        db.session.commit()
    except IntegrityError:
        db.session.rollback()
        flash(f"Floor '{floor_number}' already exists in building '{building.name}'.", "danger")
        return redirect(url_for("hospital_admin.buildings", hospital_id=hospital.id))
    except SQLAlchemyError:
        db.session.rollback()
        flash("Unable to create floor.", "danger")
        return redirect(url_for("hospital_admin.buildings", hospital_id=hospital.id))

    flash(f"Floor '{floor.name}' added to '{building.name}'.", "success")
    return redirect(url_for("hospital_admin.buildings", hospital_id=hospital.id))


@hospital_bp.route("/floors/<int:floor_id>/delete", methods=["POST"])
@login_required
@permission_required(PERM_LOCATIONS_MANAGE)
def delete_floor(floor_id):
    hospital = _get_managed_hospital()
    floor = db.session.get(Floor, floor_id)
    if floor is None:
        abort(404)
    _require_same_hospital(floor.hospital_id, hospital)

    loc_count = db.session.execute(
        db.select(db.func.count(Location.id)).filter_by(floor_id=floor.id)
    ).scalar_one()
    if loc_count > 0:
        flash(f"Cannot delete floor '{floor.name}' while {loc_count} location(s) reference it.", "warning")
        return redirect(url_for("hospital_admin.buildings", hospital_id=hospital.id))

    fname = floor.name
    try:
        db.session.delete(floor)
        record_security_audit("FLOOR_DELETED", "Floor", floor_id, f"Deleted floor '{fname}'.")
        db.session.commit()
    except SQLAlchemyError:
        db.session.rollback()
        flash("Unable to delete floor.", "danger")
        return redirect(url_for("hospital_admin.buildings", hospital_id=hospital.id))

    flash(f"Floor '{fname}' deleted.", "info")
    return redirect(url_for("hospital_admin.buildings", hospital_id=hospital.id))


@hospital_bp.route("/locations")
@login_required
@permission_required(PERM_LOCATIONS_MANAGE)
def locations():
    hospital = _get_managed_hospital()
    page = request.args.get("page", 1, type=int)
    per_page = hospital.default_page_size or current_app.config.get("ITEMS_PER_PAGE", 15)
    search_query = (request.args.get("q") or "").strip()
    building_filter = request.args.get("building_id", type=int)
    dept_filter = request.args.get("department_id", type=int)

    query = (
        db.select(Location)
        .options(
            joinedload(Location.department),
            joinedload(Location.building_rel),
            joinedload(Location.floor_rel),
        )
        .filter_by(hospital_id=hospital.id)
    )
    if search_query:
        pattern = f"%{search_query}%"
        query = query.filter(
            or_(
                Location.name.ilike(pattern),
                Location.code.ilike(pattern),
                Location.room_number.ilike(pattern),
            )
        )
    if building_filter:
        query = query.filter(Location.building_id == building_filter)
    if dept_filter:
        query = query.filter(Location.department_id == dept_filter)

    query = query.order_by(Location.name.asc())
    pagination = db.paginate(query, page=max(page, 1), per_page=per_page, error_out=False)

    buildings_list = db.session.execute(
        db.select(Building).filter_by(hospital_id=hospital.id, is_active=True).order_by(Building.name)
    ).scalars().all()
    floors_list = db.session.execute(
        db.select(Floor).options(joinedload(Floor.building)).filter_by(hospital_id=hospital.id, is_active=True).order_by(Floor.floor_number)
    ).scalars().all()
    departments_list = db.session.execute(
        db.select(Department).filter_by(hospital_id=hospital.id, is_active=True).order_by(Department.name)
    ).scalars().all()

    return render_template(
        "hospital/locations.html",
        hospital=hospital,
        locations=pagination.items,
        pagination=pagination,
        buildings=buildings_list,
        floors=floors_list,
        departments=departments_list,
        location_types=LOCATION_TYPES,
        search_query=search_query,
        building_filter=building_filter,
        dept_filter=dept_filter,
    )


def _validate_and_resolve_location_refs(hospital, building_id, floor_id, department_id):
    building = None
    floor = None
    dept = None

    if building_id:
        building = db.session.get(Building, building_id)
        if building is None or building.hospital_id != hospital.id:
            return None, None, None, "Invalid building selected."
    if floor_id:
        floor = db.session.get(Floor, floor_id)
        if floor is None or floor.hospital_id != hospital.id:
            return None, None, None, "Invalid floor selected."
        if building is not None and floor.building_id != building.id:
            return None, None, None, "Selected floor does not belong to the selected building."
        if building is None:
            building = db.session.get(Building, floor.building_id)
    if department_id:
        dept = db.session.get(Department, department_id)
        if dept is None or dept.hospital_id != hospital.id:
            return None, None, None, "Invalid department selected."
    return building, floor, dept, None


@hospital_bp.route("/locations/create", methods=["POST"])
@login_required
@permission_required(PERM_LOCATIONS_MANAGE)
def create_location():
    hospital = _get_managed_hospital()
    name = (request.form.get("name") or "").strip()
    code = (request.form.get("code") or "").strip().upper() or None
    location_type = (request.form.get("location_type") or "Room").strip()
    building_id = request.form.get("building_id", type=int) or None
    floor_id = request.form.get("floor_id", type=int) or None
    department_id = request.form.get("department_id", type=int) or None
    room_number = (request.form.get("room_number") or "").strip() or None

    if not name or len(name) > 150:
        flash("Location name is required (max 150 characters).", "danger")
        return redirect(url_for("hospital_admin.locations", hospital_id=hospital.id))
    if code and not CODE_PATTERN.match(code):
        flash("Location code must be 2–50 alphanumeric/hyphen/underscore characters.", "danger")
        return redirect(url_for("hospital_admin.locations", hospital_id=hospital.id))
    if location_type not in LOCATION_TYPES:
        flash("Please select a valid location type.", "danger")
        return redirect(url_for("hospital_admin.locations", hospital_id=hospital.id))

    building, floor, dept, ref_err = _validate_and_resolve_location_refs(
        hospital, building_id, floor_id, department_id
    )
    if ref_err:
        flash(ref_err, "danger")
        return redirect(url_for("hospital_admin.locations", hospital_id=hospital.id))

    try:
        loc = Location(
            hospital_id=hospital.id,
            department_id=dept.id if dept else None,
            building_id=building.id if building else None,
            floor_id=floor.id if floor else None,
            code=code,
            name=name,
            location_type=location_type,
            building=building.name if building else None,
            floor=floor.name if floor else None,
            room_number=room_number,
            is_active=True,
        )
        db.session.add(loc)
        db.session.flush()
        record_security_audit(
            "LOCATION_CREATED",
            "Location",
            loc.id,
            f"Created location '{loc.name}' ({loc.location_type}).",
        )
        db.session.commit()
    except IntegrityError:
        db.session.rollback()
        flash("Location name or code already exists in this hospital.", "danger")
        return redirect(url_for("hospital_admin.locations", hospital_id=hospital.id))
    except SQLAlchemyError:
        db.session.rollback()
        flash("Unable to create location.", "danger")
        return redirect(url_for("hospital_admin.locations", hospital_id=hospital.id))

    flash(f"Location '{loc.name}' created.", "success")
    return redirect(url_for("hospital_admin.locations", hospital_id=hospital.id))


@hospital_bp.route("/locations/<int:loc_id>/edit", methods=["GET", "POST"])
@login_required
@permission_required(PERM_LOCATIONS_MANAGE)
def edit_location(loc_id):
    hospital = _get_managed_hospital()
    loc = db.session.get(Location, loc_id)
    if loc is None:
        abort(404)
    _require_same_hospital(loc.hospital_id, hospital)

    buildings_list = db.session.execute(
        db.select(Building).filter_by(hospital_id=hospital.id).order_by(Building.name)
    ).scalars().all()
    floors_list = db.session.execute(
        db.select(Floor).options(joinedload(Floor.building)).filter_by(hospital_id=hospital.id).order_by(Floor.floor_number)
    ).scalars().all()
    departments_list = db.session.execute(
        db.select(Department).filter_by(hospital_id=hospital.id).order_by(Department.name)
    ).scalars().all()

    if request.method == "POST":
        name = (request.form.get("name") or "").strip()
        code = (request.form.get("code") or "").strip().upper() or None
        location_type = (request.form.get("location_type") or "Room").strip()
        building_id = request.form.get("building_id", type=int) or None
        floor_id = request.form.get("floor_id", type=int) or None
        department_id = request.form.get("department_id", type=int) or None
        room_number = (request.form.get("room_number") or "").strip() or None
        is_active = bool(request.form.get("is_active"))

        if not name or len(name) > 150 or location_type not in LOCATION_TYPES:
            flash("Valid location name and type are required.", "danger")
            return redirect(url_for("hospital_admin.edit_location", loc_id=loc.id, hospital_id=hospital.id))

        building, floor, dept, ref_err = _validate_and_resolve_location_refs(
            hospital, building_id, floor_id, department_id
        )
        if ref_err:
            flash(ref_err, "danger")
            return redirect(url_for("hospital_admin.edit_location", loc_id=loc.id, hospital_id=hospital.id))

        try:
            loc.name = name
            loc.code = code
            loc.location_type = location_type
            loc.building_id = building.id if building else None
            loc.floor_id = floor.id if floor else None
            loc.department_id = dept.id if dept else None
            loc.building = building.name if building else None
            loc.floor = floor.name if floor else None
            loc.room_number = room_number
            loc.is_active = is_active
            record_security_audit("LOCATION_UPDATED", "Location", loc.id, f"Updated location '{loc.name}'.")
            db.session.commit()
        except IntegrityError:
            db.session.rollback()
            flash("Location name or code already exists in this hospital.", "danger")
            return redirect(url_for("hospital_admin.edit_location", loc_id=loc.id, hospital_id=hospital.id))
        except SQLAlchemyError:
            db.session.rollback()
            flash("Unable to update location.", "danger")
            return redirect(url_for("hospital_admin.edit_location", loc_id=loc.id, hospital_id=hospital.id))

        flash(f"Location '{loc.name}' updated.", "success")
        return redirect(url_for("hospital_admin.locations", hospital_id=hospital.id))

    return render_template(
        "hospital/edit_location.html",
        hospital=hospital,
        location=loc,
        buildings=buildings_list,
        floors=floors_list,
        departments=departments_list,
        location_types=LOCATION_TYPES,
    )


@hospital_bp.route("/locations/<int:loc_id>/delete", methods=["POST"])
@login_required
@permission_required(PERM_LOCATIONS_MANAGE)
def delete_location(loc_id):
    hospital = _get_managed_hospital()
    loc = db.session.get(Location, loc_id)
    if loc is None:
        abort(404)
    _require_same_hospital(loc.hospital_id, hospital)

    eq_count = db.session.execute(
        db.select(db.func.count(Equipment.id)).filter_by(location_id=loc.id)
    ).scalar_one()
    if eq_count > 0:
        flash(f"Cannot delete '{loc.name}' while {eq_count} equipment item(s) are placed there.", "warning")
        return redirect(url_for("hospital_admin.locations", hospital_id=hospital.id))

    lname = loc.name
    try:
        db.session.delete(loc)
        record_security_audit("LOCATION_DELETED", "Location", loc_id, f"Deleted location '{lname}'.")
        db.session.commit()
    except SQLAlchemyError:
        db.session.rollback()
        flash("Unable to delete location.", "danger")
        return redirect(url_for("hospital_admin.locations", hospital_id=hospital.id))

    flash(f"Location '{lname}' deleted.", "info")
    return redirect(url_for("hospital_admin.locations", hospital_id=hospital.id))


# --------------------------------------------------
# 8. EQUIPMENT LOCATION ASSIGNMENT
# --------------------------------------------------


@hospital_bp.route("/assignments")
@login_required
@permission_required(PERM_EQUIPMENT_ASSIGN)
def assignments():
    hospital = _get_managed_hospital()
    page = request.args.get("page", 1, type=int)
    per_page = hospital.default_page_size or current_app.config.get("ITEMS_PER_PAGE", 15)
    search_query = (request.args.get("q") or "").strip()

    eq_query = scope_equipment_query(
        db.select(Equipment)
        .options(
            joinedload(Equipment.department),
            joinedload(Equipment.location).joinedload(Location.building_rel),
            joinedload(Equipment.location).joinedload(Location.floor_rel),
        )
        .filter(Equipment.hospital_id == hospital.id),
        current_user,
    )
    if search_query:
        pattern = f"%{search_query}%"
        eq_query = eq_query.filter(
            or_(Equipment.equipment_code.ilike(pattern), Equipment.name.ilike(pattern))
        )
    eq_query = eq_query.order_by(Equipment.equipment_code.asc())
    pagination = db.paginate(eq_query, page=max(page, 1), per_page=per_page, error_out=False)

    departments_list = db.session.execute(
        db.select(Department).filter_by(hospital_id=hospital.id, is_active=True).order_by(Department.name)
    ).scalars().all()
    locations_list = db.session.execute(
        db.select(Location)
        .options(joinedload(Location.building_rel), joinedload(Location.floor_rel))
        .filter_by(hospital_id=hospital.id, is_active=True)
        .order_by(Location.name)
    ).scalars().all()
    users_list = db.session.execute(
        db.select(User).filter_by(hospital_id=hospital.id, is_active=True).order_by(User.username)
    ).scalars().all()

    recent_assignments = db.session.execute(
        db.select(EquipmentAssignment)
        .join(Equipment)
        .options(
            joinedload(EquipmentAssignment.equipment),
            joinedload(EquipmentAssignment.department),
            joinedload(EquipmentAssignment.location),
            joinedload(EquipmentAssignment.assigned_to_user),
        )
        .filter(Equipment.hospital_id == hospital.id)
        .order_by(EquipmentAssignment.assigned_at.desc(), EquipmentAssignment.id.desc())
        .limit(15)
    ).scalars().all()

    return render_template(
        "hospital/assignments.html",
        hospital=hospital,
        equipment_items=pagination.items,
        pagination=pagination,
        departments=departments_list,
        locations=locations_list,
        users=users_list,
        recent_assignments=recent_assignments,
        search_query=search_query,
    )


@hospital_bp.route("/assignments/assign", methods=["POST"])
@login_required
@permission_required(PERM_EQUIPMENT_ASSIGN)
def assign_equipment_location():
    hospital = _get_managed_hospital()
    equipment_code = (request.form.get("equipment_code") or "").strip()
    department_id = request.form.get("department_id", type=int)
    location_id = request.form.get("location_id", type=int) or None
    assigned_to_user_id = request.form.get("assigned_to_user_id", type=int) or None
    notes = (request.form.get("notes") or "").strip() or None

    item = db.session.execute(
        db.select(Equipment).filter_by(equipment_code=equipment_code)
    ).scalar_one_or_none()
    if item is None:
        flash("Equipment not found.", "danger")
        return redirect(url_for("hospital_admin.assignments", hospital_id=hospital.id)), 404

    if not can_access_equipment(current_user, item) or item.hospital_id != hospital.id:
        abort(403)

    dept = db.session.get(Department, department_id) if department_id else None
    if dept is None or dept.hospital_id != hospital.id:
        flash("Valid department is required.", "danger")
        return redirect(url_for("hospital_admin.assignments", hospital_id=hospital.id)), 400
    if not dept.is_active:
        flash(f"Cannot assign equipment to inactive department '{dept.name}'.", "danger")
        return redirect(url_for("hospital_admin.assignments", hospital_id=hospital.id)), 400

    if not hospital.allow_cross_department_transfer and item.department_id != dept.id:
        flash("Cross-department equipment transfers are disabled in hospital configuration.", "warning")
        return redirect(url_for("hospital_admin.assignments", hospital_id=hospital.id)), 403

    loc = None
    if location_id:
        loc = db.session.get(Location, location_id)
        if loc is None or loc.hospital_id != hospital.id or not loc.is_active:
            flash("Selected location is invalid or inactive.", "danger")
            return redirect(url_for("hospital_admin.assignments", hospital_id=hospital.id)), 400

    custodian = None
    if assigned_to_user_id:
        custodian = db.session.get(User, assigned_to_user_id)
        if custodian is None or not custodian.is_active or (
            custodian.hospital_id is not None and custodian.hospital_id != hospital.id
        ):
            flash("Selected user is invalid for this hospital.", "danger")
            return redirect(url_for("hospital_admin.assignments", hospital_id=hospital.id)), 400

    if item.status == "Retired":
        flash("Retired equipment cannot be allocated or transferred.", "warning")
        next_url = request.form.get("next")
        if next_url == "details":
            return redirect(url_for("equipment_details", equipment_id=item.equipment_code)), 400
        return redirect(url_for("hospital_admin.assignments", hospital_id=hospital.id)), 400

    now = utcnow()
    prev_dept_id = item.department_id
    prev_loc_id = item.location_id
    prev_dept_name = item.department.name if item.department else "Unassigned"
    prev_loc_name = item.location.name if item.location else "None"
    moved_dept = prev_dept_id != dept.id
    moved_loc = prev_loc_id is not None and ((loc.id if loc else None) != prev_loc_id)
    requested_type = (request.form.get("assignment_type") or "").strip()
    if requested_type in {"Allocation", "Transfer"}:
        assignment_type = requested_type
    else:
        assignment_type = "Transfer" if (moved_dept or moved_loc) else "Allocation"
    event_type = "TRANSFERRED" if assignment_type == "Transfer" else "ALLOCATED"

    try:
        open_assignments = db.session.execute(
            db.select(EquipmentAssignment).filter(
                EquipmentAssignment.equipment_id == item.id,
                EquipmentAssignment.returned_at.is_(None),
            )
        ).scalars().all()
        for existing in open_assignments:
            existing.returned_at = now

        item.department_id = dept.id
        item.location_id = loc.id if loc else None
        assignment = EquipmentAssignment(
            equipment_id=item.id,
            assignment_type=assignment_type,
            from_department_id=prev_dept_id,
            from_location_id=prev_loc_id,
            department_id=dept.id,
            location_id=loc.id if loc else None,
            assigned_to_user_id=custodian.id if custodian else None,
            performed_by_user_id=current_user.id,
            assigned_at=now,
            notes=notes,
        )
        db.session.add(assignment)

        new_loc_name = loc.name if loc else "None"
        custodian_label = f", custodian '{custodian.username}'" if custodian else ""
        if assignment_type == "Transfer":
            hist_summary = (
                f"Transferred from {prev_dept_name} ({prev_loc_name}) to {dept.name} ({new_loc_name}){custodian_label}."
            )
        else:
            hist_summary = f"Allocated to {dept.name} ({new_loc_name}){custodian_label}."
        db.session.add(
            EquipmentHistory(
                equipment_id=item.id,
                actor_user_id=current_user.id,
                event_type=event_type,
                summary=hist_summary[:255],
                details=notes,
            )
        )
        record_security_audit(
            "EQUIPMENT_LOCATION_ASSIGNED",
            "Equipment",
            item.equipment_code,
            f"{assignment_type} '{item.equipment_code}' to dept='{dept.name}', location='{new_loc_name}'.",
        )
        db.session.commit()
    except SQLAlchemyError:
        db.session.rollback()
        flash("Unable to assign equipment location.", "danger")
        return redirect(url_for("hospital_admin.assignments", hospital_id=hospital.id)), 500

    flash(f"Equipment '{item.equipment_code}' assigned to {dept.name}.", "success")
    next_url = request.form.get("next")
    if next_url == "details":
        return redirect(url_for("equipment_details", equipment_id=item.equipment_code))
    return redirect(url_for("hospital_admin.assignments", hospital_id=hospital.id))


# --------------------------------------------------
# 9 & 10. USER-TO-DEPARTMENT ASSIGNMENT & PERMISSIONS
# --------------------------------------------------


@hospital_bp.route("/permissions")
@login_required
@permission_required(PERM_USERS_MANAGE)
def permissions():
    hospital = _get_managed_hospital()
    page = request.args.get("page", 1, type=int)
    per_page = hospital.default_page_size or current_app.config.get("ITEMS_PER_PAGE", 15)
    search_query = (request.args.get("q") or "").strip()

    user_query = (
        db.select(User)
        .join(Role)
        .options(
            joinedload(User.role),
            joinedload(User.department),
            joinedload(User.department_permissions).joinedload(DepartmentPermission.department),
        )
        .filter(User.hospital_id == hospital.id)
    )
    if get_role_name(current_user) != ROLE_SUPER_ADMIN:
        user_query = user_query.filter(Role.name != ROLE_SUPER_ADMIN)
    if search_query:
        pattern = f"%{search_query}%"
        user_query = user_query.filter(or_(User.username.ilike(pattern), User.full_name.ilike(pattern)))

    user_query = user_query.order_by(User.username.asc())
    pagination = db.paginate(user_query, page=max(page, 1), per_page=per_page, error_out=False)

    departments_list = db.session.execute(
        db.select(Department).filter_by(hospital_id=hospital.id, is_active=True).order_by(Department.name)
    ).scalars().all()
    all_users_for_form = db.session.execute(
        db.select(User)
        .join(Role)
        .filter(User.hospital_id == hospital.id, User.is_active.is_(True))
        .order_by(User.username)
    ).scalars().all()
    if get_role_name(current_user) != ROLE_SUPER_ADMIN:
        all_users_for_form = [u for u in all_users_for_form if u.role.name != ROLE_SUPER_ADMIN]

    return render_template(
        "hospital/permissions.html",
        hospital=hospital,
        users=pagination.items,
        pagination=pagination,
        departments=departments_list,
        form_users=all_users_for_form,
        search_query=search_query,
    )


@hospital_bp.route("/permissions/assign_user_department", methods=["POST"])
@login_required
@permission_required(PERM_USERS_MANAGE)
def assign_user_department():
    hospital = _get_managed_hospital()
    user_id = request.form.get("user_id", type=int)
    department_id = request.form.get("department_id", type=int) or None

    target_user = db.session.execute(
        db.select(User).options(joinedload(User.role)).filter_by(id=user_id)
    ).scalar_one_or_none()
    if target_user is None:
        abort(404)
    if target_user.hospital_id != hospital.id:
        abort(403)
    if get_role_name(current_user) != ROLE_SUPER_ADMIN and target_user.role.name == ROLE_SUPER_ADMIN:
        abort(403)

    dept = None
    if department_id:
        dept = db.session.get(Department, department_id)
        if dept is None or dept.hospital_id != hospital.id:
            flash("Invalid department selected.", "danger")
            return redirect(url_for("hospital_admin.permissions", hospital_id=hospital.id)), 400
        if not dept.is_active:
            flash(f"Cannot assign user to inactive department '{dept.name}'.", "danger")
            return redirect(url_for("hospital_admin.permissions", hospital_id=hospital.id)), 400

    try:
        target_user.department_id = dept.id if dept else None
        record_security_audit(
            "USER_DEPARTMENT_ASSIGNED",
            "User",
            target_user.id,
            f"Assigned user '{target_user.username}' to department '{dept.name if dept else 'None'}'.",
        )
        db.session.commit()
    except SQLAlchemyError:
        db.session.rollback()
        flash("Unable to assign user department.", "danger")
        return redirect(url_for("hospital_admin.permissions", hospital_id=hospital.id)), 500

    flash(f"Updated department assignment for '{target_user.username}'.", "success")
    return redirect(url_for("hospital_admin.permissions", hospital_id=hospital.id))


@hospital_bp.route("/permissions/grant", methods=["POST"])
@login_required
@permission_required(PERM_USERS_MANAGE)
def grant_department_permission():
    hospital = _get_managed_hospital()
    user_id = request.form.get("user_id", type=int)
    department_id = request.form.get("department_id", type=int)
    can_view = bool(request.form.get("can_view"))
    can_edit = bool(request.form.get("can_edit_equipment"))
    can_maint = bool(request.form.get("can_manage_maintenance"))

    target_user = db.session.execute(
        db.select(User).options(joinedload(User.role)).filter_by(id=user_id)
    ).scalar_one_or_none()
    dept = db.session.get(Department, department_id) if department_id else None

    if target_user is None or dept is None:
        flash("Valid user and department are required.", "danger")
        return redirect(url_for("hospital_admin.permissions", hospital_id=hospital.id)), 400
    if target_user.hospital_id != hospital.id or dept.hospital_id != hospital.id:
        abort(403)
    if get_role_name(current_user) != ROLE_SUPER_ADMIN and target_user.role.name == ROLE_SUPER_ADMIN:
        abort(403)
    if not dept.is_active:
        flash(f"Cannot grant permissions on inactive department '{dept.name}'.", "danger")
        return redirect(url_for("hospital_admin.permissions", hospital_id=hospital.id)), 400

    try:
        perm = db.session.execute(
            db.select(DepartmentPermission).filter_by(
                user_id=target_user.id,
                department_id=dept.id,
            )
        ).scalar_one_or_none()
        if perm is None:
            perm = DepartmentPermission(
                user_id=target_user.id,
                department_id=dept.id,
            )
            db.session.add(perm)

        perm.can_view = can_view or can_edit or can_maint
        perm.can_edit_equipment = can_edit
        perm.can_manage_maintenance = can_maint
        perm.granted_by_user_id = current_user.id

        record_security_audit(
            "DEPARTMENT_PERMISSION_UPDATED",
            "DepartmentPermission",
            f"{target_user.id}:{dept.id}",
            f"Granted '{target_user.username}' on '{dept.name}' (view={perm.can_view}, edit={can_edit}, maint={can_maint}).",
        )
        db.session.commit()
    except SQLAlchemyError:
        db.session.rollback()
        flash("Unable to save department permissions.", "danger")
        return redirect(url_for("hospital_admin.permissions", hospital_id=hospital.id)), 500

    flash(f"Department permissions updated for '{target_user.username}' on '{dept.name}'.", "success")
    return redirect(url_for("hospital_admin.permissions", hospital_id=hospital.id))


@hospital_bp.route("/permissions/<int:perm_id>/revoke", methods=["POST"])
@login_required
@permission_required(PERM_USERS_MANAGE)
def revoke_department_permission(perm_id):
    hospital = _get_managed_hospital()
    perm = db.session.execute(
        db.select(DepartmentPermission)
        .options(joinedload(DepartmentPermission.user), joinedload(DepartmentPermission.department))
        .filter_by(id=perm_id)
    ).scalar_one_or_none()
    if perm is None:
        abort(404)
    if perm.department.hospital_id != hospital.id:
        abort(403)

    uname = perm.user.username
    dname = perm.department.name
    try:
        db.session.delete(perm)
        record_security_audit(
            "DEPARTMENT_PERMISSION_REVOKED",
            "DepartmentPermission",
            perm_id,
            f"Revoked '{uname}' access on '{dname}'.",
        )
        db.session.commit()
    except SQLAlchemyError:
        db.session.rollback()
        flash("Unable to revoke department permission.", "danger")
        return redirect(url_for("hospital_admin.permissions", hospital_id=hospital.id)), 500

    flash(f"Revoked '{uname}' permissions on '{dname}'.", "info")
    return redirect(url_for("hospital_admin.permissions", hospital_id=hospital.id))
