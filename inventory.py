"""Hospital Inventory & Supplier (Vendor) Management Blueprint for MedTrack."""

from datetime import datetime
from decimal import Decimal, InvalidOperation
import re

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
from sqlalchemy import or_
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import joinedload

from constants import (
    INVENTORY_CATEGORIES,
    INVENTORY_TRANSACTION_TYPES,
    INVENTORY_UNITS,
)
from extensions import db
from models import (
    Department,
    Equipment,
    Hospital,
    InventoryItem,
    InventoryTransaction,
    MaintenanceWorkOrder,
    Vendor,
)
from security import (
    PERM_INVENTORY_CONSUME,
    PERM_INVENTORY_MANAGE,
    PERM_INVENTORY_READ,
    PERM_VENDORS_MANAGE,
    PERM_VENDORS_READ,
    ROLE_DEPARTMENT_HEAD,
    ROLE_SUPER_ADMIN,
    ROLE_VIEWER,
    get_authorized_department_ids,
    get_role_name,
    has_permission,
    permission_required,
    record_security_audit,
)
from seed import DEFAULT_HOSPITAL_CODE, ensure_reference_data
from services.alerts import get_inventory_alerts, sync_inventory_notifications
from services.inventory import (
    NegativeStockError,
    apply_stock_transaction,
    build_inventory_report_pdf,
    compute_inventory_summary,
    export_inventory_csv,
)

inventory_bp = Blueprint("inventory", __name__)

SKU_PATTERN = re.compile(r"^[A-Za-z0-9_-]{1,80}$")
EMAIL_PATTERN = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def _parse_date_opt(raw):
    cleaned = (raw or "").strip()
    if not cleaned:
        return None
    return datetime.strptime(cleaned, "%Y-%m-%d").date()


def _parse_price_opt(raw):
    cleaned = (raw or "").strip()
    if not cleaned:
        return None
    val = Decimal(cleaned)
    if val < 0:
        raise ValueError("Price cannot be negative.")
    return val.quantize(Decimal("0.01"))


def _resolve_target_hospital():
    role_name = get_role_name(current_user)
    if role_name != ROLE_SUPER_ADMIN and current_user.hospital_id is not None:
        return db.session.get(Hospital, current_user.hospital_id)
    req_hid = request.form.get("hospital_id", type=int) or request.args.get("hospital_id", type=int)
    if req_hid:
        hosp = db.session.get(Hospital, req_hid)
        if hosp:
            return hosp
    hosp = db.session.execute(db.select(Hospital).filter_by(code=DEFAULT_HOSPITAL_CODE)).scalar_one_or_none()
    if hosp is None:
        _, hosp = ensure_reference_data()
    return hosp


def _scope_inventory_query(query, user):
    role_name = get_role_name(user)
    if role_name == ROLE_SUPER_ADMIN:
        return query
    if user.hospital_id is not None:
        query = query.filter(InventoryItem.hospital_id == user.hospital_id)
    if role_name in {ROLE_DEPARTMENT_HEAD, ROLE_VIEWER}:
        auth_ids = get_authorized_department_ids(user)
        if auth_ids is not None:
            if not auth_ids:
                return query.filter(False)
            query = query.filter(
                or_(InventoryItem.department_id.in_(auth_ids), InventoryItem.department_id.is_(None))
            )
    return query


def _can_access_inventory_item(user, item):
    role_name = get_role_name(user)
    if role_name == ROLE_SUPER_ADMIN:
        return True
    if user.hospital_id is not None and item.hospital_id != user.hospital_id:
        return False
    if role_name in {ROLE_DEPARTMENT_HEAD, ROLE_VIEWER} and item.department_id is not None:
        auth_ids = get_authorized_department_ids(user)
        if auth_ids is not None and item.department_id not in auth_ids:
            return False
    return True


def _get_item_and_authorize(item_id):
    item = db.session.execute(
        db.select(InventoryItem)
        .options(
            joinedload(InventoryItem.department),
            joinedload(InventoryItem.vendor),
            joinedload(InventoryItem.hospital),
        )
        .filter_by(id=item_id)
    ).scalar_one_or_none()
    if item is None:
        abort(404)
    if not _can_access_inventory_item(current_user, item):
        record_security_audit(
            "ACCESS_DENIED",
            "InventoryItem",
            item.sku,
            f"Unauthorized inventory access attempt by '{current_user.username}'.",
        )
        db.session.commit()
        abort(403)
    return item


# --------------------------------------------------
# VENDOR / SUPPLIER MANAGEMENT
# --------------------------------------------------


def _validate_vendor_form(form):
    name = (form.get("name") or "").strip()
    contact_person = (form.get("contact_person") or "").strip() or None
    phone = (form.get("phone") or "").strip() or None
    email = (form.get("email") or "").strip() or None
    address = (form.get("address") or "").strip() or None
    tax_id = (form.get("tax_id") or "").strip() or None
    products_supplied = (form.get("products_supplied") or "").strip() or None
    contract_info = (form.get("contract_info") or "").strip() or None

    if not name or len(name) > 200:
        return None, "Vendor name is required (max 200 characters)."
    if email and (len(email) > 255 or not EMAIL_PATTERN.match(email)):
        return None, "Please enter a valid vendor email address."
    if phone and len(phone) > 50:
        return None, "Phone number must be 50 characters or fewer."
    if tax_id and len(tax_id) > 100:
        return None, "Tax ID must be 100 characters or fewer."

    try:
        contract_start = _parse_date_opt(form.get("contract_start_date"))
        contract_expiry = _parse_date_opt(form.get("contract_expiry_date"))
    except ValueError:
        return None, "Contract dates must be in YYYY-MM-DD format."

    if contract_start and contract_expiry and contract_expiry < contract_start:
        return None, "Contract expiry date cannot precede contract start date."

    return {
        "name": name,
        "contact_person": contact_person,
        "phone": phone,
        "email": email,
        "address": address,
        "tax_id": tax_id,
        "products_supplied": products_supplied,
        "contract_info": contract_info,
        "contract_start_date": contract_start,
        "contract_expiry_date": contract_expiry,
    }, None


@inventory_bp.route("/vendors")
@login_required
@permission_required(PERM_VENDORS_READ)
def vendors():
    page = request.args.get("page", 1, type=int)
    per_page = current_app.config.get("ITEMS_PER_PAGE", 15)
    search_query = (request.args.get("q") or "").strip()
    status_filter = (request.args.get("status") or "").strip()

    query = db.select(Vendor)
    if search_query:
        pattern = f"%{search_query}%"
        query = query.filter(
            or_(
                Vendor.name.ilike(pattern),
                Vendor.contact_person.ilike(pattern),
                Vendor.tax_id.ilike(pattern),
                Vendor.products_supplied.ilike(pattern),
            )
        )
    if status_filter == "active":
        query = query.filter(Vendor.is_active.is_(True))
    elif status_filter == "inactive":
        query = query.filter(Vendor.is_active.is_(False))

    query = query.order_by(Vendor.name.asc())
    pagination = db.paginate(query, page=max(page, 1), per_page=per_page, error_out=False)

    return render_template(
        "vendors.html",
        vendors=pagination.items,
        pagination=pagination,
        search_query=search_query,
        status_filter=status_filter,
        can_manage_vendors=has_permission(current_user, PERM_VENDORS_MANAGE),
    )


@inventory_bp.route("/vendors/create", methods=["POST"])
@login_required
@permission_required(PERM_VENDORS_MANAGE)
def create_vendor():
    data, error = _validate_vendor_form(request.form)
    if error:
        flash(error, "danger")
        return redirect(url_for("inventory.vendors")), 400

    try:
        vendor = Vendor(
            name=data["name"],
            contact_person=data["contact_person"],
            phone=data["phone"],
            email=data["email"],
            address=data["address"],
            tax_id=data["tax_id"],
            products_supplied=data["products_supplied"],
            contract_info=data["contract_info"],
            contract_start_date=data["contract_start_date"],
            contract_expiry_date=data["contract_expiry_date"],
            is_active=True,
        )
        db.session.add(vendor)
        db.session.flush()
        record_security_audit(
            "CREATE",
            "Vendor",
            vendor.id,
            f"Created vendor '{vendor.name}'.",
        )
        db.session.commit()
    except IntegrityError:
        db.session.rollback()
        flash(f"Vendor '{data['name']}' already exists.", "danger")
        return redirect(url_for("inventory.vendors")), 409
    except SQLAlchemyError:
        db.session.rollback()
        flash("Database error while creating vendor.", "danger")
        return redirect(url_for("inventory.vendors")), 500

    flash(f"Vendor '{vendor.name}' created.", "success")
    return redirect(url_for("inventory.vendor_detail", vendor_id=vendor.id))


@inventory_bp.route("/vendors/<int:vendor_id>", methods=["GET", "POST"])
@login_required
@permission_required(PERM_VENDORS_READ)
def vendor_detail(vendor_id):
    vendor = db.session.get(Vendor, vendor_id)
    if vendor is None:
        abort(404)

    if request.method == "POST":
        if not has_permission(current_user, PERM_VENDORS_MANAGE):
            abort(403)
        data, error = _validate_vendor_form(request.form)
        if error:
            flash(error, "danger")
            return redirect(url_for("inventory.vendor_detail", vendor_id=vendor.id)), 400
        try:
            vendor.name = data["name"]
            vendor.contact_person = data["contact_person"]
            vendor.phone = data["phone"]
            vendor.email = data["email"]
            vendor.address = data["address"]
            vendor.tax_id = data["tax_id"]
            vendor.products_supplied = data["products_supplied"]
            vendor.contract_info = data["contract_info"]
            vendor.contract_start_date = data["contract_start_date"]
            vendor.contract_expiry_date = data["contract_expiry_date"]
            record_security_audit("UPDATE", "Vendor", vendor.id, f"Updated vendor '{vendor.name}'.")
            db.session.commit()
        except IntegrityError:
            db.session.rollback()
            flash("Another vendor with that name already exists.", "danger")
            return redirect(url_for("inventory.vendor_detail", vendor_id=vendor.id)), 409
        except SQLAlchemyError:
            db.session.rollback()
            flash("Unable to update vendor.", "danger")
            return redirect(url_for("inventory.vendor_detail", vendor_id=vendor.id)), 500

        flash(f"Vendor '{vendor.name}' updated.", "success")
        return redirect(url_for("inventory.vendor_detail", vendor_id=vendor.id))

    inv_query = _scope_inventory_query(
        db.select(InventoryItem).filter(InventoryItem.vendor_id == vendor.id),
        current_user,
    ).order_by(InventoryItem.sku)
    supplied_items = db.session.execute(inv_query).scalars().all()

    eq_query = db.select(Equipment).filter(Equipment.vendor_id == vendor.id)
    if get_role_name(current_user) != ROLE_SUPER_ADMIN and current_user.hospital_id is not None:
        eq_query = eq_query.filter(Equipment.hospital_id == current_user.hospital_id)
    supplied_equipment = db.session.execute(eq_query.order_by(Equipment.equipment_code)).scalars().all()

    return render_template(
        "vendor_detail.html",
        vendor=vendor,
        supplied_items=supplied_items,
        supplied_equipment=supplied_equipment,
        can_manage_vendors=has_permission(current_user, PERM_VENDORS_MANAGE),
    )


@inventory_bp.route("/vendors/<int:vendor_id>/toggle", methods=["POST"])
@login_required
@permission_required(PERM_VENDORS_MANAGE)
def toggle_vendor_status(vendor_id):
    vendor = db.session.get(Vendor, vendor_id)
    if vendor is None:
        abort(404)
    vendor.is_active = not vendor.is_active
    action = "VENDOR_ACTIVATED" if vendor.is_active else "VENDOR_DEACTIVATED"
    record_security_audit(action, "Vendor", vendor.id, f"Set vendor '{vendor.name}' active={vendor.is_active}.")
    db.session.commit()
    flash(f"Vendor '{vendor.name}' is now {'active' if vendor.is_active else 'inactive'}.", "info")
    return redirect(url_for("inventory.vendor_detail", vendor_id=vendor.id))


# --------------------------------------------------
# INVENTORY MANAGEMENT
# --------------------------------------------------


def _filtered_inventory_query(user, search_query="", category="", department_id=None, vendor_id=None, stock_filter="", expiry_filter=""):
    query = _scope_inventory_query(
        db.select(InventoryItem).options(
            joinedload(InventoryItem.department),
            joinedload(InventoryItem.vendor),
            joinedload(InventoryItem.hospital),
        ),
        user,
    )
    if search_query:
        pattern = f"%{search_query}%"
        query = query.filter(or_(InventoryItem.sku.ilike(pattern), InventoryItem.name.ilike(pattern)))
    if category:
        query = query.filter(InventoryItem.category == category)
    if department_id:
        query = query.filter(InventoryItem.department_id == department_id)
    if vendor_id:
        query = query.filter(InventoryItem.vendor_id == vendor_id)
    if stock_filter == "low":
        query = query.filter(
            or_(
                InventoryItem.quantity <= InventoryItem.reorder_level,
                InventoryItem.quantity <= InventoryItem.minimum_stock,
            )
        )
    elif stock_filter == "out":
        query = query.filter(InventoryItem.quantity <= 0)

    today = datetime.now().date()
    if expiry_filter == "expired":
        query = query.filter(InventoryItem.expiry_date.is_not(None), InventoryItem.expiry_date < today)
    elif expiry_filter == "expiring_soon":
        from datetime import timedelta

        query = query.filter(
            InventoryItem.expiry_date.is_not(None),
            InventoryItem.expiry_date >= today,
            InventoryItem.expiry_date <= today + timedelta(days=30),
        )
    return query.order_by(InventoryItem.sku.asc())


@inventory_bp.route("/inventory")
@login_required
@permission_required(PERM_INVENTORY_READ)
def inventory_list():
    page = request.args.get("page", 1, type=int)
    per_page = current_app.config.get("ITEMS_PER_PAGE", 15)
    search_query = (request.args.get("q") or "").strip()
    selected_category = (request.args.get("category") or "").strip()
    selected_dept = request.args.get("department_id", type=int)
    selected_vendor = request.args.get("vendor_id", type=int)
    stock_filter = (request.args.get("stock_filter") or "").strip()
    expiry_filter = (request.args.get("expiry_filter") or "").strip()

    all_scoped = db.session.execute(_filtered_inventory_query(current_user)).scalars().all()
    if get_role_name(current_user) != ROLE_VIEWER:
        sync_inventory_notifications(all_scoped)
    alerts = get_inventory_alerts(all_scoped)
    summary = compute_inventory_summary(all_scoped, alerts)

    filtered_q = _filtered_inventory_query(
        current_user,
        search_query=search_query,
        category=selected_category,
        department_id=selected_dept,
        vendor_id=selected_vendor,
        stock_filter=stock_filter,
        expiry_filter=expiry_filter,
    )
    pagination = db.paginate(filtered_q, page=max(page, 1), per_page=per_page, error_out=False)

    hosp = _resolve_target_hospital()
    dept_query = (
        db.select(Department).filter_by(hospital_id=hosp.id, is_active=True).order_by(Department.name)
    )
    auth_dept_ids = get_authorized_department_ids(current_user)
    if get_role_name(current_user) in {ROLE_DEPARTMENT_HEAD, ROLE_VIEWER} and auth_dept_ids is not None:
        dept_query = (
            dept_query.filter(Department.id.in_(auth_dept_ids)) if auth_dept_ids else dept_query.filter(False)
        )
    departments = db.session.execute(dept_query).scalars().all()
    vendors_list = db.session.execute(
        db.select(Vendor).filter_by(is_active=True).order_by(Vendor.name)
    ).scalars().all()

    return render_template(
        "inventory.html",
        items=pagination.items,
        pagination=pagination,
        alerts=alerts,
        summary=summary,
        departments=departments,
        vendors=vendors_list,
        search_query=search_query,
        selected_category=selected_category,
        selected_dept=selected_dept,
        selected_vendor=selected_vendor,
        stock_filter=stock_filter,
        expiry_filter=expiry_filter,
        can_manage_inventory=has_permission(current_user, PERM_INVENTORY_MANAGE),
        can_consume_inventory=has_permission(current_user, PERM_INVENTORY_CONSUME),
    )


@inventory_bp.route("/inventory/create", methods=["POST"])
@login_required
@permission_required(PERM_INVENTORY_MANAGE)
def create_inventory_item():
    hosp = _resolve_target_hospital()
    sku = (request.form.get("sku") or "").strip().upper()
    name = (request.form.get("name") or "").strip()
    category = (request.form.get("category") or "").strip() or None
    unit = (request.form.get("unit") or "unit").strip()
    dept_id = request.form.get("department_id", type=int) or None
    vendor_id = request.form.get("vendor_id", type=int) or None
    quantity = request.form.get("quantity", type=int)
    minimum_stock = request.form.get("minimum_stock", type=int)
    reorder_level = request.form.get("reorder_level", type=int)
    notes = (request.form.get("notes") or "").strip() or None

    if not sku or not SKU_PATTERN.match(sku):
        flash("Item ID (SKU) is required (letters, numbers, hyphens, underscores).", "danger")
        return redirect(url_for("inventory.inventory_list")), 400
    if not name or len(name) > 200:
        flash("Item name is required.", "danger")
        return redirect(url_for("inventory.inventory_list")), 400
    if category and category not in INVENTORY_CATEGORIES:
        flash("Please select a valid category.", "danger")
        return redirect(url_for("inventory.inventory_list")), 400
    if unit not in INVENTORY_UNITS:
        flash("Please select a valid unit.", "danger")
        return redirect(url_for("inventory.inventory_list")), 400
    if quantity is None or quantity < 0:
        flash("Initial quantity must be 0 or greater.", "danger")
        return redirect(url_for("inventory.inventory_list")), 400
    if minimum_stock is None or minimum_stock < 0 or reorder_level is None or reorder_level < 0:
        flash("Minimum stock and reorder level must be non-negative integers.", "danger")
        return redirect(url_for("inventory.inventory_list")), 400

    try:
        purchase_price = _parse_price_opt(request.form.get("purchase_price"))
    except (InvalidOperation, ValueError):
        flash("Purchase price must be a valid non-negative amount.", "danger")
        return redirect(url_for("inventory.inventory_list")), 400

    try:
        expiry_date = _parse_date_opt(request.form.get("expiry_date"))
    except ValueError:
        flash("Expiry date must be in YYYY-MM-DD format.", "danger")
        return redirect(url_for("inventory.inventory_list")), 400

    dept = db.session.get(Department, dept_id) if dept_id else None
    if dept_id and (dept is None or dept.hospital_id != hosp.id or not dept.is_active):
        flash("Selected department is invalid or inactive.", "danger")
        return redirect(url_for("inventory.inventory_list")), 400

    vendor = db.session.get(Vendor, vendor_id) if vendor_id else None
    if vendor_id and (vendor is None or not vendor.is_active):
        flash("Selected supplier is invalid or inactive.", "danger")
        return redirect(url_for("inventory.inventory_list")), 400

    try:
        item = InventoryItem(
            sku=sku,
            name=name,
            category=category,
            hospital_id=hosp.id,
            department_id=dept.id if dept else None,
            vendor_id=vendor.id if vendor else None,
            quantity=quantity,
            minimum_stock=minimum_stock,
            reorder_level=reorder_level,
            unit=unit,
            purchase_price=purchase_price,
            expiry_date=expiry_date,
            notes=notes,
            is_active=True,
        )
        db.session.add(item)
        db.session.flush()
        db.session.add(
            InventoryTransaction(
                inventory_item_id=item.id,
                hospital_id=hosp.id,
                performed_by_user_id=current_user.id,
                vendor_id=item.vendor_id,
                to_department_id=item.department_id,
                transaction_type="Initial",
                quantity_change=quantity,
                quantity_before=0,
                quantity_after=quantity,
                unit_price=purchase_price,
                notes=notes or "Initial inventory registration",
            )
        )
        record_security_audit("CREATE", "InventoryItem", item.sku, f"Created inventory item '{item.sku}: {item.name}' (qty={quantity}).")
        db.session.commit()
        sync_inventory_notifications([item])
    except IntegrityError:
        db.session.rollback()
        flash(f"Item ID '{sku}' already exists.", "danger")
        return redirect(url_for("inventory.inventory_list")), 409
    except SQLAlchemyError:
        db.session.rollback()
        flash("Database error while adding inventory item.", "danger")
        return redirect(url_for("inventory.inventory_list")), 500

    flash(f"Inventory item '{item.sku}' added.", "success")
    return redirect(url_for("inventory.inventory_detail", item_id=item.id))


def _render_inventory_detail_page(item):
    transactions = db.session.execute(
        db.select(InventoryTransaction)
        .options(
            joinedload(InventoryTransaction.performed_by_user),
            joinedload(InventoryTransaction.vendor),
            joinedload(InventoryTransaction.from_department),
            joinedload(InventoryTransaction.to_department),
            joinedload(InventoryTransaction.work_order),
        )
        .filter_by(inventory_item_id=item.id)
        .order_by(InventoryTransaction.created_at.desc(), InventoryTransaction.id.desc())
        .limit(50)
    ).scalars().all()

    departments = db.session.execute(
        db.select(Department).filter_by(hospital_id=item.hospital_id, is_active=True).order_by(Department.name)
    ).scalars().all()
    vendors_list = db.session.execute(db.select(Vendor).filter_by(is_active=True).order_by(Vendor.name)).scalars().all()
    open_wos = db.session.execute(
        db.select(MaintenanceWorkOrder)
        .join(Equipment)
        .filter(
            Equipment.hospital_id == item.hospital_id,
            MaintenanceWorkOrder.status.notin_(["Completed", "Cancelled"]),
        )
        .order_by(MaintenanceWorkOrder.id.desc())
        .limit(25)
    ).scalars().all()

    alerts = get_inventory_alerts([item])

    return render_template(
        "inventory_detail.html",
        item=item,
        transactions=transactions,
        departments=departments,
        vendors=vendors_list,
        work_orders=open_wos,
        alerts=alerts,
        can_manage_inventory=has_permission(current_user, PERM_INVENTORY_MANAGE),
        can_consume_inventory=has_permission(current_user, PERM_INVENTORY_CONSUME),
    )


@inventory_bp.route("/inventory/<int:item_id>", methods=["GET", "POST"])
@login_required
@permission_required(PERM_INVENTORY_READ)
def inventory_detail(item_id):
    item = _get_item_and_authorize(item_id)

    if request.method == "POST":
        if not has_permission(current_user, PERM_INVENTORY_MANAGE):
            abort(403)
        name = (request.form.get("name") or "").strip()
        category = (request.form.get("category") or "").strip() or None
        unit = (request.form.get("unit") or item.unit).strip()
        vendor_id = request.form.get("vendor_id", type=int) or None
        minimum_stock = request.form.get("minimum_stock", type=int)
        reorder_level = request.form.get("reorder_level", type=int)
        notes = (request.form.get("notes") or "").strip() or None

        if not name or len(name) > 200 or unit not in INVENTORY_UNITS:
            flash("Valid item name and unit are required.", "danger")
            return redirect(url_for("inventory.inventory_detail", item_id=item.id)), 400
        if category and category not in INVENTORY_CATEGORIES:
            flash("Invalid category.", "danger")
            return redirect(url_for("inventory.inventory_detail", item_id=item.id)), 400
        if minimum_stock is None or minimum_stock < 0 or reorder_level is None or reorder_level < 0:
            flash("Minimum stock and reorder level must be non-negative.", "danger")
            return redirect(url_for("inventory.inventory_detail", item_id=item.id)), 400

        try:
            purchase_price = _parse_price_opt(request.form.get("purchase_price"))
            expiry_date = _parse_date_opt(request.form.get("expiry_date"))
        except (InvalidOperation, ValueError):
            flash("Invalid purchase price or expiry date format.", "danger")
            return redirect(url_for("inventory.inventory_detail", item_id=item.id)), 400

        if vendor_id:
            v = db.session.get(Vendor, vendor_id)
            if v is None:
                flash("Selected supplier not found.", "danger")
                return redirect(url_for("inventory.inventory_detail", item_id=item.id)), 400

        try:
            item.name = name
            item.category = category
            item.unit = unit
            item.vendor_id = vendor_id
            item.minimum_stock = minimum_stock
            item.reorder_level = reorder_level
            item.purchase_price = purchase_price
            item.expiry_date = expiry_date
            item.notes = notes
            record_security_audit("UPDATE", "InventoryItem", item.sku, f"Updated metadata for '{item.sku}'.")
            db.session.commit()
            sync_inventory_notifications([item])
        except SQLAlchemyError:
            db.session.rollback()
            flash("Unable to update inventory item.", "danger")
            return redirect(url_for("inventory.inventory_detail", item_id=item.id)), 500

        flash(f"Updated '{item.sku}'.", "success")
        return redirect(url_for("inventory.inventory_detail", item_id=item.id))

    return _render_inventory_detail_page(item)


@inventory_bp.route("/inventory/<int:item_id>/purchase", methods=["POST"])
@login_required
@permission_required(PERM_INVENTORY_MANAGE)
def purchase_stock(item_id):
    item = _get_item_and_authorize(item_id)
    qty = request.form.get("quantity", type=int)
    vendor_id = request.form.get("vendor_id", type=int) or item.vendor_id
    reference_number = (request.form.get("reference_number") or "").strip() or None
    notes = (request.form.get("notes") or "").strip() or None

    if qty is None or qty <= 0:
        flash("Purchase quantity must be a positive integer.", "danger")
        return redirect(url_for("inventory.inventory_detail", item_id=item.id)), 400

    try:
        unit_price = _parse_price_opt(request.form.get("unit_price"))
        new_expiry = _parse_date_opt(request.form.get("expiry_date"))
    except (InvalidOperation, ValueError):
        flash("Invalid unit price or expiry date.", "danger")
        return redirect(url_for("inventory.inventory_detail", item_id=item.id)), 400

    if vendor_id:
        v = db.session.get(Vendor, vendor_id)
        if v is None or not v.is_active:
            flash("Selected supplier is invalid or inactive.", "danger")
            return redirect(url_for("inventory.inventory_detail", item_id=item.id)), 400

    try:
        item, txn = apply_stock_transaction(
            item.id,
            current_user,
            "Purchase",
            qty,
            unit_price=unit_price,
            vendor_id=vendor_id,
            to_department_id=item.department_id,
            reference_number=reference_number,
            notes=notes or "Stock purchase recorded",
            new_expiry_date=new_expiry,
        )
        record_security_audit(
            "STOCK_PURCHASE",
            "InventoryItem",
            item.sku,
            f"Purchased +{qty} {item.unit}(s) of '{item.sku}' (new qty={item.quantity}).",
        )
        db.session.commit()
    except SQLAlchemyError:
        db.session.rollback()
        flash("Database error while recording purchase.", "danger")
        return redirect(url_for("inventory.inventory_detail", item_id=item.id)), 500

    flash(f"Recorded purchase of +{qty} {item.unit}(s). New stock: {item.quantity}.", "success")
    return redirect(url_for("inventory.inventory_detail", item_id=item.id))


@inventory_bp.route("/inventory/<int:item_id>/consume", methods=["POST"])
@login_required
@permission_required(PERM_INVENTORY_CONSUME)
def consume_stock(item_id):
    item = _get_item_and_authorize(item_id)
    qty = request.form.get("quantity", type=int)
    work_order_id = request.form.get("work_order_id", type=int) or None
    reference_number = (request.form.get("reference_number") or "").strip() or None
    notes = (request.form.get("notes") or "").strip() or None
    override_reason = (request.form.get("override_reason") or "").strip() or None

    if qty is None or qty <= 0:
        flash("Consumption quantity must be a positive integer.", "danger")
        return redirect(url_for("inventory.inventory_detail", item_id=item.id)), 400

    if work_order_id:
        wo = db.session.execute(
            db.select(MaintenanceWorkOrder).options(joinedload(MaintenanceWorkOrder.equipment)).filter_by(id=work_order_id)
        ).scalar_one_or_none()
        if wo is None or wo.equipment.hospital_id != item.hospital_id:
            flash("Selected work order does not belong to this hospital.", "danger")
            return redirect(url_for("inventory.inventory_detail", item_id=item.id)), 400

    hosp = db.session.get(Hospital, item.hospital_id)
    allow_rule = bool(hosp and hosp.allow_negative_stock)
    has_override = has_permission(current_user, PERM_INVENTORY_MANAGE)

    try:
        item, txn = apply_stock_transaction(
            item.id,
            current_user,
            "Consumption",
            -qty,
            from_department_id=item.department_id,
            work_order_id=work_order_id,
            reference_number=reference_number,
            notes=notes or "Stock consumption",
            allow_negative_rule=allow_rule,
            has_override_permission=has_override,
            override_reason=override_reason,
        )
        record_security_audit(
            "STOCK_CONSUMPTION",
            "InventoryItem",
            item.sku,
            f"Consumed {qty} {item.unit}(s) of '{item.sku}' (new qty={item.quantity}).",
        )
        db.session.commit()
        sync_inventory_notifications([item])
    except NegativeStockError as exc:
        db.session.rollback()
        flash(str(exc), "danger")
        return _render_inventory_detail_page(item), 400
    except SQLAlchemyError:
        db.session.rollback()
        flash("Database error while recording consumption.", "danger")
        return redirect(url_for("inventory.inventory_detail", item_id=item.id)), 500

    flash(f"Recorded consumption of {qty} {item.unit}(s). Remaining stock: {item.quantity}.", "success")
    return redirect(url_for("inventory.inventory_detail", item_id=item.id))


@inventory_bp.route("/inventory/<int:item_id>/adjust", methods=["POST"])
@login_required
@permission_required(PERM_INVENTORY_MANAGE)
def adjust_stock(item_id):
    item = _get_item_and_authorize(item_id)
    new_qty = request.form.get("new_quantity", type=int)
    notes = (request.form.get("notes") or "").strip()
    reference_number = (request.form.get("reference_number") or "").strip() or None
    override_reason = (request.form.get("override_reason") or "").strip() or None

    if new_qty is None:
        flash("New quantity is required.", "danger")
        return redirect(url_for("inventory.inventory_detail", item_id=item.id)), 400
    if not notes:
        flash("Adjustment reason / notes are required.", "danger")
        return redirect(url_for("inventory.inventory_detail", item_id=item.id)), 400

    delta = new_qty - int(item.quantity or 0)
    if delta == 0:
        flash("Quantity is unchanged.", "info")
        return redirect(url_for("inventory.inventory_detail", item_id=item.id))

    hosp = db.session.get(Hospital, item.hospital_id)
    allow_rule = bool(hosp and hosp.allow_negative_stock)

    try:
        item, txn = apply_stock_transaction(
            item.id,
            current_user,
            "Adjustment",
            delta,
            reference_number=reference_number,
            notes=notes,
            allow_negative_rule=allow_rule,
            has_override_permission=True,
            override_reason=override_reason,
        )
        record_security_audit(
            "STOCK_ADJUSTMENT",
            "InventoryItem",
            item.sku,
            f"Adjusted '{item.sku}' from {txn.quantity_before} to {item.quantity} ({delta:+d}).",
        )
        db.session.commit()
        sync_inventory_notifications([item])
    except NegativeStockError as exc:
        db.session.rollback()
        flash(str(exc), "danger")
        return _render_inventory_detail_page(item), 400
    except SQLAlchemyError:
        db.session.rollback()
        flash("Database error while adjusting stock.", "danger")
        return redirect(url_for("inventory.inventory_detail", item_id=item.id)), 500

    flash(f"Stock updated to {item.quantity} {item.unit}(s).", "success")
    return redirect(url_for("inventory.inventory_detail", item_id=item.id))


@inventory_bp.route("/inventory/<int:item_id>/move", methods=["POST"])
@login_required
@permission_required(PERM_INVENTORY_MANAGE)
def move_stock(item_id):
    item = _get_item_and_authorize(item_id)
    to_dept_id = request.form.get("to_department_id", type=int)
    notes = (request.form.get("notes") or "").strip() or None
    reference_number = (request.form.get("reference_number") or "").strip() or None

    to_dept = db.session.get(Department, to_dept_id) if to_dept_id else None
    if to_dept is None or to_dept.hospital_id != item.hospital_id or not to_dept.is_active:
        flash("Please select a valid active destination department in the same hospital.", "danger")
        return redirect(url_for("inventory.inventory_detail", item_id=item.id)), 400

    if item.department_id == to_dept.id:
        flash("Item is already assigned to that department.", "warning")
        return redirect(url_for("inventory.inventory_detail", item_id=item.id)), 400

    from_dept_id = item.department_id
    try:
        item, txn = apply_stock_transaction(
            item.id,
            current_user,
            "Movement",
            0,
            from_department_id=from_dept_id,
            to_department_id=to_dept.id,
            reference_number=reference_number,
            notes=notes or f"Moved inventory allocation to {to_dept.name}",
        )
        record_security_audit(
            "STOCK_MOVEMENT",
            "InventoryItem",
            item.sku,
            f"Moved '{item.sku}' to department '{to_dept.name}'.",
        )
        db.session.commit()
    except SQLAlchemyError:
        db.session.rollback()
        flash("Database error while moving stock.", "danger")
        return redirect(url_for("inventory.inventory_detail", item_id=item.id)), 500

    flash(f"Moved '{item.sku}' to {to_dept.name}.", "success")
    return redirect(url_for("inventory.inventory_detail", item_id=item.id))


@inventory_bp.route("/inventory/transactions")
@login_required
@permission_required(PERM_INVENTORY_READ)
def inventory_transactions():
    page = request.args.get("page", 1, type=int)
    per_page = current_app.config.get("ITEMS_PER_PAGE", 20)
    selected_type = (request.args.get("transaction_type") or "").strip()
    search_query = (request.args.get("q") or "").strip()

    query = (
        db.select(InventoryTransaction)
        .join(InventoryItem)
        .options(
            joinedload(InventoryTransaction.inventory_item),
            joinedload(InventoryTransaction.performed_by_user),
            joinedload(InventoryTransaction.vendor),
            joinedload(InventoryTransaction.from_department),
            joinedload(InventoryTransaction.to_department),
        )
    )
    role_name = get_role_name(current_user)
    if role_name != ROLE_SUPER_ADMIN and current_user.hospital_id is not None:
        query = query.filter(InventoryTransaction.hospital_id == current_user.hospital_id)
    auth_dept_ids = get_authorized_department_ids(current_user)
    if role_name in {ROLE_DEPARTMENT_HEAD, ROLE_VIEWER} and auth_dept_ids is not None:
        if auth_dept_ids:
            query = query.filter(InventoryItem.department_id.in_(auth_dept_ids))
        else:
            query = query.filter(False)
    if selected_type:
        query = query.filter(InventoryTransaction.transaction_type == selected_type)
    if search_query:
        pattern = f"%{search_query}%"
        query = query.filter(
            or_(
                InventoryItem.sku.ilike(pattern),
                InventoryItem.name.ilike(pattern),
                InventoryTransaction.reference_number.ilike(pattern),
            )
        )

    query = query.order_by(InventoryTransaction.created_at.desc(), InventoryTransaction.id.desc())
    pagination = db.paginate(query, page=max(page, 1), per_page=per_page, error_out=False)

    return render_template(
        "inventory_transactions.html",
        transactions=pagination.items,
        pagination=pagination,
        selected_type=selected_type,
        search_query=search_query,
        transaction_types=INVENTORY_TRANSACTION_TYPES,
    )


@inventory_bp.route("/inventory/report")
@login_required
@permission_required(PERM_INVENTORY_READ)
def inventory_report():
    items = db.session.execute(_filtered_inventory_query(current_user)).scalars().all()
    alerts = get_inventory_alerts(items)
    summary = compute_inventory_summary(items, alerts)

    tx_query = (
        db.select(InventoryTransaction)
        .options(
            joinedload(InventoryTransaction.inventory_item),
            joinedload(InventoryTransaction.performed_by_user),
        )
    )
    if get_role_name(current_user) != ROLE_SUPER_ADMIN and current_user.hospital_id is not None:
        tx_query = tx_query.filter(InventoryTransaction.hospital_id == current_user.hospital_id)
    recent_txs = db.session.execute(
        tx_query.order_by(InventoryTransaction.created_at.desc(), InventoryTransaction.id.desc()).limit(25)
    ).scalars().all()

    return render_template(
        "inventory_report.html",
        items=items,
        alerts=alerts,
        summary=summary,
        transactions=recent_txs,
        generated_at=datetime.now().strftime("%Y-%m-%d %H:%M"),
    )


@inventory_bp.route("/inventory/report.pdf")
@login_required
@permission_required(PERM_INVENTORY_READ)
def inventory_report_pdf():
    items = db.session.execute(_filtered_inventory_query(current_user)).scalars().all()
    alerts = get_inventory_alerts(items)
    summary = compute_inventory_summary(items, alerts)
    tx_query = (
        db.select(InventoryTransaction)
        .options(
            joinedload(InventoryTransaction.inventory_item),
            joinedload(InventoryTransaction.performed_by_user),
        )
    )
    if get_role_name(current_user) != ROLE_SUPER_ADMIN and current_user.hospital_id is not None:
        tx_query = tx_query.filter(InventoryTransaction.hospital_id == current_user.hospital_id)
    recent_txs = db.session.execute(
        tx_query.order_by(InventoryTransaction.created_at.desc(), InventoryTransaction.id.desc()).limit(25)
    ).scalars().all()

    pdf_buf = build_inventory_report_pdf(items, recent_txs, alerts, summary)
    return send_file(
        pdf_buf,
        mimetype="application/pdf",
        as_attachment=True,
        download_name="medtrack_inventory_report.pdf",
    )


@inventory_bp.route("/inventory/export/csv")
@login_required
@permission_required(PERM_INVENTORY_READ)
def export_inventory_csv_route():
    items = db.session.execute(_filtered_inventory_query(current_user)).scalars().all()
    record_security_audit("EXPORT", "InventoryItem", "csv", f"Exported {len(items)} inventory item(s) to CSV.")
    db.session.commit()
    return send_file(
        export_inventory_csv(items),
        mimetype="text/csv",
        as_attachment=True,
        download_name="medtrack_inventory_export.csv",
    )
