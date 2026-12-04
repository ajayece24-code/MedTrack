"""SQLAlchemy ORM database models for MedTrack."""

from datetime import datetime, timezone
import secrets

from flask_login import UserMixin
import sqlalchemy as sa

from extensions import db
from security import hash_password, verify_password_with_upgrade


def generate_qr_token_default():
    """Generate a unique URL-safe QR token for newly created equipment."""
    return secrets.token_urlsafe(18)


def utcnow():
    """Return a timezone-aware UTC timestamp."""
    return datetime.now(timezone.utc)


class TimestampMixin:
    """Common created_at and updated_at audit columns."""

    created_at = db.Column(
        db.DateTime(timezone=True),
        nullable=False,
        default=utcnow,
        server_default=sa.func.now(),
    )
    updated_at = db.Column(
        db.DateTime(timezone=True),
        nullable=False,
        default=utcnow,
        onupdate=utcnow,
        server_default=sa.func.now(),
    )


class Role(TimestampMixin, db.Model):
    """Access role assigned to MedTrack users."""

    __tablename__ = "roles"

    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(50), unique=True, nullable=False, index=True)
    description = db.Column(db.String(255), nullable=True)

    users = db.relationship("User", back_populates="role", lazy="select")

    def __repr__(self):
        return f"<Role {self.name}>"


class Hospital(TimestampMixin, db.Model):
    """Hospital facility and configuration tracked by MedTrack."""

    __tablename__ = "hospitals"

    id = db.Column(db.Integer, primary_key=True)
    code = db.Column(db.String(50), unique=True, nullable=False, index=True)
    name = db.Column(db.String(200), unique=True, nullable=False)
    address = db.Column(db.String(255), nullable=True)
    city = db.Column(db.String(100), nullable=True)
    state = db.Column(db.String(100), nullable=True)
    country = db.Column(db.String(100), nullable=True)
    phone = db.Column(db.String(50), nullable=True)
    email = db.Column(db.String(255), nullable=True)
    timezone = db.Column(db.String(64), nullable=False, default="Asia/Kolkata", server_default="Asia/Kolkata")
    maintenance_alert_days = db.Column(db.Integer, nullable=False, default=7, server_default="7")
    default_page_size = db.Column(db.Integer, nullable=False, default=15, server_default="15")
    require_work_order_approval = db.Column(
        db.Boolean,
        nullable=False,
        default=False,
        server_default=sa.false(),
    )
    allow_cross_department_transfer = db.Column(
        db.Boolean,
        nullable=False,
        default=True,
        server_default=sa.true(),
    )
    allow_negative_stock = db.Column(
        db.Boolean,
        nullable=False,
        default=False,
        server_default=sa.false(),
    )

    departments = db.relationship(
        "Department",
        back_populates="hospital",
        cascade="all, delete-orphan",
        lazy="select",
    )
    buildings = db.relationship(
        "Building",
        back_populates="hospital",
        cascade="all, delete-orphan",
        lazy="select",
    )
    floors = db.relationship(
        "Floor",
        back_populates="hospital",
        cascade="all, delete-orphan",
        lazy="select",
    )
    locations = db.relationship(
        "Location",
        back_populates="hospital",
        cascade="all, delete-orphan",
        lazy="select",
    )
    users = db.relationship("User", back_populates="hospital", lazy="select")
    equipment_items = db.relationship("Equipment", back_populates="hospital", lazy="select")
    inventory_items = db.relationship("InventoryItem", back_populates="hospital", lazy="select")
    public_profile = db.relationship(
        "PublicHospitalProfile",
        back_populates="hospital",
        uselist=False,
        cascade="all, delete-orphan",
        lazy="select",
    )

    def __repr__(self):
        return f"<Hospital {self.code}: {self.name}>"


class Department(TimestampMixin, db.Model):
    """Clinical or operational department within a hospital."""

    __tablename__ = "departments"
    __table_args__ = (
        db.UniqueConstraint("hospital_id", "name", name="uq_departments_hospital_name"),
        db.UniqueConstraint("hospital_id", "code", name="uq_departments_hospital_code"),
    )

    id = db.Column(db.Integer, primary_key=True)
    hospital_id = db.Column(
        db.Integer,
        db.ForeignKey("hospitals.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    name = db.Column(db.String(120), nullable=False, index=True)
    code = db.Column(db.String(50), nullable=True, index=True)
    description = db.Column(db.Text, nullable=True)
    is_active = db.Column(db.Boolean, nullable=False, default=True, server_default=sa.true(), index=True)

    hospital = db.relationship("Hospital", back_populates="departments")
    locations = db.relationship("Location", back_populates="department", lazy="select")
    users = db.relationship("User", back_populates="department", lazy="select")
    equipment_items = db.relationship("Equipment", back_populates="department", lazy="select")
    assignments = db.relationship(
        "EquipmentAssignment",
        back_populates="department",
        foreign_keys="EquipmentAssignment.department_id",
        lazy="select",
    )
    inventory_items = db.relationship("InventoryItem", back_populates="department", lazy="select")
    permissions = db.relationship(
        "DepartmentPermission",
        back_populates="department",
        cascade="all, delete-orphan",
        lazy="select",
    )

    def __repr__(self):
        return f"<Department {self.name}>"


class Building(TimestampMixin, db.Model):
    """Hospital building or wing."""

    __tablename__ = "buildings"
    __table_args__ = (
        db.UniqueConstraint("hospital_id", "code", name="uq_buildings_hospital_code"),
        db.UniqueConstraint("hospital_id", "name", name="uq_buildings_hospital_name"),
    )

    id = db.Column(db.Integer, primary_key=True)
    hospital_id = db.Column(
        db.Integer,
        db.ForeignKey("hospitals.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    code = db.Column(db.String(30), nullable=False, index=True)
    name = db.Column(db.String(120), nullable=False)
    description = db.Column(db.Text, nullable=True)
    is_active = db.Column(db.Boolean, nullable=False, default=True, server_default=sa.true(), index=True)

    hospital = db.relationship("Hospital", back_populates="buildings")
    floors = db.relationship(
        "Floor",
        back_populates="building",
        cascade="all, delete-orphan",
        lazy="select",
    )
    locations = db.relationship("Location", back_populates="building_rel", lazy="select")

    def __repr__(self):
        return f"<Building {self.code}: {self.name}>"


class Floor(TimestampMixin, db.Model):
    """Floor within a hospital building."""

    __tablename__ = "floors"
    __table_args__ = (
        db.UniqueConstraint("building_id", "floor_number", name="uq_floors_building_number"),
    )

    id = db.Column(db.Integer, primary_key=True)
    hospital_id = db.Column(
        db.Integer,
        db.ForeignKey("hospitals.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    building_id = db.Column(
        db.Integer,
        db.ForeignKey("buildings.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    floor_number = db.Column(db.String(30), nullable=False)
    name = db.Column(db.String(120), nullable=False)
    is_active = db.Column(db.Boolean, nullable=False, default=True, server_default=sa.true(), index=True)

    hospital = db.relationship("Hospital", back_populates="floors")
    building = db.relationship("Building", back_populates="floors")
    locations = db.relationship("Location", back_populates="floor_rel", lazy="select")

    def __repr__(self):
        return f"<Floor {self.floor_number}: {self.name}>"


class Location(TimestampMixin, db.Model):
    """Physical location (building, floor, room) within a hospital."""

    __tablename__ = "locations"
    __table_args__ = (
        db.UniqueConstraint("hospital_id", "name", name="uq_locations_hospital_name"),
        db.UniqueConstraint("hospital_id", "code", name="uq_locations_hospital_code"),
    )

    id = db.Column(db.Integer, primary_key=True)
    hospital_id = db.Column(
        db.Integer,
        db.ForeignKey("hospitals.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    department_id = db.Column(
        db.Integer,
        db.ForeignKey("departments.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    building_id = db.Column(
        db.Integer,
        db.ForeignKey("buildings.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    floor_id = db.Column(
        db.Integer,
        db.ForeignKey("floors.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    code = db.Column(db.String(50), nullable=True, index=True)
    name = db.Column(db.String(150), nullable=False)
    location_type = db.Column(db.String(50), nullable=False, default="Room", server_default="Room")
    building = db.Column(db.String(100), nullable=True)
    floor = db.Column(db.String(50), nullable=True)
    room_number = db.Column(db.String(50), nullable=True)
    is_active = db.Column(db.Boolean, nullable=False, default=True, server_default=sa.true(), index=True)

    hospital = db.relationship("Hospital", back_populates="locations")
    department = db.relationship("Department", back_populates="locations")
    building_rel = db.relationship("Building", back_populates="locations")
    floor_rel = db.relationship("Floor", back_populates="locations")
    equipment_items = db.relationship("Equipment", back_populates="location", lazy="select")
    assignments = db.relationship(
        "EquipmentAssignment",
        back_populates="location",
        foreign_keys="EquipmentAssignment.location_id",
        lazy="select",
    )

    @property
    def display_building(self):
        return self.building_rel.name if self.building_rel else (self.building or "")

    @property
    def display_floor(self):
        return self.floor_rel.name if self.floor_rel else (self.floor or "")

    def __repr__(self):
        return f"<Location {self.name}>"


class DepartmentPermission(TimestampMixin, db.Model):
    """Explicit per-user department access permissions."""

    __tablename__ = "department_permissions"
    __table_args__ = (
        db.UniqueConstraint("user_id", "department_id", name="uq_department_permissions_user_dept"),
    )

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(
        db.Integer,
        db.ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    department_id = db.Column(
        db.Integer,
        db.ForeignKey("departments.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    can_view = db.Column(db.Boolean, nullable=False, default=True, server_default=sa.true())
    can_edit_equipment = db.Column(db.Boolean, nullable=False, default=False, server_default=sa.false())
    can_manage_maintenance = db.Column(db.Boolean, nullable=False, default=False, server_default=sa.false())
    granted_by_user_id = db.Column(
        db.Integer,
        db.ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )

    user = db.relationship("User", back_populates="department_permissions", foreign_keys=[user_id])
    department = db.relationship("Department", back_populates="permissions")
    granted_by_user = db.relationship("User", foreign_keys=[granted_by_user_id])

    def __repr__(self):
        return f"<DepartmentPermission user={self.user_id} dept={self.department_id}>"


class User(UserMixin, TimestampMixin, db.Model):
    """Application user account."""

    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False, index=True)
    email = db.Column(db.String(255), unique=True, nullable=True, index=True)
    password_hash = db.Column(db.String(255), nullable=False)
    full_name = db.Column(db.String(150), nullable=True)
    role_id = db.Column(
        db.Integer,
        db.ForeignKey("roles.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    hospital_id = db.Column(
        db.Integer,
        db.ForeignKey("hospitals.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    department_id = db.Column(
        db.Integer,
        db.ForeignKey("departments.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    is_active = db.Column(db.Boolean, nullable=False, default=True, server_default=sa.true(), index=True)
    must_change_password = db.Column(
        db.Boolean,
        nullable=False,
        default=False,
        server_default=sa.false(),
    )
    password_changed_at = db.Column(db.DateTime(timezone=True), nullable=True)
    last_login_at = db.Column(db.DateTime(timezone=True), nullable=True)
    failed_login_attempts = db.Column(db.Integer, nullable=False, default=0, server_default="0")
    locked_until = db.Column(db.DateTime(timezone=True), nullable=True)
    mfa_enabled = db.Column(db.Boolean, nullable=False, default=False, server_default=sa.false())
    mfa_secret_encrypted = db.Column(db.Text, nullable=True)
    mfa_enrolled_at = db.Column(db.DateTime(timezone=True), nullable=True)
    mfa_last_verified_step = db.Column(db.BigInteger, nullable=True)
    mfa_failed_attempts = db.Column(db.Integer, nullable=False, default=0, server_default="0")
    mfa_locked_until = db.Column(db.DateTime(timezone=True), nullable=True)

    role = db.relationship("Role", back_populates="users")
    hospital = db.relationship("Hospital", back_populates="users")
    department = db.relationship("Department", back_populates="users")
    assignments = db.relationship(
        "EquipmentAssignment",
        back_populates="assigned_to_user",
        foreign_keys="EquipmentAssignment.assigned_to_user_id",
        lazy="select",
    )
    maintenance_records = db.relationship(
        "MaintenanceRecord",
        back_populates="performed_by_user",
        foreign_keys="MaintenanceRecord.performed_by_user_id",
        lazy="select",
    )
    requested_work_orders = db.relationship(
        "MaintenanceWorkOrder",
        back_populates="requested_by_user",
        foreign_keys="MaintenanceWorkOrder.requested_by_user_id",
        lazy="select",
    )
    assigned_work_orders = db.relationship(
        "MaintenanceWorkOrder",
        back_populates="assigned_to_user",
        foreign_keys="MaintenanceWorkOrder.assigned_to_user_id",
        lazy="select",
    )
    calibration_records = db.relationship(
        "CalibrationRecord",
        back_populates="performed_by_user",
        foreign_keys="CalibrationRecord.performed_by_user_id",
        lazy="select",
    )
    notifications = db.relationship(
        "Notification",
        back_populates="user",
        cascade="all, delete-orphan",
        lazy="select",
    )
    audit_logs = db.relationship("AuditLog", back_populates="user", lazy="select")
    password_reset_tokens = db.relationship(
        "PasswordResetToken",
        back_populates="user",
        cascade="all, delete-orphan",
        lazy="select",
    )
    mfa_recovery_codes = db.relationship(
        "UserRecoveryCode",
        back_populates="user",
        cascade="all, delete-orphan",
        lazy="select",
    )
    department_permissions = db.relationship(
        "DepartmentPermission",
        back_populates="user",
        foreign_keys="DepartmentPermission.user_id",
        cascade="all, delete-orphan",
        lazy="select",
    )

    def set_password(self, raw_password):
        self.password_hash = hash_password(raw_password)
        self.password_changed_at = utcnow()

    def verify_password(self, raw_password):
        ok, upgraded_hash = verify_password_with_upgrade(self.password_hash, raw_password)
        if ok and upgraded_hash:
            self.password_hash = upgraded_hash
        return ok

    def __repr__(self):
        return f"<User {self.username}>"


class PasswordResetToken(TimestampMixin, db.Model):
    """Single-use, expiring password reset token (stored hashed)."""

    __tablename__ = "password_reset_tokens"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(
        db.Integer,
        db.ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    token_hash = db.Column(db.String(64), unique=True, nullable=False, index=True)
    expires_at = db.Column(db.DateTime(timezone=True), nullable=False, index=True)
    used_at = db.Column(db.DateTime(timezone=True), nullable=True)

    user = db.relationship("User", back_populates="password_reset_tokens")

    def is_valid(self, now=None):
        reference = now or utcnow()
        exp = self.expires_at
        if exp.tzinfo is None:
            exp = exp.replace(tzinfo=timezone.utc)
        return self.used_at is None and exp > reference

    def __repr__(self):
        return f"<PasswordResetToken user={self.user_id}>"


class UserRecoveryCode(db.Model):
    """Single-use hashed MFA recovery code for staff accounts."""

    __tablename__ = "user_recovery_codes"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(
        db.Integer,
        db.ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    code_hash = db.Column(db.String(255), nullable=False)
    used_at = db.Column(db.DateTime(timezone=True), nullable=True)
    created_at = db.Column(
        db.DateTime(timezone=True),
        nullable=False,
        default=utcnow,
        server_default=sa.func.now(),
    )

    user = db.relationship("User", back_populates="mfa_recovery_codes")

    def __repr__(self):
        return f"<UserRecoveryCode user={self.user_id} used={self.used_at is not None}>"


class Vendor(TimestampMixin, db.Model):
    """Equipment manufacturer, supplier, or service vendor."""

    __tablename__ = "vendors"

    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(200), unique=True, nullable=False, index=True)
    contact_person = db.Column(db.String(150), nullable=True)
    email = db.Column(db.String(255), nullable=True)
    phone = db.Column(db.String(50), nullable=True)
    address = db.Column(db.String(255), nullable=True)
    tax_id = db.Column(db.String(100), nullable=True, index=True)
    products_supplied = db.Column(db.Text, nullable=True)
    contract_info = db.Column(db.Text, nullable=True)
    contract_start_date = db.Column(db.Date, nullable=True)
    contract_expiry_date = db.Column(db.Date, nullable=True)
    is_active = db.Column(db.Boolean, nullable=False, default=True, server_default=sa.true(), index=True)

    equipment_items = db.relationship("Equipment", back_populates="vendor", lazy="select")
    maintenance_records = db.relationship("MaintenanceRecord", back_populates="vendor", lazy="select")
    work_orders = db.relationship("MaintenanceWorkOrder", back_populates="vendor", lazy="select")
    calibration_records = db.relationship("CalibrationRecord", back_populates="vendor", lazy="select")
    inventory_items = db.relationship("InventoryItem", back_populates="vendor", lazy="select")

    def __repr__(self):
        return f"<Vendor {self.name}>"


class EquipmentCategory(TimestampMixin, db.Model):
    """Category classification for medical equipment."""

    __tablename__ = "equipment_categories"

    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(120), unique=True, nullable=False, index=True)
    description = db.Column(db.Text, nullable=True)
    default_maintenance_interval_days = db.Column(db.Integer, nullable=True)

    equipment_items = db.relationship("Equipment", back_populates="category", lazy="select")

    def __repr__(self):
        return f"<EquipmentCategory {self.name}>"


class Equipment(TimestampMixin, db.Model):
    """Medical equipment asset tracked in MedTrack."""

    __tablename__ = "equipment"
    __table_args__ = (
        db.Index("ix_equipment_dept_status", "department_id", "status"),
        db.Index("ix_equipment_hosp_status", "hospital_id", "status"),
        db.Index("ix_equipment_cat_status", "category_id", "status"),
    )

    id = db.Column(db.Integer, primary_key=True)
    equipment_code = db.Column(db.String(50), unique=True, nullable=False, index=True)
    name = db.Column(db.String(200), nullable=False, index=True)
    hospital_id = db.Column(
        db.Integer,
        db.ForeignKey("hospitals.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    department_id = db.Column(
        db.Integer,
        db.ForeignKey("departments.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    location_id = db.Column(
        db.Integer,
        db.ForeignKey("locations.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    category_id = db.Column(
        db.Integer,
        db.ForeignKey("equipment_categories.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    vendor_id = db.Column(
        db.Integer,
        db.ForeignKey("vendors.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    manufacturer = db.Column(db.String(150), nullable=True, index=True)
    model_number = db.Column(db.String(120), nullable=True)
    serial_number = db.Column(db.String(100), unique=True, nullable=True, index=True)
    purchase_date = db.Column(db.Date, nullable=True)
    purchase_cost = db.Column(db.Numeric(12, 2), nullable=True)
    warranty_start_date = db.Column(db.Date, nullable=True)
    warranty_expiry_date = db.Column(db.Date, nullable=True, index=True)
    installation_date = db.Column(db.Date, nullable=True)
    condition = db.Column(db.String(50), nullable=False, default="Good", server_default="Good", index=True)
    status = db.Column(db.String(50), nullable=False, index=True)
    maintenance_frequency = db.Column(db.String(50), nullable=True)
    maintenance_frequency_days = db.Column(db.Integer, nullable=True)
    last_maintenance_date = db.Column(db.Date, nullable=True)
    maintenance_date = db.Column(db.Date, nullable=True, index=True)
    maintenance_notes = db.Column(db.Text, nullable=True)
    calibration_frequency = db.Column(db.String(50), nullable=True)
    calibration_frequency_days = db.Column(db.Integer, nullable=True)
    next_calibration_date = db.Column(db.Date, nullable=True, index=True)
    is_safety_critical = db.Column(
        db.Boolean,
        nullable=False,
        default=False,
        server_default=sa.false(),
        index=True,
    )
    safety_inspection_status = db.Column(db.String(30), nullable=True, index=True)
    last_inspection_by_user_id = db.Column(
        db.Integer,
        db.ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )
    last_inspection_at = db.Column(db.DateTime(timezone=True), nullable=True)
    last_inspection_notes = db.Column(db.Text, nullable=True)
    description = db.Column(db.Text, nullable=True)
    image_path = db.Column(db.String(255), nullable=True)
    qr_token = db.Column(
        db.String(64),
        unique=True,
        nullable=True,
        index=True,
        default=generate_qr_token_default,
    )
    retired_at = db.Column(db.DateTime(timezone=True), nullable=True)
    retirement_reason = db.Column(db.Text, nullable=True)
    is_public_listed = db.Column(
        db.Boolean,
        nullable=False,
        default=False,
        server_default=sa.false(),
        index=True,
    )
    public_summary = db.Column(db.Text, nullable=True)

    hospital = db.relationship("Hospital", back_populates="equipment_items")
    department = db.relationship("Department", back_populates="equipment_items")
    location = db.relationship("Location", back_populates="equipment_items")
    category = db.relationship("EquipmentCategory", back_populates="equipment_items")
    vendor = db.relationship("Vendor", back_populates="equipment_items")
    last_inspection_by_user = db.relationship("User", foreign_keys=[last_inspection_by_user_id])
    assignments = db.relationship(
        "EquipmentAssignment",
        back_populates="equipment",
        cascade="all, delete-orphan",
        order_by="desc(EquipmentAssignment.assigned_at), desc(EquipmentAssignment.id)",
        lazy="select",
    )
    history_entries = db.relationship(
        "EquipmentHistory",
        back_populates="equipment",
        cascade="all, delete-orphan",
        order_by="desc(EquipmentHistory.created_at), desc(EquipmentHistory.id)",
        lazy="select",
    )
    maintenance_records = db.relationship(
        "MaintenanceRecord",
        back_populates="equipment",
        cascade="all, delete-orphan",
        order_by="desc(MaintenanceRecord.maintenance_date), desc(MaintenanceRecord.id)",
        lazy="select",
    )
    work_orders = db.relationship(
        "MaintenanceWorkOrder",
        back_populates="equipment",
        cascade="all, delete-orphan",
        lazy="select",
    )
    calibration_records = db.relationship(
        "CalibrationRecord",
        back_populates="equipment",
        cascade="all, delete-orphan",
        lazy="select",
    )
    maintenance_documents = db.relationship(
        "MaintenanceDocument",
        back_populates="equipment",
        cascade="all, delete-orphan",
        order_by="desc(MaintenanceDocument.created_at), desc(MaintenanceDocument.id)",
        lazy="select",
    )
    notifications = db.relationship(
        "Notification",
        back_populates="equipment",
        cascade="all, delete-orphan",
        lazy="select",
    )

    @property
    def department_name(self):
        return self.department.name if self.department else ""

    @property
    def category_name(self):
        return self.category.name if self.category else ""

    @property
    def supplier_name(self):
        return self.vendor.name if self.vendor else ""

    @property
    def maintenance_date_str(self):
        return self.maintenance_date.isoformat() if self.maintenance_date else ""

    @property
    def last_maintenance_date_str(self):
        return self.last_maintenance_date.isoformat() if self.last_maintenance_date else ""

    def __repr__(self):
        return f"<Equipment {self.equipment_code}: {self.name}>"


class EquipmentAssignment(TimestampMixin, db.Model):
    """Allocation and transfer history of equipment across departments, locations, and custodians."""

    __tablename__ = "equipment_assignments"

    id = db.Column(db.Integer, primary_key=True)
    equipment_id = db.Column(
        db.Integer,
        db.ForeignKey("equipment.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    assignment_type = db.Column(
        db.String(30),
        nullable=False,
        default="Allocation",
        server_default="Allocation",
        index=True,
    )
    from_department_id = db.Column(
        db.Integer,
        db.ForeignKey("departments.id", ondelete="SET NULL"),
        nullable=True,
    )
    from_location_id = db.Column(
        db.Integer,
        db.ForeignKey("locations.id", ondelete="SET NULL"),
        nullable=True,
    )
    department_id = db.Column(
        db.Integer,
        db.ForeignKey("departments.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    location_id = db.Column(
        db.Integer,
        db.ForeignKey("locations.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    assigned_to_user_id = db.Column(
        db.Integer,
        db.ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    performed_by_user_id = db.Column(
        db.Integer,
        db.ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )
    assigned_at = db.Column(
        db.DateTime(timezone=True),
        nullable=False,
        default=utcnow,
        server_default=sa.func.now(),
    )
    returned_at = db.Column(db.DateTime(timezone=True), nullable=True)
    notes = db.Column(db.Text, nullable=True)

    equipment = db.relationship("Equipment", back_populates="assignments")
    from_department = db.relationship("Department", foreign_keys=[from_department_id])
    from_location = db.relationship("Location", foreign_keys=[from_location_id])
    department = db.relationship(
        "Department",
        back_populates="assignments",
        foreign_keys=[department_id],
    )
    location = db.relationship(
        "Location",
        back_populates="assignments",
        foreign_keys=[location_id],
    )
    assigned_to_user = db.relationship(
        "User",
        back_populates="assignments",
        foreign_keys=[assigned_to_user_id],
    )
    performed_by_user = db.relationship("User", foreign_keys=[performed_by_user_id])

    def __repr__(self):
        return f"<EquipmentAssignment {self.assignment_type} eq={self.equipment_id} dept={self.department_id}>"


class EquipmentHistory(TimestampMixin, db.Model):
    """Complete lifecycle timeline for an equipment asset."""

    __tablename__ = "equipment_history"

    id = db.Column(db.Integer, primary_key=True)
    equipment_id = db.Column(
        db.Integer,
        db.ForeignKey("equipment.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    actor_user_id = db.Column(
        db.Integer,
        db.ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    event_type = db.Column(db.String(60), nullable=False, index=True)
    summary = db.Column(db.String(255), nullable=False)
    details = db.Column(db.Text, nullable=True)

    equipment = db.relationship("Equipment", back_populates="history_entries")
    actor_user = db.relationship("User", foreign_keys=[actor_user_id])

    def __repr__(self):
        return f"<EquipmentHistory eq={self.equipment_id} {self.event_type}>"


class MaintenanceRecord(TimestampMixin, db.Model):
    """Completed maintenance history record for an equipment asset."""

    __tablename__ = "maintenance_records"
    __table_args__ = (
        db.UniqueConstraint(
            "equipment_id",
            "maintenance_date",
            "maintenance_notes",
            name="uq_maintenance_record_entry",
        ),
        db.Index(
            "ix_maintenance_records_eq_date",
            "equipment_id",
            "maintenance_date",
        ),
    )

    id = db.Column(db.Integer, primary_key=True)
    equipment_id = db.Column(
        db.Integer,
        db.ForeignKey("equipment.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    work_order_id = db.Column(
        db.Integer,
        db.ForeignKey("maintenance_work_orders.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    performed_by_user_id = db.Column(
        db.Integer,
        db.ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    vendor_id = db.Column(
        db.Integer,
        db.ForeignKey("vendors.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    maintenance_type = db.Column(
        db.String(30),
        nullable=False,
        default="Preventive",
        server_default="Preventive",
        index=True,
    )
    start_date = db.Column(db.Date, nullable=True)
    completion_date = db.Column(db.Date, nullable=True)
    maintenance_date = db.Column(db.Date, nullable=False, index=True)
    next_due_date = db.Column(db.Date, nullable=True)
    maintenance_notes = db.Column(db.Text, nullable=False)
    spare_parts_used = db.Column(db.Text, nullable=True)
    cost = db.Column(db.Numeric(10, 2), nullable=True)

    equipment = db.relationship("Equipment", back_populates="maintenance_records")
    work_order = db.relationship("MaintenanceWorkOrder", back_populates="maintenance_records")
    performed_by_user = db.relationship(
        "User",
        back_populates="maintenance_records",
        foreign_keys=[performed_by_user_id],
    )
    vendor = db.relationship("Vendor", back_populates="maintenance_records")
    documents = db.relationship(
        "MaintenanceDocument",
        back_populates="maintenance_record",
        lazy="select",
    )

    @property
    def maintenance_date_str(self):
        return self.maintenance_date.isoformat() if self.maintenance_date else ""

    def __repr__(self):
        return f"<MaintenanceRecord eq={self.equipment_id} date={self.maintenance_date}>"


class MaintenanceWorkOrder(TimestampMixin, db.Model):
    """Scheduled preventive or reactive corrective maintenance work order."""

    __tablename__ = "maintenance_work_orders"

    id = db.Column(db.Integer, primary_key=True)
    work_order_number = db.Column(db.String(50), unique=True, nullable=False, index=True)
    equipment_id = db.Column(
        db.Integer,
        db.ForeignKey("equipment.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    requested_by_user_id = db.Column(
        db.Integer,
        db.ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    assigned_to_user_id = db.Column(
        db.Integer,
        db.ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    closed_by_user_id = db.Column(
        db.Integer,
        db.ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    inspected_by_user_id = db.Column(
        db.Integer,
        db.ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )
    vendor_id = db.Column(
        db.Integer,
        db.ForeignKey("vendors.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    maintenance_type = db.Column(
        db.String(30),
        nullable=False,
        default="Corrective",
        server_default="Corrective",
        index=True,
    )
    title = db.Column(db.String(200), nullable=False)
    description = db.Column(db.Text, nullable=True)
    service_description = db.Column(db.Text, nullable=True)
    spare_parts_used = db.Column(db.Text, nullable=True)
    service_cost = db.Column(db.Numeric(12, 2), nullable=True)
    priority = db.Column(db.String(30), nullable=False, default="Medium", index=True)
    status = db.Column(db.String(30), nullable=False, default="Open", index=True)
    interval_days = db.Column(db.Integer, nullable=True)
    due_date = db.Column(db.Date, nullable=True, index=True)
    start_date = db.Column(db.Date, nullable=True)
    completion_date = db.Column(db.Date, nullable=True)
    completed_at = db.Column(db.DateTime(timezone=True), nullable=True)
    inspection_required = db.Column(
        db.Boolean,
        nullable=False,
        default=False,
        server_default=sa.false(),
    )
    inspection_status = db.Column(db.String(30), nullable=True)
    inspected_at = db.Column(db.DateTime(timezone=True), nullable=True)
    inspection_notes = db.Column(db.Text, nullable=True)

    equipment = db.relationship("Equipment", back_populates="work_orders")
    requested_by_user = db.relationship(
        "User",
        back_populates="requested_work_orders",
        foreign_keys=[requested_by_user_id],
    )
    assigned_to_user = db.relationship(
        "User",
        back_populates="assigned_work_orders",
        foreign_keys=[assigned_to_user_id],
    )
    closed_by_user = db.relationship("User", foreign_keys=[closed_by_user_id])
    inspected_by_user = db.relationship("User", foreign_keys=[inspected_by_user_id])
    vendor = db.relationship("Vendor", back_populates="work_orders")
    maintenance_records = db.relationship(
        "MaintenanceRecord",
        back_populates="work_order",
        lazy="select",
    )
    documents = db.relationship(
        "MaintenanceDocument",
        back_populates="work_order",
        cascade="all, delete-orphan",
        order_by="desc(MaintenanceDocument.created_at), desc(MaintenanceDocument.id)",
        lazy="select",
    )

    def __repr__(self):
        return f"<MaintenanceWorkOrder {self.work_order_number}>"


class MaintenanceDocument(TimestampMixin, db.Model):
    """Service attachments and documents linked to maintenance work orders or assets."""

    __tablename__ = "maintenance_documents"

    id = db.Column(db.Integer, primary_key=True)
    equipment_id = db.Column(
        db.Integer,
        db.ForeignKey("equipment.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    work_order_id = db.Column(
        db.Integer,
        db.ForeignKey("maintenance_work_orders.id", ondelete="CASCADE"),
        nullable=True,
        index=True,
    )
    maintenance_record_id = db.Column(
        db.Integer,
        db.ForeignKey("maintenance_records.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    uploaded_by_user_id = db.Column(
        db.Integer,
        db.ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )
    file_name = db.Column(db.String(255), nullable=False)
    stored_path = db.Column(db.String(255), nullable=False)
    content_type = db.Column(db.String(120), nullable=True)
    file_size = db.Column(db.Integer, nullable=True)
    notes = db.Column(db.Text, nullable=True)

    equipment = db.relationship("Equipment", back_populates="maintenance_documents")
    work_order = db.relationship("MaintenanceWorkOrder", back_populates="documents")
    maintenance_record = db.relationship("MaintenanceRecord", back_populates="documents")
    uploaded_by_user = db.relationship("User", foreign_keys=[uploaded_by_user_id])

    def __repr__(self):
        return f"<MaintenanceDocument {self.file_name}>"


class CalibrationRecord(TimestampMixin, db.Model):
    """Calibration compliance record for sensitive medical devices."""

    __tablename__ = "calibration_records"

    id = db.Column(db.Integer, primary_key=True)
    equipment_id = db.Column(
        db.Integer,
        db.ForeignKey("equipment.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    performed_by_user_id = db.Column(
        db.Integer,
        db.ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    vendor_id = db.Column(
        db.Integer,
        db.ForeignKey("vendors.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    status = db.Column(
        db.String(30),
        nullable=False,
        default="Completed",
        server_default="Completed",
        index=True,
    )
    scheduled_date = db.Column(db.Date, nullable=True, index=True)
    calibration_date = db.Column(db.Date, nullable=False, index=True)
    next_due_date = db.Column(db.Date, nullable=True, index=True)
    interval_days = db.Column(db.Integer, nullable=True)
    certificate_number = db.Column(db.String(100), unique=True, nullable=True)
    certificate_file_path = db.Column(db.String(255), nullable=True)
    technician_name = db.Column(db.String(150), nullable=True)
    result = db.Column(db.String(30), nullable=False, default="Pass")
    notes = db.Column(db.Text, nullable=True)

    equipment = db.relationship("Equipment", back_populates="calibration_records")
    performed_by_user = db.relationship(
        "User",
        back_populates="calibration_records",
        foreign_keys=[performed_by_user_id],
    )
    vendor = db.relationship("Vendor", back_populates="calibration_records")

    def __repr__(self):
        return f"<CalibrationRecord eq={self.equipment_id} date={self.calibration_date}>"


class InventoryItem(TimestampMixin, db.Model):
    """Consumables and spare parts inventory."""

    __tablename__ = "inventory_items"

    id = db.Column(db.Integer, primary_key=True)
    sku = db.Column(db.String(80), unique=True, nullable=False, index=True)
    name = db.Column(db.String(200), nullable=False, index=True)
    hospital_id = db.Column(
        db.Integer,
        db.ForeignKey("hospitals.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    department_id = db.Column(
        db.Integer,
        db.ForeignKey("departments.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    vendor_id = db.Column(
        db.Integer,
        db.ForeignKey("vendors.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    quantity = db.Column(db.Integer, nullable=False, default=0)
    minimum_stock = db.Column(db.Integer, nullable=False, default=0, server_default="0")
    reorder_level = db.Column(db.Integer, nullable=False, default=5, server_default="5")
    unit = db.Column(db.String(30), nullable=False, default="unit")
    category = db.Column(db.String(100), nullable=True, index=True)
    purchase_price = db.Column(db.Numeric(12, 2), nullable=True)
    expiry_date = db.Column(db.Date, nullable=True, index=True)
    notes = db.Column(db.Text, nullable=True)
    is_active = db.Column(db.Boolean, nullable=False, default=True, server_default=sa.true(), index=True)

    hospital = db.relationship("Hospital", back_populates="inventory_items")
    department = db.relationship("Department", back_populates="inventory_items")
    vendor = db.relationship("Vendor", back_populates="inventory_items")
    transactions = db.relationship(
        "InventoryTransaction",
        back_populates="inventory_item",
        cascade="all, delete-orphan",
        order_by="desc(InventoryTransaction.created_at), desc(InventoryTransaction.id)",
        lazy="select",
    )

    @property
    def is_low_stock(self):
        return self.quantity <= max(self.reorder_level or 0, self.minimum_stock or 0)

    def __repr__(self):
        return f"<InventoryItem {self.sku}: {self.name}>"


class InventoryTransaction(TimestampMixin, db.Model):
    """Immutable audit ledger for stock additions, purchases, consumption, adjustments, and movements."""

    __tablename__ = "inventory_transactions"

    id = db.Column(db.Integer, primary_key=True)
    inventory_item_id = db.Column(
        db.Integer,
        db.ForeignKey("inventory_items.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    hospital_id = db.Column(
        db.Integer,
        db.ForeignKey("hospitals.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    performed_by_user_id = db.Column(
        db.Integer,
        db.ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    vendor_id = db.Column(
        db.Integer,
        db.ForeignKey("vendors.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    from_department_id = db.Column(
        db.Integer,
        db.ForeignKey("departments.id", ondelete="SET NULL"),
        nullable=True,
    )
    to_department_id = db.Column(
        db.Integer,
        db.ForeignKey("departments.id", ondelete="SET NULL"),
        nullable=True,
    )
    work_order_id = db.Column(
        db.Integer,
        db.ForeignKey("maintenance_work_orders.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    transaction_type = db.Column(db.String(40), nullable=False, index=True)
    quantity_change = db.Column(db.Integer, nullable=False)
    quantity_before = db.Column(db.Integer, nullable=False)
    quantity_after = db.Column(db.Integer, nullable=False)
    unit_price = db.Column(db.Numeric(12, 2), nullable=True)
    reference_number = db.Column(db.String(100), nullable=True, index=True)
    notes = db.Column(db.Text, nullable=True)

    inventory_item = db.relationship("InventoryItem", back_populates="transactions")
    hospital = db.relationship("Hospital")
    performed_by_user = db.relationship("User", foreign_keys=[performed_by_user_id])
    vendor = db.relationship("Vendor")
    from_department = db.relationship("Department", foreign_keys=[from_department_id])
    to_department = db.relationship("Department", foreign_keys=[to_department_id])
    work_order = db.relationship("MaintenanceWorkOrder")

    def __repr__(self):
        return f"<InventoryTransaction {self.transaction_type} item={self.inventory_item_id} delta={self.quantity_change}>"


class Notification(TimestampMixin, db.Model):
    """System or maintenance alert notification."""

    __tablename__ = "notifications"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(
        db.Integer,
        db.ForeignKey("users.id", ondelete="CASCADE"),
        nullable=True,
        index=True,
    )
    equipment_id = db.Column(
        db.Integer,
        db.ForeignKey("equipment.id", ondelete="CASCADE"),
        nullable=True,
        index=True,
    )
    notification_type = db.Column(db.String(50), nullable=False, index=True)
    title = db.Column(db.String(200), nullable=False)
    message = db.Column(db.Text, nullable=False)
    is_read = db.Column(db.Boolean, nullable=False, default=False, server_default=sa.false(), index=True)
    read_at = db.Column(db.DateTime(timezone=True), nullable=True)

    user = db.relationship("User", back_populates="notifications")
    equipment = db.relationship("Equipment", back_populates="notifications")

    def __repr__(self):
        return f"<Notification {self.notification_type}: {self.title}>"


class AuditLog(TimestampMixin, db.Model):
    """Immutable audit trail for equipment, maintenance, and auth events."""

    __tablename__ = "audit_logs"
    __table_args__ = (
        db.Index("ix_audit_logs_entity", "entity_type", "entity_id"),
    )

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(
        db.Integer,
        db.ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    action = db.Column(db.String(80), nullable=False, index=True)
    entity_type = db.Column(db.String(80), nullable=False, index=True)
    entity_id = db.Column(db.String(80), nullable=False, index=True)
    details = db.Column(db.Text, nullable=True)
    ip_address = db.Column(db.String(45), nullable=True)

    user = db.relationship("User", back_populates="audit_logs")

    def __repr__(self):
        return f"<AuditLog {self.action} {self.entity_type}:{self.entity_id}>"


class ContactMessage(TimestampMixin, db.Model):
    """Support inquiry submitted through the Contact & Help forms."""

    __tablename__ = "contact_messages"

    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(150), nullable=False)
    email = db.Column(db.String(255), nullable=False, index=True)
    subject = db.Column(db.String(200), nullable=False)
    message = db.Column(db.Text, nullable=False)
    status = db.Column(db.String(30), nullable=False, default="New", index=True)

    def __repr__(self):
        return f"<ContactMessage {self.id}: {self.subject}>"


class PublicHospitalProfile(TimestampMixin, db.Model):
    """Controlled public-facing profile for hospital discovery and patient transparency."""

    __tablename__ = "public_hospital_profiles"

    id = db.Column(db.Integer, primary_key=True)
    hospital_id = db.Column(
        db.Integer,
        db.ForeignKey("hospitals.id", ondelete="CASCADE"),
        unique=True,
        nullable=False,
        index=True,
    )
    is_published = db.Column(db.Boolean, nullable=False, default=False, server_default=sa.false(), index=True)
    public_name = db.Column(db.String(200), nullable=True)
    tagline = db.Column(db.String(255), nullable=True)
    public_summary = db.Column(db.Text, nullable=True)
    accreditations_text = db.Column(db.String(255), nullable=True)
    accreditation_verified = db.Column(db.Boolean, nullable=False, default=False, server_default=sa.false())
    hero_image_path = db.Column(db.String(255), nullable=True)
    show_transparency_metrics = db.Column(db.Boolean, nullable=False, default=True, server_default=sa.true())
    show_feedback_section = db.Column(db.Boolean, nullable=False, default=True, server_default=sa.true())
    emergency_guidance = db.Column(db.Text, nullable=True)
    public_phone = db.Column(db.String(50), nullable=True)
    public_email = db.Column(db.String(255), nullable=True)
    public_address = db.Column(db.String(255), nullable=True)
    last_verified_at = db.Column(db.DateTime(timezone=True), nullable=True)

    hospital = db.relationship("Hospital", back_populates="public_profile")

    def __repr__(self):
        return f"<PublicHospitalProfile hospital={self.hospital_id} published={self.is_published}>"


class DoctorProfile(TimestampMixin, db.Model):
    """Admin-verified public specialist and consultation directory entry."""

    __tablename__ = "doctor_profiles"

    id = db.Column(db.Integer, primary_key=True)
    hospital_id = db.Column(
        db.Integer,
        db.ForeignKey("hospitals.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    department_id = db.Column(
        db.Integer,
        db.ForeignKey("departments.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    full_name = db.Column(db.String(150), nullable=False, index=True)
    qualifications = db.Column(db.String(255), nullable=True)
    specialization = db.Column(db.String(150), nullable=False, index=True)
    experience_years = db.Column(db.Integer, nullable=True)
    consultation_summary = db.Column(db.Text, nullable=True)
    photo_path = db.Column(db.String(255), nullable=True)
    availability_status = db.Column(
        db.String(40),
        nullable=False,
        default="Schedule Only",
        server_default="Schedule Only",
        index=True,
    )
    is_published = db.Column(db.Boolean, nullable=False, default=False, server_default=sa.false(), index=True)
    is_active = db.Column(db.Boolean, nullable=False, default=True, server_default=sa.true(), index=True)
    verified_at = db.Column(db.DateTime(timezone=True), nullable=True)

    hospital = db.relationship("Hospital")
    department = db.relationship("Department")
    schedules = db.relationship(
        "DoctorSchedule",
        back_populates="doctor",
        cascade="all, delete-orphan",
        order_by="DoctorSchedule.day_of_week, DoctorSchedule.start_time",
        lazy="select",
    )


class DoctorSchedule(TimestampMixin, db.Model):
    """Structured weekly consultation hours for a DoctorProfile."""

    __tablename__ = "doctor_schedules"

    id = db.Column(db.Integer, primary_key=True)
    doctor_id = db.Column(
        db.Integer,
        db.ForeignKey("doctor_profiles.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    day_of_week = db.Column(db.Integer, nullable=False, index=True)
    start_time = db.Column(db.Time, nullable=False)
    end_time = db.Column(db.Time, nullable=False)
    slot_type = db.Column(db.String(40), nullable=False, default="Scheduled OPD", server_default="Scheduled OPD")
    is_active = db.Column(db.Boolean, nullable=False, default=True, server_default=sa.true())

    doctor = db.relationship("DoctorProfile", back_populates="schedules")


class MedicalService(TimestampMixin, db.Model):
    """Hospital-approved diagnostic test or clinical service linked to department & equipment."""

    __tablename__ = "medical_services"
    __table_args__ = (
        db.UniqueConstraint("hospital_id", "service_code", name="uq_medical_services_hospital_code"),
    )

    id = db.Column(db.Integer, primary_key=True)
    hospital_id = db.Column(
        db.Integer,
        db.ForeignKey("hospitals.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    department_id = db.Column(
        db.Integer,
        db.ForeignKey("departments.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    service_code = db.Column(db.String(50), nullable=False, index=True)
    name = db.Column(db.String(200), nullable=False, index=True)
    category = db.Column(db.String(80), nullable=False, index=True)
    description = db.Column(db.Text, nullable=True)
    preparation_notes = db.Column(db.Text, nullable=True)
    appointment_required = db.Column(db.Boolean, nullable=False, default=False, server_default=sa.false())
    operating_hours_summary = db.Column(db.String(200), nullable=True)
    published_price = db.Column(db.Numeric(12, 2), nullable=True)
    price_published = db.Column(db.Boolean, nullable=False, default=False, server_default=sa.false())
    admin_availability_status = db.Column(
        db.String(40),
        nullable=False,
        default="Unavailable",
        server_default="Unavailable",
        index=True,
    )
    personnel_confirmed = db.Column(db.Boolean, nullable=False, default=False, server_default=sa.false())
    is_published = db.Column(db.Boolean, nullable=False, default=False, server_default=sa.false(), index=True)
    is_active = db.Column(db.Boolean, nullable=False, default=True, server_default=sa.true(), index=True)

    hospital = db.relationship("Hospital")
    department = db.relationship("Department")
    equipment_links = db.relationship(
        "MedicalServiceEquipment",
        back_populates="service",
        cascade="all, delete-orphan",
        lazy="select",
    )


class MedicalServiceEquipment(TimestampMixin, db.Model):
    """Required or supporting equipment link for a MedicalService."""

    __tablename__ = "medical_service_equipment"
    __table_args__ = (
        db.UniqueConstraint("medical_service_id", "equipment_id", name="uq_med_service_eq_pair"),
    )

    id = db.Column(db.Integer, primary_key=True)
    medical_service_id = db.Column(
        db.Integer,
        db.ForeignKey("medical_services.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    equipment_id = db.Column(
        db.Integer,
        db.ForeignKey("equipment.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    is_required = db.Column(db.Boolean, nullable=False, default=True, server_default=sa.true())

    service = db.relationship("MedicalService", back_populates="equipment_links")
    equipment = db.relationship("Equipment")


class ConditionKeywordMapping(TimestampMixin, db.Model):
    """Reviewed keyword mappings for patient service discovery (non-diagnostic)."""

    __tablename__ = "condition_keyword_mappings"

    id = db.Column(db.Integer, primary_key=True)
    hospital_id = db.Column(
        db.Integer,
        db.ForeignKey("hospitals.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    department_id = db.Column(
        db.Integer,
        db.ForeignKey("departments.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    medical_service_id = db.Column(
        db.Integer,
        db.ForeignKey("medical_services.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    keyword = db.Column(db.String(120), nullable=False, index=True)
    specialty_name = db.Column(db.String(120), nullable=False)
    guidance_note = db.Column(db.Text, nullable=True)
    is_emergency_warning = db.Column(db.Boolean, nullable=False, default=False, server_default=sa.false())
    is_published = db.Column(db.Boolean, nullable=False, default=False, server_default=sa.false(), index=True)
    reviewed_by_user_id = db.Column(
        db.Integer,
        db.ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )

    hospital = db.relationship("Hospital")
    department = db.relationship("Department")
    medical_service = db.relationship("MedicalService")


class DepartmentTiming(TimestampMixin, db.Model):
    """Configurable operating schedules for OPD, departments, labs, radiology, and emergency."""

    __tablename__ = "department_timings"

    id = db.Column(db.Integer, primary_key=True)
    hospital_id = db.Column(
        db.Integer,
        db.ForeignKey("hospitals.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    department_id = db.Column(
        db.Integer,
        db.ForeignKey("departments.id", ondelete="CASCADE"),
        nullable=True,
        index=True,
    )
    service_unit_type = db.Column(db.String(60), nullable=False, index=True)
    unit_name = db.Column(db.String(150), nullable=False)
    day_of_week = db.Column(db.Integer, nullable=False, index=True)
    opens_at = db.Column(db.Time, nullable=True)
    closes_at = db.Column(db.Time, nullable=True)
    is_closed = db.Column(db.Boolean, nullable=False, default=False, server_default=sa.false())
    is_24_7 = db.Column(db.Boolean, nullable=False, default=False, server_default=sa.false())
    is_published = db.Column(db.Boolean, nullable=False, default=False, server_default=sa.false(), index=True)

    hospital = db.relationship("Hospital")
    department = db.relationship("Department")


class HospitalHoliday(TimestampMixin, db.Model):
    """Hospital holiday and exception calendar affecting department timings."""

    __tablename__ = "hospital_holidays"

    id = db.Column(db.Integer, primary_key=True)
    hospital_id = db.Column(
        db.Integer,
        db.ForeignKey("hospitals.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    holiday_date = db.Column(db.Date, nullable=False, index=True)
    title = db.Column(db.String(150), nullable=False)
    affects_emergency = db.Column(db.Boolean, nullable=False, default=False, server_default=sa.false())
    notes = db.Column(db.Text, nullable=True)
    is_published = db.Column(db.Boolean, nullable=False, default=False, server_default=sa.false())

    hospital = db.relationship("Hospital")


class PatientAccount(TimestampMixin, db.Model):
    """Separate optional patient portal account isolated strictly from staff RBAC users."""

    __tablename__ = "patient_accounts"

    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(255), unique=True, nullable=False, index=True)
    display_name = db.Column(db.String(120), nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    is_active = db.Column(db.Boolean, nullable=False, default=True, server_default=sa.true())
    last_login_at = db.Column(db.DateTime(timezone=True), nullable=True)

    def set_password(self, raw_password):
        self.password_hash = hash_password(raw_password)

    def verify_password(self, raw_password):
        ok, upgraded_hash = verify_password_with_upgrade(self.password_hash, raw_password)
        if ok and upgraded_hash:
            self.password_hash = upgraded_hash
        return ok


class ServiceQueue(TimestampMixin, db.Model):
    """Configurable hospital, department, or service queue for live crowd and token tracking."""

    __tablename__ = "service_queues"
    __table_args__ = (
        db.UniqueConstraint("hospital_id", "queue_code", name="uq_service_queues_hospital_code"),
    )

    id = db.Column(db.Integer, primary_key=True)
    hospital_id = db.Column(
        db.Integer,
        db.ForeignKey("hospitals.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    department_id = db.Column(
        db.Integer,
        db.ForeignKey("departments.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    medical_service_id = db.Column(
        db.Integer,
        db.ForeignKey("medical_services.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    queue_code = db.Column(db.String(30), nullable=False, index=True)
    name = db.Column(db.String(150), nullable=False)
    queue_type = db.Column(db.String(60), nullable=False, default="Department", index=True)
    status = db.Column(db.String(20), nullable=False, default="Open", server_default="Open", index=True)
    active_counters = db.Column(db.Integer, nullable=False, default=1, server_default="1")
    pause_reason = db.Column(db.String(255), nullable=True)
    operating_hours_summary = db.Column(db.String(200), nullable=True)
    is_published = db.Column(db.Boolean, nullable=False, default=False, server_default=sa.false(), index=True)
    is_active = db.Column(db.Boolean, nullable=False, default=True, server_default=sa.true(), index=True)
    is_demo = db.Column(db.Boolean, nullable=False, default=False, server_default=sa.false(), index=True)
    last_status_changed_at = db.Column(db.DateTime(timezone=True), nullable=True)

    hospital = db.relationship("Hospital")
    department = db.relationship("Department")
    medical_service = db.relationship("MedicalService")
    tickets = db.relationship("QueueTicket", back_populates="queue", lazy="select")

    def __repr__(self):
        return f"<ServiceQueue {self.queue_code}: {self.name} ({self.status})>"


class QueueTicket(TimestampMixin, db.Model):
    """Privacy-preserving live queue token record (never exposes patient identity publicly)."""

    __tablename__ = "queue_tickets"
    __table_args__ = (
        db.UniqueConstraint(
            "hospital_id",
            "queue_id",
            "operating_date",
            "token_number",
            name="uq_queue_tickets_hosp_queue_day_token",
        ),
        db.Index("ix_queue_tickets_queue_status_issued", "queue_id", "status", "issued_at"),
        db.Index("ix_queue_tickets_queue_status_completed", "queue_id", "status", "completed_at"),
    )

    id = db.Column(db.Integer, primary_key=True)
    hospital_id = db.Column(
        db.Integer,
        db.ForeignKey("hospitals.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    queue_id = db.Column(
        db.Integer,
        db.ForeignKey("service_queues.id", ondelete="CASCADE"),
        nullable=True,
        index=True,
    )
    department_id = db.Column(
        db.Integer,
        db.ForeignKey("departments.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    medical_service_id = db.Column(
        db.Integer,
        db.ForeignKey("medical_services.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    patient_account_id = db.Column(
        db.Integer,
        db.ForeignKey("patient_accounts.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    operating_date = db.Column(db.Date, nullable=True, index=True)
    token_number = db.Column(db.String(40), nullable=False, index=True)
    access_code_hash = db.Column(db.String(64), nullable=False)
    priority_level = db.Column(
        db.String(20),
        nullable=False,
        default="Standard",
        server_default="Standard",
        index=True,
    )
    status = db.Column(db.String(30), nullable=False, default="Token Issued", index=True)
    is_demo = db.Column(db.Boolean, nullable=False, default=False, server_default=sa.false(), index=True)
    issued_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow, server_default=sa.func.now())
    checked_in_at = db.Column(db.DateTime(timezone=True), nullable=True)
    called_at = db.Column(db.DateTime(timezone=True), nullable=True)
    service_started_at = db.Column(db.DateTime(timezone=True), nullable=True)
    completed_at = db.Column(db.DateTime(timezone=True), nullable=True)
    issued_by_user_id = db.Column(
        db.Integer,
        db.ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )

    hospital = db.relationship("Hospital")
    queue = db.relationship("ServiceQueue", back_populates="tickets")
    department = db.relationship("Department")
    medical_service = db.relationship("MedicalService")
    events = db.relationship(
        "QueueStatusEvent",
        back_populates="ticket",
        cascade="all, delete-orphan",
        order_by="QueueStatusEvent.occurred_at",
        lazy="select",
    )


class QueueStatusEvent(TimestampMixin, db.Model):
    """Timestamped lifecycle transitions for accurate live wait and rush-hour analytics."""

    __tablename__ = "queue_status_events"

    id = db.Column(db.Integer, primary_key=True)
    ticket_id = db.Column(
        db.Integer,
        db.ForeignKey("queue_tickets.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    from_status = db.Column(db.String(30), nullable=True)
    to_status = db.Column(db.String(30), nullable=False, index=True)
    changed_by_user_id = db.Column(
        db.Integer,
        db.ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )
    occurred_at = db.Column(
        db.DateTime(timezone=True),
        nullable=False,
        default=utcnow,
        server_default=sa.func.now(),
        index=True,
    )
    notes = db.Column(db.String(255), nullable=True)

    ticket = db.relationship("QueueTicket", back_populates="events")


class PatientFeedback(TimestampMixin, db.Model):
    """Structured hospital experience ratings with moderation and admin responses."""

    __tablename__ = "patient_feedback"
    __table_args__ = (
        db.UniqueConstraint("queue_ticket_id", name="uq_patient_feedback_queue_ticket"),
        db.Index("ix_patient_feedback_hosp_mod_created", "hospital_id", "moderation_status", "created_at"),
    )

    id = db.Column(db.Integer, primary_key=True)
    hospital_id = db.Column(
        db.Integer,
        db.ForeignKey("hospitals.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    department_id = db.Column(
        db.Integer,
        db.ForeignKey("departments.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    medical_service_id = db.Column(
        db.Integer,
        db.ForeignKey("medical_services.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    patient_account_id = db.Column(
        db.Integer,
        db.ForeignKey("patient_accounts.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    queue_ticket_id = db.Column(
        db.Integer,
        db.ForeignKey("queue_tickets.id", ondelete="SET NULL"),
        nullable=True,
    )
    cleanliness_rating = db.Column(db.Integer, nullable=False)
    staff_rating = db.Column(db.Integer, nullable=False)
    wait_time_rating = db.Column(db.Integer, nullable=False)
    equipment_rating = db.Column(db.Integer, nullable=False)
    overall_rating = db.Column(db.Integer, nullable=False)
    comment = db.Column(db.Text, nullable=True)
    is_verified_visit = db.Column(db.Boolean, nullable=False, default=False, server_default=sa.false())
    is_demo = db.Column(db.Boolean, nullable=False, default=False, server_default=sa.false(), index=True)
    moderation_status = db.Column(
        db.String(30),
        nullable=False,
        default="Published",
        server_default="Published",
        index=True,
    )
    moderation_reason = db.Column(db.String(255), nullable=True)
    moderated_by_user_id = db.Column(
        db.Integer,
        db.ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )
    admin_response = db.Column(db.Text, nullable=True)
    responded_by_user_id = db.Column(
        db.Integer,
        db.ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )
    responded_at = db.Column(db.DateTime(timezone=True), nullable=True)

    hospital = db.relationship("Hospital")
    department = db.relationship("Department")
    medical_service = db.relationship("MedicalService")
    queue_ticket = db.relationship("QueueTicket")
    moderated_by = db.relationship("User", foreign_keys=[moderated_by_user_id])
    responded_by = db.relationship("User", foreign_keys=[responded_by_user_id])
