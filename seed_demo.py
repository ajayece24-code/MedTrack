"""Idempotent synthetic hospital demonstration data seeder, verifier, and safe remover."""

from datetime import date, timedelta
from decimal import Decimal
from io import BytesIO
from sqlalchemy import or_
from sqlalchemy.exc import SQLAlchemyError

from extensions import db
from models import (
    AuditLog,
    Building,
    CalibrationRecord,
    Department,
    DepartmentPermission,
    Equipment,
    EquipmentAssignment,
    EquipmentCategory,
    EquipmentHistory,
    Floor,
    Hospital,
    InventoryItem,
    InventoryTransaction,
    Location,
    MaintenanceRecord,
    MaintenanceWorkOrder,
    Notification,
    Role,
    User,
    Vendor,
    utcnow,
)
from security import (
    ALL_ROLES,
    ROLE_BIOMEDICAL_ENGINEER,
    ROLE_DEPARTMENT_HEAD,
    ROLE_HOSPITAL_ADMIN,
    ROLE_SUPER_ADMIN,
    ROLE_TECHNICIAN,
    ROLE_VIEWER,
    validate_password_strength,
)
from services.alerts import (
    get_calibration_alerts,
    get_inventory_alerts,
    get_maintenance_alerts,
    get_warranty_alerts,
    notify_work_order_assigned,
    sync_automatic_notifications,
    sync_inventory_notifications,
)
from services.dashboard import build_dashboard_analytics
from services.pdf_report import build_tabular_report_pdf
from services.report_exports import export_report_xlsx
from services.reports import build_report_data

DEMO_HOSPITAL_CODE = "DEMO-HOSP-01"
DEMO_HOSPITAL_NAME = "MedTrack Multi-Speciality Hospital"
DEMO_MARKER = "[DEMO]"

DEMO_DEPARTMENTS = [
    ("Emergency", "DEMO-EMER", "[DEMO] 24/7 emergency trauma and resuscitation care"),
    ("ICU", "DEMO-ICU", "[DEMO] Intensive Care Unit for critical life support"),
    ("Cardiology", "DEMO-CARD", "[DEMO] Cardiac diagnostics and interventional unit"),
    ("Radiology", "DEMO-RAD", "[DEMO] Diagnostic imaging, X-ray, and ultrasound suites"),
    ("Operation Theatre", "DEMO-OT", "[DEMO] Perioperative surgical suites and anaesthesia"),
    ("Laboratory", "DEMO-LAB", "[DEMO] Clinical pathology and diagnostic laboratory"),
    ("General Ward", "DEMO-WARD", "[DEMO] Inpatient general medical and recovery wards"),
    ("Pharmacy", "DEMO-PHARM", "[DEMO] Hospital pharmacy and cold-chain storage"),
    ("Pediatrics", "DEMO-PED", "[DEMO] Neonatal and pediatric acute care unit"),
    ("Administration", "DEMO-ADMIN", "[DEMO] Hospital biomedical engineering and administration"),
]

DEMO_CATEGORIES = [
    ("Life Support", "Ventilators, defibrillators, and infusion pumps", 90),
    ("Diagnostic Imaging", "X-ray, ultrasound, CT, and MRI systems", 180),
    ("Patient Monitoring", "ECG, vital signs monitors, and pulse oximeters", 180),
    ("Surgical", "Operating tables, anesthesia machines, and electrosurgical units", 90),
    ("Laboratory", "Analyzers, centrifuges, incubators, and microscopes", 180),
    ("General Medical", "Hospital beds, stretchers, wheelchairs, and suction units", 365),
]

DEMO_VENDORS = [
    ("Apex BioMed Demo Corp", "Demo Contact 01", "vendor01@apex-biomed.example", "+00-555-0101", "Plot 10, Demo MedTech Park", "DEMO-TAX-01", "Ventilators, Critical Care Systems"),
    ("Helix Clinical Demo Systems", "Demo Contact 02", "vendor02@helix-clinical.example", "+00-555-0102", "Plot 11, Demo MedTech Park", "DEMO-TAX-02", "Patient Monitors, ECG Telemetry"),
    ("NovaPulse Medical Demo Ltd", "Demo Contact 03", "vendor03@novapulse-med.example", "+00-555-0103", "Plot 12, Demo MedTech Park", "DEMO-TAX-03", "Infusion & Syringe Pumps"),
    ("Optima Imaging Demo Inc", "Demo Contact 04", "vendor04@optima-imaging.example", "+00-555-0104", "Plot 13, Demo MedTech Park", "DEMO-TAX-04", "Digital X-Ray, Ultrasound Scanners"),
    ("CryoLab Diagnostics Demo Co", "Demo Contact 05", "vendor05@cryolab-diag.example", "+00-555-0105", "Plot 14, Demo MedTech Park", "DEMO-TAX-05", "Centrifuges, Biochemistry Analyzers"),
    ("Aegis Surgical Demo Devices", "Demo Contact 06", "vendor06@aegis-surgical.example", "+00-555-0106", "Plot 15, Demo MedTech Park", "DEMO-TAX-06", "Anaesthesia Workstations, Suction Units"),
    ("SterilCore Hospital Demo Tech", "Demo Contact 07", "vendor07@sterilcore-hosp.example", "+00-555-0107", "Plot 16, Demo MedTech Park", "DEMO-TAX-07", "Autoclaves, Sterilization Equipment"),
    ("VitalFlow Care Demo Supplies", "Demo Contact 08", "vendor08@vitalflow-care.example", "+00-555-0108", "Plot 17, Demo MedTech Park", "DEMO-TAX-08", "Hospital Beds, Cold-Chain Refrigerators"),
    ("Precision Calibrate Demo Services", "Demo Contact 09", "vendor09@precision-cal.example", "+00-555-0109", "Plot 18, Demo MedTech Park", "DEMO-TAX-09", "Biomedical Calibration & Compliance"),
    ("MedLink Consumables Demo Group", "Demo Contact 10", "vendor10@medlink-cons.example", "+00-555-0110", "Plot 19, Demo MedTech Park", "DEMO-TAX-10", "Medical Consumables & Spare Parts"),
]

DEMO_USERS_SPEC = [
    ("demo_superadmin", "demo_superadmin@demo.medtrack.example", "Demo Super Admin [DEMO]", ROLE_SUPER_ADMIN, None),
    ("demo_hospadmin", "demo_hospadmin@demo.medtrack.example", "Demo Hospital Admin [DEMO]", ROLE_HOSPITAL_ADMIN, None),
    ("demo_biomed", "demo_biomed@demo.medtrack.example", "Demo Biomedical Engineer [DEMO]", ROLE_BIOMEDICAL_ENGINEER, "Administration"),
    ("demo_tech", "demo_tech@demo.medtrack.example", "Demo Maintenance Technician [DEMO]", ROLE_TECHNICIAN, "ICU"),
    ("demo_depthead", "demo_depthead@demo.medtrack.example", "Demo ICU Department Head [DEMO]", ROLE_DEPARTMENT_HEAD, "ICU"),
    ("demo_viewer", "demo_viewer@demo.medtrack.example", "Demo Compliance Auditor [DEMO]", ROLE_VIEWER, None),
]

# 50 synthetic equipment templates across all 15 required asset types & 6 statuses
# Tuple: (name, category, dept, loc_code, manufacturer, model, freq, cost, status, condition, safety_critical, vendor_idx)
DEMO_EQUIPMENT_SPECS = [
    # Ventilators (4)
    ("ICU Mechanical Ventilator A1", "Life Support", "ICU", "DEMO-LOC-ICU1", "DemoBreath", "DB-V500", "Quarterly", "24500.00", "In Use", "Good", True, 0),
    ("ICU Mechanical Ventilator A2", "Life Support", "ICU", "DEMO-LOC-ICU2", "DemoBreath", "DB-V500", "Quarterly", "24500.00", "Available", "Good", True, 0),
    ("Emergency Transport Ventilator E1", "Life Support", "Emergency", "DEMO-LOC-EMER", "DemoBreath", "DB-T200", "Quarterly", "16800.00", "Under Maintenance", "Fair", True, 0),
    ("Neonatal Intensive Ventilator P1", "Life Support", "Pediatrics", "DEMO-LOC-PED", "DemoBreath", "DB-NEO1", "Quarterly", "26200.00", "In Use", "New", True, 0),
    # Patient monitors (5)
    ("Multiparameter ICU Monitor M1", "Patient Monitoring", "ICU", "DEMO-LOC-ICU1", "VitalDemo", "VD-M800", "Semi-Annual", "8200.00", "In Use", "Good", True, 1),
    ("Multiparameter ICU Monitor M2", "Patient Monitoring", "ICU", "DEMO-LOC-ICU2", "VitalDemo", "VD-M800", "Semi-Annual", "8200.00", "Available", "Good", True, 1),
    ("Emergency Triage Vital Monitor M3", "Patient Monitoring", "Emergency", "DEMO-LOC-EMER", "VitalDemo", "VD-M600", "Semi-Annual", "6400.00", "In Use", "Good", True, 1),
    ("Pediatric Bedside Monitor M4", "Patient Monitoring", "Pediatrics", "DEMO-LOC-PED", "VitalDemo", "VD-MP4", "Semi-Annual", "7100.00", "Available", "New", True, 1),
    ("General Ward Spot Monitor M5", "Patient Monitoring", "General Ward", "DEMO-LOC-WARD", "VitalDemo", "VD-SPOT", "Annual", "3100.00", "Missing", "Fair", False, 1),
    # Infusion pumps (4)
    ("Volumetric Infusion Pump I1", "Life Support", "ICU", "DEMO-LOC-ICU1", "NovaDemo", "NP-IF10", "Semi-Annual", "2400.00", "In Use", "Good", True, 2),
    ("Volumetric Infusion Pump I2", "Life Support", "General Ward", "DEMO-LOC-WARD", "NovaDemo", "NP-IF10", "Semi-Annual", "2400.00", "Available", "Good", True, 2),
    ("Volumetric Infusion Pump I3", "Life Support", "Emergency", "DEMO-LOC-EMER", "NovaDemo", "NP-IF20", "Semi-Annual", "2650.00", "Under Maintenance", "Needs Repair", True, 2),
    ("Pediatric Smart Infusion Pump I4", "Life Support", "Pediatrics", "DEMO-LOC-PED", "NovaDemo", "NP-PED2", "Semi-Annual", "2900.00", "Available", "New", True, 2),
    # Syringe pumps (3)
    ("Precision Syringe Pump S1", "Life Support", "ICU", "DEMO-LOC-ICU2", "NovaDemo", "NP-SP1", "Semi-Annual", "1950.00", "In Use", "Good", True, 2),
    ("OT TCI Syringe Pump S2", "Life Support", "Operation Theatre", "DEMO-LOC-OT1", "NovaDemo", "NP-TCI", "Quarterly", "2350.00", "Available", "Good", True, 2),
    ("Legacy Syringe Pump S3", "Life Support", "Cardiology", "DEMO-LOC-CARD", "NovaDemo", "NP-SP0", "Semi-Annual", "1600.00", "Retired", "Decommissioned", False, 2),
    # Defibrillators (3)
    ("Biphasic Defibrillator Unit D1", "Life Support", "Emergency", "DEMO-LOC-EMER", "PulseDemo", "PD-DEF1", "Quarterly", "9800.00", "Available", "Good", True, 0),
    ("Cardiac Care Defibrillator D2", "Life Support", "Cardiology", "DEMO-LOC-CARD", "PulseDemo", "PD-DEF2", "Quarterly", "10500.00", "In Use", "Good", True, 0),
    ("ICU Crash Cart Defibrillator D3", "Life Support", "ICU", "DEMO-LOC-ICU1", "PulseDemo", "PD-DEF1", "Quarterly", "9800.00", "Out of Service", "Poor", True, 0),
    # ECG machines (3)
    ("12-Lead Digital ECG System C1", "Patient Monitoring", "Cardiology", "DEMO-LOC-CARD", "VitalDemo", "VD-ECG12", "Semi-Annual", "4500.00", "In Use", "Good", False, 1),
    ("Portable Emergency ECG Unit C2", "Patient Monitoring", "Emergency", "DEMO-LOC-EMER", "VitalDemo", "VD-ECGP", "Semi-Annual", "3800.00", "Available", "Good", False, 1),
    ("Ward Telemetry ECG Cart C3", "Patient Monitoring", "General Ward", "DEMO-LOC-WARD", "VitalDemo", "VD-ECG6", "Annual", "3200.00", "Under Maintenance", "Fair", False, 1),
    # X-ray machines (3)
    ("Fixed Digital Radiography X1", "Diagnostic Imaging", "Radiology", "DEMO-LOC-RAD1", "OptimaDemo", "OP-DR900", "Quarterly", "85000.00", "In Use", "Good", True, 3),
    ("Mobile Ward X-Ray Unit X2", "Diagnostic Imaging", "Radiology", "DEMO-LOC-RAD1", "OptimaDemo", "OP-MOB4", "Quarterly", "42000.00", "Available", "Good", True, 3),
    ("Legacy Film X-Ray Console X3", "Diagnostic Imaging", "Radiology", "DEMO-LOC-RAD1", "OptimaDemo", "OP-X100", "Annual", "31000.00", "Retired", "Decommissioned", False, 3),
    # Ultrasound machines (3)
    ("4D Cardiac Ultrasound System U1", "Diagnostic Imaging", "Cardiology", "DEMO-LOC-CARD", "OptimaDemo", "OP-US4D", "Semi-Annual", "52000.00", "In Use", "New", False, 3),
    ("Radiology Doppler Ultrasound U2", "Diagnostic Imaging", "Radiology", "DEMO-LOC-RAD1", "OptimaDemo", "OP-US7", "Semi-Annual", "46000.00", "Available", "Good", False, 3),
    ("Point-of-Care ER Ultrasound U3", "Diagnostic Imaging", "Emergency", "DEMO-LOC-EMER", "OptimaDemo", "OP-POCUS", "Semi-Annual", "22500.00", "Under Maintenance", "Needs Repair", False, 3),
    # Anaesthesia machines (3)
    ("Modular Anaesthesia Workstation N1", "Surgical", "Operation Theatre", "DEMO-LOC-OT1", "AegisDemo", "AG-AN700", "Quarterly", "38000.00", "In Use", "Good", True, 5),
    ("Modular Anaesthesia Workstation N2", "Surgical", "Operation Theatre", "DEMO-LOC-OT2", "AegisDemo", "AG-AN700", "Quarterly", "38000.00", "Available", "Good", True, 5),
    ("Backup Anaesthesia Machine N3", "Surgical", "Operation Theatre", "DEMO-LOC-OT2", "AegisDemo", "AG-AN500", "Quarterly", "29000.00", "Out of Service", "Poor", True, 5),
    # Suction machines (3)
    ("High-Vacuum Surgical Suction Q1", "General Medical", "Operation Theatre", "DEMO-LOC-OT1", "AegisDemo", "AG-SUC2", "Semi-Annual", "1450.00", "In Use", "Good", False, 5),
    ("Portable ICU Suction Pump Q2", "General Medical", "ICU", "DEMO-LOC-ICU2", "AegisDemo", "AG-SUCP", "Semi-Annual", "1100.00", "Available", "Good", False, 5),
    ("Ward Portable Suction Unit Q3", "General Medical", "General Ward", "DEMO-LOC-WARD", "AegisDemo", "AG-SUCP", "Annual", "950.00", "Missing", "Fair", False, 5),
    # Centrifuges (3)
    ("High-Speed Lab Centrifuge F1", "Laboratory", "Laboratory", "DEMO-LOC-LAB", "CryoDemo", "CL-CF800", "Semi-Annual", "4200.00", "In Use", "Good", False, 4),
    ("Micro-Hematocrit Centrifuge F2", "Laboratory", "Laboratory", "DEMO-LOC-LAB", "CryoDemo", "CL-MCF", "Semi-Annual", "2100.00", "Available", "Good", False, 4),
    ("Benchtop Sample Centrifuge F3", "Laboratory", "Laboratory", "DEMO-LOC-LAB", "CryoDemo", "CL-CF200", "Annual", "1800.00", "Retired", "Decommissioned", False, 4),
    # Laboratory analyzers (4)
    ("Automated Biochemistry Analyzer L1", "Laboratory", "Laboratory", "DEMO-LOC-LAB", "CryoDemo", "CL-BIO5", "Quarterly", "34000.00", "In Use", "Good", True, 4),
    ("5-Part Hematology Analyzer L2", "Laboratory", "Laboratory", "DEMO-LOC-LAB", "CryoDemo", "CL-HEM5", "Quarterly", "27500.00", "Available", "Good", True, 4),
    ("Blood Gas ICU Analyzer L3", "Laboratory", "ICU", "DEMO-LOC-ICU1", "CryoDemo", "CL-ABG2", "Monthly", "18500.00", "Under Maintenance", "Fair", True, 4),
    ("Electrolyte Stat Analyzer L4", "Laboratory", "Emergency", "DEMO-LOC-EMER", "CryoDemo", "CL-EL3", "Quarterly", "11200.00", "Available", "New", False, 4),
    # Autoclaves (3)
    ("Vertical Steam Autoclave V1", "Surgical", "Operation Theatre", "DEMO-LOC-OT1", "SterilDemo", "ST-AC150", "Quarterly", "14500.00", "In Use", "Good", True, 6),
    ("Lab Media Autoclave Sterilizer V2", "Laboratory", "Laboratory", "DEMO-LOC-LAB", "SterilDemo", "ST-AC80", "Quarterly", "8900.00", "Available", "Good", False, 6),
    ("Benchtop Dental/ENT Autoclave V3", "Surgical", "Operation Theatre", "DEMO-LOC-OT2", "SterilDemo", "ST-AC25", "Semi-Annual", "4400.00", "Out of Service", "Needs Repair", True, 6),
    # Hospital refrigerators (3)
    ("Vaccine Cold-Chain Refrigerator R1", "General Medical", "Pharmacy", "DEMO-LOC-PHARM", "VitalFlowDemo", "VF-FR400", "Monthly", "5400.00", "In Use", "Good", True, 7),
    ("Blood Bank Storage Fridge R2", "Laboratory", "Laboratory", "DEMO-LOC-LAB", "VitalFlowDemo", "VF-BB600", "Monthly", "7600.00", "Available", "Good", True, 7),
    ("Pediatric Meds Chiller Unit R3", "General Medical", "Pharmacy", "DEMO-LOC-PHARM", "VitalFlowDemo", "VF-FR200", "Quarterly", "3800.00", "Under Maintenance", "Fair", True, 7),
    # Hospital beds (3)
    ("Electric 5-Function ICU Bed B1", "General Medical", "ICU", "DEMO-LOC-ICU2", "VitalFlowDemo", "VF-BED5", "Annual", "4900.00", "Available", "New", False, 7),
    ("Motorized Ward Recovery Bed B2", "General Medical", "General Ward", "DEMO-LOC-WARD", "VitalFlowDemo", "VF-BED3", "Annual", "2800.00", "Available", "Good", False, 7),
    ("Pediatric Smart Cot Bed B3", "General Medical", "Pediatrics", "DEMO-LOC-PED", "VitalFlowDemo", "VF-COT2", "Annual", "3100.00", "Missing", "Fair", False, 7),
]

DEMO_INVENTORY_SPECS = [
    ("HEPA Ventilator Circuit Filter", "Filters & Tubing", "ICU", 4, 6, 10, "pack", "42.00", 25, 9),
    ("O2 Fuel Cell Oxygen Sensor", "Batteries & Sensors", "ICU", 2, 4, 6, "unit", "135.00", 18, 9),
    ("ECG Leadwire 5-Lead Set", "Accessories", "Cardiology", 14, 4, 8, "set", "68.00", None, 1),
    ("Disposable Adult SpO2 Sensor", "Batteries & Sensors", "Emergency", 3, 8, 12, "piece", "19.50", 40, 1),
    ("NIBP Adult Arm Cuff Medium", "Accessories", "General Ward", 18, 5, 10, "unit", "24.00", None, 7),
    ("Infusion Pump Silicone Tubing", "Filters & Tubing", "ICU", 0, 10, 15, "pack", "14.50", 20, 2),
    ("Defibrillator Multifunction Pads", "Consumables", "Emergency", 5, 6, 10, "pair", "58.00", 14, 0),
    ("Ultrasound Acoustic Coupling Gel", "Consumables", "Radiology", 28, 6, 12, "bottle", "9.00", 120, 3),
    ("Thermal ECG Recording Paper", "Consumables", "Cardiology", 35, 10, 15, "roll", "6.50", None, 1),
    ("Autoclave Biological Spore Strips", "Calibration Standards", "Operation Theatre", 6, 8, 12, "box", "49.00", 10, 6),
    ("Anaesthesia Soda Lime Absorber", "Consumables", "Operation Theatre", 12, 5, 8, "pack", "36.00", 90, 5),
    ("Lab Hematology Diluent Reagent", "Consumables", "Laboratory", 3, 4, 6, "bottle", "110.00", -4, 4),
    ("Centrifuge Rotor Seal Gasket Kit", "Spare Parts", "Laboratory", 9, 2, 4, "kit", "31.00", None, 4),
    ("Ventilator Flow Sensor Cartridge", "Spare Parts", "ICU", 1, 3, 5, "unit", "185.00", 200, 0),
    ("Defibrillator Li-Ion Battery Pack", "Batteries & Sensors", "Administration", 0, 2, 4, "unit", "260.00", 300, 0),
    ("Syringe Pump Plunger Sensor", "Spare Parts", "Administration", 7, 2, 4, "unit", "74.00", None, 2),
    ("Bacterial Viral Breathing Filter", "Filters & Tubing", "Operation Theatre", 40, 10, 20, "piece", "7.50", 180, 5),
    ("Cold-Chain Temperature Data Logger", "Calibration Standards", "Pharmacy", 6, 2, 4, "unit", "95.00", None, 7),
    ("Sterile Surgical Suction Liners", "Surgical Supplies", "Operation Theatre", 25, 8, 15, "box", "28.00", 240, 5),
    ("Pediatric Neonatal SpO2 Wrap", "Accessories", "Pediatrics", 0, 5, 8, "pack", "34.00", 15, 1),
    ("X-Ray Lead Apron Storage Hanger", "Accessories", "Radiology", 10, 2, 4, "unit", "55.00", None, 3),
    ("Calibration Reference Weight Set", "Calibration Standards", "Administration", 4, 1, 2, "set", "190.00", None, 8),
    ("Electrical Safety Ground Wire Kit", "General Supplies", "Administration", 16, 4, 6, "kit", "22.00", None, 8),
    ("Biomedical Isopropyl Disinfectant", "General Supplies", "Administration", 22, 6, 10, "bottle", "11.50", -3, 9),
    ("Autoclave Door Silicone Gasket", "Spare Parts", "Operation Theatre", 2, 2, 4, "unit", "88.00", None, 6),
    ("Lab Cuvette Sample Rack Pack", "Consumables", "Laboratory", 30, 8, 12, "pack", "27.00", None, 4),
    ("Hospital Bed Actuator Motor", "Spare Parts", "General Ward", 4, 1, 2, "unit", "310.00", None, 7),
    ("Pharmacy Fridge Condenser Fan", "Spare Parts", "Pharmacy", 3, 1, 2, "unit", "145.00", None, 7),
    ("Patient Monitor Mounting Bracket", "Accessories", "Emergency", 11, 3, 5, "unit", "62.00", None, 1),
    ("Conductive ECG Chest Bulb Set", "Accessories", "Cardiology", 0, 3, 5, "set", "44.00", None, 9),
]


def _tally(stats, key, created_flag):
    if created_flag:
        stats["created"][key] = stats["created"].get(key, 0) + 1
    else:
        stats["skipped"][key] = stats["skipped"].get(key, 0) + 1


def _demo_users_missing():
    existing = {
        u.username
        for u in db.session.execute(
            db.select(User).filter(User.username.in_([spec[0] for spec in DEMO_USERS_SPEC]))
        ).scalars()
    }
    return len(existing) < len(DEMO_USERS_SPEC)


def demo_users_need_password():
    """Return True if any of the 6 demo user accounts do not exist yet."""
    return _demo_users_missing()


def seed_demo_data(demo_password=None):
    """Idempotently populate synthetic hospital demonstration data for all MedTrack modules."""
    try:
        from flask import current_app

        if current_app and current_app.config.get("IS_PRODUCTION") and not current_app.config.get("TESTING"):
            raise RuntimeError("Refusing to run synthetic demo seeder in production mode (MEDTRACK_ENV=production).")
    except RuntimeError as exc:
        if "Refusing to run synthetic demo seeder" in str(exc):
            raise
    today = date.today()
    stats = {"created": {}, "skipped": {}}
    notif_initial_total = db.session.query(Notification).count()

    try:
        # 1. Roles & Categories (shared reference lookups)
        role_map = {}
        for role_name, desc in ALL_ROLES:
            role = db.session.execute(db.select(Role).filter_by(name=role_name)).scalar_one_or_none()
            if role is None:
                role = Role(name=role_name, description=desc)
                db.session.add(role)
                db.session.flush()
                _tally(stats, "roles", True)
            else:
                _tally(stats, "roles", False)
            role_map[role_name] = role

        cat_map = {}
        for cat_name, cat_desc, interval_days in DEMO_CATEGORIES:
            cat = db.session.execute(db.select(EquipmentCategory).filter_by(name=cat_name)).scalar_one_or_none()
            if cat is None:
                cat = EquipmentCategory(
                    name=cat_name,
                    description=cat_desc,
                    default_maintenance_interval_days=interval_days,
                )
                db.session.add(cat)
                db.session.flush()
                _tally(stats, "categories", True)
            else:
                _tally(stats, "categories", False)
            cat_map[cat_name] = cat

        # 2. Fictional Demo Hospital
        hospital = db.session.execute(
            db.select(Hospital).filter_by(code=DEMO_HOSPITAL_CODE)
        ).scalar_one_or_none()
        if hospital is None:
            hospital = Hospital(
                code=DEMO_HOSPITAL_CODE,
                name=DEMO_HOSPITAL_NAME,
                address="100 Innovation Health Campus",
                city="Demo Metro",
                state="Demo State",
                country="Sampleland",
                phone="+00-0100-555-0100",
                email="demo-hospital@demo.medtrack.example",
                timezone="UTC",
                maintenance_alert_days=7,
                default_page_size=15,
            )
            db.session.add(hospital)
            db.session.flush()
            _tally(stats, "hospitals", True)
        else:
            _tally(stats, "hospitals", False)

        # 3. 10 Departments under Demo Hospital
        dept_map = {}
        for name, code, desc in DEMO_DEPARTMENTS:
            dept = db.session.execute(
                db.select(Department).filter_by(hospital_id=hospital.id, name=name)
            ).scalar_one_or_none()
            if dept is None:
                dept = Department(
                    hospital_id=hospital.id,
                    name=name,
                    code=code,
                    description=desc,
                    is_active=True,
                )
                db.session.add(dept)
                db.session.flush()
                _tally(stats, "departments", True)
            else:
                _tally(stats, "departments", False)
            dept_map[name] = dept

        # 4. Buildings, Floors & Locations
        building_specs = [
            ("DEMO-BLD-A", "Critical Care Tower [DEMO]", "[DEMO] Emergency, ICU, and Surgical suites"),
            ("DEMO-BLD-B", "Diagnostics & Lab Wing [DEMO]", "[DEMO] Radiology, Cardiology, and Pathology labs"),
            ("DEMO-BLD-C", "Inpatient & Support Block [DEMO]", "[DEMO] Wards, Pharmacy, Pediatrics, and Admin"),
        ]
        bld_map = {}
        for bcode, bname, bdesc in building_specs:
            bld = db.session.execute(
                db.select(Building).filter_by(hospital_id=hospital.id, code=bcode)
            ).scalar_one_or_none()
            if bld is None:
                bld = Building(hospital_id=hospital.id, code=bcode, name=bname, description=bdesc, is_active=True)
                db.session.add(bld)
                db.session.flush()
                _tally(stats, "buildings", True)
            else:
                _tally(stats, "buildings", False)
            bld_map[bcode] = bld

        floor_specs = [
            ("DEMO-BLD-A", "G", "Ground Floor - Trauma & Triage"),
            ("DEMO-BLD-A", "1", "First Floor - ICU & OT Suites"),
            ("DEMO-BLD-B", "G", "Ground Floor - Imaging & Lab"),
            ("DEMO-BLD-C", "2", "Second Floor - Wards & Pediatrics"),
        ]
        floor_map = {}
        for bcode, fnum, fname in floor_specs:
            bld = bld_map[bcode]
            flr = db.session.execute(
                db.select(Floor).filter_by(building_id=bld.id, floor_number=fnum)
            ).scalar_one_or_none()
            if flr is None:
                flr = Floor(
                    hospital_id=hospital.id,
                    building_id=bld.id,
                    floor_number=fnum,
                    name=fname,
                    is_active=True,
                )
                db.session.add(flr)
                db.session.flush()
                _tally(stats, "floors", True)
            else:
                _tally(stats, "floors", False)
            floor_map[(bcode, fnum)] = flr

        location_specs = [
            ("DEMO-LOC-EMER", "Emergency Trauma Bay 1", "Emergency", "DEMO-BLD-A", "G", "Room", "ER-01"),
            ("DEMO-LOC-ICU1", "ICU Critical Bay A", "ICU", "DEMO-BLD-A", "1", "ICU Bay", "ICU-101"),
            ("DEMO-LOC-ICU2", "ICU Isolation Pod B", "ICU", "DEMO-BLD-A", "1", "ICU Bay", "ICU-102"),
            ("DEMO-LOC-OT1", "Operation Theatre Suite 1", "Operation Theatre", "DEMO-BLD-A", "1", "Operating Room", "OT-105"),
            ("DEMO-LOC-OT2", "Operation Theatre Suite 2", "Operation Theatre", "DEMO-BLD-A", "1", "Operating Room", "OT-106"),
            ("DEMO-LOC-RAD1", "Radiology Imaging Suite 1", "Radiology", "DEMO-BLD-B", "G", "Imaging Suite", "RAD-01"),
            ("DEMO-LOC-CARD", "Cardiology Echo & Stress Lab", "Cardiology", "DEMO-BLD-B", "G", "Room", "CARD-02"),
            ("DEMO-LOC-LAB", "Central Pathology Laboratory", "Laboratory", "DEMO-BLD-B", "G", "Lab", "LAB-04"),
            ("DEMO-LOC-WARD", "General Ward Wing 2A", "General Ward", "DEMO-BLD-C", "2", "Ward", "WARD-201"),
            ("DEMO-LOC-PHARM", "Pharmacy Cold Storage Vault", "Pharmacy", "DEMO-BLD-C", "2", "Pharmacy Store", "PHM-204"),
            ("DEMO-LOC-PED", "Pediatric NICU Care Bay", "Pediatrics", "DEMO-BLD-C", "2", "ICU Bay", "PED-208"),
            ("DEMO-LOC-ADM", "Biomedical Engineering Workshop", "Administration", "DEMO-BLD-C", "2", "Office", "ADM-210"),
        ]
        loc_map = {}
        for lcode, lname, dept_name, bcode, fnum, ltype, rnum in location_specs:
            loc = db.session.execute(
                db.select(Location).filter_by(hospital_id=hospital.id, code=lcode)
            ).scalar_one_or_none()
            if loc is None:
                bld = bld_map[bcode]
                flr = floor_map[(bcode, fnum)]
                loc = Location(
                    hospital_id=hospital.id,
                    department_id=dept_map[dept_name].id,
                    building_id=bld.id,
                    floor_id=flr.id,
                    code=lcode,
                    name=lname,
                    location_type=ltype,
                    building=bld.name,
                    floor=flr.name,
                    room_number=rnum,
                    is_active=True,
                )
                db.session.add(loc)
                db.session.flush()
                _tally(stats, "locations", True)
            else:
                _tally(stats, "locations", False)
            loc_map[lcode] = loc

        # 5. 10 Fictional Suppliers / Vendors
        vendors = []
        for idx, (vname, contact, email, phone, addr, tax_id, products) in enumerate(DEMO_VENDORS, start=1):
            vendor = db.session.execute(db.select(Vendor).filter_by(name=vname)).scalar_one_or_none()
            if vendor is None:
                vendor = Vendor(
                    name=vname,
                    contact_person=contact,
                    email=email,
                    phone=phone,
                    address=addr,
                    tax_id=tax_id,
                    products_supplied=products,
                    contract_info=f"[DEMO] Synthetic annual service & supply agreement #{idx}",
                    contract_start_date=today - timedelta(days=180),
                    contract_expiry_date=today + timedelta(days=180 + idx * 15),
                    is_active=True,
                )
                db.session.add(vendor)
                db.session.flush()
                _tally(stats, "vendors", True)
            else:
                _tally(stats, "vendors", False)
            vendors.append(vendor)

        # 6. 6 Demonstration Users (never hardcoded password; validated via validate_password_strength)
        user_map = {}
        existing_demo_users = {
            spec[0]: db.session.execute(db.select(User).filter_by(username=spec[0])).scalar_one_or_none()
            for spec in DEMO_USERS_SPEC
        }
        missing_any_user = any(u is None for u in existing_demo_users.values())
        if missing_any_user:
            pw_err = validate_password_strength(demo_password or "")
            if pw_err:
                raise ValueError(f"Demo user creation requires a strong administrator-supplied password: {pw_err}")

        for uname, email, full_name, role_name, dept_name in DEMO_USERS_SPEC:
            existing = existing_demo_users[uname]
            if existing is None:
                user = User(
                    username=uname,
                    email=email,
                    full_name=full_name,
                    role_id=role_map[role_name].id,
                    hospital_id=hospital.id,
                    department_id=dept_map[dept_name].id if dept_name else None,
                    is_active=True,
                    must_change_password=False,
                )
                user.set_password(demo_password)
                db.session.add(user)
                db.session.flush()
                _tally(stats, "users", True)
                user_map[uname] = user
            else:
                _tally(stats, "users", False)
                user_map[uname] = existing

        # Explicit department permissions for demo_depthead (ICU + Emergency view)
        dept_head = user_map["demo_depthead"]
        for dname in ["ICU", "Emergency"]:
            dobj = dept_map[dname]
            dp = db.session.execute(
                db.select(DepartmentPermission).filter_by(user_id=dept_head.id, department_id=dobj.id)
            ).scalar_one_or_none()
            if dp is None:
                db.session.add(
                    DepartmentPermission(
                        user_id=dept_head.id,
                        department_id=dobj.id,
                        can_view=True,
                        can_edit_equipment=False,
                        can_manage_maintenance=False,
                        granted_by_user_id=user_map["demo_hospadmin"].id,
                    )
                )
                _tally(stats, "department_permissions", True)
            else:
                _tally(stats, "department_permissions", False)

        # 7. 50 Equipment Records with Maintenance, Warranty, and Calibration Scenarios
        freq_days_map = {"Monthly": 30, "Quarterly": 90, "Semi-Annual": 180, "Annual": 365}
        eq_list = []
        for idx, spec in enumerate(DEMO_EQUIPMENT_SPECS, start=1):
            name, cat_name, dept_name, loc_code, mfg, model, freq, cost, status, cond, safety, v_idx = spec
            eq_code = f"DEMO-EQ-{idx:03d}"
            eq = db.session.execute(
                db.select(Equipment).filter_by(equipment_code=eq_code)
            ).scalar_one_or_none()
            if eq is None:
                # Create varied realistic timelines: overdue, due today, due soon, upcoming
                if status == "Retired":
                    next_maint = None
                    warr_exp = today - timedelta(days=90)
                    next_cal = None
                elif idx % 9 == 1:  # Overdue maintenance & overdue calibration
                    next_maint = today - timedelta(days=(idx % 7) + 2)
                    warr_exp = today + timedelta(days=12)  # Warranty expiring soon
                    next_cal = today - timedelta(days=5)
                elif idx % 9 == 2:  # Maintenance due today + calibration upcoming
                    next_maint = today
                    warr_exp = today + timedelta(days=22)  # Warranty expiring soon
                    next_cal = today + timedelta(days=10)
                elif idx % 9 == 3:  # Maintenance due within 7 days
                    next_maint = today + timedelta(days=4)
                    warr_exp = today + timedelta(days=180)
                    next_cal = today + timedelta(days=18)
                else:
                    next_maint = today + timedelta(days=20 + (idx % 6) * 15)
                    warr_exp = today + timedelta(days=90 + idx * 5)
                    next_cal = today + timedelta(days=40 + idx * 2) if safety or cat_name in {"Laboratory", "Diagnostic Imaging"} else None

                purchase_dt = today - timedelta(days=300 + idx * 12)
                last_maint = (next_maint - timedelta(days=freq_days_map[freq])) if next_maint else purchase_dt + timedelta(days=90)

                eq = Equipment(
                    equipment_code=eq_code,
                    name=name,
                    hospital_id=hospital.id,
                    department_id=dept_map[dept_name].id,
                    location_id=loc_map[loc_code].id,
                    category_id=cat_map[cat_name].id,
                    vendor_id=vendors[v_idx].id,
                    manufacturer=mfg,
                    model_number=model,
                    serial_number=f"DEMO-SN-{idx:04d}",
                    purchase_date=purchase_dt,
                    purchase_cost=Decimal(cost),
                    warranty_start_date=purchase_dt,
                    warranty_expiry_date=warr_exp,
                    installation_date=purchase_dt + timedelta(days=5),
                    condition=cond,
                    status=status,
                    maintenance_frequency=freq,
                    maintenance_frequency_days=freq_days_map[freq],
                    last_maintenance_date=last_maint,
                    maintenance_date=next_maint,
                    maintenance_notes=f"{DEMO_MARKER} Scheduled {freq.lower()} biomedical check.",
                    calibration_frequency="Annual" if next_cal else None,
                    calibration_frequency_days=365 if next_cal else None,
                    next_calibration_date=next_cal,
                    is_safety_critical=safety,
                    safety_inspection_status="Pending" if (safety and status == "Under Maintenance") else ("Approved" if safety else None),
                    description=f"{DEMO_MARKER} Synthetic hospital asset ({mfg} {model}) assigned to {dept_name}.",
                    retired_at=utcnow() if status == "Retired" else None,
                    retirement_reason=f"{DEMO_MARKER} Decommissioned at end of synthetic lifecycle." if status == "Retired" else None,
                )
                db.session.add(eq)
                db.session.flush()

                db.session.add(
                    EquipmentAssignment(
                        equipment_id=eq.id,
                        assignment_type="Allocation",
                        department_id=eq.department_id,
                        location_id=eq.location_id,
                        assigned_to_user_id=user_map["demo_tech"].id if idx % 3 == 0 else None,
                        performed_by_user_id=user_map["demo_hospadmin"].id,
                        notes=f"{DEMO_MARKER} Initial synthetic asset allocation.",
                    )
                )
                db.session.add(
                    EquipmentHistory(
                        equipment_id=eq.id,
                        actor_user_id=user_map["demo_hospadmin"].id,
                        event_type="ASSET_CREATED",
                        summary=f"Registered {eq.equipment_code} ({eq.name})",
                        details=f"{DEMO_MARKER} Synthetic asset seeded into {dept_name}.",
                    )
                )
                _tally(stats, "equipment", True)
            else:
                _tally(stats, "equipment", False)
            eq_list.append(eq)

        # 8. 12 Work Orders across all statuses, priorities & types
        wo_specs = [
            ("DEMO-WO-001", 2, "Preventive", "High", "Open", -4, None, "Ventilator Quarterly PM Due"),
            ("DEMO-WO-002", 0, "Preventive", "Medium", "Assigned", -2, "demo_tech", "ICU Ventilator O2 Sensor Check"),
            ("DEMO-WO-003", 11, "Corrective", "Critical", "In Progress", -1, "demo_tech", "Infusion Pump Occlusion Sensor Fault"),
            ("DEMO-WO-004", 21, "Corrective", "High", "Assigned", 2, "demo_tech", "Ward ECG Telemetry Signal Noise"),
            ("DEMO-WO-005", 27, "Corrective", "Medium", "On Hold", 3, "demo_biomed", "ER Ultrasound Probe Connector Replacement"),
            ("DEMO-WO-006", 39, "Preventive", "High", "Assigned", 0, "demo_tech", "Blood Gas Analyzer Daily/Monthly PM"),
            ("DEMO-WO-007", 46, "Corrective", "Low", "Open", 5, None, "Pharmacy Fridge Door Seal Inspection"),
            ("DEMO-WO-008", 18, "Corrective", "Critical", "On Hold", -5, "demo_biomed", "ICU Defibrillator Capacitor Charging Fault"),
            ("DEMO-WO-009", 4, "Preventive", "Medium", "Completed", -14, "demo_tech", "ICU Monitor Functional PM Check"),
            ("DEMO-WO-010", 17, "Corrective", "High", "Completed", -22, "demo_biomed", "Cardiac Defibrillator Battery Replacement"),
            ("DEMO-WO-011", 22, "Preventive", "High", "Completed", -35, "demo_biomed", "Digital X-Ray HV Generator Calibration & PM"),
            ("DEMO-WO-012", 28, "Preventive", "Critical", "Completed", -48, "demo_biomed", "OT Anaesthesia Gas Scavenging Inspection"),
        ]
        wo_map = {}
        for wo_num, eq_idx, wtype, prio, wstatus, due_offset, tech_key, title in wo_specs:
            wo = db.session.execute(
                db.select(MaintenanceWorkOrder).filter_by(work_order_number=wo_num)
            ).scalar_one_or_none()
            eq = eq_list[eq_idx]
            if wo is None:
                due_dt = today + timedelta(days=due_offset)
                is_done = wstatus == "Completed"
                wo = MaintenanceWorkOrder(
                    work_order_number=wo_num,
                    equipment_id=eq.id,
                    requested_by_user_id=user_map["demo_depthead"].id,
                    assigned_to_user_id=user_map[tech_key].id if tech_key else None,
                    closed_by_user_id=user_map["demo_biomed"].id if is_done else None,
                    vendor_id=eq.vendor_id,
                    maintenance_type=wtype,
                    title=title,
                    description=f"{DEMO_MARKER} Synthetic work order for {eq.equipment_code}.",
                    service_description=f"{DEMO_MARKER} Completed service & diagnostics." if is_done else None,
                    spare_parts_used="Demo Sensor / Seal Kit x1" if is_done else None,
                    service_cost=Decimal("245.00") + Decimal(eq_idx * 15) if is_done else None,
                    priority=prio,
                    status=wstatus,
                    interval_days=eq.maintenance_frequency_days if wtype == "Preventive" else None,
                    due_date=due_dt,
                    start_date=due_dt - timedelta(days=1) if wstatus in {"In Progress", "On Hold", "Completed"} else None,
                    completion_date=due_dt if is_done else None,
                    completed_at=utcnow() if is_done else None,
                )
                db.session.add(wo)
                db.session.flush()
                if wo.assigned_to_user_id and not is_done:
                    notify_work_order_assigned(wo, equipment=eq)
                _tally(stats, "work_orders", True)
            else:
                _tally(stats, "work_orders", False)
            wo_map[wo_num] = wo

        # 9. 40 Maintenance Records across Preventive, Corrective, Inspection, Calibration Service (spanning last 6 months)
        m_types = ["Preventive", "Corrective", "Inspection", "Calibration Service"]
        outcomes = [
            "Outcome: Passed / Operational",
            "Outcome: Repaired / Verified",
            "Outcome: Safety Inspection Passed",
            "Outcome: Pending Follow-Up Check",
        ]
        for idx in range(1, 41):
            eq = eq_list[(idx * 3) % len(eq_list)]
            mtype = m_types[(idx - 1) % len(m_types)]
            outcome = outcomes[(idx - 1) % len(outcomes)]
            days_ago = 3 + ((idx - 1) * 4) % 165  # Spreads evenly across last ~5.5 months
            perf_date = today - timedelta(days=days_ago)
            notes = f"{DEMO_MARKER} #{idx:02d} {mtype} service on {eq.equipment_code} - {outcome}"

            existing_rec = db.session.execute(
                db.select(MaintenanceRecord).filter_by(
                    equipment_id=eq.id,
                    maintenance_date=perf_date,
                    maintenance_notes=notes,
                )
            ).scalar_one_or_none()

            if existing_rec is None:
                linked_wo = None
                if idx == 1:
                    linked_wo = wo_map["DEMO-WO-009"]
                elif idx == 2:
                    linked_wo = wo_map["DEMO-WO-010"]
                elif idx == 3:
                    linked_wo = wo_map["DEMO-WO-011"]
                elif idx == 4:
                    linked_wo = wo_map["DEMO-WO-012"]

                cost_val = (
                    linked_wo.service_cost
                    if linked_wo and linked_wo.service_cost is not None
                    else Decimal(str(120 + (idx * 35) % 480)) + Decimal("0.50")
                )
                db.session.add(
                    MaintenanceRecord(
                        equipment_id=eq.id,
                        work_order_id=linked_wo.id if linked_wo else None,
                        performed_by_user_id=user_map["demo_biomed" if idx % 2 == 0 else "demo_tech"].id,
                        vendor_id=eq.vendor_id,
                        maintenance_type=mtype,
                        start_date=perf_date,
                        completion_date=perf_date,
                        maintenance_date=perf_date,
                        next_due_date=eq.maintenance_date or (perf_date + timedelta(days=90)),
                        maintenance_notes=notes,
                        spare_parts_used="Demo Calibration Gas / Gasket" if idx % 2 == 0 else "None",
                        cost=cost_val,
                    )
                )
                _tally(stats, "maintenance_records", True)
            else:
                _tally(stats, "maintenance_records", False)

        # 10. 15 Calibration Records (valid, upcoming, and overdue + Pass/Fail/Conditional)
        cal_targets = [eq for eq in eq_list if eq.next_calibration_date is not None][:15]
        for idx, eq in enumerate(cal_targets, start=1):
            cert_num = f"DEMO-CERT-{idx:03d}"
            existing_cal = db.session.execute(
                db.select(CalibrationRecord).filter_by(certificate_number=cert_num)
            ).scalar_one_or_none()
            if existing_cal is None:
                if idx % 5 == 0:
                    result = "Conditional"
                    cal_date = today - timedelta(days=355)
                elif idx % 7 == 0:
                    result = "Fail"
                    cal_date = today - timedelta(days=10)
                else:
                    result = "Pass"
                    cal_date = today - timedelta(days=30 + idx * 5)

                db.session.add(
                    CalibrationRecord(
                        equipment_id=eq.id,
                        performed_by_user_id=user_map["demo_biomed"].id,
                        vendor_id=vendors[8].id,
                        status="Completed",
                        scheduled_date=cal_date,
                        calibration_date=cal_date,
                        next_due_date=eq.next_calibration_date,
                        interval_days=365,
                        certificate_number=cert_num,
                        technician_name="Demo Calibration Specialist",
                        result=result,
                        notes=f"{DEMO_MARKER} Synthetic training record - not a real regulatory certificate.",
                    )
                )
                _tally(stats, "calibration_records", True)
            else:
                _tally(stats, "calibration_records", False)

        # 11. 30 Inventory Items & Initial Transactions
        inv_items = []
        for idx, (iname, icat, dname, qty, min_s, reord, unit, price, exp_offset, v_idx) in enumerate(
            DEMO_INVENTORY_SPECS, start=1
        ):
            sku = f"DEMO-INV-{idx:03d}"
            item = db.session.execute(db.select(InventoryItem).filter_by(sku=sku)).scalar_one_or_none()
            if item is None:
                exp_date = (today + timedelta(days=exp_offset)) if exp_offset is not None else None
                item = InventoryItem(
                    sku=sku,
                    name=iname,
                    hospital_id=hospital.id,
                    department_id=dept_map[dname].id,
                    vendor_id=vendors[v_idx].id,
                    quantity=qty,
                    minimum_stock=min_s,
                    reorder_level=reord,
                    unit=unit,
                    category=icat,
                    purchase_price=Decimal(price),
                    expiry_date=exp_date,
                    notes=f"{DEMO_MARKER} Synthetic stock item.",
                    is_active=True,
                )
                db.session.add(item)
                db.session.flush()

                db.session.add(
                    InventoryTransaction(
                        inventory_item_id=item.id,
                        hospital_id=hospital.id,
                        performed_by_user_id=user_map["demo_hospadmin"].id,
                        vendor_id=vendors[v_idx].id,
                        to_department_id=dept_map[dname].id,
                        transaction_type="Initial",
                        quantity_change=qty,
                        quantity_before=0,
                        quantity_after=qty,
                        unit_price=Decimal(price),
                        reference_number=f"DEMO-TXN-{idx:03d}",
                        notes=f"{DEMO_MARKER} Opening synthetic inventory balance.",
                    )
                )
                _tally(stats, "inventory_items", True)
            else:
                _tally(stats, "inventory_items", False)
            inv_items.append(item)

        # 12. Record clean audit marker & synchronize alert notifications
        existing_audit = db.session.execute(
            db.select(AuditLog).filter_by(action="SEED_DEMO_DATA", entity_type="Hospital", entity_id=DEMO_HOSPITAL_CODE)
        ).scalar_one_or_none()
        if existing_audit is None:
            db.session.add(
                AuditLog(
                    user_id=user_map["demo_hospadmin"].id,
                    action="SEED_DEMO_DATA",
                    entity_type="Hospital",
                    entity_id=DEMO_HOSPITAL_CODE,
                    details=f"{DEMO_MARKER} Seeded synthetic demonstration dataset safely.",
                )
            )
            _tally(stats, "audit_logs", True)
        else:
            _tally(stats, "audit_logs", False)

        db.session.commit()

        sync_automatic_notifications(eq_list, within_maint_days=7, within_cal_days=30, within_warranty_days=30)
        sync_inventory_notifications(inv_items)
        notif_final_total = db.session.query(Notification).count()
        created_notifs = max(notif_final_total - notif_initial_total, 0)
        stats["created"]["notifications"] = created_notifs
        if created_notifs == 0:
            stats["skipped"]["notifications"] = db.session.query(Notification).filter(
                or_(
                    Notification.equipment_id.in_([e.id for e in eq_list]),
                    Notification.user_id.in_([u.id for u in user_map.values()]),
                )
            ).count()
        else:
            stats["skipped"]["notifications"] = 0
        return stats
    except SQLAlchemyError:
        db.session.rollback()
        raise


def verify_demo_data():
    """Verify demo DB records, FK relationships, dashboard metrics, alerts, and reports."""
    hospital = db.session.execute(
        db.select(Hospital).filter_by(code=DEMO_HOSPITAL_CODE)
    ).scalar_one_or_none()
    if hospital is None:
        raise AssertionError(f"Demo hospital '{DEMO_HOSPITAL_CODE}' not found. Run 'flask seed-demo' first.")

    depts = db.session.execute(db.select(Department).filter_by(hospital_id=hospital.id)).scalars().all()
    locs = db.session.execute(db.select(Location).filter_by(hospital_id=hospital.id)).scalars().all()
    eq_list = db.session.execute(db.select(Equipment).filter_by(hospital_id=hospital.id)).scalars().all()
    eq_ids = [e.id for e in eq_list]
    maint_recs = db.session.execute(
        db.select(MaintenanceRecord).filter(MaintenanceRecord.equipment_id.in_(eq_ids))
    ).scalars().all() if eq_ids else []
    wos = db.session.execute(
        db.select(MaintenanceWorkOrder).filter(MaintenanceWorkOrder.equipment_id.in_(eq_ids))
    ).scalars().all() if eq_ids else []
    cals = db.session.execute(
        db.select(CalibrationRecord).filter(CalibrationRecord.equipment_id.in_(eq_ids))
    ).scalars().all() if eq_ids else []
    vendors = db.session.execute(
        db.select(Vendor).filter(Vendor.tax_id.like("DEMO-TAX-%"))
    ).scalars().all()
    inv_items = db.session.execute(
        db.select(InventoryItem).filter_by(hospital_id=hospital.id)
    ).scalars().all()
    demo_users = db.session.execute(
        db.select(User).filter(User.username.like("demo_%"))
    ).scalars().all()
    demo_user_ids = [u.id for u in demo_users]
    notifs = db.session.execute(
        db.select(Notification).filter(
            or_(Notification.equipment_id.in_(eq_ids), Notification.user_id.in_(demo_user_ids))
        )
    ).scalars().all()

    # Check relational invariants
    assert len(depts) >= 10, f"Expected >= 10 departments, got {len(depts)}"
    assert len(locs) >= 10, f"Expected >= 10 locations, got {len(locs)}"
    assert len(eq_list) == 50, f"Expected 50 demo equipment records, got {len(eq_list)}"
    assert len(maint_recs) == 40, f"Expected 40 maintenance records, got {len(maint_recs)}"
    assert len(wos) == 12, f"Expected 12 work orders, got {len(wos)}"
    assert len(cals) == 15, f"Expected 15 calibration records, got {len(cals)}"
    assert len(vendors) == 10, f"Expected 10 demo vendors, got {len(vendors)}"
    assert len(inv_items) == 30, f"Expected 30 inventory items, got {len(inv_items)}"
    assert len(demo_users) == 6, f"Expected 6 demo users, got {len(demo_users)}"
    assert len(notifs) > 0, "Expected synthetic notifications to be generated"

    # Dashboard real DB metrics & charts check
    hosp_admin = next((u for u in demo_users if u.username == "demo_hospadmin"), None)
    assert hosp_admin is not None, "demo_hospadmin user missing"
    summary, maint_alerts, charts, _ = build_dashboard_analytics(hosp_admin, eq_list)
    assert summary["total_equipment"] == 50
    assert summary["available_count"] > 0
    assert summary["in_use_count"] > 0
    assert summary["maintenance_count"] > 0
    assert summary["missing_count"] > 0
    assert summary["retired_count"] > 0
    assert summary["overdue_count"] > 0
    assert summary["low_stock_count"] > 0
    assert sum(charts["status"]["values"]) == 50
    assert sum(charts["expenses"]["values"]) > 0

    # Alerts & Reports verification (including PDF & Excel export generation)
    cal_alerts = get_calibration_alerts(eq_list, within_days=30)
    warr_alerts = get_warranty_alerts(eq_list, within_days=30)
    inv_alerts = get_inventory_alerts(inv_items)
    assert len(cal_alerts) > 0, "Expected calibration alerts"
    assert len(warr_alerts) > 0, "Expected warranty alerts"
    assert len(inv_alerts["low_stock"]) > 0, "Expected low-stock alerts"

    for slug in [
        "equipment_inventory",
        "department_equipment",
        "maintenance_history",
        "calibration_history",
        "inventory_stock",
        "user_activity_audit",
    ]:
        rdata = build_report_data(hosp_admin, slug)
        assert len(rdata["rows"]) > 0, f"Report '{slug}' returned 0 rows"
        pdf_buf = build_tabular_report_pdf(rdata)
        assert pdf_buf.getvalue().startswith(b"%PDF"), f"PDF invalid for '{slug}'"
        xlsx_buf = export_report_xlsx(rdata)
        assert len(xlsx_buf.getvalue()) > 1000, f"XLSX invalid for '{slug}'"

    return {
        "hospital": hospital.name,
        "departments": len(depts),
        "locations": len(locs),
        "vendors": len(vendors),
        "equipment": len(eq_list),
        "maintenance_records": len(maint_recs),
        "work_orders": len(wos),
        "calibration_records": len(cals),
        "inventory_items": len(inv_items),
        "demo_users": len(demo_users),
        "notifications": len(notifs),
        "dashboard_summary": {
            "total_equipment": summary["total_equipment"],
            "available": summary["available_count"],
            "in_use": summary["in_use_count"],
            "under_maintenance": summary["maintenance_count"],
            "out_of_service": summary["out_of_service_count"],
            "missing": summary["missing_count"],
            "retired": summary["retired_count"],
            "overdue_maintenance": summary["overdue_count"],
            "due_today_maintenance": summary["today_count"],
            "calibration_alerts": len(cal_alerts),
            "warranty_alerts": len(warr_alerts),
            "low_stock_items": summary["low_stock_count"],
            "total_work_orders": summary["total_work_orders"],
        },
    }


def remove_demo_data():
    """Safely delete ONLY explicitly identified demonstration records inside a transaction."""
    deleted = {}
    try:
        hospital = db.session.execute(
            db.select(Hospital).filter_by(code=DEMO_HOSPITAL_CODE)
        ).scalar_one_or_none()
        demo_users = db.session.execute(
            db.select(User).filter(User.username.like("demo_%"))
        ).scalars().all()
        demo_user_ids = [u.id for u in demo_users]

        eq_ids = []
        inv_ids = []
        if hospital is not None:
            eq_ids = [
                row[0]
                for row in db.session.execute(
                    db.select(Equipment.id).filter_by(hospital_id=hospital.id)
                ).all()
            ]
            inv_ids = [
                row[0]
                for row in db.session.execute(
                    db.select(InventoryItem.id).filter_by(hospital_id=hospital.id)
                ).all()
            ]

        # 1. Notifications linked to demo equipment or demo users
        notif_filter = []
        if eq_ids:
            notif_filter.append(Notification.equipment_id.in_(eq_ids))
        if demo_user_ids:
            notif_filter.append(Notification.user_id.in_(demo_user_ids))
        if notif_filter:
            deleted["notifications"] = db.session.query(Notification).filter(or_(*notif_filter)).delete(synchronize_session=False)

        # 2. AuditLogs created by demo users or carrying [DEMO] marker
        audit_filter = [AuditLog.details.like(f"%{DEMO_MARKER}%"), AuditLog.entity_id == DEMO_HOSPITAL_CODE]
        if demo_user_ids:
            audit_filter.append(AuditLog.user_id.in_(demo_user_ids))
        deleted["audit_logs"] = db.session.query(AuditLog).filter(or_(*audit_filter)).delete(synchronize_session=False)

        # 3. Inventory Transactions & Inventory Items
        if inv_ids:
            deleted["inventory_transactions"] = db.session.query(InventoryTransaction).filter(
                InventoryTransaction.inventory_item_id.in_(inv_ids)
            ).delete(synchronize_session=False)
            deleted["inventory_items"] = db.session.query(InventoryItem).filter(
                InventoryItem.id.in_(inv_ids)
            ).delete(synchronize_session=False)

        # 4. Calibrations, Maintenance Records, Work Orders, Assignments, History, Equipment
        if eq_ids:
            deleted["calibration_records"] = db.session.query(CalibrationRecord).filter(
                CalibrationRecord.equipment_id.in_(eq_ids)
            ).delete(synchronize_session=False)
            deleted["maintenance_records"] = db.session.query(MaintenanceRecord).filter(
                MaintenanceRecord.equipment_id.in_(eq_ids)
            ).delete(synchronize_session=False)
            deleted["work_orders"] = db.session.query(MaintenanceWorkOrder).filter(
                MaintenanceWorkOrder.equipment_id.in_(eq_ids)
            ).delete(synchronize_session=False)
            deleted["equipment_assignments"] = db.session.query(EquipmentAssignment).filter(
                EquipmentAssignment.equipment_id.in_(eq_ids)
            ).delete(synchronize_session=False)
            deleted["equipment_history"] = db.session.query(EquipmentHistory).filter(
                EquipmentHistory.equipment_id.in_(eq_ids)
            ).delete(synchronize_session=False)
            deleted["equipment"] = db.session.query(Equipment).filter(
                Equipment.id.in_(eq_ids)
            ).delete(synchronize_session=False)

        # 5. Department Permissions & Demo Users
        if demo_user_ids:
            deleted["department_permissions"] = db.session.query(DepartmentPermission).filter(
                or_(
                    DepartmentPermission.user_id.in_(demo_user_ids),
                    DepartmentPermission.granted_by_user_id.in_(demo_user_ids),
                )
            ).delete(synchronize_session=False)
            deleted["users"] = db.session.query(User).filter(
                User.id.in_(demo_user_ids)
            ).delete(synchronize_session=False)

        # 6. Demo Vendors (tagged DEMO-TAX-%)
        deleted["vendors"] = db.session.query(Vendor).filter(
            Vendor.tax_id.like("DEMO-TAX-%")
        ).delete(synchronize_session=False)

        # 7. Demo Hospital (cascades Departments, Buildings, Floors, Locations)
        if hospital is not None:
            deleted["locations"] = db.session.query(Location).filter_by(hospital_id=hospital.id).delete(synchronize_session=False)
            deleted["floors"] = db.session.query(Floor).filter_by(hospital_id=hospital.id).delete(synchronize_session=False)
            deleted["buildings"] = db.session.query(Building).filter_by(hospital_id=hospital.id).delete(synchronize_session=False)
            deleted["departments"] = db.session.query(Department).filter_by(hospital_id=hospital.id).delete(synchronize_session=False)
            deleted["hospitals"] = db.session.query(Hospital).filter_by(id=hospital.id).delete(synchronize_session=False)

        db.session.commit()
        return deleted
    except SQLAlchemyError:
        db.session.rollback()
        raise
