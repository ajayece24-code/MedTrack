"""Application-wide constants for MedTrack."""

SAMPLE_DEPARTMENTS = [
    ("Emergency", "EMER", "24/7 emergency trauma and acute care unit"),
    ("ICU", "ICU", "Intensive Care Unit for critical patient monitoring"),
    ("Operation Theatre", "OT", "Surgical suites and perioperative equipment"),
    ("Radiology", "RAD", "Diagnostic imaging, X-ray, CT, and MRI"),
    ("Laboratory", "LAB", "Clinical pathology and diagnostic testing"),
    ("Cardiology", "CARD", "Cardiac diagnostics and interventional care"),
    ("General Ward", "WARD", "Inpatient general medical wards"),
    ("Pharmacy", "PHARM", "Hospital pharmacy and cold-chain storage"),
    ("Pediatrics", "PED", "Neonatal and pediatric care units"),
    ("Administration", "ADMIN", "Hospital administration and biomedical office"),
]

SAMPLE_CATEGORIES = [
    ("Life Support", "Ventilators, defibrillators, and infusion pumps", 90),
    ("Diagnostic Imaging", "X-ray, ultrasound, CT, and MRI systems", 180),
    ("Patient Monitoring", "ECG, vital signs monitors, and pulse oximeters", 180),
    ("Surgical", "Operating tables, anesthesia machines, and electrosurgical units", 90),
    ("Laboratory", "Analyzers, centrifuges, incubators, and microscopes", 180),
    ("General Medical", "Hospital beds, stretchers, wheelchairs, and suction units", 365),
]

DEPARTMENTS = [
    "Emergency",
    "ICU",
    "Operation Theatre",
    "Radiology",
    "Laboratory",
    "Cardiology",
    "General Ward",
    "Pharmacy",
    "Pediatrics",
    "Administration",
    "Orthopedics",
    "Neurology",
    "General Medicine",
    "General Surgery",
    "Gynecology",
    "Oncology",
    "Dermatology",
    "ENT",
    "Ophthalmology",
    "Psychiatry",
    "Nephrology",
    "Urology",
    "Gastroenterology",
    "Pulmonology",
    "Physiotherapy",
]

LOCATION_TYPES = [
    "Room",
    "Ward",
    "ICU Bay",
    "Operating Room",
    "Lab",
    "Imaging Suite",
    "Pharmacy Store",
    "Storage",
    "Office",
]

STATUSES = [
    "Available",
    "In Use",
    "Under Maintenance",
    "Out of Service",
    "Missing",
    "Retired",
]

CONDITIONS = [
    "New",
    "Good",
    "Fair",
    "Poor",
    "Needs Repair",
    "Decommissioned",
]

MAINTENANCE_FREQUENCIES = [
    ("Monthly", 30),
    ("Quarterly", 90),
    ("Semi-Annual", 180),
    ("Annual", 365),
    ("As Needed", None),
]

CONTACT_ISSUES = [
    "Equipment Issue",
    "Maintenance Request",
    "Missing Equipment",
    "Login / Account Issue",
    "Technical Support",
    "Other",
]

WORK_ORDER_STATUSES = [
    "Open",
    "Assigned",
    "In Progress",
    "On Hold",
    "Completed",
    "Cancelled",
]

WORK_ORDER_PRIORITIES = [
    "Low",
    "Medium",
    "High",
    "Critical",
]

WORK_ORDER_TYPES = [
    "Preventive",
    "Corrective",
]

CALIBRATION_RESULTS = [
    "Pass",
    "Fail",
    "Conditional",
]

INVENTORY_CATEGORIES = [
    "Spare Parts",
    "Consumables",
    "Calibration Standards",
    "Batteries & Sensors",
    "Filters & Tubing",
    "Accessories",
    "Surgical Supplies",
    "General Supplies",
]

INVENTORY_UNITS = [
    "unit",
    "piece",
    "box",
    "pack",
    "kit",
    "bottle",
    "roll",
    "pair",
    "set",
]

INVENTORY_TRANSACTION_TYPES = [
    "Initial",
    "Purchase",
    "Consumption",
    "Adjustment",
    "Movement",
    "Return",
]
