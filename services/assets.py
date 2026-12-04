"""Asset services: QR code generation, secure image uploads, and CSV/Excel import & export."""

import csv
from datetime import date, datetime
from decimal import Decimal, InvalidOperation
from io import BytesIO, StringIO
import os
import re
import uuid

from openpyxl import Workbook, load_workbook
from PIL import Image, UnidentifiedImageError
import qrcode

from constants import CONDITIONS, MAINTENANCE_FREQUENCIES, STATUSES

ALLOWED_IMAGE_EXTENSIONS = {"png", "jpg", "jpeg", "webp"}
MAX_IMAGE_BYTES = 5 * 1024 * 1024
EQUIPMENT_CODE_RE = re.compile(r"^[A-Za-z0-9_-]{1,50}$")
FREQ_DAYS_MAP = {name.lower(): days for name, days in MAINTENANCE_FREQUENCIES}

EXPORT_HEADERS = [
    "Equipment ID",
    "Equipment Name",
    "Category",
    "Manufacturer",
    "Model Number",
    "Serial Number",
    "Department",
    "Location",
    "Purchase Date",
    "Purchase Cost",
    "Supplier",
    "Warranty Start Date",
    "Warranty Expiry Date",
    "Installation Date",
    "Equipment Condition",
    "Operational Status",
    "Maintenance Frequency",
    "Last Maintenance Date",
    "Next Maintenance Date",
    "Description",
    "QR Token",
]


def build_qr_png_bytes(scan_url):
    """Render a scannable QR code PNG into a rewound BytesIO buffer."""
    qr = qrcode.QRCode(
        version=None,
        error_correction=qrcode.constants.ERROR_CORRECT_M,
        box_size=8,
        border=3,
    )
    qr.add_data(scan_url)
    qr.make(fit=True)
    img = qr.make_image(fill_color="#172033", back_color="white")
    buf = BytesIO()
    img.save(buf, format="PNG")
    buf.seek(0)
    return buf


def save_equipment_image(file_storage, static_root, subfolder="equipment"):
    """Validate and save an uploaded image inside static/uploads/<subfolder>, returning relative static path."""
    if subfolder not in {"equipment", "doctors"}:
        raise ValueError("Unsupported upload subfolder.")
    if not file_storage or not file_storage.filename:
        return None, None

    filename = file_storage.filename.strip()
    ext = filename.rsplit(".", 1)[-1].lower() if "." in filename else ""
    if ext not in ALLOWED_IMAGE_EXTENSIONS:
        return None, "Image must be a PNG, JPG, JPEG, or WEBP file."

    raw = file_storage.read(MAX_IMAGE_BYTES + 1)
    if not raw:
        return None, "Uploaded image file is empty."
    if len(raw) > MAX_IMAGE_BYTES:
        return None, "Image must be 5 MB or smaller."

    try:
        with Image.open(BytesIO(raw)) as img:
            img.verify()
    except (UnidentifiedImageError, OSError, ValueError):
        return None, "Uploaded file is not a valid image."

    rel_dir = os.path.join("uploads", subfolder)
    target_dir = os.path.join(static_root, rel_dir)
    os.makedirs(target_dir, exist_ok=True)
    stored_name = f"{uuid.uuid4().hex}.{ext}"
    target_path = os.path.join(target_dir, stored_name)
    with open(target_path, "wb") as handle:
        handle.write(raw)

    return f"uploads/{subfolder}/{stored_name}", None


def remove_equipment_image(rel_path, static_root, subfolder="equipment"):
    """Safely delete an old uploaded image inside static/uploads/<subfolder>."""
    if subfolder not in {"equipment", "doctors"}:
        return
    prefix = f"uploads/{subfolder}/"
    if not rel_path or not rel_path.startswith(prefix):
        return
    base_dir = os.path.abspath(os.path.join(static_root, "uploads", subfolder))
    full_path = os.path.abspath(os.path.join(static_root, rel_path))
    if full_path.startswith(base_dir + os.sep) and os.path.isfile(full_path):
        try:
            os.remove(full_path)
        except OSError:
            pass


def _safe_spreadsheet_cell(value):
    """Neutralize CSV/Excel formula injection on exported text cells."""
    if value is None:
        return ""
    if isinstance(value, (int, float, Decimal)):
        return value
    text = str(value)
    if text and text[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + text
    return text


def _equipment_export_row(eq):
    return [
        _safe_spreadsheet_cell(eq.equipment_code),
        _safe_spreadsheet_cell(eq.name),
        _safe_spreadsheet_cell(eq.category_name),
        _safe_spreadsheet_cell(eq.manufacturer),
        _safe_spreadsheet_cell(eq.model_number),
        _safe_spreadsheet_cell(eq.serial_number),
        _safe_spreadsheet_cell(eq.department_name),
        _safe_spreadsheet_cell(eq.location.name if eq.location else ""),
        eq.purchase_date.isoformat() if eq.purchase_date else "",
        str(eq.purchase_cost) if eq.purchase_cost is not None else "",
        _safe_spreadsheet_cell(eq.supplier_name),
        eq.warranty_start_date.isoformat() if eq.warranty_start_date else "",
        eq.warranty_expiry_date.isoformat() if eq.warranty_expiry_date else "",
        eq.installation_date.isoformat() if eq.installation_date else "",
        _safe_spreadsheet_cell(eq.condition),
        _safe_spreadsheet_cell(eq.status),
        _safe_spreadsheet_cell(eq.maintenance_frequency),
        eq.last_maintenance_date.isoformat() if eq.last_maintenance_date else "",
        eq.maintenance_date.isoformat() if eq.maintenance_date else "",
        _safe_spreadsheet_cell(eq.description),
        _safe_spreadsheet_cell(eq.qr_token),
    ]


def export_equipment_csv(equipment_list):
    """Export equipment records to UTF-8 CSV BytesIO."""
    text_buf = StringIO()
    writer = csv.writer(text_buf)
    writer.writerow(EXPORT_HEADERS)
    for eq in equipment_list:
        writer.writerow(_equipment_export_row(eq))
    out = BytesIO(text_buf.getvalue().encode("utf-8-sig"))
    out.seek(0)
    return out


def export_equipment_xlsx(equipment_list):
    """Export equipment records to an Excel (.xlsx) BytesIO."""
    wb = Workbook()
    ws = wb.active
    ws.title = "Equipment Assets"
    ws.append(EXPORT_HEADERS)
    for eq in equipment_list:
        ws.append(_equipment_export_row(eq))
    out = BytesIO()
    wb.save(out)
    out.seek(0)
    return out


def build_import_template_csv():
    """Return a clean sample CSV template header + 1 example instruction comment row."""
    buf = StringIO()
    writer = csv.writer(buf)
    writer.writerow(EXPORT_HEADERS[:-1])  # Exclude QR Token (auto-generated)
    out = BytesIO(buf.getvalue().encode("utf-8"))
    out.seek(0)
    return out


def _normalize_header(raw):
    return re.sub(r"[^a-z0-9]+", "_", str(raw or "").strip().lower()).strip("_")


HEADER_ALIASES = {
    "equipment_id": "equipment_code",
    "equipment_code": "equipment_code",
    "id": "equipment_code",
    "equipment_name": "name",
    "name": "name",
    "category": "category",
    "manufacturer": "manufacturer",
    "model_number": "model_number",
    "model": "model_number",
    "serial_number": "serial_number",
    "serial": "serial_number",
    "department": "department",
    "location": "location",
    "purchase_date": "purchase_date",
    "purchase_cost": "purchase_cost",
    "cost": "purchase_cost",
    "supplier": "supplier",
    "vendor": "supplier",
    "warranty_start_date": "warranty_start_date",
    "warranty_expiry_date": "warranty_expiry_date",
    "installation_date": "installation_date",
    "equipment_condition": "condition",
    "condition": "condition",
    "operational_status": "status",
    "status": "status",
    "maintenance_frequency": "maintenance_frequency",
    "last_maintenance_date": "last_maintenance_date",
    "next_maintenance_date": "maintenance_date",
    "maintenance_date": "maintenance_date",
    "description": "description",
}


def _coerce_import_date(val):
    if val is None or val == "":
        return None
    if isinstance(val, datetime):
        return val.date()
    if isinstance(val, date):
        return val
    cleaned = str(val).strip()
    if not cleaned:
        return None
    return datetime.strptime(cleaned, "%Y-%m-%d").date()


def _coerce_import_decimal(val):
    if val is None or str(val).strip() == "":
        return None
    dec = Decimal(str(val).strip())
    if dec < 0:
        raise ValueError("Purchase cost cannot be negative.")
    return dec.quantize(Decimal("0.01"))


def parse_equipment_import_file(file_storage):
    """Parse and validate a CSV or XLSX equipment import upload.

    Returns (parsed_rows, errors).
    """
    if not file_storage or not file_storage.filename:
        return [], ["Please select a CSV or Excel (.xlsx) file to upload."]

    filename = file_storage.filename.strip().lower()
    raw_bytes = file_storage.read()
    if not raw_bytes:
        return [], ["The uploaded file is empty."]

    raw_rows = []
    if filename.endswith(".csv"):
        try:
            decoded = raw_bytes.decode("utf-8-sig")
        except UnicodeDecodeError:
            return [], ["CSV file must be UTF-8 encoded."]
        reader = csv.reader(StringIO(decoded))
        raw_rows = list(reader)
    elif filename.endswith(".xlsx"):
        try:
            wb = load_workbook(BytesIO(raw_bytes), read_only=True, data_only=True)
            ws = wb.active
            raw_rows = [list(r) for r in ws.iter_rows(values_only=True)]
            wb.close()
        except Exception:
            return [], ["Unable to read Excel (.xlsx) file. Please verify the file format."]
    else:
        return [], ["Unsupported file type. Only .csv and .xlsx files are supported."]

    if len(raw_rows) < 2:
        return [], ["The import file must include a header row and at least one data row."]

    headers = [_normalize_header(h) for h in raw_rows[0]]
    mapped_headers = [HEADER_ALIASES.get(h) for h in headers]
    if "equipment_code" not in mapped_headers or "name" not in mapped_headers or "department" not in mapped_headers:
        return [], ["Missing required columns: 'Equipment ID', 'Equipment Name', and 'Department'."]

    parsed = []
    errors = []
    seen_codes = set()
    seen_serials = set()

    for row_idx, row in enumerate(raw_rows[1:], start=2):
        if not any(cell is not None and str(cell).strip() != "" for cell in row):
            continue

        record = {}
        for col_idx, field in enumerate(mapped_headers):
            if field and col_idx < len(row):
                record[field] = row[col_idx]

        eq_code = str(record.get("equipment_code") or "").strip()
        name = str(record.get("name") or "").strip()
        department = str(record.get("department") or "").strip()
        serial = str(record.get("serial_number") or "").strip() or None

        if not eq_code or not EQUIPMENT_CODE_RE.match(eq_code):
            errors.append(f"Row {row_idx}: Invalid or missing Equipment ID '{eq_code}'.")
            continue
        if eq_code in seen_codes:
            errors.append(f"Row {row_idx}: Duplicate Equipment ID '{eq_code}' inside file.")
            continue
        seen_codes.add(eq_code)

        if not name:
            errors.append(f"Row {row_idx}: Equipment Name is required.")
            continue
        if not department:
            errors.append(f"Row {row_idx}: Department is required.")
            continue

        if serial:
            if serial in seen_serials:
                errors.append(f"Row {row_idx}: Duplicate Serial Number '{serial}' inside file.")
                continue
            seen_serials.add(serial)

        status = str(record.get("status") or "Available").strip()
        if status == "Maintenance":
            status = "Under Maintenance"
        if status not in STATUSES:
            errors.append(f"Row {row_idx}: Invalid status '{status}'.")
            continue

        condition = str(record.get("condition") or "Good").strip()
        if condition not in CONDITIONS:
            errors.append(f"Row {row_idx}: Invalid condition '{condition}'.")
            continue

        try:
            purchase_date = _coerce_import_date(record.get("purchase_date"))
            warranty_start = _coerce_import_date(record.get("warranty_start_date"))
            warranty_expiry = _coerce_import_date(record.get("warranty_expiry_date"))
            install_date = _coerce_import_date(record.get("installation_date"))
            last_maint = _coerce_import_date(record.get("last_maintenance_date"))
            next_maint = _coerce_import_date(record.get("maintenance_date"))
        except ValueError:
            errors.append(f"Row {row_idx}: Dates must be in YYYY-MM-DD format.")
            continue

        if warranty_start and warranty_expiry and warranty_expiry < warranty_start:
            errors.append(f"Row {row_idx}: Warranty Expiry Date cannot precede Warranty Start Date.")
            continue

        try:
            purchase_cost = _coerce_import_decimal(record.get("purchase_cost"))
        except (InvalidOperation, ValueError):
            errors.append(f"Row {row_idx}: Invalid Purchase Cost.")
            continue

        freq_raw = str(record.get("maintenance_frequency") or "").strip() or None
        freq_days = FREQ_DAYS_MAP.get(freq_raw.lower()) if freq_raw else None

        parsed.append(
            {
                "row_number": row_idx,
                "equipment_code": eq_code,
                "name": name,
                "category": str(record.get("category") or "").strip() or None,
                "manufacturer": str(record.get("manufacturer") or "").strip() or None,
                "model_number": str(record.get("model_number") or "").strip() or None,
                "serial_number": serial,
                "department": department,
                "location": str(record.get("location") or "").strip() or None,
                "purchase_date": purchase_date,
                "purchase_cost": purchase_cost,
                "supplier": str(record.get("supplier") or "").strip() or None,
                "warranty_start_date": warranty_start,
                "warranty_expiry_date": warranty_expiry,
                "installation_date": install_date,
                "condition": condition,
                "status": status,
                "maintenance_frequency": freq_raw,
                "maintenance_frequency_days": freq_days,
                "last_maintenance_date": last_maint,
                "maintenance_date": next_maint,
                "description": str(record.get("description") or "").strip() or None,
            }
        )

    return parsed, errors
