"""Maintenance & calibration document storage, scheduling, and PDF service reports."""

from datetime import datetime, timedelta
from io import BytesIO
from pathlib import Path
import uuid
from xml.sax.saxutils import escape

from PIL import Image, UnidentifiedImageError
from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
from werkzeug.utils import secure_filename

ALLOWED_DOC_EXTENSIONS = {".pdf", ".png", ".jpg", ".jpeg", ".webp", ".txt", ".csv", ".xlsx", ".docx"}
IMAGE_EXTENSIONS = {".png", ".jpg", ".jpeg", ".webp"}
MAX_DOC_BYTES = 10 * 1024 * 1024  # 10 MB


def _upload_base_dir(instance_path):
    base = Path(instance_path) / "uploads"
    base.mkdir(parents=True, exist_ok=True)
    return base.resolve()


def save_protected_document(file_storage, instance_path, subdir="maintenance_docs"):
    """Validate and save a maintenance doc or calibration certificate under instance/uploads.

    Returns (original_filename, stored_rel_path, content_type, file_size, error).
    """
    if not file_storage or not file_storage.filename:
        return None, None, None, None, "Please select a document file to upload."

    original_name = secure_filename(file_storage.filename) or "document"
    ext = Path(original_name).suffix.lower()
    if ext not in ALLOWED_DOC_EXTENSIONS:
        return (
            None,
            None,
            None,
            None,
            "Unsupported file type. Allowed: PDF, PNG, JPG, WEBP, TXT, CSV, XLSX, DOCX.",
        )

    raw_bytes = file_storage.read()
    if not raw_bytes:
        return None, None, None, None, "Uploaded document cannot be empty."
    if len(raw_bytes) > MAX_DOC_BYTES:
        return None, None, None, None, "Document must be 10 MB or smaller."

    if ext == ".pdf" and not raw_bytes.lstrip().startswith(b"%PDF-"):
        return None, None, None, None, "Uploaded file is not a valid PDF document."
    if ext in IMAGE_EXTENSIONS:
        try:
            img = Image.open(BytesIO(raw_bytes))
            img.verify()
        except (UnidentifiedImageError, OSError):
            return None, None, None, None, "Uploaded image file is invalid or corrupted."

    base_dir = _upload_base_dir(instance_path)
    target_dir = (base_dir / subdir).resolve()
    target_dir.mkdir(parents=True, exist_ok=True)

    unique_name = f"{uuid.uuid4().hex}{ext}"
    dest = (target_dir / unique_name).resolve()
    if not dest.is_relative_to(base_dir):
        return None, None, None, None, "Invalid upload destination."

    dest.write_bytes(raw_bytes)
    rel_path = f"{subdir}/{unique_name}"
    return original_name, rel_path, file_storage.mimetype or "application/octet-stream", len(raw_bytes), None


def resolve_protected_document_path(stored_path, instance_path):
    """Safely resolve a relative upload path inside instance/uploads or return None."""
    if not stored_path:
        return None
    base_dir = _upload_base_dir(instance_path)
    candidate = (base_dir / stored_path).resolve()
    if not candidate.is_relative_to(base_dir) or not candidate.is_file():
        return None
    return candidate


def remove_protected_document(stored_path, instance_path):
    """Safely delete an uploaded document file if it exists inside instance/uploads."""
    candidate = resolve_protected_document_path(stored_path, instance_path)
    if candidate is not None:
        candidate.unlink(missing_ok=True)


def calculate_next_due_date(reference_date, interval_days=None, fallback_days=None):
    """Calculate the next maintenance or calibration due date."""
    if reference_date is None:
        return None
    days = interval_days if interval_days and interval_days > 0 else fallback_days
    if not days or days <= 0:
        return None
    return reference_date + timedelta(days=int(days))


def _pdf_cell(text, style):
    return Paragraph(escape(str(text if text not in {None, ""} else "-")).replace("\n", "<br/>"), style)


def _kv_table_style():
    return TableStyle(
        [
            ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#eef4fb")),
            ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("TOPPADDING", (0, 0), (-1, -1), 6),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
            ("LEFTPADDING", (0, 0), (-1, -1), 8),
            ("RIGHTPADDING", (0, 0), (-1, -1), 8),
        ]
    )


def _grid_table_style():
    return TableStyle(
        [
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0d6efd")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f7f9fc")]),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ("TOPPADDING", (0, 0), (-1, -1), 6),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
        ]
    )


def build_work_order_service_report_pdf(work_order):
    """Generate a printable PDF service report for a single maintenance work order."""
    buf = BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, rightMargin=36, leftMargin=36, topMargin=36, bottomMargin=36)
    styles = getSampleStyleSheet()
    title_style = styles["Title"]
    title_style.alignment = TA_CENTER
    heading_style = styles["Heading2"]
    cell_style = styles["BodyText"].clone("WOCell")
    cell_style.fontSize = 9
    cell_style.leading = 12

    eq = work_order.equipment
    assignee = work_order.assigned_to_user.username if work_order.assigned_to_user else "Unassigned"
    inspector = work_order.inspected_by_user.username if work_order.inspected_by_user else "-"
    closed_by = work_order.closed_by_user.username if work_order.closed_by_user else "-"

    story = [
        Paragraph("MedTrack Service Report", title_style),
        Paragraph(f"Work Order: {escape(work_order.work_order_number)}", heading_style),
        Paragraph(f"Generated on: {datetime.now().strftime('%Y-%m-%d %H:%M')}", cell_style),
        Spacer(1, 14),
        Paragraph("Equipment & Work Order Summary", heading_style),
    ]

    summary_rows = [
        ["Equipment ID / Name", f"{eq.equipment_code} - {eq.name}"],
        ["Department / Location", f"{eq.department_name} / {eq.location.name if eq.location else 'Unassigned'}"],
        ["Serial / Model", f"{eq.serial_number or '-'} / {eq.model_number or '-'}"],
        ["Safety-Critical Asset", "Yes" if eq.is_safety_critical else "No"],
        ["Maintenance Type", work_order.maintenance_type],
        ["Title", work_order.title],
        ["Priority / Status", f"{work_order.priority} / {work_order.status}"],
        ["Assigned Technician", assignee],
        ["Due Date", work_order.due_date.isoformat() if work_order.due_date else "-"],
        ["Start Date", work_order.start_date.isoformat() if work_order.start_date else "-"],
        ["Completion Date", work_order.completion_date.isoformat() if work_order.completion_date else "-"],
        ["Service Cost", f"${work_order.service_cost:.2f}" if work_order.service_cost is not None else "-"],
        ["Next Maintenance Due", eq.maintenance_date.isoformat() if eq.maintenance_date else "-"],
        ["Closed By", closed_by],
        [
            "Safety Inspection Status",
            f"{work_order.inspection_status or 'Not Required'} (Inspector: {inspector})",
        ],
    ]
    kv_table = Table(
        [[_pdf_cell(k, cell_style), _pdf_cell(v, cell_style)] for k, v in summary_rows],
        colWidths=[160, 360],
    )
    kv_table.setStyle(_kv_table_style())
    story.append(kv_table)
    story.append(Spacer(1, 14))

    story.append(Paragraph("Service Details & Spare Parts", heading_style))
    details_table = Table(
        [
            [_pdf_cell("Issue / Request Notes", cell_style), _pdf_cell(work_order.description, cell_style)],
            [_pdf_cell("Service Description", cell_style), _pdf_cell(work_order.service_description, cell_style)],
            [_pdf_cell("Spare Parts Used", cell_style), _pdf_cell(work_order.spare_parts_used, cell_style)],
            [_pdf_cell("Inspection Notes", cell_style), _pdf_cell(work_order.inspection_notes, cell_style)],
        ],
        colWidths=[160, 360],
    )
    details_table.setStyle(_kv_table_style())
    story.append(details_table)
    story.append(Spacer(1, 14))

    story.append(Paragraph("Attached Service Documents", heading_style))
    if work_order.documents:
        doc_rows = [["File Name", "Size (bytes)", "Uploaded By", "Notes"]]
        for d in work_order.documents:
            doc_rows.append(
                [
                    _pdf_cell(d.file_name, cell_style),
                    _pdf_cell(d.file_size or "-", cell_style),
                    _pdf_cell(d.uploaded_by_user.username if d.uploaded_by_user else "System", cell_style),
                    _pdf_cell(d.notes, cell_style),
                ]
            )
        doc_table = Table(doc_rows, colWidths=[180, 80, 100, 160], repeatRows=1)
        doc_table.setStyle(_grid_table_style())
        story.append(doc_table)
    else:
        story.append(Paragraph("No documents attached to this work order.", cell_style))

    doc.build(story)
    buf.seek(0)
    return buf


def build_equipment_service_history_pdf(equipment, maintenance_records, calibration_records, work_orders):
    """Generate a printable PDF complete service & calibration report for an asset."""
    buf = BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, rightMargin=32, leftMargin=32, topMargin=32, bottomMargin=32)
    styles = getSampleStyleSheet()
    title_style = styles["Title"]
    title_style.alignment = TA_CENTER
    heading_style = styles["Heading2"]
    cell_style = styles["BodyText"].clone("EqSvcCell")
    cell_style.fontSize = 8.5
    cell_style.leading = 11

    story = [
        Paragraph("MedTrack Asset Service & Calibration Report", title_style),
        Paragraph(f"{escape(equipment.equipment_code)} - {escape(equipment.name)}", heading_style),
        Paragraph(f"Generated on: {datetime.now().strftime('%Y-%m-%d %H:%M')}", cell_style),
        Spacer(1, 10),
    ]

    meta_rows = [
        ["Department / Status", f"{equipment.department_name} / {equipment.status}"],
        ["Serial / Model", f"{equipment.serial_number or '-'} / {equipment.model_number or '-'}"],
        ["Safety-Critical / Inspection", f"{'Yes' if equipment.is_safety_critical else 'No'} / {equipment.safety_inspection_status or 'N/A'}"],
        ["Next Maintenance Due", equipment.maintenance_date_str or "Not scheduled"],
        ["Next Calibration Due", equipment.next_calibration_date.isoformat() if equipment.next_calibration_date else "Not scheduled"],
    ]
    meta_table = Table(
        [[_pdf_cell(k, cell_style), _pdf_cell(v, cell_style)] for k, v in meta_rows],
        colWidths=[160, 368],
    )
    meta_table.setStyle(_kv_table_style())
    story.extend([meta_table, Spacer(1, 14), Paragraph("Service History", heading_style)])

    if maintenance_records:
        m_rows = [["Date", "Type", "Technician", "Service Description", "Spare Parts", "Cost"]]
        for rec in maintenance_records:
            m_rows.append(
                [
                    _pdf_cell(rec.maintenance_date_str, cell_style),
                    _pdf_cell(rec.maintenance_type or "Preventive", cell_style),
                    _pdf_cell(rec.performed_by_user.username if rec.performed_by_user else "-", cell_style),
                    _pdf_cell(rec.maintenance_notes, cell_style),
                    _pdf_cell(rec.spare_parts_used, cell_style),
                    _pdf_cell(f"${rec.cost:.2f}" if rec.cost is not None else "-", cell_style),
                ]
            )
        m_table = Table(m_rows, colWidths=[65, 65, 75, 165, 100, 58], repeatRows=1)
        m_table.setStyle(_grid_table_style())
        story.append(m_table)
    else:
        story.append(Paragraph("No completed maintenance records.", cell_style))

    story.extend([Spacer(1, 14), Paragraph("Calibration History", heading_style)])
    if calibration_records:
        c_rows = [["Cal Date", "Next Due", "Result", "Certificate #", "Technician", "Notes"]]
        for cal in calibration_records:
            tech = cal.technician_name or (cal.performed_by_user.username if cal.performed_by_user else "-")
            c_rows.append(
                [
                    _pdf_cell(cal.calibration_date.isoformat() if cal.calibration_date else "-", cell_style),
                    _pdf_cell(cal.next_due_date.isoformat() if cal.next_due_date else "-", cell_style),
                    _pdf_cell(cal.result, cell_style),
                    _pdf_cell(cal.certificate_number, cell_style),
                    _pdf_cell(tech, cell_style),
                    _pdf_cell(cal.notes, cell_style),
                ]
            )
        c_table = Table(c_rows, colWidths=[68, 68, 58, 95, 85, 154], repeatRows=1)
        c_table.setStyle(_grid_table_style())
        story.append(c_table)
    else:
        story.append(Paragraph("No calibration records.", cell_style))

    story.extend([Spacer(1, 14), Paragraph("Work Orders", heading_style)])
    if work_orders:
        w_rows = [["WO #", "Type", "Priority", "Status", "Title", "Due Date"]]
        for wo in work_orders:
            w_rows.append(
                [
                    _pdf_cell(wo.work_order_number, cell_style),
                    _pdf_cell(wo.maintenance_type, cell_style),
                    _pdf_cell(wo.priority, cell_style),
                    _pdf_cell(wo.status, cell_style),
                    _pdf_cell(wo.title, cell_style),
                    _pdf_cell(wo.due_date.isoformat() if wo.due_date else "-", cell_style),
                ]
            )
        w_table = Table(w_rows, colWidths=[95, 65, 60, 75, 165, 68], repeatRows=1)
        w_table.setStyle(_grid_table_style())
        story.append(w_table)
    else:
        story.append(Paragraph("No work orders recorded.", cell_style))

    doc.build(story)
    buf.seek(0)
    return buf
