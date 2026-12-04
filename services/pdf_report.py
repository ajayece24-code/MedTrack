"""PDF report generation for MedTrack using ReportLab with Page X of Y numbering."""

from datetime import datetime
from io import BytesIO
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_LEFT, TA_RIGHT
from reportlab.lib.pagesizes import A4, landscape
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.pdfgen import canvas
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle


def make_numbered_canvas(hospital_label, report_title, generated_at):
    """Return a ReportLab Canvas subclass that draws headers, footers, and Page X of Y."""

    class NumberedCanvas(canvas.Canvas):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self._saved_page_states = []

        def showPage(self):
            self._saved_page_states.append(dict(self.__dict__))
            self._startPage()

        def save(self):
            total_pages = len(self._saved_page_states)
            for state in self._saved_page_states:
                self.__dict__.update(state)
                self._draw_chrome(total_pages)
                super().showPage()
            super().save()

        def _draw_chrome(self, page_count):
            page_width, page_height = self._pagesize
            self.saveState()

            # Running subtle top bar on every page
            self.setStrokeColor(colors.HexColor("#dee2e6"))
            self.setLineWidth(0.5)
            self.line(28, page_height - 26, page_width - 28, page_height - 26)
            self.setFont("Helvetica-Bold", 7.5)
            self.setFillColor(colors.HexColor("#0d6efd"))
            self.drawString(28, page_height - 21, str(hospital_label)[:70])
            self.setFont("Helvetica", 7.5)
            self.setFillColor(colors.HexColor("#495057"))
            self.drawRightString(page_width - 28, page_height - 21, str(report_title)[:75])

            # Running footer with generation date & Page X of Y
            self.line(28, 28, page_width - 28, 28)
            self.setFont("Helvetica", 7.5)
            self.setFillColor(colors.HexColor("#6c757d"))
            self.drawString(28, 17, f"MedTrack Reporting System | Generated: {generated_at}")
            self.setFont("Helvetica-Bold", 8)
            self.setFillColor(colors.HexColor("#212529"))
            self.drawRightString(page_width - 28, 17, f"Page {self._pageNumber} of {page_count}")

            self.restoreState()

    return NumberedCanvas


def _cell(text, style):
    """Wrap text in a Paragraph with escaped XML so long cells wrap cleanly."""
    val = "-" if text in {None, ""} else str(text)
    safe_text = escape(val).replace("\n", "<br/>")
    return Paragraph(safe_text, style)


def _header_table_style(header_hex):
    return TableStyle(
        [
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor(header_hex)),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("ALIGN", (0, 0), (-1, -1), "CENTER"),
            ("GRID", (0, 0), (-1, -1), 0.75, colors.HexColor("#ced4da")),
            ("TOPPADDING", (0, 0), (-1, -1), 7),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
        ]
    )


def _data_table_style(has_totals=False):
    rules = [
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0d6efd")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#ced4da")),
        ("FONTSIZE", (0, 0), (-1, -1), 8),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f4f7fb")]),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ("LEFTPADDING", (0, 0), (-1, -1), 4),
        ("RIGHTPADDING", (0, 0), (-1, -1), 4),
    ]
    if has_totals:
        rules.extend(
            [
                ("BACKGROUND", (0, -1), (-1, -1), colors.HexColor("#e9ecef")),
                ("FONTNAME", (0, -1), (-1, -1), "Helvetica-Bold"),
                ("LINEABOVE", (0, -1), (-1, -1), 1.2, colors.HexColor("#0d6efd")),
            ]
        )
    return TableStyle(rules)


def _equipment_row_values(equipment):
    if isinstance(equipment, dict):
        return (
            equipment.get("equipment_code") or equipment.get("id"),
            equipment.get("name"),
            equipment.get("department"),
            equipment.get("status"),
            equipment.get("maintenance_date") or "Not scheduled",
            equipment.get("maintenance_notes") or "-",
        )
    return (
        equipment.equipment_code,
        equipment.name,
        equipment.department_name,
        equipment.status,
        equipment.maintenance_date_str or "Not scheduled",
        equipment.maintenance_notes or "-",
    )


def _history_row_values(record):
    if isinstance(record, dict):
        return (
            record.get("equipment_name") or "Unknown",
            record.get("equipment_id"),
            record.get("maintenance_date"),
            record.get("maintenance_notes") or "-",
        )
    eq = record.equipment
    return (
        eq.name if eq else "Unknown",
        eq.equipment_code if eq else str(record.equipment_id),
        record.maintenance_date_str,
        record.maintenance_notes or "-",
    )


def build_report_pdf(equipment_list, maintenance_history, summary, hospital_info=None):
    """Generate the MedTrack Executive PDF report with Page X of Y numbering."""
    buffer = BytesIO()
    generated_at = datetime.now().strftime("%d-%m-%Y %H:%M")
    hosp_name = hospital_info.get("name") if hospital_info else "MedTrack Hospital Network"
    hosp_addr = hospital_info.get("full_address") if hospital_info else "Smart Hospital Asset Tracking System"
    document = SimpleDocTemplate(
        buffer,
        pagesize=landscape(A4),
        rightMargin=28,
        leftMargin=28,
        topMargin=36,
        bottomMargin=38,
    )

    styles = getSampleStyleSheet()
    title_style = styles["Title"].clone("ExecTitle")
    title_style.alignment = TA_CENTER
    heading_style = styles["Heading2"]
    normal_style = styles["BodyText"]
    cell_style = styles["BodyText"].clone("CellText")
    cell_style.fontSize = 8
    cell_style.leading = 10

    story = [
        Paragraph(escape(hosp_name), title_style),
        Paragraph("MedTrack Executive Asset &amp; Maintenance Summary Report", heading_style),
        Paragraph(escape(hosp_addr), normal_style),
        Paragraph(f"Generated on: {generated_at}", normal_style),
        Spacer(1, 14),
        Paragraph("Equipment Summary", heading_style),
    ]

    summary_table = Table(
        [
            ["Total", "Available", "In Use", "Under Maint.", "Out of Service", "Missing", "Retired"],
            [
                str(summary["total_equipment"]),
                str(summary["available_count"]),
                str(summary.get("in_use_count", 0)),
                str(summary["maintenance_count"]),
                str(summary.get("out_of_service_count", 0)),
                str(summary["missing_count"]),
                str(summary.get("retired_count", 0)),
            ],
        ],
        colWidths=[110, 110, 110, 115, 115, 110, 110],
    )
    summary_table.setStyle(_header_table_style("#0d6efd"))
    story.extend([summary_table, Spacer(1, 16), Paragraph("Maintenance Alert Summary", heading_style)])

    alert_table = Table(
        [
            ["Overdue", "Due Today", "Due Within 7 Days"],
            [
                str(summary["overdue_count"]),
                str(summary["today_count"]),
                str(summary["soon_count"]),
            ],
        ],
        colWidths=[260, 260, 260],
    )
    alert_table.setStyle(_header_table_style("#ffc107"))
    story.extend([alert_table, Spacer(1, 18), Paragraph("Equipment Details", heading_style)])

    if equipment_list:
        equipment_data = [["ID", "Equipment", "Department", "Status", "Maintenance Date", "Notes"]]
        for equipment in equipment_list:
            eq_id, eq_name, dept, status, m_date, notes = _equipment_row_values(equipment)
            equipment_data.append(
                [
                    _cell(eq_id, cell_style),
                    _cell(eq_name, cell_style),
                    _cell(dept, cell_style),
                    _cell(status, cell_style),
                    _cell(m_date, cell_style),
                    _cell(notes, cell_style),
                ]
            )
        equipment_table = Table(
            equipment_data,
            repeatRows=1,
            colWidths=[70, 150, 120, 90, 105, 245],
        )
        equipment_table.setStyle(_data_table_style())
        story.append(equipment_table)
    else:
        story.append(Paragraph("No equipment records available.", normal_style))

    story.extend([Spacer(1, 18), Paragraph("Maintenance History", heading_style)])

    if maintenance_history:
        history_data = [["#", "Equipment", "Equipment ID", "Date", "Notes"]]
        for index, record in enumerate(maintenance_history, start=1):
            eq_name, eq_code, m_date, notes = _history_row_values(record)
            history_data.append(
                [
                    str(index),
                    _cell(eq_name, cell_style),
                    _cell(eq_code, cell_style),
                    _cell(m_date, cell_style),
                    _cell(notes, cell_style),
                ]
            )
        history_table = Table(
            history_data,
            repeatRows=1,
            colWidths=[40, 180, 110, 100, 350],
        )
        history_table.setStyle(_data_table_style())
        story.append(history_table)
    else:
        story.append(Paragraph("No maintenance history available.", normal_style))

    canvas_cls = make_numbered_canvas(
        hosp_name,
        "Executive Asset & Maintenance Summary Report",
        generated_at,
    )
    document.build(story, canvasmaker=canvas_cls)
    buffer.seek(0)
    return buffer


def build_tabular_report_pdf(report_data):
    """Generate a professionally formatted PDF for any of the 14 MedTrack reports."""
    buffer = BytesIO()
    hosp = report_data["hospital"]
    defn = report_data["definition"]
    generated_at = report_data["generated_at"]

    document = SimpleDocTemplate(
        buffer,
        pagesize=landscape(A4),
        rightMargin=28,
        leftMargin=28,
        topMargin=36,
        bottomMargin=38,
    )

    styles = getSampleStyleSheet()
    banner_title = styles["Title"].clone("RepBannerTitle")
    banner_title.alignment = TA_LEFT
    banner_title.fontSize = 15
    banner_title.leading = 18
    banner_title.textColor = colors.HexColor("#0d6efd")

    sub_style = styles["BodyText"].clone("RepSub")
    sub_style.fontSize = 8.5
    sub_style.leading = 11

    cell_left = styles["BodyText"].clone("RepCellL")
    cell_left.fontSize = 7.5
    cell_left.leading = 9.5
    cell_left.alignment = TA_LEFT

    cell_right = cell_left.clone("RepCellR")
    cell_right.alignment = TA_RIGHT

    cell_center = cell_left.clone("RepCellC")
    cell_center.alignment = TA_CENTER

    header_cell = styles["BodyText"].clone("RepHeaderCell")
    header_cell.fontSize = 7.8
    header_cell.leading = 9.5
    header_cell.textColor = colors.white
    header_cell.fontName = "Helvetica-Bold"

    contact_line = " | ".join(
        p for p in [hosp.get("full_address"), hosp.get("phone"), hosp.get("email")] if p
    )
    meta_rows = [
        [
            Paragraph(f"<b>{escape(hosp['name'])}</b> ({escape(hosp['code'])})", sub_style),
            Paragraph(f"<b>Report Date:</b> {escape(generated_at)}", sub_style),
        ],
        [
            Paragraph(escape(contact_line or "Smart Hospital Asset Tracking System"), sub_style),
            Paragraph(f"<b>Generated By:</b> {escape(report_data['generated_by'])}", sub_style),
        ],
        [
            Paragraph(f"<b>Active Filters:</b> {escape(report_data['filter_summary'])}", sub_style),
            Paragraph(
                f"<b>Records:</b> {len(report_data['rows'])}"
                + (" | <b>Confidential</b>" if defn.get("is_sensitive") else ""),
                sub_style,
            ),
        ],
    ]
    meta_table = Table(meta_rows, colWidths=[500, 280])
    meta_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#f8f9fa")),
                ("BOX", (0, 0), (-1, -1), 0.75, colors.HexColor("#dee2e6")),
                ("INNERGRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#e9ecef")),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                ("LEFTPADDING", (0, 0), (-1, -1), 6),
                ("RIGHTPADDING", (0, 0), (-1, -1), 6),
            ]
        )
    )

    story = [
        Paragraph(escape(defn["title"]), banner_title),
        Paragraph(escape(defn["description"]), sub_style),
        Spacer(1, 6),
        meta_table,
        Spacer(1, 10),
    ]

    # KPI summary row
    kpis = report_data.get("kpis") or []
    if kpis:
        kpi_width = 780.0 / len(kpis)
        kpi_headers = [_cell(label, header_cell) for label, _, _ in kpis]
        kpi_values = [str(val) for _, val, _ in kpis]
        kpi_table = Table([kpi_headers, kpi_values], colWidths=[kpi_width] * len(kpis))
        kpi_table.setStyle(_header_table_style("#198754"))
        story.extend([kpi_table, Spacer(1, 12)])

    columns = report_data["columns"]
    rows = report_data["rows"]
    totals_row = report_data.get("totals_row")

    if rows:
        total_w = sum(c["pdf_width"] for c in columns) or 1
        scale = 780.0 / float(total_w)
        col_widths = [c["pdf_width"] * scale for c in columns]

        table_data = [[Paragraph(escape(c["label"]), header_cell) for c in columns]]
        for row in rows:
            pdf_row = []
            for col in columns:
                val = row.get(col["key"], "-")
                if col.get("is_currency") and val not in {None, "", "-"}:
                    val = f"${val}"
                style = cell_right if col["align"] == "right" else (cell_center if col["align"] == "center" else cell_left)
                pdf_row.append(_cell(val, style))
            table_data.append(pdf_row)

        if totals_row:
            tot_pdf = []
            for col in columns:
                val = totals_row.get(col["key"], "")
                if col.get("is_currency") and val not in {None, "", "-"}:
                    val = f"${val}"
                style = cell_right if col["align"] == "right" else cell_left
                tot_pdf.append(_cell(val, style))
            table_data.append(tot_pdf)

        data_table = Table(table_data, colWidths=col_widths, repeatRows=1)
        data_table.setStyle(_data_table_style(has_totals=bool(totals_row)))
        story.append(data_table)
    else:
        story.append(Paragraph("No records matched the selected filters within your authorized scope.", sub_style))

    canvas_cls = make_numbered_canvas(
        f"{hosp['name']} ({hosp['code']})",
        defn["title"],
        generated_at,
    )
    document.build(story, canvasmaker=canvas_cls)
    buffer.seek(0)
    return buffer
