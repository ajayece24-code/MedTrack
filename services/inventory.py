"""Transaction-safe hospital inventory stock engine, CSV export, and ReportLab PDF reports."""

import csv
from datetime import datetime
from decimal import Decimal
from io import BytesIO, StringIO
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4, landscape
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from extensions import db
from models import InventoryItem, InventoryTransaction


class NegativeStockError(ValueError):
    """Raised when a stock mutation would drive inventory below zero without authorization."""


def _csv_safe(val):
    if val is None:
        return ""
    text = str(val)
    if text and text[0] in {"=", "+", "-", "@", "\t", "\r"}:
        return "'" + text
    return text


def apply_stock_transaction(
    item_id,
    actor_user,
    transaction_type,
    quantity_change,
    *,
    unit_price=None,
    vendor_id=None,
    from_department_id=None,
    to_department_id=None,
    work_order_id=None,
    reference_number=None,
    notes=None,
    new_expiry_date=None,
    allow_negative_rule=False,
    has_override_permission=False,
    override_reason=None,
):
    """Atomically lock an inventory item, enforce negative-stock rules, update stock, and log ledger."""
    query = db.select(InventoryItem).filter_by(id=item_id)
    if db.engine.dialect.name != "sqlite":
        query = query.with_for_update()
    item = db.session.execute(query).scalar_one_or_none()
    if item is None:
        raise LookupError("Inventory item not found.")

    qty_before = int(item.quantity or 0)
    delta = int(quantity_change)
    qty_after = qty_before + delta

    if qty_after < 0:
        if not (allow_negative_rule and has_override_permission and (override_reason or "").strip()):
            raise NegativeStockError(
                f"Insufficient stock for '{item.sku}' ({item.name}): "
                f"available {qty_before} {item.unit}(s), requested change {delta}."
            )

    item.quantity = qty_after
    if transaction_type == "Purchase":
        if unit_price is not None:
            item.purchase_price = unit_price
        if vendor_id is not None:
            item.vendor_id = vendor_id
        if new_expiry_date is not None:
            item.expiry_date = new_expiry_date
    elif transaction_type == "Movement" and to_department_id is not None:
        item.department_id = to_department_id

    txn_notes = notes
    if qty_after < 0 and override_reason:
        prefix = f"[Authorized negative stock override: {override_reason.strip()}]"
        txn_notes = f"{prefix} {notes}".strip() if notes else prefix

    txn = InventoryTransaction(
        inventory_item_id=item.id,
        hospital_id=item.hospital_id,
        performed_by_user_id=actor_user.id if actor_user else None,
        vendor_id=vendor_id or item.vendor_id,
        from_department_id=from_department_id,
        to_department_id=to_department_id,
        work_order_id=work_order_id,
        transaction_type=transaction_type,
        quantity_change=delta,
        quantity_before=qty_before,
        quantity_after=qty_after,
        unit_price=unit_price if unit_price is not None else item.purchase_price,
        reference_number=reference_number,
        notes=txn_notes,
    )
    db.session.add(txn)
    db.session.flush()
    return item, txn


def compute_inventory_summary(items, alerts):
    """Compute aggregate counts and total stock valuation for inventory reports."""
    total_units = sum(max(int(it.quantity or 0), 0) for it in items)
    total_value = sum(
        (
            (Decimal(it.quantity or 0) * Decimal(it.purchase_price or 0))
            for it in items
            if (it.quantity or 0) > 0 and it.purchase_price is not None
        ),
        Decimal("0.00"),
    )
    return {
        "total_items": len(items),
        "total_units": total_units,
        "total_value": total_value.quantize(Decimal("0.01")),
        "low_stock_count": len(alerts.get("low_stock", [])),
        "expired_count": len(alerts.get("expired", [])),
        "expiring_soon_count": len(alerts.get("expiring_soon", [])),
    }


def export_inventory_csv(items):
    """Export scoped inventory records as formula-safe UTF-8 CSV."""
    buf = StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        [
            "Item ID",
            "Item Name",
            "Category",
            "Quantity",
            "Unit",
            "Department",
            "Minimum Stock",
            "Reorder Level",
            "Supplier",
            "Purchase Price",
            "Expiry Date",
        ]
    )
    for it in items:
        writer.writerow(
            [
                _csv_safe(it.sku),
                _csv_safe(it.name),
                _csv_safe(it.category or ""),
                it.quantity,
                _csv_safe(it.unit),
                _csv_safe(it.department.name if it.department else ""),
                it.minimum_stock,
                it.reorder_level,
                _csv_safe(it.vendor.name if it.vendor else ""),
                f"{it.purchase_price:.2f}" if it.purchase_price is not None else "",
                it.expiry_date.isoformat() if it.expiry_date else "",
            ]
        )
    out = BytesIO(buf.getvalue().encode("utf-8"))
    out.seek(0)
    return out


def _pdf_cell(text, style):
    return Paragraph(escape(str(text if text not in {None, ""} else "-")).replace("\n", "<br/>"), style)


def build_inventory_report_pdf(items, transactions, alerts, summary):
    """Generate a printable PDF inventory valuation, alert, and movement ledger report."""
    buf = BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=landscape(A4), rightMargin=28, leftMargin=28, topMargin=28, bottomMargin=28)
    styles = getSampleStyleSheet()
    title_style = styles["Title"]
    title_style.alignment = TA_CENTER
    heading_style = styles["Heading2"]
    cell_style = styles["BodyText"].clone("InvCell")
    cell_style.fontSize = 8
    cell_style.leading = 10

    story = [
        Paragraph("MedTrack Hospital Inventory &amp; Supplier Report", title_style),
        Paragraph(f"Generated on: {datetime.now().strftime('%Y-%m-%d %H:%M')}", cell_style),
        Spacer(1, 12),
    ]

    kpi_table = Table(
        [
            ["Total Items", "Total Units", "Stock Valuation", "Low Stock Alerts", "Expired", "Expiring Soon"],
            [
                str(summary["total_items"]),
                str(summary["total_units"]),
                f"${summary['total_value']:.2f}",
                str(summary["low_stock_count"]),
                str(summary["expired_count"]),
                str(summary["expiring_soon_count"]),
            ],
        ],
        colWidths=[110, 110, 130, 120, 110, 120],
    )
    kpi_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0d6efd")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("ALIGN", (0, 0), (-1, -1), "CENTER"),
                ("GRID", (0, 0), (-1, -1), 0.75, colors.grey),
                ("TOPPADDING", (0, 0), (-1, -1), 6),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
            ]
        )
    )
    story.extend([kpi_table, Spacer(1, 14), Paragraph("Inventory Stock Summary", heading_style)])

    grid_style = TableStyle(
        [
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0d6efd")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f6f9fc")]),
            ("TOPPADDING", (0, 0), (-1, -1), 5),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ]
    )

    if items:
        item_rows = [["Item ID", "Item Name", "Category", "Qty", "Min / Reorder", "Department", "Supplier", "Price", "Expiry"]]
        for it in items:
            item_rows.append(
                [
                    _pdf_cell(it.sku, cell_style),
                    _pdf_cell(it.name, cell_style),
                    _pdf_cell(it.category, cell_style),
                    _pdf_cell(f"{it.quantity} {it.unit}", cell_style),
                    _pdf_cell(f"{it.minimum_stock} / {it.reorder_level}", cell_style),
                    _pdf_cell(it.department.name if it.department else "-", cell_style),
                    _pdf_cell(it.vendor.name if it.vendor else "-", cell_style),
                    _pdf_cell(f"${it.purchase_price:.2f}" if it.purchase_price is not None else "-", cell_style),
                    _pdf_cell(it.expiry_date.isoformat() if it.expiry_date else "-", cell_style),
                ]
            )
        t_items = Table(item_rows, colWidths=[65, 130, 80, 60, 70, 90, 95, 55, 65], repeatRows=1)
        t_items.setStyle(grid_style)
        story.append(t_items)
    else:
        story.append(Paragraph("No inventory items in scope.", cell_style))

    story.extend([Spacer(1, 14), Paragraph("Recent Stock Transactions", heading_style)])
    if transactions:
        tx_rows = [["Date", "Item ID", "Type", "Delta", "Before -> After", "Ref #", "User", "Notes"]]
        for tx in transactions[:25]:
            tx_rows.append(
                [
                    _pdf_cell(tx.created_at.strftime("%Y-%m-%d %H:%M") if tx.created_at else "-", cell_style),
                    _pdf_cell(tx.inventory_item.sku if tx.inventory_item else str(tx.inventory_item_id), cell_style),
                    _pdf_cell(tx.transaction_type, cell_style),
                    _pdf_cell(f"{tx.quantity_change:+d}", cell_style),
                    _pdf_cell(f"{tx.quantity_before} -> {tx.quantity_after}", cell_style),
                    _pdf_cell(tx.reference_number, cell_style),
                    _pdf_cell(tx.performed_by_user.username if tx.performed_by_user else "System", cell_style),
                    _pdf_cell(tx.notes, cell_style),
                ]
            )
        t_tx = Table(tx_rows, colWidths=[85, 70, 70, 45, 75, 75, 70, 220], repeatRows=1)
        t_tx.setStyle(grid_style)
        story.append(t_tx)
    else:
        story.append(Paragraph("No stock transactions recorded yet.", cell_style))

    doc.build(story)
    buf.seek(0)
    return buf
