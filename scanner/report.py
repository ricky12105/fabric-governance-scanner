"""Output writers: multi-tab Excel workbook (primary) and CSV (fallback)."""

from __future__ import annotations

import csv
import logging
from typing import Any, Dict, List, Sequence

logger = logging.getLogger("gateway_scanner")


def _fieldnames(rows: Sequence[Dict[str, Any]]) -> List[str]:
    fields: List[str] = []
    for row in rows:
        for key in row:
            if key not in fields:
                fields.append(key)
    return fields


def write_csv(rows: Sequence[Dict[str, Any]], path: str) -> None:
    rows = list(rows)
    fieldnames = _fieldnames(rows)
    with open(path, "w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)
    logger.info("Wrote %d rows to %s", len(rows), path)


def write_workbook(sheets: Dict[str, Sequence[Dict[str, Any]]], path: str) -> None:
    """Write named sheets to a single .xlsx workbook.

    Each sheet is a list of uniform-ish dict rows; the header is the union of
    keys across that sheet's rows. Requires openpyxl.
    """
    from openpyxl import Workbook
    from openpyxl.styles import Font
    from openpyxl.utils import get_column_letter

    wb = Workbook()
    wb.remove(wb.active)  # drop the default empty sheet

    for sheet_name, rows in sheets.items():
        rows = list(rows)
        ws = wb.create_sheet(title=sheet_name[:31])  # Excel 31-char limit
        fieldnames = _fieldnames(rows)
        if not fieldnames:
            ws.append(["(no data)"])
            continue

        ws.append(fieldnames)
        for cell in ws[1]:
            cell.font = Font(bold=True)
        ws.freeze_panes = "A2"

        for row in rows:
            ws.append([_cell(row.get(f)) for f in fieldnames])

        # Reasonable column widths based on header + sampled values.
        for col_idx, name in enumerate(fieldnames, start=1):
            sample = [str(name)] + [
                str(r.get(name, "")) for r in rows[:200]
            ]
            width = min(60, max(10, max(len(s) for s in sample) + 2))
            ws.column_dimensions[get_column_letter(col_idx)].width = width

    wb.save(path)
    logger.info("Wrote workbook with %d sheets to %s", len(sheets), path)


def _cell(value: Any) -> Any:
    if isinstance(value, bool):
        return "Yes" if value else "No"
    return value
