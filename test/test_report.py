"""Tests for scanner.report output writers."""

import csv
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from scanner import report  # noqa: E402


class CsvTests(unittest.TestCase):
    def test_writes_union_of_keys(self):
        rows = [{"a": 1, "b": 2}, {"a": 3, "c": 4}]
        fh = tempfile.NamedTemporaryFile(
            "w", suffix=".csv", delete=False, encoding="utf-8"
        )
        fh.close()
        self.addCleanup(os.unlink, fh.name)
        report.write_csv(rows, fh.name)
        with open(fh.name, newline="", encoding="utf-8") as f:
            data = list(csv.DictReader(f))
        self.assertEqual(data[0]["a"], "1")
        self.assertEqual(data[1]["c"], "4")


class WorkbookTests(unittest.TestCase):
    def test_writes_multi_sheet_xlsx(self):
        try:
            import openpyxl  # noqa: F401
        except ImportError:
            self.skipTest("openpyxl not installed")

        sheets = {
            "Workspaces": [{"WorkspaceName": "Finance", "HasOwner": True}],
            "Gateways": [{"GatewayId": "gw-a", "DatasourceCount": 3}],
        }
        fh = tempfile.NamedTemporaryFile(suffix=".xlsx", delete=False)
        fh.close()
        self.addCleanup(os.unlink, fh.name)
        report.write_workbook(sheets, fh.name)

        from openpyxl import load_workbook

        wb = load_workbook(fh.name)
        self.assertEqual(wb.sheetnames, ["Workspaces", "Gateways"])
        ws = wb["Workspaces"]
        self.assertEqual(ws["A1"].value, "WorkspaceName")
        # bool rendered as Yes/No
        self.assertEqual(ws["B2"].value, "Yes")


if __name__ == "__main__":
    unittest.main()
