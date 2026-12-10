"""Tests for scanner.extract transforms."""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from scanner import enrich, extract  # noqa: E402
from test.fixtures import (  # noqa: E402
    FABRIC_CONNECTIONS,
    GATEWAY_TYPE_INDEX,
    PERSONAL_WS_ID,
    SAMPLE_SCAN_RESULT,
)

SCANS = [SAMPLE_SCAN_RESULT]


class DatasourceRowTests(unittest.TestCase):
    def setUp(self):
        self.connection_index = enrich.build_connection_index(FABRIC_CONNECTIONS)
        self.rows = extract.extract_datasource_rows(
            SAMPLE_SCAN_RESULT, GATEWAY_TYPE_INDEX, self.connection_index
        )

    def test_gateway_type_classified(self):
        sql = [r for r in self.rows if r["DatasourceId"] == "ds-sql-onprem"][0]
        self.assertEqual(sql["GatewayType"], "Enterprise")
        self.assertEqual(sql["DatasourceCategory"], "SQL Server")

    def test_personal_gateway_row(self):
        ora = [r for r in self.rows if r["DatasourceId"] == "ds-oracle-bad"][0]
        self.assertEqual(ora["GatewayType"], "Personal")
        self.assertTrue(ora["Misconfigured"])

    def test_cloud_row_no_gateway(self):
        blob = [r for r in self.rows if r["DatasourceId"] == "ds-cloud-blob"][0]
        self.assertEqual(blob["GatewayType"], "No gateway required")
        self.assertIsNone(blob["GatewayId"])

    def test_reports_excluded_from_datasource_rows(self):
        self.assertNotIn("Report", {r["ItemType"] for r in self.rows})

    def test_connection_name_joined_by_datasource_id(self):
        sql = [r for r in self.rows if r["DatasourceId"] == "ds-sql-onprem"][0]
        self.assertEqual(sql["ConnectionName"], "Finance SQL via Enterprise Gateway")
        self.assertEqual(sql["ConnectionNameStatus"], "Named")
        self.assertEqual(sql["ConnectivityType"], "OnPremisesGateway")

    def test_unmatched_connection_is_explicit(self):
        blob = [r for r in self.rows if r["DatasourceId"] == "ds-cloud-blob"][0]
        self.assertIsNone(blob["ConnectionName"])
        self.assertEqual(blob["ConnectionNameStatus"], "NotVisibleOrUnmatched")


class ItemRowTests(unittest.TestCase):
    def test_covers_all_item_types(self):
        rows = extract.extract_item_rows(SCANS)
        types = {r["ItemType"] for r in rows}
        self.assertEqual(
            types, {"Report", "SemanticModel", "Dataflow", "Datamart"}
        )

    def test_dataflow_object_id(self):
        rows = extract.extract_item_rows(SCANS)
        df = [r for r in rows if r["ItemType"] == "Dataflow"][0]
        self.assertEqual(df["ItemId"], "bbbb2222-0000-0000-0000-000000000002")

    def test_thin_report_flagged(self):
        rows = extract.extract_item_rows(SCANS)
        reports = {r["ItemName"]: r for r in rows if r["ItemType"] == "Report"}
        self.assertTrue(reports["Thin Report"]["IsThinReport"])
        self.assertFalse(reports["Revenue Report"]["IsThinReport"])


class SemanticModelTests(unittest.TestCase):
    def test_model_type_and_gateway_aggregation(self):
        connection_index = enrich.build_connection_index(FABRIC_CONNECTIONS)
        rows = extract.extract_semantic_model_rows(
            SCANS, GATEWAY_TYPE_INDEX, connection_index
        )
        revenue = [r for r in rows if r["ModelName"] == "Revenue"][0]
        self.assertEqual(revenue["ModelType"], "Import")
        self.assertTrue(revenue["GatewayRequired"])
        self.assertTrue(revenue["PersonalGatewayDependency"])
        self.assertEqual(revenue["DatasourceCount"], 3)
        self.assertEqual(
            revenue["ConnectionNames"], "Finance SQL via Enterprise Gateway"
        )
        self.assertIn("Unnamed", revenue["ConnectionNameStatuses"])
        self.assertIn("NotVisibleOrUnmatched", revenue["ConnectionNameStatuses"])


class PrincipalTests(unittest.TestCase):
    def test_owner_and_group_extraction(self):
        ws = SAMPLE_SCAN_RESULT["workspaces"][0]
        principals = extract.extract_workspace_principals(ws)
        self.assertEqual(len(principals["owners"]), 1)
        self.assertEqual(principals["owners"][0]["identifier"], "john@contoso.com")
        self.assertEqual(len(principals["groups"]), 1)
        self.assertEqual(principals["groups"][0]["id"], "group-guid-abc")


class FabricItemsTests(unittest.TestCase):
    FABRIC_ITEMS = [
        {
            "id": "lake-1",
            "type": "Lakehouse",
            "displayName": "SalesLake",
            "workspaceId": "11111111-1111-1111-1111-111111111111",
        },
        {
            "id": "aaaa1111-0000-0000-0000-000000000001",
            "type": "SemanticModel",
            "displayName": "Revenue",
            "workspaceId": "11111111-1111-1111-1111-111111111111",
        },
    ]

    def test_native_items_merged_and_deduped(self):
        rows = extract.extract_item_rows(SCANS, self.FABRIC_ITEMS)
        lake = [r for r in rows if r["ItemId"] == "lake-1"]
        self.assertEqual(len(lake), 1)
        self.assertEqual(lake[0]["ItemType"], "Lakehouse")
        self.assertEqual(lake[0]["Source"], "FabricAdminItems")
        dupes = [
            r for r in rows if r["ItemId"] == "aaaa1111-0000-0000-0000-000000000001"
        ]
        self.assertEqual(len(dupes), 1)
        self.assertEqual(dupes[0]["Source"], "Scan")

    def test_native_count_in_workspace_summary(self):
        records = extract.build_workspace_summary(SCANS, fabric_items=self.FABRIC_ITEMS)
        fin = {r["WorkspaceName"]: r for r in records}["Finance"]
        self.assertEqual(fin["FabricNativeItemCount"], 1)
        self.assertEqual(fin["ItemCount"], 4)


class WorkspaceSummaryTests(unittest.TestCase):
    def _by_name(self, records):
        return {r["WorkspaceName"]: r for r in records}

    def test_owner_group_and_readiness(self):
        records = extract.build_workspace_summary(
            SCANS,
            gateway_type_index=GATEWAY_TYPE_INDEX,
            project_map={"finance": "proj-123"},
        )
        rec = self._by_name(records)
        fin = rec["Finance"]
        self.assertEqual(fin["Owners"], "john@contoso.com")
        self.assertEqual(fin["SecurityGroups"], "group-guid-abc")
        self.assertEqual(fin["ProjectGuid"], "proj-123")
        self.assertTrue(fin["PersonalGatewayDependency"])
        self.assertTrue(fin["HasOwner"])
        self.assertFalse(fin["NoPersonalGatewayDependency"])
        # owner active unknown (no graph) -> OwnerActive control False
        self.assertEqual(fin["OwnerActive"], "Unknown")

    def test_personal_workspace_orphaned(self):
        records = extract.build_workspace_summary(SCANS)
        rec = self._by_name(records)
        personal = rec["Personal"]
        self.assertEqual(personal["Owners"], "")
        self.assertEqual(personal["LifecycleStatus"], "Orphaned")
        self.assertFalse(personal["HasOwner"])
        # Personal workspace has one thin report (points to a remote workspace).
        self.assertEqual(personal["ThinReportCount"], 1)

    def test_group_name_map_applied(self):
        records = extract.build_workspace_summary(
            SCANS, group_name_map={"group-guid-abc": "Finance-BI-Users"}
        )
        fin = {r["WorkspaceName"]: r for r in records}["Finance"]
        self.assertEqual(fin["SecurityGroups"], "Finance-BI-Users")

    def test_owner_active_from_graph(self):
        records = extract.build_workspace_summary(
            SCANS, owner_active_map={"john@contoso.com": True}
        )
        fin = {r["WorkspaceName"]: r for r in records}["Finance"]
        self.assertEqual(fin["OwnerActive"], "Yes")
        self.assertTrue(fin["OwnerActive"])  # string 'Yes' is truthy; sanity


class RedactionTests(unittest.TestCase):
    def test_redact_is_deterministic_and_pseudonymous(self):
        a = extract.redact("john@contoso.com", True)
        b = extract.redact("john@contoso.com", True)
        self.assertEqual(a, b)
        self.assertTrue(a.startswith("anon:"))
        self.assertNotIn("john", a)
        # disabled -> passthrough
        self.assertEqual(extract.redact("john@contoso.com", False), "john@contoso.com")

    def test_workspace_owners_redacted(self):
        records = extract.build_workspace_summary(SCANS, redact_pii=True)
        fin = {r["WorkspaceName"]: r for r in records}["Finance"]
        self.assertTrue(fin["Owners"].startswith("anon:"))
        self.assertNotIn("john@contoso.com", fin["Owners"])

    def test_item_configured_by_redacted(self):
        rows = extract.extract_item_rows(SCANS, redact_pii=True)
        dataset = [r for r in rows if r["ItemType"] == "SemanticModel"][0]
        self.assertTrue(dataset["ConfiguredBy"].startswith("anon:"))


if __name__ == "__main__":
    unittest.main()
