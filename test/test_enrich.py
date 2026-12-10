"""Tests for scanner.enrich (project map, gateway/type resolution, graph maps)."""

import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from scanner import api, enrich, extract  # noqa: E402
from test.fixtures import FABRIC_CONNECTIONS, SAMPLE_SCAN_RESULT  # noqa: E402


class ProjectMapTests(unittest.TestCase):
    def _write(self, text):
        fh = tempfile.NamedTemporaryFile(
            "w", suffix=".csv", delete=False, encoding="utf-8"
        )
        fh.write(text)
        fh.close()
        self.addCleanup(os.unlink, fh.name)
        return fh.name

    def test_maps_by_id_and_name(self):
        path = self._write(
            "WorkspaceId,WorkspaceName,ProjectGuid\n"
            "11111111-1111-1111-1111-111111111111,Finance,proj-123\n"
        )
        mapping = enrich.load_project_map(path)
        self.assertEqual(mapping["11111111-1111-1111-1111-111111111111"], "proj-123")
        self.assertEqual(mapping["finance"], "proj-123")

    def test_requires_guid_and_key_columns(self):
        path = self._write("Foo,Bar\n1,2\n")
        with self.assertRaises(ValueError):
            enrich.load_project_map(path)


class GatewayResolutionTests(unittest.TestCase):
    def test_type_index_prefers_get_gateway_then_fabric(self):
        with mock.patch.object(
            api,
            "get_gateway_details",
            side_effect=[{"type": "Resource"}, None],
        ), mock.patch.object(
            api,
            "list_fabric_gateways",
            return_value={"gw-b": {"type": "VirtualNetwork", "name": "VNet1"}},
        ):
            idx = enrich.build_gateway_type_index(mock.Mock(), ["gw-a", "gw-b"])
        self.assertEqual(idx["gw-a"], "Resource")
        self.assertEqual(idx["gw-b"], "VirtualNetwork")

    def test_collect_gateway_ids(self):
        rows = extract.merge_datasource_rows([SAMPLE_SCAN_RESULT])
        ids = enrich.collect_gateway_ids(rows)
        self.assertIn("gw-aaaa-0000", ids)
        self.assertIn("gw-bbbb-1111", ids)

    def test_enrich_gateway_summary_adds_name(self):
        rows = [{"GatewayId": "gw-a", "DatasourceCount": 1}]
        enriched = enrich.enrich_gateway_summary(rows, {"gw-a": "OnPrem-Prod"})
        self.assertEqual(enriched[0]["GatewayName"], "OnPrem-Prod")


class ConnectionEnrichmentTests(unittest.TestCase):
    def test_connection_index_preserves_name_and_unnamed_status(self):
        index = enrich.build_connection_index(FABRIC_CONNECTIONS)
        self.assertEqual(
            index["ds-sql-onprem"]["ConnectionName"],
            "Finance SQL via Enterprise Gateway",
        )
        self.assertEqual(index["ds-sql-onprem"]["ConnectionNameStatus"], "Named")
        self.assertIsNone(index["ds-oracle-bad"]["ConnectionName"])
        self.assertEqual(index["ds-oracle-bad"]["ConnectionNameStatus"], "Unnamed")
        self.assertEqual(
            index["ds-oracle-bad"]["ConnectivityType"],
            "OnPremisesGatewayPersonal",
        )

    def test_connection_rows_include_scan_reference_counts(self):
        index = enrich.build_connection_index(FABRIC_CONNECTIONS)
        datasource_rows = extract.merge_datasource_rows(
            [SAMPLE_SCAN_RESULT], connection_index=index
        )
        rows = {
            row["ConnectionId"]: row
            for row in enrich.build_connection_rows(FABRIC_CONNECTIONS, datasource_rows)
        }
        self.assertTrue(rows["ds-sql-onprem"]["ReferencedByScannedItem"])
        self.assertEqual(rows["ds-sql-onprem"]["ReferenceCount"], 3)
        self.assertEqual(rows["ds-sql-onprem"]["SemanticModelCount"], 1)
        self.assertEqual(rows["ds-sql-onprem"]["WorkspaceCount"], 2)


class GraphMapTests(unittest.TestCase):
    def test_build_graph_maps(self):
        with mock.patch.object(
            api, "graph_get_users_active", return_value={"john@contoso.com": True}
        ), mock.patch.object(
            api, "graph_get_group_names", return_value={"group-guid-abc": "Finance-BI"}
        ):
            active, names = enrich.build_graph_maps(mock.Mock(), [SAMPLE_SCAN_RESULT])
        self.assertEqual(active["john@contoso.com"], True)
        self.assertEqual(names["group-guid-abc"], "Finance-BI")


if __name__ == "__main__":
    unittest.main()
