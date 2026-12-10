"""Tests for scanner.classify pure rules."""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from scanner import classify  # noqa: E402


class DatasourceCategoryTests(unittest.TestCase):
    def test_known_categories(self):
        self.assertEqual(classify.categorize_datasource("Sql"), "SQL Server")
        self.assertEqual(classify.categorize_datasource("Oracle"), "Oracle")
        self.assertEqual(classify.categorize_datasource("Snowflake"), "Snowflake")
        self.assertEqual(classify.categorize_datasource("SharePointList"), "SharePoint")
        self.assertEqual(classify.categorize_datasource("File"), "Files")
        self.assertEqual(
            classify.categorize_datasource("AnalysisServices"), "Analysis Services"
        )
        self.assertEqual(classify.categorize_datasource("OneLake"), "Fabric / OneLake")

    def test_unknown_and_none(self):
        self.assertEqual(classify.categorize_datasource("Extension"), "Other")
        self.assertEqual(classify.categorize_datasource(None), "Other")


class ModelTypeTests(unittest.TestCase):
    def test_import(self):
        self.assertEqual(classify.classify_model_type("PbixInImportMode", "Abf"), "Import")

    def test_directquery(self):
        self.assertEqual(
            classify.classify_model_type("InDirectQueryMode", "DirectQuery"),
            "DirectQuery",
        )

    def test_composite(self):
        self.assertEqual(
            classify.classify_model_type("PbixInCompositeMode", "Dual"), "Composite"
        )

    def test_direct_lake(self):
        self.assertEqual(classify.classify_model_type(None, "DirectLake"), "Direct Lake")

    def test_unknown(self):
        self.assertEqual(classify.classify_model_type(None, None), "Unknown")

    def test_thin_report(self):
        self.assertTrue(classify.is_thin_report({"datasetWorkspaceId": "b"}, "a"))
        self.assertFalse(classify.is_thin_report({"datasetWorkspaceId": "a"}, "a"))
        self.assertFalse(classify.is_thin_report({}, "a"))


class GatewayTypeTests(unittest.TestCase):
    def test_enterprise(self):
        self.assertEqual(
            classify.classify_gateway_type("gw", "OnPremises", "Sql"), "Enterprise"
        )
        self.assertEqual(
            classify.classify_gateway_type("gw", "Resource", "Sql"), "Enterprise"
        )

    def test_personal(self):
        self.assertEqual(
            classify.classify_gateway_type("gw", "OnPremisesPersonal", "Sql"),
            "Personal",
        )
        self.assertEqual(
            classify.classify_gateway_type(
                "gw", "OnPremisesGatewayPersonal", "Sql"
            ),
            "Personal",
        )

    def test_vnet(self):
        self.assertEqual(
            classify.classify_gateway_type("gw", "VirtualNetwork", "Sql"),
            "Virtual Network",
        )

    def test_cloud_connection(self):
        self.assertEqual(
            classify.classify_gateway_type("gw", None, "Extension"), "Cloud connection"
        )
        self.assertEqual(
            classify.classify_gateway_type("gw", "ShareableCloud", "Sql"),
            "Cloud connection",
        )

    def test_no_gateway(self):
        self.assertEqual(
            classify.classify_gateway_type(None, None, "Sql"), "No gateway required"
        )

    def test_unresolved(self):
        self.assertEqual(classify.classify_gateway_type("gw", None, "Sql"), "Unknown")


class GatewayRequiredTests(unittest.TestCase):
    def test_required_when_onprem(self):
        self.assertTrue(classify.gateway_required(["Enterprise", "Cloud connection"]))
        self.assertTrue(classify.gateway_required(["Personal"]))

    def test_not_required_for_cloud_only(self):
        self.assertFalse(classify.gateway_required(["Cloud connection", "Virtual Network"]))

    def test_personal_dependency(self):
        self.assertTrue(classify.has_personal_gateway(["Personal", "Enterprise"]))
        self.assertFalse(classify.has_personal_gateway(["Enterprise"]))


class LifecycleTests(unittest.TestCase):
    def test_orphaned_no_owner(self):
        self.assertEqual(
            classify.classify_lifecycle(
                state="Active", has_owner=False, owner_active=None,
                item_count=3, is_duplicate_name=False,
            ),
            "Orphaned",
        )

    def test_retirement_empty(self):
        self.assertEqual(
            classify.classify_lifecycle(
                state="Active", has_owner=True, owner_active=True,
                item_count=0, is_duplicate_name=False,
            ),
            "Retirement candidate",
        )

    def test_retirement_owner_inactive(self):
        self.assertEqual(
            classify.classify_lifecycle(
                state="Active", has_owner=True, owner_active=False,
                item_count=5, is_duplicate_name=False,
            ),
            "Retirement candidate",
        )

    def test_duplicated(self):
        self.assertEqual(
            classify.classify_lifecycle(
                state="Active", has_owner=True, owner_active=True,
                item_count=5, is_duplicate_name=True,
            ),
            "Duplicated",
        )

    def test_active(self):
        self.assertEqual(
            classify.classify_lifecycle(
                state="Active", has_owner=True, owner_active=None,
                item_count=5, is_duplicate_name=False,
            ),
            "Active",
        )


class ReadinessTests(unittest.TestCase):
    def test_controls_and_score(self):
        controls = classify.readiness_controls(
            has_owner=True,
            owner_active=True,
            has_security_group=True,
            on_dedicated_capacity=True,
            personal_gateway_dependency=False,
            has_project_guid=True,
            has_misconfigured_datasource=False,
        )
        self.assertTrue(all(controls.values()))
        self.assertEqual(classify.readiness_score(controls), "7/7")

    def test_owner_active_unknown_fails_control(self):
        controls = classify.readiness_controls(
            has_owner=True,
            owner_active=None,
            has_security_group=False,
            on_dedicated_capacity=False,
            personal_gateway_dependency=True,
            has_project_guid=False,
            has_misconfigured_datasource=True,
        )
        self.assertFalse(controls["OwnerActive"])
        self.assertFalse(controls["NoPersonalGatewayDependency"])
        self.assertEqual(classify.readiness_score(controls), "1/7")


if __name__ == "__main__":
    unittest.main()
