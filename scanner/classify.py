"""Pure classification rules (no I/O). Implements the spec's mapping tables."""

from __future__ import annotations

from typing import Any, Dict, Optional, Sequence


# ---------------------------------------------------------------------------
# #3 Data source category
# ---------------------------------------------------------------------------
_DATASOURCE_CATEGORY = {
    "sql": "SQL Server",
    "oracle": "Oracle",
    "snowflake": "Snowflake",
    "sharepoint": "SharePoint",
    "sharepointlist": "SharePoint",
    "analysisservices": "Analysis Services",
    "file": "Files",
    "folder": "Files",
    "excel": "Files",
    "csv": "Files",
    "onelake": "Fabric / OneLake",
    "lakehouse": "Fabric / OneLake",
    "warehouse": "Fabric / OneLake",
    "datawarehouse": "Fabric / OneLake",
}


def categorize_datasource(datasource_type: Optional[str]) -> str:
    """Map a raw datasourceType to a coarse category bucket."""
    if not datasource_type:
        return "Other"
    return _DATASOURCE_CATEGORY.get(datasource_type.strip().lower(), "Other")


# ---------------------------------------------------------------------------
# #2 Semantic model type
# ---------------------------------------------------------------------------
def classify_model_type(
    content_provider_type: Optional[str],
    target_storage_mode: Optional[str],
    *,
    has_tables: Optional[bool] = None,
) -> str:
    """Classify a semantic model's storage/connection type.

    Rules follow spec.md; ``Unknown`` is returned for unrecognized combinations
    so they can be surfaced and the mapping refined against real data.
    """
    cpt = (content_provider_type or "").lower()
    tsm = (target_storage_mode or "").lower()

    if "directlake" in tsm or "directlake" in cpt:
        return "Direct Lake"
    if "composite" in cpt:
        return "Composite"
    if "directquery" in cpt:
        return "DirectQuery"
    if "import" in cpt:
        return "Import"
    # targetStorageMode fallbacks when ContentProviderType is absent.
    if tsm in ("abf", "import"):
        return "Import"
    if tsm == "directquery":
        return "DirectQuery"
    if tsm in ("dual", "mixed"):
        return "Composite"
    return "Unknown"


def is_thin_report(report: Dict[str, Any], workspace_id: Optional[str]) -> bool:
    """A thin/live-connection report points to a dataset in another workspace."""
    ds_ws = report.get("datasetWorkspaceId")
    return bool(ds_ws) and ds_ws != workspace_id


# ---------------------------------------------------------------------------
# #5 Gateway type
# ---------------------------------------------------------------------------
_GATEWAY_TYPE_MAP = {
    "resource": "Enterprise",
    "onpremises": "Enterprise",
    "onpremisesgateway": "Enterprise",
    "personal": "Personal",
    "onpremisespersonal": "Personal",
    "onpremisesgatewaypersonal": "Personal",
    "virtualnetwork": "Virtual Network",
    "vnet": "Virtual Network",
    "virtualnetworkgateway": "Virtual Network",
    "streamingvirtualnetworkgateway": "Virtual Network",
    "shareablecloud": "Cloud connection",
    "personalcloud": "Cloud connection",
    "automatic": "Cloud connection",
    "none": "No gateway required",
}

ON_PREM_GATEWAY_TYPES = {"Enterprise", "Personal"}


def classify_gateway_type(
    gateway_id: Optional[str],
    resolved_type: Optional[str],
    datasource_type: Optional[str],
) -> str:
    """Classify a data source's gateway binding into a governance category."""
    if not gateway_id:
        return "No gateway required"
    if resolved_type:
        mapped = _GATEWAY_TYPE_MAP.get(resolved_type.strip().lower())
        if mapped:
            return mapped
    # Bound but unresolved. Cloud connections surface as Extension datasources.
    if (datasource_type or "").strip().lower() == "extension":
        return "Cloud connection"
    return "Unknown"


# ---------------------------------------------------------------------------
# #4 / #6 Gateway-required and personal dependency (per model)
# ---------------------------------------------------------------------------
# datasource categories that typically require an on-prem gateway when not cloud.
_ON_PREM_CAPABLE = {"SQL Server", "Oracle", "SharePoint", "Files", "Analysis Services"}


def gateway_required(gateway_categories: Sequence[str]) -> bool:
    """True if any bound gateway is an on-prem (Enterprise/Personal) type."""
    return any(cat in ON_PREM_GATEWAY_TYPES for cat in gateway_categories)


def has_personal_gateway(gateway_categories: Sequence[str]) -> bool:
    return "Personal" in gateway_categories


# ---------------------------------------------------------------------------
# #11 Lifecycle
# ---------------------------------------------------------------------------
def classify_lifecycle(
    *,
    state: Optional[str],
    has_owner: bool,
    owner_active: Optional[bool],
    item_count: int,
    is_duplicate_name: bool,
) -> str:
    """Pick the single most-severe lifecycle status.

    Severity: Orphaned > Retirement candidate > Duplicated > Inactive > Active.
    """
    if not has_owner or (state or "").lower() == "orphaned":
        return "Orphaned"
    if item_count == 0 or owner_active is False:
        return "Retirement candidate"
    if is_duplicate_name:
        return "Duplicated"
    if item_count == 0:
        return "Inactive"
    return "Active"


# ---------------------------------------------------------------------------
# #12 AI-readiness scorecard
# ---------------------------------------------------------------------------
READINESS_CONTROLS = (
    "HasOwner",
    "OwnerActive",
    "HasSecurityGroup",
    "OnDedicatedCapacity",
    "NoPersonalGatewayDependency",
    "HasProjectGuid",
    "NoMisconfiguredDatasource",
)


def readiness_controls(
    *,
    has_owner: bool,
    owner_active: Optional[bool],
    has_security_group: bool,
    on_dedicated_capacity: bool,
    personal_gateway_dependency: bool,
    has_project_guid: bool,
    has_misconfigured_datasource: bool,
) -> Dict[str, bool]:
    """Return each governance control as a boolean pass/fail."""
    return {
        "HasOwner": bool(has_owner),
        # Unknown (None) treated as not-passed but recorded distinctly upstream.
        "OwnerActive": owner_active is True,
        "HasSecurityGroup": bool(has_security_group),
        "OnDedicatedCapacity": bool(on_dedicated_capacity),
        "NoPersonalGatewayDependency": not personal_gateway_dependency,
        "HasProjectGuid": bool(has_project_guid),
        "NoMisconfiguredDatasource": not has_misconfigured_datasource,
    }


def readiness_score(controls: Dict[str, bool]) -> str:
    """Return a 'passed/total' score string over the known controls."""
    total = len(READINESS_CONTROLS)
    passed = sum(1 for c in READINESS_CONTROLS if controls.get(c))
    return f"{passed}/{total}"
