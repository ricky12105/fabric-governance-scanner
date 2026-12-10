"""Pure transforms from scan results to governance record sets. No I/O."""

from __future__ import annotations

import hashlib
import json
from collections import Counter
from typing import Any, Dict, Iterable, Iterator, List, Optional, Sequence

from . import classify

# Scan collection key -> singular item-type label.
ITEM_COLLECTIONS = {
    "reports": "Report",
    "dashboards": "Dashboard",
    "datasets": "SemanticModel",
    "dataflows": "Dataflow",
    "datamarts": "Datamart",
}


def redact(value: Optional[str], enabled: bool) -> Optional[str]:
    """Pseudonymize a principal value (UPN/email/id) for --no-pii output.

    Deterministic SHA-256 truncation preserves distinctness (counts/joins) while
    removing personally identifiable information from the report.
    """
    if not enabled or not value:
        return value
    digest = hashlib.sha256(str(value).encode("utf-8")).hexdigest()[:16]
    return f"anon:{digest}"


def iter_workspaces(scan_results: Iterable[Dict[str, Any]]) -> Iterator[Dict[str, Any]]:
    for result in scan_results:
        for workspace in result.get("workspaces") or []:
            yield workspace


def _capacity_type(workspace: Dict[str, Any]) -> str:
    return "Premium/Fabric" if workspace.get("isOnDedicatedCapacity") else "Pro/Shared"


def _item_id(item: Dict[str, Any]) -> Optional[str]:
    # datasets/datamarts/reports/dashboards use "id"; dataflows use "objectId".
    return item.get("id") or item.get("objectId")


def _item_name(item: Dict[str, Any]) -> Optional[str]:
    return item.get("name") or item.get("displayName")


# ---------------------------------------------------------------------------
# Datasource index and rows
# ---------------------------------------------------------------------------
def build_datasource_index(scan_result: Dict[str, Any]) -> Dict[str, Dict[str, Any]]:
    """Index top-level datasource instances by their datasourceId."""
    index: Dict[str, Dict[str, Any]] = {}
    for key, misconfigured in (
        ("datasourceInstances", False),
        ("misconfiguredDatasourceInstances", True),
    ):
        for ds in scan_result.get(key) or []:
            ds_id = ds.get("datasourceId")
            if not ds_id:
                continue
            entry = dict(ds)
            entry["misconfigured"] = misconfigured
            index[ds_id] = entry
    return index


def _iter_usages(item: Dict[str, Any]) -> Iterator[Dict[str, Any]]:
    for usage in item.get("datasourceUsages") or []:
        yield usage
    for usage in item.get("misconfiguredDatasourceUsages") or []:
        yield usage


def extract_datasource_rows(
    scan_result: Dict[str, Any],
    gateway_type_index: Optional[Dict[str, str]] = None,
    connection_index: Optional[Dict[str, Dict[str, Any]]] = None,
) -> List[Dict[str, Any]]:
    """One row per (item, datasource) usage, enriched with category + gateway type.

    ``gateway_type_index`` maps gatewayId -> resolved raw type (e.g. 'OnPremises');
    it is optional and only affects the derived GatewayType column.
    """
    gateway_type_index = gateway_type_index or {}
    connection_index = connection_index or {}
    index = build_datasource_index(scan_result)
    rows: List[Dict[str, Any]] = []

    for workspace in scan_result.get("workspaces") or []:
        ws_name = workspace.get("name")
        ws_id = workspace.get("id")
        capacity_type = _capacity_type(workspace)

        for collection, item_type in ITEM_COLLECTIONS.items():
            if collection in ("reports", "dashboards"):
                continue  # these don't carry datasource usages
            for item in workspace.get(collection) or []:
                item_name = _item_name(item)
                item_id = _item_id(item)

                seen: set = set()
                for usage in _iter_usages(item):
                    ds_id = usage.get("datasourceInstanceId")
                    if ds_id in seen:
                        continue
                    seen.add(ds_id)

                    ds = index.get(ds_id, {})
                    ds_type = ds.get("datasourceType")
                    fabric_connection = connection_index.get(ds_id, {})
                    gw_id = ds.get("gatewayId") or fabric_connection.get("GatewayId")
                    connection = ds.get("connectionDetails") or {}
                    connection_name = (
                        fabric_connection.get("ConnectionName") or ds.get("name")
                    )
                    if fabric_connection:
                        connection_name_status = fabric_connection.get(
                            "ConnectionNameStatus"
                        )
                    elif connection_name:
                        connection_name_status = "MetadataScanName"
                    else:
                        connection_name_status = "NotVisibleOrUnmatched"
                    rows.append(
                        {
                            "WorkspaceName": ws_name,
                            "WorkspaceId": ws_id,
                            "CapacityType": capacity_type,
                            "ItemType": item_type,
                            "ItemName": item_name,
                            "ItemId": item_id,
                            "DatasourceId": ds_id,
                            "DatasourceType": ds_type,
                            "DatasourceCategory": classify.categorize_datasource(ds_type),
                            "ConnectionId": ds_id,
                            "ConnectionName": connection_name,
                            "ConnectionNameStatus": connection_name_status,
                            "ConnectivityType": fabric_connection.get(
                                "ConnectivityType"
                            ),
                            "ConnectionPrivacyLevel": fabric_connection.get(
                                "PrivacyLevel"
                            ),
                            "ConnectionCredentialType": fabric_connection.get(
                                "CredentialType"
                            ),
                            "ConnectionRole": fabric_connection.get("ConnectionRole"),
                            "GatewayId": gw_id,
                            "GatewayType": classify.classify_gateway_type(
                                gw_id,
                                gateway_type_index.get(gw_id)
                                or fabric_connection.get("ConnectivityType"),
                                ds_type,
                            ),
                            "Misconfigured": ds.get("misconfigured", False),
                            "ConnectionServer": connection.get("server"),
                            "ConnectionDatabase": connection.get("database"),
                            "ConnectionUrl": connection.get("url"),
                            "ConnectionPath": connection.get("path"),
                            "ConnectionKind": connection.get("kind"),
                            "ConnectionDetails": json.dumps(connection)
                            if connection
                            else None,
                        }
                    )
    return rows


def merge_datasource_rows(
    scan_results: Iterable[Dict[str, Any]],
    gateway_type_index: Optional[Dict[str, str]] = None,
    connection_index: Optional[Dict[str, Dict[str, Any]]] = None,
) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    for result in scan_results:
        rows.extend(
            extract_datasource_rows(result, gateway_type_index, connection_index)
        )
    return rows


# ---------------------------------------------------------------------------
# Item inventory (#1)
# ---------------------------------------------------------------------------
def workspace_name_map(scan_results: Iterable[Dict[str, Any]]) -> Dict[str, str]:
    return {w.get("id"): w.get("name") for w in iter_workspaces(scan_results)}


def _scan_item_rows(
    scan_results: Iterable[Dict[str, Any]], redact_pii: bool = False
) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    for workspace in iter_workspaces(scan_results):
        ws_name = workspace.get("name")
        ws_id = workspace.get("id")
        for collection, item_type in ITEM_COLLECTIONS.items():
            for item in workspace.get(collection) or []:
                rows.append(
                    {
                        "WorkspaceName": ws_name,
                        "WorkspaceId": ws_id,
                        "ItemType": item_type,
                        "ItemName": _item_name(item),
                        "ItemId": _item_id(item),
                        "ConfiguredBy": redact(
                            item.get("configuredBy") or item.get("createdBy"),
                            redact_pii,
                        ),
                        "ModifiedBy": redact(item.get("modifiedBy"), redact_pii),
                        "ModifiedDateTime": item.get("modifiedDateTime"),
                        # Thin/live-connection reports point to a remote model (#2).
                        "IsThinReport": classify.is_thin_report(item, ws_id)
                        if item_type == "Report"
                        else None,
                        "Source": "Scan",
                    }
                )
    return rows


def native_items_by_workspace(
    scan_results: Iterable[Dict[str, Any]],
    fabric_items: Optional[Iterable[Dict[str, Any]]],
) -> Dict[str, int]:
    """Count Fabric-native items per workspace (those not covered by the scan)."""
    if not fabric_items:
        return {}
    scan_ids = {(r["WorkspaceId"], r["ItemId"]) for r in _scan_item_rows(scan_results)}
    counts: Dict[str, int] = {}
    for it in fabric_items:
        ws_id = it.get("workspaceId")
        key = (ws_id, it.get("id"))
        if key in scan_ids:
            continue
        counts[ws_id] = counts.get(ws_id, 0) + 1
    return counts


def extract_item_rows(
    scan_results: Iterable[Dict[str, Any]],
    fabric_items: Optional[Iterable[Dict[str, Any]]] = None,
    redact_pii: bool = False,
) -> List[Dict[str, Any]]:
    """Unified item inventory: scan items plus Fabric-native items not in the scan."""
    scan_results = list(scan_results)
    rows = _scan_item_rows(scan_results, redact_pii)
    if not fabric_items:
        return rows

    ws_names = workspace_name_map(scan_results)
    seen = {(r["WorkspaceId"], r["ItemId"]) for r in rows}
    for it in fabric_items:
        ws_id = it.get("workspaceId")
        item_id = it.get("id")
        if (ws_id, item_id) in seen:
            continue
        rows.append(
            {
                "WorkspaceName": ws_names.get(ws_id),
                "WorkspaceId": ws_id,
                "ItemType": it.get("type"),
                "ItemName": it.get("displayName") or it.get("name"),
                "ItemId": item_id,
                "ConfiguredBy": redact(
                    it.get("lastUpdatedBy") or it.get("createdBy"), redact_pii
                ),
                "ModifiedBy": None,
                "ModifiedDateTime": it.get("lastUpdatedDate"),
                "IsThinReport": None,
                "Source": "FabricAdminItems",
            }
        )
    return rows


# ---------------------------------------------------------------------------
# Semantic models (#2, #4, #6)
# ---------------------------------------------------------------------------
def extract_semantic_model_rows(
    scan_results: Iterable[Dict[str, Any]],
    gateway_type_index: Optional[Dict[str, str]] = None,
    connection_index: Optional[Dict[str, Dict[str, Any]]] = None,
    redact_pii: bool = False,
) -> List[Dict[str, Any]]:
    gateway_type_index = gateway_type_index or {}
    connection_index = connection_index or {}
    rows: List[Dict[str, Any]] = []

    for result in scan_results:
        index = build_datasource_index(result)
        for workspace in result.get("workspaces") or []:
            ws_name = workspace.get("name")
            ws_id = workspace.get("id")
            for dataset in workspace.get("datasets") or []:
                gw_categories: List[str] = []
                connection_ids: List[str] = []
                connection_names: List[str] = []
                connection_name_statuses: List[str] = []
                connectivity_types: List[str] = []
                ds_count = 0
                for usage in _iter_usages(dataset):
                    ds_id = usage.get("datasourceInstanceId")
                    ds = index.get(ds_id, {})
                    fabric_connection = connection_index.get(ds_id, {})
                    ds_count += 1
                    if ds_id:
                        connection_ids.append(ds_id)
                    connection_name = (
                        fabric_connection.get("ConnectionName") or ds.get("name")
                    )
                    if connection_name:
                        connection_names.append(connection_name)
                    if fabric_connection:
                        connection_name_statuses.append(
                            fabric_connection.get("ConnectionNameStatus") or "Unnamed"
                        )
                    else:
                        connection_name_statuses.append(
                            "MetadataScanName"
                            if connection_name
                            else "NotVisibleOrUnmatched"
                        )
                    if fabric_connection.get("ConnectivityType"):
                        connectivity_types.append(
                            fabric_connection["ConnectivityType"]
                        )
                    gw_id = ds.get("gatewayId") or fabric_connection.get("GatewayId")
                    gw_categories.append(
                        classify.classify_gateway_type(
                            gw_id,
                            gateway_type_index.get(gw_id)
                            or fabric_connection.get("ConnectivityType"),
                            ds.get("datasourceType"),
                        )
                    )
                rows.append(
                    {
                        "WorkspaceName": ws_name,
                        "WorkspaceId": ws_id,
                        "ModelName": dataset.get("name"),
                        "ModelId": dataset.get("id"),
                        "ModelType": classify.classify_model_type(
                            dataset.get("ContentProviderType")
                            or dataset.get("contentProviderType"),
                            dataset.get("targetStorageMode"),
                            has_tables=bool(dataset.get("tables")),
                        ),
                        "ContentProviderType": dataset.get("ContentProviderType")
                        or dataset.get("contentProviderType"),
                        "TargetStorageMode": dataset.get("targetStorageMode"),
                        "ConfiguredBy": redact(dataset.get("configuredBy"), redact_pii),
                        "DatasourceCount": ds_count,
                        "ConnectionIds": ", ".join(sorted(set(connection_ids))),
                        "ConnectionNames": ", ".join(sorted(set(connection_names))),
                        "ConnectionNameStatuses": ", ".join(
                            sorted(set(connection_name_statuses))
                        ),
                        "ConnectivityTypes": ", ".join(
                            sorted(set(connectivity_types))
                        ),
                        "GatewayTypes": ", ".join(sorted(set(gw_categories))),
                        "GatewayRequired": classify.gateway_required(gw_categories),
                        "PersonalGatewayDependency": classify.has_personal_gateway(
                            gw_categories
                        ),
                    }
                )
    return rows


# ---------------------------------------------------------------------------
# Owners and groups (#7, #9)
# ---------------------------------------------------------------------------
def extract_workspace_principals(workspace: Dict[str, Any]) -> Dict[str, Any]:
    """Return {'owners': [...], 'groups': [...]} from workspace users.

    Owners are Admin-role Users; groups are any Group principals with access.
    """
    owners: List[Dict[str, Any]] = []
    groups: List[Dict[str, Any]] = []
    for user in workspace.get("users") or []:
        ptype = (user.get("principalType") or "").lower()
        access = (user.get("groupUserAccessRight") or "").lower()
        identifier = user.get("identifier") or user.get("emailAddress")
        graph_id = user.get("graphId")
        if ptype == "user" and access == "admin":
            owners.append(
                {
                    "identifier": identifier,
                    "graphId": graph_id,
                    "displayName": user.get("displayName"),
                }
            )
        elif ptype == "group":
            groups.append(
                {
                    "id": graph_id or identifier,
                    "identifier": identifier,
                    "displayName": user.get("displayName"),
                }
            )
    return {"owners": owners, "groups": groups}


# ---------------------------------------------------------------------------
# Gateway summary (#5)
# ---------------------------------------------------------------------------
def summarize_gateways(
    datasource_rows: Sequence[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    gateways: Dict[str, Dict[str, Any]] = {}
    for row in datasource_rows:
        gw_id = row.get("GatewayId")
        if not gw_id:
            continue
        entry = gateways.setdefault(
            gw_id,
            {
                "GatewayId": gw_id,
                "GatewayType": row.get("GatewayType"),
                "DatasourceCount": 0,
                "WorkspaceIds": set(),
                "DatasourceTypes": set(),
            },
        )
        entry["DatasourceCount"] += 1
        if row.get("WorkspaceId"):
            entry["WorkspaceIds"].add(row["WorkspaceId"])
        if row.get("DatasourceType"):
            entry["DatasourceTypes"].add(row["DatasourceType"])

    summary = []
    for entry in gateways.values():
        summary.append(
            {
                "GatewayId": entry["GatewayId"],
                "GatewayType": entry["GatewayType"],
                "DatasourceCount": entry["DatasourceCount"],
                "WorkspaceCount": len(entry["WorkspaceIds"]),
                "DatasourceTypes": ", ".join(sorted(entry["DatasourceTypes"])),
            }
        )
    return summary


# ---------------------------------------------------------------------------
# Workspace summary (#1, #4-#12 assembled)
# ---------------------------------------------------------------------------
def _normalize_name(name: Optional[str]) -> str:
    return (name or "").strip().lower()


def build_workspace_summary(
    scan_results: Sequence[Dict[str, Any]],
    *,
    gateway_type_index: Optional[Dict[str, str]] = None,
    owner_active_map: Optional[Dict[str, Optional[bool]]] = None,
    group_name_map: Optional[Dict[str, Optional[str]]] = None,
    project_map: Optional[Dict[str, str]] = None,
    fabric_items: Optional[Sequence[Dict[str, Any]]] = None,
    connection_index: Optional[Dict[str, Dict[str, Any]]] = None,
    redact_pii: bool = False,
) -> List[Dict[str, Any]]:
    """Assemble one governance record per workspace from all inputs."""
    owner_active_map = owner_active_map or {}
    group_name_map = group_name_map or {}
    project_map = project_map or {}
    native_counts = native_items_by_workspace(scan_results, fabric_items)

    ds_rows = merge_datasource_rows(
        scan_results, gateway_type_index, connection_index
    )
    ds_by_ws: Dict[str, List[Dict[str, Any]]] = {}
    for row in ds_rows:
        ds_by_ws.setdefault(row.get("WorkspaceId"), []).append(row)

    workspaces = list(iter_workspaces(scan_results))
    name_counts = Counter(_normalize_name(w.get("name")) for w in workspaces)

    records: List[Dict[str, Any]] = []
    for ws in workspaces:
        ws_id = ws.get("id")
        ws_name = ws.get("name")
        principals = extract_workspace_principals(ws)
        owners = principals["owners"]
        groups = principals["groups"]

        # Owner-active: True if any owner active, None if unknown, False if all inactive.
        owner_active: Optional[bool] = None
        active_flags = [owner_active_map.get(o["identifier"]) for o in owners]
        if any(f is True for f in active_flags):
            owner_active = True
        elif active_flags and all(f is False for f in active_flags):
            owner_active = False

        item_count = sum(len(ws.get(c) or []) for c in ITEM_COLLECTIONS)
        native_count = native_counts.get(ws_id, 0)
        total_item_count = item_count + native_count

        ws_ds = ds_by_ws.get(ws_id, [])
        gw_categories = [
            r["GatewayType"]
            for r in ws_ds
            if r.get("GatewayType")
            and r["GatewayType"] not in ("No gateway required",)
        ]
        connection_names = sorted(
            {r["ConnectionName"] for r in ws_ds if r.get("ConnectionName")}
        )
        connectivity_types = sorted(
            {r["ConnectivityType"] for r in ws_ds if r.get("ConnectivityType")}
        )
        personal_dep = classify.has_personal_gateway(gw_categories)
        misconfigured = any(r.get("Misconfigured") for r in ws_ds)

        project_guid = project_map.get(ws_id) or project_map.get(
            _normalize_name(ws_name)
        )

        group_labels = [group_name_map.get(g["id"]) or g["id"] for g in groups]

        controls = classify.readiness_controls(
            has_owner=bool(owners),
            owner_active=owner_active,
            has_security_group=bool(groups),
            on_dedicated_capacity=bool(ws.get("isOnDedicatedCapacity")),
            personal_gateway_dependency=personal_dep,
            has_project_guid=bool(project_guid),
            has_misconfigured_datasource=misconfigured,
        )

        lifecycle = classify.classify_lifecycle(
            state=ws.get("state"),
            has_owner=bool(owners),
            owner_active=owner_active,
            item_count=total_item_count,
            is_duplicate_name=name_counts[_normalize_name(ws_name)] > 1,
        )

        counts_by_type = {
            f"{label}Count": len(ws.get(coll) or [])
            for coll, label in ITEM_COLLECTIONS.items()
        }
        thin_report_count = sum(
            1 for r in ws.get("reports") or [] if classify.is_thin_report(r, ws_id)
        )

        record = {
            "WorkspaceName": ws_name,
            "WorkspaceId": ws_id,
            "CapacityType": _capacity_type(ws),
            "CapacityId": ws.get("capacityId"),
            "State": ws.get("state"),
            "Owners": "; ".join(
                redact(o["identifier"], redact_pii) or "" for o in owners
            ),
            "SecurityGroups": "; ".join(
                redact(str(x), redact_pii) or "" for x in group_labels
            ),
            "ProjectGuid": project_guid,
            "ItemCount": total_item_count,
            "FabricNativeItemCount": native_count,
            **counts_by_type,
            "ThinReportCount": thin_report_count,
            "GatewayRequired": classify.gateway_required(gw_categories),
            "ConnectionNames": ", ".join(connection_names),
            "ConnectivityTypes": ", ".join(connectivity_types),
            "GatewayTypes": ", ".join(sorted(set(gw_categories))),
            "PersonalGatewayDependency": personal_dep,
            "MisconfiguredDatasource": misconfigured,
            "LifecycleStatus": lifecycle,
            "AIReadinessScore": classify.readiness_score(controls),
            **controls,
        }
        # Friendly tri-state overrides the boolean OwnerActive control column so
        # "Unknown" (no Graph) is distinguishable from a genuine inactive owner.
        record["OwnerActive"] = {True: "Yes", False: "No", None: "Unknown"}[
            owner_active
        ]
        records.append(record)
    return records
