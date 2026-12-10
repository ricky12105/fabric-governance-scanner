"""Enrichment that combines API calls with pure data (gateways, Graph, project map)."""

from __future__ import annotations

import csv
import logging
from typing import Any, Dict, List, Optional, Sequence

import requests

from . import api, extract

logger = logging.getLogger("gateway_scanner")


def build_connection_index(
    connections: Sequence[Dict[str, Any]],
) -> Dict[str, Dict[str, Any]]:
    """Normalize Fabric connection records, keyed by connection/datasource ID."""
    index: Dict[str, Dict[str, Any]] = {}
    for connection in connections:
        connection_id = connection.get("id")
        if not connection_id:
            continue
        details = connection.get("connectionDetails") or {}
        credentials = connection.get("credentialDetails") or {}
        recency = connection.get("connectionRecency") or {}
        display_name = connection.get("displayName") or None
        index[connection_id] = {
            "ConnectionId": connection_id,
            "ConnectionName": display_name,
            "ConnectionNameStatus": "Named" if display_name else "Unnamed",
            "ConnectivityType": connection.get("connectivityType"),
            "ConnectionType": details.get("type"),
            "ConnectionPath": details.get("path"),
            "GatewayId": connection.get("gatewayId"),
            "PrivacyLevel": connection.get("privacyLevel"),
            "CredentialType": credentials.get("credentialType"),
            "SingleSignOnType": credentials.get("singleSignOnType"),
            "ConnectionEncryption": credentials.get("connectionEncryption"),
            "ConnectionRole": connection.get("myRole"),
            "CreatedDateTime": recency.get("createdDateTime"),
            "LastBoundDateTime": recency.get("lastBoundDateTime"),
            "LastCredentialUsedDateTime": recency.get("lastCredentialUsedDateTime"),
        }
    return index


def build_connection_rows(
    connections: Sequence[Dict[str, Any]],
    datasource_rows: Sequence[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """Build one Connections worksheet row per visible Fabric connection."""
    reference_counts: Dict[str, int] = {}
    model_ids: Dict[str, set] = {}
    workspace_ids: Dict[str, set] = {}
    for row in datasource_rows:
        connection_id = row.get("DatasourceId")
        if not connection_id:
            continue
        reference_counts[connection_id] = reference_counts.get(connection_id, 0) + 1
        if row.get("ItemType") == "SemanticModel":
            model_ids.setdefault(connection_id, set()).add(row.get("ItemId"))
        workspace_ids.setdefault(connection_id, set()).add(row.get("WorkspaceId"))

    rows: List[Dict[str, Any]] = []
    for connection_id, row in build_connection_index(connections).items():
        rows.append(
            {
                **row,
                "ReferencedByScannedItem": connection_id in reference_counts,
                "ReferenceCount": reference_counts.get(connection_id, 0),
                "SemanticModelCount": len(
                    {value for value in model_ids.get(connection_id, set()) if value}
                ),
                "WorkspaceCount": len(
                    {value for value in workspace_ids.get(connection_id, set()) if value}
                ),
            }
        )
    return rows


def resolve_gateways(session: requests.Session, gateway_ids: Sequence[str]):
    """Resolve gateway IDs to (type_index, name_index) in a single pass.

    Prefers per-gateway Get Gateway details, falling back to the Fabric gateways
    list. Best effort; unresolved gateways are omitted from the type index and
    map to None in the name index.
    """
    type_index: Dict[str, str] = {}
    name_index: Dict[str, Optional[str]] = {}
    fabric = api.list_fabric_gateways(session)

    for gw_id in gateway_ids:
        if not gw_id or gw_id in name_index:
            continue
        details = api.get_gateway_details(session, gw_id) or {}
        fb = fabric.get(gw_id, {})
        raw_type = details.get("type") or fb.get("type")
        if raw_type:
            type_index[gw_id] = raw_type
        name_index[gw_id] = details.get("name") or fb.get("name")
    return type_index, name_index


def build_gateway_type_index(
    session: requests.Session, gateway_ids: Sequence[str]
) -> Dict[str, str]:
    """Resolve gateway IDs to their raw type (see resolve_gateways)."""
    return resolve_gateways(session, gateway_ids)[0]


def collect_gateway_ids(datasource_rows: Sequence[Dict[str, Any]]) -> List[str]:
    seen: Dict[str, None] = {}
    for row in datasource_rows:
        gw_id = row.get("GatewayId")
        if gw_id and gw_id not in seen:
            seen[gw_id] = None
    return list(seen)


def collect_owner_and_group_ids(scan_results: Sequence[Dict[str, Any]]):
    """Return (owner_identifiers, group_ids) across all workspaces."""
    owner_ids: Dict[str, None] = {}
    group_ids: Dict[str, None] = {}
    for ws in extract.iter_workspaces(scan_results):
        principals = extract.extract_workspace_principals(ws)
        for o in principals["owners"]:
            if o.get("identifier"):
                owner_ids[o["identifier"]] = None
        for g in principals["groups"]:
            if g.get("id"):
                group_ids[g["id"]] = None
    return list(owner_ids), list(group_ids)


def build_graph_maps(
    session: requests.Session, scan_results: Sequence[Dict[str, Any]]
):
    """Return (owner_active_map, group_name_map) via Graph. Best effort."""
    owner_ids, group_ids = collect_owner_and_group_ids(scan_results)
    owner_active = api.graph_get_users_active(session, owner_ids)
    group_names = api.graph_get_group_names(session, group_ids)
    return owner_active, group_names


def load_project_map(path: str) -> Dict[str, str]:
    """Load an external workspace->project-GUID mapping CSV.

    Accepts columns: WorkspaceId and/or WorkspaceName, plus ProjectGuid
    (case-insensitive). Keys are indexed by workspace ID and by normalized name.
    """
    mapping: Dict[str, str] = {}
    with open(path, "r", newline="", encoding="utf-8-sig") as fh:
        reader = csv.DictReader(fh)
        fields = {(f or "").strip().lower(): f for f in (reader.fieldnames or [])}
        id_col = fields.get("workspaceid")
        name_col = fields.get("workspacename")
        guid_col = fields.get("projectguid") or fields.get("appguid")
        if not guid_col or (not id_col and not name_col):
            raise ValueError(
                "Project map needs ProjectGuid plus WorkspaceId or WorkspaceName."
            )
        for row in reader:
            guid = (row.get(guid_col) or "").strip()
            if not guid:
                continue
            if id_col and row.get(id_col):
                mapping[row[id_col].strip()] = guid
            if name_col and row.get(name_col):
                mapping[row[name_col].strip().lower()] = guid
    return mapping


def enrich_gateway_summary(
    gateway_rows: Sequence[Dict[str, Any]],
    name_index: Dict[str, Optional[str]],
) -> List[Dict[str, Any]]:
    """Add GatewayName to a gateway summary from a resolved name index."""
    enriched = []
    for row in gateway_rows:
        enriched.append({**row, "GatewayName": name_index.get(row["GatewayId"])})
    return enriched
