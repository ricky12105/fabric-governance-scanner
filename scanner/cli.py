"""Command-line orchestration for the governance assessment."""

from __future__ import annotations

import argparse
import json
import logging
import os
from typing import Any, Dict, List, Optional, Sequence

from . import api, enrich, extract, report

logger = logging.getLogger("gateway_scanner")


def _load_scan_results(path: str) -> List[Dict[str, Any]]:
    with open(path, "r", encoding="utf-8") as fh:
        saved = json.load(fh)
    return saved if isinstance(saved, list) else [saved]


def _load_credential():
    """Return an MSAL credential from env: certificate dict or client secret."""
    cert_path = os.environ.get("FABRIC_CLIENT_CERTIFICATE_PATH")
    if cert_path:
        thumbprint = os.environ.get("FABRIC_CLIENT_CERTIFICATE_THUMBPRINT")
        if not thumbprint:
            raise RuntimeError(
                "FABRIC_CLIENT_CERTIFICATE_THUMBPRINT is required with a certificate."
            )
        with open(cert_path, "r", encoding="utf-8") as fh:
            private_key = fh.read()
        return {"private_key": private_key, "thumbprint": thumbprint}
    return os.environ["FABRIC_CLIENT_SECRET"]


def _authenticate(args: argparse.Namespace):
    """Return (pbi_session, graph_session|None) using the selected auth method."""
    api.apply_cloud(args.cloud)

    method = args.auth or ("azure-cli" if args.use_azure_cli else "secret")

    if method == "azure-cli":
        pbi_token = api.acquire_token_via_azure_cli(api.PBI_RESOURCE)
        graph_token = (
            api.acquire_token_via_azure_cli(api.GRAPH_RESOURCE) if args.graph else None
        )
    elif method == "managed-identity":
        client_id = os.environ.get("FABRIC_CLIENT_ID")  # optional user-assigned MI
        pbi_token = api.acquire_token_managed_identity(api.PBI_SCOPE, client_id)
        graph_token = (
            api.acquire_token_managed_identity(api.GRAPH_SCOPE, client_id)
            if args.graph
            else None
        )
    else:  # 'secret' or 'certificate' (credential auto-detected from env)
        tenant_id = os.environ["FABRIC_TENANT_ID"]
        client_id = os.environ["FABRIC_CLIENT_ID"]
        credential = _load_credential()
        pbi_token = api.acquire_token(tenant_id, client_id, credential, api.PBI_SCOPE)
        graph_token = (
            api.acquire_token(tenant_id, client_id, credential, api.GRAPH_SCOPE)
            if args.graph
            else None
        )

    pbi_session = api.build_session(pbi_token)
    graph_session = api.build_session(graph_token) if graph_token else None
    return pbi_session, graph_session


def run(args: argparse.Namespace) -> int:
    logging.basicConfig(
        level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s"
    )

    project_map = enrich.load_project_map(args.project_map) if args.project_map else {}

    gateway_type_index: Dict[str, str] = {}
    gateway_name_index: Dict[str, Optional[str]] = {}
    owner_active_map: Dict[str, Optional[bool]] = {}
    group_name_map: Dict[str, Optional[str]] = {}
    fabric_items: List[Dict[str, Any]] = []
    fabric_connections: List[Dict[str, Any]] = []
    connection_index: Dict[str, Dict[str, Any]] = {}

    if args.input:
        scan_results = _load_scan_results(args.input)
    else:
        pbi_session, graph_session = _authenticate(args)

        workspace_ids = api.get_all_workspace_ids(
            pbi_session, exclude_personal=args.exclude_personal
        )
        if args.limit:
            workspace_ids = workspace_ids[: args.limit]
        if not workspace_ids:
            logger.warning("No workspaces found; nothing to scan")
            return 0

        scan_results = api.scan_all_workspaces(
            pbi_session,
            workspace_ids,
            poll_interval=args.poll_interval,
            datasource_details=True,
            lineage=True,
            get_artifact_users=True,
        )

        # Connection display names and binding metadata. This API is scoped to
        # connections visible to the caller, so unmatched data sources remain
        # explicitly marked NotVisibleOrUnmatched in the output.
        if not args.skip_connections_api:
            fabric_connections = api.list_fabric_connections(pbi_session)
            connection_index = enrich.build_connection_index(fabric_connections)
            logger.info("Fabric connections visible: %d", len(fabric_connections))

        # Resolve gateway types/names (best effort) for classification.
        if not args.skip_gateway_resolution:
            ds_rows_preview = extract.merge_datasource_rows(
                scan_results, connection_index=connection_index
            )
            gw_ids = enrich.collect_gateway_ids(ds_rows_preview)
            logger.info("Resolving %d distinct gateways", len(gw_ids))
            gateway_type_index, gateway_name_index = enrich.resolve_gateways(
                pbi_session, gw_ids
            )

        # Fabric-native items (Lakehouse/Warehouse/Notebook/...) not in the scan.
        if not args.skip_items_api:
            fabric_items = api.list_fabric_admin_items(pbi_session)
            logger.info("Fabric admin items: %d", len(fabric_items))

        # Optional Microsoft Graph enrichment.
        if graph_session is not None:
            owner_active_map, group_name_map = enrich.build_graph_maps(
                graph_session, scan_results
            )

    # Build record sets.
    workspace_records = extract.build_workspace_summary(
        scan_results,
        gateway_type_index=gateway_type_index,
        owner_active_map=owner_active_map,
        group_name_map=group_name_map,
        project_map=project_map,
        fabric_items=fabric_items,
        connection_index=connection_index,
        redact_pii=args.no_pii,
    )
    item_rows = extract.extract_item_rows(
        scan_results, fabric_items, redact_pii=args.no_pii
    )
    model_rows = extract.extract_semantic_model_rows(
        scan_results,
        gateway_type_index,
        connection_index,
        redact_pii=args.no_pii,
    )
    ds_rows = extract.merge_datasource_rows(
        scan_results, gateway_type_index, connection_index
    )
    gateway_rows = enrich.enrich_gateway_summary(
        extract.summarize_gateways(ds_rows), gateway_name_index
    )
    connection_rows = enrich.build_connection_rows(fabric_connections, ds_rows)

    sheets: Dict[str, Sequence[Dict[str, Any]]] = {
        "Workspaces": workspace_records,
        "Items": item_rows,
        "SemanticModels": model_rows,
        "Datasources": ds_rows,
        "Gateways": gateway_rows,
        "Connections": connection_rows,
    }

    report.write_workbook(sheets, args.output)
    if args.csv_dir:
        os.makedirs(args.csv_dir, exist_ok=True)
        for name, rows in sheets.items():
            report.write_csv(rows, os.path.join(args.csv_dir, f"{name}.csv"))

    logger.info(
        "Done: %d workspaces, %d items, %d models, %d datasource usages, %d gateways, %d visible connections",
        len(workspace_records),
        len(item_rows),
        len(model_rows),
        len(ds_rows),
        len(gateway_rows),
        len(connection_rows),
    )
    return 0


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Power BI / Fabric workspace governance assessment."
    )
    parser.add_argument(
        "--output",
        default="governance_assessment.xlsx",
        help="Output Excel workbook path.",
    )
    parser.add_argument(
        "--csv-dir",
        help="Optional directory to also write one CSV per sheet.",
    )
    parser.add_argument(
        "--project-map",
        help="CSV mapping WorkspaceId/WorkspaceName -> ProjectGuid (#10).",
    )
    parser.add_argument(
        "--graph",
        action="store_true",
        help="Enable Microsoft Graph enrichment (owner-active #8, group names #9).",
    )
    parser.add_argument(
        "--skip-gateway-resolution",
        action="store_true",
        help="Skip Get Gateway / Fabric gateway type resolution (faster, less detail).",
    )
    parser.add_argument(
        "--skip-items-api",
        action="store_true",
        help="Skip the Fabric Admin Items API (omits native Fabric items from #1).",
    )
    parser.add_argument(
        "--skip-connections-api",
        action="store_true",
        help="Skip Fabric connection-name enrichment (omits the Connections sheet).",
    )
    parser.add_argument(
        "--exclude-personal",
        action="store_true",
        help="Exclude personal workspaces from enumeration.",
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=0,
        help="Only scan the first N workspaces (quick test run).",
    )
    parser.add_argument(
        "--poll-interval",
        type=float,
        default=30.0,
        help="Seconds between scanStatus polls (docs recommend 30-60).",
    )
    parser.add_argument(
        "--use-azure-cli",
        action="store_true",
        help="Authenticate as the signed-in Azure CLI user (delegated).",
    )
    parser.add_argument(
        "--auth",
        choices=["secret", "certificate", "managed-identity", "azure-cli"],
        help="Auth method. Default: azure-cli if --use-azure-cli else secret. "
        "'certificate' uses FABRIC_CLIENT_CERTIFICATE_PATH/_THUMBPRINT; "
        "'managed-identity' requires azure-identity.",
    )
    parser.add_argument(
        "--cloud",
        help="Sovereign cloud: AzureCloud (default) or AzureUSGovernment. "
        "Other national clouds: set FABRIC_*_BASE/_RESOURCE/_HOST env vars.",
    )
    parser.add_argument(
        "--no-pii",
        action="store_true",
        help="Pseudonymize owner/UPN/group values in output (SHA-256), for "
        "privacy-restricted environments.",
    )
    parser.add_argument(
        "--input",
        help="Offline mode: read a saved scanResult JSON (or list) instead of "
        "calling the APIs.",
    )
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_arg_parser().parse_args(argv)
    return run(args)
