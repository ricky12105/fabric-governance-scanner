"""Power BI / Microsoft Fabric workspace governance assessment.

Public API is re-exported here so `import scanner` exposes the key functions.
Run as a module: `python -m scanner --use-azure-cli`.
"""

from __future__ import annotations

from . import api, classify, enrich, extract, report  # noqa: F401
from .api import (  # noqa: F401
    acquire_token,
    acquire_token_via_azure_cli,
    apply_cloud,
    build_session,
    chunked,
    get_all_workspace_ids,
    get_gateway_details,
    get_scan_result,
    list_fabric_connections,
    list_fabric_gateways,
    poll_scan,
    request_with_retry,
    scan_all_workspaces,
    submit_scan,
)
from .cli import build_arg_parser, main, run  # noqa: F401
from .extract import (  # noqa: F401
    build_datasource_index,
    build_workspace_summary,
    extract_datasource_rows,
    extract_item_rows,
    extract_semantic_model_rows,
    extract_workspace_principals,
    merge_datasource_rows,
    summarize_gateways,
)

__all__ = [
    "api",
    "classify",
    "enrich",
    "extract",
    "report",
    "main",
    "run",
    "build_arg_parser",
]
