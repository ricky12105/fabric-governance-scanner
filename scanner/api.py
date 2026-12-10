"""HTTP, authentication, and API-call layer for the governance scanner.

All network I/O lives here. Pure data transforms live in extract.py / classify.py
so they can be unit tested without credentials.
"""

from __future__ import annotations

import logging
import os
import shutil
import time
from typing import Any, Dict, Iterator, List, Optional, Sequence, Union

import requests

logger = logging.getLogger("gateway_scanner")

# ---------------------------------------------------------------------------
# Cloud / sovereign endpoint configuration
# ---------------------------------------------------------------------------
# Regulated tenants may live in a sovereign cloud (e.g. Azure US Government).
# Endpoints are selectable via --cloud / FABRIC_CLOUD, with per-endpoint env
# overrides for national clouds not enumerated here.
CLOUDS: Dict[str, Dict[str, str]] = {
    "AzureCloud": {
        "authority_host": "https://login.microsoftonline.com",
        "pbi_base": "https://api.powerbi.com/v1.0/myorg",
        "fabric_base": "https://api.fabric.microsoft.com/v1",
        "graph_base": "https://graph.microsoft.com/v1.0",
        "pbi_resource": "https://analysis.windows.net/powerbi/api",
        "graph_resource": "https://graph.microsoft.com",
    },
    "AzureUSGovernment": {
        "authority_host": "https://login.microsoftonline.us",
        "pbi_base": "https://api.powerbigov.us/v1.0/myorg",
        "fabric_base": "https://api.fabric.microsoft.us/v1",
        "graph_base": "https://graph.microsoft.us/v1.0",
        "pbi_resource": "https://analysis.usgovcloudapi.net/powerbi/api",
        "graph_resource": "https://graph.microsoft.us",
    },
}

# API hard limit: getInfo accepts 1..100 workspace IDs per request.
GETINFO_MAX_WORKSPACES = 100

# Default per-request timeout (seconds); overridable via FABRIC_HTTP_TIMEOUT.
DEFAULT_TIMEOUT = float(os.environ.get("FABRIC_HTTP_TIMEOUT", "120"))

# Module-level endpoints (mutated by apply_cloud). Default to public cloud.
AUTHORITY_HOST = CLOUDS["AzureCloud"]["authority_host"]
PBI_BASE = CLOUDS["AzureCloud"]["pbi_base"]
FABRIC_BASE = CLOUDS["AzureCloud"]["fabric_base"]
GRAPH_BASE = CLOUDS["AzureCloud"]["graph_base"]
PBI_RESOURCE = CLOUDS["AzureCloud"]["pbi_resource"]
GRAPH_RESOURCE = CLOUDS["AzureCloud"]["graph_resource"]
PBI_SCOPE = [f"{PBI_RESOURCE}/.default"]
GRAPH_SCOPE = [f"{GRAPH_RESOURCE}/.default"]

# Map endpoint key -> per-endpoint override env var (for national clouds).
_ENV_OVERRIDES = {
    "authority_host": "FABRIC_AUTHORITY_HOST",
    "pbi_base": "FABRIC_PBI_BASE",
    "fabric_base": "FABRIC_FABRIC_BASE",
    "graph_base": "FABRIC_GRAPH_BASE",
    "pbi_resource": "FABRIC_PBI_RESOURCE",
    "graph_resource": "FABRIC_GRAPH_RESOURCE",
}


def apply_cloud(cloud: Optional[str] = None) -> Dict[str, str]:
    """Select the cloud endpoint set and apply per-endpoint env overrides.

    ``cloud`` (or FABRIC_CLOUD) picks a named cloud from CLOUDS; individual
    endpoints can be overridden with the FABRIC_*_BASE / _RESOURCE / _HOST env
    vars for clouds not enumerated. Updates module globals and returns the
    resolved config.
    """
    name = cloud or os.environ.get("FABRIC_CLOUD") or "AzureCloud"
    if name not in CLOUDS:
        raise ValueError(
            f"Unknown cloud '{name}'. Known: {', '.join(CLOUDS)}. "
            "Use FABRIC_*_BASE/_RESOURCE/_HOST env vars for other national clouds."
        )
    config = dict(CLOUDS[name])
    for key, env_var in _ENV_OVERRIDES.items():
        override = os.environ.get(env_var)
        if override:
            config[key] = override

    globals().update(
        AUTHORITY_HOST=config["authority_host"],
        PBI_BASE=config["pbi_base"],
        FABRIC_BASE=config["fabric_base"],
        GRAPH_BASE=config["graph_base"],
        PBI_RESOURCE=config["pbi_resource"],
        GRAPH_RESOURCE=config["graph_resource"],
        PBI_SCOPE=[f"{config['pbi_resource']}/.default"],
        GRAPH_SCOPE=[f"{config['graph_resource']}/.default"],
    )
    logger.info("Cloud: %s (authority %s)", name, config["authority_host"])
    return config


# ---------------------------------------------------------------------------
# Auth
# ---------------------------------------------------------------------------
def acquire_token(
    tenant_id: str,
    client_id: str,
    credential: Union[str, Dict[str, Any]],
    scope: Sequence[str],
) -> str:
    """Acquire an app-only token via MSAL client credentials.

    ``credential`` is either a client secret (str) or an MSAL certificate dict
    (``{"private_key": ..., "thumbprint": ...}``) — supporting certificate
    auth as an alternative to long-lived secrets.
    """
    from msal import ConfidentialClientApplication

    app = ConfidentialClientApplication(
        client_id,
        authority=f"{AUTHORITY_HOST}/{tenant_id}",
        client_credential=credential,
    )
    result = app.acquire_token_for_client(scopes=list(scope))
    if "access_token" not in result:
        raise RuntimeError(
            f"Token acquisition failed: {result.get('error')}: "
            f"{result.get('error_description')}"
        )
    return result["access_token"]


def acquire_token_managed_identity(
    scope: Sequence[str], client_id: Optional[str] = None
) -> str:
    """Acquire a token via managed identity / workload identity (azure-identity).

    Preferred for regulated automation (no stored secrets). Requires the
    optional ``azure-identity`` package.
    """
    try:
        from azure.identity import DefaultAzureCredential, ManagedIdentityCredential
    except ImportError as exc:  # pragma: no cover - optional dependency
        raise RuntimeError(
            "Managed identity requires 'azure-identity' (pip install azure-identity)."
        ) from exc

    credential = (
        ManagedIdentityCredential(client_id=client_id)
        if client_id
        else DefaultAzureCredential()
    )
    token = credential.get_token(*scope)
    return token.token


def acquire_token_via_azure_cli(resource: Optional[str] = None) -> str:
    """Acquire a delegated token for ``resource`` via the logged-in Azure CLI."""
    import subprocess

    resource = resource or PBI_RESOURCE
    az = shutil.which("az") or shutil.which("az.cmd")
    if not az:
        raise RuntimeError("Azure CLI ('az') not found on PATH. Install it or run `az login`.")

    result = subprocess.run(
        [
            az,
            "account",
            "get-access-token",
            "--resource",
            resource,
            "--query",
            "accessToken",
            "--output",
            "tsv",
        ],
        capture_output=True,
        text=True,
        shell=False,
    )
    if result.returncode != 0:
        raise RuntimeError(
            "Failed to get token via Azure CLI. Run `az login` first. "
            f"stderr: {result.stderr.strip()}"
        )
    token = result.stdout.strip()
    if not token:
        raise RuntimeError("Azure CLI returned an empty access token.")
    return token


def build_session(access_token: str) -> requests.Session:
    session = requests.Session()
    session.headers.update(
        {
            "Authorization": f"Bearer {access_token}",
            "Content-Type": "application/json",
        }
    )
    return session


# ---------------------------------------------------------------------------
# HTTP with throttling-aware retry
# ---------------------------------------------------------------------------
def request_with_retry(
    session: requests.Session,
    method: str,
    url: str,
    *,
    max_retries: int = 6,
    backoff_base: float = 2.0,
    sleep=time.sleep,
    **kwargs: Any,
) -> requests.Response:
    """Perform an HTTP request, retrying on 429 and transient 5xx.

    Honors the Retry-After header when present. Raises for other 4xx errors
    and for status that keeps failing after ``max_retries`` attempts.
    """
    kwargs.setdefault("timeout", DEFAULT_TIMEOUT)
    attempt = 0
    while True:
        response = session.request(method, url, **kwargs)

        if response.status_code < 400:
            return response

        retryable = response.status_code == 429 or 500 <= response.status_code < 600
        if not retryable or attempt >= max_retries:
            response.raise_for_status()
            return response  # pragma: no cover - raise_for_status already raised

        retry_after = response.headers.get("Retry-After")
        if retry_after is not None:
            try:
                delay = float(retry_after)
            except ValueError:
                delay = backoff_base ** attempt
        else:
            delay = backoff_base ** attempt

        attempt += 1
        logger.warning(
            "HTTP %s on %s (attempt %d/%d); retrying in %.1fs",
            response.status_code,
            url,
            attempt,
            max_retries,
            delay,
        )
        sleep(delay)


# ---------------------------------------------------------------------------
# Workspace enumeration + scan orchestration
# ---------------------------------------------------------------------------
def get_all_workspace_ids(
    session: requests.Session, *, exclude_personal: bool = False
) -> List[str]:
    """Return every workspace ID in the tenant via admin/workspaces/modified."""
    url = f"{PBI_BASE}/admin/workspaces/modified"
    params = {}
    if exclude_personal:
        params["excludePersonalWorkspaces"] = "true"

    response = request_with_retry(session, "GET", url, params=params)
    workspaces = response.json()  # list of {"id": "..."}
    ids = [w["id"] for w in workspaces if w.get("id")]
    logger.info("Discovered %d workspaces", len(ids))
    return ids


def chunked(items: Sequence[Any], size: int) -> Iterator[List[Any]]:
    """Yield successive chunks of ``items`` no larger than ``size``."""
    if size < 1:
        raise ValueError("size must be >= 1")
    for start in range(0, len(items), size):
        yield list(items[start : start + size])


def submit_scan(
    session: requests.Session,
    workspace_ids: Sequence[str],
    *,
    lineage: bool = True,
    datasource_details: bool = True,
    dataset_schema: bool = False,
    dataset_expressions: bool = False,
    get_artifact_users: bool = True,
) -> str:
    """Submit a getInfo scan for up to 100 workspaces; return the scan ID."""
    if not 1 <= len(workspace_ids) <= GETINFO_MAX_WORKSPACES:
        raise ValueError(
            f"getInfo accepts 1..{GETINFO_MAX_WORKSPACES} workspace IDs, "
            f"got {len(workspace_ids)}"
        )
    params = {
        "lineage": str(lineage).lower(),
        "datasourceDetails": str(datasource_details).lower(),
        "datasetSchema": str(dataset_schema).lower(),
        "datasetExpressions": str(dataset_expressions).lower(),
        "getArtifactUsers": str(get_artifact_users).lower(),
    }
    response = request_with_retry(
        session,
        "POST",
        f"{PBI_BASE}/admin/workspaces/getInfo",
        params=params,
        json={"workspaces": list(workspace_ids)},
    )
    return response.json()["id"]


def poll_scan(
    session: requests.Session,
    scan_id: str,
    *,
    interval: float = 30.0,
    timeout: float = 3600.0,
    sleep=time.sleep,
    monotonic=time.monotonic,
) -> None:
    """Poll scanStatus until Succeeded; raise on Failed or timeout."""
    url = f"{PBI_BASE}/admin/workspaces/scanStatus/{scan_id}"
    deadline = monotonic() + timeout
    while True:
        state = request_with_retry(session, "GET", url).json().get("status")
        logger.info("Scan %s status: %s", scan_id, state)
        if state == "Succeeded":
            return
        if state == "Failed":
            raise RuntimeError(f"Scan {scan_id} failed")
        if monotonic() >= deadline:
            raise TimeoutError(f"Scan {scan_id} did not finish within {timeout}s")
        sleep(interval)


def get_scan_result(session: requests.Session, scan_id: str) -> Dict[str, Any]:
    url = f"{PBI_BASE}/admin/workspaces/scanResult/{scan_id}"
    return request_with_retry(session, "GET", url).json()


def scan_all_workspaces(
    session: requests.Session,
    workspace_ids: Sequence[str],
    *,
    poll_interval: float = 30.0,
    scan_timeout: float = 3600.0,
    **scan_options: Any,
) -> List[Dict[str, Any]]:
    """Run the full submit -> poll -> result loop over 100-workspace chunks."""
    results: List[Dict[str, Any]] = []
    batches = list(chunked(workspace_ids, GETINFO_MAX_WORKSPACES))
    for i, batch in enumerate(batches, start=1):
        logger.info("Scanning batch %d/%d (%d workspaces)", i, len(batches), len(batch))
        scan_id = submit_scan(session, batch, **scan_options)
        poll_scan(session, scan_id, interval=poll_interval, timeout=scan_timeout)
        results.append(get_scan_result(session, scan_id))
    return results


# ---------------------------------------------------------------------------
# Gateways
# ---------------------------------------------------------------------------
def get_gateway_details(
    session: requests.Session, gateway_id: str
) -> Optional[Dict[str, Any]]:
    """Fetch gateway metadata; return None if it is inaccessible/not found."""
    url = f"{PBI_BASE}/gateways/{gateway_id}"
    try:
        response = request_with_retry(session, "GET", url, max_retries=2)
    except requests.HTTPError as exc:
        logger.warning("Could not fetch gateway %s: %s", gateway_id, exc)
        return None
    return response.json()


def list_fabric_gateways(session: requests.Session) -> Dict[str, Dict[str, Any]]:
    """List gateways the caller can see via the Fabric API, keyed by ID.

    Covers on-premises, on-premises personal, and virtual network gateways that
    the principal has access to. Best effort: returns {} on failure.
    """
    index: Dict[str, Dict[str, Any]] = {}
    url = f"{FABRIC_BASE}/gateways"
    try:
        while url:
            response = request_with_retry(session, "GET", url, max_retries=2)
            payload = response.json()
            for gw in payload.get("value") or []:
                gw_id = gw.get("id")
                if gw_id:
                    index[gw_id] = {
                        "name": gw.get("displayName"),
                        "type": gw.get("type"),
                    }
            url = payload.get("continuationUri")
    except requests.HTTPError as exc:
        logger.warning("Could not list Fabric gateways: %s", exc)
    return index


def list_fabric_connections(session: requests.Session) -> List[Dict[str, Any]]:
    """List Fabric connections visible to the caller.

    The API is permission-scoped rather than tenant-wide: only connections for
    which the caller has a role are returned. The connection ``id`` matches the
    metadata scan's ``datasourceId`` for bound connections, enabling display
    name and connectivity metadata enrichment. Best effort: returns [] when the
    caller lacks Connection.Read.All or connection permissions.
    """
    connections: List[Dict[str, Any]] = []
    url = f"{FABRIC_BASE}/connections"
    try:
        while url:
            response = request_with_retry(session, "GET", url, max_retries=2)
            payload = response.json()
            connections.extend(payload.get("value") or [])
            url = payload.get("continuationUri")
    except requests.HTTPError as exc:
        logger.warning("Could not list Fabric connections: %s", exc)
    return connections


# ---------------------------------------------------------------------------
# Fabric admin items (all item types, incl. native Fabric artifacts)
# ---------------------------------------------------------------------------
def list_fabric_admin_items(session: requests.Session) -> List[Dict[str, Any]]:
    """List every item in the tenant via the Fabric Admin Items API.

    Returns items with id, type, name/displayName, workspaceId. This is the
    source of truth for Fabric-native items (Lakehouse, Warehouse, Notebook,
    Pipeline, KQL DB, Eventstream, etc.) that the WorkspaceInfo scan does not
    return. Best effort: returns [] on failure (e.g. missing admin rights).
    """
    items: List[Dict[str, Any]] = []
    url = f"{FABRIC_BASE}/admin/items"
    params: Dict[str, str] = {}
    try:
        while True:
            response = request_with_retry(session, "GET", url, params=params)
            payload = response.json()
            batch = payload.get("itemEntities") or payload.get("value") or []
            items.extend(batch)
            token = payload.get("continuationToken")
            if not token:
                break
            params = {"continuationToken": token}
    except requests.HTTPError as exc:
        logger.warning("Could not list Fabric admin items: %s", exc)
    return items


# ---------------------------------------------------------------------------
# Microsoft Graph (optional)
# ---------------------------------------------------------------------------
def graph_get_users_active(
    session: requests.Session, user_ids: Sequence[str]
) -> Dict[str, Optional[bool]]:
    """Return {userId: accountEnabled} for the given ids/UPNs via Graph.

    Best effort: on any error the affected users map to None (Unknown).
    """
    result: Dict[str, Optional[bool]] = {}
    for uid in user_ids:
        if not uid:
            continue
        url = f"{GRAPH_BASE}/users/{uid}?$select=accountEnabled"
        try:
            resp = request_with_retry(session, "GET", url, max_retries=2)
            result[uid] = resp.json().get("accountEnabled")
        except requests.HTTPError as exc:
            logger.debug("Graph user lookup failed for %s: %s", uid, exc)
            result[uid] = None
    return result


def graph_get_group_names(
    session: requests.Session, group_ids: Sequence[str]
) -> Dict[str, Optional[str]]:
    """Return {groupId: displayName} via Graph. Best effort."""
    result: Dict[str, Optional[str]] = {}
    for gid in group_ids:
        if not gid:
            continue
        url = f"{GRAPH_BASE}/groups/{gid}?$select=displayName"
        try:
            resp = request_with_retry(session, "GET", url, max_retries=2)
            result[gid] = resp.json().get("displayName")
        except requests.HTTPError as exc:
            logger.debug("Graph group lookup failed for %s: %s", gid, exc)
            result[gid] = None
    return result
