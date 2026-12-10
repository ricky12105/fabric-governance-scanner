# Power BI / Microsoft Fabric Workspace Governance Assessment Demo

Tenant-wide governance assessment across all Power BI / Fabric workspaces. Builds a
complete inventory of content, semantic models, data sources, gateway dependencies,
ownership, and an AI-readiness scorecard — delivered as a single multi-tab Excel
workbook.

The design contract (requirement → source field → classification rule) lives in
[spec.md](spec.md).

---

## What it produces

A workbook (`governance_assessment.xlsx`) with six tabs:

| Tab | Grain | Highlights |
| --- | --- | --- |
| **Workspaces** | 1 row / workspace | capacity, state, owners, owner-active, security groups, project GUID, item counts (incl. thin-report count), connection names/types, gateway required/types, personal-gateway dependency, lifecycle status, AI-readiness score + control flags |
| **Items** | 1 row / item | every item incl. Fabric-native types (Lakehouse, Warehouse, Notebook, Pipeline, KQL, Eventstream, …); reports carry an `IsThinReport` (live-connection) flag |
| **SemanticModels** | 1 row / model | model type (Import/DirectQuery/Composite/Direct Lake), connection IDs/names/types, gateway requirement, personal-gateway dependency |
| **Datasources** | 1 row / (item, datasource) | source type + category, connection ID/name/visibility status, connection details, gateway binding + type |
| **Gateways** | 1 row / gateway | name/type (best effort), datasource & workspace usage counts |
| **Connections** | 1 row / visible Fabric connection | display name, connectivity type, gateway, privacy/credential/SSO metadata, recency, role, and scan-reference counts |

Use `--csv-dir DIR` to also emit one CSV per tab.

### Requirement coverage

| # | Requirement | How |
| --- | --- | --- |
| 1 | Content inventory | Scan collections + **Fabric Admin Items API** (native items) |
| 2 | Semantic model type | `ContentProviderType` + `targetStorageMode` → Import/DirectQuery/Composite/Direct Lake; live-connection/thin reports flagged on the Items tab (`IsThinReport`) + counted per workspace |
| 3 | Data sources | `datasourceType` normalized to categories |
| 4 | On-prem gateway required | any bound gateway of on-prem type |
| 5 | Gateway type | Enterprise / Personal / Virtual Network / Cloud connection / None |
| 6 | Legacy personal gateway | models bound to a Personal gateway |
| 7 | Accountable owner | workspace Admin users (`getArtifactUsers`) |
| 8 | Owner active employee | **Microsoft Graph (optional)**; `Unknown` without it |
| 9 | Associated security group | workspace Group principals; names via Graph (optional) |
| 10 | Internal project GUID | **external mapping CSV** join |
| 11 | Lifecycle status | heuristic: state + owner + owner-active + item count + name-duplication |
| 12 | AI-readiness controls | scorecard of governance controls + score |

---

## Requirements

- Python 3.8+
- `pip install -r requirements.txt` (`requests`, `msal`, `openpyxl`)

---

## Admin rights and tenant setup

The scanner APIs return data **only** when both are true:

1. **Caller is a tenant admin** — a Fabric administrator (delegated) or a service
   principal in an approved admin-API security group. Workspace-level admin is not
   sufficient.
2. **Metadata scanning tenant settings are enabled** in the Admin portal
   (*Enhance admin APIs responses with detailed metadata*; for SPs, *Service
   principals can access read-only admin APIs*). If off, scans succeed but return
   empty/partial metadata.

Additional access for full fidelity (all optional / best-effort):

- **Gateway type/name (#5/#6):** the Get Gateway API only returns data if the
  caller is an admin of that gateway. Add the service principal as a gateway admin
  for full resolution; otherwise unresolved gateways show `Unknown`.
- **Fabric-native items (#1):** the Fabric Admin Items API requires Fabric admin
  rights (covered by #1 above).
- **Connection display names:** the Fabric Connections API returns only connections
  for which the caller has a role (or gateway admin rights). Delegated callers need
  `Connection.Read.All` or `Connection.ReadWrite.All`. Service principals and
  managed identities are supported, but must be granted access to the connections.
  Unmatched data sources are marked `NotVisibleOrUnmatched`; visible connections
  with no display name are marked `Unnamed` rather than silently treated as missing.
- **Owner-active / group names (#8/#9):** Microsoft Graph with `Directory.Read.All`
  (or `User.Read.All` + `Group.Read.All`). Enable with `--graph`.

---

## Authentication

### Service principal (recommended for production)

```pwsh
$env:FABRIC_TENANT_ID = "<tenant-id>"
$env:FABRIC_CLIENT_ID = "<app-id>"
$env:FABRIC_CLIENT_SECRET = "<secret>"
python -m scanner --graph
```

### Delegated — sign in as a Fabric admin (no secret)

```pwsh
az login --tenant <TENANT_ID>
python -m scanner --use-azure-cli
```

Always confirm the tenant first: `az account show --query tenantId`.

---

## Regulated / enterprise deployment

Hardening options for regulated environments (e.g. financial services, insurance):

- **Sovereign clouds.** `--cloud AzureUSGovernment` (or `FABRIC_CLOUD`) switches all
  endpoints and the login authority. For other national clouds, override individual
  endpoints via `FABRIC_AUTHORITY_HOST`, `FABRIC_PBI_BASE`, `FABRIC_FABRIC_BASE`,
  `FABRIC_GRAPH_BASE`, `FABRIC_PBI_RESOURCE`, `FABRIC_GRAPH_RESOURCE`.
- **Secret-less auth.**
  - *Certificate:* `--auth certificate` with `FABRIC_CLIENT_CERTIFICATE_PATH` (PEM
    incl. private key) and `FABRIC_CLIENT_CERTIFICATE_THUMBPRINT`.
  - *Managed identity / workload identity:* `--auth managed-identity` (requires the
    optional `azure-identity` package; set `FABRIC_CLIENT_ID` for a user-assigned MI).
- **PII controls.** `--no-pii` pseudonymizes owner UPNs, group identifiers, and
  item owners with a deterministic SHA-256 (distinctness preserved for counts/joins,
  identities removed). Outputs otherwise contain owner emails — store them in a
  restricted location; the `.gitignore` keeps them out of source control.
- **Timeouts.** Every request uses a bounded timeout (`FABRIC_HTTP_TIMEOUT`, default
  120s) so runs can't hang indefinitely.
- **Read-only.** The tool never writes to the tenant — only admin *read* APIs.
- **Least privilege.** For `--graph`, prefer `User.Read.All` + `Group.Read.All`
  over `Directory.Read.All`.
- **Supply chain.** `requirements.txt` is version-pinned; CI (`.github/workflows/ci.yml`)
  runs the tests plus `bandit` (SAST), `pip-audit` (CVEs), and generates a CycloneDX
  SBOM. For a fully hashed lockfile: `pip-compile --generate-hashes requirements.txt`.
- **Egress-controlled networks.** Honors standard `HTTPS_PROXY` / `HTTP_PROXY` env vars.

---

## Usage

```pwsh
# Full assessment (delegated), writing the workbook + per-tab CSVs
python -m scanner --use-azure-cli --csv-dir out

# Quick test on the first 10 workspaces
python -m scanner --use-azure-cli --limit 10

# With project GUID mapping and Graph enrichment
python -m scanner --project-map project_map.csv --graph

# Offline: shape a previously saved scanResult JSON (no auth, no network)
python -m scanner --input scanResult.json
```

### Options

| Flag | Default | Description |
| --- | --- | --- |
| `--output` | `governance_assessment.xlsx` | Output workbook path |
| `--csv-dir` | — | Also write one CSV per sheet into this directory |
| `--project-map` | — | CSV mapping `WorkspaceId`/`WorkspaceName` → `ProjectGuid` (#10) |
| `--graph` | off | Enable Microsoft Graph enrichment (#8, #9) |
| `--skip-gateway-resolution` | off | Skip gateway type/name resolution (faster) |
| `--skip-items-api` | off | Skip the Fabric Admin Items API (omits native items from #1) |
| `--skip-connections-api` | off | Skip connection display-name enrichment and the Connections tab |
| `--exclude-personal` | off | Exclude personal workspaces |
| `--limit N` | 0 (all) | Only scan the first N workspaces |
| `--poll-interval S` | 30 | Seconds between scan-status polls |
| `--use-azure-cli` | off | Delegated auth via the signed-in Azure CLI user |
| `--auth` | auto | `secret` / `certificate` / `managed-identity` / `azure-cli` |
| `--cloud` | `AzureCloud` | Sovereign cloud, e.g. `AzureUSGovernment` |
| `--no-pii` | off | Pseudonymize owner/UPN/group values (SHA-256) in output |
| `--input FILE` | — | Offline mode: read a saved scanResult JSON |

### Project mapping CSV format

```csv
WorkspaceId,WorkspaceName,ProjectGuid
11111111-1111-1111-1111-111111111111,Finance,3fa85f64-5717-4562-b3fc-2c963f66afa6
,Marketing,7c9e6679-7425-40de-944b-e07fc1f90ae7
```

`ProjectGuid` plus at least one of `WorkspaceId` / `WorkspaceName` is required.

---

## API limits and scale

- `getInfo` accepts **100 workspaces per scan** — chunked automatically.
- Limits: **500 `getInfo`/hr**, **500 `getScanResult`/hr**, **16 concurrent scans**.
  Batches run sequentially to stay within limits; `429`/`5xx` are retried with
  backoff honoring `Retry-After`.
- Required batches are `ceil(workspace_count / 100)`; tenants with thousands of
  workspaces remain comfortably within the documented hourly limits.

---

## Architecture

`scanner/` package:

- `api.py` — auth (SP / Azure CLI / Graph), retry, scan orchestration, gateways,
  Fabric admin items.
- `extract.py` — pure transforms: items, semantic models, datasources, owners,
  groups, per-workspace summary.
- `classify.py` — pure rules: model type, datasource category, gateway type,
  gateway-required, lifecycle, readiness.
- `enrich.py` — gateway resolution, project-map join, optional Graph maps.
- `report.py` — Excel workbook + CSV writers.
- `cli.py` — argument parsing and orchestration (`python -m scanner`).

All `extract`/`classify` functions are pure (dict in, dict out) and unit tested
without credentials.

---

## Caveats and limitations

- **Gateway type isn't resolvable tenant-wide** without the caller being an admin
  of each gateway; unresolved ⇒ `Unknown`. Cloud connections show as
  `Cloud connection`.
- **Connection names are permission-scoped.** The Connections API is not a
  tenant-wide admin inventory: only connections visible to the caller are returned.
  Connection enrichment joins exact `DatasourceId` → connection `id`; unmatched
  rows remain in Datasources with `ConnectionNameStatus=NotVisibleOrUnmatched`.
- **Owner-active (#8) and group names (#9)** require Graph; without `--graph` they
  are `Unknown` / group IDs.
- **Project GUID (#10)** exists in no API — supply the mapping CSV.
- **Lifecycle (#11)** is heuristic (no usage/activity signal).
- **Model-type values** map from documented `ContentProviderType` values; rare or
  new values fall through to `Unknown` for review.

---

## Testing

```pwsh
python -m unittest discover -s test -v
```

Fully offline (HTTP mocked). Covers retry/throttling, scan orchestration, all
classifiers, extraction (items, models, datasources, owners/groups, Fabric-item
merge, workspace summary), enrichment (project map, gateway resolution, Graph),
and the report writers.

---

## References

- [Metadata scanning overview](https://learn.microsoft.com/fabric/governance/metadata-scanning-overview)
- [Run metadata scanning](https://learn.microsoft.com/fabric/governance/metadata-scanning-run)
- [Admin - WorkspaceInfo PostWorkspaceInfo](https://learn.microsoft.com/rest/api/power-bi/admin/workspace-info-post-workspace-info)
- [Admin - WorkspaceInfo GetScanResult](https://learn.microsoft.com/rest/api/power-bi/admin/workspace-info-get-scan-result)
- [Gateways - Get Gateway](https://learn.microsoft.com/rest/api/power-bi/gateways/get-gateway)
- [Fabric Admin - Items](https://learn.microsoft.com/rest/api/fabric/admin/items/list-items)
