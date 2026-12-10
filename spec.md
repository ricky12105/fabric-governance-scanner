# Specification — Power BI / Microsoft Fabric Workspace Governance Assessment

This is the contract the implementation is built and tested against. Each business
requirement maps to concrete source fields and deterministic classification rules.

## Scope

Produce a tenant-wide governance assessment across thousands of workspaces. Primary
data source is the Admin **metadata scanning** (WorkspaceInfo) APIs. Optional
enrichment via Microsoft Graph and an external project-mapping file. Deliverable
is a single multi-tab Excel workbook.

## Data acquisition

- Enumerate workspaces: `GET admin/workspaces/modified`.
- Scan in chunks of 100: `POST admin/workspaces/getInfo` with
  `lineage=true&datasourceDetails=true&getArtifactUsers=true`, then poll
  `scanStatus`, then read `scanResult`.
- Gateways: `GET /v1.0/myorg/gateways/{id}` (needs gateway admin) with fallback
  `GET https://api.fabric.microsoft.com/v1/gateways` (membership-scoped).
- Connection display names and metadata: `GET /v1/connections`
  (permission-scoped), joined exactly on scan `datasourceId` → connection `id`.
- Fabric-native items (Lakehouse/Warehouse/Notebook/etc.): if not present in the
  scan result, supplement with the Fabric Admin Items API. **Coverage confirmed
  empirically in P1 before locking.**
- Microsoft Graph (OPTIONAL): user `accountEnabled`, group `displayName`.
- Project GUID: external CSV join.

## Requirement → field → rule

### 1. Content inventory
Per workspace, list every item from scan collections: `reports`, `dashboards`,
`datasets`, `dataflows`, `datamarts` (+ Fabric items if supplemented). Emit item
rows and per-workspace counts by type.

### 2. Semantic model type
From `dataset.ContentProviderType` and `dataset.targetStorageMode`:

| Signal | Classification |
| --- | --- |
| ContentProviderType contains `Import` (InImportMode, PbixInImportMode) | Import |
| contains `DirectQuery` (InDirectQueryMode, PbixInDirectQueryMode) | DirectQuery |
| contains `Composite` (InCompositeMode, PbixInCompositeMode) | Composite |
| targetStorageMode `DirectLake` or ContentProviderType contains `DirectLake` | Direct Lake |
| report with `datasetWorkspaceId` ≠ its workspace (points to remote model) | Live connection / thin report |
| none of the above | Unknown (log for refinement) |

**Values validated against real scan data in P1; mapping refined there.**

### 3. Data source category
Normalize `datasourceType` → one bucket:

| datasourceType | Category |
| --- | --- |
| Sql | SQL Server |
| Oracle | Oracle |
| Snowflake | Snowflake |
| SharePointList, SharePoint | SharePoint |
| File, Folder, Excel, Csv | Files |
| AnalysisServices | Analysis Services |
| (OneLake / Lakehouse / Warehouse endpoints) | Fabric / OneLake |
| everything else (incl. Extension) | Other |

Each datasource row also emits `ConnectionId`, `ConnectionName`,
`ConnectionNameStatus`, `ConnectivityType`, privacy level, credential type, and
the caller's connection role. Status is `Named`, `Unnamed`,
`MetadataScanName`, or `NotVisibleOrUnmatched` so permission gaps are explicit.
Semantic-model and workspace rows aggregate the connection names/types.

### 4. On-premises gateway required?
`True` if any data source used by the model is bound to a gateway whose resolved
type is **Enterprise** or **Personal** (on-prem). VNet/Cloud/None ⇒ `False`.
When gateway type is unresolved, fall back to inferring from on-prem-capable
source types and mark confidence `Inferred`.

### 5. Gateway type
Resolve `gatewayId` → one of:

| Source value | Category |
| --- | --- |
| Get Gateway `Resource` / Fabric `OnPremises` | Enterprise |
| Get Gateway `Personal` / Fabric `OnPremisesPersonal` | Personal |
| Fabric `VirtualNetwork` | Virtual Network |
| datasource bound but resolves to none, type `Extension` | Cloud connection |
| no `gatewayId` | No gateway required |
| bound but unresolved | Unknown |

### 6. Legacy personal gateway dependency
`True` for any semantic model bound to a gateway classified **Personal**.
Depends on #5 resolution; `Unknown` where gateway type can't be resolved.

### 7. Accountable owner
Workspace `users` where `groupUserAccessRight == Admin` and
`principalType == User`. Requires `getArtifactUsers=true`. If none ⇒ workspace is
**orphaned** (no accountable owner). Multiple admins listed; primary = first.

### 8. Owner active employee
OPTIONAL Graph lookup by user `identifier`/`graphId` → `accountEnabled`.
Without Graph ⇒ `Unknown`.

### 9. Associated Entra security group
Workspace `users` where `principalType == Group` → group object IDs. Names via
Graph (OPTIONAL); without Graph, IDs only.

### 10. Internal application / project GUID
Join external mapping CSV (`WorkspaceId` or `WorkspaceName` → `ProjectGuid`).
Unmatched ⇒ blank + flagged missing.

### 11. Lifecycle status
Heuristic (no Activity API):

| Status | Rule |
| --- | --- |
| Orphaned | no Admin user, or workspace `state == Orphaned` |
| Inactive/Empty | 0 items |
| Duplicated | normalized workspace name occurs in >1 workspace |
| Retirement candidate | Orphaned OR Empty OR owner inactive |
| Active | has items AND has an active (or unknown) owner |

Statuses are non-exclusive flags; a single `LifecycleStatus` summary column picks
the most severe (Orphaned > Retirement > Duplicated > Inactive > Active).

### 12. AI-readiness scorecard
Per-workspace boolean controls, plus a score (passed / total):

- HasOwner
- OwnerActive (Unknown treated as not-passed but flagged)
- HasSecurityGroup
- OnDedicatedCapacity
- NoPersonalGatewayDependency
- HasProjectGuid
- NoMisconfiguredDatasource
- HasSensitivityLabel (optional/best-effort)

## Output workbook tabs

| Tab | Grain | Key columns |
| --- | --- | --- |
| Workspaces | 1 row / workspace | Name, Id, CapacityType, State, Owners, OwnerActive, SecurityGroups, ProjectGuid, item counts, GatewayRequired, GatewayTypes, PersonalGatewayDependency, LifecycleStatus, AIReadinessScore + control flags |
| Items | 1 row / item | Workspace, ItemType, Name, Id, ConfiguredBy, Modified |
| SemanticModels | 1 row / model | Workspace, Model, ModelType, ContentProviderType, targetStorageMode, DatasourceCount, GatewayRequired, GatewayTypes, PersonalGatewayDependency |
| Datasources | 1 row / (item, datasource) | existing datasource inventory + DatasourceCategory + GatewayType |
| Gateways | 1 row / gateway | GatewayId, GatewayName, GatewayType, DatasourceCount, WorkspaceCount, DatasourceTypes |
| Connections | 1 row / visible connection | ConnectionId, ConnectionName, ConnectivityType, GatewayId, privacy/credential/SSO metadata, recency, role, reference/model/workspace counts |

## Non-derivable / external inputs

- Project/App GUID (#10): external CSV — no API source.
- Owner-active (#8) and group names (#9): require Graph; degrade to Unknown/IDs.

## Known limitations

- Gateway type is not resolvable tenant-wide without the caller being a gateway
  admin; unresolved ⇒ Unknown. Recommend adding the service principal as admin on
  gateway clusters for full #5/#6 fidelity.
- Connection names are permission-scoped. The Connections API returns only
  connections visible to the caller; unmatched scan datasource IDs remain in the
  Datasources sheet with `NotVisibleOrUnmatched` status.
- Lifecycle is heuristic (no usage/activity signal).
- Model-type field values require validation on live data.
