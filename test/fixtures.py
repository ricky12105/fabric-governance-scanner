"""Structurally faithful scanResult fixture for offline tests.

Mirrors the WorkspaceInfo GetScanResult shape:
https://learn.microsoft.com/rest/api/power-bi/admin/workspace-info-get-scan-result

Covers: two workspaces (dedicated + personal), all item collections, an owner
admin user and an associated security group, an Import model, gateway-bound and
cloud datasources, a misconfigured (personal-gateway) datasource, and a thin
report pointing to a remote workspace.
"""

FINANCE_WS_ID = "11111111-1111-1111-1111-111111111111"
PERSONAL_WS_ID = "22222222-2222-2222-2222-222222222222"
REMOTE_WS_ID = "33333333-3333-3333-3333-333333333333"

SAMPLE_SCAN_RESULT = {
    "workspaces": [
        {
            "id": FINANCE_WS_ID,
            "name": "Finance",
            "type": "Workspace",
            "state": "Active",
            "isOnDedicatedCapacity": True,
            "capacityId": "cap-0001",
            "users": [
                {
                    "principalType": "User",
                    "groupUserAccessRight": "Admin",
                    "identifier": "john@contoso.com",
                    "displayName": "John Nick",
                    "graphId": "graph-john",
                },
                {
                    "principalType": "Group",
                    "groupUserAccessRight": "Member",
                    "identifier": "group-guid-abc",
                    "displayName": "Finance-BI-Users",
                    "graphId": "group-guid-abc",
                },
            ],
            "datasets": [
                {
                    "id": "aaaa1111-0000-0000-0000-000000000001",
                    "name": "Revenue",
                    "configuredBy": "john@contoso.com",
                    "ContentProviderType": "PbixInImportMode",
                    "targetStorageMode": "Abf",
                    "tables": [{"name": "T"}],
                    "datasourceUsages": [
                        {"datasourceInstanceId": "ds-sql-onprem"},
                        {"datasourceInstanceId": "ds-cloud-blob"},
                    ],
                    "misconfiguredDatasourceUsages": [
                        {"datasourceInstanceId": "ds-oracle-bad"}
                    ],
                }
            ],
            "dataflows": [
                {
                    "objectId": "bbbb2222-0000-0000-0000-000000000002",
                    "name": "IngestSql",
                    "configuredBy": "john@contoso.com",
                    "datasourceUsages": [{"datasourceInstanceId": "ds-sql-onprem"}],
                }
            ],
            "reports": [
                {
                    "id": "rrrr0000-0000-0000-0000-000000000001",
                    "name": "Revenue Report",
                    "datasetId": "aaaa1111-0000-0000-0000-000000000001",
                }
            ],
        },
        {
            "id": PERSONAL_WS_ID,
            "name": "Personal",
            "type": "PersonalGroup",
            "state": "Active",
            "isOnDedicatedCapacity": False,
            "datamarts": [
                {
                    "id": "cccc3333-0000-0000-0000-000000000003",
                    "name": "SalesMart",
                    "datasourceUsages": [{"datasourceInstanceId": "ds-sql-onprem"}],
                }
            ],
            "reports": [
                {
                    "id": "rrrr0000-0000-0000-0000-000000000002",
                    "name": "Thin Report",
                    "datasetId": "remote-model",
                    "datasetWorkspaceId": REMOTE_WS_ID,
                }
            ],
        },
    ],
    "datasourceInstances": [
        {
            "datasourceType": "Sql",
            "connectionDetails": {
                "server": "sqlserver.corp.local",
                "database": "FinanceDB",
            },
            "datasourceId": "ds-sql-onprem",
            "gatewayId": "gw-aaaa-0000",
        },
        {
            "datasourceType": "AzureBlobs",
            "connectionDetails": {"url": "https://acct.blob.core.windows.net"},
            "datasourceId": "ds-cloud-blob",
        },
    ],
    "misconfiguredDatasourceInstances": [
        {
            "datasourceType": "Oracle",
            "connectionDetails": {"server": "oracle-host", "database": "ORCL"},
            "datasourceId": "ds-oracle-bad",
            "gatewayId": "gw-bbbb-1111",
        }
    ],
}

# Resolved gateway raw types (as returned by Get Gateway / Fabric list).
GATEWAY_TYPE_INDEX = {
    "gw-aaaa-0000": "OnPremises",          # Enterprise
    "gw-bbbb-1111": "OnPremisesPersonal",  # Personal
}

FABRIC_CONNECTIONS = [
    {
        "id": "ds-sql-onprem",
        "displayName": "Finance SQL via Enterprise Gateway",
        "gatewayId": "gw-aaaa-0000",
        "connectivityType": "OnPremisesGateway",
        "connectionDetails": {"type": "SQL", "path": "sqlserver;FinanceDB"},
        "privacyLevel": "Organizational",
        "credentialDetails": {
            "credentialType": "Windows",
            "singleSignOnType": "Kerberos",
            "connectionEncryption": "Encrypted",
        },
        "connectionRecency": {
            "createdDateTime": "2025-01-01T00:00:00Z",
            "lastBoundDateTime": "2025-02-01T00:00:00Z",
            "lastCredentialUsedDateTime": "2025-02-02T00:00:00Z",
        },
        "myRole": "Owner",
    },
    {
        "id": "ds-oracle-bad",
        "displayName": "",
        "gatewayId": "gw-bbbb-1111",
        "connectivityType": "OnPremisesGatewayPersonal",
        "connectionDetails": {"type": "Oracle", "path": "oracle-host;ORCL"},
        "privacyLevel": "Private",
        "credentialDetails": {"credentialType": "WindowsWithoutImpersonation"},
        "myRole": "User",
    },
]
