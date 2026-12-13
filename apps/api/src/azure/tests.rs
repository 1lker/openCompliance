//! Contract tests of the Azure tests on recorded Azure Resource Manager responses. No test
//! calls Azure.

use std::{collections::HashMap, sync::Mutex};

use chrono::{Duration, Utc};
use serde_json::{Value, json};

use open_compliance_entra::entra::{
    Config as EntraConfig, Credentials as EntraCredentials, collect as entra_collect,
    source::{Fetch as EntraFetch, SourceError as EntraSourceError},
};

use super::{
    Config, Credentials, Parameters,
    auth::{self, AuthError, CredentialSource},
    collect::{self, PERMISSIONS_API},
    groups::{GroupDirectory, GroupMemberKind, GroupResolutionError},
    routes::{
        CredentialState, GraphConsent, SubscriptionAccess, Verification, action_matches,
        missing_permissions, verified_health, verify_checks_with, verify_with,
    },
    rules::{self, EssentialEightSettings, RULES},
    run,
    source::{Fetch, GRAPH, RESOURCE_MANAGER, SourceError},
};
use crate::{
    access::{AccessPolicy, Member, Role},
    azure_entra_groups::{EntraGroupDirectory, resolve_groups_with_fetch},
    connector_contract::{
        CheckResult, CoverageReason, CoverageState, Outcome, RuleIdentity,
        health::{HealthChange, HealthState},
    },
};

const SUBSCRIPTION: &str = "6f1c2a4e-8b1d-4c39-9a57-0d2e4b6c8a11";
/// Sorts after `SUBSCRIPTION`, so a run reads it second.
const OTHER_SUBSCRIPTION: &str = "a3d5f7b9-2c4e-4a68-8d0f-1b3c5e7a9d21";
const TENANT: &str = "2b7e9c41-5d3a-4f68-b0c2-71a9e8d4f356";
const OTHER_TENANT: &str = "9d4a1e27-3c6b-48f0-a5d9-e2b17c3f6a80";
const SQL_SERVER_ID: &str = "/subscriptions/6f1c2a4e-8b1d-4c39-9a57-0d2e4b6c8a11/resourceGroups/northwind-data/providers/Microsoft.Sql/servers/northwind-orders";
const SQL_DB_ID: &str = "/subscriptions/6f1c2a4e-8b1d-4c39-9a57-0d2e4b6c8a11/resourceGroups/northwind-data/providers/Microsoft.Sql/servers/northwind-orders/databases/northwind-orders-db";
const VM_ID: &str = "/subscriptions/6f1c2a4e-8b1d-4c39-9a57-0d2e4b6c8a11/resourceGroups/northwind-app/providers/Microsoft.Compute/virtualMachines/northwind-web-01";
const NIC_ID: &str = "/subscriptions/6f1c2a4e-8b1d-4c39-9a57-0d2e4b6c8a11/resourceGroups/northwind-app/providers/Microsoft.Network/networkInterfaces/northwind-web-nic";
const PIP_ID: &str = "/subscriptions/6f1c2a4e-8b1d-4c39-9a57-0d2e4b6c8a11/resourceGroups/northwind-app/providers/Microsoft.Network/publicIPAddresses/northwind-web-pip";
const DCR_ID: &str = "/subscriptions/6f1c2a4e-8b1d-4c39-9a57-0d2e4b6c8a11/resourceGroups/northwind-ops/providers/Microsoft.Insights/dataCollectionRules/northwind-e8-dcr";
const RSV_ID: &str = "/subscriptions/6f1c2a4e-8b1d-4c39-9a57-0d2e4b6c8a11/resourceGroups/northwind-bkp/providers/Microsoft.RecoveryServices/vaults/northwind-rsv";
const WEBAPP_ID: &str = "/subscriptions/6f1c2a4e-8b1d-4c39-9a57-0d2e4b6c8a11/resourceGroups/northwind-web/providers/Microsoft.Web/sites/northwind-portal";
const AKS_ID: &str = "/subscriptions/6f1c2a4e-8b1d-4c39-9a57-0d2e4b6c8a11/resourceGroups/northwind-aks/providers/Microsoft.ContainerService/managedClusters/northwind-aks";
const BACKUP_ADMIN: &str = "11111111-2222-3333-4444-555555555555";
const OWNER_ROLE_GUID: &str = "8e3af657-a8ff-443c-a75c-2fe8c4bcb635";
const OWNER_USER: &str = "22222222-3333-4444-5555-666666666666";
const BACKUP_GROUP_ID: &str = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
const NESTED_BACKUP_GROUP_ID: &str = "bbbbbbbb-cccc-dddd-eeee-ffffffffffff";
const UNAPPROVED_MEMBER: &str = "99999999-8888-7777-6666-555555555555";

struct Recorded {
    responses: HashMap<String, Result<Value, SourceError>>,
    graph_responses: HashMap<String, Result<Value, SourceError>>,
    graph_users: HashMap<String, Result<Value, SourceError>>,
    requested: Mutex<Vec<String>>,
    graph_requested: Mutex<Vec<Value>>,
    graph_user_requested: Mutex<Vec<String>>,
}

impl Recorded {
    fn set(&mut self, url: String, response: Result<Value, SourceError>) {
        self.responses.insert(url, response);
    }

    fn set_graph(&mut self, needle: &str, response: Result<Value, SourceError>) {
        self.graph_responses.insert(needle.to_owned(), response);
    }

    fn set_graph_user(&mut self, url: String, response: Result<Value, SourceError>) {
        self.graph_users.insert(url, response);
    }

    fn list(&mut self, path: &str, api: &str, items: Value) {
        self.set(provider(path, api), Ok(json!({ "value": items })));
    }

    fn fail(&mut self, path: &str, api: &str, error: SourceError) {
        self.set(provider(path, api), Err(error));
    }
}

impl Fetch for Recorded {
    async fn get(&self, url: String) -> Result<Value, SourceError> {
        self.requested
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(url.clone());
        self.responses
            .get(&url)
            .or_else(|| {
                url.split_once("&$filter=")
                    .and_then(|(base, _)| self.responses.get(base))
            })
            .cloned()
            .unwrap_or(Err(SourceError::NotFound))
    }

    async fn post_resource_graph(&self, body: Value) -> Result<Value, SourceError> {
        self.graph_requested
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(body.clone());
        let query = body["query"].as_str().unwrap_or_default();
        for (needle, response) in &self.graph_responses {
            if query.contains(needle) {
                return response.clone();
            }
        }
        Ok(json!({ "data": [] }))
    }

    async fn get_graph(&self, url: String) -> Result<Value, SourceError> {
        self.graph_user_requested
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(url.clone());
        self.graph_users
            .get(&url)
            .cloned()
            .unwrap_or(Err(SourceError::NotFound))
    }
}

struct RecordedEntraFetch {
    responses: HashMap<String, Result<Value, EntraSourceError>>,
    requested: Mutex<Vec<String>>,
}

impl RecordedEntraFetch {
    fn new() -> Self {
        Self {
            responses: HashMap::new(),
            requested: Mutex::new(Vec::new()),
        }
    }

    fn set(&mut self, url: String, response: Result<Value, EntraSourceError>) {
        self.responses.insert(url, response);
    }

    fn requests(&self) -> Vec<String> {
        self.requested
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

impl EntraFetch for RecordedEntraFetch {
    async fn get(&self, url: String) -> Result<Value, EntraSourceError> {
        self.requested
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(url.clone());
        self.responses
            .get(&url)
            .cloned()
            .unwrap_or(Err(EntraSourceError::NotFound))
    }
}

fn provider(path: &str, api: &str) -> String {
    format!("{RESOURCE_MANAGER}/subscriptions/{SUBSCRIPTION}/providers/{path}?api-version={api}")
}

fn subscription_url() -> String {
    format!(
        "{RESOURCE_MANAGER}/subscriptions/{SUBSCRIPTION}?api-version={}",
        collect::SUBSCRIPTIONS_API
    )
}

fn firewall_url() -> String {
    format!(
        "{RESOURCE_MANAGER}{SQL_SERVER_ID}/firewallRules?api-version={}",
        collect::SQL_API
    )
}

const PRICINGS: &str = "Microsoft.Security/pricings";
const CONTACTS: &str = "Microsoft.Security/securityContacts";
const STORAGE: &str = "Microsoft.Storage/storageAccounts";
const NSGS: &str = "Microsoft.Network/networkSecurityGroups";
const SQL: &str = "Microsoft.Sql/servers";
const VAULTS: &str = "Microsoft.KeyVault/vaults";
const DIAGNOSTICS: &str = "Microsoft.Insights/diagnosticSettings";

fn plans(tier: &str) -> Value {
    Value::Array(
        super::DEFAULT_DEFENDER_PLANS
            .iter()
            .map(|plan| json!({ "name": plan, "properties": { "pricingTier": tier } }))
            .collect(),
    )
}

fn contact() -> Value {
    json!({
        "name": "default",
        "properties": {
            "isEnabled": true,
            "emails": "security@northwind.example",
            "notificationsSources": [{ "sourceType": "Alert", "minimalSeverity": "High" }],
            "notificationsByRole": { "state": "On", "roles": ["Owner"] }
        }
    })
}

fn account(name: &str, https: bool, tls: &str, public_blob: bool) -> Value {
    json!({
        "id": format!("/subscriptions/{SUBSCRIPTION}/resourceGroups/northwind-data/providers/Microsoft.Storage/storageAccounts/{name}"),
        "name": name,
        "properties": {
            "supportsHttpsTrafficOnly": https,
            "minimumTlsVersion": tls,
            "allowBlobPublicAccess": public_blob
        }
    })
}

fn nsg_rule(name: &str, source: &str, ports: &str) -> Value {
    json!({
        "name": name,
        "properties": {
            "direction": "Inbound",
            "access": "Allow",
            "protocol": "Tcp",
            "sourceAddressPrefix": source,
            "destinationPortRange": ports,
            "priority": 300
        }
    })
}

fn nsg(rules: Value) -> Value {
    json!({
        "name": "northwind-web-nsg",
        "properties": {
            "securityRules": rules,
            "defaultSecurityRules": [{
                "name": "AllowVnetInBound",
                "properties": {
                    "direction": "Inbound", "access": "Allow", "protocol": "*",
                    "sourceAddressPrefix": "VirtualNetwork", "destinationPortRange": "*",
                    "priority": 65000
                }
            }]
        }
    })
}

fn firewall_rule(name: &str, start: &str, end: &str) -> Value {
    json!({ "name": name, "properties": { "startIpAddress": start, "endIpAddress": end } })
}

/// A subscription where every test passes.
fn compliant() -> Recorded {
    let mut recorded = Recorded {
        responses: HashMap::new(),
        graph_responses: HashMap::new(),
        graph_users: HashMap::new(),
        requested: Mutex::new(Vec::new()),
        graph_requested: Mutex::new(Vec::new()),
        graph_user_requested: Mutex::new(Vec::new()),
    };
    let recent = (Utc::now() - Duration::hours(2)).to_rfc3339();
    recorded.set(
        subscription_url(),
        Ok(json!({
            "subscriptionId": SUBSCRIPTION,
            "displayName": "Northwind Production",
            "tenantId": TENANT,
            "state": "Enabled"
        })),
    );
    recorded.list(PRICINGS, collect::PRICINGS_API, plans("Standard"));
    recorded.list(CONTACTS, collect::SECURITY_CONTACTS_API, json!([contact()]));
    recorded.list(
        STORAGE,
        collect::STORAGE_API,
        json!([account("northwindlogs", true, "TLS1_2", false)]),
    );
    recorded.list(
        NSGS,
        collect::NETWORK_API,
        json!([nsg(json!([nsg_rule("allow-https", "Internet", "443")]))]),
    );
    recorded.list(
        SQL,
        collect::SQL_API,
        json!([{ "id": SQL_SERVER_ID, "name": "northwind-orders", "properties": { "publicNetworkAccess": "Enabled" } }]),
    );
    recorded.set(
        firewall_url(),
        Ok(json!({ "value": [firewall_rule("office", "203.0.113.10", "203.0.113.10")] })),
    );
    recorded.set(
        collect::sql_auditing_url(SQL_SERVER_ID),
        Ok(json!({
            "name": "default",
            "properties": {
                "state": "Enabled",
                "storageEndpoint": "https://northwindaudit.blob.core.windows.net",
                "isAzureMonitorTargetEnabled": true
            }
        })),
    );
    recorded.set(
        collect::sql_databases_url(SQL_SERVER_ID),
        Ok(json!({
            "value": [
                { "id": format!("{SQL_SERVER_ID}/databases/master"), "name": "master" },
                { "id": SQL_DB_ID, "name": "northwind-orders-db" }
            ]
        })),
    );
    recorded.set(
        collect::sql_tde_url(SQL_DB_ID),
        Ok(json!({
            "name": "current",
            "properties": { "state": "Enabled" }
        })),
    );
    recorded.list(
        VAULTS,
        collect::KEY_VAULT_API,
        json!([{ "name": "northwind-keys", "properties": { "enableSoftDelete": true, "enablePurgeProtection": true } }]),
    );
    recorded.list(
        DIAGNOSTICS,
        collect::DIAGNOSTIC_SETTINGS_API,
        json!([{
            "name": "activity-to-workspace",
            "properties": {
                "workspaceId": "/subscriptions/6f1c2a4e-8b1d-4c39-9a57-0d2e4b6c8a11/resourceGroups/northwind-ops/providers/Microsoft.OperationalInsights/workspaces/northwind-logs",
                "logs": [
                    { "category": "Administrative", "enabled": true },
                    { "category": "Security", "enabled": true },
                    { "category": "Policy", "enabled": false }
                ]
            }
        }]),
    );
    recorded.list(
        "Microsoft.Security/assessments",
        collect::ASSESSMENTS_API,
        json!([{
            "name": "va-vm",
            "properties": {
                "displayName": "Machines should have a vulnerability assessment solution",
                "status": { "code": "Healthy" }
            }
        }]),
    );
    recorded.list(
        "Microsoft.Security/subAssessments",
        collect::SUB_ASSESSMENTS_API,
        json!([]),
    );
    recorded.list(
        "Microsoft.Security/alerts",
        rules::defender_alerts::SECURITY_ALERTS_API,
        json!([]),
    );
    recorded.set_graph("softwarepatches", Ok(json!({ "data": [] })));
    recorded.set_graph(
        "patchassessmentresults'",
        Ok(json!({
            "data": [{
                "id": format!("{VM_ID}/patchAssessmentResults/latest"),
                "type": "microsoft.compute/virtualmachines/patchassessmentresults",
                "properties": { "lastModifiedDateTime": recent }
            }]
        })),
    );
    recorded.list(
        "Microsoft.Compute/virtualMachines",
        collect::COMPUTE_API,
        json!([{
            "id": VM_ID,
            "name": "northwind-web-01",
            "properties": {
                "storageProfile": { "osDisk": { "osType": "Windows" } },
                "networkProfile": { "networkInterfaces": [{ "id": NIC_ID }] }
            }
        }]),
    );
    recorded.set(
        format!(
            "{RESOURCE_MANAGER}{VM_ID}/instanceView?api-version={}",
            collect::COMPUTE_API
        ),
        Ok(json!({
            "osName": "Windows Server 2025 Datacenter",
            "osVersion": "10.0.26100",
            "statuses": [{ "code": "PowerState/running" }]
        })),
    );
    recorded.set(
        format!(
            "{RESOURCE_MANAGER}{VM_ID}/providers/Microsoft.Insights/dataCollectionRuleAssociations?api-version={}",
            collect::MONITOR_DCR_API
        ),
        Ok(json!({ "value": [{ "name": "e8-assoc", "properties": { "dataCollectionRuleId": DCR_ID } }] })),
    );
    recorded.list(
        "Microsoft.Network/networkInterfaces",
        collect::NETWORK_API,
        json!([{
            "id": NIC_ID,
            "name": "northwind-web-nic",
            "properties": {
                "virtualMachine": { "id": VM_ID },
                "ipConfigurations": [{ "properties": { "publicIPAddress": { "id": PIP_ID } } }]
            }
        }]),
    );
    recorded.list(
        "Microsoft.Network/publicIPAddresses",
        collect::NETWORK_API,
        json!([{ "id": PIP_ID, "name": "northwind-web-pip", "properties": { "ipAddress": "203.0.113.5" } }]),
    );
    recorded.list(
        "Microsoft.Network/loadBalancers",
        collect::NETWORK_API,
        json!([]),
    );
    recorded.list(
        "Microsoft.Network/applicationGateways",
        collect::NETWORK_API,
        json!([]),
    );
    recorded.list(
        "Microsoft.GuestConfiguration/guestConfigurationAssignments",
        collect::GUEST_CONFIG_API,
        json!([{
            "name": "e8-windows-hardening",
            "properties": {
                "targetResourceId": VM_ID,
                "complianceStatus": "Compliant",
                "guestConfiguration": { "name": "e8-windows-hardening", "assignmentType": "ApplyAndMonitor" }
            }
        }]),
    );
    recorded.list(
        "Microsoft.Insights/dataCollectionRules",
        collect::MONITOR_DCR_API,
        json!([{
            "id": DCR_ID,
            "name": "northwind-e8-dcr",
            "properties": {
                "dataSources": {
                    "windowsEventLogs": [{
                        "name": "e8-events",
                        "streams": ["Microsoft-Event"],
                        "xPathQueries": [
                            "Microsoft-Windows-CodeIntegrity/Operational!*",
                            "Microsoft-Windows-AppLocker/EXE and DLL!*",
                            "Microsoft-Windows-AppLocker/MSI and Script!*",
                            "Microsoft-Windows-AppLocker/Packaged app-Execution!*",
                            "Microsoft-Windows-PowerShell/Operational!*",
                            "Security!*",
                            "Security!*[System[(EventID=4688)]]"
                        ]
                    }],
                    "logFiles": [{
                        "name": "powershell-transcripts",
                        "streams": ["Custom-PowerShellTranscripts_CL"],
                        "filePatterns": ["C:\\ProgramData\\PowerShellTranscripts\\*.txt"]
                    }]
                },
                "destinations": {
                    "logAnalytics": [{
                        "name": "central-law",
                        "workspaceResourceId": "/subscriptions/6f1c2a4e-8b1d-4c39-9a57-0d2e4b6c8a11/resourceGroups/northwind-ops/providers/Microsoft.OperationalInsights/workspaces/northwind-logs"
                    }]
                },
                "dataFlows": [
                    { "streams": ["Microsoft-Event"], "destinations": ["central-law"] },
                    { "streams": ["Custom-PowerShellTranscripts_CL"], "destinations": ["central-law"] }
                ]
            }
        }]),
    );
    recorded.list(
        "Microsoft.Authorization/roleDefinitions",
        collect::PERMISSIONS_API,
        json!([{
            "id": format!("/subscriptions/{SUBSCRIPTION}/providers/Microsoft.Authorization/roleDefinitions/{OWNER_ROLE_GUID}"),
            "name": OWNER_ROLE_GUID,
            "properties": { "roleName": "Owner", "type": "BuiltInRole" }
        }]),
    );
    recorded.list(
        "Microsoft.Insights/scheduledQueryRules",
        rules::server_log_alerts::SCHEDULED_QUERY_RULES_API,
        json!([{
            "id": format!("/subscriptions/{SUBSCRIPTION}/resourceGroups/northwind-ops/providers/Microsoft.Insights/scheduledQueryRules/server-security-alerts"),
            "name": "server-security-alerts",
            "properties": {
                "enabled": true,
                "scopes": ["/subscriptions/6f1c2a4e-8b1d-4c39-9a57-0d2e4b6c8a11/resourceGroups/northwind-ops/providers/Microsoft.OperationalInsights/workspaces/northwind-logs"],
                "evaluationFrequency": "PT5M",
                "windowSize": "PT15M",
                "actions": {
                    "actionGroups": ["/subscriptions/6f1c2a4e-8b1d-4c39-9a57-0d2e4b6c8a11/resourceGroups/northwind-ops/providers/Microsoft.Insights/actionGroups/secops"]
                }
            }
        }]),
    );
    recorded.set(
        super::collect_immutability::workspaces_url(SUBSCRIPTION),
        Ok(json!({
            "value": [{
                "id": format!("/subscriptions/{SUBSCRIPTION}/resourceGroups/northwind-ops/providers/Microsoft.OperationalInsights/workspaces/northwind-logs"),
                "name": "northwind-logs",
                "properties": {
                    "retentionInDays": 90,
                    "features": { "immediatePurgeDataOn30Days": false }
                }
            }]
        })),
    );
    recorded.set(
        super::collect_immutability::locks_url(SUBSCRIPTION),
        Ok(json!({
            "value": [{
                "id": format!("/subscriptions/{SUBSCRIPTION}/providers/Microsoft.Authorization/locks/protect-logs"),
                "name": "protect-logs",
                "properties": { "level": "CanNotDelete" }
            }]
        })),
    );
    let default_role_assignments = json!({
        "value": [{
            "id": format!("/subscriptions/{SUBSCRIPTION}/providers/Microsoft.Authorization/roleAssignments/owner-1"),
            "name": "owner-1",
            "properties": {
                "principalId": OWNER_USER,
                "principalType": "User",
                "roleDefinitionId": format!("/subscriptions/{SUBSCRIPTION}/providers/Microsoft.Authorization/roleDefinitions/{OWNER_ROLE_GUID}"),
                "scope": format!("/subscriptions/{SUBSCRIPTION}"),
                "createdOn": recent
            }
        }]
    });
    recorded.set(
        collect::subscription_role_assignments_url(SUBSCRIPTION),
        Ok(default_role_assignments.clone()),
    );
    recorded.set(
        collect::subscription_all_role_assignments_url(SUBSCRIPTION),
        Ok(default_role_assignments),
    );
    recorded.set_graph_user(
        collect::graph_user_url(OWNER_USER),
        Ok(json!({
            "id": OWNER_USER,
            "userPrincipalName": "priya@northwind.example",
            "userType": "Member",
            "accountEnabled": true
        })),
    );
    recorded.set_graph_user(collect::graph_users_probe_url(), Ok(json!({ "value": [] })));
    recorded.list(
        "Microsoft.RecoveryServices/vaults",
        collect::RECOVERY_SERVICES_API,
        json!([{
            "id": RSV_ID,
            "name": "northwind-rsv",
            "properties": {
                "redundancySettings": {
                    "standardTierStorageRedundancy": "GeoRedundant",
                    "crossRegionRestore": "Enabled"
                },
                "securitySettings": {
                    "immutabilitySettings": { "state": "Locked" },
                    "softDeleteSettings": {
                        "softDeleteState": "AlwaysON",
                        "softDeleteRetentionPeriodInDays": 14
                    }
                }
            }
        }]),
    );
    recorded.set(
        collect::vault_role_assignments_url(RSV_ID),
        Ok(json!({
            "value": [{
                "name": "backup-admin",
                "properties": {
                    "principalId": BACKUP_ADMIN,
                    "principalType": "User",
                    "roleDefinitionId": format!("/subscriptions/{SUBSCRIPTION}/providers/Microsoft.Authorization/roleDefinitions/5e467623-bb1f-42f4-a55d-6e525e11384b"),
                    "scope": RSV_ID
                }
            }]
        })),
    );
    recorded.set(
        format!(
            "{RESOURCE_MANAGER}{RSV_ID}/backupPolicies?api-version={}",
            collect::RECOVERY_SERVICES_API
        ),
        Ok(json!({
            "value": [{
                "id": format!("{RSV_ID}/backupPolicies/daily-30d"),
                "name": "daily-30d",
                "properties": {
                    "retentionPolicy": {
                        "dailySchedule": { "retentionDuration": { "count": 30, "durationType": "Days" } }
                    }
                }
            }]
        })),
    );
    recorded.set(
        format!(
            "{RESOURCE_MANAGER}{RSV_ID}/backupProtectedItems?api-version={}",
            collect::RECOVERY_SERVICES_API
        ),
        Ok(json!({
            "value": [{
                "name": "vm-web-01",
                "properties": {
                    "sourceResourceId": VM_ID,
                    "policyId": format!("{RSV_ID}/backupPolicies/daily-30d"),
                    "protectionState": "Protected",
                    "lastBackupStatus": "Completed",
                    "lastBackupTime": recent
                }
            }]
        })),
    );
    recorded.set(
        format!(
            "{RESOURCE_MANAGER}{RSV_ID}/backupJobs?api-version={}",
            collect::RECOVERY_SERVICES_API
        ),
        Ok(json!({
            "value": [{
                "name": "restore-1",
                "properties": {
                    "operation": "Restore",
                    "status": "Completed",
                    "startTime": recent,
                    "endTime": recent
                }
            }]
        })),
    );
    recorded.set(
        format!(
            "{RESOURCE_MANAGER}{RSV_ID}/backupResourceGuardProxies?api-version={}",
            collect::RECOVERY_SERVICES_API
        ),
        Ok(json!({ "value": [] })),
    );
    recorded.set(
        collect::vault_storage_config_url(RSV_ID),
        Ok(json!({
            "name": "vaultstorageconfig",
            "properties": {
                "storageModelType": "GeoRedundant",
                "crossRegionRestoreFlag": true
            }
        })),
    );
    recorded.list(
        "Microsoft.DataProtection/backupVaults",
        collect::DATA_PROTECTION_API,
        json!([]),
    );
    recorded.list(
        "Microsoft.Web/sites",
        collect::WEB_APPS_API,
        json!([{ "id": WEBAPP_ID, "name": "northwind-portal" }]),
    );
    recorded.set(
        format!(
            "{RESOURCE_MANAGER}{WEBAPP_ID}/config/web?api-version={}",
            collect::WEB_APPS_API
        ),
        Ok(json!({ "name": "web", "properties": { "linuxFxVersion": "NODE|22-lts" } })),
    );
    recorded.list(
        "Microsoft.ContainerService/managedClusters",
        collect::AKS_API,
        json!([{ "id": AKS_ID, "name": "northwind-aks", "properties": { "currentKubernetesVersion": "1.35.1" } }]),
    );
    recorded
}

/// Parameters an operator set in place of the defaults.
fn parameters() -> Parameters {
    Parameters {
        internet_sources: vec!["*".into(), "0.0.0.0/0".into(), "Internet".into()],
        rdp_ports: vec![3389],
        ssh_ports: vec![22],
        activity_log_categories: vec!["Administrative".into(), "Security".into()],
        ..Parameters::default()
    }
}

/// Workspace Essential Eight test settings matching the compliant fixture.
fn essential_eight_settings() -> EssentialEightSettings {
    EssentialEightSettings::defaults()
        .with_approved_backup_admins(&[BACKUP_ADMIN])
        .with_machine_config_packages(&["e8-windows-hardening"])
        .with_backup_min_retention_days(30)
        .with_backup_max_age_hours("24")
        .with_backup_restore_test_interval_days(30)
        .with_backup_job_history_days(30)
        .with_backup_required_redundancy(&["GeoRedundant"])
        .with_backup_soft_delete_min_days(14)
        .with_require_backup_mua(false)
        .with_defender_alert_slas("High", "24", None, None, None)
        .with_event_log_min_retention_days(90)
        .with_approved_log_admins(&[OWNER_USER])
        .with_server_log_alert_rules(&["server-security-alerts"])
}

fn config(parameters: Parameters) -> Config {
    Config {
        workspace: "northwind".into(),
        tenant_id: TENANT.into(),
        subscriptions: vec![SUBSCRIPTION.into()],
        credentials: Credentials::AzureCli,
        parameters,
    }
}

async fn results(recorded: &Recorded, parameters: Parameters) -> Vec<CheckResult> {
    run::collect_with_settings(
        recorded,
        &config(parameters),
        &essential_eight_settings(),
        None,
    )
    .await
    .unwrap()
}

fn of(results: &[CheckResult], rule: RuleIdentity) -> &CheckResult {
    results
        .iter()
        .find(|result| result.collection().rule.id == rule.id)
        .unwrap()
}

fn outcome(results: &[CheckResult], rule: RuleIdentity) -> Outcome {
    of(results, rule).outcome()
}

#[tokio::test]
async fn a_compliant_subscription_passes_every_test_with_one_check_each() {
    let results = results(&compliant(), parameters()).await;
    assert_eq!(results.len(), RULES.len());
    for result in &results {
        assert_eq!(
            result.outcome(),
            Outcome::Passed,
            "{}",
            result.collection().rule.id
        );
        assert_eq!(
            result.collection().coverage.state(),
            CoverageState::Complete
        );
        assert_eq!(result.collection().target.id, SUBSCRIPTION);
        assert_eq!(result.collection().target.name, "Northwind Production");
    }
}

#[tokio::test]
async fn server_log_alerts_passes_with_linux_vm_and_syslog_dcr_through_collect_with_settings() {
    const LINUX_VM_ID: &str = "/subscriptions/6f1c2a4e-8b1d-4c39-9a57-0d2e4b6c8a11/resourceGroups/northwind-app/providers/Microsoft.Compute/virtualMachines/northwind-linux-01";
    const LINUX_NIC_ID: &str = "/subscriptions/6f1c2a4e-8b1d-4c39-9a57-0d2e4b6c8a11/resourceGroups/northwind-app/providers/Microsoft.Network/networkInterfaces/northwind-linux-nic";
    const LINUX_DCR_ID: &str = "/subscriptions/6f1c2a4e-8b1d-4c39-9a57-0d2e4b6c8a11/resourceGroups/northwind-ops/providers/Microsoft.Insights/dataCollectionRules/northwind-linux-syslog-dcr";
    const LAW_ID: &str = "/subscriptions/6f1c2a4e-8b1d-4c39-9a57-0d2e4b6c8a11/resourceGroups/northwind-ops/providers/Microsoft.OperationalInsights/workspaces/northwind-logs";

    let mut recorded = compliant();
    recorded.list(
        "Microsoft.Compute/virtualMachines",
        collect::COMPUTE_API,
        json!([
            {
                "id": VM_ID,
                "name": "northwind-web-01",
                "properties": {
                    "storageProfile": { "osDisk": { "osType": "Windows" } },
                    "networkProfile": { "networkInterfaces": [{ "id": NIC_ID }] }
                }
            },
            {
                "id": LINUX_VM_ID,
                "name": "northwind-linux-01",
                "properties": {
                    "storageProfile": { "osDisk": { "osType": "Linux" } },
                    "networkProfile": { "networkInterfaces": [{ "id": LINUX_NIC_ID }] }
                }
            }
        ]),
    );
    recorded.set(
        format!(
            "{RESOURCE_MANAGER}{LINUX_VM_ID}/instanceView?api-version={}",
            collect::COMPUTE_API
        ),
        Ok(json!({
            "osName": "Ubuntu 24.04.2 LTS",
            "osVersion": "24.04",
            "statuses": [{ "code": "PowerState/running" }]
        })),
    );
    recorded.list(
        "Microsoft.Network/networkInterfaces",
        collect::NETWORK_API,
        json!([
            {
                "id": NIC_ID,
                "name": "northwind-web-nic",
                "properties": {
                    "virtualMachine": { "id": VM_ID },
                    "ipConfigurations": [{ "properties": { "publicIPAddress": { "id": PIP_ID } } }]
                }
            },
            {
                "id": LINUX_NIC_ID,
                "name": "northwind-linux-nic",
                "properties": {
                    "virtualMachine": { "id": LINUX_VM_ID },
                    "ipConfigurations": [{ "properties": {} }]
                }
            }
        ]),
    );
    recorded.list(
        "Microsoft.Insights/dataCollectionRules",
        collect::MONITOR_DCR_API,
        json!([
            {
                "id": DCR_ID,
                "name": "northwind-e8-dcr",
                "properties": {
                    "dataSources": {
                        "windowsEventLogs": [{
                            "name": "e8-events",
                            "streams": ["Microsoft-Event"],
                            "xPathQueries": [
                                "Microsoft-Windows-CodeIntegrity/Operational!*",
                                "Microsoft-Windows-AppLocker/EXE and DLL!*",
                                "Microsoft-Windows-AppLocker/MSI and Script!*",
                                "Microsoft-Windows-AppLocker/Packaged app-Execution!*",
                                "Microsoft-Windows-PowerShell/Operational!*",
                                "Security!*",
                                "Security!*[System[(EventID=4688)]]"
                            ]
                        }],
                        "logFiles": [{
                            "name": "powershell-transcripts",
                            "streams": ["Custom-PowerShellTranscripts_CL"],
                            "filePatterns": ["C:\\ProgramData\\PowerShellTranscripts\\*.txt"]
                        }]
                    },
                    "destinations": {
                        "logAnalytics": [{
                            "name": "central-law",
                            "workspaceResourceId": LAW_ID
                        }]
                    },
                    "dataFlows": [
                        { "streams": ["Microsoft-Event"], "destinations": ["central-law"] },
                        { "streams": ["Custom-PowerShellTranscripts_CL"], "destinations": ["central-law"] }
                    ]
                }
            },
            {
                "id": LINUX_DCR_ID,
                "name": "northwind-linux-syslog-dcr",
                "properties": {
                    "dataSources": {
                        "syslog": [{
                            "name": "linux-security-syslog",
                            "streams": ["Microsoft-Syslog"],
                            "facilityNames": ["auth", "authpriv", "syslog"],
                            "logLevels": [
                                "Info",
                                "Notice",
                                "Warning",
                                "Error",
                                "Critical",
                                "Alert",
                                "Emergency"
                            ]
                        }]
                    },
                    "destinations": {
                        "logAnalytics": [{
                            "name": "central-law",
                            "workspaceResourceId": LAW_ID
                        }]
                    },
                    "dataFlows": [
                        { "streams": ["Microsoft-Syslog"], "destinations": ["central-law"] }
                    ]
                }
            }
        ]),
    );
    let linux_dcra_url = format!(
        "{RESOURCE_MANAGER}{LINUX_VM_ID}/providers/Microsoft.Insights/dataCollectionRuleAssociations?api-version={}",
        collect::MONITOR_DCR_API
    );
    recorded.set(
        linux_dcra_url.clone(),
        Ok(json!({
            "value": [{
                "name": "linux-syslog-assoc",
                "properties": { "dataCollectionRuleId": LINUX_DCR_ID }
            }]
        })),
    );

    let found = run::collect_with_settings(
        &recorded,
        &config(parameters()),
        &essential_eight_settings(),
        None,
    )
    .await
    .unwrap();
    let passed = of(&found, rules::MONITOR_SERVER_LOG_COLLECTION_AND_ALERTS);
    assert_eq!(passed.outcome(), Outcome::Passed);
    assert_eq!(
        passed.collection().coverage.state(),
        CoverageState::Complete
    );
    assert!(
        passed.observations().iter().any(|obs| {
            obs.detail.contains("northwind-linux-01")
                && obs.detail.contains("OS=Linux")
                && obs
                    .detail
                    .contains("routed syslog streams=[microsoft-syslog]")
        }),
        "expected Linux VM syslog observation; got: {:?}",
        passed.observations()
    );

    // Removing the Linux VM's DCR association fails server_log_alerts.
    recorded.set(linux_dcra_url, Ok(json!({ "value": [] })));
    let after = run::collect_with_settings(
        &recorded,
        &config(parameters()),
        &essential_eight_settings(),
        None,
    )
    .await
    .unwrap();
    let failed = of(&after, rules::MONITOR_SERVER_LOG_COLLECTION_AND_ALERTS);
    assert_eq!(failed.outcome(), Outcome::Failed);
    let missing_dcr = "no Azure Monitor Data Collection Rule associated for Linux";
    assert!(
        failed.observations().iter().any(|obs| {
            obs.detail.contains("northwind-linux-01")
                && obs.detail.contains("OS=Linux")
                && obs.detail.contains(missing_dcr)
        }),
        "expected failing Linux VM observation without DCR association; got: {:?}",
        failed.observations()
    );
}

#[tokio::test]
async fn every_request_is_a_read_of_resource_manager_in_the_subscription() {
    let recorded = compliant();
    results(&recorded, parameters()).await;
    let requested = recorded.requested.lock().unwrap().clone();
    assert!(!requested.is_empty());
    assert!(requested.iter().all(|url| {
        url.starts_with(&format!("{RESOURCE_MANAGER}/subscriptions/{SUBSCRIPTION}"))
    }));
    let graph = recorded.graph_requested.lock().unwrap().clone();
    assert!(!graph.is_empty());
    assert!(
        graph
            .iter()
            .all(|body| body["subscriptions"] == json!([SUBSCRIPTION]))
    );
    let graph_users = recorded.graph_user_requested.lock().unwrap().clone();
    assert!(!graph_users.is_empty());
    assert!(
        graph_users
            .iter()
            .all(|url| url.starts_with(&format!("{GRAPH}/users/")))
    );
}

#[tokio::test]
async fn a_free_defender_plan_fails_and_a_plan_not_offered_is_insufficient() {
    let mut recorded = compliant();
    let mut items = plans("Standard");
    items[4]["properties"]["pricingTier"] = json!("Free");
    recorded.list(PRICINGS, collect::PRICINGS_API, items);
    assert_eq!(
        outcome(
            &results(&recorded, parameters()).await,
            rules::DEFENDER_PLANS
        ),
        Outcome::Failed
    );

    let mut items = plans("Standard");
    items.as_array_mut().unwrap().pop();
    recorded.list(PRICINGS, collect::PRICINGS_API, items);
    assert_eq!(
        outcome(
            &results(&recorded, parameters()).await,
            rules::DEFENDER_PLANS
        ),
        Outcome::InsufficientEvidence
    );
}

#[tokio::test]
async fn a_deprecated_plan_is_checked_through_its_replacements() {
    let mut recorded = compliant();
    let mut items = plans("Standard");
    items[0]["properties"] =
        json!({ "pricingTier": "Free", "deprecated": true, "replacedBy": ["Containers"] });
    recorded.list(PRICINGS, collect::PRICINGS_API, items.clone());
    assert_eq!(
        outcome(
            &results(&recorded, parameters()).await,
            rules::DEFENDER_PLANS
        ),
        Outcome::Passed
    );
    items[8]["properties"]["pricingTier"] = json!("Free");
    recorded.list(PRICINGS, collect::PRICINGS_API, items);
    assert_eq!(
        outcome(
            &results(&recorded, parameters()).await,
            rules::DEFENDER_PLANS
        ),
        Outcome::Failed
    );
}

#[tokio::test]
async fn a_disabled_contact_fails_both_contact_tests() {
    let mut recorded = compliant();
    let mut disabled = contact();
    disabled["properties"]["isEnabled"] = json!(false);
    recorded.list(CONTACTS, collect::SECURITY_CONTACTS_API, json!([disabled]));
    let found = results(&recorded, parameters()).await;
    assert_eq!(outcome(&found, rules::SECURITY_CONTACT), Outcome::Failed);
    assert_eq!(outcome(&found, rules::ALERT_NOTIFICATIONS), Outcome::Failed);

    recorded.list(CONTACTS, collect::SECURITY_CONTACTS_API, json!([contact()]));
    let found = results(&recorded, parameters()).await;
    assert_eq!(outcome(&found, rules::SECURITY_CONTACT), Outcome::Passed);
    // A contact's email address is never recorded.
    let detail: Vec<&str> = of(&found, rules::SECURITY_CONTACT)
        .observations()
        .iter()
        .map(|fact| fact.detail.as_str())
        .collect();
    assert!(
        detail
            .iter()
            .all(|text| !text.contains("northwind.example"))
    );
}

/// A contact's minimal severity is a threshold: the contact is sent every alert at or above
/// it, so it passes when it is at or below the most severe accepted severity.
#[tokio::test]
async fn a_contact_passes_alert_notifications_at_or_below_the_most_severe_accepted_severity() {
    let mut recorded = compliant();
    let cases: [(&[&str], &str, Outcome); 11] = [
        (super::DEFAULT_ALERT_SEVERITIES, "High", Outcome::Passed),
        (super::DEFAULT_ALERT_SEVERITIES, "Medium", Outcome::Passed),
        (super::DEFAULT_ALERT_SEVERITIES, "Low", Outcome::Passed),
        (&["Medium"], "High", Outcome::Failed),
        (&["Medium"], "Medium", Outcome::Passed),
        (&["Medium"], "Low", Outcome::Passed),
        (&["Low"], "High", Outcome::Failed),
        (&["Low"], "Medium", Outcome::Failed),
        (&["Low"], "Low", Outcome::Passed),
        // The most severe accepted value decides, whatever else is listed.
        (&["Low", "Medium"], "High", Outcome::Failed),
        (&["Low", "Medium"], "Medium", Outcome::Passed),
    ];
    for (accepted, minimal, expected) in cases {
        let mut set = contact();
        set["properties"]["notificationsSources"][0]["minimalSeverity"] = json!(minimal);
        recorded.list(CONTACTS, collect::SECURITY_CONTACTS_API, json!([set]));
        let accepting = Parameters {
            alert_severities: accepted.iter().map(|value| (*value).to_owned()).collect(),
            ..parameters()
        };
        assert_eq!(
            outcome(
                &results(&recorded, accepting).await,
                rules::ALERT_NOTIFICATIONS
            ),
            expected,
            "accepted {accepted:?}, contact minimal severity {minimal}"
        );
    }
    // A contact without an Alert source is sent no alerts.
    let mut unset = contact();
    unset["properties"]["notificationsSources"] = json!([]);
    recorded.list(CONTACTS, collect::SECURITY_CONTACTS_API, json!([unset]));
    assert_eq!(
        outcome(
            &results(&recorded, parameters()).await,
            rules::ALERT_NOTIFICATIONS
        ),
        Outcome::Failed
    );
}

#[tokio::test]
async fn unreadable_security_contacts_are_insufficient() {
    let mut recorded = compliant();
    recorded.fail(
        CONTACTS,
        collect::SECURITY_CONTACTS_API,
        SourceError::PermissionDenied,
    );
    let found = results(&recorded, parameters()).await;
    for rule in [rules::SECURITY_CONTACT, rules::ALERT_NOTIFICATIONS] {
        let result = of(&found, rule);
        assert_eq!(result.outcome(), Outcome::InsufficientEvidence);
        assert_eq!(
            result.collection().coverage.reasons(),
            [CoverageReason::MissingPermission]
        );
    }
}

#[tokio::test]
async fn storage_accounts_fail_each_property_on_its_own() {
    let mut recorded = compliant();
    recorded.list(
        STORAGE,
        collect::STORAGE_API,
        json!([
            account("northwindlogs", true, "TLS1_2", false),
            account("northwindexports", false, "TLS1_0", true)
        ]),
    );
    let found = results(&recorded, parameters()).await;
    assert_eq!(
        outcome(&found, rules::STORAGE_SECURE_TRANSFER),
        Outcome::Failed
    );
    assert_eq!(outcome(&found, rules::STORAGE_MIN_TLS), Outcome::Failed);
    assert_eq!(
        outcome(&found, rules::STORAGE_NO_PUBLIC_BLOB),
        Outcome::Failed
    );

    // An unset minimum TLS version means the oldest and fails; the version is a parameter.
    let mut unset = account("northwindlogs", true, "TLS1_2", false);
    unset["properties"]["minimumTlsVersion"] = Value::Null;
    recorded.list(STORAGE, collect::STORAGE_API, json!([unset]));
    assert_eq!(
        outcome(
            &results(&recorded, parameters()).await,
            rules::STORAGE_MIN_TLS
        ),
        Outcome::Failed
    );
    recorded.list(
        STORAGE,
        collect::STORAGE_API,
        json!([account("northwindlogs", true, "TLS1_1", false)]),
    );
    let older = Parameters {
        minimum_tls_version: "TLS1_1".into(),
        ..parameters()
    };
    assert_eq!(
        outcome(&results(&recorded, older).await, rules::STORAGE_MIN_TLS),
        Outcome::Passed
    );
}

#[tokio::test]
async fn a_subscription_without_storage_accounts_is_not_applicable() {
    let mut recorded = compliant();
    recorded.list(STORAGE, collect::STORAGE_API, json!([]));
    let found = results(&recorded, parameters()).await;
    assert_eq!(
        outcome(&found, rules::STORAGE_SECURE_TRANSFER),
        Outcome::NotApplicable
    );
}

#[tokio::test]
async fn a_storage_listing_refused_is_insufficient_and_never_passes() {
    let mut recorded = compliant();
    recorded.fail(STORAGE, collect::STORAGE_API, SourceError::PermissionDenied);
    let found = results(&recorded, parameters()).await;
    for rule in [
        rules::STORAGE_SECURE_TRANSFER,
        rules::STORAGE_MIN_TLS,
        rules::STORAGE_NO_PUBLIC_BLOB,
    ] {
        let result = of(&found, rule);
        assert_eq!(result.outcome(), Outcome::InsufficientEvidence);
        assert_eq!(result.collection().coverage.state(), CoverageState::Unknown);
        assert_eq!(
            result.collection().coverage.reasons(),
            [CoverageReason::MissingPermission]
        );
    }
}

#[tokio::test]
async fn a_second_page_is_read_and_a_repeated_next_link_is_a_gap() {
    let mut recorded = compliant();
    let second = format!("{}&$skiptoken=2", provider(STORAGE, collect::STORAGE_API));
    recorded.set(
        provider(STORAGE, collect::STORAGE_API),
        Ok(json!({ "value": [account("northwindlogs", true, "TLS1_2", false)], "nextLink": second })),
    );
    recorded.set(
        second.clone(),
        Ok(json!({ "value": [account("northwindexports", false, "TLS1_2", false)] })),
    );
    assert_eq!(
        outcome(
            &results(&recorded, parameters()).await,
            rules::STORAGE_SECURE_TRANSFER
        ),
        Outcome::Failed
    );

    recorded.set(
        second.clone(),
        Ok(json!({ "value": [account("northwindexports", true, "TLS1_2", false)], "nextLink": second })),
    );
    let found = results(&recorded, parameters()).await;
    let result = of(&found, rules::STORAGE_SECURE_TRANSFER);
    assert_eq!(result.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(result.collection().coverage.state(), CoverageState::Partial);
    assert_eq!(
        result.collection().coverage.reasons(),
        [CoverageReason::PaginationGap]
    );
}

#[tokio::test]
async fn a_failure_seen_before_a_later_page_fails_stays_a_failure() {
    let mut recorded = compliant();
    let second = format!("{}&$skiptoken=2", provider(STORAGE, collect::STORAGE_API));
    recorded.set(
        provider(STORAGE, collect::STORAGE_API),
        Ok(json!({ "value": [account("northwindexports", false, "TLS1_2", false)], "nextLink": second })),
    );
    recorded.set(second, Err(SourceError::RateLimited));
    let found = results(&recorded, parameters()).await;
    let result = of(&found, rules::STORAGE_SECURE_TRANSFER);
    assert_eq!(result.outcome(), Outcome::Failed);
    assert_eq!(
        result.collection().coverage.reasons(),
        [CoverageReason::RateLimit]
    );
}

#[tokio::test]
async fn rdp_and_ssh_open_to_the_internet_fail() {
    let mut recorded = compliant();
    let mut ssh = nsg_rule("allow-ssh", "0.0.0.0/0", "");
    ssh["properties"]["destinationPortRange"] = Value::Null;
    ssh["properties"]["destinationPortRanges"] = json!(["80", "20-25"]);
    recorded.list(
        NSGS,
        collect::NETWORK_API,
        json!([nsg(json!([
            nsg_rule("allow-rdp", "Internet", "3380-3390"),
            ssh
        ]))]),
    );
    let found = results(&recorded, parameters()).await;
    assert_eq!(outcome(&found, rules::NSG_NO_RDP), Outcome::Failed);
    assert_eq!(outcome(&found, rules::NSG_NO_SSH), Outcome::Failed);
}

#[tokio::test]
async fn private_sources_and_deny_rules_do_not_fail_and_the_sources_are_a_parameter() {
    let mut recorded = compliant();
    let mut deny = nsg_rule("deny-rdp", "Internet", "3389");
    deny["properties"]["access"] = json!("Deny");
    recorded.list(
        NSGS,
        collect::NETWORK_API,
        json!([nsg(json!([
            nsg_rule("office-rdp", "203.0.113.0/24", "3389"),
            deny
        ]))]),
    );
    assert_eq!(
        outcome(&results(&recorded, parameters()).await, rules::NSG_NO_RDP),
        Outcome::Passed
    );
    let office_is_internet = Parameters {
        internet_sources: vec!["203.0.113.0/24".into()],
        ..parameters()
    };
    assert_eq!(
        outcome(
            &results(&recorded, office_is_internet).await,
            rules::NSG_NO_RDP
        ),
        Outcome::Failed
    );
}

#[tokio::test]
async fn the_default_parameters_decide_the_network_sql_and_activity_log_tests() {
    let mut recorded = compliant();
    let found = results(&recorded, Parameters::default()).await;
    // Only HTTPS is open to the Internet.
    assert_eq!(outcome(&found, rules::NSG_NO_RDP), Outcome::Passed);
    assert_eq!(outcome(&found, rules::NSG_NO_SSH), Outcome::Passed);
    // The setting exports Administrative and Security, not Alert and Policy.
    assert_eq!(
        outcome(&found, rules::ACTIVITY_LOG_EXPORTED),
        Outcome::Failed
    );
    recorded.list(
        NSGS,
        collect::NETWORK_API,
        json!([nsg(json!([
            nsg_rule("allow-rdp", "*", "3389"),
            nsg_rule("allow-ssh", "0.0.0.0/0", "22")
        ]))]),
    );
    // The allow-Azure-services rule fails while no exception is listed.
    recorded.set(
        firewall_url(),
        Ok(json!({ "value": [firewall_rule("AllowAllWindowsAzureIps", "0.0.0.0", "0.0.0.0")] })),
    );
    let found = results(&recorded, Parameters::default()).await;
    assert_eq!(outcome(&found, rules::NSG_NO_RDP), Outcome::Failed);
    assert_eq!(outcome(&found, rules::NSG_NO_SSH), Outcome::Failed);
    assert_eq!(outcome(&found, rules::SQL_PUBLIC_NETWORK), Outcome::Failed);
}

#[tokio::test]
async fn a_parameter_an_operator_emptied_leaves_its_test_undecided() {
    let emptied = Parameters {
        internet_sources: Vec::new(),
        ssh_ports: Vec::new(),
        activity_log_categories: Vec::new(),
        ..Parameters::default()
    };
    let found = results(&compliant(), emptied).await;
    for rule in [
        rules::NSG_NO_RDP,
        rules::NSG_NO_SSH,
        rules::ACTIVITY_LOG_EXPORTED,
    ] {
        assert_eq!(outcome(&found, rule), Outcome::InsufficientEvidence);
    }
    // Coverage is partial with setting_not_set: the subscription was read, the operator has not set
    // the parameter.
    assert_eq!(
        of(&found, rules::NSG_NO_RDP).collection().coverage.state(),
        CoverageState::Partial
    );
    assert_eq!(
        of(&found, rules::NSG_NO_RDP)
            .collection()
            .coverage
            .reasons(),
        &[CoverageReason::SettingNotSet]
    );
}

#[tokio::test]
async fn sql_servers_open_to_every_address_or_azure_services_fail_unless_accepted() {
    let mut recorded = compliant();
    recorded.set(
        firewall_url(),
        Ok(json!({ "value": [firewall_rule("anyone", "0.0.0.0", "255.255.255.255")] })),
    );
    assert_eq!(
        outcome(
            &results(&recorded, parameters()).await,
            rules::SQL_PUBLIC_NETWORK
        ),
        Outcome::Failed
    );

    recorded.set(
        firewall_url(),
        Ok(json!({ "value": [firewall_rule("AllowAllWindowsAzureIps", "0.0.0.0", "0.0.0.0")] })),
    );
    assert_eq!(
        outcome(
            &results(&recorded, parameters()).await,
            rules::SQL_PUBLIC_NETWORK
        ),
        Outcome::Failed
    );
    let accepted = Parameters {
        azure_services_exceptions: vec!["northwind-orders".into()],
        ..parameters()
    };
    assert_eq!(
        outcome(
            &results(&recorded, accepted).await,
            rules::SQL_PUBLIC_NETWORK
        ),
        Outcome::Passed
    );

    // Public access off needs no firewall read.
    recorded.list(
        SQL,
        collect::SQL_API,
        json!([{ "id": SQL_SERVER_ID, "name": "northwind-orders", "properties": { "publicNetworkAccess": "Disabled" } }]),
    );
    assert_eq!(
        outcome(
            &results(&recorded, parameters()).await,
            rules::SQL_PUBLIC_NETWORK
        ),
        Outcome::Passed
    );
}

#[tokio::test]
async fn unreadable_sql_firewall_rules_are_insufficient() {
    let mut recorded = compliant();
    recorded.set(firewall_url(), Err(SourceError::PermissionDenied));
    let found = results(&recorded, parameters()).await;
    let result = of(&found, rules::SQL_PUBLIC_NETWORK);
    assert_eq!(result.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        result.collection().coverage.reasons(),
        [CoverageReason::MissingPermission]
    );
}

#[tokio::test]
async fn a_key_vault_without_purge_protection_fails() {
    let mut recorded = compliant();
    recorded.list(
        VAULTS,
        collect::KEY_VAULT_API,
        json!([{ "name": "northwind-keys", "properties": { "enableSoftDelete": true } }]),
    );
    assert_eq!(
        outcome(
            &results(&recorded, parameters()).await,
            rules::KEY_VAULT_RECOVERABLE
        ),
        Outcome::Failed
    );
    recorded.fail(VAULTS, collect::KEY_VAULT_API, SourceError::Unavailable);
    assert_eq!(
        outcome(
            &results(&recorded, parameters()).await,
            rules::KEY_VAULT_RECOVERABLE
        ),
        Outcome::InsufficientEvidence
    );
}

#[tokio::test]
async fn the_activity_log_fails_without_a_setting_that_exports_every_required_category() {
    let mut recorded = compliant();
    let needs_policy = Parameters {
        activity_log_categories: vec!["Administrative".into(), "Policy".into()],
        ..parameters()
    };
    assert_eq!(
        outcome(
            &results(&recorded, needs_policy).await,
            rules::ACTIVITY_LOG_EXPORTED
        ),
        Outcome::Failed
    );
    let to_storage = Parameters {
        activity_log_destinations: vec!["storage".into()],
        ..parameters()
    };
    assert_eq!(
        outcome(
            &results(&recorded, to_storage).await,
            rules::ACTIVITY_LOG_EXPORTED
        ),
        Outcome::Failed
    );
    recorded.list(
        DIAGNOSTICS,
        collect::DIAGNOSTIC_SETTINGS_API,
        json!([{ "name": "everything", "properties": {
            "storageAccountId": "/subscriptions/6f1c2a4e-8b1d-4c39-9a57-0d2e4b6c8a11/resourceGroups/northwind-ops/providers/Microsoft.Storage/storageAccounts/northwindarchive",
            "logs": [{ "categoryGroup": "allLogs", "enabled": true }]
        } }]),
    );
    let all = Parameters {
        activity_log_categories: vec!["Administrative".into(), "Policy".into()],
        activity_log_destinations: vec!["storage".into()],
        ..parameters()
    };
    assert_eq!(
        outcome(&results(&recorded, all).await, rules::ACTIVITY_LOG_EXPORTED),
        Outcome::Passed
    );
    recorded.list(DIAGNOSTICS, collect::DIAGNOSTIC_SETTINGS_API, json!([]));
    assert_eq!(
        outcome(
            &results(&recorded, parameters()).await,
            rules::ACTIVITY_LOG_EXPORTED
        ),
        Outcome::Failed
    );
}

#[tokio::test]
async fn a_subscription_of_another_tenant_is_refused_and_named() {
    let mut recorded = compliant();
    recorded.set(
        subscription_url(),
        Ok(json!({ "subscriptionId": SUBSCRIPTION, "displayName": "Contoso", "tenantId": OTHER_TENANT, "state": "Enabled" })),
    );
    let found = results(&recorded, parameters()).await;
    assert_eq!(found.len(), RULES.len());
    for result in &found {
        assert_eq!(result.outcome(), Outcome::InsufficientEvidence);
        assert_eq!(result.collection().coverage.state(), CoverageState::Unknown);
        let non_setting: Vec<_> = result
            .observations()
            .iter()
            .filter(|obs| !obs.key.starts_with("setting-"))
            .collect();
        assert_eq!(non_setting.len(), 1, "{}", result.collection().rule.id);
        assert_eq!(non_setting[0].key, "subscription");
    }
    // Nothing of the other tenant's subscription is read past its identity.
    assert_eq!(recorded.requested.lock().unwrap().len(), 1);
    assert!(recorded.graph_user_requested.lock().unwrap().is_empty());
}

#[tokio::test]
async fn an_unreadable_or_disabled_subscription_leaves_every_test_unproven() {
    let mut recorded = compliant();
    recorded.set(subscription_url(), Err(SourceError::PermissionDenied));
    for result in results(&recorded, parameters()).await {
        assert_eq!(result.outcome(), Outcome::InsufficientEvidence);
        assert_eq!(
            result.collection().coverage.reasons(),
            [CoverageReason::MissingPermission]
        );
    }
    recorded.set(
        subscription_url(),
        Ok(json!({ "subscriptionId": SUBSCRIPTION, "displayName": "Northwind Production", "tenantId": TENANT, "state": "Disabled" })),
    );
    for result in results(&recorded, parameters()).await {
        assert_eq!(result.outcome(), Outcome::InsufficientEvidence);
    }
}

#[test]
fn a_refused_credential_records_every_test_as_insufficient() {
    let config = config(parameters());
    let found = run::unread(&config, AuthError::Refused);
    assert_eq!(found.len(), RULES.len());
    assert!(found.iter().all(|result| {
        result.outcome() == Outcome::InsufficientEvidence
            && result.collection().coverage.reasons() == [CoverageReason::MissingPermission]
    }));
}

#[test]
fn action_patterns_match_like_azure_rbac() {
    assert!(action_matches(
        "*/read",
        "Microsoft.Storage/storageAccounts/read"
    ));
    assert!(action_matches(
        "*",
        "Microsoft.Sql/servers/firewallRules/read"
    ));
    assert!(action_matches(
        "Microsoft.Security/*/read",
        "microsoft.security/pricings/read"
    ));
    assert!(!action_matches(
        "Microsoft.Security/*/read",
        "Microsoft.Storage/storageAccounts/read"
    ));
    assert!(!action_matches(
        "*/write",
        "Microsoft.Storage/storageAccounts/read"
    ));
    assert!(action_matches(
        "Microsoft.Insights/DiagnosticSettings/Read",
        "Microsoft.Insights/diagnosticSettings/read"
    ));
}

#[test]
fn reader_grants_every_permission_and_not_actions_take_one_away() {
    let required = rules::permissions();
    let reader = json!({ "value": [{ "actions": ["*/read"], "notActions": [] }] });
    assert!(missing_permissions(&reader, &required).is_empty());
    let security_only =
        json!({ "value": [{ "actions": ["Microsoft.Security/*/read"], "notActions": [] }] });
    let missing = missing_permissions(&security_only, &required);
    assert!(missing.contains(&"Microsoft.Storage/storageAccounts/read".to_owned()));
    assert!(!missing.contains(&"Microsoft.Security/pricings/read".to_owned()));
    let excluded =
        json!({ "value": [{ "actions": ["*/read"], "notActions": ["Microsoft.Sql/*"] }] });
    assert_eq!(
        missing_permissions(&excluded, &required),
        [
            "Microsoft.Sql/servers/read",
            "Microsoft.Sql/servers/firewallRules/read",
            "Microsoft.Sql/servers/auditingSettings/read",
            "Microsoft.Sql/servers/databases/read",
            "Microsoft.Sql/servers/databases/transparentDataEncryption/read",
        ]
    );
}

#[tokio::test]
async fn verify_names_each_missing_permission_and_a_foreign_tenant_per_subscription() {
    let mut recorded = compliant();
    let permissions = format!(
        "{RESOURCE_MANAGER}/subscriptions/{SUBSCRIPTION}/providers/Microsoft.Authorization/permissions?api-version={PERMISSIONS_API}"
    );
    recorded.set(
        permissions.clone(),
        Ok(json!({ "value": [{ "actions": ["*/read"], "notActions": ["Microsoft.KeyVault/vaults/read"] }] })),
    );
    let checks = verify_with(&recorded, &config(parameters())).await;
    assert_eq!(checks.len(), 1);
    assert_eq!(checks[0].access(), SubscriptionAccess::Readable);
    assert!(!checks[0].complete());
    let view = serde_json::to_value(&checks[0]).unwrap();
    assert_eq!(
        view["missingPermissions"],
        json!(["Microsoft.KeyVault/vaults/read"])
    );
    assert_eq!(view["subscriptionName"], "Northwind Production");

    recorded.set(
        subscription_url(),
        Ok(json!({ "subscriptionId": SUBSCRIPTION, "displayName": "Contoso", "tenantId": OTHER_TENANT, "state": "Enabled" })),
    );
    let checks = verify_with(&recorded, &config(parameters())).await;
    assert_eq!(checks[0].access(), SubscriptionAccess::OtherTenant);
    assert!(
        recorded
            .requested
            .lock()
            .unwrap()
            .iter()
            .filter(|url| **url == permissions)
            .nth(1)
            .is_none(),
        "the permissions of another tenant's subscription are not read"
    );
}

#[tokio::test]
async fn verify_checks_graph_user_read_all_consent_present_and_missing() {
    let mut recorded = compliant();
    recorded.set(
        collect::permissions_url(SUBSCRIPTION),
        Ok(json!({ "value": [{ "actions": ["*/read"], "notActions": [] }] })),
    );

    // Consent present: ARM Reader + Graph 200 {"value": []} -> complete & Verified.
    let report = verify_checks_with(&recorded, &config(parameters())).await;
    assert_eq!(report.graph_consent, Some(GraphConsent::Granted));
    assert_eq!(report.subscriptions.len(), 1);
    assert!(report.subscriptions[0].complete());
    assert!(report.subscriptions[0].permissions_read());
    assert!(report.subscriptions[0].missing_permissions().is_empty());
    let view = serde_json::to_value(&report.subscriptions[0]).unwrap();
    assert_eq!(view["missingPermissions"], json!([]));
    assert_eq!(
        verified_health(&report.subscriptions),
        HealthChange {
            state: HealthState::Verified,
            reason: None,
        }
    );
    assert_eq!(
        recorded.graph_user_requested.lock().unwrap().as_slice(),
        [collect::graph_users_probe_url()]
    );

    // Non-empty Graph "value" array also confirms consent.
    recorded.set_graph_user(
        collect::graph_users_probe_url(),
        Ok(json!({ "value": [{ "id": OWNER_USER }] })),
    );
    let report = verify_checks_with(&recorded, &config(parameters())).await;
    assert_eq!(report.graph_consent, Some(GraphConsent::Granted));
    assert!(report.subscriptions[0].complete());

    // Consent missing: Graph 403 PermissionDenied -> names User.Read.All & Degraded(MissingPermission).
    recorded.set_graph_user(
        collect::graph_users_probe_url(),
        Err(SourceError::PermissionDenied),
    );
    let report = verify_checks_with(&recorded, &config(parameters())).await;
    assert_eq!(report.graph_consent, Some(GraphConsent::Missing));
    assert!(!report.subscriptions[0].complete());
    assert!(report.subscriptions[0].permissions_read());
    assert_eq!(
        report.subscriptions[0].missing_permissions(),
        [rules::GRAPH_USER_READ_ALL]
    );
    let view = serde_json::to_value(&report.subscriptions[0]).unwrap();
    assert_eq!(
        view["missingPermissions"],
        json!([rules::GRAPH_USER_READ_ALL])
    );
    assert_eq!(
        verified_health(&report.subscriptions),
        HealthChange {
            state: HealthState::Degraded,
            reason: Some(CoverageReason::MissingPermission),
        }
    );

    // Both ARM and Graph permissions missing -> missingPermissions names both without duplicates.
    recorded.set(
        collect::permissions_url(SUBSCRIPTION),
        Ok(json!({
            "value": [{ "actions": ["*/read"], "notActions": ["Microsoft.KeyVault/vaults/read"] }]
        })),
    );
    let checks = verify_with(&recorded, &config(parameters())).await;
    assert!(!checks[0].complete());
    assert_eq!(
        checks[0].missing_permissions(),
        ["Microsoft.KeyVault/vaults/read", rules::GRAPH_USER_READ_ALL]
    );
    assert_eq!(
        verified_health(&checks),
        HealthChange {
            state: HealthState::Degraded,
            reason: Some(CoverageReason::MissingPermission),
        }
    );

    // ARM permissions unreadable paired with missing Graph consent keeps permissionsRead=false
    // while still naming User.Read.All in missingPermissions.
    recorded.set(
        collect::permissions_url(SUBSCRIPTION),
        Err(SourceError::Unavailable),
    );
    let report = verify_checks_with(&recorded, &config(parameters())).await;
    assert_eq!(report.graph_consent, Some(GraphConsent::Missing));
    assert!(!report.subscriptions[0].complete());
    assert!(!report.subscriptions[0].permissions_read());
    assert_eq!(
        report.subscriptions[0].missing_permissions(),
        [rules::GRAPH_USER_READ_ALL]
    );
    assert_eq!(
        verified_health(&report.subscriptions),
        HealthChange {
            state: HealthState::Degraded,
            reason: Some(CoverageReason::MissingPermission),
        }
    );
}

#[tokio::test]
async fn verify_does_not_classify_graph_credential_rate_limit_or_unavailable_as_missing_permission()
{
    for (response, expected_consent) in [
        (
            Err(SourceError::CredentialExpired),
            GraphConsent::CredentialExpired,
        ),
        (Err(SourceError::RateLimited), GraphConsent::RateLimited),
        (Err(SourceError::Unavailable), GraphConsent::Unavailable),
        (Ok(json!({ "unexpected": true })), GraphConsent::Unavailable),
        (Ok(json!({})), GraphConsent::Unavailable),
        (Ok(json!({ "value": null })), GraphConsent::Unavailable),
        (Ok(json!({ "value": {} })), GraphConsent::Unavailable),
        (Ok(json!([])), GraphConsent::Unavailable),
    ] {
        let mut recorded = compliant();
        recorded.set(
            collect::permissions_url(SUBSCRIPTION),
            Ok(json!({ "value": [{ "actions": ["*/read"], "notActions": [] }] })),
        );
        recorded.set_graph_user(collect::graph_users_probe_url(), response);

        let report = verify_checks_with(&recorded, &config(parameters())).await;
        assert_eq!(report.graph_consent, Some(expected_consent));
        assert!(!report.subscriptions[0].complete());
        assert!(!report.subscriptions[0].permissions_read());
        assert!(
            report.subscriptions[0].missing_permissions().is_empty(),
            "non-permission Graph failure {expected_consent:?} must not name {}",
            rules::GRAPH_USER_READ_ALL
        );
        let view = serde_json::to_value(&report.subscriptions[0]).unwrap();
        assert_eq!(view["permissionsRead"], false);
        assert_eq!(view["missingPermissions"], json!([]));
        assert_eq!(
            verified_health(&report.subscriptions),
            HealthChange {
                state: HealthState::Degraded,
                reason: Some(CoverageReason::SourceUnavailable),
            }
        );
    }

    // Confirmed ARM missing permission still surfaces MissingPermission even if Graph is unavailable,
    // without falsely adding User.Read.All to missingPermissions.
    let mut recorded = compliant();
    recorded.set(
        collect::permissions_url(SUBSCRIPTION),
        Ok(json!({
            "value": [{ "actions": ["*/read"], "notActions": ["Microsoft.KeyVault/vaults/read"] }]
        })),
    );
    recorded.set_graph_user(
        collect::graph_users_probe_url(),
        Err(SourceError::Unavailable),
    );
    let report = verify_checks_with(&recorded, &config(parameters())).await;
    assert_eq!(report.graph_consent, Some(GraphConsent::Unavailable));
    assert!(!report.subscriptions[0].permissions_read());
    assert_eq!(
        report.subscriptions[0].missing_permissions(),
        ["Microsoft.KeyVault/vaults/read"]
    );
    assert_eq!(
        verified_health(&report.subscriptions),
        HealthChange {
            state: HealthState::Degraded,
            reason: Some(CoverageReason::MissingPermission),
        }
    );
}

#[tokio::test]
async fn verify_skips_graph_probe_when_no_sub_is_readable_and_probes_once() {
    for (state, tenant, expected_access) in [
        ("Enabled", OTHER_TENANT, SubscriptionAccess::OtherTenant),
        ("Disabled", TENANT, SubscriptionAccess::NotEnabled),
    ] {
        let mut recorded = compliant();
        recorded.set(
            subscription_url(),
            Ok(json!({
                "subscriptionId": SUBSCRIPTION,
                "displayName": "Northwind",
                "tenantId": tenant,
                "state": state
            })),
        );
        recorded.set_graph_user(
            collect::graph_users_probe_url(),
            Err(SourceError::PermissionDenied),
        );

        let report = verify_checks_with(&recorded, &config(parameters())).await;
        assert_eq!(report.subscriptions[0].access(), expected_access);
        assert_eq!(report.graph_consent, None);
        assert!(
            recorded.graph_user_requested.lock().unwrap().is_empty(),
            "Graph consent must not be probed when no subscription is readable ({expected_access:?})"
        );
    }

    // Two readable subscriptions probe Microsoft Graph only once and apply Missing to both.
    let mut recorded = compliant();
    recorded.set(
        collect::permissions_url(SUBSCRIPTION),
        Ok(json!({ "value": [{ "actions": ["*/read"], "notActions": [] }] })),
    );
    recorded.set(
        format!(
            "{RESOURCE_MANAGER}/subscriptions/{OTHER_SUBSCRIPTION}?api-version={}",
            collect::SUBSCRIPTIONS_API
        ),
        Ok(json!({
            "subscriptionId": OTHER_SUBSCRIPTION,
            "displayName": "Northwind Staging",
            "tenantId": TENANT,
            "state": "Enabled"
        })),
    );
    recorded.set(
        collect::permissions_url(OTHER_SUBSCRIPTION),
        Ok(json!({ "value": [{ "actions": ["*/read"], "notActions": [] }] })),
    );
    recorded.set_graph_user(
        collect::graph_users_probe_url(),
        Err(SourceError::PermissionDenied),
    );
    let mut multi = config(parameters());
    multi.subscriptions = vec![SUBSCRIPTION.into(), OTHER_SUBSCRIPTION.into()];

    let report = verify_checks_with(&recorded, &multi).await;
    assert_eq!(report.graph_consent, Some(GraphConsent::Missing));
    assert_eq!(recorded.graph_user_requested.lock().unwrap().len(), 1);
    assert_eq!(report.subscriptions.len(), 2);
    for check in &report.subscriptions {
        assert_eq!(check.missing_permissions(), [rules::GRAPH_USER_READ_ALL]);
    }
}

#[test]
fn verification_required_permissions_includes_arm_and_graph_user_read_all() {
    let verification = Verification::new(
        Member {
            workspace_id: "northwind".into(),
            member_id: "priya".into(),
            role: Role::Operator,
            presets: Vec::new(),
        },
        CredentialSource::AzureCli,
        CredentialState::Accepted,
        HealthState::Verified,
        Vec::new(),
    );
    let view = serde_json::to_value(&verification).unwrap();
    let required: Vec<&str> = view["requiredPermissions"]
        .as_array()
        .expect("requiredPermissions array")
        .iter()
        .map(|item| item.as_str().expect("permission string"))
        .collect();
    assert!(required.contains(&rules::GRAPH_USER_READ_ALL));
    for permission in rules::permissions() {
        assert!(
            required.contains(&permission),
            "requiredPermissions missing ARM permission {permission}"
        );
    }
    for permission in rules::graph_permissions() {
        assert!(
            required.contains(&permission),
            "requiredPermissions missing Graph permission {permission}"
        );
    }
    assert!(!rules::permissions().contains(&rules::GRAPH_USER_READ_ALL));
    assert_eq!(required, rules::all_permissions());
}

fn settings(
    values: &[(&str, &str)],
    shared_oidc: bool,
) -> std::io::Result<Option<std::sync::Arc<Config>>> {
    let policy = AccessPolicy::new("http://localhost:3000", false, false).unwrap();
    let values: HashMap<String, String> = values
        .iter()
        .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
        .collect();
    Config::from_settings(&policy, shared_oidc, |key| values.get(key).cloned())
}

#[test]
fn settings_choose_the_credential_source_and_refuse_what_is_unsafe() {
    let base = [
        ("WORKSPACE", "northwind"),
        ("TENANT_ID", TENANT),
        (
            "SUBSCRIPTIONS",
            "6F1C2A4E-8B1D-4C39-9A57-0D2E4B6C8A11, 6f1c2a4e-8b1d-4c39-9a57-0d2e4b6c8a11",
        ),
    ];
    assert!(settings(&[], true).unwrap().is_none());
    assert!(
        settings(&[("USE_AZURE_CLI", "false")], true)
            .unwrap()
            .is_none()
    );
    assert!(settings(&[("USE_AZURE_CLI", "maybe")], true).is_err());

    let with = |extra: &[(&str, &str)], oidc: bool| {
        let mut all = base.to_vec();
        all.extend_from_slice(extra);
        settings(&all, oidc)
    };
    // Host Azure CLI identity is never chosen silently when no credential is set.
    assert!(with(&[], true).is_err());
    assert!(with(&[("USE_AZURE_CLI", "false")], true).is_err());
    assert!(with(&[("USE_AZURE_CLI", "maybe")], true).is_err());

    let cli = with(&[("USE_AZURE_CLI", "true")], true).unwrap().unwrap();
    assert_eq!(cli.credentials, Credentials::AzureCli);
    assert_eq!(cli.subscriptions, [SUBSCRIPTION]);
    assert_eq!(
        cli.parameters.defender_plans.len(),
        super::DEFAULT_DEFENDER_PLANS.len()
    );
    assert_eq!(
        with(&[("USE_AZURE_CLI", "1")], true)
            .unwrap()
            .unwrap()
            .credentials,
        Credentials::AzureCli
    );

    let client = ("CLIENT_ID", "4c8e2f17-9a3b-4d61-8e05-b7f2a1c9d340");
    assert!(with(&[("USE_AZURE_CLI", "true"), client], true).is_err());
    assert!(
        with(
            &[
                ("USE_AZURE_CLI", "true"),
                client,
                ("CLIENT_SECRET_FILE", "/run/secrets/azure-client-secret")
            ],
            true
        )
        .is_err()
    );
    assert!(
        with(
            &[
                ("USE_AZURE_CLI", "true"),
                ("CLIENT_CERTIFICATE_FILE", "/run/secrets/azure-client.pem")
            ],
            true
        )
        .is_err()
    );
    assert!(matches!(
        with(
            &[
                client,
                ("CLIENT_SECRET_FILE", "/run/secrets/azure-client-secret")
            ],
            true
        )
        .unwrap()
        .unwrap()
        .credentials,
        Credentials::ClientSecret { .. }
    ));
    assert!(matches!(
        with(
            &[
                client,
                ("CLIENT_CERTIFICATE_FILE", "/run/secrets/azure-client.pem")
            ],
            true
        )
        .unwrap()
        .unwrap()
        .credentials,
        Credentials::ClientCertificate { .. }
    ));
    // Exactly one credential file with a client ID, and no file without one.
    assert!(with(&[client], true).is_err());
    assert!(
        with(
            &[
                client,
                ("CLIENT_SECRET_FILE", "/a"),
                ("CLIENT_CERTIFICATE_FILE", "/b")
            ],
            true
        )
        .is_err()
    );
    assert!(
        with(
            &[("CLIENT_SECRET_FILE", "/run/secrets/azure-client-secret")],
            true
        )
        .is_err()
    );
    // Shared sign-in is required.
    assert!(with(&[("USE_AZURE_CLI", "true")], false).is_err());
    // Malformed IDs and parameters are refused.
    assert!(
        with(
            &[("USE_AZURE_CLI", "true"), ("RDP_PORTS", "remote-desktop")],
            true
        )
        .is_err()
    );
    assert!(
        with(
            &[("USE_AZURE_CLI", "true"), ("MIN_TLS_VERSION", "TLS2")],
            true
        )
        .is_err()
    );
    assert!(
        settings(
            &[
                ("WORKSPACE", "northwind"),
                ("TENANT_ID", "northwind.onmicrosoft.com"),
                ("SUBSCRIPTIONS", SUBSCRIPTION),
                ("USE_AZURE_CLI", "true"),
            ],
            true
        )
        .is_err()
    );
    assert!(
        settings(
            &[
                ("WORKSPACE", "demo"),
                ("TENANT_ID", TENANT),
                ("SUBSCRIPTIONS", SUBSCRIPTION),
                ("USE_AZURE_CLI", "true"),
            ],
            true
        )
        .is_err()
    );
    let set = with(
        &[
            ("USE_AZURE_CLI", "true"),
            ("RDP_PORTS", "3389, 3390"),
            ("ACTIVITY_LOG_DESTINATIONS", "Storage"),
        ],
        true,
    )
    .unwrap()
    .unwrap();
    assert_eq!(set.parameters.rdp_ports, [3389, 3390]);
    assert_eq!(set.parameters.activity_log_destinations, ["storage"]);

    let public = AccessPolicy::new("http://127.0.0.1:3000", true, true).unwrap();
    assert!(
        Config::from_settings(&public, true, |key| {
            if key == "USE_AZURE_CLI" {
                Some("true".to_owned())
            } else {
                base.iter()
                    .find(|(k, _)| *k == key)
                    .map(|(_, v)| (*v).to_owned())
            }
        })
        .is_err()
    );
}

#[test]
fn a_certificate_signs_a_client_assertion_with_its_thumbprint() {
    let pem = crate::test_support::rsa_certificate_pem();
    let audience = auth::token_endpoint(TENANT);
    let client = "4c8e2f17-9a3b-4d61-8e05-b7f2a1c9d340";
    let assertion = auth::client_assertion(pem, client, &audience).unwrap();
    let header = jsonwebtoken::decode_header(&assertion).unwrap();
    assert_eq!(header.alg, jsonwebtoken::Algorithm::PS256);
    assert_eq!(header.x5t_s256, auth::thumbprint(pem));
    assert_eq!(header.x5t_s256.as_deref().map(str::len), Some(43));
    let payload = assertion.split('.').nth(1).unwrap();
    use base64::Engine;
    let claims: Value = serde_json::from_slice(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(payload)
            .unwrap(),
    )
    .unwrap();
    assert_eq!(claims["aud"], audience.as_str());
    assert_eq!(claims["iss"], client);
    assert_eq!(claims["sub"], client);
    assert!(claims["exp"].as_i64().unwrap() > Utc::now().timestamp());
    // A file with no private key signs nothing.
    let certificate_only: String = pem
        .split_inclusive('\n')
        .skip_while(|line| !line.starts_with("-----BEGIN CERTIFICATE"))
        .collect();
    assert!(auth::client_assertion(&certificate_only, client, &audience).is_none());
}

mod token_origin {
    use std::sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    };

    use serde_json::{Value, json};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    use super::{OWNER_USER, SUBSCRIPTION};
    use crate::azure::{
        auth::AuthError,
        collect, schedule,
        source::{Arm, Fetch, GRAPH, RESOURCE_MANAGER, SourceError, list_all},
    };

    /// A local listener that counts connections, keeps what each request sent and answers
    /// with `reply`.
    async fn listener(reply: Option<String>) -> (u16, Arc<AtomicUsize>, Arc<Mutex<Vec<String>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let count = Arc::new(AtomicUsize::new(0));
        let seen = Arc::new(Mutex::new(Vec::new()));
        let (count_task, seen_task) = (count.clone(), seen.clone());
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                count_task.fetch_add(1, Ordering::SeqCst);
                let mut buffer = vec![0u8; 4096];
                let read = socket.read(&mut buffer).await.unwrap_or(0);
                seen_task
                    .lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(&buffer[..read]).into_owned());
                if let Some(reply) = &reply {
                    let _ = socket.write_all(reply.as_bytes()).await;
                }
            }
        });
        (port, count, seen)
    }

    /// The first page is recorded; every other URL goes through the real `Arm`.
    struct FirstPageThenArm {
        start: String,
        first: Value,
        arm: Arm,
    }

    impl Fetch for FirstPageThenArm {
        async fn get(&self, url: String) -> Result<Value, SourceError> {
            if url == self.start {
                return Ok(self.first.clone());
            }
            self.arm.get(url).await
        }
    }

    #[tokio::test]
    async fn a_next_link_to_another_host_never_receives_the_token() {
        let (port, count, _) = listener(None).await;
        let start = format!(
            "{RESOURCE_MANAGER}/subscriptions/{SUBSCRIPTION}/providers/Microsoft.Storage/storageAccounts?api-version={}",
            collect::STORAGE_API
        );
        let fetch = FirstPageThenArm {
            start: start.clone(),
            first: json!({
                "value": [{ "name": "northwindlogs" }],
                "nextLink": format!("http://127.0.0.1:{port}/subscriptions/{SUBSCRIPTION}/next")
            }),
            arm: Arm::new(schedule::client().unwrap(), "local-bearer-token".into()),
        };
        let listing = list_all(&fetch, start).await;
        assert_eq!(listing.items.len(), 1);
        assert_eq!(listing.gap, Some(SourceError::Unavailable));
        for url in [
            format!("http://127.0.0.1:{port}/"),
            format!("https://management.azure.com@127.0.0.1:{port}/"),
            format!("https://127.0.0.1:{port}/https://management.azure.com/"),
        ] {
            assert_eq!(fetch.arm.get(url).await, Err(SourceError::Unavailable));
        }
        tokio::task::yield_now().await;
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        assert_eq!(
            count.load(Ordering::SeqCst),
            0,
            "no request left the process"
        );
    }

    #[tokio::test]
    async fn the_resource_manager_client_does_not_follow_a_redirect() {
        let (target, target_count, _) = listener(None).await;
        let (port, count, seen) = listener(Some(format!(
            "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{target}/elsewhere\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        )))
        .await;
        let response = schedule::client()
            .unwrap()
            .get(format!("http://127.0.0.1:{port}/first"))
            .bearer_auth("local-bearer-token")
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), reqwest::StatusCode::FOUND);
        tokio::task::yield_now().await;
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        assert_eq!(count.load(Ordering::SeqCst), 1);
        assert!(seen.lock().unwrap()[0].contains("local-bearer-token"));
        assert_eq!(
            target_count.load(Ordering::SeqCst),
            0,
            "the redirect was not followed"
        );
    }

    #[tokio::test]
    async fn graph_token_never_reaches_arm_or_other_non_graph_hosts() {
        let reply = concat!(
            "HTTP/1.1 200 OK\r\n",
            "Content-Type: application/json\r\n",
            "Content-Length: 10\r\n",
            "Connection: close\r\n\r\n",
            "{\"id\":\"1\"}"
        )
        .to_owned();
        let (port, count, seen) = listener(Some(reply)).await;
        let arm = Arm::with_graph(
            schedule::client().unwrap(),
            "local-arm-token".into(),
            Ok("local-graph-token".into()),
        );
        let refused_arm = Arm::with_graph(
            schedule::client().unwrap(),
            "local-arm-token".into(),
            Err(AuthError::Refused),
        );

        let local_and_non_graph_urls = [
            format!("http://127.0.0.1:{port}/v1.0/users/{OWNER_USER}"),
            format!("https://graph.microsoft.com@127.0.0.1:{port}/v1.0/users/{OWNER_USER}"),
            format!("https://127.0.0.1:{port}/{GRAPH}/users/{OWNER_USER}"),
            format!(
                "{RESOURCE_MANAGER}/subscriptions/{SUBSCRIPTION}?api-version={}",
                collect::SUBSCRIPTIONS_API
            ),
            format!("https://graph.microsoft.com.example.invalid/v1.0/users/{OWNER_USER}"),
            format!("https://graph.microsoft.com/beta/users/{OWNER_USER}"),
            GRAPH.to_owned(),
        ];
        for url in &local_and_non_graph_urls {
            assert_eq!(
                arm.get_graph(url.clone()).await,
                Err(SourceError::Unavailable),
                "Arm::get_graph must reject non-Graph URL {url}"
            );
            // Host isolation runs before inspecting the Graph token error, so even a refused
            // Graph token still answers Unavailable (never PermissionDenied) for non-Graph URLs.
            assert_eq!(
                refused_arm.get_graph(url.clone()).await,
                Err(SourceError::Unavailable),
                "host isolation must run before token lookup for {url}"
            );
        }

        // Conversely, the ARM bearer token never leaves for Microsoft Graph URLs.
        assert_eq!(
            arm.get(collect::graph_user_url(OWNER_USER)).await,
            Err(SourceError::Unavailable)
        );

        tokio::task::yield_now().await;
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        assert_eq!(
            count.load(Ordering::SeqCst),
            0,
            "no Graph request left the process for a non-Graph host"
        );
        assert!(seen.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn arm_with_graph_maps_auth_errors_to_source_errors() {
        let url = collect::graph_user_url(OWNER_USER);
        for (auth_error, expected) in [
            (AuthError::Unavailable, SourceError::Unavailable),
            (AuthError::Unreadable, SourceError::CredentialExpired),
            (AuthError::Refused, SourceError::PermissionDenied),
        ] {
            let arm = Arm::with_graph(
                schedule::client().unwrap(),
                "local-arm-token".into(),
                Err(auth_error),
            );
            assert_eq!(
                arm.get_graph(url.clone()).await,
                Err(expected),
                "unexpected mapping for {auth_error:?}"
            );
        }
        let default_arm = Arm::new(schedule::client().unwrap(), "local-arm-token".into());
        assert_eq!(
            default_arm.get_graph(url).await,
            Err(SourceError::PermissionDenied)
        );
    }
}

#[tokio::test]
async fn an_emptied_parameter_leaves_its_test_undecided_and_the_connector_loads() {
    let base = [
        ("WORKSPACE", "northwind"),
        ("TENANT_ID", TENANT),
        ("SUBSCRIPTIONS", SUBSCRIPTION),
        ("USE_AZURE_CLI", "true"),
    ];
    let mut values = base.to_vec();
    values.extend([
        ("INTERNET_SOURCES", ","),
        ("RDP_PORTS", " "),
        ("SSH_PORTS", ","),
        ("ACTIVITY_LOG_CATEGORIES", " , "),
    ]);
    let configured = settings(&values, true).unwrap().unwrap();
    assert!(configured.parameters.internet_sources.is_empty());
    assert!(configured.parameters.rdp_ports.is_empty());
    assert!(configured.parameters.ssh_ports.is_empty());
    assert!(configured.parameters.activity_log_categories.is_empty());
    let found = results(&compliant(), configured.parameters.clone()).await;
    for rule in [
        rules::NSG_NO_RDP,
        rules::NSG_NO_SSH,
        rules::ACTIVITY_LOG_EXPORTED,
    ] {
        assert_eq!(outcome(&found, rule), Outcome::InsufficientEvidence);
    }
    // A list that decides a test vacuously when empty still needs a value.
    let mut plans = base.to_vec();
    plans.push(("DEFENDER_PLANS", ","));
    assert!(settings(&plans, true).is_err());
    // The default applies when a parameter is not set.
    let defaults = settings(&base, true).unwrap().unwrap();
    assert_eq!(defaults.parameters.internet_sources.len(), 3);
}

#[test]
fn a_refused_setting_is_named() {
    let base = [
        ("WORKSPACE", "northwind"),
        ("TENANT_ID", TENANT),
        ("SUBSCRIPTIONS", SUBSCRIPTION),
        ("USE_AZURE_CLI", "true"),
    ];
    let client = ("CLIENT_ID", "4c8e2f17-9a3b-4d61-8e05-b7f2a1c9d340");
    for (extra, named) in [
        (
            vec![("TENANT_ID", "northwind.onmicrosoft.com")],
            "TENANT_ID",
        ),
        (vec![("SUBSCRIPTIONS", "production")], "SUBSCRIPTIONS"),
        (vec![("WORKSPACE", "demo")], "WORKSPACE"),
        (vec![("USE_AZURE_CLI", "maybe")], "USE_AZURE_CLI"),
        (vec![("USE_AZURE_CLI", "false"), client], "CLIENT_ID"),
        (
            vec![
                ("USE_AZURE_CLI", "false"),
                ("CLIENT_SECRET_FILE", "/run/secrets/a"),
            ],
            "CLIENT_ID",
        ),
        (
            vec![
                ("USE_AZURE_CLI", "false"),
                client,
                ("CLIENT_SECRET_FILE", "/run/secrets/a"),
                ("CLIENT_CERTIFICATE_FILE", "/run/secrets/b"),
            ],
            "CLIENT_SECRET_FILE",
        ),
        (vec![("RDP_PORTS", "remote-desktop")], "RDP_PORTS"),
        (vec![("MIN_TLS_VERSION", "TLS2")], "MIN_TLS_VERSION"),
        (vec![("ALERT_SEVERITIES", "Critical")], "ALERT_SEVERITIES"),
        (vec![("ALERT_ROLES", ",")], "ALERT_ROLES"),
    ] {
        let mut values: HashMap<&str, &str> = base.into_iter().collect();
        values.extend(extra);
        let values: Vec<(&str, &str)> = values.into_iter().collect();
        let error = settings(&values, true)
            .err()
            .expect("the setting is refused");
        assert!(
            error
                .to_string()
                .contains(&format!("OPEN_COMPLIANCE_AZURE_{named}")),
            "{named} is named"
        );
    }
}

#[tokio::test]
async fn verify_reads_every_page_of_the_permissions_and_a_gap_leaves_them_unread() {
    let mut recorded = compliant();
    let second = format!("{}&page=2", collect::permissions_url(SUBSCRIPTION));
    recorded.set(
        collect::permissions_url(SUBSCRIPTION),
        Ok(json!({ "value": [], "nextLink": second })),
    );
    recorded.set(
        second.clone(),
        Ok(json!({ "value": [{ "actions": ["*/read"], "notActions": [] }] })),
    );
    let checks = verify_with(&recorded, &config(parameters())).await;
    assert!(
        checks[0].complete(),
        "Reader on the second page grants every permission"
    );
    recorded.set(second, Err(SourceError::RateLimited));
    let checks = verify_with(&recorded, &config(parameters())).await;
    let view = serde_json::to_value(&checks[0]).unwrap();
    assert_eq!(view["permissionsRead"], false);
    assert_eq!(view["missingPermissions"], json!([]));
}

#[tokio::test]
async fn an_azure_cli_that_hangs_is_stopped_after_the_request_timeout() {
    use std::os::unix::fs::PermissionsExt;
    let directory = std::env::temp_dir().join(format!(
        "open-compliance-azure-cli-{}",
        crate::access::random_token().unwrap()
    ));
    std::fs::create_dir(&directory).unwrap();
    let program = directory.join("az");
    std::fs::write(&program, "#!/bin/sh\nexec sleep 600\n").unwrap();
    std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o700)).unwrap();
    let started = std::time::Instant::now();
    let token = auth::cli_token(program.to_str().unwrap(), TENANT).await;
    let waited = started.elapsed();
    std::fs::remove_dir_all(&directory).unwrap();
    assert_eq!(token, Err(AuthError::Unavailable));
    assert!(waited >= open_compliance_google_workspace::REQUEST_TIMEOUT);
    assert!(waited < open_compliance_google_workspace::REQUEST_TIMEOUT * 2);
    // A missing CLI is unreadable, as Setup check reports it.
    assert_eq!(
        auth::cli_token(directory.join("missing").to_str().unwrap(), TENANT).await,
        Err(AuthError::Unreadable)
    );
}

/// An `az` launcher that runs the CLI as a child, without `exec`, and hangs: the timeout stops
/// the launcher and the process it started alike.
#[tokio::test]
async fn a_hung_cli_behind_a_launcher_is_stopped_with_every_process_it_started() {
    use std::os::unix::fs::PermissionsExt;

    use rustix::process::{Pid, Signal, kill_process, test_kill_process};

    use open_compliance_google_workspace::REQUEST_TIMEOUT;
    let directory = std::env::temp_dir().join(format!(
        "open-compliance-azure-launcher-{}",
        crate::access::random_token().unwrap()
    ));
    std::fs::create_dir(&directory).unwrap();
    let program = directory.join("az");
    let started = directory.join("started");
    std::fs::write(
        &program,
        format!(
            "#!/bin/sh\nsleep 600 &\necho $! > '{}'\nwait\n",
            started.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o700)).unwrap();
    let token = auth::cli_token(program.to_str().unwrap(), TENANT).await;
    let child: i32 = std::fs::read_to_string(&started)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    let child = Pid::from_raw(child).unwrap();
    // A stopped process is gone once its new parent has reaped it.
    let deadline = std::time::Instant::now() + REQUEST_TIMEOUT;
    let mut running = test_kill_process(child).is_ok();
    while running && std::time::Instant::now() < deadline {
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        running = test_kill_process(child).is_ok();
    }
    if running {
        let _ = kill_process(child, Signal::KILL);
    }
    std::fs::remove_dir_all(&directory).unwrap();
    assert_eq!(token, Err(AuthError::Unavailable));
    assert!(!running, "the process the CLI started outlived the timeout");
}

#[tokio::test]
async fn entra_groups_resolve_paginates_skips_nested_groups_deduplicates_lowercases_and_classifies_types()
 {
    let group_upper = "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE";
    let page1 = entra_collect::members_url(BACKUP_GROUP_ID);
    let page2 = format!("{page1}&$skiptoken=page2");

    let mut fetch = RecordedEntraFetch::new();
    fetch.set(
        page1.clone(),
        Ok(json!({
            "value": [
                {
                    "@odata.type": "#microsoft.graph.group",
                    "id": NESTED_BACKUP_GROUP_ID,
                    "displayName": "Nested Backup Operators"
                },
                {
                    "@odata.type": "#microsoft.graph.user",
                    "id": "11111111-2222-3333-4444-5555555555AA",
                    "displayName": "Priya Admin"
                }
            ],
            "@odata.nextLink": page2
        })),
    );
    fetch.set(
        page2.clone(),
        Ok(json!({
            "value": [
                {
                    "@odata.type": "#microsoft.graph.user",
                    "id": "11111111-2222-3333-4444-5555555555aa",
                    "displayName": "Priya Admin Duplicate"
                },
                {
                    "@odata.type": "#microsoft.graph.servicePrincipal",
                    "id": "44444444-5555-6666-7777-8888888888BB",
                    "displayName": "Backup Automation SP"
                },
                {
                    "@odata.type": "#microsoft.graph.device",
                    "id": "55555555-6666-7777-8888-9999999999CC",
                    "displayName": "Managed Workstation"
                }
            ]
        })),
    );

    let resolved = resolve_groups_with_fetch(&fetch, &[group_upper.to_owned()]).await;
    assert_eq!(resolved.len(), 1);
    let group = resolved.get(BACKUP_GROUP_ID).unwrap();
    assert!(group.error.is_none());
    assert_eq!(group.members.len(), 3);

    assert_eq!(group.members[0].id, "11111111-2222-3333-4444-5555555555aa");
    assert_eq!(group.members[0].kind, GroupMemberKind::User);
    assert_eq!(
        group.members[0].display_name.as_deref(),
        Some("Priya Admin")
    );

    assert_eq!(group.members[1].id, "44444444-5555-6666-7777-8888888888bb");
    assert_eq!(group.members[1].kind, GroupMemberKind::ServicePrincipal);
    assert_eq!(
        group.members[1].display_name.as_deref(),
        Some("Backup Automation SP")
    );

    assert_eq!(group.members[2].id, "55555555-6666-7777-8888-9999999999cc");
    assert_eq!(group.members[2].kind, GroupMemberKind::Other);
    assert_eq!(
        group.members[2].display_name.as_deref(),
        Some("Managed Workstation")
    );

    assert_eq!(fetch.requests(), [page1, page2]);
}

#[tokio::test]
async fn entra_groups_resolve_keeps_first_page_members_when_a_later_page_fails() {
    let page1 = entra_collect::members_url(BACKUP_GROUP_ID);
    let page2 = format!("{page1}&$skiptoken=page2");

    for (second_page, expected_error) in [
        (
            Err(EntraSourceError::Refused),
            SourceError::PermissionDenied,
        ),
        (Err(EntraSourceError::RateLimited), SourceError::RateLimited),
        (
            Ok(json!({ "value": [], "@odata.nextLink": page2 })),
            SourceError::PaginationGap,
        ),
    ] {
        let mut fetch = RecordedEntraFetch::new();
        fetch.set(
            page1.clone(),
            Ok(json!({
                "value": [{
                    "@odata.type": "#microsoft.graph.user",
                    "id": BACKUP_ADMIN,
                    "displayName": "Priya Admin"
                }],
                "@odata.nextLink": page2
            })),
        );
        fetch.set(page2.clone(), second_page);

        let resolved = resolve_groups_with_fetch(&fetch, &[BACKUP_GROUP_ID.to_owned()]).await;
        let group = resolved.get(BACKUP_GROUP_ID).unwrap();
        assert_eq!(group.members.len(), 1);
        assert_eq!(group.members[0].id, BACKUP_ADMIN);
        assert_eq!(group.members[0].kind, GroupMemberKind::User);
        assert_eq!(
            group.error,
            Some(GroupResolutionError::ReadFailed(expected_error))
        );
    }
}

#[tokio::test]
async fn entra_groups_resolve_maps_graph_errors_and_rejects_invalid_group_guids_without_requests() {
    let page1 = entra_collect::members_url(BACKUP_GROUP_ID);

    for (entra_error, expected_error) in [
        (EntraSourceError::Refused, SourceError::PermissionDenied),
        (
            EntraSourceError::Unauthorized,
            SourceError::CredentialExpired,
        ),
        (EntraSourceError::NoToken, SourceError::CredentialExpired),
        (EntraSourceError::NotFound, SourceError::NotFound),
        (EntraSourceError::RateLimited, SourceError::RateLimited),
    ] {
        let mut fetch = RecordedEntraFetch::new();
        fetch.set(page1.clone(), Err(entra_error));
        let resolved = resolve_groups_with_fetch(&fetch, &[BACKUP_GROUP_ID.to_owned()]).await;
        let group = resolved.get(BACKUP_GROUP_ID).unwrap();
        assert!(group.members.is_empty());
        assert_eq!(
            group.error,
            Some(GroupResolutionError::ReadFailed(expected_error))
        );
    }

    let mut looping = RecordedEntraFetch::new();
    looping.set(
        page1.clone(),
        Ok(json!({ "value": [], "@odata.nextLink": page1 })),
    );
    let resolved = resolve_groups_with_fetch(&looping, &[BACKUP_GROUP_ID.to_owned()]).await;
    assert_eq!(
        resolved.get(BACKUP_GROUP_ID).unwrap().error,
        Some(GroupResolutionError::ReadFailed(SourceError::PaginationGap))
    );

    let invalid_fetch = RecordedEntraFetch::new();
    let invalid_ids = ["not-a-guid".to_owned(), "../users".to_owned()];
    let resolved = resolve_groups_with_fetch(&invalid_fetch, &invalid_ids).await;
    for id in &invalid_ids {
        let group = resolved.get(id).unwrap();
        assert!(group.members.is_empty());
        assert_eq!(
            group.error,
            Some(GroupResolutionError::ReadFailed(SourceError::Unavailable))
        );
    }
    assert!(invalid_fetch.requests().is_empty());
}

#[tokio::test]
async fn entra_group_directory_scopes_tenant_lookup_and_resolution_to_its_own_workspace() {
    let entra_config = std::sync::Arc::new(EntraConfig::fixture(
        "northwind".into(),
        TENANT.into(),
        vec![BACKUP_ADMIN.into()],
        EntraCredentials::ClientSecret {
            client_id: "4c8e2f17-9a3b-4d61-8e05-b7f2a1c9d340".into(),
            file: "/nonexistent/open-compliance-entra-secret".into(),
        },
    ));
    let directory = EntraGroupDirectory::new(entra_config);
    assert_eq!(directory.tenant_for("northwind"), Some(TENANT));
    assert_eq!(directory.tenant_for("other-workspace"), None);

    let foreign = directory
        .resolve_groups("other-workspace", &[BACKUP_GROUP_ID.to_owned()])
        .await;
    let group = foreign.get(BACKUP_GROUP_ID).unwrap();
    assert!(group.members.is_empty());
    assert_eq!(group.error, Some(GroupResolutionError::EntraNotConfigured));

    // An unreadable Entra credential file classifies as CredentialExpired (never missing permission).
    let unreadable = directory
        .resolve_groups("northwind", &[BACKUP_GROUP_ID.to_owned()])
        .await;
    let group = unreadable.get(BACKUP_GROUP_ID).unwrap();
    assert!(group.members.is_empty());
    assert_eq!(
        group.error,
        Some(GroupResolutionError::ReadFailed(
            SourceError::CredentialExpired
        ))
    );
}

mod routes {
    use std::{
        collections::BTreeMap,
        sync::{
            Arc, Mutex,
            atomic::{AtomicBool, AtomicUsize, Ordering},
        },
        time::Duration,
    };

    use axum::{
        Extension, Json,
        extract::{State, rejection::JsonRejection},
        handler::Handler,
        http::{HeaderMap, Method, StatusCode, Uri, header},
        response::{IntoResponse, Response},
    };
    use open_compliance_entra::entra::{
        Config as EntraConfig, Credentials as EntraCredentials, collect as entra_collect,
        source::SourceError as EntraSourceError,
    };
    use sqlx::PgPool;

    use super::{
        BACKUP_ADMIN, BACKUP_GROUP_ID, NESTED_BACKUP_GROUP_ID, NSGS, OTHER_SUBSCRIPTION,
        OTHER_TENANT, OWNER_ROLE_GUID, OWNER_USER, RSV_ID, Recorded, RecordedEntraFetch, SQL,
        SQL_SERVER_ID, STORAGE, SUBSCRIPTION, TENANT, UNAPPROVED_MEMBER, compliant, config,
        essential_eight_settings, parameters,
    };
    use crate::{
        AppError, AppState,
        access::{self, AccessPolicy, Role},
        azure::{
            Config, Credentials,
            auth::{self, AuthError},
            collect,
            groups::{BoxFuture, GroupDirectory, GroupMembers, GroupResolutionError},
            routes::{
                Connection, CredentialState, RunStarted, ScheduleRequest, Verification,
                configure_schedule, read, run_now, run_now_with, verify, verify_reading,
                verify_with, verify_with_arm_origin,
            },
            rules::{
                BACKUP_VAULT_RBAC_CONTROLS, KEY_VAULT_RECOVERABLE, NSG_NO_ALL_PORTS,
                RBAC_NO_DISABLED_ACCOUNTS, RBAC_NO_GUEST_OWNERS, RBAC_OWNER_COUNT_MAX, RULES,
                SQL_AUDITING_ENABLED, SQL_TDE_ENABLED, STORAGE_SECURE_TRANSFER, critical,
            },
            run::{self, Lease, RunError},
            schedule::{self, Renewal},
            source::{Arm, Fetch, RESOURCE_MANAGER, SourceError},
        },
        azure_entra_groups::resolve_groups_with_fetch,
        connector_contract::{
            CoverageReason, Outcome, Provider, RuleIdentity, portable, schedule::LEASE_SECONDS,
        },
        route_guard_app::serving,
    };

    type Settings = Option<Extension<Arc<Config>>>;

    // The handlers are called directly, each as the declared route the guard admits.
    async fn read_as(
        state: &AppState,
        settings: Settings,
        headers: HeaderMap,
    ) -> Result<Json<Connection>, AppError> {
        let call = read(State(state.clone()), settings, headers);
        serving(&state.access, Method::GET, "/connectors/azure", call).await
    }

    async fn verify_as(
        state: &AppState,
        settings: Settings,
        headers: HeaderMap,
    ) -> Result<Json<Verification>, AppError> {
        let call = verify(State(state.clone()), settings, headers);
        serving(
            &state.access,
            Method::POST,
            "/connectors/azure/verify",
            call,
        )
        .await
    }

    async fn run_as(
        state: &AppState,
        settings: Settings,
        headers: HeaderMap,
    ) -> Result<(StatusCode, Json<RunStarted>), AppError> {
        let call = run_now(State(state.clone()), settings, None, headers);
        serving(&state.access, Method::POST, "/connectors/azure/runs", call).await
    }

    async fn schedule_as(
        state: &AppState,
        settings: Settings,
        headers: HeaderMap,
        payload: Result<Json<ScheduleRequest>, JsonRejection>,
    ) -> Result<Json<Connection>, AppError> {
        let call = configure_schedule(State(state.clone()), settings, headers, payload);
        serving(
            &state.access,
            Method::PUT,
            "/connectors/azure/schedule",
            call,
        )
        .await
    }

    const DATABASE: &str = "OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL";
    const ORIGIN: &str = "http://localhost:3000";

    async fn session(pool: &PgPool, workspace: &str, member: &str, role: Role) -> HeaderMap {
        let mut tx = pool.begin().await.unwrap();
        access::grant(&mut tx, workspace, member, role, None)
            .await
            .unwrap();
        let token = access::random_token().unwrap();
        let digest = access::digest_token(&token).unwrap();
        sqlx::query("INSERT INTO sessions(digest, workspace_id, member_id) VALUES ($1, $2, $3)")
            .bind(digest.as_slice())
            .bind(workspace)
            .bind(member)
            .execute(&mut *tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(
            header::COOKIE,
            format!("oc_loopback_session={token}").parse().unwrap(),
        );
        headers.insert(header::ORIGIN, ORIGIN.parse().unwrap());
        headers
    }

    fn without_origin(headers: &HeaderMap) -> HeaderMap {
        let mut headers = headers.clone();
        headers.remove(header::ORIGIN);
        headers
    }

    fn status<T>(result: Result<T, AppError>) -> Option<StatusCode> {
        result.err().map(|error| error.status())
    }

    fn every(
        hours: i32,
        enabled: bool,
    ) -> Result<
        axum::Json<crate::azure::routes::ScheduleRequest>,
        axum::extract::rejection::JsonRejection,
    > {
        Ok(axum::Json(
            serde_json::from_value(
                serde_json::json!({ "intervalHours": hours, "enabled": enabled }),
            )
            .unwrap(),
        ))
    }

    #[tokio::test]
    #[ignore = "requires OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL for disposable PostgreSQL"]
    async fn only_the_workspace_operator_reads_verifies_and_runs_and_results_show_per_subscription()
    {
        let pool = crate::test_support::connect_and_migrate_env(DATABASE).await;
        let state = AppState {
            pool: pool.clone(),
            access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
            github: None,
            oidc: None,
            evidence_store: None,
        };
        let workspace = access::random_token().unwrap();
        let other = access::random_token().unwrap();
        let operator = session(&pool, &workspace, "priya", Role::Operator).await;
        let reviewer = session(&pool, &workspace, "omar", Role::Reviewer).await;
        let tester = session(&pool, &workspace, "lena", Role::Tester).await;
        let participant = session(&pool, &workspace, "ines", Role::Participant).await;
        let foreign = session(&pool, &other, "sam", Role::Operator).await;
        let mut settings = config(parameters());
        settings.workspace = workspace.clone();
        settings.credentials = Credentials::ClientSecret {
            client_id: "4c8e2f17-9a3b-4d61-8e05-b7f2a1c9d340".into(),
            file: "/nonexistent/open-compliance-azure-secret".into(),
        };
        let settings = Arc::new(settings);
        let with = || Some(Extension(settings.clone()));

        for refused in [&reviewer, &tester, &participant] {
            assert_eq!(
                status(read_as(&state, with(), refused.clone()).await),
                Some(crate::route_guard::WRONG_ROLE)
            );
            assert_eq!(
                status(verify_as(&state, with(), refused.clone()).await),
                Some(crate::route_guard::WRONG_ROLE)
            );
            assert_eq!(
                status(run_as(&state, with(), refused.clone()).await),
                Some(crate::route_guard::WRONG_ROLE)
            );
            assert_eq!(
                status(schedule_as(&state, with(), refused.clone(), every(6, true)).await),
                Some(crate::route_guard::WRONG_ROLE)
            );
        }
        // Another workspace's operator sees no connection and cannot act on it.
        let seen = serde_json::to_value(
            read_as(&state, with(), foreign.clone())
                .await
                .map_err(|error| error.status())
                .unwrap()
                .0,
        )
        .unwrap();
        assert_eq!(seen["configured"], false);
        assert_eq!(
            status(verify_as(&state, with(), foreign.clone()).await),
            Some(StatusCode::NOT_FOUND)
        );
        assert_eq!(
            status(run_as(&state, with(), foreign.clone()).await),
            Some(StatusCode::NOT_FOUND)
        );
        assert_eq!(
            status(schedule_as(&state, with(), foreign.clone(), every(6, true)).await),
            Some(StatusCode::NOT_FOUND)
        );
        // Writes need the application origin.
        assert_eq!(
            status(verify_as(&state, with(), without_origin(&operator)).await),
            Some(StatusCode::FORBIDDEN)
        );
        assert_eq!(
            status(run_as(&state, with(), without_origin(&operator)).await),
            Some(StatusCode::FORBIDDEN)
        );
        assert_eq!(
            status(schedule_as(&state, with(), without_origin(&operator), every(6, true)).await),
            Some(StatusCode::FORBIDDEN)
        );
        let unconfigured = serde_json::to_value(
            read_as(&state, None, operator.clone())
                .await
                .map_err(|error| error.status())
                .unwrap()
                .0,
        )
        .unwrap();
        assert_eq!(unconfigured["configured"], false);
        assert_eq!(unconfigured["tests"].as_array().unwrap().len(), RULES.len());

        // No scheduled run starts before an operator saves a schedule.
        assert!(
            schedule::claim_due(&pool, &settings)
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(
            status(schedule_as(&state, with(), operator.clone(), every(0, true)).await),
            Some(StatusCode::BAD_REQUEST)
        );
        let saved = serde_json::to_value(
            schedule_as(&state, with(), operator.clone(), every(6, true))
                .await
                .map_err(|error| error.status())
                .unwrap()
                .0,
        )
        .unwrap();
        assert_eq!(saved["schedule"]["enabled"], true);
        assert_eq!(saved["schedule"]["intervalHours"], 6);
        assert!(!saved["nextRunAt"].is_null());

        // A scheduled run records one check per test for the subscription.
        let claim = schedule::claim_due(&pool, &settings)
            .await
            .unwrap()
            .unwrap();
        assert!(
            schedule::claim_due(&pool, &settings)
                .await
                .unwrap()
                .is_none()
        );
        let results =
            run::collect_with_settings(&compliant(), &settings, &essential_eight_settings(), None)
                .await
                .unwrap();
        let summary = run::record_run(&pool, &settings, &claim, &results, false)
            .await
            .unwrap();
        assert!(summary.complete());
        let view = serde_json::to_value(
            read_as(&state, with(), operator.clone())
                .await
                .map_err(|error| error.status())
                .unwrap()
                .0,
        )
        .unwrap();
        assert_eq!(view["configured"], true);
        assert_eq!(view["health"], "verified");
        assert_eq!(view["credentialSource"], "client_secret");
        assert_eq!(view["lastRun"]["complete"], true);
        assert_eq!(view["results"][0]["subscriptionId"], SUBSCRIPTION);
        assert_eq!(
            view["results"][0]["subscriptionName"],
            "Northwind Production"
        );
        let tests = view["results"][0]["tests"].as_array().unwrap();
        assert_eq!(tests.len(), RULES.len());
        assert!(tests.iter().all(|test| test["result"] == "passed"));

        // A credential that cannot be read leaves every test unproven and revokes health.
        let mut tx = pool.begin().await.unwrap();
        let claim = schedule::claim_requested(&mut tx, &settings, "priya")
            .await
            .unwrap()
            .unwrap();
        tx.commit().await.unwrap();
        let client = schedule::client().unwrap();
        let summary = run::execute(&pool, &settings, &client, &claim)
            .await
            .unwrap();
        assert!(summary.refused);
        let view = serde_json::to_value(
            read_as(&state, with(), operator.clone())
                .await
                .map_err(|error| error.status())
                .unwrap()
                .0,
        )
        .unwrap();
        assert_eq!(view["health"], "revoked");
        assert_eq!(view["lastRun"]["requested"], true);
        let tests = view["results"][0]["tests"].as_array().unwrap();
        assert!(
            tests
                .iter()
                .all(|test| test["result"] == "insufficient_evidence")
        );
        assert!(
            tests
                .iter()
                .all(|test| test["coverageReasons"] == serde_json::json!(["missing_permission"]))
        );

        // Run now refuses while a run is in progress, and the run reads as running.
        sqlx::query(
            "INSERT INTO azure_runs (workspace_id, lease_expires_at)
             VALUES ($1, statement_timestamp() + make_interval(secs => $2))",
        )
        .bind(&workspace)
        .bind(f64::from(LEASE_SECONDS))
        .execute(&pool)
        .await
        .unwrap();
        let view = serde_json::to_value(
            read_as(&state, with(), operator.clone())
                .await
                .map_err(|error| error.status())
                .unwrap()
                .0,
        )
        .unwrap();
        assert_eq!(view["lastRun"]["running"], true);
        assert_eq!(
            status(run_as(&state, with(), operator.clone()).await),
            Some(StatusCode::CONFLICT)
        );

        // An operator turning the schedule off stops scheduled runs, however old the last run.
        sqlx::query("UPDATE azure_runs SET started_at = started_at - interval '1000 hours' WHERE workspace_id = $1")
            .bind(&workspace)
            .execute(&pool)
            .await
            .unwrap();
        let off = serde_json::to_value(
            schedule_as(&state, with(), operator.clone(), every(6, false))
                .await
                .map_err(|error| error.status())
                .unwrap()
                .0,
        )
        .unwrap();
        assert!(off["nextRunAt"].is_null());
        assert!(
            schedule::claim_due(&pool, &settings)
                .await
                .unwrap()
                .is_none()
        );
        let on = serde_json::to_value(
            schedule_as(&state, with(), operator.clone(), every(6, true))
                .await
                .map_err(|error| error.status())
                .unwrap()
                .0,
        )
        .unwrap();
        assert_eq!(
            on["schedule"],
            serde_json::json!({ "enabled": true, "intervalHours": 6 })
        );

        // A disconnected connector starts no scheduled run and refuses Run now.
        sqlx::query(
            "INSERT INTO connector_inventory
                 (workspace_id, provider, resources, disconnected_at, disconnected_by_member_id,
                  updated_by_member_id)
             VALUES ($1, $2, $3, statement_timestamp(), 'priya', 'priya')",
        )
        .bind(&workspace)
        .bind(Provider::Azure.as_str())
        .bind(vec![SUBSCRIPTION.to_owned()])
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query("UPDATE azure_runs SET started_at = started_at - interval '1000 hours' WHERE workspace_id = $1")
            .bind(&workspace)
            .execute(&pool)
            .await
            .unwrap();
        assert!(
            schedule::claim_due(&pool, &settings)
                .await
                .unwrap()
                .is_none()
        );
        sqlx::query("UPDATE azure_runs SET finished_at = statement_timestamp(), subscriptions = 1, complete = false WHERE workspace_id = $1 AND finished_at IS NULL")
            .bind(&workspace)
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(
            status(run_as(&state, with(), operator.clone()).await),
            Some(StatusCode::CONFLICT)
        );
        let view = serde_json::to_value(
            read_as(&state, with(), operator.clone())
                .await
                .map_err(|error| error.status())
                .unwrap()
                .0,
        )
        .unwrap();
        assert_eq!(view["disconnected"], true);
        assert!(view["nextRunAt"].is_null());
        // A disconnected connector is not read by Verify connection either.
        assert_eq!(
            status(verify_as(&state, with(), operator.clone()).await),
            Some(StatusCode::CONFLICT)
        );
        assert_eq!(
            status(schedule_as(&state, with(), operator.clone(), every(6, true)).await),
            Some(StatusCode::CONFLICT)
        );
    }

    async fn setup() -> (PgPool, AppState) {
        let pool = crate::test_support::connect_and_migrate_env(DATABASE).await;
        let state = AppState {
            pool: pool.clone(),
            access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
            github: None,
            oidc: None,
            evidence_store: None,
        };
        (pool, state)
    }

    fn settings_reading(workspace: &str, subscriptions: &[&str]) -> Arc<Config> {
        let mut settings = config(parameters());
        settings.workspace = workspace.to_owned();
        settings.subscriptions = subscriptions.iter().map(|id| (*id).to_owned()).collect();
        settings.credentials = Credentials::ClientSecret {
            client_id: "4c8e2f17-9a3b-4d61-8e05-b7f2a1c9d340".into(),
            file: "/nonexistent/open-compliance-azure-secret".into(),
        };
        Arc::new(settings)
    }

    fn settings_for(workspace: &str) -> Arc<Config> {
        settings_reading(workspace, &[SUBSCRIPTION])
    }

    async fn view(
        state: &AppState,
        settings: &Arc<Config>,
        operator: &HeaderMap,
    ) -> serde_json::Value {
        serde_json::to_value(
            read_as(state, Some(Extension(settings.clone())), operator.clone())
                .await
                .map_err(|error| error.status())
                .unwrap()
                .0,
        )
        .unwrap()
    }

    async fn requested(pool: &PgPool, settings: &Config) -> schedule::Claim {
        let mut tx = pool.begin().await.unwrap();
        assert!(
            crate::connector_inventory::require_connected(
                &mut tx,
                &settings.workspace,
                Provider::Azure
            )
            .await
            .is_ok()
        );
        let claim = schedule::claim_requested(&mut tx, settings, "priya")
            .await
            .unwrap()
            .unwrap();
        tx.commit().await.unwrap();
        claim
    }

    async fn set_connected(pool: &PgPool, workspace: &str, connected: bool) {
        sqlx::query(
            "INSERT INTO connector_inventory
                 (workspace_id, provider, resources, disconnected_at, disconnected_by_member_id,
                  updated_by_member_id)
             VALUES ($1, $2, $3, CASE WHEN $4 THEN NULL ELSE statement_timestamp() END,
                     CASE WHEN $4 THEN NULL ELSE 'priya' END, 'priya')
             ON CONFLICT (workspace_id, provider) DO UPDATE SET
                 disconnected_at = EXCLUDED.disconnected_at,
                 disconnected_by_member_id = EXCLUDED.disconnected_by_member_id,
                 updated_at = statement_timestamp()",
        )
        .bind(workspace)
        .bind(Provider::Azure.as_str())
        .bind(vec![SUBSCRIPTION.to_owned()])
        .bind(connected)
        .execute(pool)
        .await
        .unwrap();
    }

    async fn stored(pool: &PgPool, workspace: &str) -> (i64, i64) {
        sqlx::query_as(
            "SELECT (SELECT count(*) FROM connector_check_records
                     WHERE workspace_id = $1 AND provider = 'azure'),
                    (SELECT count(*) FROM connector_health_events
                     WHERE workspace_id = $1 AND provider = 'azure')",
        )
        .bind(workspace)
        .fetch_one(pool)
        .await
        .unwrap()
    }

    #[tokio::test]
    #[ignore = "requires OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL for disposable PostgreSQL"]
    async fn a_disconnect_during_a_run_stores_no_check_and_no_health_even_after_a_reconnect() {
        let (pool, state) = setup().await;
        let workspace = access::random_token().unwrap();
        let operator = session(&pool, &workspace, "priya", Role::Operator).await;
        let settings = settings_for(&workspace);
        // The run is claimed while connected; Azure is disconnected while it reads.
        let claim = requested(&pool, &settings).await;
        let results = run::collect(&compliant(), &settings, None).await.unwrap();
        set_connected(&pool, &workspace, false).await;
        let summary = run::record_run(&pool, &settings, &claim, &results, false)
            .await
            .unwrap();
        assert!(summary.disconnected && !summary.complete());
        assert_eq!(stored(&pool, &workspace).await, (0, 0));
        let seen = view(&state, &settings, &operator).await;
        assert_eq!(seen["lastRun"]["complete"], false);
        assert_eq!(seen["lastRun"]["running"], false);
        assert_eq!(seen["results"], serde_json::json!([]));

        // Disconnected and reconnected while a run reads: that run stores nothing either.
        set_connected(&pool, &workspace, true).await;
        let claim = requested(&pool, &settings).await;
        set_connected(&pool, &workspace, false).await;
        set_connected(&pool, &workspace, true).await;
        run::record_run(&pool, &settings, &claim, &results, false)
            .await
            .unwrap();
        assert_eq!(stored(&pool, &workspace).await, (0, 0));

        // A run that starts after the reconnect stores its checks and health.
        let claim = requested(&pool, &settings).await;
        run::record_run(&pool, &settings, &claim, &results, false)
            .await
            .unwrap();
        let (checks, health) = stored(&pool, &workspace).await;
        assert_eq!(usize::try_from(checks).unwrap(), RULES.len());
        assert!(health >= 1);
    }

    /// Moves a run back by one lease: it has been reading longer than the lease, and the lease
    /// its claim gave it has run out.
    async fn outlive_lease(pool: &PgPool, run: i64) {
        sqlx::query(
            "UPDATE azure_runs
             SET started_at = started_at - make_interval(secs => $2),
                 lease_expires_at = statement_timestamp()
             WHERE id = $1",
        )
        .bind(run)
        .bind(f64::from(LEASE_SECONDS))
        .execute(pool)
        .await
        .unwrap();
    }

    /// How a run ended: when it finished and whether it was complete.
    async fn ended(pool: &PgPool, run: i64) -> (bool, Option<bool>) {
        sqlx::query_as("SELECT finished_at IS NOT NULL, complete FROM azure_runs WHERE id = $1")
            .bind(run)
            .fetch_one(pool)
            .await
            .unwrap()
    }

    #[tokio::test]
    #[ignore = "requires OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL for disposable PostgreSQL"]
    async fn a_run_that_renews_its_lease_reads_as_running_past_the_lease_and_run_now_is_refused() {
        let (pool, state) = setup().await;
        let workspace = access::random_token().unwrap();
        let operator = session(&pool, &workspace, "priya", Role::Operator).await;
        let settings = settings_for(&workspace);
        let with = || Some(Extension(settings.clone()));
        let reading = requested(&pool, &settings).await;
        // The run has been reading longer than the lease and renews it after a subscription.
        outlive_lease(&pool, reading.id).await;
        assert_eq!(
            schedule::renew_lease(&pool, &workspace, &reading)
                .await
                .unwrap(),
            Renewal::Renewed
        );
        let seen = view(&state, &settings, &operator).await;
        assert_eq!(seen["lastRun"]["running"], true);
        assert_eq!(
            status(run_as(&state, with(), operator.clone()).await),
            Some(StatusCode::CONFLICT)
        );
        // Reading a subscription renews the lease as well.
        outlive_lease(&pool, reading.id).await;
        let lease = Lease {
            pool: &pool,
            claim: &reading,
        };
        let results = run::collect(&compliant(), &settings, Some(lease))
            .await
            .unwrap();
        let seen = view(&state, &settings, &operator).await;
        assert_eq!(seen["lastRun"]["running"], true);
        assert_eq!(
            status(run_as(&state, with(), operator.clone()).await),
            Some(StatusCode::CONFLICT)
        );
        // It records when it ends.
        let summary = run::record_run(&pool, &settings, &reading, &results, false)
            .await
            .unwrap();
        assert!(summary.complete());
        assert_eq!(ended(&pool, reading.id).await, (true, Some(true)));
    }

    #[tokio::test]
    #[ignore = "requires OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL for disposable PostgreSQL"]
    async fn a_run_whose_lease_expired_is_closed_by_run_now_and_by_the_scheduled_claim() {
        let (pool, _state) = setup().await;
        let workspace = access::random_token().unwrap();
        let _operator = session(&pool, &workspace, "priya", Role::Operator).await;
        let settings = settings_for(&workspace);
        // Run now closes a run whose lease expired as incomplete and starts a new one.
        let expired = requested(&pool, &settings).await;
        outlive_lease(&pool, expired.id).await;
        let next = requested(&pool, &settings).await;
        assert_ne!(next.id, expired.id);
        assert_eq!(ended(&pool, expired.id).await, (true, Some(false)));
        assert_eq!(ended(&pool, next.id).await, (false, None));

        // The scheduled claim waits for a run in progress, however old, and closes it once its
        // lease expired.
        let workspace = access::random_token().unwrap();
        let _operator = session(&pool, &workspace, "priya", Role::Operator).await;
        let settings = settings_for(&workspace);
        let mut tx = pool.begin().await.unwrap();
        schedule::save(&mut tx, &workspace, 1, true, "priya")
            .await
            .unwrap();
        tx.commit().await.unwrap();
        let scheduled = schedule::claim_due(&pool, &settings)
            .await
            .unwrap()
            .unwrap();
        sqlx::query(
            "UPDATE azure_runs SET started_at = started_at - make_interval(hours => 1) WHERE id = $1",
        )
        .bind(scheduled.id)
        .execute(&pool)
        .await
        .unwrap();
        assert!(
            schedule::claim_due(&pool, &settings)
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(ended(&pool, scheduled.id).await, (false, None));
        outlive_lease(&pool, scheduled.id).await;
        let next = schedule::claim_due(&pool, &settings)
            .await
            .unwrap()
            .unwrap();
        assert_ne!(next.id, scheduled.id);
        assert_eq!(ended(&pool, scheduled.id).await, (true, Some(false)));
    }

    #[tokio::test]
    #[ignore = "requires OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL for disposable PostgreSQL"]
    async fn a_run_closed_after_its_lease_expired_records_no_checks_and_no_health() {
        let (pool, state) = setup().await;
        let workspace = access::random_token().unwrap();
        let operator = session(&pool, &workspace, "priya", Role::Operator).await;
        let settings = settings_for(&workspace);
        // The first run is still reading when its lease expires; Run now closes it.
        let first = requested(&pool, &settings).await;
        outlive_lease(&pool, first.id).await;
        let second = requested(&pool, &settings).await;
        let lease = Lease {
            pool: &pool,
            claim: &second,
        };
        let complete = run::collect_with_settings(
            &compliant(),
            &settings,
            &essential_eight_settings(),
            Some(lease),
        )
        .await
        .unwrap();
        run::record_run(&pool, &settings, &second, &complete, false)
            .await
            .unwrap();
        let after_second = stored(&pool, &workspace).await;
        assert_eq!(usize::try_from(after_second.0).unwrap(), RULES.len());
        assert_eq!(after_second.1, 1);
        // The first run's reads end later: it can neither renew nor record.
        assert_eq!(
            schedule::renew_lease(&pool, &workspace, &first)
                .await
                .unwrap(),
            Renewal::Closed
        );
        let lease = Lease {
            pool: &pool,
            claim: &first,
        };
        assert!(matches!(
            run::collect(&compliant(), &settings, Some(lease)).await,
            Err(RunError::Closed)
        ));
        let late = run::unread(&settings, AuthError::Unavailable);
        assert!(matches!(
            run::record_run(&pool, &settings, &first, &late, false).await,
            Err(RunError::Closed)
        ));
        assert_eq!(stored(&pool, &workspace).await, after_second);
        let seen = view(&state, &settings, &operator).await;
        assert_eq!(seen["health"], "verified");
        assert_eq!(seen["lastRun"]["complete"], true);
        assert!(
            seen["results"][0]["tests"]
                .as_array()
                .unwrap()
                .iter()
                .all(|test| test["result"] == "passed")
        );
    }

    #[tokio::test]
    #[ignore = "requires OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL for disposable PostgreSQL"]
    async fn a_run_cut_off_by_a_restart_blocks_runs_only_until_its_lease_expires() {
        let (pool, state) = setup().await;
        let workspace = access::random_token().unwrap();
        let operator = session(&pool, &workspace, "priya", Role::Operator).await;
        let settings = settings_for(&workspace);
        let with = || Some(Extension(settings.clone()));
        // A run the restart cut off: it never finishes and nothing renews its lease.
        let cut = requested(&pool, &settings).await;
        let seen = view(&state, &settings, &operator).await;
        assert_eq!(seen["lastRun"]["running"], true);
        assert_eq!(
            status(run_as(&state, with(), operator.clone()).await),
            Some(StatusCode::CONFLICT)
        );
        // Once its lease expires it no longer reads as running, and Run now closes it as
        // incomplete and starts a new run.
        sqlx::query("UPDATE azure_runs SET lease_expires_at = statement_timestamp() WHERE id = $1")
            .bind(cut.id)
            .execute(&pool)
            .await
            .unwrap();
        let seen = view(&state, &settings, &operator).await;
        assert!(seen["lastRun"]["finishedAt"].is_null());
        assert_eq!(seen["lastRun"]["running"], false);
        let started = run_as(&state, with(), operator.clone()).await;
        assert_eq!(
            started
                .map(|(status, _)| status)
                .map_err(|error| error.status()),
            Ok(StatusCode::ACCEPTED)
        );
        assert_eq!(ended(&pool, cut.id).await, (true, Some(false)));
    }

    /// Recorded Azure responses, where the operator disconnects the connector on the
    /// Connectors screen during the first read, and in some tests connects it again.
    struct DisconnectedDuringFirstRead<'a> {
        recorded: Recorded,
        pool: &'a PgPool,
        workspace: &'a str,
        reconnects: bool,
        disconnected: std::sync::atomic::AtomicBool,
    }

    impl DisconnectedDuringFirstRead<'_> {
        fn reads_of(&self, subscription: &str) -> usize {
            self.recorded
                .requested
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .iter()
                .filter(|url| url.contains(subscription))
                .count()
        }
    }

    impl Fetch for DisconnectedDuringFirstRead<'_> {
        async fn get(&self, url: String) -> Result<serde_json::Value, SourceError> {
            if !self
                .disconnected
                .swap(true, std::sync::atomic::Ordering::SeqCst)
            {
                set_connected(self.pool, self.workspace, false).await;
                if self.reconnects {
                    set_connected(self.pool, self.workspace, true).await;
                }
            }
            self.recorded.get(url).await
        }

        async fn post_resource_graph(
            &self,
            body: serde_json::Value,
        ) -> Result<serde_json::Value, SourceError> {
            self.recorded.post_resource_graph(body).await
        }

        async fn get_graph(&self, url: String) -> Result<serde_json::Value, SourceError> {
            self.recorded.get_graph(url).await
        }
    }

    #[tokio::test]
    #[ignore = "requires OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL for disposable PostgreSQL"]
    async fn a_disconnect_during_a_collection_stops_it_at_the_next_subscription_and_run_now_after_the_reconnect_is_accepted()
     {
        let (pool, state) = setup().await;
        // The operator disconnects while the run reads its first subscription; in one case
        // Azure is connected again before the run notices.
        for reconnects in [false, true] {
            let workspace = access::random_token().unwrap();
            let operator = session(&pool, &workspace, "priya", Role::Operator).await;
            let settings = settings_reading(&workspace, &[SUBSCRIPTION, OTHER_SUBSCRIPTION]);
            set_connected(&pool, &workspace, true).await;
            let claim = requested(&pool, &settings).await;
            let fetch = DisconnectedDuringFirstRead {
                recorded: compliant(),
                pool: &pool,
                workspace: &workspace,
                reconnects,
                disconnected: std::sync::atomic::AtomicBool::new(false),
            };
            let lease = Lease {
                pool: &pool,
                claim: &claim,
            };
            let results = run::collect(&fetch, &settings, Some(lease)).await.unwrap();
            assert!(fetch.reads_of(SUBSCRIPTION) > 0);
            assert_eq!(fetch.reads_of(OTHER_SUBSCRIPTION), 0);

            // The run records as disconnected and stores nothing.
            set_connected(&pool, &workspace, true).await;
            let summary = run::record_run(&pool, &settings, &claim, &results, false)
                .await
                .unwrap();
            assert!(summary.disconnected);
            assert_eq!(stored(&pool, &workspace).await, (0, 0));
            assert_eq!(ended(&pool, claim.id).await, (true, Some(false)));
            let seen = view(&state, &settings, &operator).await;
            assert_eq!(seen["lastRun"]["running"], false);
            let started = run_as(&state, Some(Extension(settings.clone())), operator.clone()).await;
            assert_eq!(
                started
                    .map(|(status, _)| status)
                    .map_err(|error| error.status()),
                Ok(StatusCode::ACCEPTED)
            );
        }
    }

    struct LeaseRenewalSpy<'a> {
        recorded: Recorded,
        renewals: AtomicUsize,
        renewals_when_reading_second: Mutex<Option<usize>>,
        disconnect_on_first_read: Option<(&'a PgPool, &'a str)>,
        disconnected: AtomicBool,
    }

    impl<'a> LeaseRenewalSpy<'a> {
        fn new(disconnect_on_first_read: Option<(&'a PgPool, &'a str)>) -> Self {
            Self {
                recorded: compliant(),
                renewals: AtomicUsize::new(0),
                renewals_when_reading_second: Mutex::new(None),
                disconnect_on_first_read,
                disconnected: AtomicBool::new(false),
            }
        }

        fn renewals(&self) -> usize {
            self.renewals.load(Ordering::SeqCst)
        }

        fn renewals_when_reading_second(&self) -> Option<usize> {
            *self
                .renewals_when_reading_second
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
        }

        fn reads_of(&self, subscription: &str) -> usize {
            self.recorded
                .requested
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .iter()
                .filter(|url| url.contains(subscription))
                .count()
        }
    }

    impl Fetch for LeaseRenewalSpy<'_> {
        async fn get(&self, url: String) -> Result<serde_json::Value, SourceError> {
            if let Some((pool, workspace)) = self.disconnect_on_first_read
                && !self.disconnected.swap(true, Ordering::SeqCst)
            {
                set_connected(pool, workspace, false).await;
            }
            if url.contains(OTHER_SUBSCRIPTION) {
                let mut recorded = self
                    .renewals_when_reading_second
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if recorded.is_none() {
                    *recorded = Some(self.renewals.load(Ordering::SeqCst));
                }
            }
            self.recorded.get(url).await
        }

        async fn post_resource_graph(
            &self,
            body: serde_json::Value,
        ) -> Result<serde_json::Value, SourceError> {
            self.recorded.post_resource_graph(body).await
        }

        async fn get_graph(&self, url: String) -> Result<serde_json::Value, SourceError> {
            self.recorded.get_graph(url).await
        }

        fn renew_deadline(&self) {
            self.renewals.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[derive(Clone)]
    struct LeaseRenewalArmState {
        first_hits: Arc<AtomicUsize>,
        second_hits: Arc<AtomicUsize>,
    }

    async fn handle_lease_renewal_arm(
        State(state): State<LeaseRenewalArmState>,
        method: Method,
        uri: Uri,
    ) -> Response {
        let path = uri.path();
        if method == Method::POST && path == "/providers/Microsoft.ResourceGraph/resources" {
            return (StatusCode::OK, Json(serde_json::json!({ "data": [] }))).into_response();
        }
        if path == format!("/subscriptions/{SUBSCRIPTION}") {
            state.first_hits.fetch_add(1, Ordering::SeqCst);
            return (
                StatusCode::OK,
                Json(serde_json::json!({
                    "subscriptionId": SUBSCRIPTION,
                    "displayName": "Northwind One",
                    "tenantId": TENANT,
                    "state": "Enabled"
                })),
            )
                .into_response();
        }
        if path == format!("/subscriptions/{OTHER_SUBSCRIPTION}") {
            state.second_hits.fetch_add(1, Ordering::SeqCst);
            return (
                StatusCode::OK,
                Json(serde_json::json!({
                    "subscriptionId": OTHER_SUBSCRIPTION,
                    "displayName": "Northwind Two",
                    "tenantId": TENANT,
                    "state": "Enabled"
                })),
            )
                .into_response();
        }
        (StatusCode::OK, Json(serde_json::json!({ "value": [] }))).into_response()
    }

    #[tokio::test]
    #[ignore = "requires OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL for disposable PostgreSQL"]
    async fn a_collection_renews_the_fetch_deadline_only_when_the_lease_is_renewed() {
        let (pool, _state) = setup().await;
        let workspace = access::random_token().unwrap();
        let _operator = session(&pool, &workspace, "priya", Role::Operator).await;
        let settings = settings_reading(&workspace, &[SUBSCRIPTION, OTHER_SUBSCRIPTION]);

        // Renewal::Renewed calls Fetch::renew_deadline after each subscription, before reading
        // the next subscription.
        set_connected(&pool, &workspace, true).await;
        let active = requested(&pool, &settings).await;
        let spy = LeaseRenewalSpy::new(None);
        let lease = Lease {
            pool: &pool,
            claim: &active,
        };
        run::collect(&spy, &settings, Some(lease)).await.unwrap();
        assert!(spy.reads_of(SUBSCRIPTION) > 0);
        assert!(spy.reads_of(OTHER_SUBSCRIPTION) > 0);
        assert_eq!(spy.renewals_when_reading_second(), Some(1));
        assert_eq!(spy.renewals(), 2);

        // Renewal::Closed returns RunError::Closed without calling renew_deadline or reading
        // the second subscription.
        outlive_lease(&pool, active.id).await;
        let replacement = requested(&pool, &settings).await;
        let spy = LeaseRenewalSpy::new(None);
        let lease = Lease {
            pool: &pool,
            claim: &active,
        };
        assert!(matches!(
            run::collect(&spy, &settings, Some(lease)).await,
            Err(RunError::Closed)
        ));
        assert_eq!(spy.renewals(), 0);
        assert_eq!(spy.reads_of(OTHER_SUBSCRIPTION), 0);

        // Renewal::Disconnected stops before the second subscription without calling
        // renew_deadline.
        let spy = LeaseRenewalSpy::new(Some((&pool, &workspace)));
        let lease = Lease {
            pool: &pool,
            claim: &replacement,
        };
        run::collect(&spy, &settings, Some(lease)).await.unwrap();
        assert!(spy.reads_of(SUBSCRIPTION) > 0);
        assert_eq!(spy.reads_of(OTHER_SUBSCRIPTION), 0);
        assert_eq!(spy.renewals(), 0);

        // Without a lease, renew_deadline is not called.
        let spy = LeaseRenewalSpy::new(None);
        run::collect(&spy, &settings, None).await.unwrap();
        assert_eq!(spy.renewals(), 0);

        // End-to-end with an expiring Arm client: an already-elapsed deadline blocks
        // subscription 1, then Renewal::Renewed extends the deadline so subscription 2 reads
        // from the ARM server.
        outlive_lease(&pool, replacement.id).await;
        set_connected(&pool, &workspace, true).await;
        let arm_claim = requested(&pool, &settings).await;
        let first_hits = Arc::new(AtomicUsize::new(0));
        let second_hits = Arc::new(AtomicUsize::new(0));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let app = handle_lease_renewal_arm.with_state(LeaseRenewalArmState {
            first_hits: first_hits.clone(),
            second_hits: second_hits.clone(),
        });
        let server_task = tokio::spawn(async move {
            let _ = axum::serve(listener, app.into_make_service()).await;
        });
        let expired = tokio::time::Instant::now()
            .checked_sub(Duration::from_millis(1))
            .unwrap_or_else(tokio::time::Instant::now);
        let arm = Arm::new(schedule::client().unwrap(), "arm-tok".to_owned())
            .with_arm_origin(&origin)
            .with_deadline(expired);
        let lease = Lease {
            pool: &pool,
            claim: &arm_claim,
        };
        let results = run::collect(&arm, &settings, Some(lease)).await.unwrap();
        server_task.abort();

        assert_eq!(first_hits.load(Ordering::SeqCst), 0);
        assert_eq!(second_hits.load(Ordering::SeqCst), 1);
        let sub1_results: Vec<_> = results
            .iter()
            .filter(|result| result.collection().target.id == SUBSCRIPTION)
            .collect();
        let sub2_results: Vec<_> = results
            .iter()
            .filter(|result| result.collection().target.id == OTHER_SUBSCRIPTION)
            .collect();
        assert_eq!(sub1_results.len(), RULES.len());
        assert_eq!(sub2_results.len(), RULES.len());
        assert!(sub1_results.iter().all(|result| {
            result.outcome() == Outcome::InsufficientEvidence
                && result
                    .collection()
                    .coverage
                    .reasons()
                    .contains(&CoverageReason::SourceUnavailable)
        }));
        assert!(sub2_results.iter().all(|result| {
            result.collection().target.name == "Northwind Two"
                && !result
                    .collection()
                    .coverage
                    .reasons()
                    .contains(&CoverageReason::SourceUnavailable)
        }));
    }

    #[tokio::test]
    #[ignore = "requires OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL for disposable PostgreSQL"]
    async fn verify_reads_nothing_from_azure_while_the_connector_is_disconnected() {
        let (pool, state) = setup().await;
        let workspace = access::random_token().unwrap();
        let operator = session(&pool, &workspace, "priya", Role::Operator).await;
        let settings = settings_for(&workspace);
        let reads = std::sync::atomic::AtomicUsize::new(0);
        let verify_counting = async || {
            let call = verify_reading(
                &state,
                Some(Extension(settings.clone())),
                &operator,
                async |config: &Config| {
                    reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    Ok::<_, AppError>((
                        CredentialState::Accepted,
                        verify_with(&compliant(), config).await,
                    ))
                },
            );
            status(
                serving(
                    &state.access,
                    Method::POST,
                    "/connectors/azure/verify",
                    call,
                )
                .await,
            )
        };
        set_connected(&pool, &workspace, false).await;
        assert_eq!(verify_counting().await, Some(StatusCode::CONFLICT));
        assert_eq!(reads.load(std::sync::atomic::Ordering::SeqCst), 0);
        set_connected(&pool, &workspace, true).await;
        assert_eq!(verify_counting().await, None);
        assert_eq!(reads.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    /// The Azure connector as Connector coverage shows it to the operator.
    async fn azure_coverage(
        state: &AppState,
        settings: Settings,
        operator: &HeaderMap,
    ) -> serde_json::Value {
        let call = crate::connector_coverage::routes::read(
            State(state.clone()),
            None,
            settings,
            None,
            None,
            None,
            None,
            None,
            None,
            crate::test_catalog_routes::PlatformConfigs::default(),
            operator.clone(),
        );
        let Json(coverage) = serving(&state.access, Method::GET, "/connector-coverage", call)
            .await
            .map_err(|err| err.status())
            .unwrap();
        serde_json::to_value(coverage).unwrap()["connectors"]
            .as_array()
            .unwrap()
            .iter()
            .find(|connector| connector["provider"] == "azure")
            .unwrap()
            .clone()
    }

    fn coverage_of<'a>(connector: &'a serde_json::Value, rule: &str) -> &'a serde_json::Value {
        connector["tests"]
            .as_array()
            .unwrap()
            .iter()
            .find(|test| test["ruleId"] == rule)
            .unwrap_or_else(|| panic!("{rule} is missing"))
    }

    #[tokio::test]
    #[ignore = "requires OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL for disposable PostgreSQL"]
    async fn connector_coverage_counts_an_azure_test_while_its_latest_run_read_its_whole_scope() {
        let (pool, state) = setup().await;
        let workspace = access::random_token().unwrap();
        let operator = session(&pool, &workspace, "priya", Role::Operator).await;
        let settings = settings_for(&workspace);
        let with = || Some(Extension(settings.clone()));
        assert_eq!(
            azure_coverage(&state, None, &operator).await["state"],
            "not_set_up"
        );
        let unrun = azure_coverage(&state, with(), &operator).await;
        assert_eq!(unrun["state"], "never_run");
        assert_eq!(unrun["tests"].as_array().unwrap().len(), RULES.len());
        assert!(
            unrun["tests"]
                .as_array()
                .unwrap()
                .iter()
                .all(|test| test["covers"] == false)
        );

        let first = requested(&pool, &settings).await;
        let complete =
            run::collect_with_settings(&compliant(), &settings, &essential_eight_settings(), None)
                .await
                .unwrap();
        run::record_run(&pool, &settings, &first, &complete, false)
            .await
            .unwrap();
        let read_whole = azure_coverage(&state, with(), &operator).await;
        assert_eq!(read_whole["state"], "healthy");
        assert!(read_whole["lastCompleteRunAt"].is_string());
        for test in read_whole["tests"].as_array().unwrap() {
            assert_eq!(test["covers"], true, "{test}");
            assert!(test["lastCompleteRunAt"].is_string(), "{test}");
        }

        // The next run cannot list storage accounts: only the storage tests stop counting.
        let mut storage_refused = compliant();
        storage_refused.fail(STORAGE, collect::STORAGE_API, SourceError::PermissionDenied);
        let second = requested(&pool, &settings).await;
        let partial = run::collect_with_settings(
            &storage_refused,
            &settings,
            &essential_eight_settings(),
            None,
        )
        .await
        .unwrap();
        run::record_run(&pool, &settings, &second, &partial, false)
            .await
            .unwrap();
        let read_part = azure_coverage(&state, with(), &operator).await;
        assert_eq!(read_part["state"], "degraded");
        let storage = coverage_of(&read_part, STORAGE_SECURE_TRANSFER.id);
        assert_eq!(storage["covers"], false);
        assert!(storage["lastCompleteRunAt"].is_string());
        assert_eq!(
            storage["partialReasons"],
            serde_json::json!(["missing_permission"])
        );
        assert_eq!(
            coverage_of(&read_part, KEY_VAULT_RECOVERABLE.id)["covers"],
            true
        );
    }

    #[tokio::test]
    #[ignore = "requires OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL for disposable PostgreSQL"]
    async fn connector_coverage_does_not_count_an_azure_test_for_a_subscription_no_run_has_read() {
        let (pool, state) = setup().await;
        let workspace = access::random_token().unwrap();
        let operator = session(&pool, &workspace, "priya", Role::Operator).await;

        let first = settings_reading(&workspace, &[SUBSCRIPTION]);
        let claim = requested(&pool, &first).await;
        let results =
            run::collect_with_settings(&compliant(), &first, &essential_eight_settings(), None)
                .await
                .unwrap();
        run::record_run(&pool, &first, &claim, &results, false)
            .await
            .unwrap();
        let seen = azure_coverage(&state, Some(Extension(first.clone())), &operator).await;
        for test in seen["tests"].as_array().unwrap() {
            assert_eq!(test["covers"], true, "{test}");
        }

        // A second subscription joins the configuration before any run reads it: the first
        // subscription's results do not stand for it.
        let both = settings_reading(&workspace, &[SUBSCRIPTION, OTHER_SUBSCRIPTION]);
        let seen = azure_coverage(&state, Some(Extension(both)), &operator).await;
        for test in seen["tests"].as_array().unwrap() {
            assert_eq!(test["covers"], false, "{test}");
            assert_eq!(test["partialReasons"], serde_json::json!([]), "{test}");
            assert!(test["lastCompleteRunAt"].is_string(), "{test}");
        }
    }

    #[tokio::test]
    #[ignore = "requires OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL for disposable PostgreSQL"]
    async fn connector_coverage_counts_an_azure_test_only_when_every_configured_subscription_was_read_whole()
     {
        let (pool, state) = setup().await;
        let workspace = access::random_token().unwrap();
        let operator = session(&pool, &workspace, "priya", Role::Operator).await;

        // The first subscription reads whole; Azure does not return the second to the identity,
        // so every test of it is insufficient evidence.
        let both = settings_reading(&workspace, &[SUBSCRIPTION, OTHER_SUBSCRIPTION]);
        let claim = requested(&pool, &both).await;
        let results =
            run::collect_with_settings(&compliant(), &both, &essential_eight_settings(), None)
                .await
                .unwrap();
        run::record_run(&pool, &both, &claim, &results, false)
            .await
            .unwrap();
        let seen = azure_coverage(&state, Some(Extension(both.clone())), &operator).await;
        assert_eq!(seen["state"], "degraded");
        assert_eq!(seen["tests"].as_array().unwrap().len(), RULES.len());
        for test in seen["tests"].as_array().unwrap() {
            assert_eq!(test["covers"], false, "{test}");
            assert!(test["lastCompleteRunAt"].is_string(), "{test}");
            assert!(
                !test["partialReasons"].as_array().unwrap().is_empty(),
                "{test}"
            );
        }

        // Once the unreadable subscription leaves the configuration it no longer holds the
        // count back, and the first subscription's complete results count.
        let only = settings_reading(&workspace, &[SUBSCRIPTION]);
        let seen = azure_coverage(&state, Some(Extension(only)), &operator).await;
        for test in seen["tests"].as_array().unwrap() {
            assert_eq!(test["covers"], true, "{test}");
            assert_eq!(test["partialReasons"], serde_json::json!([]), "{test}");
        }
    }

    #[tokio::test]
    #[ignore = "requires OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL for disposable PostgreSQL"]
    async fn an_azure_check_is_exported_and_replays_offline() {
        let (pool, state) = setup().await;
        let workspace = access::random_token().unwrap();
        let operator = session(&pool, &workspace, "priya", Role::Operator).await;
        let settings = settings_for(&workspace);
        let claim = requested(&pool, &settings).await;
        let results = run::collect(&compliant(), &settings, None).await.unwrap();
        run::record_run(&pool, &settings, &claim, &results, false)
            .await
            .unwrap();
        let check_id: String = sqlx::query_scalar(
            "SELECT check_id FROM connector_check_records
             WHERE workspace_id = $1 AND provider = 'azure' ORDER BY check_id LIMIT 1",
        )
        .bind(&workspace)
        .fetch_one(&pool)
        .await
        .unwrap();
        let payload: crate::checks::export::ExportRequest =
            serde_json::from_value(serde_json::json!({ "workspaceId": workspace })).unwrap();
        let exported = serving(
            &state.access,
            Method::POST,
            "/checks/{id}/connector-record",
            crate::connector_record::export(
                State(state.clone()),
                axum::extract::Path(check_id.clone()),
                operator.clone(),
                Ok(Json(payload)),
            ),
        )
        .await
        .map_err(|err| err.status())
        .unwrap();
        assert_eq!(exported.status(), StatusCode::OK);
        let digest = exported.headers()["x-content-sha256"]
            .to_str()
            .unwrap()
            .to_owned();
        let bytes = axum::body::to_bytes(exported.into_body(), usize::MAX)
            .await
            .unwrap();
        // The download replays offline, as `verify-connector-check` replays it.
        let replayed = crate::connector_contract::portable::verify_judged(
            &bytes[..],
            &digest,
            crate::test_catalog::replayable_rules(),
            &crate::test_catalog::replay_judges(),
        )
        .unwrap();
        assert_eq!(replayed.check_id, check_id);
    }

    #[tokio::test]
    #[ignore = "requires OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL for disposable PostgreSQL"]
    async fn a_run_that_cannot_read_keeps_the_subscription_name_azure_reported() {
        let (pool, state) = setup().await;
        let workspace = access::random_token().unwrap();
        let operator = session(&pool, &workspace, "priya", Role::Operator).await;
        let settings = settings_for(&workspace);
        let unread = view(&state, &settings, &operator).await;
        assert_eq!(unread["results"], serde_json::json!([]));
        for results in [
            run::collect(&compliant(), &settings, None).await.unwrap(),
            run::unread(&settings, AuthError::Refused),
        ] {
            let claim = requested(&pool, &settings).await;
            run::record_run(&pool, &settings, &claim, &results, false)
                .await
                .unwrap();
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        let seen = view(&state, &settings, &operator).await;
        assert_eq!(
            seen["results"][0]["subscriptionName"],
            "Northwind Production"
        );
        assert!(
            seen["results"][0]["tests"]
                .as_array()
                .unwrap()
                .iter()
                .all(|test| test["result"] == "insufficient_evidence"),
            "the newest results are the unread run's"
        );
    }

    struct RecordedEntraGroupDirectory {
        config: Arc<EntraConfig>,
        fetch: Arc<RecordedEntraFetch>,
    }

    impl RecordedEntraGroupDirectory {
        fn new(workspace: &str, tenant_id: &str, fetch: Arc<RecordedEntraFetch>) -> Self {
            let config = Arc::new(EntraConfig::fixture(
                workspace.to_owned(),
                tenant_id.to_owned(),
                vec![BACKUP_ADMIN.into()],
                EntraCredentials::ClientSecret {
                    client_id: "4c8e2f17-9a3b-4d61-8e05-b7f2a1c9d340".into(),
                    file: "/nonexistent/open-compliance-entra-secret".into(),
                },
            ));
            Self { config, fetch }
        }
    }

    impl GroupDirectory for RecordedEntraGroupDirectory {
        fn tenant_for(&self, workspace: &str) -> Option<&str> {
            (self.config.workspace == workspace).then_some(self.config.tenant_id.as_str())
        }

        fn resolve_groups<'a>(
            &'a self,
            workspace: &'a str,
            group_ids: &'a [String],
        ) -> BoxFuture<'a, BTreeMap<String, GroupMembers>> {
            Box::pin(async move {
                if self.config.workspace != workspace {
                    return group_ids
                        .iter()
                        .map(|id| {
                            (
                                id.trim().to_ascii_lowercase(),
                                GroupMembers::failed(GroupResolutionError::EntraNotConfigured),
                            )
                        })
                        .collect();
                }
                if group_ids.is_empty() {
                    return BTreeMap::new();
                }
                resolve_groups_with_fetch(self.fetch.as_ref(), group_ids).await
            })
        }
    }

    async fn run_via_route(
        state: &AppState,
        settings: Arc<Config>,
        entra_groups: Option<Extension<Arc<dyn GroupDirectory>>>,
        operator: &HeaderMap,
        recorded: Recorded,
    ) -> run::Summary {
        let (done_tx, done_rx) = tokio::sync::oneshot::channel();
        let call = run_now_with(
            state,
            Some(Extension(settings)),
            entra_groups,
            operator,
            move |pool, config, _client, claim, groups| {
                tokio::spawn(async move {
                    let summary = run::execute_with_fetch(
                        &pool,
                        &config,
                        &claim,
                        &recorded,
                        groups.as_deref(),
                    )
                    .await;
                    let _ = done_tx.send(summary);
                });
            },
        );
        let (status, _) = serving(&state.access, Method::POST, "/connectors/azure/runs", call)
            .await
            .map_err(|error| error.status())
            .unwrap();
        assert_eq!(status, StatusCode::ACCEPTED);
        done_rx.await.unwrap().unwrap()
    }

    fn test_result<'a>(connection: &'a serde_json::Value, rule_id: &str) -> &'a serde_json::Value {
        connection["results"][0]["tests"]
            .as_array()
            .unwrap()
            .iter()
            .find(|test| test["ruleId"] == rule_id)
            .unwrap_or_else(|| panic!("{rule_id} missing from Azure connection results"))
    }

    async fn export_and_replay(
        state: &AppState,
        workspace: &str,
        operator: &HeaderMap,
        check_id: &str,
    ) -> (portable::Verification, String) {
        let payload: crate::checks::export::ExportRequest =
            serde_json::from_value(serde_json::json!({ "workspaceId": workspace })).unwrap();
        let exported = serving(
            &state.access,
            Method::POST,
            "/checks/{id}/connector-record",
            crate::connector_record::export(
                State(state.clone()),
                axum::extract::Path(check_id.to_owned()),
                operator.clone(),
                Ok(Json(payload)),
            ),
        )
        .await
        .map_err(|err| err.status())
        .unwrap();
        assert_eq!(exported.status(), StatusCode::OK);
        let digest = exported.headers()["x-content-sha256"]
            .to_str()
            .unwrap()
            .to_owned();
        let bytes = axum::body::to_bytes(exported.into_body(), usize::MAX)
            .await
            .unwrap();
        let replayed = portable::verify_judged(
            &bytes[..],
            &digest,
            crate::test_catalog::replayable_rules(),
            &crate::test_catalog::replay_judges(),
        )
        .unwrap();
        assert_eq!(replayed.check_id, check_id);
        let raw = String::from_utf8(bytes.to_vec()).unwrap();
        (replayed, raw)
    }

    async fn seed_approved_backup_admin(pool: &PgPool, workspace: &str) {
        let mut tx = pool.begin().await.unwrap();
        open_compliance_connectors::test_settings::change(
            &mut tx,
            workspace,
            BACKUP_VAULT_RBAC_CONTROLS.id,
            &crate::azure::rules::essential_eight::APPROVED_BACKUP_ADMIN_PRINCIPALS,
            open_compliance_connectors::test_settings::Change::Operator {
                value: open_compliance_connectors::test_settings::Value::Names {
                    names: vec![BACKUP_ADMIN.to_owned()],
                },
            },
            "priya",
        )
        .await
        .unwrap()
        .unwrap();
        tx.commit().await.unwrap();
    }

    async fn set_entra_connected(pool: &PgPool, workspace: &str, connected: bool) {
        sqlx::query(
            "INSERT INTO connector_inventory
                 (workspace_id, provider, resources, disconnected_at, disconnected_by_member_id,
                  updated_by_member_id)
             VALUES ($1, $2, $3, CASE WHEN $4 THEN NULL ELSE statement_timestamp() END,
                     CASE WHEN $4 THEN NULL ELSE 'priya' END, 'priya')
             ON CONFLICT (workspace_id, provider) DO UPDATE SET
                 disconnected_at = EXCLUDED.disconnected_at,
                 disconnected_by_member_id = EXCLUDED.disconnected_by_member_id,
                 updated_at = statement_timestamp()",
        )
        .bind(workspace)
        .bind(Provider::Entra.as_str())
        .bind(vec![TENANT.to_owned()])
        .bind(connected)
        .execute(pool)
        .await
        .unwrap();
    }

    fn compliant_with_backup_group() -> Recorded {
        let mut recorded = compliant();
        recorded.set(
            collect::vault_role_assignments_url(RSV_ID),
            Ok(serde_json::json!({
                "value": [{
                    "name": "backup-group-assignment",
                    "properties": {
                        "principalId": BACKUP_GROUP_ID,
                        "principalType": "Group",
                        "roleDefinitionId": format!("/subscriptions/{SUBSCRIPTION}/providers/Microsoft.Authorization/roleDefinitions/5e467623-bb1f-42f4-a55d-6e525e11384b"),
                        "scope": RSV_ID
                    }
                }]
            })),
        );
        recorded
    }

    #[tokio::test]
    #[ignore = "requires OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL for disposable PostgreSQL"]
    async fn ian_219_critical_rules_pass_register_in_catalog_and_starter_controls_and_replay_without_secrets()
     {
        let (pool, state) = setup().await;
        let workspace = access::random_token().unwrap();
        let operator = session(&pool, &workspace, "priya", Role::Operator).await;
        let settings = settings_for(&workspace);

        let secret_key = "SUPER_SECRET_SQL_ACCESS_KEY_999";
        let secret_sas = "SUPER_SECRET_SAS_TOKEN_888";
        let mut recorded = compliant();
        recorded.set(
            collect::sql_auditing_url(SQL_SERVER_ID),
            Ok(serde_json::json!({
                "name": "default",
                "properties": {
                    "state": "Enabled",
                    "storageEndpoint": format!("https://northwindaudit.blob.core.windows.net?sv=2025-01-01&sig={secret_sas}"),
                    "storageAccountAccessKey": secret_key,
                    "isAzureMonitorTargetEnabled": true
                }
            })),
        );

        let summary = run_via_route(&state, settings.clone(), None, &operator, recorded).await;
        assert!(summary.complete());

        let seen = view(&state, &settings, &operator).await;
        let seen_raw = serde_json::to_string(&seen).unwrap();
        for forbidden in [
            "open-compliance-azure-secret",
            secret_key,
            secret_sas,
            "storageAccountAccessKey",
            "?sv=",
        ] {
            assert!(
                !seen_raw.contains(forbidden),
                "connection response leaked {forbidden}"
            );
        }

        let direct = crate::test_catalog::direct::shipped()
            .map_err(|err| err.status())
            .unwrap();
        let library = crate::control_register::starter_controls::library::require_valid().unwrap();

        for rule in critical::RULES {
            assert!(
                crate::test_catalog::SHIPPED
                    .iter()
                    .any(|entry| entry.rule.id == rule.id && entry.rule.version == rule.version),
                "{} missing from shipped test catalog",
                rule.id
            );
            assert!(
                !direct.of(rule.id).is_empty(),
                "{} has no reviewed direct mappings",
                rule.id
            );

            let test = test_result(&seen, rule.id);
            assert_eq!(test["result"], "passed", "{}", rule.id);
            assert_eq!(test["coverage"], "complete", "{}", rule.id);
            assert_eq!(
                test["coverageReasons"],
                serde_json::json!([]),
                "{}",
                rule.id
            );

            let check_id = test["checkId"].as_str().unwrap();
            let (replayed, receipt_raw) =
                export_and_replay(&state, &workspace, &operator, check_id).await;
            assert_eq!(replayed.outcome, Outcome::Passed, "{}", rule.id);
            for forbidden in [
                "open-compliance-azure-secret",
                secret_key,
                secret_sas,
                "storageAccountAccessKey",
                "?sv=",
            ] {
                assert!(
                    !receipt_raw.contains(forbidden),
                    "receipt for {} leaked {forbidden}",
                    rule.id
                );
            }
        }

        let expected_controls: [(&str, &[RuleIdentity]); 6] = [
            (
                "privileged-access",
                &[RBAC_OWNER_COUNT_MAX, RBAC_NO_GUEST_OWNERS],
            ),
            ("access-control-rules", &[RBAC_NO_GUEST_OWNERS]),
            ("leavers-and-movers", &[RBAC_NO_DISABLED_ACCOUNTS]),
            ("network-security", &[NSG_NO_ALL_PORTS]),
            ("logging-and-monitoring", &[SQL_AUDITING_ENABLED]),
            ("encryption", &[SQL_TDE_ENABLED]),
        ];
        for (control_id, expected_rules) in expected_controls {
            let entry = library
                .entry(control_id)
                .unwrap_or_else(|| panic!("starter control {control_id} missing"));
            for rule in expected_rules {
                assert!(
                    entry.named_rules().any(|named| named == rule.version),
                    "starter control {control_id} does not name {}",
                    rule.version
                );
            }
        }
    }

    #[tokio::test]
    #[ignore = "requires OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL for disposable PostgreSQL"]
    async fn ian_219_missing_graph_consent_deleted_user_rate_limit_missing_reader_and_permission_boundaries()
     {
        let (pool, state) = setup().await;

        // Missing Graph consent (403): Graph rules report insufficient_evidence + missing_permission
        // naming User.Read.All while the 4 ARM rules still pass.
        {
            let workspace = access::random_token().unwrap();
            let operator = session(&pool, &workspace, "priya", Role::Operator).await;
            let settings = settings_for(&workspace);
            let mut recorded = compliant();
            recorded.set_graph_user(
                collect::graph_user_url(OWNER_USER),
                Err(SourceError::PermissionDenied),
            );
            run_via_route(&state, settings.clone(), None, &operator, recorded).await;
            let seen = view(&state, &settings, &operator).await;

            for rule in [RBAC_NO_GUEST_OWNERS, RBAC_NO_DISABLED_ACCOUNTS] {
                let test = test_result(&seen, rule.id);
                assert_eq!(test["result"], "insufficient_evidence", "{}", rule.id);
                assert_eq!(test["coverage"], "unknown", "{}", rule.id);
                assert_eq!(
                    test["coverageReasons"],
                    serde_json::json!(["missing_permission"]),
                    "{}",
                    rule.id
                );
                let (replayed, receipt) = export_and_replay(
                    &state,
                    &workspace,
                    &operator,
                    test["checkId"].as_str().unwrap(),
                )
                .await;
                assert_eq!(replayed.outcome, Outcome::InsufficientEvidence);
                assert!(
                    receipt.contains(critical::GRAPH_USER_READ_ALL),
                    "receipt for {} must name {}",
                    rule.id,
                    critical::GRAPH_USER_READ_ALL
                );
            }
            for rule in [
                RBAC_OWNER_COUNT_MAX,
                NSG_NO_ALL_PORTS,
                SQL_AUDITING_ENABLED,
                SQL_TDE_ENABLED,
            ] {
                let test = test_result(&seen, rule.id);
                assert_eq!(test["result"], "passed", "{}", rule.id);
                assert_eq!(test["coverage"], "complete", "{}", rule.id);
            }
        }

        // Deleted user (404) and Graph throttling (429): Graph rules report insufficient_evidence
        // with source_unavailable / rate_limit and never pass.
        for (graph_error, expected_reason) in [
            (SourceError::NotFound, "source_unavailable"),
            (SourceError::RateLimited, "rate_limit"),
        ] {
            let workspace = access::random_token().unwrap();
            let operator = session(&pool, &workspace, "priya", Role::Operator).await;
            let settings = settings_for(&workspace);
            let mut recorded = compliant();
            recorded.set_graph_user(collect::graph_user_url(OWNER_USER), Err(graph_error));
            run_via_route(&state, settings.clone(), None, &operator, recorded).await;
            let seen = view(&state, &settings, &operator).await;

            for rule in [RBAC_NO_GUEST_OWNERS, RBAC_NO_DISABLED_ACCOUNTS] {
                let test = test_result(&seen, rule.id);
                assert_eq!(test["result"], "insufficient_evidence", "{}", rule.id);
                assert_eq!(
                    test["coverageReasons"],
                    serde_json::json!([expected_reason]),
                    "{}",
                    rule.id
                );
                let (replayed, _) = export_and_replay(
                    &state,
                    &workspace,
                    &operator,
                    test["checkId"].as_str().unwrap(),
                )
                .await;
                assert_eq!(replayed.outcome, Outcome::InsufficientEvidence);
            }
        }

        // Missing Reader (403 on role assignments, NSGs, and SQL servers): all 6 affected rules
        // report insufficient_evidence + missing_permission while unaffected checks still pass.
        {
            let workspace = access::random_token().unwrap();
            let operator = session(&pool, &workspace, "priya", Role::Operator).await;
            let settings = settings_for(&workspace);
            let mut recorded = compliant();
            recorded.set(
                collect::subscription_role_assignments_url(SUBSCRIPTION),
                Err(SourceError::PermissionDenied),
            );
            recorded.set(
                collect::subscription_all_role_assignments_url(SUBSCRIPTION),
                Err(SourceError::PermissionDenied),
            );
            recorded.fail(NSGS, collect::NETWORK_API, SourceError::PermissionDenied);
            recorded.fail(SQL, collect::SQL_API, SourceError::PermissionDenied);
            run_via_route(&state, settings.clone(), None, &operator, recorded).await;
            let seen = view(&state, &settings, &operator).await;

            for rule in critical::RULES {
                let test = test_result(&seen, rule.id);
                assert_eq!(test["result"], "insufficient_evidence", "{}", rule.id);
                assert_eq!(
                    test["coverageReasons"],
                    serde_json::json!(["missing_permission"]),
                    "{}",
                    rule.id
                );
                let (replayed, _) = export_and_replay(
                    &state,
                    &workspace,
                    &operator,
                    test["checkId"].as_str().unwrap(),
                )
                .await;
                assert_eq!(replayed.outcome, Outcome::InsufficientEvidence);
            }
            assert_eq!(
                test_result(&seen, STORAGE_SECURE_TRANSFER.id)["result"],
                "passed"
            );
            assert_eq!(
                test_result(&seen, KEY_VAULT_RECOVERABLE.id)["result"],
                "passed"
            );
        }

        // Role and cross-workspace permission boundaries on POST /connectors/azure/runs and GET.
        {
            let workspace = access::random_token().unwrap();
            let foreign_workspace = access::random_token().unwrap();
            let reviewer = session(&pool, &workspace, "omar", Role::Reviewer).await;
            let tester = session(&pool, &workspace, "lena", Role::Tester).await;
            let participant = session(&pool, &workspace, "ines", Role::Participant).await;
            let foreign_operator = session(&pool, &foreign_workspace, "sam", Role::Operator).await;
            let settings = settings_for(&workspace);
            let with = || Some(Extension(settings.clone()));

            for refused in [&reviewer, &tester, &participant] {
                let code = status(run_as(&state, with(), refused.clone()).await);
                assert_eq!(code, Some(crate::route_guard::WRONG_ROLE));
                assert_eq!(code, Some(StatusCode::FORBIDDEN));
            }
            assert_eq!(
                status(run_as(&state, with(), foreign_operator.clone()).await),
                Some(StatusCode::NOT_FOUND)
            );
            let foreign_seen = serde_json::to_value(
                read_as(&state, with(), foreign_operator)
                    .await
                    .map_err(|error| error.status())
                    .unwrap()
                    .0,
            )
            .unwrap();
            assert_eq!(foreign_seen["configured"], false);
            assert_eq!(foreign_seen["results"], serde_json::json!([]));
        }
    }

    #[tokio::test]
    #[ignore = "requires OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL for disposable PostgreSQL"]
    async fn ian_445_backup_vault_group_passes_with_nested_paginated_entra_members_and_fails_on_unapproved_member()
     {
        let (pool, state) = setup().await;

        // (a) Entra connected: nested group + approved user across 2 pages via @odata.nextLink.
        {
            let workspace = access::random_token().unwrap();
            let operator = session(&pool, &workspace, "priya", Role::Operator).await;
            seed_approved_backup_admin(&pool, &workspace).await;
            let settings = settings_for(&workspace);
            let page1 = entra_collect::members_url(BACKUP_GROUP_ID);
            let page2 = format!("{page1}&$skiptoken=page2");

            let mut entra_fetch = RecordedEntraFetch::new();
            entra_fetch.set(
                page1.clone(),
                Ok(serde_json::json!({
                    "value": [{
                        "@odata.type": "#microsoft.graph.group",
                        "id": NESTED_BACKUP_GROUP_ID,
                        "displayName": "Nested Backup Operators"
                    }],
                    "@odata.nextLink": page2
                })),
            );
            entra_fetch.set(
                page2.clone(),
                Ok(serde_json::json!({
                    "value": [{
                        "@odata.type": "#microsoft.graph.user",
                        "id": BACKUP_ADMIN,
                        "displayName": "Priya Backup Admin"
                    }]
                })),
            );
            let entra_fetch = Arc::new(entra_fetch);
            let entra_dir: Arc<dyn GroupDirectory> = Arc::new(RecordedEntraGroupDirectory::new(
                &workspace,
                TENANT,
                entra_fetch.clone(),
            ));

            let summary = run_via_route(
                &state,
                settings.clone(),
                Some(Extension(entra_dir)),
                &operator,
                compliant_with_backup_group(),
            )
            .await;
            assert!(summary.complete());
            assert_eq!(entra_fetch.requests(), [page1, page2]);

            let seen = view(&state, &settings, &operator).await;
            let test = test_result(&seen, BACKUP_VAULT_RBAC_CONTROLS.id);
            assert_eq!(test["result"], "passed");
            assert_eq!(test["coverage"], "complete");
            assert_eq!(test["coverageReasons"], serde_json::json!([]));

            let (replayed, receipt) = export_and_replay(
                &state,
                &workspace,
                &operator,
                test["checkId"].as_str().unwrap(),
            )
            .await;
            assert_eq!(replayed.outcome, Outcome::Passed);
            assert!(receipt.contains("approved-backup-admins-summary"));
            assert!(receipt.to_ascii_lowercase().contains("group member"));
        }

        // (b) Entra connected: unapproved member inside backup group fails and replays as Failed.
        {
            let workspace = access::random_token().unwrap();
            let operator = session(&pool, &workspace, "priya", Role::Operator).await;
            seed_approved_backup_admin(&pool, &workspace).await;
            let settings = settings_for(&workspace);

            let mut entra_fetch = RecordedEntraFetch::new();
            entra_fetch.set(
                entra_collect::members_url(BACKUP_GROUP_ID),
                Ok(serde_json::json!({
                    "value": [
                        {
                            "@odata.type": "#microsoft.graph.user",
                            "id": BACKUP_ADMIN,
                            "displayName": "Priya Backup Admin"
                        },
                        {
                            "@odata.type": "#microsoft.graph.user",
                            "id": UNAPPROVED_MEMBER,
                            "displayName": "Alex Unapproved"
                        }
                    ]
                })),
            );
            let entra_fetch = Arc::new(entra_fetch);
            let entra_dir: Arc<dyn GroupDirectory> = Arc::new(RecordedEntraGroupDirectory::new(
                &workspace,
                TENANT,
                entra_fetch.clone(),
            ));

            run_via_route(
                &state,
                settings.clone(),
                Some(Extension(entra_dir)),
                &operator,
                compliant_with_backup_group(),
            )
            .await;
            assert_eq!(entra_fetch.requests().len(), 1);

            let seen = view(&state, &settings, &operator).await;
            let test = test_result(&seen, BACKUP_VAULT_RBAC_CONTROLS.id);
            assert_eq!(test["result"], "failed");
            assert_eq!(test["coverage"], "complete");

            let (replayed, receipt) = export_and_replay(
                &state,
                &workspace,
                &operator,
                test["checkId"].as_str().unwrap(),
            )
            .await;
            assert_eq!(replayed.outcome, Outcome::Failed);
            assert!(receipt.contains(UNAPPROVED_MEMBER));
            assert!(receipt.contains(BACKUP_GROUP_ID));
        }
    }

    #[tokio::test]
    #[ignore = "requires OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL for disposable PostgreSQL"]
    async fn ian_445_backup_vault_group_is_insufficient_when_entra_is_missing_disconnected_foreign_or_unreadable()
     {
        let (pool, state) = setup().await;

        // (c) Without Microsoft Entra ID connected (entra_ext = None).
        {
            let workspace = access::random_token().unwrap();
            let operator = session(&pool, &workspace, "priya", Role::Operator).await;
            seed_approved_backup_admin(&pool, &workspace).await;
            let settings = settings_for(&workspace);

            run_via_route(
                &state,
                settings.clone(),
                None,
                &operator,
                compliant_with_backup_group(),
            )
            .await;

            let seen = view(&state, &settings, &operator).await;
            let test = test_result(&seen, BACKUP_VAULT_RBAC_CONTROLS.id);
            assert_eq!(test["result"], "insufficient_evidence");

            let (replayed, receipt) = export_and_replay(
                &state,
                &workspace,
                &operator,
                test["checkId"].as_str().unwrap(),
            )
            .await;
            assert_eq!(replayed.outcome, Outcome::InsufficientEvidence);
            let lower = receipt.to_ascii_lowercase();
            assert!(receipt.contains(BACKUP_GROUP_ID));
            assert!(lower.contains("microsoft entra id") && lower.contains("not connected"));
        }

        // (d) With Microsoft Entra ID disconnected on Connectors (disconnected_at IS NOT NULL).
        {
            let workspace = access::random_token().unwrap();
            let operator = session(&pool, &workspace, "priya", Role::Operator).await;
            seed_approved_backup_admin(&pool, &workspace).await;
            let settings = settings_for(&workspace);
            set_entra_connected(&pool, &workspace, false).await;

            let mut entra_fetch = RecordedEntraFetch::new();
            entra_fetch.set(
                entra_collect::members_url(BACKUP_GROUP_ID),
                Ok(serde_json::json!({
                    "value": [{
                        "@odata.type": "#microsoft.graph.user",
                        "id": BACKUP_ADMIN,
                        "displayName": "Priya Backup Admin"
                    }]
                })),
            );
            let entra_fetch = Arc::new(entra_fetch);
            let entra_dir: Arc<dyn GroupDirectory> = Arc::new(RecordedEntraGroupDirectory::new(
                &workspace,
                TENANT,
                entra_fetch.clone(),
            ));

            run_via_route(
                &state,
                settings.clone(),
                Some(Extension(entra_dir)),
                &operator,
                compliant_with_backup_group(),
            )
            .await;
            assert!(entra_fetch.requests().is_empty());

            let seen = view(&state, &settings, &operator).await;
            let test = test_result(&seen, BACKUP_VAULT_RBAC_CONTROLS.id);
            assert_eq!(test["result"], "insufficient_evidence");

            let (replayed, receipt) = export_and_replay(
                &state,
                &workspace,
                &operator,
                test["checkId"].as_str().unwrap(),
            )
            .await;
            assert_eq!(replayed.outcome, Outcome::InsufficientEvidence);
            let lower = receipt.to_ascii_lowercase();
            assert!(receipt.contains(BACKUP_GROUP_ID));
            assert!(lower.contains("microsoft entra id") && lower.contains("disconnected"));
        }

        // (e1) Cross-workspace isolation: Entra configured for another workspace makes 0 Graph calls.
        {
            let workspace = access::random_token().unwrap();
            let other_workspace = access::random_token().unwrap();
            let operator = session(&pool, &workspace, "priya", Role::Operator).await;
            seed_approved_backup_admin(&pool, &workspace).await;
            let settings = settings_for(&workspace);

            let mut entra_fetch = RecordedEntraFetch::new();
            entra_fetch.set(
                entra_collect::members_url(BACKUP_GROUP_ID),
                Ok(serde_json::json!({
                    "value": [{
                        "@odata.type": "#microsoft.graph.user",
                        "id": BACKUP_ADMIN,
                        "displayName": "Priya Backup Admin"
                    }]
                })),
            );
            let entra_fetch = Arc::new(entra_fetch);
            let entra_dir: Arc<dyn GroupDirectory> = Arc::new(RecordedEntraGroupDirectory::new(
                &other_workspace,
                TENANT,
                entra_fetch.clone(),
            ));

            run_via_route(
                &state,
                settings.clone(),
                Some(Extension(entra_dir)),
                &operator,
                compliant_with_backup_group(),
            )
            .await;
            assert!(entra_fetch.requests().is_empty());

            let seen = view(&state, &settings, &operator).await;
            let test = test_result(&seen, BACKUP_VAULT_RBAC_CONTROLS.id);
            assert_eq!(test["result"], "insufficient_evidence");

            let (replayed, _) = export_and_replay(
                &state,
                &workspace,
                &operator,
                test["checkId"].as_str().unwrap(),
            )
            .await;
            assert_eq!(replayed.outcome, Outcome::InsufficientEvidence);
        }

        // (e2) Different tenant: Entra configured for another tenant makes 0 Graph calls.
        {
            let workspace = access::random_token().unwrap();
            let operator = session(&pool, &workspace, "priya", Role::Operator).await;
            seed_approved_backup_admin(&pool, &workspace).await;
            let settings = settings_for(&workspace);

            let mut entra_fetch = RecordedEntraFetch::new();
            entra_fetch.set(
                entra_collect::members_url(BACKUP_GROUP_ID),
                Ok(serde_json::json!({
                    "value": [{
                        "@odata.type": "#microsoft.graph.user",
                        "id": BACKUP_ADMIN,
                        "displayName": "Priya Backup Admin"
                    }]
                })),
            );
            let entra_fetch = Arc::new(entra_fetch);
            let entra_dir: Arc<dyn GroupDirectory> = Arc::new(RecordedEntraGroupDirectory::new(
                &workspace,
                OTHER_TENANT,
                entra_fetch.clone(),
            ));

            run_via_route(
                &state,
                settings.clone(),
                Some(Extension(entra_dir)),
                &operator,
                compliant_with_backup_group(),
            )
            .await;
            assert!(entra_fetch.requests().is_empty());

            let seen = view(&state, &settings, &operator).await;
            let test = test_result(&seen, BACKUP_VAULT_RBAC_CONTROLS.id);
            assert_eq!(test["result"], "insufficient_evidence");

            let (replayed, receipt) = export_and_replay(
                &state,
                &workspace,
                &operator,
                test["checkId"].as_str().unwrap(),
            )
            .await;
            assert_eq!(replayed.outcome, Outcome::InsufficientEvidence);
            assert!(receipt.contains(BACKUP_GROUP_ID));
            assert!(receipt.to_ascii_lowercase().contains("different tenant"));
        }

        // (f) Entra connected, but group cannot be read: 403 missing GroupMember.ReadBasic.All
        // and 404 group not found.
        for (entra_error, expected_reason, must_contain) in [
            (
                EntraSourceError::Refused,
                "missing_permission",
                Some("GroupMember.ReadBasic.All"),
            ),
            (EntraSourceError::NotFound, "source_unavailable", None),
        ] {
            let workspace = access::random_token().unwrap();
            let operator = session(&pool, &workspace, "priya", Role::Operator).await;
            seed_approved_backup_admin(&pool, &workspace).await;
            let settings = settings_for(&workspace);

            let mut entra_fetch = RecordedEntraFetch::new();
            entra_fetch.set(
                entra_collect::members_url(BACKUP_GROUP_ID),
                Err(entra_error),
            );
            let entra_fetch = Arc::new(entra_fetch);
            let entra_dir: Arc<dyn GroupDirectory> = Arc::new(RecordedEntraGroupDirectory::new(
                &workspace,
                TENANT,
                entra_fetch.clone(),
            ));

            run_via_route(
                &state,
                settings.clone(),
                Some(Extension(entra_dir)),
                &operator,
                compliant_with_backup_group(),
            )
            .await;
            assert_eq!(entra_fetch.requests().len(), 1);

            let seen = view(&state, &settings, &operator).await;
            let test = test_result(&seen, BACKUP_VAULT_RBAC_CONTROLS.id);
            assert_eq!(test["result"], "insufficient_evidence");
            assert_eq!(test["coverage"], "unknown");
            assert_eq!(
                test["coverageReasons"],
                serde_json::json!([expected_reason])
            );

            let (replayed, receipt) = export_and_replay(
                &state,
                &workspace,
                &operator,
                test["checkId"].as_str().unwrap(),
            )
            .await;
            assert_eq!(replayed.outcome, Outcome::InsufficientEvidence);
            assert!(receipt.contains(BACKUP_GROUP_ID));
            if let Some(needle) = must_contain {
                assert!(receipt.contains(needle), "receipt must name {needle}");
            }
        }
    }

    #[tokio::test]
    #[ignore = "requires OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL for disposable PostgreSQL"]
    async fn ian_219_rbac_no_guest_owners_subscope_guest_fails_and_replays_with_scope() {
        let (pool, state) = setup().await;
        let workspace = access::random_token().unwrap();
        let operator = session(&pool, &workspace, "priya", Role::Operator).await;
        let settings = settings_for(&workspace);

        let sub_scope = format!("/subscriptions/{SUBSCRIPTION}");
        let rg_scope = format!("/subscriptions/{SUBSCRIPTION}/resourceGroups/northwind-app");
        let res_scope = format!(
            "/subscriptions/{SUBSCRIPTION}/resourceGroups/northwind-app/providers/Microsoft.Storage/storageAccounts/nwappstorage"
        );
        let unfiltered_url = format!(
            "{RESOURCE_MANAGER}/subscriptions/{SUBSCRIPTION}/providers/Microsoft.Authorization/roleAssignments?api-version={}",
            collect::PERMISSIONS_API
        );

        let mut recorded = compliant();
        recorded.set(
            unfiltered_url,
            Ok(serde_json::json!({
                "value": [
                    {
                        "id": format!("{sub_scope}/providers/Microsoft.Authorization/roleAssignments/owner-1"),
                        "name": "owner-1",
                        "properties": {
                            "principalId": OWNER_USER,
                            "principalType": "User",
                            "roleDefinitionId": format!("/subscriptions/{SUBSCRIPTION}/providers/Microsoft.Authorization/roleDefinitions/{OWNER_ROLE_GUID}"),
                            "scope": sub_scope
                        }
                    },
                    {
                        "id": format!("{rg_scope}/providers/Microsoft.Authorization/roleAssignments/rg-guest-owner"),
                        "name": "rg-guest-owner",
                        "properties": {
                            "principalId": UNAPPROVED_MEMBER,
                            "principalType": "User",
                            "roleDefinitionId": format!("/providers/Microsoft.Authorization/roleDefinitions/{OWNER_ROLE_GUID}"),
                            "scope": rg_scope
                        }
                    },
                    {
                        "id": format!("{res_scope}/providers/Microsoft.Authorization/roleAssignments/res-guest-owner"),
                        "name": "res-guest-owner",
                        "properties": {
                            "principalId": UNAPPROVED_MEMBER,
                            "principalType": "User",
                            "roleDefinitionId": format!("{rg_scope}/providers/Microsoft.Authorization/roleDefinitions/{OWNER_ROLE_GUID}"),
                            "scope": res_scope
                        }
                    }
                ]
            })),
        );
        recorded.set_graph_user(
            collect::graph_user_url(UNAPPROVED_MEMBER),
            Ok(serde_json::json!({
                "id": UNAPPROVED_MEMBER,
                "userPrincipalName": "guest_owner#EXT#@partner.onmicrosoft.com",
                "userType": "Guest",
                "accountEnabled": true
            })),
        );

        run_via_route(&state, settings.clone(), None, &operator, recorded).await;
        let seen = view(&state, &settings, &operator).await;

        let guest = test_result(&seen, RBAC_NO_GUEST_OWNERS.id);
        assert_eq!(guest["result"], "failed");
        assert_eq!(guest["coverage"], "complete");
        let (replayed, receipt) = export_and_replay(
            &state,
            &workspace,
            &operator,
            guest["checkId"].as_str().unwrap(),
        )
        .await;
        assert_eq!(replayed.outcome, Outcome::Failed);
        assert!(
            receipt.contains(&rg_scope),
            "receipt must include resource group scope: {rg_scope}"
        );
        assert!(
            receipt.contains(&res_scope),
            "receipt must include single resource scope: {res_scope}"
        );

        // `azure-rbac-owner-count-max` keeps `$filter=atScope()` and remains passed.
        let count = test_result(&seen, RBAC_OWNER_COUNT_MAX.id);
        assert_eq!(count["result"], "passed");
        assert_eq!(count["coverage"], "complete");
    }

    #[tokio::test]
    #[ignore = "requires OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL for disposable PostgreSQL"]
    async fn azure_workspace_e8_settings_in_postgres_isolate_workspaces_and_keep_offline_replay_stable()
     {
        use open_compliance_connectors::test_settings::{self, Change, Value as SettingValue};

        use crate::azure::rules::essential_eight::{
            BACKUP_REQUIRED_REDUNDANCY, BACKUP_SOFT_DELETE_MIN_DAYS,
            BACKUP_VAULT_SECURITY_AND_RESILIENCE,
        };

        let (pool, state) = setup().await;
        let ws_a = access::random_token().unwrap();
        let ws_b = access::random_token().unwrap();
        let op_a = session(&pool, &ws_a, "priya", Role::Operator).await;
        let op_b = session(&pool, &ws_b, "sam", Role::Operator).await;
        let settings_a = settings_for(&ws_a);
        let settings_b = settings_for(&ws_b);

        // Configure workspace A for azure-backup-vault-security-and-resilience; leave workspace B unset.
        let mut tx = pool.begin().await.unwrap();
        test_settings::change(
            &mut tx,
            &ws_a,
            BACKUP_VAULT_SECURITY_AND_RESILIENCE.id,
            &BACKUP_SOFT_DELETE_MIN_DAYS,
            Change::Operator {
                value: SettingValue::Days { days: 14 },
            },
            "priya",
        )
        .await
        .unwrap()
        .unwrap();
        test_settings::change(
            &mut tx,
            &ws_a,
            BACKUP_VAULT_SECURITY_AND_RESILIENCE.id,
            &BACKUP_REQUIRED_REDUNDANCY,
            Change::Operator {
                value: SettingValue::Names {
                    names: vec!["GeoRedundant".to_owned()],
                },
            },
            "priya",
        )
        .await
        .unwrap()
        .unwrap();
        tx.commit().await.unwrap();

        run_via_route(&state, settings_a.clone(), None, &op_a, compliant()).await;
        run_via_route(&state, settings_b.clone(), None, &op_b, compliant()).await;

        let seen_a = view(&state, &settings_a, &op_a).await;
        let seen_b = view(&state, &settings_b, &op_b).await;

        let resilience_a = test_result(&seen_a, BACKUP_VAULT_SECURITY_AND_RESILIENCE.id);
        let resilience_b = test_result(&seen_b, BACKUP_VAULT_SECURITY_AND_RESILIENCE.id);
        assert_eq!(resilience_a["result"], "passed");
        assert_eq!(resilience_b["result"], "insufficient_evidence");

        // Workspace B's receipt names the unset parameters and Settings page.
        let (replayed_b, raw_b) = export_and_replay(
            &state,
            &ws_b,
            &op_b,
            resilience_b["checkId"].as_str().unwrap(),
        )
        .await;
        assert_eq!(replayed_b.outcome, Outcome::InsufficientEvidence);
        let lower_b = raw_b.to_ascii_lowercase();
        assert!(
            lower_b.contains("backup_soft_delete_min_days")
                && lower_b.contains("backup_required_redundancy")
                && lower_b.contains("settings"),
            "unset Azure E8 receipt must name unset parameters and Settings page"
        );

        // Export workspace A's check bytes & digest BEFORE mutating Postgres settings.
        let check_a = resilience_a["checkId"].as_str().unwrap().to_owned();
        let payload: crate::checks::export::ExportRequest =
            serde_json::from_value(serde_json::json!({ "workspaceId": ws_a })).unwrap();
        let exported = serving(
            &state.access,
            Method::POST,
            "/checks/{id}/connector-record",
            crate::connector_record::export(
                State(state.clone()),
                axum::extract::Path(check_a.clone()),
                op_a.clone(),
                Ok(Json(payload)),
            ),
        )
        .await
        .map_err(|err| err.status())
        .unwrap();
        assert_eq!(exported.status(), StatusCode::OK);
        let digest_a = exported.headers()["x-content-sha256"]
            .to_str()
            .unwrap()
            .to_owned();
        let bytes_a = axum::body::to_bytes(exported.into_body(), usize::MAX)
            .await
            .unwrap();

        // Tighten workspace A's soft delete minimum to 180 days AFTER the run (which would fail
        // the 14-day vault on a new run) and prove offline replay of the earlier bundle still passes.
        let mut tx = pool.begin().await.unwrap();
        test_settings::change(
            &mut tx,
            &ws_a,
            BACKUP_VAULT_SECURITY_AND_RESILIENCE.id,
            &BACKUP_SOFT_DELETE_MIN_DAYS,
            Change::Operator {
                value: SettingValue::Days { days: 180 },
            },
            "priya",
        )
        .await
        .unwrap()
        .unwrap();
        tx.commit().await.unwrap();

        let replayed_a = portable::verify_judged(
            &bytes_a[..],
            &digest_a,
            crate::test_catalog::replayable_rules(),
            &crate::test_catalog::replay_judges(),
        )
        .unwrap();
        assert_eq!(replayed_a.check_id, check_a);
        assert_eq!(replayed_a.outcome, Outcome::Passed);
    }

    #[tokio::test]
    #[ignore = "requires OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL for disposable PostgreSQL"]
    async fn verify_connection_names_the_identity_it_used_for_cli_and_app_credentials() {
        use std::{
            os::unix::fs::PermissionsExt,
            sync::atomic::{AtomicUsize, Ordering},
        };

        use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (pool, state) = setup().await;
        let workspace = access::random_token().unwrap();
        let operator = session(&pool, &workspace, "priya", Role::Operator).await;

        let graph_hits = Arc::new(AtomicUsize::new(0));
        let hits = Arc::clone(&graph_hits);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let origin = format!("http://{addr}");
        let server = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let hits = Arc::clone(&hits);
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = stream.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let path = req
                        .lines()
                        .next()
                        .and_then(|line| line.split_whitespace().nth(1))
                        .unwrap_or("/");
                    let body = if path.starts_with("/subscriptions/")
                        && !path.contains("permissions")
                    {
                        serde_json::json!({
                            "subscriptionId": SUBSCRIPTION,
                            "displayName": "Northwind Production",
                            "tenantId": TENANT,
                            "state": "Enabled"
                        })
                    } else if path.contains("/oauth2/v2.0/token") {
                        let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"RS256","typ":"JWT"}"#);
                        let payload = URL_SAFE_NO_PAD.encode(
                            serde_json::to_vec(&serde_json::json!({
                                "appid": "4c8e2f17-9a3b-4d61-8e05-b7f2a1c9d340",
                                "oid": "99999999-9999-4999-8999-999999999999"
                            }))
                            .unwrap(),
                        );
                        serde_json::json!({ "access_token": format!("{header}.{payload}.sig") })
                    } else if path.starts_with("/users") {
                        hits.fetch_add(1, Ordering::SeqCst);
                        serde_json::json!({ "value": [] })
                    } else {
                        serde_json::json!({ "value": [{ "actions": ["*/read"], "notActions": [] }] })
                    };
                    let body_str = body.to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body_str}",
                        body_str.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                });
            }
        });

        let dir = tempfile::tempdir().unwrap();
        let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"RS256","typ":"JWT"}"#);
        let cli_payload = URL_SAFE_NO_PAD.encode(
            serde_json::to_vec(&serde_json::json!({
                "upn": "cli-operator@northwind.example",
                "oid": "88888888-8888-4888-8888-888888888888"
            }))
            .unwrap(),
        );
        let cli_jwt = format!("{header}.{cli_payload}.clisig");
        let fake_cli = dir.path().join("az");
        std::fs::write(
            &fake_cli,
            format!("#!/bin/sh\nprintf '{{\"accessToken\":\"{cli_jwt}\"}}'\n"),
        )
        .unwrap();
        std::fs::set_permissions(&fake_cli, std::fs::Permissions::from_mode(0o700)).unwrap();

        let cli_settings = Arc::new(Config {
            workspace: workspace.clone(),
            tenant_id: TENANT.into(),
            subscriptions: vec![SUBSCRIPTION.into()],
            credentials: Credentials::AzureCli,
            parameters: parameters(),
        });
        let cli_resp = auth::scope_azure_cli(
            fake_cli.to_string_lossy().into_owned(),
            serving(
                &state.access,
                Method::POST,
                "/connectors/azure/verify",
                verify_with_arm_origin(&state, Some(Extension(cli_settings)), &operator, &origin),
            ),
        )
        .await
        .unwrap()
        .0;
        let cli_json = serde_json::to_value(&cli_resp).unwrap();
        assert_eq!(cli_json["credential"], "accepted");
        assert_eq!(cli_json["credentialSource"], "azure_cli");
        assert_eq!(cli_json["identity"], "cli-operator@northwind.example");
        assert!(!cli_json.to_string().contains(&cli_jwt));

        let secret_file = dir.path().join("client-secret");
        std::fs::write(&secret_file, "fixture-azure-secret").unwrap();
        let app_client_id = "4c8e2f17-9a3b-4d61-8e05-b7f2a1c9d340";
        let secret_settings = Arc::new(Config {
            workspace: workspace.clone(),
            tenant_id: TENANT.into(),
            subscriptions: vec![SUBSCRIPTION.into()],
            credentials: Credentials::ClientSecret {
                client_id: app_client_id.into(),
                file: secret_file,
            },
            parameters: parameters(),
        });
        let secret_resp = auth::scope_token_endpoint(
            format!("{origin}/oauth2/v2.0/token"),
            serving(
                &state.access,
                Method::POST,
                "/connectors/azure/verify",
                verify_with_arm_origin(
                    &state,
                    Some(Extension(secret_settings)),
                    &operator,
                    &origin,
                ),
            ),
        )
        .await
        .unwrap()
        .0;
        let secret_json = serde_json::to_value(&secret_resp).unwrap();
        assert_eq!(secret_json["credential"], "accepted");
        assert_eq!(secret_json["credentialSource"], "client_secret");
        assert_eq!(secret_json["identity"], app_client_id);

        // When the CLI credential fails, no identity is reported.
        let bad_cli = dir.path().join("az-refused");
        std::fs::write(&bad_cli, "#!/bin/sh\nexit 1\n").unwrap();
        std::fs::set_permissions(&bad_cli, std::fs::Permissions::from_mode(0o700)).unwrap();
        let refused_settings = Arc::new(Config {
            workspace,
            tenant_id: TENANT.into(),
            subscriptions: vec![SUBSCRIPTION.into()],
            credentials: Credentials::AzureCli,
            parameters: parameters(),
        });
        let refused_resp = auth::scope_azure_cli(
            bad_cli.to_string_lossy().into_owned(),
            serving(
                &state.access,
                Method::POST,
                "/connectors/azure/verify",
                verify_with_arm_origin(
                    &state,
                    Some(Extension(refused_settings)),
                    &operator,
                    &origin,
                ),
            ),
        )
        .await
        .unwrap()
        .0;
        let refused_json = serde_json::to_value(&refused_resp).unwrap();
        assert_eq!(refused_json["credential"], "refused");
        assert!(refused_json.get("identity").is_none());
        assert_eq!(graph_hits.load(Ordering::SeqCst), 2);

        server.abort();
    }
}
