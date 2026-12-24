//! Unit tests for Azure ARM and Microsoft Graph error classification, ISM constants, operator
//! parameter normalization, checked arithmetic, all 11 Essential Eight Azure tests, the 6 critical
//! IAN-219 Azure rules, and Entra ID group resolution for backup vault RBAC (IAN-445).

use std::{collections::HashMap, sync::Mutex};

use chrono::{DateTime, Duration, TimeZone, Utc};
use reqwest::StatusCode;
use serde_json::{Value, json};

use crate::connector_contract::{
    CheckResult, CoverageReason, CoverageState, Outcome, RuleIdentity,
};

use super::{
    Config, Parameters,
    auth::{AuthError, classify_token_error},
    collect, collect_immutability,
    routes::{action_matches, missing_permissions},
    rules::{self, EssentialEightSettings, critical},
    source::{Fetch, RESOURCE_MANAGER, SourceError, classify},
};

const SUBSCRIPTION: &str = "6f1c2a4e-8b1d-4c39-9a57-0d2e4b6c8a11";
const TENANT: &str = "2b7e9c41-5d3a-4f68-b0c2-71a9e8d4f356";
const ADMIN_PRINCIPAL: &str = "11111111-2222-3333-4444-555555555555";
const UNAPPROVED_PRINCIPAL: &str = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";

const VM_PUBLIC_ID: &str = "/subscriptions/6f1c2a4e-8b1d-4c39-9a57-0d2e4b6c8a11/resourceGroups/nw-rg/providers/Microsoft.Compute/virtualMachines/nw-web-01";
const VM_INTERNAL_ID: &str = "/subscriptions/6f1c2a4e-8b1d-4c39-9a57-0d2e4b6c8a11/resourceGroups/nw-rg/providers/Microsoft.Compute/virtualMachines/nw-app-01";
const NIC_PUBLIC_ID: &str = "/subscriptions/6f1c2a4e-8b1d-4c39-9a57-0d2e4b6c8a11/resourceGroups/nw-rg/providers/Microsoft.Network/networkInterfaces/nw-web-nic";
const NIC_INTERNAL_ID: &str = "/subscriptions/6f1c2a4e-8b1d-4c39-9a57-0d2e4b6c8a11/resourceGroups/nw-rg/providers/Microsoft.Network/networkInterfaces/nw-app-nic";
const PIP_ID: &str = "/subscriptions/6f1c2a4e-8b1d-4c39-9a57-0d2e4b6c8a11/resourceGroups/nw-rg/providers/Microsoft.Network/publicIPAddresses/nw-web-pip";
const RSV_ID: &str = "/subscriptions/6f1c2a4e-8b1d-4c39-9a57-0d2e4b6c8a11/resourceGroups/nw-bkp/providers/Microsoft.RecoveryServices/vaults/nw-rsv";
const DPV_ID: &str = "/subscriptions/6f1c2a4e-8b1d-4c39-9a57-0d2e4b6c8a11/resourceGroups/nw-bkp/providers/Microsoft.DataProtection/backupVaults/nw-dpv";
const DCR_ID: &str = "/subscriptions/6f1c2a4e-8b1d-4c39-9a57-0d2e4b6c8a11/resourceGroups/nw-ops/providers/Microsoft.Insights/dataCollectionRules/nw-e8-dcr";
const WEBAPP_ID: &str = "/subscriptions/6f1c2a4e-8b1d-4c39-9a57-0d2e4b6c8a11/resourceGroups/nw-web/providers/Microsoft.Web/sites/nw-portal";
const AKS_ID: &str = "/subscriptions/6f1c2a4e-8b1d-4c39-9a57-0d2e4b6c8a11/resourceGroups/nw-aks/providers/Microsoft.ContainerService/managedClusters/nw-aks";
const LAW_ID: &str = "/subscriptions/6f1c2a4e-8b1d-4c39-9a57-0d2e4b6c8a11/resourceGroups/nw-ops/providers/Microsoft.OperationalInsights/workspaces/nw-logs";

fn fixed_now() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 12, 6, 12, 0, 0).unwrap()
}

struct MockFetch {
    gets: HashMap<String, Result<Value, SourceError>>,
    graph_gets: HashMap<String, Result<Value, SourceError>>,
    resource_graph: HashMap<String, Result<Value, SourceError>>,
    graph_bodies: Mutex<Vec<Value>>,
    requested_urls: Mutex<Vec<String>>,
}

impl MockFetch {
    fn new() -> Self {
        Self {
            gets: HashMap::new(),
            graph_gets: HashMap::new(),
            resource_graph: HashMap::new(),
            graph_bodies: Mutex::new(Vec::new()),
            requested_urls: Mutex::new(Vec::new()),
        }
    }

    fn set(&mut self, url: String, response: Result<Value, SourceError>) {
        self.gets.insert(url, response);
    }

    fn list(&mut self, path: &str, api: &str, items: Value) {
        self.set(provider_url(path, api), Ok(json!({ "value": items })));
    }

    fn fail(&mut self, path: &str, api: &str, error: SourceError) {
        self.set(provider_url(path, api), Err(error));
    }

    fn set_graph(&mut self, query_needle: &str, response: Result<Value, SourceError>) {
        self.resource_graph
            .insert(query_needle.to_owned(), response);
    }

    fn set_graph_get(&mut self, url: String, response: Result<Value, SourceError>) {
        self.graph_gets.insert(url, response);
    }

    fn set_graph_user(&mut self, principal_id: &str, response: Result<Value, SourceError>) {
        let normalized = principal_id.trim().to_ascii_lowercase();
        self.set_graph_get(collect::graph_user_url(&normalized), response);
    }
}

impl Fetch for MockFetch {
    async fn get(&self, url: String) -> Result<Value, SourceError> {
        self.requested_urls
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(url.clone());
        self.gets
            .get(&url)
            .cloned()
            .unwrap_or(Err(SourceError::NotFound))
    }

    async fn post_resource_graph(&self, body: Value) -> Result<Value, SourceError> {
        self.graph_bodies
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(body.clone());
        let query = body["query"].as_str().unwrap_or_default();
        let skip = body["options"]["$skipToken"].as_str().unwrap_or_default();
        if !skip.is_empty()
            && let Some(response) = self.resource_graph.get(skip)
        {
            return response.clone();
        }
        for (needle, response) in &self.resource_graph {
            if query.contains(needle) {
                return response.clone();
            }
        }
        Ok(json!({ "data": [] }))
    }

    async fn get_graph(&self, url: String) -> Result<Value, SourceError> {
        self.graph_gets
            .get(&url)
            .cloned()
            .unwrap_or(Err(SourceError::NotFound))
    }
}

fn provider_url(path: &str, api: &str) -> String {
    format!("{RESOURCE_MANAGER}/subscriptions/{SUBSCRIPTION}/providers/{path}?api-version={api}")
}

fn sub_url() -> String {
    format!(
        "{RESOURCE_MANAGER}/subscriptions/{SUBSCRIPTION}?api-version={}",
        collect::SUBSCRIPTIONS_API
    )
}

fn configured_params() -> EssentialEightSettings {
    EssentialEightSettings::defaults()
        .with_approved_backup_admins(&[ADMIN_PRINCIPAL])
        .with_machine_config_packages(&["e8-app-control", "e8-windows-hardening"])
        .with_backup_min_retention_days(30)
        .with_backup_max_age_hours("24")
        .with_backup_restore_test_interval_days(30)
        .with_backup_job_history_days(30)
        .with_backup_required_redundancy(&["GeoRedundant"])
        .with_backup_soft_delete_min_days(14)
        .with_require_backup_mua(false)
}

fn compliant_mock(now: DateTime<Utc>) -> MockFetch {
    let mut mock = MockFetch::new();
    let recent = (now - Duration::hours(2)).to_rfc3339();
    mock.set(
        sub_url(),
        Ok(json!({
            "subscriptionId": SUBSCRIPTION,
            "displayName": "Northwind Production",
            "tenantId": TENANT,
            "state": "Enabled"
        })),
    );
    // Original 7 listings (kept minimal so snapshot completes cleanly)
    mock.list(
        "Microsoft.Security/pricings",
        collect::PRICINGS_API,
        json!([
            { "name": "VirtualMachines", "properties": { "pricingTier": "Standard", "subPlan": "P2" } },
            { "name": "Containers", "properties": { "pricingTier": "Standard" } },
            { "name": "CloudPosture", "properties": { "pricingTier": "Standard" } }
        ]),
    );
    mock.list(
        "Microsoft.Security/securityContacts",
        collect::SECURITY_CONTACTS_API,
        json!([]),
    );
    mock.list(
        "Microsoft.Storage/storageAccounts",
        collect::STORAGE_API,
        json!([]),
    );
    mock.list(
        "Microsoft.Network/networkSecurityGroups",
        collect::NETWORK_API,
        json!([]),
    );
    mock.list("Microsoft.Sql/servers", collect::SQL_API, json!([]));
    mock.list(
        "Microsoft.KeyVault/vaults",
        collect::KEY_VAULT_API,
        json!([]),
    );
    mock.list(
        "Microsoft.Insights/diagnosticSettings",
        collect::DIAGNOSTIC_SETTINGS_API,
        json!([]),
    );

    // Essential Eight listings
    mock.list(
        "Microsoft.Security/assessments",
        collect::ASSESSMENTS_API,
        json!([
            {
                "name": "va-vm",
                "properties": {
                    "displayName": "Machines should have a vulnerability assessment solution",
                    "status": { "code": "Healthy" }
                }
            },
            {
                "name": "eol-aks",
                "properties": {
                    "displayName": "Kubernetes clusters should run a supported version",
                    "status": { "code": "Healthy" }
                }
            }
        ]),
    );
    mock.list(
        "Microsoft.Security/subAssessments",
        collect::SUB_ASSESSMENTS_API,
        json!([
            {
                "id": format!("{VM_PUBLIC_ID}/providers/Microsoft.Security/assessments/va/subAssessments/cve-1"),
                "name": "cve-1",
                "properties": {
                    "status": { "code": "Unhealthy", "severity": "Critical" },
                    "timeGenerated": recent,
                    "resourceDetails": { "id": VM_PUBLIC_ID },
                    "additionalData": {
                        "assessedResourceType": "ServerVulnerability",
                        "cve": [{ "title": "CVE-2026-0001" }],
                        "patchable": true,
                        "publishedTime": recent
                    }
                }
            }
        ]),
    );
    mock.set_graph(
        "softwarepatches",
        Ok(json!({
            "data": [{
                "id": format!("{VM_PUBLIC_ID}/patchAssessmentResults/latest/softwarePatches/kb1"),
                "type": "microsoft.compute/virtualmachines/patchassessmentresults/softwarepatches",
                "properties": {
                    "classifications": ["Security"],
                    "publishedDateTime": recent,
                    "patchName": "Security Update"
                }
            }]
        })),
    );
    mock.set_graph(
        "patchassessmentresults'",
        Ok(json!({
            "data": [
                {
                    "id": format!("{VM_PUBLIC_ID}/patchAssessmentResults/latest"),
                    "type": "microsoft.compute/virtualmachines/patchassessmentresults",
                    "properties": { "lastModifiedDateTime": recent }
                },
                {
                    "id": format!("{VM_INTERNAL_ID}/patchAssessmentResults/latest"),
                    "type": "microsoft.compute/virtualmachines/patchassessmentresults",
                    "properties": { "lastModifiedDateTime": recent }
                }
            ]
        })),
    );
    mock.list(
        "Microsoft.Compute/virtualMachines",
        collect::COMPUTE_API,
        json!([
            {
                "id": VM_PUBLIC_ID,
                "name": "nw-web-01",
                "properties": {
                    "storageProfile": {
                        "osDisk": { "osType": "Windows" },
                        "imageReference": { "publisher": "MicrosoftWindowsServer", "offer": "WindowsServer", "sku": "2025-datacenter" }
                    },
                    "networkProfile": { "networkInterfaces": [{ "id": NIC_PUBLIC_ID }] }
                }
            },
            {
                "id": VM_INTERNAL_ID,
                "name": "nw-app-01",
                "properties": {
                    "storageProfile": {
                        "osDisk": { "osType": "Windows" },
                        "imageReference": { "publisher": "MicrosoftWindowsServer", "offer": "WindowsServer", "sku": "2022-datacenter" }
                    },
                    "networkProfile": { "networkInterfaces": [{ "id": NIC_INTERNAL_ID }] }
                }
            }
        ]),
    );
    mock.set(
        format!(
            "{RESOURCE_MANAGER}{VM_PUBLIC_ID}/instanceView?api-version={}",
            collect::COMPUTE_API
        ),
        Ok(json!({
            "osName": "Windows Server 2025 Datacenter",
            "osVersion": "10.0.26100",
            "statuses": [{ "code": "PowerState/running" }]
        })),
    );
    mock.set(
        format!(
            "{RESOURCE_MANAGER}{VM_INTERNAL_ID}/instanceView?api-version={}",
            collect::COMPUTE_API
        ),
        Ok(json!({
            "osName": "Windows Server 2022 Datacenter",
            "osVersion": "10.0.20348",
            "statuses": [{ "code": "PowerState/running" }]
        })),
    );
    mock.list(
        "Microsoft.Network/networkInterfaces",
        collect::NETWORK_API,
        json!([
            {
                "id": NIC_PUBLIC_ID,
                "name": "nw-web-nic",
                "properties": {
                    "virtualMachine": { "id": VM_PUBLIC_ID },
                    "ipConfigurations": [{ "properties": { "publicIPAddress": { "id": PIP_ID } } }]
                }
            },
            {
                "id": NIC_INTERNAL_ID,
                "name": "nw-app-nic",
                "properties": {
                    "virtualMachine": { "id": VM_INTERNAL_ID },
                    "ipConfigurations": [{ "properties": {} }]
                }
            }
        ]),
    );
    mock.list(
        "Microsoft.Network/publicIPAddresses",
        collect::NETWORK_API,
        json!([
            {
                "id": PIP_ID,
                "name": "nw-web-pip",
                "properties": { "ipAddress": "203.0.113.5", "ipConfiguration": { "id": format!("{NIC_PUBLIC_ID}/ipConfigurations/ipconfig1") } }
            }
        ]),
    );
    mock.list(
        "Microsoft.Network/loadBalancers",
        collect::NETWORK_API,
        json!([]),
    );
    mock.list(
        "Microsoft.Network/applicationGateways",
        collect::NETWORK_API,
        json!([]),
    );
    mock.list(
        "Microsoft.GuestConfiguration/guestConfigurationAssignments",
        collect::GUEST_CONFIG_API,
        json!([
            {
                "id": format!("{VM_PUBLIC_ID}/providers/Microsoft.GuestConfiguration/guestConfigurationAssignments/e8-app-control"),
                "name": "e8-app-control",
                "properties": {
                    "targetResourceId": VM_PUBLIC_ID,
                    "complianceStatus": "Compliant",
                    "guestConfiguration": { "name": "e8-app-control", "assignmentType": "ApplyAndMonitor" }
                }
            },
            {
                "id": format!("{VM_PUBLIC_ID}/providers/Microsoft.GuestConfiguration/guestConfigurationAssignments/e8-windows-hardening"),
                "name": "e8-windows-hardening",
                "properties": {
                    "targetResourceId": VM_PUBLIC_ID,
                    "complianceStatus": "Compliant",
                    "guestConfiguration": { "name": "e8-windows-hardening", "assignmentType": "ApplyAndMonitor" }
                }
            },
            {
                "id": format!("{VM_INTERNAL_ID}/providers/Microsoft.GuestConfiguration/guestConfigurationAssignments/e8-app-control"),
                "name": "e8-app-control",
                "properties": {
                    "targetResourceId": VM_INTERNAL_ID,
                    "complianceStatus": "Compliant",
                    "guestConfiguration": { "name": "e8-app-control", "assignmentType": "ApplyAndMonitor" }
                }
            },
            {
                "id": format!("{VM_INTERNAL_ID}/providers/Microsoft.GuestConfiguration/guestConfigurationAssignments/e8-windows-hardening"),
                "name": "e8-windows-hardening",
                "properties": {
                    "targetResourceId": VM_INTERNAL_ID,
                    "complianceStatus": "Compliant",
                    "guestConfiguration": { "name": "e8-windows-hardening", "assignmentType": "ApplyAndMonitor" }
                }
            }
        ]),
    );
    mock.list(
        "Microsoft.Insights/dataCollectionRules",
        collect::MONITOR_DCR_API,
        json!([
            {
                "id": DCR_ID,
                "name": "nw-e8-dcr",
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
                        "logAnalytics": [{ "name": "central-law", "workspaceResourceId": LAW_ID }]
                    },
                    "dataFlows": [
                        {
                            "streams": ["Microsoft-Event"],
                            "destinations": ["central-law"]
                        },
                        {
                            "streams": ["Custom-PowerShellTranscripts_CL"],
                            "destinations": ["central-law"]
                        }
                    ]
                }
            }
        ]),
    );
    for vm_id in [VM_PUBLIC_ID, VM_INTERNAL_ID] {
        mock.set(
            format!(
                "{RESOURCE_MANAGER}{vm_id}/providers/Microsoft.Insights/dataCollectionRuleAssociations?api-version={}",
                collect::MONITOR_DCR_API
            ),
            Ok(json!({ "value": [{ "name": "e8-assoc", "properties": { "dataCollectionRuleId": DCR_ID } }] })),
        );
    }

    // Recovery Services & Data Protection vaults
    mock.list(
        "Microsoft.RecoveryServices/vaults",
        collect::RECOVERY_SERVICES_API,
        json!([
            {
                "id": RSV_ID,
                "name": "nw-rsv",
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
                        },
                        "multiUserAuthorization": "Enabled"
                    }
                }
            }
        ]),
    );
    mock.list(
        "Microsoft.DataProtection/backupVaults",
        collect::DATA_PROTECTION_API,
        json!([
            {
                "id": DPV_ID,
                "name": "nw-dpv",
                "properties": {
                    "storageSettings": [{ "type": "GeoRedundant", "datastoreType": "VaultStore" }],
                    "featureSettings": { "crossRegionRestoreSettings": { "state": "Enabled" } },
                    "securitySettings": {
                        "immutabilitySettings": { "state": "Locked" },
                        "softDeleteSettings": {
                            "state": "AlwaysOn",
                            "retentionDurationInDays": 14
                        }
                    }
                }
            }
        ]),
    );
    mock.list(
        "Microsoft.Authorization/roleDefinitions",
        collect::PERMISSIONS_API,
        json!([
            {
                "id": format!("/subscriptions/{SUBSCRIPTION}/providers/Microsoft.Authorization/roleDefinitions/8e3af657-a8ff-443c-a75c-2fe8c4bcb635"),
                "name": "8e3af657-a8ff-443c-a75c-2fe8c4bcb635",
                "properties": {
                    "roleName": "Owner",
                    "type": "BuiltInRole"
                }
            }
        ]),
    );
    let default_sub_role_assignments = json!({
        "value": [
            {
                "id": format!("/subscriptions/{SUBSCRIPTION}/providers/Microsoft.Authorization/roleAssignments/sub-owner-1"),
                "name": "sub-owner-1",
                "properties": {
                    "principalId": ADMIN_PRINCIPAL,
                    "principalType": "User",
                    "roleDefinitionId": format!("/subscriptions/{SUBSCRIPTION}/providers/Microsoft.Authorization/roleDefinitions/8e3af657-a8ff-443c-a75c-2fe8c4bcb635"),
                    "scope": format!("/subscriptions/{SUBSCRIPTION}"),
                    "createdOn": recent
                }
            }
        ]
    });
    mock.set(
        collect::subscription_role_assignments_url(SUBSCRIPTION),
        Ok(default_sub_role_assignments.clone()),
    );
    mock.set(
        collect::subscription_all_role_assignments_url(SUBSCRIPTION),
        Ok(default_sub_role_assignments),
    );
    mock.set_graph_user(
        ADMIN_PRINCIPAL,
        Ok(json!({
            "id": ADMIN_PRINCIPAL,
            "userPrincipalName": "admin@northwind.example",
            "userType": "Member",
            "accountEnabled": true
        })),
    );
    for vault_id in [RSV_ID, DPV_ID] {
        mock.set(
            collect::vault_role_assignments_url(vault_id),
            Ok(json!({
                "value": [
                    {
                        "name": "backup-admin",
                        "properties": {
                            "principalId": ADMIN_PRINCIPAL,
                            "principalType": "User",
                            "roleDefinitionId": format!("/subscriptions/{SUBSCRIPTION}/providers/Microsoft.Authorization/roleDefinitions/5e467623-bb1f-42f4-a55d-6e525e11384b"),
                            "scope": vault_id
                        }
                    },
                    {
                        "name": "auditor-reader",
                        "properties": {
                            "principalId": UNAPPROVED_PRINCIPAL,
                            "principalType": "User",
                            "roleDefinitionId": format!("/subscriptions/{SUBSCRIPTION}/providers/Microsoft.Authorization/roleDefinitions/acdd72a7-3385-48ef-bd42-f606fba81ae7"),
                            "scope": vault_id
                        }
                    }
                ]
            })),
        );
    }
    mock.set(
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
    mock.set(
        format!(
            "{RESOURCE_MANAGER}{RSV_ID}/backupProtectedItems?api-version={}",
            collect::RECOVERY_SERVICES_API
        ),
        Ok(json!({
            "value": [
                {
                    "name": "vm-web",
                    "properties": {
                        "sourceResourceId": VM_PUBLIC_ID,
                        "policyId": format!("{RSV_ID}/backupPolicies/daily-30d"),
                        "protectionState": "Protected",
                        "lastBackupStatus": "Completed",
                        "lastBackupTime": recent
                    }
                },
                {
                    "name": "vm-app",
                    "properties": {
                        "sourceResourceId": VM_INTERNAL_ID,
                        "policyId": format!("{RSV_ID}/backupPolicies/daily-30d"),
                        "protectionState": "Protected",
                        "lastBackupStatus": "Healthy",
                        "lastBackupTime": recent
                    }
                }
            ]
        })),
    );
    let rsv_restore_response = Ok(json!({
        "value": [{
            "name": "restore-1",
            "properties": {
                "operation": "Restore",
                "status": "Completed",
                "startTime": recent,
                "endTime": recent
            }
        }]
    }));
    mock.set(
        collect::recovery_restore_jobs_url(RSV_ID, Some((now - Duration::days(30), now))),
        rsv_restore_response.clone(),
    );
    mock.set(
        collect::recovery_restore_jobs_url(RSV_ID, None),
        rsv_restore_response,
    );
    mock.set(
        format!(
            "{RESOURCE_MANAGER}{RSV_ID}/backupResourceGuardProxies?api-version={}",
            collect::RECOVERY_SERVICES_API
        ),
        Ok(json!({
            "value": [{
                "name": "VaultProxy",
                "properties": { "resourceGuardResourceId": "/subscriptions/other/resourceGroups/rg/providers/Microsoft.DataProtection/resourceGuards/guard" }
            }]
        })),
    );
    mock.set(
        collect::vault_storage_config_url(RSV_ID),
        Ok(json!({
            "name": "vaultstorageconfig",
            "properties": {
                "storageModelType": "GeoRedundant",
                "storageTypeState": "Locked",
                "crossRegionRestoreFlag": true
            }
        })),
    );
    mock.set(
        format!(
            "{RESOURCE_MANAGER}{DPV_ID}/backupPolicies?api-version={}",
            collect::DATA_PROTECTION_API
        ),
        Ok(json!({
            "value": [{
                "id": format!("{DPV_ID}/backupPolicies/dp-daily-30d"),
                "name": "dp-daily-30d",
                "properties": {
                    "policyRules": [{
                        "objectType": "AzureRetentionRule",
                        "lifecycles": [{ "deleteAfter": { "duration": "P30D" } }]
                    }]
                }
            }]
        })),
    );
    let pg_id = format!(
        "/subscriptions/{SUBSCRIPTION}/resourceGroups/nw-db/providers/Microsoft.DBforPostgreSQL/flexibleServers/nw-pg"
    );
    let dp_instance_id = format!("{DPV_ID}/backupInstances/pg-instance");
    mock.set(
        format!(
            "{RESOURCE_MANAGER}{DPV_ID}/backupInstances?api-version={}",
            collect::DATA_PROTECTION_API
        ),
        Ok(json!({
            "value": [{
                "id": dp_instance_id,
                "name": "pg-instance",
                "properties": {
                    "dataSourceInfo": { "resourceID": pg_id },
                    "policyInfo": { "policyId": format!("{DPV_ID}/backupPolicies/dp-daily-30d") },
                    "currentProtectionState": "ProtectionConfigured"
                }
            }]
        })),
    );
    mock.set(
        format!(
            "{RESOURCE_MANAGER}{DPV_ID}/backupJobs?api-version={}",
            collect::DATA_PROTECTION_API
        ),
        Ok(json!({
            "value": [
                {
                    "name": "dp-backup-1",
                    "properties": {
                        "operationCategory": "Backup",
                        "operation": "Backup",
                        "backupInstanceId": dp_instance_id,
                        "dataSourceId": pg_id,
                        "status": "Completed",
                        "startTime": recent,
                        "endTime": recent
                    }
                },
                {
                    "name": "dp-restore-1",
                    "properties": {
                        "operationCategory": "Restore",
                        "status": "Completed",
                        "startTime": recent,
                        "endTime": recent
                    }
                }
            ]
        })),
    );
    mock.set(
        format!(
            "{RESOURCE_MANAGER}{DPV_ID}/backupResourceGuardProxies?api-version={}",
            collect::DATA_PROTECTION_API
        ),
        Ok(json!({
            "value": [{
                "name": "default",
                "properties": { "resourceGuardResourceId": "/subscriptions/other/resourceGroups/rg/providers/Microsoft.DataProtection/resourceGuards/guard" }
            }]
        })),
    );

    // Web Apps & AKS
    mock.list(
        "Microsoft.Web/sites",
        collect::WEB_APPS_API,
        json!([{ "id": WEBAPP_ID, "name": "nw-portal", "kind": "app,linux", "properties": { "reserved": true } }]),
    );
    mock.set(
        format!(
            "{RESOURCE_MANAGER}{WEBAPP_ID}/config/web?api-version={}",
            collect::WEB_APPS_API
        ),
        Ok(json!({ "name": "web", "properties": { "linuxFxVersion": "NODE|22-lts" } })),
    );
    mock.list(
        "Microsoft.ContainerService/managedClusters",
        collect::AKS_API,
        json!([{
            "id": AKS_ID,
            "name": "nw-aks",
            "properties": { "currentKubernetesVersion": "1.35.1" }
        }]),
    );
    mock.list(
        "Microsoft.Security/alerts",
        rules::defender_alerts::SECURITY_ALERTS_API,
        json!([]),
    );
    mock.list(
        "Microsoft.Insights/scheduledQueryRules",
        rules::server_log_alerts::SCHEDULED_QUERY_RULES_API,
        json!([]),
    );
    mock.list(
        "Microsoft.OperationalInsights/workspaces",
        collect_immutability::LOG_ANALYTICS_API,
        json!([{
            "id": LAW_ID,
            "name": "nw-logs",
            "properties": {
                "retentionInDays": 90,
                "features": { "immediatePurgeDataOn30Days": false }
            }
        }]),
    );
    mock.list(
        "Microsoft.Authorization/locks",
        collect_immutability::LOCKS_API,
        json!([{
            "id": format!("/subscriptions/{SUBSCRIPTION}/providers/Microsoft.Authorization/locks/keep-logs"),
            "name": "keep-logs",
            "properties": { "level": "CanNotDelete" }
        }]),
    );
    mock
}

trait ToRunInputs {
    fn to_run_inputs(&self) -> (Parameters, EssentialEightSettings);
}

impl ToRunInputs for Parameters {
    fn to_run_inputs(&self) -> (Parameters, EssentialEightSettings) {
        (self.clone(), EssentialEightSettings::defaults())
    }
}

impl ToRunInputs for EssentialEightSettings {
    fn to_run_inputs(&self) -> (Parameters, EssentialEightSettings) {
        (Parameters::default(), self.clone())
    }
}

async fn evaluate_all(
    mock: &MockFetch,
    inputs: &impl ToRunInputs,
    as_of: DateTime<Utc>,
) -> Vec<CheckResult> {
    let (params, e8_settings) = inputs.to_run_inputs();
    let snap = collect::snapshot(mock, SUBSCRIPTION, TENANT, &e8_settings, as_of).await;
    rules::results("northwind", &snap, &params, &e8_settings, as_of, as_of)
}

fn find_rule(results: &[CheckResult], rule: RuleIdentity) -> &CheckResult {
    results
        .iter()
        .find(|result| result.collection().rule.id == rule.id)
        .unwrap_or_else(|| panic!("missing result for {}", rule.id))
}

#[test]
fn provider_error_codes_distinguish_expired_credential_from_missing_permission_and_reject_unknown()
{
    // 401 and expired/invalid token codes are credential errors, NEVER missing permission.
    for code in [
        "ExpiredAuthenticationToken",
        "InvalidAuthenticationToken",
        "InvalidAuthenticationTokenTenant",
        "InvalidAuthenticationTokenAudience",
        "AuthenticationFailed",
        "InvalidToken",
    ] {
        let body = json!({ "error": { "code": code, "message": "token rejected" } });
        assert_eq!(
            classify(StatusCode::UNAUTHORIZED, &body),
            SourceError::CredentialExpired,
            "401 {code}"
        );
        assert_eq!(
            classify(StatusCode::FORBIDDEN, &body),
            SourceError::CredentialExpired,
            "403 {code} still classifies as expired credential"
        );
        assert_eq!(
            SourceError::CredentialExpired.reason(),
            CoverageReason::CredentialRefused
        );
        assert_ne!(
            SourceError::CredentialExpired.reason(),
            CoverageReason::MissingPermission
        );
    }
    assert_eq!(
        classify(
            StatusCode::UNAUTHORIZED,
            &json!({ "error": "invalid_grant" })
        ),
        SourceError::CredentialExpired
    );
    assert_eq!(
        classify(StatusCode::UNAUTHORIZED, &Value::Null),
        SourceError::CredentialExpired
    );

    // Documented Azure RBAC 403 codes classify as MissingPermission.
    for code in [
        "AuthorizationFailed",
        "LinkedAuthorizationFailed",
        "AuthorizationPermissionDenied",
        "ForbiddenByRbac",
        "InsufficientPermissions",
    ] {
        let body = json!({ "error": { "code": code } });
        assert_eq!(
            classify(StatusCode::FORBIDDEN, &body),
            SourceError::PermissionDenied,
            "{code}"
        );
        assert_eq!(
            SourceError::PermissionDenied.reason(),
            CoverageReason::MissingPermission
        );
    }

    // Unregistered provider codes classify distinctly as ProviderNotRegistered (SourceUnavailable).
    for code in [
        "MissingSubscriptionRegistration",
        "SubscriptionNotRegistered",
        "InvalidResourceNamespace",
    ] {
        let body = json!({ "error": { "code": code } });
        assert_eq!(
            classify(StatusCode::CONFLICT, &body),
            SourceError::ProviderNotRegistered,
            "{code}"
        );
        assert_eq!(
            classify(StatusCode::NOT_FOUND, &body),
            SourceError::ProviderNotRegistered,
            "{code}"
        );
        assert_eq!(
            SourceError::ProviderNotRegistered.reason(),
            CoverageReason::SourceUnavailable
        );
    }

    // Unknown error codes on 403 or 404 NEVER grant permission or count as NotFound.
    assert_eq!(
        classify(
            StatusCode::FORBIDDEN,
            &json!({ "error": { "code": "UnknownVendorCode" } })
        ),
        SourceError::Unavailable
    );
    assert_eq!(
        classify(StatusCode::FORBIDDEN, &Value::Null),
        SourceError::Unavailable
    );
    assert_eq!(
        classify(
            StatusCode::NOT_FOUND,
            &json!({ "error": { "code": "UnknownNotFoundCode" } })
        ),
        SourceError::Unavailable
    );
    assert_eq!(
        classify(
            StatusCode::NOT_FOUND,
            &json!({ "error": { "code": "ResourceNotFound" } })
        ),
        SourceError::NotFound
    );
    assert_eq!(
        classify(StatusCode::TOO_MANY_REQUESTS, &Value::Null),
        SourceError::RateLimited
    );

    // Token endpoint error classification: 429 is transient Unavailable, not Refused.
    assert_eq!(
        classify_token_error(StatusCode::TOO_MANY_REQUESTS, &Value::Null),
        AuthError::Unavailable
    );
    assert_eq!(
        classify_token_error(
            StatusCode::BAD_REQUEST,
            &json!({ "error": "invalid_grant" })
        ),
        AuthError::Refused
    );
    assert_eq!(
        classify_token_error(
            StatusCode::UNAUTHORIZED,
            &json!({ "error": "invalid_client" })
        ),
        AuthError::Refused
    );
    assert_eq!(
        classify_token_error(StatusCode::SERVICE_UNAVAILABLE, &Value::Null),
        AuthError::Unavailable
    );

    // RBAC permission matching: unknown/blank action never grants permission; Reader grants all 28 rules.
    assert!(!action_matches("", "Microsoft.Security/pricings/read"));
    assert!(!action_matches("   ", "Microsoft.Security/pricings/read"));
    assert!(!action_matches(
        "Microsoft.Unknown/foo/read",
        "Microsoft.Security/pricings/read"
    ));
    let required = rules::permissions();
    let reader = json!({ "value": [{ "actions": ["*/read"], "notActions": [] }] });
    assert!(missing_permissions(&reader, &required).is_empty());
}

#[test]
fn oauth_refused_credential_matches_connector_health_missing_permission() {
    let config = Config {
        workspace: "northwind".into(),
        tenant_id: TENANT.into(),
        subscriptions: vec![SUBSCRIPTION.into()],
        credentials: super::Credentials::AzureCli,
        parameters: Parameters::default(),
    };
    let health = super::run::Summary {
        refused: true,
        ..Default::default()
    }
    .health();
    assert_eq!(
        health.state,
        crate::connector_contract::health::HealthState::Revoked
    );
    assert_eq!(health.reason, Some(CoverageReason::MissingPermission));

    let found = super::run::unread(&config, AuthError::Refused);
    assert_eq!(found.len(), rules::RULES.len());
    for result in &found {
        assert_eq!(result.outcome(), Outcome::InsufficientEvidence);
        assert_eq!(
            result.collection().coverage.reasons(),
            [CoverageReason::MissingPermission]
        );
    }

    // Transient token endpoint outages stay SourceUnavailable.
    let unavailable = super::run::unread(&config, AuthError::Unavailable);
    for result in &unavailable {
        assert_eq!(result.outcome(), Outcome::InsufficientEvidence);
        assert_eq!(
            result.collection().coverage.reasons(),
            [CoverageReason::SourceUnavailable]
        );
    }
}

fn assert_unique_observation_keys(result: &CheckResult) {
    let mut seen = std::collections::HashSet::new();
    for obs in result.observations() {
        assert!(
            seen.insert(obs.key.as_str()),
            "duplicate observation key '{}' in rule '{}'",
            obs.key,
            result.collection().rule.id
        );
    }
}

// ---------------------------------------------------------------------------
// IAN-219 (6 critical Azure rules) and IAN-445 (Entra ID group resolution)
// ---------------------------------------------------------------------------

const SQL_SERVER_ID: &str = "/subscriptions/6f1c2a4e-8b1d-4c39-9a57-0d2e4b6c8a11/resourceGroups/nw-db/providers/Microsoft.Sql/servers/nw-sql-01";

fn sql_server_mock(now: DateTime<Utc>) -> MockFetch {
    let mut mock = compliant_mock(now);
    mock.list(
        "Microsoft.Sql/servers",
        collect::SQL_API,
        json!([{
            "id": SQL_SERVER_ID,
            "name": "nw-sql-01",
            "properties": { "publicNetworkAccess": "Disabled" }
        }]),
    );
    mock.set(
        format!(
            "{RESOURCE_MANAGER}{SQL_SERVER_ID}/firewallRules?api-version={}",
            collect::SQL_API
        ),
        Ok(json!({ "value": [] })),
    );
    mock.set(
        collect::sql_auditing_url(SQL_SERVER_ID),
        Ok(json!({
            "name": "default",
            "properties": {
                "state": "Enabled",
                "storageEndpoint": "https://nwauditlogs.blob.core.windows.net",
                "isAzureMonitorTargetEnabled": true
            }
        })),
    );
    mock.set(
        collect::sql_databases_url(SQL_SERVER_ID),
        Ok(json!({ "value": [] })),
    );
    mock
}

#[tokio::test]
async fn ian_219_sql_auditing_enabled_pass_secret_stripping_fail_and_gaps() {
    let now = fixed_now();
    let params = Parameters::default();

    // Empty servers with no gap -> NotApplicable.
    let empty_mock = compliant_mock(now);
    let empty_res = evaluate_all(&empty_mock, &params, now).await;
    let empty_check = find_rule(&empty_res, critical::SQL_AUDITING_ENABLED);
    assert_eq!(empty_check.outcome(), Outcome::NotApplicable);
    assert_eq!(
        empty_check.collection().coverage.state(),
        CoverageState::Complete
    );

    // Enabled auditing with storageEndpoint containing a SAS token query string -> Passed,
    // and the secret query string NEVER appears in any observation.
    let mut mock = sql_server_mock(now);
    mock.set(
        collect::sql_auditing_url(SQL_SERVER_ID),
        Ok(json!({
            "name": "default",
            "properties": {
                "state": "Enabled",
                "storageEndpoint": "https://nwauditlogs.blob.core.windows.net?sv=2024&sig=secret-sas-token",
                "isAzureMonitorTargetEnabled": true
            }
        })),
    );
    let res = evaluate_all(&mock, &params, now).await;
    let check = find_rule(&res, critical::SQL_AUDITING_ENABLED);
    assert_eq!(check.outcome(), Outcome::Passed);
    assert_eq!(check.collection().coverage.state(), CoverageState::Complete);
    assert_unique_observation_keys(check);
    assert!(
        check.observations().iter().any(|obs| {
            obs.detail.contains("nw-sql-01")
                && obs
                    .detail
                    .contains("https://nwauditlogs.blob.core.windows.net")
                && obs.detail.contains("true")
        }),
        "expected server name, sanitized storageEndpoint, and monitor flag; got: {:?}",
        check.observations()
    );
    for obs in check.observations() {
        for field in [&obs.key, &obs.label, &obs.detail, &obs.source] {
            assert!(
                !field.contains("secret-sas-token") && !field.contains("sig="),
                "SAS query string leaked into observation field: {field}"
            );
        }
    }

    // Disabled auditing -> Failed.
    let mut mock = sql_server_mock(now);
    mock.set(
        collect::sql_auditing_url(SQL_SERVER_ID),
        Ok(json!({ "name": "default", "properties": { "state": "Disabled" } })),
    );
    let res = evaluate_all(&mock, &params, now).await;
    let check = find_rule(&res, critical::SQL_AUDITING_ENABLED);
    assert_eq!(check.outcome(), Outcome::Failed);
    assert_unique_observation_keys(check);

    assert_eq!(
        check.failing_resources()[0].id,
        SQL_SERVER_ID.to_ascii_lowercase()
    );

    // Firewall rules that let the whole internet in only together, or without the exact
    // 0.0.0.0 to 255.255.255.255 span, still open the server.
    for (ranges, expected) in [
        (vec![("1.0.0.0", "223.255.255.255")], Outcome::Failed),
        (
            vec![
                ("0.0.0.0", "127.255.255.255"),
                ("128.0.0.0", "255.255.255.255"),
            ],
            Outcome::Failed,
        ),
        (vec![("203.0.113.1", "203.0.113.9")], Outcome::Passed),
    ] {
        let mut mock = sql_server_mock(now);
        mock.list(
            "Microsoft.Sql/servers",
            collect::SQL_API,
            json!([{"id": SQL_SERVER_ID, "name": "nw-sql-01",
                "properties": {"publicNetworkAccess": "Enabled"}}]),
        );
        let rules: Vec<_> = ranges
            .iter()
            .map(|(start, end)| {
                json!({"name": start,
                    "properties": {"startIpAddress": start, "endIpAddress": end}})
            })
            .collect();
        mock.set(
            format!(
                "{RESOURCE_MANAGER}{SQL_SERVER_ID}/firewallRules?api-version={}",
                collect::SQL_API
            ),
            Ok(json!({ "value": rules })),
        );
        let res = evaluate_all(&mock, &params, now).await;
        assert_eq!(
            find_rule(&res, rules::SQL_PUBLIC_NETWORK).outcome(),
            expected,
            "{ranges:?}"
        );
    }

    // Two servers with the same name in different groups need distinct exceptions.
    let second = SQL_SERVER_ID.replace("nw-db", "nw-other");
    mock.list(
        "Microsoft.Sql/servers",
        collect::SQL_API,
        json!([
            {"id": SQL_SERVER_ID, "name": "nw-sql-01"},
            {"id": second, "name": "nw-sql-01"}
        ]),
    );
    mock.set(
        collect::sql_auditing_url(&second),
        Ok(json!({"properties":{"state":"Disabled"}})),
    );
    let res = evaluate_all(&mock, &params, now).await;
    let failures = find_rule(&res, critical::SQL_AUDITING_ENABLED).failing_resources();
    assert_eq!(failures.len(), 2);
    assert_eq!(failures[0].name, SQL_SERVER_ID);
    assert_eq!(failures[1].id, second.to_ascii_lowercase());

    // Neither an unknown state nor an unreadable sibling can be accepted by ID.
    for response in [
        Ok(json!({"properties":{"state":"Pending"}})),
        Err(SourceError::PermissionDenied),
    ] {
        mock.set(collect::sql_auditing_url(&second), response);
        let res = evaluate_all(&mock, &params, now).await;
        let check = find_rule(&res, critical::SQL_AUDITING_ENABLED);
        assert_eq!(check.outcome(), Outcome::Failed);
        assert!(check.failing_resources().is_empty());
    }

    // Missing or unknown state -> InsufficientEvidence.
    for (label, props) in [
        ("missing state", json!({})),
        ("unknown state", json!({ "state": "Pending" })),
    ] {
        let mut mock = sql_server_mock(now);
        mock.set(
            collect::sql_auditing_url(SQL_SERVER_ID),
            Ok(json!({ "name": "default", "properties": props })),
        );
        let res = evaluate_all(&mock, &params, now).await;
        assert_eq!(
            find_rule(&res, critical::SQL_AUDITING_ENABLED).outcome(),
            Outcome::InsufficientEvidence,
            "{label}"
        );
    }

    // auditingSettings/default returns 403 / 429 / 404 -> InsufficientEvidence with matching reason.
    for (label, err, expected_reason) in [
        (
            "403 PermissionDenied",
            SourceError::PermissionDenied,
            CoverageReason::MissingPermission,
        ),
        (
            "429 RateLimited",
            SourceError::RateLimited,
            CoverageReason::RateLimit,
        ),
        (
            "404 NotFound",
            SourceError::NotFound,
            CoverageReason::SourceUnavailable,
        ),
    ] {
        let mut mock = sql_server_mock(now);
        mock.set(collect::sql_auditing_url(SQL_SERVER_ID), Err(err));
        let res = evaluate_all(&mock, &params, now).await;
        let check = find_rule(&res, critical::SQL_AUDITING_ENABLED);
        assert_eq!(check.outcome(), Outcome::InsufficientEvidence, "{label}");
        assert_eq!(
            check.collection().coverage.reasons(),
            [expected_reason],
            "{label}"
        );
    }

    // servers listing gap (403 and pagination gap) -> InsufficientEvidence.
    let mut mock = compliant_mock(now);
    mock.fail(
        "Microsoft.Sql/servers",
        collect::SQL_API,
        SourceError::PermissionDenied,
    );
    let res = evaluate_all(&mock, &params, now).await;
    let check = find_rule(&res, critical::SQL_AUDITING_ENABLED);
    assert_eq!(check.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        check.collection().coverage.reasons(),
        [CoverageReason::MissingPermission]
    );

    let servers_url = provider_url("Microsoft.Sql/servers", collect::SQL_API);
    let mut mock = sql_server_mock(now);
    mock.set(
        servers_url.clone(),
        Ok(json!({
            "value": [{
                "id": SQL_SERVER_ID,
                "name": "nw-sql-01",
                "properties": { "publicNetworkAccess": "Disabled" }
            }],
            "nextLink": servers_url
        })),
    );
    let res = evaluate_all(&mock, &params, now).await;
    let check = find_rule(&res, critical::SQL_AUDITING_ENABLED);
    assert_eq!(check.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(check.collection().coverage.state(), CoverageState::Partial);
    assert_eq!(
        check.collection().coverage.reasons(),
        [CoverageReason::PaginationGap]
    );
}

#[tokio::test]
async fn ian_219_unknown_and_foreign_principal_types_never_false_pass_rbac_graph_rules() {
    let now = fixed_now();
    let params = configured_params();
    const ORPHAN_PRINCIPAL: &str = "77777777-8888-9999-aaaa-bbbbbbbbbbbb";

    // Azure ARM emits principalType "Unknown" for orphaned assignments whose directory user was
    // deleted. Neither azure-rbac-no-guest-owners nor azure-rbac-no-disabled-accounts may pass.
    let orphan_payload = json!({
        "value": [{
            "id": format!("/subscriptions/{SUBSCRIPTION}/providers/Microsoft.Authorization/roleAssignments/orphan-owner"),
            "name": "orphan-owner",
            "properties": {
                "principalId": ORPHAN_PRINCIPAL,
                "principalType": "Unknown",
                "roleDefinitionId": format!("/subscriptions/{SUBSCRIPTION}/providers/Microsoft.Authorization/roleDefinitions/8e3af657-a8ff-443c-a75c-2fe8c4bcb635"),
                "scope": format!("/subscriptions/{SUBSCRIPTION}")
            }
        }]
    });
    let mut mock = compliant_mock(now);
    mock.set(
        collect::subscription_role_assignments_url(SUBSCRIPTION),
        Ok(orphan_payload.clone()),
    );
    mock.set(
        collect::subscription_all_role_assignments_url(SUBSCRIPTION),
        Ok(orphan_payload),
    );
    let res = evaluate_all(&mock, &params, now).await;
    let guest = find_rule(&res, rules::RBAC_NO_GUEST_OWNERS);
    assert_eq!(guest.outcome(), Outcome::InsufficientEvidence);
    assert!(
        guest
            .observations()
            .iter()
            .any(|obs| obs.detail.contains("Unknown") && obs.detail.contains(ORPHAN_PRINCIPAL))
    );
    let disabled = find_rule(&res, rules::RBAC_NO_DISABLED_ACCOUNTS);
    assert_eq!(disabled.outcome(), Outcome::InsufficientEvidence);
    assert!(
        disabled
            .observations()
            .iter()
            .any(|obs| obs.detail.contains("Unknown") && obs.detail.contains(ORPHAN_PRINCIPAL))
    );

    // ForeignGroup holding Owner cannot be verified as non-guest -> InsufficientEvidence.
    let foreign_payload = json!({
        "value": [{
            "id": format!("/subscriptions/{SUBSCRIPTION}/providers/Microsoft.Authorization/roleAssignments/foreign-owner"),
            "name": "foreign-owner",
            "properties": {
                "principalId": ORPHAN_PRINCIPAL,
                "principalType": "ForeignGroup",
                "roleDefinitionId": format!("/subscriptions/{SUBSCRIPTION}/providers/Microsoft.Authorization/roleDefinitions/8e3af657-a8ff-443c-a75c-2fe8c4bcb635"),
                "scope": format!("/subscriptions/{SUBSCRIPTION}")
            }
        }]
    });
    let mut mock = compliant_mock(now);
    mock.set(
        collect::subscription_role_assignments_url(SUBSCRIPTION),
        Ok(foreign_payload.clone()),
    );
    mock.set(
        collect::subscription_all_role_assignments_url(SUBSCRIPTION),
        Ok(foreign_payload),
    );
    let res = evaluate_all(&mock, &params, now).await;
    let guest = find_rule(&res, rules::RBAC_NO_GUEST_OWNERS);
    assert_eq!(guest.outcome(), Outcome::InsufficientEvidence);
    assert!(
        guest
            .observations()
            .iter()
            .any(|obs| obs.detail.contains("ForeignGroup"))
    );
    // ForeignGroup is a known non-user group for disabled-user account checking.
    let disabled = find_rule(&res, rules::RBAC_NO_DISABLED_ACCOUNTS);
    assert_eq!(disabled.outcome(), Outcome::Passed);
}
