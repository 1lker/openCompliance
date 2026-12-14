//! Unit tests for Azure ARM and Microsoft Graph error classification, ISM constants, operator
//! parameter normalization, checked arithmetic, all 11 Essential Eight Azure tests, the 6 critical
//! IAN-219 Azure rules, and Entra ID group resolution for backup vault RBAC (IAN-445).

use open_compliance_core::canonical_json::hex_lower;
use std::{
    collections::{BTreeMap, HashMap},
    sync::{
        Mutex,
        atomic::{AtomicUsize, Ordering},
    },
};

use chrono::{DateTime, Duration, TimeZone, Utc};
use reqwest::StatusCode;
use serde_json::{Value, json};

use crate::{
    access::AccessPolicy,
    connector_contract::{
        CheckResult, CoverageReason, CoverageState, Outcome, RuleIdentity, portable,
    },
    test_settings::{State, Value as SettingValue},
};

use super::{
    Config, DEFAULT_MAX_SUBSCRIPTION_OWNERS, Parameters,
    auth::{AuthError, classify_token_error},
    collect, collect_immutability, constants,
    groups::{
        BoxFuture, GroupContext, GroupDirectory, GroupMember, GroupMemberKind, GroupMembers,
        GroupResolutionError,
    },
    routes::{action_matches, missing_permissions},
    rules::{self, EssentialEightSettings, critical, essential_eight},
    source::{Fetch, RESOURCE_MANAGER, SourceError, classify, classify_graph},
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

    fn requested_urls(&self) -> Vec<String> {
        self.requested_urls
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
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

async fn evaluate_all_with_groups(
    fetch: &MockFetch,
    inputs: &impl ToRunInputs,
    now: DateTime<Utc>,
    groups: GroupContext<'_>,
) -> Vec<CheckResult> {
    let (params, e8_settings) = inputs.to_run_inputs();
    let snap =
        collect::snapshot_with_groups(fetch, SUBSCRIPTION, TENANT, &e8_settings, now, groups).await;
    rules::results("northwind", &snap, &params, &e8_settings, now, now)
}

fn find_rule(results: &[CheckResult], rule: RuleIdentity) -> &CheckResult {
    results
        .iter()
        .find(|result| result.collection().rule.id == rule.id)
        .unwrap_or_else(|| panic!("missing result for {}", rule.id))
}

#[test]
fn ism_constants_match_documented_values_and_non_ism_parameters_default_unset() {
    assert_eq!(constants::CRITICAL_OR_EXPLOITED_PATCH_SLA_HOURS, 48);
    assert_eq!(constants::NON_CRITICAL_ONLINE_PATCH_SLA_DAYS, 14);
    assert_eq!(constants::OTHER_PATCH_SLA_DAYS, 30);
    assert_eq!(constants::DAILY_SCAN_INTERVAL_HOURS, 24);
    assert_eq!(constants::FORTNIGHTLY_SCAN_INTERVAL_DAYS, 14);

    let e8_total_params: usize = essential_eight::PARAMETERS
        .iter()
        .map(|rule| rule.parameters.len())
        .sum();
    assert_eq!(e8_total_params, 12);
    assert_eq!(rules::PARAMETERS.len(), 12);
    let total_params: usize = rules::PARAMETERS
        .iter()
        .map(|rule| rule.parameters.len())
        .sum();
    assert_eq!(total_params, 24);
    for rule in &rules::PARAMETERS {
        for parameter in rule.parameters {
            assert!(
                parameter.default.is_none(),
                "Azure Essential Eight parameter {} must have no default",
                parameter.key
            );
        }
    }
    let defaults = EssentialEightSettings::defaults();
    for settings in [
        &defaults.backup_vault_rbac,
        &defaults.machine_config,
        &defaults.vm_os,
        &defaults.vm_os_currency,
        &defaults.backup_coverage,
        &defaults.backup_restore,
        &defaults.backup_immutability,
        &defaults.backup_resilience,
        &defaults.online_runtimes,
        &defaults.defender_alerts,
        &defaults.event_log_immutability,
        &defaults.server_log_alerts,
    ] {
        for setting in settings.all() {
            assert_eq!(
                setting.state,
                State::Unset,
                "setting {} must default to Unset",
                setting.key
            );
        }
    }
    assert!(!defaults.approved_backup_admins_configured());
    assert!(!defaults.approved_log_admins_configured());
    assert!(defaults.backup_restore_test_interval_days().is_none());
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
            CoverageReason::SourceUnavailable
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
fn operator_parameters_normalize_consistently_and_reject_invalid_values() {
    let policy = AccessPolicy::new("http://localhost:3000", false, false).unwrap();
    let read = |extra: &[(&str, &str)]| {
        let mut map: HashMap<String, String> = [
            ("WORKSPACE", "northwind"),
            ("TENANT_ID", TENANT),
            ("SUBSCRIPTIONS", SUBSCRIPTION),
            ("USE_AZURE_CLI", "true"),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect();
        for (k, v) in extra {
            map.insert((*k).to_owned(), (*v).to_owned());
        }
        Config::from_settings(&policy, true, |key| map.get(key).cloned())
    };

    // Removed Azure Essential Eight deployment env vars are ignored by Config::from_settings
    // even when populated with previously invalid values.
    let cfg = read(&[
        ("APPROVED_BACKUP_ADMIN_PRINCIPALS", "not-a-guid"),
        ("MACHINE_CONFIG_PACKAGES", "   "),
        ("SUPPORTED_VM_OS_RELEASES", ","),
        ("BACKUP_MIN_RETENTION_DAYS", "0"),
        ("BACKUP_MAX_AGE_HOURS", "not-a-number"),
        ("BACKUP_RESTORE_TEST_INTERVAL_DAYS", "0"),
        ("BACKUP_JOB_HISTORY_DAYS", "0"),
        ("BACKUP_REDUNDANCY", "LocallyRedundant"),
        ("BACKUP_SOFT_DELETE_MIN_DAYS", "0"),
        ("REQUIRE_BACKUP_MUA", "maybe"),
        ("SUPPORTED_ONLINE_RUNTIMES", "node|22-lts"),
    ])
    .unwrap()
    .unwrap();
    assert_eq!(cfg.parameters, Parameters::default());

    // Valid Essential Eight test setting values are accepted and normalized canonically.
    let principals_val = SettingValue::Names {
        names: vec![
            format!(" {} ", UNAPPROVED_PRINCIPAL.to_uppercase()),
            format!(" {} ", ADMIN_PRINCIPAL.to_uppercase()),
            UNAPPROVED_PRINCIPAL.to_owned(),
        ],
    };
    assert!(essential_eight::APPROVED_BACKUP_ADMIN_PRINCIPALS.accepts(&principals_val));
    assert_eq!(
        essential_eight::APPROVED_BACKUP_ADMIN_PRINCIPALS.normalized(principals_val),
        SettingValue::Names {
            names: vec![ADMIN_PRINCIPAL.to_owned(), UNAPPROVED_PRINCIPAL.to_owned()],
        }
    );

    let mc_val = SettingValue::Names {
        names: vec![" Pkg-B ".into(), "pkg-a".into(), "PKG-B".into()],
    };
    assert!(essential_eight::REQUIRED_MACHINE_CONFIG_PACKAGES.accepts(&mc_val));
    assert_eq!(
        essential_eight::REQUIRED_MACHINE_CONFIG_PACKAGES.normalized(mc_val),
        SettingValue::Names {
            names: vec!["pkg-a".into(), "pkg-b".into()],
        }
    );

    let vm_os_val = SettingValue::Names {
        names: vec![
            " Ubuntu:20.04=2030-04-30 ".into(),
            " Windows Server:2019=2031-01-09 ".into(),
            "ubuntu-pro-2404-lts=2034-05-31".into(),
            "ubuntu:20.04=2030-04-30".into(),
        ],
    };
    assert!(essential_eight::VM_OS_SUPPORT_DATE_OVERRIDES.accepts(&vm_os_val));
    assert_eq!(
        essential_eight::VM_OS_SUPPORT_DATE_OVERRIDES.normalized(vm_os_val),
        SettingValue::Names {
            names: vec![
                "ubuntu-pro-2404-lts=2034-05-31".into(),
                "ubuntu:20.04=2030-04-30".into(),
                "windows server:2019=2031-01-09".into(),
            ],
        }
    );

    let vm_currency_val = SettingValue::Names {
        names: vec![
            " Ubuntu:22.04=Previous ".into(),
            "ubuntu-pro-2404-lts=previous".into(),
            "ubuntu:22.04=previous".into(),
        ],
    };
    assert!(essential_eight::VM_OS_RELEASE_CURRENCY_OVERRIDES.accepts(&vm_currency_val));
    assert_eq!(
        essential_eight::VM_OS_RELEASE_CURRENCY_OVERRIDES.normalized(vm_currency_val),
        SettingValue::Names {
            names: vec![
                "ubuntu-pro-2404-lts=previous".into(),
                "ubuntu:22.04=previous".into(),
            ],
        }
    );

    let redundancy_val = SettingValue::Names {
        names: vec![
            "zoneredundant".into(),
            "GeoRedundant".into(),
            "georedundant".into(),
            "readaccessgeoredundant".into(),
            "ReadAccessGeoZoneRedundant".into(),
        ],
    };
    assert!(essential_eight::BACKUP_REQUIRED_REDUNDANCY.accepts(&redundancy_val));
    assert_eq!(
        essential_eight::BACKUP_REQUIRED_REDUNDANCY.normalized(redundancy_val),
        SettingValue::Names {
            names: vec![
                "georedundant".into(),
                "readaccessgeoredundant".into(),
                "readaccessgeozoneredundant".into(),
                "zoneredundant".into(),
            ],
        }
    );

    let runtimes_val = SettingValue::Names {
        names: vec![
            " NODE|20-lts=2027-04-30 ".into(),
            "AKS:1.34=2027-11-30".into(),
            "node|20-lts=2027-04-30".into(),
        ],
    };
    assert!(essential_eight::RUNTIME_SUPPORT_DATE_OVERRIDES.accepts(&runtimes_val));
    assert_eq!(
        essential_eight::RUNTIME_SUPPORT_DATE_OVERRIDES.normalized(runtimes_val),
        SettingValue::Names {
            names: vec![
                "aks:1.34=2027-11-30".into(),
                "node|20-lts=2027-04-30".into(),
            ],
        }
    );

    assert!(essential_eight::BACKUP_MIN_RETENTION_DAYS.accepts(&SettingValue::Days { days: 1 }));
    assert!(
        essential_eight::BACKUP_MIN_RETENTION_DAYS.accepts(&SettingValue::Days { days: 36_135 })
    );
    assert!(
        essential_eight::BACKUP_MAX_AGE_HOURS.accepts(&SettingValue::Label { label: "1".into() })
    );
    assert!(
        essential_eight::BACKUP_MAX_AGE_HOURS.accepts(&SettingValue::Label { label: "24".into() })
    );
    assert!(
        essential_eight::BACKUP_RESTORE_TEST_INTERVAL_DAYS.accepts(&SettingValue::Days { days: 1 })
    );
    assert!(essential_eight::BACKUP_JOB_HISTORY_DAYS.accepts(&SettingValue::Days { days: 1 }));
    assert!(essential_eight::BACKUP_SOFT_DELETE_MIN_DAYS.accepts(&SettingValue::Days { days: 14 }));
    assert!(
        essential_eight::BACKUP_SOFT_DELETE_MIN_DAYS.accepts(&SettingValue::Days { days: 180 })
    );
    let mua_true = SettingValue::Label {
        label: " TRUE ".into(),
    };
    let mua_false = SettingValue::Label {
        label: "False".into(),
    };
    assert!(essential_eight::REQUIRE_BACKUP_MUA.accepts(&mua_true));
    assert!(essential_eight::REQUIRE_BACKUP_MUA.accepts(&mua_false));
    assert_eq!(
        essential_eight::REQUIRE_BACKUP_MUA.normalized(mua_true),
        SettingValue::Label {
            label: "true".into()
        }
    );
    assert_eq!(
        essential_eight::REQUIRE_BACKUP_MUA.normalized(mua_false),
        SettingValue::Label {
            label: "false".into()
        }
    );

    // Out-of-range, non-GUID, control-char, invalid redundancy, invalid hours and non-bool values are rejected.
    let invalid_cases: &[(&crate::test_settings::Parameter, SettingValue, &str)] = &[
        (
            &essential_eight::APPROVED_BACKUP_ADMIN_PRINCIPALS,
            SettingValue::Names {
                names: vec!["not-a-guid".into()],
            },
            "non-GUID principal",
        ),
        (
            &essential_eight::APPROVED_BACKUP_ADMIN_PRINCIPALS,
            SettingValue::Names {
                names: vec!["   ".into()],
            },
            "blank principal",
        ),
        (
            &essential_eight::REQUIRED_MACHINE_CONFIG_PACKAGES,
            SettingValue::Names {
                names: vec!["pkg\n1".into()],
            },
            "control char in package",
        ),
        (
            &essential_eight::VM_OS_SUPPORT_DATE_OVERRIDES,
            SettingValue::Names {
                names: vec!["ubuntu:24.04=2026-02-30".into()],
            },
            "invalid calendar date in VM OS override",
        ),
        (
            &essential_eight::VM_OS_SUPPORT_DATE_OVERRIDES,
            SettingValue::Names {
                names: vec!["ubuntu=2030-12-31".into()],
            },
            "bare OS name without version in VM OS override",
        ),
        (
            &essential_eight::VM_OS_SUPPORT_DATE_OVERRIDES,
            SettingValue::Names {
                names: vec!["gen2=2030-12-31".into()],
            },
            "bare SKU without version in VM OS override",
        ),
        (
            &essential_eight::VM_OS_SUPPORT_DATE_OVERRIDES,
            SettingValue::Names {
                names: vec!["ubuntu:20.04:extra=2030-04-30".into()],
            },
            "multi-colon key in VM OS override",
        ),
        (
            &essential_eight::VM_OS_SUPPORT_DATE_OVERRIDES,
            SettingValue::Names {
                names: vec![
                    "ubuntu:20.04=2030-04-30".into(),
                    "Ubuntu:20.04=2031-04-30".into(),
                ],
            },
            "conflicting duplicate keys in VM OS override",
        ),
        (
            &essential_eight::VM_OS_RELEASE_CURRENCY_OVERRIDES,
            SettingValue::Names {
                names: vec!["ubuntu:24.04=current".into()],
            },
            "invalid currency value in VM OS currency override",
        ),
        (
            &essential_eight::VM_OS_RELEASE_CURRENCY_OVERRIDES,
            SettingValue::Names {
                names: vec!["ubuntu=latest".into()],
            },
            "bare OS name without version in VM OS currency override",
        ),
        (
            &essential_eight::VM_OS_RELEASE_CURRENCY_OVERRIDES,
            SettingValue::Names {
                names: vec!["ubuntu:20.04:extra=previous".into()],
            },
            "multi-colon key in VM OS currency override",
        ),
        (
            &essential_eight::VM_OS_RELEASE_CURRENCY_OVERRIDES,
            SettingValue::Names {
                names: vec!["ubuntu:20.04=previous".into(), "Ubuntu:20.04=older".into()],
            },
            "conflicting duplicate keys in VM OS currency override",
        ),
        (
            &essential_eight::RUNTIME_SUPPORT_DATE_OVERRIDES,
            SettingValue::Names {
                names: vec!["node|22-lts=not-a-date".into()],
            },
            "invalid date in runtime override",
        ),
        (
            &essential_eight::RUNTIME_SUPPORT_DATE_OVERRIDES,
            SettingValue::Names {
                names: vec!["node 22=2030-01-01".into()],
            },
            "space in runtime override key",
        ),
        (
            &essential_eight::RUNTIME_SUPPORT_DATE_OVERRIDES,
            SettingValue::Names {
                names: vec!["aks:1.34=2027-11-30".into(), "AKS:1.34=2028-11-30".into()],
            },
            "conflicting duplicate keys in runtime override",
        ),
        (
            &essential_eight::BACKUP_MIN_RETENTION_DAYS,
            SettingValue::Days { days: 0 },
            "retention 0 days",
        ),
        (
            &essential_eight::BACKUP_MIN_RETENTION_DAYS,
            SettingValue::Days { days: 36_136 },
            "retention 36136 days (> 99 years)",
        ),
        (
            &essential_eight::BACKUP_MAX_AGE_HOURS,
            SettingValue::Label { label: "0".into() },
            "max age 0 hours",
        ),
        (
            &essential_eight::BACKUP_MAX_AGE_HOURS,
            SettingValue::Label { label: "-1".into() },
            "negative hours",
        ),
        (
            &essential_eight::BACKUP_MAX_AGE_HOURS,
            SettingValue::Label { label: "01".into() },
            "leading-zero hours",
        ),
        (
            &essential_eight::BACKUP_MAX_AGE_HOURS,
            SettingValue::Label {
                label: "24h".into(),
            },
            "non-numeric hours",
        ),
        (
            &essential_eight::BACKUP_RESTORE_TEST_INTERVAL_DAYS,
            SettingValue::Days { days: 0 },
            "restore interval 0 days",
        ),
        (
            &essential_eight::BACKUP_JOB_HISTORY_DAYS,
            SettingValue::Days { days: 0 },
            "job history 0 days",
        ),
        (
            &essential_eight::BACKUP_REQUIRED_REDUNDANCY,
            SettingValue::Names {
                names: vec!["LocallyRedundant".into()],
            },
            "LocallyRedundant",
        ),
        (
            &essential_eight::BACKUP_SOFT_DELETE_MIN_DAYS,
            SettingValue::Days { days: 13 },
            "soft delete 13 days (< 14)",
        ),
        (
            &essential_eight::BACKUP_SOFT_DELETE_MIN_DAYS,
            SettingValue::Days { days: 181 },
            "soft delete 181 days (> 180)",
        ),
        (
            &essential_eight::REQUIRE_BACKUP_MUA,
            SettingValue::Label {
                label: "yes".into(),
            },
            "require_backup_mua yes",
        ),
        (
            &essential_eight::REQUIRE_BACKUP_MUA,
            SettingValue::Label { label: "1".into() },
            "require_backup_mua 1",
        ),
        (
            &essential_eight::REQUIRE_BACKUP_MUA,
            SettingValue::Label {
                label: "maybe".into(),
            },
            "require_backup_mua maybe",
        ),
    ];
    for (parameter, bad, label) in invalid_cases {
        assert!(
            !parameter.accepts(bad),
            "{} must reject {label}",
            parameter.key
        );
    }
}

#[test]
fn checked_arithmetic_refuses_overflow_in_backup_retention_parsing() {
    assert_eq!(essential_eight::parse_iso_duration_days("P30D"), Some(30));
    assert_eq!(essential_eight::parse_iso_duration_days("P4W"), Some(28));
    assert_eq!(essential_eight::parse_iso_duration_days("P6M"), Some(180));
    assert_eq!(essential_eight::parse_iso_duration_days("P2Y"), Some(730));
    // Overflow and malformed durations return None instead of wrapping or panicking.
    assert_eq!(
        essential_eight::parse_iso_duration_days("P99999999999Y"),
        None
    );
    assert_eq!(
        essential_eight::parse_iso_duration_days("P4294967295W"),
        None
    );
    assert_eq!(essential_eight::parse_iso_duration_days("P0D"), None);
    assert_eq!(essential_eight::parse_iso_duration_days("invalid"), None);
}

#[tokio::test]
async fn all_11_essential_eight_rules_pass_on_compliant_fixture() {
    let now = fixed_now();
    let mock = compliant_mock(now);
    let results = evaluate_all(&mock, &configured_params(), now).await;
    assert_eq!(results.len(), rules::RULES.len());
    assert_eq!(rules::RULES.len(), 32);
    assert_eq!(rules::CATALOG.len(), 32);
    for rule in essential_eight::RULES {
        let res = find_rule(&results, rule);
        assert_eq!(res.outcome(), Outcome::Passed, "{}", rule.id);
        assert_eq!(res.collection().coverage.state(), CoverageState::Complete);
    }
    let graph_calls = mock.graph_bodies.lock().unwrap().clone();
    assert_eq!(graph_calls.len(), 2);
    assert!(
        graph_calls
            .iter()
            .all(|body| body["subscriptions"] == json!([SUBSCRIPTION]))
    );

    // Configure the 3 new Essential Eight rules too (keeping shared `configured_params()`
    // unchanged), add `"Security!*"` to `DCR_ID` and a matching Scheduled Query Rule, and
    // verify every Essential Eight rule (including the 3 new rules) passes with Complete coverage.
    let mut full_mock = compliant_mock(now);
    full_mock.list(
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
    full_mock.list(
        "Microsoft.Insights/scheduledQueryRules",
        rules::server_log_alerts::SCHEDULED_QUERY_RULES_API,
        json!([{
            "id": format!(
                "/subscriptions/{SUBSCRIPTION}/resourceGroups/nw-ops/providers/Microsoft.Insights/scheduledQueryRules/nw-server-security-alerts"
            ),
            "name": "nw-server-security-alerts",
            "properties": {
                "enabled": true,
                "scopes": [LAW_ID],
                "evaluationFrequency": "PT5M",
                "windowSize": "PT15M",
                "actions": {
                    "actionGroups": [format!(
                        "/subscriptions/{SUBSCRIPTION}/resourceGroups/nw-ops/providers/Microsoft.Insights/actionGroups/secops"
                    )]
                }
            }
        }]),
    );
    let full_params = configured_params()
        .with_defender_alert_slas("High", "24", None, None, None)
        .with_event_log_min_retention_days(90)
        .with_approved_log_admins(&[ADMIN_PRINCIPAL])
        .with_server_log_alert_rules(&["nw-server-security-alerts"]);
    let full_results = evaluate_all(&full_mock, &full_params, now).await;
    assert_eq!(full_results.len(), rules::RULES.len());
    let extra_e8_rules = [
        rules::DEFENDER_ALERTS_TIMELY_TRIAGE,
        rules::EVENT_LOG_IMMUTABILITY_AND_ACCESS_PROTECTION,
        rules::MONITOR_SERVER_LOG_COLLECTION_AND_ALERTS,
    ];
    for rule in essential_eight::RULES.into_iter().chain(extra_e8_rules) {
        let res = find_rule(&full_results, rule);
        assert_eq!(res.outcome(), Outcome::Passed, "{}", rule.id);
        assert_eq!(res.collection().coverage.state(), CoverageState::Complete);
    }
}

#[tokio::test]
async fn test_1_defender_vulnerability_sla_pass_fail_boundaries_and_insufficient() {
    let now = fixed_now();
    let params = Parameters::default();

    // Boundary PASS: critical exactly at 48h, non-critical internet-facing at 14d, internal at 30d.
    let mut mock = compliant_mock(now);
    mock.list(
        "Microsoft.Security/subAssessments",
        collect::SUB_ASSESSMENTS_API,
        json!([
            {
                "name": "crit-48h",
                "properties": {
                    "status": { "code": "Unhealthy", "severity": "Critical" },
                    "resourceDetails": { "id": VM_PUBLIC_ID },
                    "additionalData": { "patchable": true, "publishedTime": (now - Duration::hours(48)).to_rfc3339() }
                }
            },
            {
                "name": "noncrit-online-14d",
                "properties": {
                    "status": { "code": "Unhealthy", "severity": "Medium" },
                    "resourceDetails": { "id": VM_PUBLIC_ID },
                    "additionalData": { "patchable": true, "publishedTime": (now - Duration::days(14)).to_rfc3339() }
                }
            },
            {
                "name": "noncrit-internal-30d",
                "properties": {
                    "status": { "code": "Unhealthy", "severity": "Low" },
                    "resourceDetails": { "id": VM_INTERNAL_ID },
                    "additionalData": { "patchable": true, "publishedTime": (now - Duration::days(30)).to_rfc3339() }
                }
            }
        ]),
    );
    let res = evaluate_all(&mock, &params, now).await;
    assert_eq!(
        find_rule(&res, essential_eight::DEFENDER_VULNERABILITY_SLA).outcome(),
        Outcome::Passed
    );

    // Boundary FAIL: critical at 48h + 1 second.
    mock.list(
        "Microsoft.Security/subAssessments",
        collect::SUB_ASSESSMENTS_API,
        json!([{
            "name": "crit-overdue",
            "properties": {
                "status": { "code": "Unhealthy", "severity": "Critical" },
                "resourceDetails": { "id": VM_PUBLIC_ID },
                "additionalData": { "patchable": true, "publishedTime": (now - Duration::hours(48) - Duration::seconds(1)).to_rfc3339() }
            }
        }]),
    );
    let res = evaluate_all(&mock, &params, now).await;
    assert_eq!(
        find_rule(&res, essential_eight::DEFENDER_VULNERABILITY_SLA).outcome(),
        Outcome::Failed
    );

    // Boundary FAIL: Update Manager pending patch on internal VM > 30 days.
    let mut mock = compliant_mock(now);
    mock.set_graph(
        "softwarepatches",
        Ok(json!({
            "data": [{
                "id": format!("{VM_INTERNAL_ID}/patchAssessmentResults/latest/softwarePatches/kb-old"),
                "type": "microsoft.compute/virtualmachines/patchassessmentresults/softwarepatches",
                "properties": {
                    "classifications": ["Security"],
                    "publishedDateTime": (now - Duration::days(30) - Duration::seconds(1)).to_rfc3339(),
                    "patchName": "Old Security Update"
                }
            }]
        })),
    );
    let res = evaluate_all(&mock, &params, now).await;
    assert_eq!(
        find_rule(&res, essential_eight::DEFENDER_VULNERABILITY_SLA).outcome(),
        Outcome::Failed
    );

    // INSUFFICIENT: Linux patch with null publishedDateTime.
    let mut mock = compliant_mock(now);
    mock.set_graph(
        "softwarepatches",
        Ok(json!({
            "data": [{
                "id": format!("{VM_INTERNAL_ID}/patchAssessmentResults/latest/softwarePatches/linux-pkg"),
                "type": "microsoft.compute/virtualmachines/patchassessmentresults/softwarepatches",
                "properties": {
                    "classifications": ["Security"],
                    "publishedDateTime": null,
                    "patchName": "openssl"
                }
            }]
        })),
    );
    let res = evaluate_all(&mock, &params, now).await;
    assert_eq!(
        find_rule(&res, essential_eight::DEFENDER_VULNERABILITY_SLA).outcome(),
        Outcome::InsufficientEvidence
    );

    // INSUFFICIENT: Defender Free + no Update Manager data.
    let mut mock = compliant_mock(now);
    mock.list(
        "Microsoft.Security/pricings",
        collect::PRICINGS_API,
        json!([
            { "name": "VirtualMachines", "properties": { "pricingTier": "Free" } },
            { "name": "Containers", "properties": { "pricingTier": "Free" } },
            { "name": "CloudPosture", "properties": { "pricingTier": "Free" } }
        ]),
    );
    mock.list(
        "Microsoft.Security/subAssessments",
        collect::SUB_ASSESSMENTS_API,
        json!([]),
    );
    mock.set_graph("softwarepatches", Ok(json!({ "data": [] })));
    mock.set_graph("patchassessmentresults'", Ok(json!({ "data": [] })));
    let res = evaluate_all(&mock, &params, now).await;
    assert_eq!(
        find_rule(&res, essential_eight::DEFENDER_VULNERABILITY_SLA).outcome(),
        Outcome::InsufficientEvidence
    );

    // INSUFFICIENT with expired token (401 -> SourceUnavailable, NOT MissingPermission).
    let mut mock = compliant_mock(now);
    mock.fail(
        "Microsoft.Security/subAssessments",
        collect::SUB_ASSESSMENTS_API,
        SourceError::CredentialExpired,
    );
    let res = evaluate_all(&mock, &params, now).await;
    let check = find_rule(&res, essential_eight::DEFENDER_VULNERABILITY_SLA);
    assert_eq!(check.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        check.collection().coverage.reasons(),
        [CoverageReason::SourceUnavailable]
    );
}

#[tokio::test]
async fn test_2_backup_vault_rbac_controls_pass_fail_insufficient_and_not_applicable() {
    let now = fixed_now();

    // INSUFFICIENT when approved_backup_admin_principals is unset (default).
    let mock = compliant_mock(now);
    let res = evaluate_all(&mock, &Parameters::default(), now).await;
    assert_eq!(
        find_rule(&res, essential_eight::BACKUP_VAULT_RBAC_CONTROLS).outcome(),
        Outcome::InsufficientEvidence
    );

    // FAIL when unapproved principal holds Owner or custom restore role.
    let mut mock = compliant_mock(now);
    mock.set(
        collect::vault_role_assignments_url(RSV_ID),
        Ok(json!({
            "value": [{
                "name": "unapproved-owner",
                "properties": {
                    "principalId": UNAPPROVED_PRINCIPAL,
                    "principalType": "User",
                    "roleDefinitionId": format!("/subscriptions/{SUBSCRIPTION}/providers/Microsoft.Authorization/roleDefinitions/8e3af657-a8ff-443c-a75c-2fe8c4bcb635"),
                    "scope": format!("/subscriptions/{SUBSCRIPTION}")
                }
            }]
        })),
    );
    let res = evaluate_all(&mock, &configured_params(), now).await;
    assert_eq!(
        find_rule(&res, essential_eight::BACKUP_VAULT_RBAC_CONTROLS).outcome(),
        Outcome::Failed
    );

    // FAIL on custom role granting backup restore action to unapproved principal.
    let custom_role_id = format!(
        "/subscriptions/{SUBSCRIPTION}/providers/Microsoft.Authorization/roleDefinitions/99999999-8888-7777-6666-555555555555"
    );
    let mut mock = compliant_mock(now);
    mock.list(
        "Microsoft.Authorization/roleDefinitions",
        collect::PERMISSIONS_API,
        json!([{
            "id": custom_role_id,
            "name": "99999999-8888-7777-6666-555555555555",
            "properties": {
                "roleName": "Custom Backup Restore",
                "permissions": [{
                    "actions": ["Microsoft.RecoveryServices/Vaults/backupFabrics/protectionContainers/protectedItems/recoveryPoints/restore/action"],
                    "notActions": []
                }]
            }
        }]),
    );
    mock.set(
        collect::vault_role_assignments_url(RSV_ID),
        Ok(json!({
            "value": [{
                "name": "custom-restore",
                "properties": {
                    "principalId": UNAPPROVED_PRINCIPAL,
                    "principalType": "User",
                    "roleDefinitionId": custom_role_id,
                    "scope": RSV_ID
                }
            }]
        })),
    );
    let res = evaluate_all(&mock, &configured_params(), now).await;
    assert_eq!(
        find_rule(&res, essential_eight::BACKUP_VAULT_RBAC_CONTROLS).outcome(),
        Outcome::Failed
    );

    // INSUFFICIENT when assignment targets a Group (cannot expand membership via ARM).
    let mut mock = compliant_mock(now);
    mock.set(
        collect::vault_role_assignments_url(RSV_ID),
        Ok(json!({
            "value": [{
                "name": "group-backup-op",
                "properties": {
                    "principalId": ADMIN_PRINCIPAL,
                    "principalType": "Group",
                    "roleDefinitionId": format!("/subscriptions/{SUBSCRIPTION}/providers/Microsoft.Authorization/roleDefinitions/00c29273-979b-4161-815c-10b084fb9324"),
                    "scope": RSV_ID
                }
            }]
        })),
    );
    let res = evaluate_all(&mock, &configured_params(), now).await;
    assert_eq!(
        find_rule(&res, essential_eight::BACKUP_VAULT_RBAC_CONTROLS).outcome(),
        Outcome::InsufficientEvidence
    );

    // NOT APPLICABLE when no backup vaults exist.
    let mut mock = compliant_mock(now);
    mock.list(
        "Microsoft.RecoveryServices/vaults",
        collect::RECOVERY_SERVICES_API,
        json!([]),
    );
    mock.list(
        "Microsoft.DataProtection/backupVaults",
        collect::DATA_PROTECTION_API,
        json!([]),
    );
    let res = evaluate_all(&mock, &configured_params(), now).await;
    assert_eq!(
        find_rule(&res, essential_eight::BACKUP_VAULT_RBAC_CONTROLS).outcome(),
        Outcome::NotApplicable
    );
}

#[tokio::test]
async fn test_3_machine_config_windows_hardening_pass_fail_insufficient_and_not_applicable() {
    let now = fixed_now();

    // INSUFFICIENT when required_machine_config_packages is unset (default).
    let mock = compliant_mock(now);
    let res = evaluate_all(&mock, &Parameters::default(), now).await;
    assert_eq!(
        find_rule(&res, essential_eight::MACHINE_CONFIG_WINDOWS_HARDENING).outcome(),
        Outcome::InsufficientEvidence
    );

    // FAIL when a VM reports NonCompliant.
    let mut mock = compliant_mock(now);
    mock.list(
        "Microsoft.GuestConfiguration/guestConfigurationAssignments",
        collect::GUEST_CONFIG_API,
        json!([
            {
                "name": "e8-app-control",
                "properties": {
                    "targetResourceId": VM_PUBLIC_ID,
                    "complianceStatus": "NonCompliant",
                    "guestConfiguration": { "name": "e8-app-control", "assignmentType": "ApplyAndMonitor" }
                }
            }
        ]),
    );
    let res = evaluate_all(&mock, &configured_params(), now).await;
    assert_eq!(
        find_rule(&res, essential_eight::MACHINE_CONFIG_WINDOWS_HARDENING).outcome(),
        Outcome::Failed
    );

    // INSUFFICIENT when assignment reports Pending.
    let mut mock = compliant_mock(now);
    mock.list(
        "Microsoft.GuestConfiguration/guestConfigurationAssignments",
        collect::GUEST_CONFIG_API,
        json!([
            { "name": "e8-app-control", "properties": { "targetResourceId": VM_PUBLIC_ID, "complianceStatus": "Pending", "guestConfiguration": { "name": "e8-app-control" } } },
            { "name": "e8-windows-hardening", "properties": { "targetResourceId": VM_PUBLIC_ID, "complianceStatus": "Compliant", "guestConfiguration": { "name": "e8-windows-hardening" } } },
            { "name": "e8-app-control", "properties": { "targetResourceId": VM_INTERNAL_ID, "complianceStatus": "Compliant", "guestConfiguration": { "name": "e8-app-control" } } },
            { "name": "e8-windows-hardening", "properties": { "targetResourceId": VM_INTERNAL_ID, "complianceStatus": "Compliant", "guestConfiguration": { "name": "e8-windows-hardening" } } }
        ]),
    );
    let res = evaluate_all(&mock, &configured_params(), now).await;
    assert_eq!(
        find_rule(&res, essential_eight::MACHINE_CONFIG_WINDOWS_HARDENING).outcome(),
        Outcome::InsufficientEvidence
    );

    // NOT APPLICABLE when no VMs exist.
    let mut mock = compliant_mock(now);
    mock.list(
        "Microsoft.Compute/virtualMachines",
        collect::COMPUTE_API,
        json!([]),
    );
    let res = evaluate_all(&mock, &configured_params(), now).await;
    assert_eq!(
        find_rule(&res, essential_eight::MACHINE_CONFIG_WINDOWS_HARDENING).outcome(),
        Outcome::NotApplicable
    );
}

#[tokio::test]
async fn test_4_defender_vulnerability_scanning_coverage_pass_fail_and_insufficient() {
    let now = fixed_now();
    let params = Parameters::default();

    // FAIL when a scanner-enablement assessment is Unhealthy.
    let mut mock = compliant_mock(now);
    mock.list(
        "Microsoft.Security/assessments",
        collect::ASSESSMENTS_API,
        json!([{
            "name": "va-vm",
            "properties": {
                "displayName": "Machines should have a vulnerability assessment solution",
                "status": { "code": "Unhealthy" }
            }
        }]),
    );
    let res = evaluate_all(&mock, &params, now).await;
    assert_eq!(
        find_rule(
            &res,
            essential_eight::DEFENDER_VULNERABILITY_SCANNING_COVERAGE
        )
        .outcome(),
        Outcome::Failed
    );

    // FAIL when internet-facing VM Update Manager scan is > 24h old and Defender VM plan is Free.
    let mut mock = compliant_mock(now);
    mock.list(
        "Microsoft.Security/pricings",
        collect::PRICINGS_API,
        json!([
            { "name": "VirtualMachines", "properties": { "pricingTier": "Free" } },
            { "name": "Containers", "properties": { "pricingTier": "Free" } },
            { "name": "CloudPosture", "properties": { "pricingTier": "Free" } }
        ]),
    );
    mock.set_graph(
        "patchassessmentresults'",
        Ok(json!({
            "data": [
                {
                    "id": format!("{VM_PUBLIC_ID}/patchAssessmentResults/latest"),
                    "type": "microsoft.compute/virtualmachines/patchassessmentresults",
                    "properties": { "lastModifiedDateTime": (now - Duration::hours(24) - Duration::seconds(1)).to_rfc3339() }
                },
                {
                    "id": format!("{VM_INTERNAL_ID}/patchAssessmentResults/latest"),
                    "type": "microsoft.compute/virtualmachines/patchassessmentresults",
                    "properties": { "lastModifiedDateTime": (now - Duration::days(2)).to_rfc3339() }
                }
            ]
        })),
    );
    let res = evaluate_all(&mock, &params, now).await;
    assert_eq!(
        find_rule(
            &res,
            essential_eight::DEFENDER_VULNERABILITY_SCANNING_COVERAGE
        )
        .outcome(),
        Outcome::Failed
    );

    // INSUFFICIENT when all Defender plans are Free and no Update Manager scans exist.
    mock.set_graph("patchassessmentresults'", Ok(json!({ "data": [] })));
    let res = evaluate_all(&mock, &params, now).await;
    assert_eq!(
        find_rule(
            &res,
            essential_eight::DEFENDER_VULNERABILITY_SCANNING_COVERAGE
        )
        .outcome(),
        Outcome::InsufficientEvidence
    );
}

#[tokio::test]
async fn test_5_monitor_dcr_windows_event_logging_pass_fail_insufficient_and_not_applicable() {
    let now = fixed_now();
    let params = Parameters::default();

    // FAIL when XPath restricts AppLocker/CodeIntegrity to Error/Warning only (dropping allowed events).
    let mut mock = compliant_mock(now);
    mock.list(
        "Microsoft.Insights/dataCollectionRules",
        collect::MONITOR_DCR_API,
        json!([{
            "id": DCR_ID,
            "name": "nw-e8-dcr",
            "properties": {
                "dataSources": {
                    "windowsEventLogs": [{
                        "name": "e8-events",
                        "streams": ["Microsoft-Event"],
                        "xPathQueries": [
                            "Microsoft-Windows-CodeIntegrity/Operational!*[System[(Level=1 or Level=2 or Level=3)]]",
                            "Microsoft-Windows-AppLocker/EXE and DLL!*[System[(Level=2)]]",
                            "Microsoft-Windows-AppLocker/MSI and Script!*",
                            "Microsoft-Windows-AppLocker/Packaged app-Execution!*",
                            "Microsoft-Windows-PowerShell/Operational!*",
                            "Security!*[System[(EventID=4688)]]"
                        ]
                    }]
                },
                "destinations": {
                    "logAnalytics": [{ "name": "central-law", "workspaceResourceId": LAW_ID }]
                },
                "dataFlows": [{ "streams": ["Microsoft-Event"], "destinations": ["central-law"] }]
            }
        }]),
    );
    let res = evaluate_all(&mock, &params, now).await;
    assert_eq!(
        find_rule(&res, essential_eight::MONITOR_DCR_WINDOWS_EVENT_LOGGING).outcome(),
        Outcome::Failed
    );

    // INSUFFICIENT when association points to a DCR not in subscription listing.
    let mut mock = compliant_mock(now);
    mock.list(
        "Microsoft.Insights/dataCollectionRules",
        collect::MONITOR_DCR_API,
        json!([]),
    );
    let res = evaluate_all(&mock, &params, now).await;
    assert_eq!(
        find_rule(&res, essential_eight::MONITOR_DCR_WINDOWS_EVENT_LOGGING).outcome(),
        Outcome::InsufficientEvidence
    );

    // NOT APPLICABLE when there are no Windows VMs.
    let mut mock = compliant_mock(now);
    mock.list(
        "Microsoft.Compute/virtualMachines",
        collect::COMPUTE_API,
        json!([{
            "id": VM_INTERNAL_ID,
            "name": "nw-linux-01",
            "properties": { "storageProfile": { "osDisk": { "osType": "Linux" } } }
        }]),
    );
    let res = evaluate_all(&mock, &params, now).await;
    assert_eq!(
        find_rule(&res, essential_eight::MONITOR_DCR_WINDOWS_EVENT_LOGGING).outcome(),
        Outcome::NotApplicable
    );
}

#[tokio::test]
async fn test_6_vm_os_version_and_eol_pass_fail_insufficient_and_not_applicable() {
    let now = fixed_now();

    // PASS when support_date_overrides is unset (uses shipped lifecycle catalog).
    let mock = compliant_mock(now);
    let res = evaluate_all(&mock, &Parameters::default(), now).await;
    assert_eq!(
        find_rule(&res, essential_eight::VM_OS_VERSION_AND_EOL).outcome(),
        Outcome::Passed
    );

    // FAIL when a running VM reports Windows Server 2012 R2 (EOL / older than N-1).
    let mut mock = compliant_mock(now);
    mock.set(
        format!(
            "{RESOURCE_MANAGER}{VM_INTERNAL_ID}/instanceView?api-version={}",
            collect::COMPUTE_API
        ),
        Ok(json!({
            "osName": "Windows Server 2012 R2 Datacenter",
            "osVersion": "6.3.9600",
            "statuses": [{ "code": "PowerState/running" }]
        })),
    );
    let res = evaluate_all(&mock, &configured_params(), now).await;
    assert_eq!(
        find_rule(&res, essential_eight::VM_OS_VERSION_AND_EOL).outcome(),
        Outcome::Failed
    );

    // INSUFFICIENT when running VM guest agent omits osName/osVersion and has no imageReference.
    let mut mock = compliant_mock(now);
    mock.list(
        "Microsoft.Compute/virtualMachines",
        collect::COMPUTE_API,
        json!([{ "id": VM_INTERNAL_ID, "name": "nw-custom-01", "properties": {} }]),
    );
    mock.set(
        format!(
            "{RESOURCE_MANAGER}{VM_INTERNAL_ID}/instanceView?api-version={}",
            collect::COMPUTE_API
        ),
        Ok(json!({ "statuses": [{ "code": "PowerState/running" }] })),
    );
    let res = evaluate_all(&mock, &configured_params(), now).await;
    assert_eq!(
        find_rule(&res, essential_eight::VM_OS_VERSION_AND_EOL).outcome(),
        Outcome::InsufficientEvidence
    );

    // NOT APPLICABLE when no VMs exist.
    let mut mock = compliant_mock(now);
    mock.list(
        "Microsoft.Compute/virtualMachines",
        collect::COMPUTE_API,
        json!([]),
    );
    let res = evaluate_all(&mock, &configured_params(), now).await;
    assert_eq!(
        find_rule(&res, essential_eight::VM_OS_VERSION_AND_EOL).outcome(),
        Outcome::NotApplicable
    );
}

#[tokio::test]
async fn test_7_backup_coverage_and_jobs_pass_fail_insufficient_and_not_applicable() {
    let now = fixed_now();

    // INSUFFICIENT when retention/freshness parameters are unset (ISM-1511 gives no number).
    let mock = compliant_mock(now);
    let res = evaluate_all(&mock, &Parameters::default(), now).await;
    assert_eq!(
        find_rule(&res, essential_eight::BACKUP_COVERAGE_AND_JOBS).outcome(),
        Outcome::InsufficientEvidence
    );

    // FAIL when a VM has no backup protection at all (even when parameters are unset!).
    let mut mock = compliant_mock(now);
    mock.set(
        format!(
            "{RESOURCE_MANAGER}{RSV_ID}/backupProtectedItems?api-version={}",
            collect::RECOVERY_SERVICES_API
        ),
        Ok(json!({ "value": [] })),
    );
    let res = evaluate_all(&mock, &Parameters::default(), now).await;
    assert_eq!(
        find_rule(&res, essential_eight::BACKUP_COVERAGE_AND_JOBS).outcome(),
        Outcome::Failed
    );

    // FAIL when backup policy retention is shorter than required minimum (7d < 30d).
    let mut mock = compliant_mock(now);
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
                        "dailySchedule": { "retentionDuration": { "count": 7, "durationType": "Days" } }
                    }
                }
            }]
        })),
    );
    let res = evaluate_all(&mock, &configured_params(), now).await;
    assert_eq!(
        find_rule(&res, essential_eight::BACKUP_COVERAGE_AND_JOBS).outcome(),
        Outcome::Failed
    );

    // NOT APPLICABLE when subscription has no VMs and no backup vaults.
    let mut mock = compliant_mock(now);
    mock.list(
        "Microsoft.Compute/virtualMachines",
        collect::COMPUTE_API,
        json!([]),
    );
    mock.list(
        "Microsoft.RecoveryServices/vaults",
        collect::RECOVERY_SERVICES_API,
        json!([]),
    );
    mock.list(
        "Microsoft.DataProtection/backupVaults",
        collect::DATA_PROTECTION_API,
        json!([]),
    );
    let res = evaluate_all(&mock, &configured_params(), now).await;
    assert_eq!(
        find_rule(&res, essential_eight::BACKUP_COVERAGE_AND_JOBS).outcome(),
        Outcome::NotApplicable
    );
}

#[tokio::test]
async fn test_8_backup_restore_jobs_pass_fail_insufficient_and_not_applicable() {
    let now = fixed_now();

    // INSUFFICIENT when restore-test interval is unset (ISM-1515 gives no number).
    let mock = compliant_mock(now);
    let res = evaluate_all(&mock, &Parameters::default(), now).await;
    assert_eq!(
        find_rule(&res, essential_eight::BACKUP_RESTORE_JOBS).outcome(),
        Outcome::InsufficientEvidence
    );

    // FAIL when active vault has only a Failed Restore job in the interval.
    let mut mock = compliant_mock(now);
    mock.set(
        collect::recovery_restore_jobs_url(RSV_ID, Some((now - Duration::days(30), now))),
        Ok(json!({
            "value": [{
                "name": "restore-failed",
                "properties": {
                    "operation": "Restore",
                    "status": "Failed",
                    "startTime": (now - Duration::hours(3)).to_rfc3339(),
                    "endTime": (now - Duration::hours(2)).to_rfc3339()
                }
            }]
        })),
    );
    let res = evaluate_all(&mock, &configured_params(), now).await;
    assert_eq!(
        find_rule(&res, essential_eight::BACKUP_RESTORE_JOBS).outcome(),
        Outcome::Failed
    );

    // INSUFFICIENT when interval exceeds vault job history window and zero Restore jobs returned.
    let mut mock = compliant_mock(now);
    mock.set(
        collect::recovery_restore_jobs_url(RSV_ID, Some((now - Duration::days(90), now))),
        Ok(json!({ "value": [] })),
    );
    mock.set(
        collect::recovery_restore_jobs_url(RSV_ID, Some((now - Duration::days(30), now))),
        Ok(json!({ "value": [] })),
    );
    let longer_interval = configured_params()
        .with_backup_restore_test_interval_days(90)
        .with_backup_job_history_days(30);
    let res = evaluate_all(&mock, &longer_interval, now).await;
    assert_eq!(
        find_rule(&res, essential_eight::BACKUP_RESTORE_JOBS).outcome(),
        Outcome::InsufficientEvidence
    );

    // FAIL when interval fits inside vault job history window and zero Restore jobs exist.
    let res = evaluate_all(&mock, &configured_params(), now).await;
    assert_eq!(
        find_rule(&res, essential_eight::BACKUP_RESTORE_JOBS).outcome(),
        Outcome::Failed
    );

    // NOT APPLICABLE when no vaults hold protected items.
    let mut mock = compliant_mock(now);
    mock.set(
        format!(
            "{RESOURCE_MANAGER}{RSV_ID}/backupProtectedItems?api-version={}",
            collect::RECOVERY_SERVICES_API
        ),
        Ok(json!({ "value": [] })),
    );
    mock.set(
        format!(
            "{RESOURCE_MANAGER}{DPV_ID}/backupInstances?api-version={}",
            collect::DATA_PROTECTION_API
        ),
        Ok(json!({ "value": [] })),
    );
    let res = evaluate_all(&mock, &configured_params(), now).await;
    assert_eq!(
        find_rule(&res, essential_eight::BACKUP_RESTORE_JOBS).outcome(),
        Outcome::NotApplicable
    );
}

#[tokio::test]
async fn test_9_backup_vault_immutability_lock_pass_fail_and_insufficient() {
    let now = fixed_now();

    // INSUFFICIENT when require_backup_mua is unset (no default), naming the setting & Settings page.
    let mock = compliant_mock(now);
    let res = evaluate_all(&mock, &Parameters::default(), now).await;
    let unset_immut = find_rule(&res, essential_eight::BACKUP_VAULT_IMMUTABILITY_LOCK);
    assert_eq!(unset_immut.outcome(), Outcome::InsufficientEvidence);
    assert!(
        unset_immut
            .observations()
            .iter()
            .any(|obs| obs.detail.contains("require_backup_mua")
                && obs.detail.contains("Settings page")),
        "expected missing require_backup_mua observation; got: {:?}",
        unset_immut.observations()
    );

    // PASS when require_backup_mua is explicitly set to false.
    let mua_false = EssentialEightSettings::defaults().with_require_backup_mua(false);
    let res = evaluate_all(&mock, &mua_false, now).await;
    assert_eq!(
        find_rule(&res, essential_eight::BACKUP_VAULT_IMMUTABILITY_LOCK).outcome(),
        Outcome::Passed
    );

    // FAIL when immutability is Unlocked (reversible by Backup Administrator).
    let mut mock = compliant_mock(now);
    mock.list(
        "Microsoft.RecoveryServices/vaults",
        collect::RECOVERY_SERVICES_API,
        json!([{
            "id": RSV_ID,
            "name": "nw-rsv",
            "properties": {
                "securitySettings": {
                    "immutabilitySettings": { "state": "Unlocked" },
                    "softDeleteSettings": { "softDeleteState": "AlwaysON" }
                }
            }
        }]),
    );
    let res = evaluate_all(&mock, &Parameters::default(), now).await;
    assert_eq!(
        find_rule(&res, essential_eight::BACKUP_VAULT_IMMUTABILITY_LOCK).outcome(),
        Outcome::Failed
    );

    // FAIL when Data Protection vault softDeleteSettings.state is On instead of AlwaysOn.
    let mut mock = compliant_mock(now);
    mock.list(
        "Microsoft.DataProtection/backupVaults",
        collect::DATA_PROTECTION_API,
        json!([{
            "id": DPV_ID,
            "name": "nw-dpv",
            "properties": {
                "securitySettings": {
                    "immutabilitySettings": { "state": "Locked" },
                    "softDeleteSettings": { "state": "On" }
                }
            }
        }]),
    );
    let res = evaluate_all(&mock, &Parameters::default(), now).await;
    assert_eq!(
        find_rule(&res, essential_eight::BACKUP_VAULT_IMMUTABILITY_LOCK).outcome(),
        Outcome::Failed
    );

    // FAIL when require_backup_mua is true and Resource Guard proxy is missing.
    let mut mock = compliant_mock(now);
    mock.set(
        format!(
            "{RESOURCE_MANAGER}{RSV_ID}/backupResourceGuardProxies?api-version={}",
            collect::RECOVERY_SERVICES_API
        ),
        Ok(json!({ "value": [] })),
    );
    let mua_params = EssentialEightSettings::defaults().with_require_backup_mua(true);
    let res = evaluate_all(&mock, &mua_params, now).await;
    assert_eq!(
        find_rule(&res, essential_eight::BACKUP_VAULT_IMMUTABILITY_LOCK).outcome(),
        Outcome::Failed
    );

    // INSUFFICIENT when no backup vaults exist.
    let mut mock = compliant_mock(now);
    mock.list(
        "Microsoft.RecoveryServices/vaults",
        collect::RECOVERY_SERVICES_API,
        json!([]),
    );
    mock.list(
        "Microsoft.DataProtection/backupVaults",
        collect::DATA_PROTECTION_API,
        json!([]),
    );
    let res = evaluate_all(&mock, &Parameters::default(), now).await;
    assert_eq!(
        find_rule(&res, essential_eight::BACKUP_VAULT_IMMUTABILITY_LOCK).outcome(),
        Outcome::InsufficientEvidence
    );
}

#[tokio::test]
async fn test_10_backup_vault_security_and_resilience_pass_fail_and_insufficient() {
    let now = fixed_now();

    // INSUFFICIENT when resilience parameters are unset (ISM-1811 gives no fixed number/tier).
    let mock = compliant_mock(now);
    let res = evaluate_all(&mock, &Parameters::default(), now).await;
    assert_eq!(
        find_rule(&res, essential_eight::BACKUP_VAULT_SECURITY_AND_RESILIENCE).outcome(),
        Outcome::InsufficientEvidence
    );

    // FAIL when vault uses LocallyRedundant storage when GeoRedundant is required.
    let mut mock = compliant_mock(now);
    mock.list(
        "Microsoft.RecoveryServices/vaults",
        collect::RECOVERY_SERVICES_API,
        json!([{
            "id": RSV_ID,
            "name": "nw-rsv",
            "properties": {
                "redundancySettings": {
                    "standardTierStorageRedundancy": "LocallyRedundant",
                    "crossRegionRestore": "Disabled"
                },
                "securitySettings": {
                    "immutabilitySettings": { "state": "Unlocked" },
                    "softDeleteSettings": { "softDeleteState": "On", "softDeleteRetentionPeriodInDays": 14 }
                }
            }
        }]),
    );
    let res = evaluate_all(&mock, &configured_params(), now).await;
    assert_eq!(
        find_rule(&res, essential_eight::BACKUP_VAULT_SECURITY_AND_RESILIENCE).outcome(),
        Outcome::Failed
    );

    // FAIL when soft delete is Off (even with default unset parameters).
    let mut mock = compliant_mock(now);
    mock.list(
        "Microsoft.DataProtection/backupVaults",
        collect::DATA_PROTECTION_API,
        json!([{
            "id": DPV_ID,
            "name": "nw-dpv",
            "properties": {
                "storageSettings": [{ "type": "GeoRedundant" }],
                "featureSettings": { "crossRegionRestoreSettings": { "state": "Enabled" } },
                "securitySettings": {
                    "immutabilitySettings": { "state": "Locked" },
                    "softDeleteSettings": { "state": "Off", "retentionDurationInDays": 0 }
                }
            }
        }]),
    );
    let res = evaluate_all(&mock, &Parameters::default(), now).await;
    assert_eq!(
        find_rule(&res, essential_eight::BACKUP_VAULT_SECURITY_AND_RESILIENCE).outcome(),
        Outcome::Failed
    );
}

#[tokio::test]
async fn test_11_unsupported_online_service_runtimes_pass_fail_insufficient_and_not_applicable() {
    let now = fixed_now();

    // PASS when support_date_overrides is unset (uses shipped lifecycle catalog).
    let mock = compliant_mock(now);
    let res = evaluate_all(&mock, &Parameters::default(), now).await;
    assert_eq!(
        find_rule(&res, essential_eight::UNSUPPORTED_ONLINE_SERVICE_RUNTIMES).outcome(),
        Outcome::Passed
    );

    // FAIL when an App Service runs an unsupported runtime stack.
    let mut mock = compliant_mock(now);
    mock.set(
        format!(
            "{RESOURCE_MANAGER}{WEBAPP_ID}/config/web?api-version={}",
            collect::WEB_APPS_API
        ),
        Ok(json!({ "name": "web", "properties": { "linuxFxVersion": "NODE|18-lts" } })),
    );
    let res = evaluate_all(&mock, &configured_params(), now).await;
    assert_eq!(
        find_rule(&res, essential_eight::UNSUPPORTED_ONLINE_SERVICE_RUNTIMES).outcome(),
        Outcome::Failed
    );

    // FAIL when AKS runs an unsupported Kubernetes version (1.32 ended 2026-03-31).
    let mut mock = compliant_mock(now);
    mock.list(
        "Microsoft.ContainerService/managedClusters",
        collect::AKS_API,
        json!([{ "id": AKS_ID, "name": "nw-aks", "properties": { "currentKubernetesVersion": "1.32.9" } }]),
    );
    let res = evaluate_all(&mock, &configured_params(), now).await;
    assert_eq!(
        find_rule(&res, essential_eight::UNSUPPORTED_ONLINE_SERVICE_RUNTIMES).outcome(),
        Outcome::Failed
    );

    // FAIL when Defender EOL assessment is Unhealthy (even if operator runtime list is unset!).
    let mut mock = compliant_mock(now);
    mock.list(
        "Microsoft.Security/assessments",
        collect::ASSESSMENTS_API,
        json!([{
            "name": "eol-aks",
            "properties": {
                "displayName": "Kubernetes clusters should run a supported version",
                "status": { "code": "Unhealthy" }
            }
        }]),
    );
    let res = evaluate_all(&mock, &Parameters::default(), now).await;
    assert_eq!(
        find_rule(&res, essential_eight::UNSUPPORTED_ONLINE_SERVICE_RUNTIMES).outcome(),
        Outcome::Failed
    );

    // NOT APPLICABLE when no App Service apps, no AKS clusters, and no Unhealthy EOL assessments.
    let mut mock = compliant_mock(now);
    mock.list("Microsoft.Web/sites", collect::WEB_APPS_API, json!([]));
    mock.list(
        "Microsoft.ContainerService/managedClusters",
        collect::AKS_API,
        json!([]),
    );
    let res = evaluate_all(&mock, &configured_params(), now).await;
    assert_eq!(
        find_rule(&res, essential_eight::UNSUPPORTED_ONLINE_SERVICE_RUNTIMES).outcome(),
        Outcome::NotApplicable
    );
}

#[tokio::test]
async fn resource_graph_repeated_skip_token_records_pagination_gap_and_keeps_observed_failure() {
    let now = fixed_now();
    let params = Parameters::default();

    // Repeated $skipToken with compliant first page => InsufficientEvidence + PaginationGap.
    let mut mock = compliant_mock(now);
    mock.set_graph(
        "softwarepatches",
        Ok(json!({
            "data": [{
                "id": format!("{VM_PUBLIC_ID}/patchAssessmentResults/latest/softwarePatches/kb-ok"),
                "type": "microsoft.compute/virtualmachines/patchassessmentresults/softwarepatches",
                "properties": {
                    "classifications": ["Security"],
                    "publishedDateTime": (now - Duration::hours(2)).to_rfc3339(),
                    "patchName": "Fresh Patch"
                }
            }],
            "$skipToken": "page-2"
        })),
    );
    mock.set_graph(
        "page-2",
        Ok(json!({
            "data": [],
            "$skipToken": "page-2"
        })),
    );
    let res = evaluate_all(&mock, &params, now).await;
    let check = find_rule(&res, essential_eight::DEFENDER_VULNERABILITY_SLA);
    assert_eq!(check.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(check.collection().coverage.state(), CoverageState::Partial);
    assert_eq!(
        check.collection().coverage.reasons(),
        [CoverageReason::PaginationGap]
    );

    // A failure observed on page 1 stays Failed even when page 2 hits a pagination gap.
    mock.set_graph(
        "softwarepatches",
        Ok(json!({
            "data": [{
                "id": format!("{VM_PUBLIC_ID}/patchAssessmentResults/latest/softwarePatches/kb-overdue"),
                "type": "microsoft.compute/virtualmachines/patchassessmentresults/softwarepatches",
                "properties": {
                    "classifications": ["Critical"],
                    "publishedDateTime": (now - Duration::hours(72)).to_rfc3339(),
                    "patchName": "Overdue Critical Patch"
                }
            }],
            "$skipToken": "page-2"
        })),
    );
    let res = evaluate_all(&mock, &params, now).await;
    let check = find_rule(&res, essential_eight::DEFENDER_VULNERABILITY_SLA);
    assert_eq!(check.outcome(), Outcome::Failed);
    assert_eq!(
        check.collection().coverage.reasons(),
        [CoverageReason::PaginationGap]
    );
}

#[tokio::test]
async fn read_gaps_in_machine_config_scanning_and_sla_record_insufficient_never_false_failed() {
    let now = fixed_now();

    // Defect #1: guestConfigurationAssignments read gap => InsufficientEvidence (never Failed).
    let mut mock = compliant_mock(now);
    mock.fail(
        "Microsoft.GuestConfiguration/guestConfigurationAssignments",
        collect::GUEST_CONFIG_API,
        SourceError::PermissionDenied,
    );
    let res = evaluate_all(&mock, &configured_params(), now).await;
    let mc = find_rule(&res, essential_eight::MACHINE_CONFIG_WINDOWS_HARDENING);
    assert_eq!(mc.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        mc.collection().coverage.reasons(),
        [CoverageReason::MissingPermission]
    );

    // Defect #2: patch_assessment_results read gap with Free Defender => InsufficientEvidence.
    let mut mock = compliant_mock(now);
    mock.list(
        "Microsoft.Security/pricings",
        collect::PRICINGS_API,
        json!([
            { "name": "VirtualMachines", "properties": { "pricingTier": "Free" } },
            { "name": "Containers", "properties": { "pricingTier": "Standard" } }
        ]),
    );
    mock.set_graph(
        "patchassessmentresults'",
        Err(SourceError::PermissionDenied),
    );
    let res = evaluate_all(&mock, &Parameters::default(), now).await;
    let scan = find_rule(
        &res,
        essential_eight::DEFENDER_VULNERABILITY_SCANNING_COVERAGE,
    );
    assert_eq!(scan.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        scan.collection().coverage.reasons(),
        [CoverageReason::MissingPermission]
    );

    // Defect #6: patch_assessment_results read gap propagates to DEFENDER_VULNERABILITY_SLA.
    let sla = find_rule(&res, essential_eight::DEFENDER_VULNERABILITY_SLA);
    assert_eq!(sla.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        sla.collection().coverage.reasons(),
        [CoverageReason::MissingPermission]
    );
}

#[tokio::test]
async fn custom_backup_delete_and_ilr_roles_fail_rbac_controls_while_read_only_passes() {
    let now = fixed_now();
    let custom_role_id = format!(
        "/subscriptions/{SUBSCRIPTION}/providers/Microsoft.Authorization/roleDefinitions/99999999-8888-7777-6666-555555555555"
    );

    // Defect #3: custom roles with protectedItems/delete, ILR action, backupPolicies/write, or
    // Data Protection backupInstances/delete must all fail when assigned to unapproved principals.
    for action in [
        "Microsoft.RecoveryServices/Vaults/backupFabrics/protectionContainers/protectedItems/delete",
        "Microsoft.RecoveryServices/Vaults/backupFabrics/protectionContainers/protectedItems/recoveryPoints/provisionItemLevelRecoveryAccess/action",
        "Microsoft.RecoveryServices/Vaults/backupPolicies/write",
        "Microsoft.DataProtection/backupVaults/backupInstances/delete",
    ] {
        let mut mock = compliant_mock(now);
        mock.list(
            "Microsoft.Authorization/roleDefinitions",
            collect::PERMISSIONS_API,
            json!([{
                "id": custom_role_id,
                "name": "99999999-8888-7777-6666-555555555555",
                "properties": {
                    "roleName": "Custom Backup Privilege",
                    "permissions": [{ "actions": [action], "notActions": [] }]
                }
            }]),
        );
        mock.set(
            collect::vault_role_assignments_url(RSV_ID),
            Ok(json!({
                "value": [{
                    "name": "custom-priv",
                    "properties": {
                        "principalId": UNAPPROVED_PRINCIPAL,
                        "principalType": "User",
                        "roleDefinitionId": custom_role_id,
                        "scope": RSV_ID
                    }
                }]
            })),
        );
        let res = evaluate_all(&mock, &configured_params(), now).await;
        assert_eq!(
            find_rule(&res, essential_eight::BACKUP_VAULT_RBAC_CONTROLS).outcome(),
            Outcome::Failed,
            "custom backup action must fail: {action}"
        );
    }

    // A custom strictly read-only backup role passes.
    let mut mock = compliant_mock(now);
    mock.list(
        "Microsoft.Authorization/roleDefinitions",
        collect::PERMISSIONS_API,
        json!([{
            "id": custom_role_id,
            "name": "99999999-8888-7777-6666-555555555555",
            "properties": {
                "roleName": "Custom Backup Auditor",
                "permissions": [{
                    "actions": ["Microsoft.RecoveryServices/Vaults/backupPolicies/read"],
                    "notActions": []
                }]
            }
        }]),
    );
    mock.set(
        collect::vault_role_assignments_url(RSV_ID),
        Ok(json!({
            "value": [{
                "name": "custom-ro",
                "properties": {
                    "principalId": UNAPPROVED_PRINCIPAL,
                    "principalType": "User",
                    "roleDefinitionId": custom_role_id,
                    "scope": RSV_ID
                }
            }]
        })),
    );
    let res = evaluate_all(&mock, &configured_params(), now).await;
    assert_eq!(
        find_rule(&res, essential_eight::BACKUP_VAULT_RBAC_CONTROLS).outcome(),
        Outcome::Passed
    );
}

#[tokio::test]
async fn dcr_xpath_rejects_blocked_only_negated_or_substring_event_ids_and_checks_transcripts() {
    let now = fixed_now();
    let params = Parameters::default();

    let dcr_with = |app_xpath: &str, sec_xpath: &str, with_log_files: bool| {
        let mut data_sources = json!({
            "windowsEventLogs": [{
                "name": "e8-events",
                "streams": ["Microsoft-Event"],
                "xPathQueries": [
                    app_xpath,
                    "Microsoft-Windows-AppLocker/EXE and DLL!*",
                    "Microsoft-Windows-AppLocker/MSI and Script!*",
                    "Microsoft-Windows-AppLocker/Packaged app-Execution!*",
                    "Microsoft-Windows-PowerShell/Operational!*",
                    sec_xpath
                ]
            }]
        });
        let mut flows =
            vec![json!({ "streams": ["Microsoft-Event"], "destinations": ["central-law"] })];
        if with_log_files {
            data_sources["logFiles"] = json!([{
                "name": "powershell-transcripts",
                "streams": ["Custom-PowerShellTranscripts_CL"],
                "filePatterns": ["C:\\ProgramData\\PowerShellTranscripts\\*.txt"]
            }]);
            flows.push(json!({
                "streams": ["Custom-PowerShellTranscripts_CL"],
                "destinations": ["central-law"]
            }));
        }
        json!([{
            "id": DCR_ID,
            "name": "nw-e8-dcr",
            "properties": {
                "dataSources": data_sources,
                "destinations": {
                    "logAnalytics": [{ "name": "central-law", "workspaceResourceId": LAW_ID }]
                },
                "dataFlows": flows
            }
        }])
    };

    // Blocked-only EventID filter on CodeIntegrity/AppLocker must FAIL (drops allowed events).
    let mut mock = compliant_mock(now);
    mock.list(
        "Microsoft.Insights/dataCollectionRules",
        collect::MONITOR_DCR_API,
        dcr_with(
            "Microsoft-Windows-CodeIntegrity/Operational!*[System[(EventID=8004)]]",
            "Security!*[System[(EventID=4688)]]",
            true,
        ),
    );
    let res = evaluate_all(&mock, &params, now).await;
    assert_eq!(
        find_rule(&res, essential_eight::MONITOR_DCR_WINDOWS_EVENT_LOGGING).outcome(),
        Outcome::Failed
    );

    // Negated or substring EventID on Security channel (EventID!=4688, EventID=14688) must FAIL.
    for bad_sec in [
        "Security!*[System[(EventID!=4688)]]",
        "Security!*[System[(EventID=14688)]]",
        "Security!*[System[not(EventID=4688)]]",
    ] {
        let mut mock = compliant_mock(now);
        mock.list(
            "Microsoft.Insights/dataCollectionRules",
            collect::MONITOR_DCR_API,
            dcr_with(
                "Microsoft-Windows-CodeIntegrity/Operational!*",
                bad_sec,
                true,
            ),
        );
        let res = evaluate_all(&mock, &params, now).await;
        assert_eq!(
            find_rule(&res, essential_eight::MONITOR_DCR_WINDOWS_EVENT_LOGGING).outcome(),
            Outcome::Failed,
            "bad Security XPath must fail: {bad_sec}"
        );
    }

    // Windows Event Log channels complete without logFiles transcript forwarding => InsufficientEvidence.
    let mut mock = compliant_mock(now);
    mock.list(
        "Microsoft.Insights/dataCollectionRules",
        collect::MONITOR_DCR_API,
        dcr_with(
            "Microsoft-Windows-CodeIntegrity/Operational!*",
            "Security!*[System[(EventID=4688)]]",
            false,
        ),
    );
    let res = evaluate_all(&mock, &params, now).await;
    assert_eq!(
        find_rule(&res, essential_eight::MONITOR_DCR_WINDOWS_EVENT_LOGGING).outcome(),
        Outcome::InsufficientEvidence
    );
}

#[tokio::test]
async fn vm_os_instance_view_error_stays_insufficient_and_release_matching_is_boundary_safe() {
    let now = fixed_now();

    // Defect #5a: instanceView 403 error must NOT fall back to stale imageReference and fail.
    let mut mock = compliant_mock(now);
    mock.set(
        format!(
            "{RESOURCE_MANAGER}{VM_INTERNAL_ID}/instanceView?api-version={}",
            collect::COMPUTE_API
        ),
        Err(SourceError::PermissionDenied),
    );
    let res = evaluate_all(&mock, &configured_params(), now).await;
    let check = find_rule(&res, essential_eight::VM_OS_VERSION_AND_EOL);
    assert_eq!(check.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        check.collection().coverage.reasons(),
        [CoverageReason::MissingPermission]
    );

    // Defect #5b: loose prefixes ("ubuntu:2") must NOT match "Ubuntu 20.04".
    let mut mock = compliant_mock(now);
    mock.set(
        format!(
            "{RESOURCE_MANAGER}{VM_PUBLIC_ID}/instanceView?api-version={}",
            collect::COMPUTE_API
        ),
        Ok(json!({
            "osName": "Ubuntu 20.04 LTS",
            "osVersion": "20.04",
            "statuses": [{ "code": "PowerState/running" }]
        })),
    );
    let loose_params =
        configured_params().with_vm_os_support_date_overrides(&["ubuntu:2=2030-01-01"]);
    let res = evaluate_all(&mock, &loose_params, now).await;
    assert_eq!(
        find_rule(&res, essential_eight::VM_OS_VERSION_AND_EOL).outcome(),
        Outcome::Failed
    );
}

#[tokio::test]
async fn backup_vault_gaps_propagate_vaultconfig_errors_and_never_claim_zero_vaults() {
    let now = fixed_now();

    // Defect #7: GeoRedundant vault with missing CRR and 403 on vaultconfig propagates MissingPermission.
    let mut mock = compliant_mock(now);
    mock.list(
        "Microsoft.RecoveryServices/vaults",
        collect::RECOVERY_SERVICES_API,
        json!([{
            "id": RSV_ID,
            "name": "nw-rsv",
            "properties": {
                "redundancySettings": { "standardTierStorageRedundancy": "GeoRedundant" },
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
    mock.set(
        collect::vault_storage_config_url(RSV_ID),
        Err(SourceError::PermissionDenied),
    );
    let res = evaluate_all(&mock, &configured_params(), now).await;
    let resilience = find_rule(&res, essential_eight::BACKUP_VAULT_SECURITY_AND_RESILIENCE);
    assert_eq!(resilience.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        resilience.collection().coverage.reasons(),
        [CoverageReason::MissingPermission]
    );

    // Defect #8: 403 on vault listings does NOT emit a misleading "none-backup-vaults" fact.
    let mut mock = compliant_mock(now);
    mock.fail(
        "Microsoft.RecoveryServices/vaults",
        collect::RECOVERY_SERVICES_API,
        SourceError::PermissionDenied,
    );
    mock.fail(
        "Microsoft.DataProtection/backupVaults",
        collect::DATA_PROTECTION_API,
        SourceError::PermissionDenied,
    );
    let res = evaluate_all(&mock, &configured_params(), now).await;
    for rule in [
        essential_eight::BACKUP_VAULT_IMMUTABILITY_LOCK,
        essential_eight::BACKUP_VAULT_SECURITY_AND_RESILIENCE,
    ] {
        let check = find_rule(&res, rule);
        assert_eq!(check.outcome(), Outcome::InsufficientEvidence);
        assert_eq!(
            check.collection().coverage.reasons(),
            [CoverageReason::MissingPermission]
        );
        assert!(
            check
                .observations()
                .iter()
                .all(|obs| obs.key != "none-backup-vaults"),
            "{} must not claim zero vaults on a read gap",
            rule.id
        );
    }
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

#[tokio::test]
async fn p1_283_1_azure_observation_keys_are_unique_across_collisions() {
    let now = fixed_now();

    // 1. Multi-runtime Windows App Service must emit unique keys across runtimes.
    let mut mock = compliant_mock(now);
    mock.list(
        "Microsoft.Web/sites",
        collect::WEB_APPS_API,
        json!([{ "id": WEBAPP_ID, "name": "nw-portal", "kind": "app", "properties": { "reserved": false } }]),
    );
    mock.set(
        format!(
            "{RESOURCE_MANAGER}{WEBAPP_ID}/config/web?api-version={}",
            collect::WEB_APPS_API
        ),
        Ok(json!({ "name": "web", "properties": { "phpVersion": "8.3", "nodeVersion": "22-lts" } })),
    );
    let multi_rt_params = configured_params();
    let res = evaluate_all(&mock, &multi_rt_params, now).await;
    assert_unique_observation_keys(find_rule(
        &res,
        essential_eight::UNSUPPORTED_ONLINE_SERVICE_RUNTIMES,
    ));

    // 2. Two VMs sharing a sub-assessment name and pending patch name must emit unique keys.
    let mut mock = compliant_mock(now);
    mock.list(
        "Microsoft.Security/subAssessments",
        collect::SUB_ASSESSMENTS_API,
        json!([
            {
                "id": format!("{VM_PUBLIC_ID}/providers/Microsoft.Security/assessments/va/subAssessments/cve-shared"),
                "name": "cve-shared",
                "properties": {
                    "status": { "code": "Unhealthy", "severity": "Critical" },
                    "resourceDetails": { "id": VM_PUBLIC_ID },
                    "additionalData": { "patchable": true, "publishedTime": (now - Duration::hours(50)).to_rfc3339() }
                }
            },
            {
                "id": format!("{VM_INTERNAL_ID}/providers/Microsoft.Security/assessments/va/subAssessments/cve-shared"),
                "name": "cve-shared",
                "properties": {
                    "status": { "code": "Unhealthy", "severity": "Critical" },
                    "resourceDetails": { "id": VM_INTERNAL_ID },
                    "additionalData": { "patchable": true, "publishedTime": (now - Duration::hours(60)).to_rfc3339() }
                }
            }
        ]),
    );
    mock.set_graph(
        "softwarepatches",
        Ok(json!({
            "data": [
                {
                    "id": format!("{VM_PUBLIC_ID}/patchAssessmentResults/latest/softwarePatches/p1"),
                    "type": "microsoft.compute/virtualmachines/patchassessmentresults/softwarepatches",
                    "properties": {
                        "classifications": ["Security"],
                        "publishedDateTime": (now - Duration::days(40)).to_rfc3339(),
                        "patchName": "Shared Security Update"
                    }
                },
                {
                    "id": format!("{VM_INTERNAL_ID}/patchAssessmentResults/latest/softwarePatches/p2"),
                    "type": "microsoft.compute/virtualmachines/patchassessmentresults/softwarepatches",
                    "properties": {
                        "classifications": ["Security"],
                        "publishedDateTime": (now - Duration::days(50)).to_rfc3339(),
                        "patchName": "Shared Security Update"
                    }
                }
            ]
        })),
    );
    let res = evaluate_all(&mock, &configured_params(), now).await;
    assert_unique_observation_keys(find_rule(&res, essential_eight::DEFENDER_VULNERABILITY_SLA));

    // 3. One principal holding two privileged roles on the same vault must emit unique keys.
    let mut mock = compliant_mock(now);
    mock.set(
        collect::vault_role_assignments_url(RSV_ID),
        Ok(json!({
            "value": [
                {
                    "id": format!("{RSV_ID}/providers/Microsoft.Authorization/roleAssignments/assign-1"),
                    "name": "assign-1",
                    "properties": {
                        "principalId": ADMIN_PRINCIPAL,
                        "principalType": "User",
                        "roleDefinitionId": format!("/subscriptions/{SUBSCRIPTION}/providers/Microsoft.Authorization/roleDefinitions/5e467623-bb1f-42f4-a55d-6e525e11384b"),
                        "scope": RSV_ID
                    }
                },
                {
                    "id": format!("{RSV_ID}/providers/Microsoft.Authorization/roleAssignments/assign-2"),
                    "name": "assign-2",
                    "properties": {
                        "principalId": ADMIN_PRINCIPAL,
                        "principalType": "User",
                        "roleDefinitionId": format!("/subscriptions/{SUBSCRIPTION}/providers/Microsoft.Authorization/roleDefinitions/00c29273-979b-4161-815c-10b084fb9324"),
                        "scope": RSV_ID
                    }
                }
            ]
        })),
    );
    let res = evaluate_all(&mock, &configured_params(), now).await;
    assert_unique_observation_keys(find_rule(&res, essential_eight::BACKUP_VAULT_RBAC_CONTROLS));

    // 4. Two VMs sharing the same short name in different resource groups must emit unique keys.
    let vm_rg_a = format!(
        "/subscriptions/{SUBSCRIPTION}/resourceGroups/rg-a/providers/Microsoft.Compute/virtualMachines/shared-vm"
    );
    let vm_rg_b = format!(
        "/subscriptions/{SUBSCRIPTION}/resourceGroups/rg-b/providers/Microsoft.Compute/virtualMachines/shared-vm"
    );
    let mut mock = compliant_mock(now);
    mock.list(
        "Microsoft.Compute/virtualMachines",
        collect::COMPUTE_API,
        json!([
            { "id": vm_rg_a, "name": "shared-vm", "properties": { "storageProfile": { "osDisk": { "osType": "Windows" } } } },
            { "id": vm_rg_b, "name": "shared-vm", "properties": { "storageProfile": { "osDisk": { "osType": "Windows" } } } }
        ]),
    );
    mock.set(
        format!(
            "{RESOURCE_MANAGER}{vm_rg_a}/instanceView?api-version={}",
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
            "{RESOURCE_MANAGER}{vm_rg_b}/instanceView?api-version={}",
            collect::COMPUTE_API
        ),
        Ok(json!({
            "osName": "Windows Server 2022 Datacenter",
            "osVersion": "10.0.20348",
            "statuses": [{ "code": "PowerState/running" }]
        })),
    );
    for vm_id in [&vm_rg_a, &vm_rg_b] {
        mock.set(
            format!(
                "{RESOURCE_MANAGER}{vm_id}/providers/Microsoft.Insights/dataCollectionRuleAssociations?api-version={}",
                collect::MONITOR_DCR_API
            ),
            Ok(json!({ "value": [] })),
        );
    }
    let res = evaluate_all(&mock, &configured_params(), now).await;
    assert_unique_observation_keys(find_rule(&res, essential_eight::VM_OS_VERSION_AND_EOL));

    // 5. Same-name Recovery Services and Data Protection vaults in one RG must emit unique keys.
    let rsv_shared = format!(
        "/subscriptions/{SUBSCRIPTION}/resourceGroups/nw-bkp/providers/Microsoft.RecoveryServices/vaults/shared-vault"
    );
    let dpv_shared = format!(
        "/subscriptions/{SUBSCRIPTION}/resourceGroups/nw-bkp/providers/Microsoft.DataProtection/backupVaults/shared-vault"
    );
    let mut mock = compliant_mock(now);
    mock.list(
        "Microsoft.RecoveryServices/vaults",
        collect::RECOVERY_SERVICES_API,
        json!([{
            "id": rsv_shared,
            "name": "shared-vault",
            "properties": {
                "redundancySettings": { "standardTierStorageRedundancy": "GeoRedundant", "crossRegionRestore": "Enabled" },
                "securitySettings": {
                    "immutabilitySettings": { "state": "Locked" },
                    "softDeleteSettings": { "softDeleteState": "AlwaysON", "softDeleteRetentionPeriodInDays": 14 }
                }
            }
        }]),
    );
    mock.list(
        "Microsoft.DataProtection/backupVaults",
        collect::DATA_PROTECTION_API,
        json!([{
            "id": dpv_shared,
            "name": "shared-vault",
            "properties": {
                "storageSettings": [{ "type": "GeoRedundant", "datastoreType": "VaultStore" }],
                "featureSettings": { "crossRegionRestoreSettings": { "state": "Enabled" } },
                "securitySettings": {
                    "immutabilitySettings": { "state": "Unlocked" },
                    "softDeleteSettings": { "state": "AlwaysOn", "retentionDurationInDays": 14 }
                }
            }
        }]),
    );
    mock.set(
        format!(
            "{RESOURCE_MANAGER}{rsv_shared}/backupResourceGuardProxies?api-version={}",
            collect::RECOVERY_SERVICES_API
        ),
        Ok(json!({ "value": [] })),
    );
    mock.set(
        format!(
            "{RESOURCE_MANAGER}{dpv_shared}/backupResourceGuardProxies?api-version={}",
            collect::DATA_PROTECTION_API
        ),
        Ok(json!({ "value": [] })),
    );
    let res = evaluate_all(&mock, &configured_params(), now).await;
    assert_unique_observation_keys(find_rule(
        &res,
        essential_eight::BACKUP_VAULT_IMMUTABILITY_LOCK,
    ));
    assert_unique_observation_keys(find_rule(
        &res,
        essential_eight::BACKUP_VAULT_SECURITY_AND_RESILIENCE,
    ));
}

#[tokio::test]
async fn p1_283_2_rbac_separates_data_not_actions_and_flags_auth_privileges() {
    let now = fixed_now();
    let custom_role_id = format!(
        "/subscriptions/{SUBSCRIPTION}/providers/Microsoft.Authorization/roleDefinitions/99999999-1111-2222-3333-444444444444"
    );

    let cases: [(&str, Value); 5] = [
        (
            "notDataActions wildcard must never exclude control-plane actions wildcard",
            json!({
                "actions": ["*"],
                "notActions": [],
                "dataActions": [],
                "notDataActions": ["*"]
            }),
        ),
        (
            "Microsoft.Authorization/* minus roleAssignments/write retains privileged auth actions",
            json!({
                "actions": ["Microsoft.Authorization/*"],
                "notActions": ["Microsoft.Authorization/roleAssignments/write"],
                "dataActions": [],
                "notDataActions": []
            }),
        ),
        (
            "Microsoft.Authorization/roleDefinitions/write is privileged",
            json!({
                "actions": ["Microsoft.Authorization/roleDefinitions/write"],
                "notActions": []
            }),
        ),
        (
            "Microsoft.Authorization/roleAssignments/delete is privileged",
            json!({
                "actions": ["Microsoft.Authorization/roleAssignments/delete"],
                "notActions": []
            }),
        ),
        (
            "Microsoft.Authorization/elevateAccess/action is privileged",
            json!({
                "actions": ["Microsoft.Authorization/elevateAccess/action"],
                "notActions": []
            }),
        ),
    ];

    for (label, perm) in cases {
        let mut mock = compliant_mock(now);
        mock.list(
            "Microsoft.Authorization/roleDefinitions",
            collect::PERMISSIONS_API,
            json!([{
                "id": custom_role_id,
                "name": "99999999-1111-2222-3333-444444444444",
                "properties": {
                    "roleName": "Escalation Role",
                    "permissions": [perm]
                }
            }]),
        );
        mock.set(
            collect::vault_role_assignments_url(RSV_ID),
            Ok(json!({
                "value": [{
                    "id": format!("{RSV_ID}/providers/Microsoft.Authorization/roleAssignments/a1"),
                    "name": "a1",
                    "properties": {
                        "principalId": UNAPPROVED_PRINCIPAL,
                        "principalType": "User",
                        "roleDefinitionId": custom_role_id,
                        "scope": RSV_ID
                    }
                }]
            })),
        );
        let res = evaluate_all(&mock, &configured_params(), now).await;
        assert_eq!(
            find_rule(&res, essential_eight::BACKUP_VAULT_RBAC_CONTROLS).outcome(),
            Outcome::Failed,
            "{label}"
        );
    }
}

#[tokio::test]
async fn p1_283_3_data_protection_backup_status_uses_backup_jobs_not_fabricated_fields() {
    let now = fixed_now();
    let recent = (now - Duration::hours(2)).to_rfc3339();
    let pg_id = format!(
        "/subscriptions/{SUBSCRIPTION}/resourceGroups/nw-db/providers/Microsoft.DBforPostgreSQL/flexibleServers/nw-pg"
    );
    let instance_id = format!("{DPV_ID}/backupInstances/pg-instance");

    assert!(
        essential_eight::BACKUP_COVERAGE_AND_JOBS
            .permissions
            .contains(&"Microsoft.DataProtection/backupVaults/backupJobs/read"),
        "BACKUP_COVERAGE_AND_JOBS must declare Data Protection backupJobs/read permission"
    );

    // Real ARM BackupInstance omits lastBackupStatus/lastBackupTime; fresh Completed Backup job passes.
    let mut mock = compliant_mock(now);
    mock.set(
        format!(
            "{RESOURCE_MANAGER}{DPV_ID}/backupInstances?api-version={}",
            collect::DATA_PROTECTION_API
        ),
        Ok(json!({
            "value": [{
                "id": instance_id,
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
                        "backupInstanceId": instance_id,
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
    let res = evaluate_all(&mock, &configured_params(), now).await;
    assert_eq!(
        find_rule(&res, essential_eight::BACKUP_COVERAGE_AND_JOBS).outcome(),
        Outcome::Passed,
        "real ARM BackupInstance with fresh Completed Backup job must pass"
    );

    // Failed Backup job for real ARM BackupInstance must Fail (not InsufficientEvidence).
    mock.set(
        format!(
            "{RESOURCE_MANAGER}{DPV_ID}/backupJobs?api-version={}",
            collect::DATA_PROTECTION_API
        ),
        Ok(json!({
            "value": [{
                "name": "dp-backup-failed",
                "properties": {
                    "operationCategory": "Backup",
                    "operation": "Backup",
                    "backupInstanceId": instance_id,
                    "dataSourceId": pg_id,
                    "status": "Failed",
                    "startTime": recent,
                    "endTime": recent
                }
            }]
        })),
    );
    let res = evaluate_all(&mock, &configured_params(), now).await;
    assert_eq!(
        find_rule(&res, essential_eight::BACKUP_COVERAGE_AND_JOBS).outcome(),
        Outcome::Failed,
        "real ARM BackupInstance with Failed Backup job must fail"
    );
}

#[tokio::test]
async fn p1_283_4_app_service_active_os_stack_and_aks_node_pools() {
    let now = fixed_now();

    // 1. Linux App Service retaining Azure's default netFrameworkVersion="v4.0" must Pass.
    let mut mock = compliant_mock(now);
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
        Ok(json!({
            "name": "web",
            "properties": {
                "linuxFxVersion": "NODE|22-lts",
                "netFrameworkVersion": "v4.0"
            }
        })),
    );
    let res = evaluate_all(&mock, &configured_params(), now).await;
    assert_eq!(
        find_rule(&res, essential_eight::UNSUPPORTED_ONLINE_SERVICE_RUNTIMES).outcome(),
        Outcome::Passed,
        "Linux App Service must ignore unused default netFrameworkVersion"
    );

    // 2. Windows App Service running EOL PHP 8.0 must Fail even when dotnet:v4.0 is overridden.
    let dotnet_params =
        configured_params().with_runtime_support_date_overrides(&["dotnet:v4.0=2030-01-01"]);
    let mut mock = compliant_mock(now);
    mock.list(
        "Microsoft.Web/sites",
        collect::WEB_APPS_API,
        json!([{ "id": WEBAPP_ID, "name": "nw-portal", "kind": "app", "properties": { "reserved": false } }]),
    );
    mock.set(
        format!(
            "{RESOURCE_MANAGER}{WEBAPP_ID}/config/web?api-version={}",
            collect::WEB_APPS_API
        ),
        Ok(json!({
            "name": "web",
            "properties": {
                "netFrameworkVersion": "v4.0",
                "phpVersion": "8.0"
            }
        })),
    );
    let res = evaluate_all(&mock, &dotnet_params, now).await;
    assert_eq!(
        find_rule(&res, essential_eight::UNSUPPORTED_ONLINE_SERVICE_RUNTIMES).outcome(),
        Outcome::Failed,
        "Windows App Service running EOL phpVersion 8.0 must fail"
    );

    // 3. Windows App Service custom container (windowsFxVersion DOCKER|...) must be InsufficientEvidence.
    mock.set(
        format!(
            "{RESOURCE_MANAGER}{WEBAPP_ID}/config/web?api-version={}",
            collect::WEB_APPS_API
        ),
        Ok(json!({
            "name": "web",
            "properties": {
                "netFrameworkVersion": "v4.0",
                "windowsFxVersion": "DOCKER|mcr.microsoft.com/windows/nanoserver:ltsc2022"
            }
        })),
    );
    let res = evaluate_all(&mock, &dotnet_params, now).await;
    assert_eq!(
        find_rule(&res, essential_eight::UNSUPPORTED_ONLINE_SERVICE_RUNTIMES).outcome(),
        Outcome::InsufficientEvidence,
        "Windows custom container in windowsFxVersion must return InsufficientEvidence"
    );

    // 4. AKS cluster with supported control plane 1.35.1 and EOL node pool 1.32.9 must Fail.
    let mut mock = compliant_mock(now);
    mock.list(
        "Microsoft.ContainerService/managedClusters",
        collect::AKS_API,
        json!([{
            "id": AKS_ID,
            "name": "nw-aks",
            "properties": {
                "currentKubernetesVersion": "1.35.1",
                "agentPoolProfiles": [
                    { "name": "system", "currentOrchestratorVersion": "1.35.1" },
                    { "name": "legacy", "currentOrchestratorVersion": "1.32.9" }
                ]
            }
        }]),
    );
    let res = evaluate_all(&mock, &configured_params(), now).await;
    assert_eq!(
        find_rule(&res, essential_eight::UNSUPPORTED_ONLINE_SERVICE_RUNTIMES).outcome(),
        Outcome::Failed,
        "AKS cluster with EOL node pool currentOrchestratorVersion must fail"
    );
}

#[tokio::test]
async fn p1_283_5_dcr_xpath_requires_allowed_and_blocked_per_channel_and_powershell_4103_4104() {
    let now = fixed_now();
    let params = Parameters::default();

    let dcr_with = |xpaths: Vec<&str>| {
        json!([{
            "id": DCR_ID,
            "name": "nw-e8-dcr",
            "properties": {
                "dataSources": {
                    "windowsEventLogs": [{
                        "name": "e8-events",
                        "streams": ["Microsoft-Event"],
                        "xPathQueries": xpaths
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
                    { "streams": ["Microsoft-Event"], "destinations": ["central-law"] },
                    { "streams": ["Custom-PowerShellTranscripts_CL"], "destinations": ["central-law"] }
                ]
            }
        }])
    };

    let bad_app_control_cases: [(&str, Vec<&str>); 5] = [
        (
            "Level>=4 drops Error/Warning blocked events",
            vec![
                "Microsoft-Windows-CodeIntegrity/Operational!*[System[(Level>=4)]]",
                "Microsoft-Windows-AppLocker/EXE and DLL!*",
                "Microsoft-Windows-AppLocker/MSI and Script!*",
                "Microsoft-Windows-AppLocker/Packaged app-Execution!*",
                "Microsoft-Windows-PowerShell/Operational!*",
                "Security!*[System[(EventID=4688)]]",
            ],
        ),
        (
            "Level=4 alone drops Error/Warning blocked events",
            vec![
                "Microsoft-Windows-CodeIntegrity/Operational!*[System[(Level=4)]]",
                "Microsoft-Windows-AppLocker/EXE and DLL!*",
                "Microsoft-Windows-AppLocker/MSI and Script!*",
                "Microsoft-Windows-AppLocker/Packaged app-Execution!*",
                "Microsoft-Windows-PowerShell/Operational!*",
                "Security!*[System[(EventID=4688)]]",
            ],
        ),
        (
            "Level=0 alone drops Error/Warning/Info events",
            vec![
                "Microsoft-Windows-CodeIntegrity/Operational!*[System[(Level=0)]]",
                "Microsoft-Windows-AppLocker/EXE and DLL!*",
                "Microsoft-Windows-AppLocker/MSI and Script!*",
                "Microsoft-Windows-AppLocker/Packaged app-Execution!*",
                "Microsoft-Windows-PowerShell/Operational!*",
                "Security!*[System[(EventID=4688)]]",
            ],
        ),
        (
            "wrong-channel AppLocker ID 8002 on CodeIntegrity/Operational must fail",
            vec![
                "Microsoft-Windows-CodeIntegrity/Operational!*[System[(EventID=8002)]]",
                "Microsoft-Windows-AppLocker/EXE and DLL!*",
                "Microsoft-Windows-AppLocker/MSI and Script!*",
                "Microsoft-Windows-AppLocker/Packaged app-Execution!*",
                "Microsoft-Windows-PowerShell/Operational!*",
                "Security!*[System[(EventID=4688)]]",
            ],
        ),
        (
            "allowed-only EventID=8002 without blocked 8004 on AppLocker EXE/DLL must fail",
            vec![
                "Microsoft-Windows-CodeIntegrity/Operational!*",
                "Microsoft-Windows-AppLocker/EXE and DLL!*[System[(EventID=8002)]]",
                "Microsoft-Windows-AppLocker/MSI and Script!*",
                "Microsoft-Windows-AppLocker/Packaged app-Execution!*",
                "Microsoft-Windows-PowerShell/Operational!*",
                "Security!*[System[(EventID=4688)]]",
            ],
        ),
    ];

    for (label, xpaths) in bad_app_control_cases {
        let mut mock = compliant_mock(now);
        mock.list(
            "Microsoft.Insights/dataCollectionRules",
            collect::MONITOR_DCR_API,
            dcr_with(xpaths),
        );
        let res = evaluate_all(&mock, &params, now).await;
        assert_eq!(
            find_rule(&res, essential_eight::MONITOR_DCR_WINDOWS_EVENT_LOGGING).outcome(),
            Outcome::Failed,
            "{label}"
        );
    }

    for bad_ps in [
        "Microsoft-Windows-PowerShell/Operational!*[System[(EventID=40961)]]",
        "Microsoft-Windows-PowerShell/Operational!*[System[(EventID!=4104)]]",
        "Microsoft-Windows-PowerShell/Operational!*[System[(EventID=4104)]]",
    ] {
        let mut mock = compliant_mock(now);
        mock.list(
            "Microsoft.Insights/dataCollectionRules",
            collect::MONITOR_DCR_API,
            dcr_with(vec![
                "Microsoft-Windows-CodeIntegrity/Operational!*",
                "Microsoft-Windows-AppLocker/EXE and DLL!*",
                "Microsoft-Windows-AppLocker/MSI and Script!*",
                "Microsoft-Windows-AppLocker/Packaged app-Execution!*",
                bad_ps,
                "Security!*[System[(EventID=4688)]]",
            ]),
        );
        let res = evaluate_all(&mock, &params, now).await;
        assert_eq!(
            find_rule(&res, essential_eight::MONITOR_DCR_WINDOWS_EVENT_LOGGING).outcome(),
            Outcome::Failed,
            "bad PowerShell Operational XPath must fail: {bad_ps}"
        );
    }
}

#[tokio::test]
async fn p1_283_6_defender_checks_agentless_vm_scanning_and_requires_positive_vm_coverage() {
    let now = fixed_now();
    let params = Parameters::default();

    // 1. CloudPosture Standard with AgentlessVmScanning disabled, Free VMs, empty assessments,
    // and stale (40-day) patch scans must Fail scanning coverage.
    let mut mock = compliant_mock(now);
    mock.list(
        "Microsoft.Security/pricings",
        collect::PRICINGS_API,
        json!([
            { "name": "VirtualMachines", "properties": { "pricingTier": "Free" } },
            { "name": "Containers", "properties": { "pricingTier": "Free" } },
            {
                "name": "CloudPosture",
                "properties": {
                    "pricingTier": "Standard",
                    "extensions": [{ "name": "AgentlessVmScanning", "isEnabled": "False" }]
                }
            }
        ]),
    );
    mock.list(
        "Microsoft.Security/assessments",
        collect::ASSESSMENTS_API,
        json!([]),
    );
    mock.set_graph(
        "patchassessmentresults'",
        Ok(json!({
            "data": [{
                "id": format!("{VM_PUBLIC_ID}/patchAssessmentResults/latest"),
                "type": "microsoft.compute/virtualmachines/patchassessmentresults",
                "properties": { "lastModifiedDateTime": (now - Duration::days(40)).to_rfc3339() }
            }]
        })),
    );
    let res = evaluate_all(&mock, &params, now).await;
    assert_eq!(
        find_rule(
            &res,
            essential_eight::DEFENDER_VULNERABILITY_SCANNING_COVERAGE
        )
        .outcome(),
        Outcome::Failed,
        "disabled AgentlessVmScanning with stale/missing patch scans must fail coverage"
    );

    // 2. VirtualMachines P1 without VA extension or Healthy VA assessments and missing patch scans
    // must NOT pass scanning coverage.
    let mut mock = compliant_mock(now);
    mock.list(
        "Microsoft.Security/pricings",
        collect::PRICINGS_API,
        json!([
            { "name": "VirtualMachines", "properties": { "pricingTier": "Standard", "subPlan": "P1" } },
            { "name": "Containers", "properties": { "pricingTier": "Free" } },
            { "name": "CloudPosture", "properties": { "pricingTier": "Free" } }
        ]),
    );
    mock.list(
        "Microsoft.Security/assessments",
        collect::ASSESSMENTS_API,
        json!([]),
    );
    mock.set_graph("patchassessmentresults'", Ok(json!({ "data": [] })));
    let res = evaluate_all(&mock, &params, now).await;
    assert_eq!(
        find_rule(
            &res,
            essential_eight::DEFENDER_VULNERABILITY_SCANNING_COVERAGE
        )
        .outcome(),
        Outcome::Failed,
        "Defender for Servers P1 with zero VA assessments and zero patch scans must fail coverage"
    );

    // 3. Containers-only Standard plan with VMs and zero VM scans must NOT pass vulnerability SLA.
    let mut mock = compliant_mock(now);
    mock.list(
        "Microsoft.Security/pricings",
        collect::PRICINGS_API,
        json!([
            { "name": "VirtualMachines", "properties": { "pricingTier": "Free" } },
            { "name": "Containers", "properties": { "pricingTier": "Standard" } },
            { "name": "CloudPosture", "properties": { "pricingTier": "Free" } }
        ]),
    );
    mock.list(
        "Microsoft.Security/assessments",
        collect::ASSESSMENTS_API,
        json!([]),
    );
    mock.list(
        "Microsoft.Security/subAssessments",
        collect::SUB_ASSESSMENTS_API,
        json!([]),
    );
    mock.set_graph("softwarepatches", Ok(json!({ "data": [] })));
    mock.set_graph("patchassessmentresults'", Ok(json!({ "data": [] })));
    let res = evaluate_all(&mock, &params, now).await;
    assert_eq!(
        find_rule(&res, essential_eight::DEFENDER_VULNERABILITY_SLA).outcome(),
        Outcome::InsufficientEvidence,
        "Containers-only plan cannot prove VM vulnerability SLA compliance"
    );

    // 4. Only 1 of 2 VMs has an Update Manager record while Defender is Free -> SLA InsufficientEvidence.
    let mut mock = compliant_mock(now);
    mock.list(
        "Microsoft.Security/pricings",
        collect::PRICINGS_API,
        json!([
            { "name": "VirtualMachines", "properties": { "pricingTier": "Free" } },
            { "name": "Containers", "properties": { "pricingTier": "Free" } },
            { "name": "CloudPosture", "properties": { "pricingTier": "Free" } }
        ]),
    );
    mock.list(
        "Microsoft.Security/assessments",
        collect::ASSESSMENTS_API,
        json!([]),
    );
    mock.list(
        "Microsoft.Security/subAssessments",
        collect::SUB_ASSESSMENTS_API,
        json!([]),
    );
    mock.set_graph("softwarepatches", Ok(json!({ "data": [] })));
    mock.set_graph(
        "patchassessmentresults'",
        Ok(json!({
            "data": [{
                "id": format!("{VM_PUBLIC_ID}/patchAssessmentResults/latest"),
                "type": "microsoft.compute/virtualmachines/patchassessmentresults",
                "properties": { "lastModifiedDateTime": (now - Duration::hours(2)).to_rfc3339() }
            }]
        })),
    );
    let res = evaluate_all(&mock, &params, now).await;
    assert_eq!(
        find_rule(&res, essential_eight::DEFENDER_VULNERABILITY_SLA).outcome(),
        Outcome::InsufficientEvidence,
        "partial VM Update Manager coverage cannot pass SLA for unassessed VMs"
    );
}

#[tokio::test]
async fn p1_283_7_recovery_services_queries_vaultstorageconfig_and_declares_permission() {
    let now = fixed_now();

    assert!(
        essential_eight::BACKUP_VAULT_SECURITY_AND_RESILIENCE
            .permissions
            .contains(&"Microsoft.RecoveryServices/Vaults/backupstorageconfig/read"),
        "BACKUP_VAULT_SECURITY_AND_RESILIENCE must declare backupstorageconfig/read"
    );
    assert!(
        !essential_eight::BACKUP_VAULT_SECURITY_AND_RESILIENCE
            .permissions
            .contains(&"Microsoft.RecoveryServices/Vaults/backupconfig/read"),
        "BACKUP_VAULT_SECURITY_AND_RESILIENCE must not declare legacy backupconfig/read"
    );

    let mut mock = compliant_mock(now);
    mock.list(
        "Microsoft.RecoveryServices/vaults",
        collect::RECOVERY_SERVICES_API,
        json!([{
            "id": RSV_ID,
            "name": "nw-rsv",
            "properties": {
                "redundancySettings": { "standardTierStorageRedundancy": "GeoRedundant" },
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
    // Real ARM /backupconfig/vaultconfig returns enhanced-security / soft-delete config, NOT CRR.
    mock.set(
        format!(
            "{RESOURCE_MANAGER}{RSV_ID}/backupconfig/vaultconfig?api-version={}",
            collect::RECOVERY_SERVICES_API
        ),
        Ok(json!({
            "name": "vaultconfig",
            "properties": {
                "enhancedSecurityState": "Enabled",
                "softDeleteFeatureState": "AlwaysON"
            }
        })),
    );
    // Real ARM /backupstorageconfig/vaultstorageconfig returns storageModelType and crossRegionRestoreFlag.
    mock.set(
        format!(
            "{RESOURCE_MANAGER}{RSV_ID}/backupstorageconfig/vaultstorageconfig?api-version={}",
            collect::RECOVERY_SERVICES_API
        ),
        Ok(json!({
            "name": "vaultstorageconfig",
            "properties": {
                "storageModelType": "GeoRedundant",
                "storageTypeState": "Locked",
                "crossRegionRestoreFlag": true
            }
        })),
    );
    let res = evaluate_all(&mock, &configured_params(), now).await;
    assert_eq!(
        find_rule(&res, essential_eight::BACKUP_VAULT_SECURITY_AND_RESILIENCE).outcome(),
        Outcome::Passed,
        "GeoRedundant RSV with crossRegionRestoreFlag=true on vaultstorageconfig must pass"
    );

    mock.set(
        format!(
            "{RESOURCE_MANAGER}{RSV_ID}/backupstorageconfig/vaultstorageconfig?api-version={}",
            collect::RECOVERY_SERVICES_API
        ),
        Ok(json!({
            "name": "vaultstorageconfig",
            "properties": {
                "storageModelType": "GeoRedundant",
                "storageTypeState": "Locked",
                "crossRegionRestoreFlag": false
            }
        })),
    );
    let res = evaluate_all(&mock, &configured_params(), now).await;
    assert_eq!(
        find_rule(&res, essential_eight::BACKUP_VAULT_SECURITY_AND_RESILIENCE).outcome(),
        Outcome::Failed,
        "GeoRedundant RSV with crossRegionRestoreFlag=false on vaultstorageconfig must fail"
    );
}

#[tokio::test]
async fn p2_283_15_backup_protection_allowlist_warnings_simple_retention_and_iso_t_durations() {
    let now = fixed_now();
    let recent = (now - Duration::hours(2)).to_rfc3339();

    // ISO-8601 durations with time ('T') components.
    assert_eq!(
        essential_eight::parse_iso_duration_days("P30DT0H"),
        Some(30)
    );
    assert_eq!(essential_eight::parse_iso_duration_days("PT12H"), Some(0));
    assert_eq!(essential_eight::parse_iso_duration_days("PT24H"), Some(1));
    assert_eq!(essential_eight::parse_iso_duration_days("P1DT24H"), Some(2));
    assert_eq!(essential_eight::parse_iso_duration_days("PT0S"), None);
    assert_eq!(essential_eight::parse_iso_duration_days("PT"), None);
    assert_eq!(essential_eight::parse_iso_duration_days("P1DT"), None);
    assert_eq!(
        essential_eight::parse_iso_duration_days("P99999999999999999999H"),
        None
    );

    // SimpleRetentionPolicy passes when retentionDuration meets minimum, fails when shorter.
    let mut mock = compliant_mock(now);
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
                        "retentionPolicyType": "SimpleRetentionPolicy",
                        "retentionDuration": { "count": 30, "durationType": "Days" }
                    }
                }
            }]
        })),
    );
    let res = evaluate_all(&mock, &configured_params(), now).await;
    assert_eq!(
        find_rule(&res, essential_eight::BACKUP_COVERAGE_AND_JOBS).outcome(),
        Outcome::Passed
    );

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
                        "retentionPolicyType": "SimpleRetentionPolicy",
                        "retentionDuration": { "count": 7, "durationType": "Days" }
                    }
                }
            }]
        })),
    );
    let res = evaluate_all(&mock, &configured_params(), now).await;
    assert_eq!(
        find_rule(&res, essential_eight::BACKUP_COVERAGE_AND_JOBS).outcome(),
        Outcome::Failed
    );

    // Positive sub-day ISO-8601 duration ("PT12H" => 0 days) fails positive minimum retention.
    let mut mock = compliant_mock(now);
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
                        "lifecycles": [{ "deleteAfter": { "duration": "PT12H" } }]
                    }]
                }
            }]
        })),
    );
    let res = evaluate_all(&mock, &configured_params(), now).await;
    assert_eq!(
        find_rule(&res, essential_eight::BACKUP_COVERAGE_AND_JOBS).outcome(),
        Outcome::Failed
    );

    // Failed protection states SoftDeleted, Invalid, ConfiguringProtectionFailed must FAIL.
    for bad_state in ["SoftDeleted", "Invalid", "ConfiguringProtectionFailed"] {
        let mut mock = compliant_mock(now);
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
                            "protectionState": bad_state,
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
                            "lastBackupStatus": "Completed",
                            "lastBackupTime": recent
                        }
                    }
                ]
            })),
        );
        let res = evaluate_all(&mock, &configured_params(), now).await;
        assert_eq!(
            find_rule(&res, essential_eight::BACKUP_COVERAGE_AND_JOBS).outcome(),
            Outcome::Failed,
            "protectionState {bad_state} must fail"
        );
    }

    // Transitional protection state ConfiguringProtection on a Data Protection instance => InsufficientEvidence.
    let pg_id = format!(
        "/subscriptions/{SUBSCRIPTION}/resourceGroups/nw-db/providers/Microsoft.DBforPostgreSQL/flexibleServers/nw-pg"
    );
    let dp_instance_id = format!("{DPV_ID}/backupInstances/pg-instance");
    let mut mock = compliant_mock(now);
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
                    "currentProtectionState": "ConfiguringProtection"
                }
            }]
        })),
    );
    let res = evaluate_all(&mock, &configured_params(), now).await;
    assert_eq!(
        find_rule(&res, essential_eight::BACKUP_COVERAGE_AND_JOBS).outcome(),
        Outcome::InsufficientEvidence
    );

    // CompletedWithWarnings and unrecognised lastBackupStatus => InsufficientEvidence naming them.
    for (status, needle) in [
        ("CompletedWithWarnings", "CompletedWithWarnings"),
        ("PartiallySucceeded", "PartiallySucceeded"),
    ] {
        let mut mock = compliant_mock(now);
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
                            "lastBackupStatus": status,
                            "lastBackupTime": recent
                        }
                    },
                    {
                        "name": "vm-app",
                        "properties": {
                            "sourceResourceId": VM_INTERNAL_ID,
                            "policyId": format!("{RSV_ID}/backupPolicies/daily-30d"),
                            "protectionState": "Protected",
                            "lastBackupStatus": "Completed",
                            "lastBackupTime": recent
                        }
                    }
                ]
            })),
        );
        let res = evaluate_all(&mock, &configured_params(), now).await;
        let check = find_rule(&res, essential_eight::BACKUP_COVERAGE_AND_JOBS);
        assert_eq!(check.outcome(), Outcome::InsufficientEvidence, "{status}");
        assert!(
            check
                .observations()
                .iter()
                .any(|obs| obs.detail.contains(needle)),
            "expected observation naming {needle}"
        );
    }
}

#[tokio::test]
async fn p2_283_16_empty_primary_resources_not_applicable_and_mua_proxy_gap_gated() {
    let now = fixed_now();

    // require_backup_mua = false ignores Resource Guard proxy 403/404 gaps and stays Complete/Passed.
    let mut mock = compliant_mock(now);
    mock.set(
        format!(
            "{RESOURCE_MANAGER}{RSV_ID}/backupResourceGuardProxies?api-version={}",
            collect::RECOVERY_SERVICES_API
        ),
        Err(SourceError::PermissionDenied),
    );
    mock.set(
        format!(
            "{RESOURCE_MANAGER}{DPV_ID}/backupResourceGuardProxies?api-version={}",
            collect::DATA_PROTECTION_API
        ),
        Err(SourceError::NotFound),
    );
    let res = evaluate_all(&mock, &configured_params(), now).await;
    let immut = find_rule(&res, essential_eight::BACKUP_VAULT_IMMUTABILITY_LOCK);
    assert_eq!(immut.outcome(), Outcome::Passed);
    assert_eq!(immut.collection().coverage.state(), CoverageState::Complete);

    // When require_backup_mua = true, the same proxy gap produces InsufficientEvidence/MissingPermission.
    let mua_params = configured_params().with_require_backup_mua(true);
    let res = evaluate_all(&mock, &mua_params, now).await;
    let immut = find_rule(&res, essential_eight::BACKUP_VAULT_IMMUTABILITY_LOCK);
    assert_eq!(immut.outcome(), Outcome::InsufficientEvidence);
    assert!(
        immut
            .collection()
            .coverage
            .reasons()
            .contains(&CoverageReason::MissingPermission)
    );

    // Empty vaults => BACKUP_VAULT_RBAC_CONTROLS is NotApplicable even if roleDefinitions fails.
    let mut mock = compliant_mock(now);
    mock.list(
        "Microsoft.RecoveryServices/vaults",
        collect::RECOVERY_SERVICES_API,
        json!([]),
    );
    mock.list(
        "Microsoft.DataProtection/backupVaults",
        collect::DATA_PROTECTION_API,
        json!([]),
    );
    mock.fail(
        "Microsoft.Authorization/roleDefinitions",
        collect::PERMISSIONS_API,
        SourceError::PermissionDenied,
    );
    let res = evaluate_all(&mock, &configured_params(), now).await;
    let rbac = find_rule(&res, essential_eight::BACKUP_VAULT_RBAC_CONTROLS);
    assert_eq!(rbac.outcome(), Outcome::NotApplicable);
    assert_eq!(rbac.collection().coverage.state(), CoverageState::Complete);

    // Empty VMs => MACHINE_CONFIG_WINDOWS_HARDENING is NotApplicable even if GuestConfig fails.
    let mut mock = compliant_mock(now);
    mock.list(
        "Microsoft.Compute/virtualMachines",
        collect::COMPUTE_API,
        json!([]),
    );
    mock.fail(
        "Microsoft.GuestConfiguration/guestConfigurationAssignments",
        collect::GUEST_CONFIG_API,
        SourceError::ProviderNotRegistered,
    );
    let res = evaluate_all(&mock, &configured_params(), now).await;
    let mc = find_rule(&res, essential_eight::MACHINE_CONFIG_WINDOWS_HARDENING);
    assert_eq!(mc.outcome(), Outcome::NotApplicable);
    assert_eq!(mc.collection().coverage.state(), CoverageState::Complete);

    // Linux-only VMs => MONITOR_DCR_WINDOWS_EVENT_LOGGING is NotApplicable even if DCR listing fails.
    let mut mock = compliant_mock(now);
    mock.list(
        "Microsoft.Compute/virtualMachines",
        collect::COMPUTE_API,
        json!([{
            "id": VM_INTERNAL_ID,
            "name": "nw-linux-01",
            "properties": { "storageProfile": { "osDisk": { "osType": "Linux" } } }
        }]),
    );
    mock.fail(
        "Microsoft.Insights/dataCollectionRules",
        collect::MONITOR_DCR_API,
        SourceError::ProviderNotRegistered,
    );
    let res = evaluate_all(&mock, &Parameters::default(), now).await;
    let dcr = find_rule(&res, essential_eight::MONITOR_DCR_WINDOWS_EVENT_LOGGING);
    assert_eq!(dcr.outcome(), Outcome::NotApplicable);
    assert_eq!(dcr.collection().coverage.state(), CoverageState::Complete);
}

#[test]
fn p2_283_17_rule_permissions_match_read_and_gapped_listings() {
    for perm in [
        "Microsoft.Network/publicIPAddresses/read",
        "Microsoft.Network/loadBalancers/read",
        "Microsoft.Network/applicationGateways/read",
        "Microsoft.Compute/virtualMachines/patchAssessmentResults/latest/read",
        "Microsoft.Compute/virtualMachines/patchAssessmentResults/latest/softwarePatches/read",
    ] {
        assert!(
            essential_eight::DEFENDER_VULNERABILITY_SLA
                .permissions
                .contains(&perm),
            "DEFENDER_VULNERABILITY_SLA missing {perm}"
        );
    }
    for perm in [
        "Microsoft.Network/publicIPAddresses/read",
        "Microsoft.Network/loadBalancers/read",
        "Microsoft.Network/applicationGateways/read",
        "Microsoft.Compute/virtualMachines/patchAssessmentResults/latest/read",
    ] {
        assert!(
            essential_eight::DEFENDER_VULNERABILITY_SCANNING_COVERAGE
                .permissions
                .contains(&perm),
            "DEFENDER_VULNERABILITY_SCANNING_COVERAGE missing {perm}"
        );
    }
    assert_eq!(
        essential_eight::MACHINE_CONFIG_WINDOWS_HARDENING.permissions,
        [
            "Microsoft.GuestConfiguration/guestConfigurationAssignments/read",
            "Microsoft.Compute/virtualMachines/read",
        ]
        .as_slice()
    );
    assert!(
        essential_eight::BACKUP_COVERAGE_AND_JOBS
            .permissions
            .contains(&"Microsoft.DataProtection/backupVaults/backupJobs/read")
    );
    for perm in [
        "Microsoft.RecoveryServices/Vaults/backupProtectedItems/read",
        "Microsoft.DataProtection/backupVaults/backupInstances/read",
    ] {
        assert!(
            essential_eight::BACKUP_RESTORE_JOBS
                .permissions
                .contains(&perm),
            "BACKUP_RESTORE_JOBS missing {perm}"
        );
    }
    assert!(
        essential_eight::BACKUP_VAULT_SECURITY_AND_RESILIENCE
            .permissions
            .contains(&"Microsoft.RecoveryServices/Vaults/backupstorageconfig/read")
    );
    let required = rules::permissions();
    let reader = json!({ "value": [{ "actions": ["*/read"], "notActions": [] }] });
    assert!(missing_permissions(&reader, &required).is_empty());
}

#[tokio::test]
async fn p2_283_18_machine_config_scopes_windows_checks_all_assignments_and_ignores_network_gaps() {
    let now = fixed_now();

    // Linux VM without Windows Machine Configuration packages does not fail when Windows VMs pass.
    let linux_vm_id = format!(
        "/subscriptions/{SUBSCRIPTION}/resourceGroups/nw-rg/providers/Microsoft.Compute/virtualMachines/nw-linux-01"
    );
    let mut mock = compliant_mock(now);
    mock.list(
        "Microsoft.Compute/virtualMachines",
        collect::COMPUTE_API,
        json!([
            {
                "id": VM_PUBLIC_ID,
                "name": "nw-web-01",
                "properties": {
                    "storageProfile": { "osDisk": { "osType": "Windows" } },
                    "networkProfile": { "networkInterfaces": [{ "id": NIC_PUBLIC_ID }] }
                }
            },
            {
                "id": linux_vm_id,
                "name": "nw-linux-01",
                "properties": {
                    "storageProfile": { "osDisk": { "osType": "Linux" } }
                }
            }
        ]),
    );
    mock.set(
        format!(
            "{RESOURCE_MANAGER}{linux_vm_id}/instanceView?api-version={}",
            collect::COMPUTE_API
        ),
        Ok(json!({
            "osName": "Ubuntu",
            "osVersion": "24.04",
            "statuses": [{ "code": "PowerState/running" }]
        })),
    );
    mock.set(
        format!(
            "{RESOURCE_MANAGER}{linux_vm_id}/providers/Microsoft.Insights/dataCollectionRuleAssociations?api-version={}",
            collect::MONITOR_DCR_API
        ),
        Ok(json!({ "value": [] })),
    );
    let res = evaluate_all(&mock, &configured_params(), now).await;
    assert_eq!(
        find_rule(&res, essential_eight::MACHINE_CONFIG_WINDOWS_HARDENING).outcome(),
        Outcome::Passed
    );

    // Linux-only subscription => NotApplicable for Windows Machine Configuration hardening.
    let mut mock = compliant_mock(now);
    mock.list(
        "Microsoft.Compute/virtualMachines",
        collect::COMPUTE_API,
        json!([{
            "id": linux_vm_id,
            "name": "nw-linux-01",
            "properties": { "storageProfile": { "osDisk": { "osType": "Linux" } } }
        }]),
    );
    let res = evaluate_all(&mock, &configured_params(), now).await;
    assert_eq!(
        find_rule(&res, essential_eight::MACHINE_CONFIG_WINDOWS_HARDENING).outcome(),
        Outcome::NotApplicable
    );

    // Multiple assignments for the same (VM, package): [Compliant, NonCompliant] must FAIL.
    let mut mock = compliant_mock(now);
    mock.list(
        "Microsoft.GuestConfiguration/guestConfigurationAssignments",
        collect::GUEST_CONFIG_API,
        json!([
            {
                "id": format!("{VM_PUBLIC_ID}/providers/Microsoft.GuestConfiguration/guestConfigurationAssignments/assign-ok"),
                "name": "assign-ok",
                "properties": {
                    "targetResourceId": VM_PUBLIC_ID,
                    "complianceStatus": "Compliant",
                    "guestConfiguration": { "name": "e8-app-control" }
                }
            },
            {
                "id": format!("{VM_PUBLIC_ID}/providers/Microsoft.GuestConfiguration/guestConfigurationAssignments/assign-bad"),
                "name": "assign-bad",
                "properties": {
                    "targetResourceId": VM_PUBLIC_ID,
                    "complianceStatus": "NonCompliant",
                    "guestConfiguration": { "name": "e8-app-control" }
                }
            },
            {
                "name": "e8-windows-hardening",
                "properties": {
                    "targetResourceId": VM_PUBLIC_ID,
                    "complianceStatus": "Compliant",
                    "guestConfiguration": { "name": "e8-windows-hardening" }
                }
            },
            {
                "name": "e8-app-control",
                "properties": {
                    "targetResourceId": VM_INTERNAL_ID,
                    "complianceStatus": "Compliant",
                    "guestConfiguration": { "name": "e8-app-control" }
                }
            },
            {
                "name": "e8-windows-hardening",
                "properties": {
                    "targetResourceId": VM_INTERNAL_ID,
                    "complianceStatus": "Compliant",
                    "guestConfiguration": { "name": "e8-windows-hardening" }
                }
            }
        ]),
    );
    let res = evaluate_all(&mock, &configured_params(), now).await;
    assert_eq!(
        find_rule(&res, essential_eight::MACHINE_CONFIG_WINDOWS_HARDENING).outcome(),
        Outcome::Failed
    );

    // Network interface & public IP 403 errors do not gap MACHINE_CONFIG_WINDOWS_HARDENING.
    let mut mock = compliant_mock(now);
    mock.fail(
        "Microsoft.Network/networkInterfaces",
        collect::NETWORK_API,
        SourceError::PermissionDenied,
    );
    mock.fail(
        "Microsoft.Network/publicIPAddresses",
        collect::NETWORK_API,
        SourceError::PermissionDenied,
    );
    let res = evaluate_all(&mock, &configured_params(), now).await;
    let mc = find_rule(&res, essential_eight::MACHINE_CONFIG_WINDOWS_HARDENING);
    assert_eq!(mc.outcome(), Outcome::Passed);
    assert_eq!(mc.collection().coverage.state(), CoverageState::Complete);
}

#[tokio::test]
async fn p2_283_19_public_load_balancer_and_app_gateway_classify_vms_as_internet_facing() {
    let now = fixed_now();
    let params = Parameters::default();
    let lb_id = format!(
        "/subscriptions/{SUBSCRIPTION}/resourceGroups/nw-rg/providers/Microsoft.Network/loadBalancers/nw-pub-lb"
    );
    let lb_pool_id = format!("{lb_id}/backendAddressPools/web-pool");
    let appgw_id = format!(
        "/subscriptions/{SUBSCRIPTION}/resourceGroups/nw-rg/providers/Microsoft.Network/applicationGateways/nw-appgw"
    );
    let appgw_pool_id = format!("{appgw_id}/backendAddressPools/app-pool");

    // 1. VM without direct PIP placed behind a Public Load Balancer gets 14d non-critical SLA -> 15d FAILS.
    let mut mock = compliant_mock(now);
    mock.list(
        "Microsoft.Network/loadBalancers",
        collect::NETWORK_API,
        json!([{
            "id": lb_id,
            "name": "nw-pub-lb",
            "properties": {
                "frontendIPConfigurations": [{
                    "id": format!("{lb_id}/frontendIPConfigurations/pub-fe"),
                    "properties": { "publicIPAddress": { "id": PIP_ID } }
                }],
                "backendAddressPools": [{
                    "id": lb_pool_id,
                    "properties": {
                        "backendIPConfigurations": [{ "id": format!("{NIC_INTERNAL_ID}/ipConfigurations/ipconfig1") }]
                    }
                }]
            }
        }]),
    );
    mock.list(
        "Microsoft.Security/subAssessments",
        collect::SUB_ASSESSMENTS_API,
        json!([{
            "id": format!("{VM_INTERNAL_ID}/providers/Microsoft.Security/assessments/va/subAssessments/cve-15d"),
            "name": "cve-15d",
            "properties": {
                "status": { "code": "Unhealthy", "severity": "Medium" },
                "resourceDetails": { "id": VM_INTERNAL_ID },
                "additionalData": { "patchable": true, "publishedTime": (now - Duration::days(15)).to_rfc3339() }
            }
        }]),
    );
    let res = evaluate_all(&mock, &params, now).await;
    assert_eq!(
        find_rule(&res, essential_eight::DEFENDER_VULNERABILITY_SLA).outcome(),
        Outcome::Failed,
        "VM behind Public Load Balancer must use 14-day online SLA"
    );

    // 2. VM behind a Private (internal) Load Balancer keeps 30d internal SLA -> 15d PASSES.
    mock.list(
        "Microsoft.Network/loadBalancers",
        collect::NETWORK_API,
        json!([{
            "id": lb_id,
            "name": "nw-priv-lb",
            "properties": {
                "frontendIPConfigurations": [{
                    "id": format!("{lb_id}/frontendIPConfigurations/priv-fe"),
                    "properties": { "privateIPAddress": "10.0.1.4" }
                }],
                "backendAddressPools": [{
                    "id": lb_pool_id,
                    "properties": {
                        "backendIPConfigurations": [{ "id": format!("{NIC_INTERNAL_ID}/ipConfigurations/ipconfig1") }]
                    }
                }]
            }
        }]),
    );
    let res = evaluate_all(&mock, &params, now).await;
    assert_eq!(
        find_rule(&res, essential_eight::DEFENDER_VULNERABILITY_SLA).outcome(),
        Outcome::Passed,
        "VM behind Private Load Balancer stays internal (30-day SLA)"
    );

    // 3. VM behind a Public Application Gateway gets 14d online SLA -> 15d FAILS.
    mock.list(
        "Microsoft.Network/loadBalancers",
        collect::NETWORK_API,
        json!([]),
    );
    mock.list(
        "Microsoft.Network/applicationGateways",
        collect::NETWORK_API,
        json!([{
            "id": appgw_id,
            "name": "nw-appgw",
            "properties": {
                "frontendIPConfigurations": [{
                    "id": format!("{appgw_id}/frontendIPConfigurations/appgw-fe"),
                    "properties": { "publicIPAddress": { "id": PIP_ID } }
                }],
                "backendAddressPools": [{
                    "id": appgw_pool_id,
                    "properties": {
                        "backendIPConfigurations": [{ "id": format!("{NIC_INTERNAL_ID}/ipConfigurations/ipconfig1") }]
                    }
                }]
            }
        }]),
    );
    let res = evaluate_all(&mock, &params, now).await;
    assert_eq!(
        find_rule(&res, essential_eight::DEFENDER_VULNERABILITY_SLA).outcome(),
        Outcome::Failed,
        "VM behind Public Application Gateway must use 14-day online SLA"
    );
}

#[tokio::test]
async fn p2_283_20_resource_graph_truncation_malformed_list_and_unbounded_pagination() {
    // Resource Graph resultTruncated without $skipToken records PaginationGap.
    for truncated_val in [json!("true"), json!(true)] {
        let mut mock = MockFetch::new();
        mock.set_graph(
            "patchassessmentresources",
            Ok(json!({ "data": [{ "id": "r1" }], "resultTruncated": truncated_val })),
        );
        let listing = super::source::query_resource_graph(
            &mock,
            SUBSCRIPTION,
            collect::PATCH_SOFTWARE_PATCHES_QUERY,
        )
        .await;
        assert_eq!(listing.items.len(), 1);
        assert_eq!(listing.gap, Some(SourceError::PaginationGap));
    }

    // list_all with missing or non-array "value" records SourceError::Unavailable.
    for malformed in [json!({}), json!({ "value": "not-an-array" })] {
        let mut mock = MockFetch::new();
        let url = format!("{RESOURCE_MANAGER}/subscriptions/{SUBSCRIPTION}/test");
        mock.set(url.clone(), Ok(malformed));
        let listing = super::source::list_all(&mock, url).await;
        assert_eq!(listing.gap, Some(SourceError::Unavailable));
    }

    // list_all follows pagination to completion without any arbitrary page-count cap (Decision 2).
    let mut mock = MockFetch::new();
    let total_pages = 150usize;
    for page in 0..total_pages {
        let url = format!("{RESOURCE_MANAGER}/subscriptions/{SUBSCRIPTION}/paged?p={page}");
        let mut body = json!({ "value": [{ "index": page }] });
        if page + 1 < total_pages {
            body["nextLink"] = json!(format!(
                "{RESOURCE_MANAGER}/subscriptions/{SUBSCRIPTION}/paged?p={}",
                page + 1
            ));
        }
        mock.set(url, Ok(body));
    }
    let listing = super::source::list_all(
        &mock,
        format!("{RESOURCE_MANAGER}/subscriptions/{SUBSCRIPTION}/paged?p=0"),
    )
    .await;
    assert_eq!(listing.gap, None);
    assert_eq!(listing.items.len(), total_pages);
}

#[tokio::test]
async fn p2_283_21_restore_jobs_filter_encoding_canceled_warnings_and_newest_decides() {
    let now = fixed_now();
    let window = (now - Duration::days(30), now);
    let url = collect::recovery_restore_jobs_url(RSV_ID, Some(window));
    assert!(
        url.contains("%20"),
        "spaces in $filter must be percent-encoded: {url}"
    );
    assert!(
        url.contains("%27"),
        "quotes in $filter must be percent-encoded: {url}"
    );
    assert!(
        url.contains("%3A"),
        "colons in $filter must be percent-encoded: {url}"
    );
    assert!(url.contains("startTime") && url.contains("endTime") && url.contains("Restore"));

    // Single-L "Canceled" Restore job fails.
    let mut mock = compliant_mock(now);
    mock.set(
        url.clone(),
        Ok(json!({
            "value": [{
                "name": "restore-canceled",
                "properties": {
                    "operation": "Restore",
                    "status": "Canceled",
                    "startTime": (now - Duration::hours(4)).to_rfc3339(),
                    "endTime": (now - Duration::hours(3)).to_rfc3339()
                }
            }]
        })),
    );
    let res = evaluate_all(&mock, &configured_params(), now).await;
    assert_eq!(
        find_rule(&res, essential_eight::BACKUP_RESTORE_JOBS).outcome(),
        Outcome::Failed
    );

    // CompletedWithWarnings Restore job => InsufficientEvidence.
    mock.set(
        url.clone(),
        Ok(json!({
            "value": [{
                "name": "restore-warn",
                "properties": {
                    "operation": "Restore",
                    "status": "CompletedWithWarnings",
                    "startTime": (now - Duration::hours(4)).to_rfc3339(),
                    "endTime": (now - Duration::hours(3)).to_rfc3339()
                }
            }]
        })),
    );
    let res = evaluate_all(&mock, &configured_params(), now).await;
    assert_eq!(
        find_rule(&res, essential_eight::BACKUP_RESTORE_JOBS).outcome(),
        Outcome::InsufficientEvidence
    );

    // Decision 9: Failed restore 5d ago followed by newer Completed restore 1d ago => Passed.
    mock.set(
        url.clone(),
        Ok(json!({
            "value": [
                {
                    "name": "restore-old-fail",
                    "properties": {
                        "operation": "Restore",
                        "status": "Failed",
                        "startTime": (now - Duration::days(5)).to_rfc3339(),
                        "endTime": (now - Duration::days(5)).to_rfc3339()
                    }
                },
                {
                    "name": "restore-new-ok",
                    "properties": {
                        "operation": "Restore",
                        "status": "Completed",
                        "startTime": (now - Duration::days(1)).to_rfc3339(),
                        "endTime": (now - Duration::days(1)).to_rfc3339()
                    }
                }
            ]
        })),
    );
    let res = evaluate_all(&mock, &configured_params(), now).await;
    assert_eq!(
        find_rule(&res, essential_eight::BACKUP_RESTORE_JOBS).outcome(),
        Outcome::Passed
    );

    // Decision 9: Completed restore 5d ago followed by newer Failed restore 1d ago => Failed.
    mock.set(
        url,
        Ok(json!({
            "value": [
                {
                    "name": "restore-old-ok",
                    "properties": {
                        "operation": "Restore",
                        "status": "Completed",
                        "startTime": (now - Duration::days(5)).to_rfc3339(),
                        "endTime": (now - Duration::days(5)).to_rfc3339()
                    }
                },
                {
                    "name": "restore-new-fail",
                    "properties": {
                        "operation": "Restore",
                        "status": "Failed",
                        "startTime": (now - Duration::days(1)).to_rfc3339(),
                        "endTime": (now - Duration::days(1)).to_rfc3339()
                    }
                }
            ]
        })),
    );
    let res = evaluate_all(&mock, &configured_params(), now).await;
    assert_eq!(
        find_rule(&res, essential_eight::BACKUP_RESTORE_JOBS).outcome(),
        Outcome::Failed
    );
}

#[tokio::test]
async fn p3_283_30_vm_os_deallocated_image_fallback_normalization_and_specific_display() {
    let now = fixed_now();

    // Running VM without osName MUST NOT fall back to storageProfile.imageReference.
    let mut mock = compliant_mock(now);
    mock.set(
        format!(
            "{RESOURCE_MANAGER}{VM_PUBLIC_ID}/instanceView?api-version={}",
            collect::COMPUTE_API
        ),
        Ok(json!({ "statuses": [{ "code": "PowerState/running" }] })),
    );
    let res = evaluate_all(&mock, &configured_params(), now).await;
    assert_eq!(
        find_rule(&res, essential_eight::VM_OS_VERSION_AND_EOL).outcome(),
        Outcome::InsufficientEvidence,
        "running VM missing osName must not fall back to imageReference"
    );

    // Deallocated VM without osName DOES fall back to normalized marketplace imageReference.
    mock.set(
        format!(
            "{RESOURCE_MANAGER}{VM_PUBLIC_ID}/instanceView?api-version={}",
            collect::COMPUTE_API
        ),
        Ok(json!({ "statuses": [{ "code": "PowerState/deallocated" }] })),
    );
    let res = evaluate_all(&mock, &configured_params(), now).await;
    assert_eq!(
        find_rule(&res, essential_eight::VM_OS_VERSION_AND_EOL).outcome(),
        Outcome::Passed,
        "deallocated VM with WindowsServer / 2025-datacenter imageReference must normalize and pass"
    );

    // Failing Ubuntu 20.04 displays "Ubuntu 20.04" (not bare "ubuntu").
    mock.set(
        format!(
            "{RESOURCE_MANAGER}{VM_PUBLIC_ID}/instanceView?api-version={}",
            collect::COMPUTE_API
        ),
        Ok(json!({
            "osName": "Ubuntu",
            "osVersion": "20.04",
            "statuses": [{ "code": "PowerState/running" }]
        })),
    );
    let res = evaluate_all(&mock, &configured_params(), now).await;
    let check = find_rule(&res, essential_eight::VM_OS_VERSION_AND_EOL);
    assert_eq!(check.outcome(), Outcome::Failed);
    assert!(
        check
            .observations()
            .iter()
            .any(|obs| obs.detail.contains("Ubuntu 20.04")),
        "failing observation must display specific OS+version"
    );
}

#[tokio::test]
async fn p3_283_31_data_protection_all_storage_settings_and_ra_gzrs_tiers() {
    let now = fixed_now();

    // Second LocallyRedundant entry in storageSettings must fail.
    let mut mock = compliant_mock(now);
    mock.list(
        "Microsoft.DataProtection/backupVaults",
        collect::DATA_PROTECTION_API,
        json!([{
            "id": DPV_ID,
            "name": "nw-dpv",
            "properties": {
                "storageSettings": [
                    { "type": "GeoRedundant", "datastoreType": "VaultStore" },
                    { "type": "LocallyRedundant", "datastoreType": "ArchiveStore" }
                ],
                "featureSettings": { "crossRegionRestoreSettings": { "state": "Enabled" } },
                "securitySettings": {
                    "immutabilitySettings": { "state": "Locked" },
                    "softDeleteSettings": { "state": "AlwaysOn", "retentionDurationInDays": 14 }
                }
            }
        }]),
    );
    let res = evaluate_all(&mock, &configured_params(), now).await;
    assert_eq!(
        find_rule(&res, essential_eight::BACKUP_VAULT_SECURITY_AND_RESILIENCE).outcome(),
        Outcome::Failed
    );

    // ReadAccessGeoZoneRedundant satisfies GeoRedundant and ZoneRedundant requirements.
    mock.list(
        "Microsoft.DataProtection/backupVaults",
        collect::DATA_PROTECTION_API,
        json!([{
            "id": DPV_ID,
            "name": "nw-dpv",
            "properties": {
                "storageSettings": [
                    { "type": "ReadAccessGeoZoneRedundant", "datastoreType": "VaultStore" }
                ],
                "featureSettings": { "crossRegionRestoreSettings": { "state": "Enabled" } },
                "securitySettings": {
                    "immutabilitySettings": { "state": "Locked" },
                    "softDeleteSettings": { "state": "AlwaysOn", "retentionDurationInDays": 14 }
                }
            }
        }]),
    );
    let res = evaluate_all(&mock, &configured_params(), now).await;
    assert_eq!(
        find_rule(&res, essential_eight::BACKUP_VAULT_SECURITY_AND_RESILIENCE).outcome(),
        Outcome::Passed
    );
}

#[tokio::test]
async fn p3_283_32_defender_eol_assessments_scoped_to_online_services() {
    let now = fixed_now();

    // Unhealthy VM OS and SQL EOL assessments do NOT fail UNSUPPORTED_ONLINE_SERVICE_RUNTIMES.
    let mut mock = compliant_mock(now);
    mock.list(
        "Microsoft.Security/assessments",
        collect::ASSESSMENTS_API,
        json!([
            {
                "id": format!("{VM_PUBLIC_ID}/providers/Microsoft.Security/assessments/vm-eol"),
                "name": "vm-eol",
                "properties": {
                    "displayName": "Virtual machines should not run an end of support operating system",
                    "status": { "code": "Unhealthy" },
                    "resourceDetails": { "id": VM_PUBLIC_ID }
                }
            },
            {
                "name": "sql-eol",
                "properties": {
                    "displayName": "SQL databases should run a supported version",
                    "status": { "code": "Unhealthy" }
                }
            }
        ]),
    );
    let res = evaluate_all(&mock, &configured_params(), now).await;
    assert_eq!(
        find_rule(&res, essential_eight::UNSUPPORTED_ONLINE_SERVICE_RUNTIMES).outcome(),
        Outcome::Passed
    );

    // Unhealthy App Service EOL assessment DOES fail UNSUPPORTED_ONLINE_SERVICE_RUNTIMES.
    mock.list(
        "Microsoft.Security/assessments",
        collect::ASSESSMENTS_API,
        json!([{
            "id": format!("{WEBAPP_ID}/providers/Microsoft.Security/assessments/webapp-eol"),
            "name": "webapp-eol",
            "properties": {
                "displayName": "App Service apps should not run an unsupported runtime",
                "status": { "code": "Unhealthy" },
                "resourceDetails": { "id": WEBAPP_ID }
            }
        }]),
    );
    let res = evaluate_all(&mock, &configured_params(), now).await;
    assert_eq!(
        find_rule(&res, essential_eight::UNSUPPORTED_ONLINE_SERVICE_RUNTIMES).outcome(),
        Outcome::Failed
    );
}

#[tokio::test]
async fn p3_283_33_foreign_group_treated_as_unexpanded_group() {
    let now = fixed_now();
    let mut mock = compliant_mock(now);
    mock.set(
        collect::vault_role_assignments_url(RSV_ID),
        Ok(json!({
            "value": [{
                "name": "foreign-group-op",
                "properties": {
                    "principalId": ADMIN_PRINCIPAL,
                    "principalType": "ForeignGroup",
                    "roleDefinitionId": format!("/subscriptions/{SUBSCRIPTION}/providers/Microsoft.Authorization/roleDefinitions/00c29273-979b-4161-815c-10b084fb9324"),
                    "scope": RSV_ID
                }
            }]
        })),
    );
    let res = evaluate_all(&mock, &configured_params(), now).await;
    let rbac = find_rule(&res, essential_eight::BACKUP_VAULT_RBAC_CONTROLS);
    assert_eq!(rbac.outcome(), Outcome::InsufficientEvidence);
    assert!(
        rbac.observations()
            .iter()
            .any(|obs| obs.detail.contains("ForeignGroup"))
    );
}

#[tokio::test]
async fn q6_q8_api_version_app_control_sets_cross_sub_dcr_and_exploited_sla() {
    let now = fixed_now();

    // Q6: Recovery Services API version is verified against Microsoft Learn REST reference.
    assert_eq!(collect::RECOVERY_SERVICES_API, "2025-02-01");

    let dcr_json = |id: &str, xpaths: &[&str]| {
        json!({
            "id": id,
            "name": "e8-dcr",
            "properties": {
                "dataSources": {
                    "windowsEventLogs": [{
                        "name": "e8-events",
                        "streams": ["Microsoft-Event"],
                        "xPathQueries": xpaths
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
                    { "streams": ["Microsoft-Event"], "destinations": ["central-law"] },
                    { "streams": ["Custom-PowerShellTranscripts_CL"], "destinations": ["central-law"] }
                ]
            }
        })
    };

    // Q8.1a: WDAC-only (CodeIntegrity/Operational without AppLocker channels) PASSES.
    let mut mock = compliant_mock(now);
    mock.list(
        "Microsoft.Insights/dataCollectionRules",
        collect::MONITOR_DCR_API,
        json!([dcr_json(
            DCR_ID,
            &[
                "Microsoft-Windows-CodeIntegrity/Operational!*[System[(EventID=3090 or EventID=3077)]]",
                "Microsoft-Windows-PowerShell/Operational!*[System[(EventID=4103 or EventID=4104)]]",
                "Security!*[System[(EventID=4688)]]"
            ]
        )]),
    );
    let res = evaluate_all(&mock, &Parameters::default(), now).await;
    assert_eq!(
        find_rule(&res, essential_eight::MONITOR_DCR_WINDOWS_EVENT_LOGGING).outcome(),
        Outcome::Passed,
        "WDAC-only DCR with allowed+blocked IDs and PowerShell 4103+4104 must pass"
    );

    // Q8.1b: AppLocker-only (all 3 AppLocker channels without CodeIntegrity/Operational) PASSES.
    mock.list(
        "Microsoft.Insights/dataCollectionRules",
        collect::MONITOR_DCR_API,
        json!([dcr_json(
            DCR_ID,
            &[
                "Microsoft-Windows-AppLocker/EXE and DLL!*[System[(EventID=8002 or EventID=8004)]]",
                "Microsoft-Windows-AppLocker/MSI and Script!*[System[(EventID=8005 or EventID=8007)]]",
                "Microsoft-Windows-AppLocker/Packaged app-Execution!*[System[(EventID=8020 or EventID=8022)]]",
                "Microsoft-Windows-PowerShell/Operational!*[System[(EventID=4103 or EventID=4104)]]",
                "Security!*[System[(EventID=4688)]]"
            ]
        )]),
    );
    let res = evaluate_all(&mock, &Parameters::default(), now).await;
    assert_eq!(
        find_rule(&res, essential_eight::MONITOR_DCR_WINDOWS_EVENT_LOGGING).outcome(),
        Outcome::Passed,
        "AppLocker-only DCR with valid allowed+blocked IDs must pass"
    );

    // Q8.1c: AppLocker/MSI and Script with 8005 + 8028 (not 8006/8007) FAILS.
    mock.list(
        "Microsoft.Insights/dataCollectionRules",
        collect::MONITOR_DCR_API,
        json!([dcr_json(
            DCR_ID,
            &[
                "Microsoft-Windows-AppLocker/EXE and DLL!*",
                "Microsoft-Windows-AppLocker/MSI and Script!*[System[(EventID=8005 or EventID=8028)]]",
                "Microsoft-Windows-AppLocker/Packaged app-Execution!*",
                "Microsoft-Windows-PowerShell/Operational!*",
                "Security!*[System[(EventID=4688)]]"
            ]
        )]),
    );
    let res = evaluate_all(&mock, &Parameters::default(), now).await;
    assert_eq!(
        find_rule(&res, essential_eight::MONITOR_DCR_WINDOWS_EVENT_LOGGING).outcome(),
        Outcome::Failed,
        "AppLocker MSI/Script requires 8006/8007 (not 8028)"
    );

    // Q8.2: Cross-subscription DCR passes when readable and reports InsufficientEvidence naming it on 403.
    let remote_dcr_id = "/subscriptions/99999999-aaaa-bbbb-cccc-dddddddddddd/resourceGroups/mgmt-rg/providers/Microsoft.Insights/dataCollectionRules/central-e8-dcr";
    let mut mock = compliant_mock(now);
    mock.list(
        "Microsoft.Insights/dataCollectionRules",
        collect::MONITOR_DCR_API,
        json!([]),
    );
    for vm_id in [VM_PUBLIC_ID, VM_INTERNAL_ID] {
        mock.set(
            format!(
                "{RESOURCE_MANAGER}{vm_id}/providers/Microsoft.Insights/dataCollectionRuleAssociations?api-version={}",
                collect::MONITOR_DCR_API
            ),
            Ok(json!({ "value": [{ "name": "central-assoc", "properties": { "dataCollectionRuleId": remote_dcr_id } }] })),
        );
    }
    mock.set(
        format!(
            "{RESOURCE_MANAGER}{remote_dcr_id}?api-version={}",
            collect::MONITOR_DCR_API
        ),
        Ok(dcr_json(
            remote_dcr_id,
            &[
                "Microsoft-Windows-CodeIntegrity/Operational!*",
                "Microsoft-Windows-PowerShell/Operational!*",
                "Security!*[System[(EventID=4688)]]",
            ],
        )),
    );
    let res = evaluate_all(&mock, &Parameters::default(), now).await;
    assert_eq!(
        find_rule(&res, essential_eight::MONITOR_DCR_WINDOWS_EVENT_LOGGING).outcome(),
        Outcome::Passed,
        "readable cross-subscription DCR must pass"
    );

    mock.set(
        format!(
            "{RESOURCE_MANAGER}{remote_dcr_id}?api-version={}",
            collect::MONITOR_DCR_API
        ),
        Err(SourceError::PermissionDenied),
    );
    let res = evaluate_all(&mock, &Parameters::default(), now).await;
    let dcr_res = find_rule(&res, essential_eight::MONITOR_DCR_WINDOWS_EVENT_LOGGING);
    assert_eq!(dcr_res.outcome(), Outcome::InsufficientEvidence);
    assert!(
        dcr_res
            .collection()
            .coverage
            .reasons()
            .contains(&CoverageReason::MissingPermission)
    );
    assert!(
        dcr_res
            .observations()
            .iter()
            .any(|obs| obs.detail.contains(remote_dcr_id)),
        "unreadable cross-subscription DCR must be named in observations"
    );

    // Q8.3: Exploited non-critical finding triggers 48h SLA (fails at 49h), while missing
    // exploitability metadata records that fact in the SLA observation.
    let mut mock = compliant_mock(now);
    mock.list(
        "Microsoft.Security/subAssessments",
        collect::SUB_ASSESSMENTS_API,
        json!([{
            "id": format!("{VM_INTERNAL_ID}/providers/Microsoft.Security/assessments/va/subAssessments/cve-exploited"),
            "name": "cve-exploited",
            "properties": {
                "status": { "code": "Unhealthy", "severity": "Medium" },
                "resourceDetails": { "id": VM_INTERNAL_ID },
                "additionalData": {
                    "patchable": true,
                    "isExploited": true,
                    "publishedTime": (now - Duration::hours(49)).to_rfc3339()
                }
            }
        }]),
    );
    let res = evaluate_all(&mock, &Parameters::default(), now).await;
    assert_eq!(
        find_rule(&res, essential_eight::DEFENDER_VULNERABILITY_SLA).outcome(),
        Outcome::Failed,
        "exploited Medium finding at 49h must exceed 48h SLA"
    );

    mock.list(
        "Microsoft.Security/subAssessments",
        collect::SUB_ASSESSMENTS_API,
        json!([{
            "id": format!("{VM_INTERNAL_ID}/providers/Microsoft.Security/assessments/va/subAssessments/cve-no-exploit-meta"),
            "name": "cve-no-exploit-meta",
            "properties": {
                "status": { "code": "Unhealthy", "severity": "Medium" },
                "resourceDetails": { "id": VM_INTERNAL_ID },
                "additionalData": {
                    "patchable": true,
                    "publishedTime": (now - Duration::days(5)).to_rfc3339()
                }
            }
        }]),
    );
    let res = evaluate_all(&mock, &Parameters::default(), now).await;
    let sla = find_rule(&res, essential_eight::DEFENDER_VULNERABILITY_SLA);
    assert_eq!(sla.outcome(), Outcome::Passed);
    assert!(
        sla.observations()
            .iter()
            .any(|obs| obs.detail.to_ascii_lowercase().contains("exploitability")),
        "observation must state when exploitability metadata was not available"
    );
}

#[tokio::test]
async fn p2_283_40_free_plan_disabled_extension_alongside_standard_p2_passes() {
    let now = fixed_now();
    let params = Parameters::default();

    // 1. Free CloudPosture with disabled AgentlessVmScanning alongside Standard VirtualMachines P2
    // with AgentlessVmScanning enabled and no Update Manager scans -> both coverage and SLA pass.
    for free_plan in ["CloudPosture", "Containers"] {
        let mut mock = compliant_mock(now);
        let other_free = if free_plan == "CloudPosture" {
            "Containers"
        } else {
            "CloudPosture"
        };
        mock.list(
            "Microsoft.Security/pricings",
            collect::PRICINGS_API,
            json!([
                {
                    "name": "VirtualMachines",
                    "properties": {
                        "pricingTier": "Standard",
                        "subPlan": "P2",
                        "extensions": [{ "name": "AgentlessVmScanning", "isEnabled": "True" }]
                    }
                },
                {
                    "name": free_plan,
                    "properties": {
                        "pricingTier": "Free",
                        "extensions": [{ "name": "AgentlessVmScanning", "isEnabled": "False" }]
                    }
                },
                { "name": other_free, "properties": { "pricingTier": "Free" } }
            ]),
        );
        mock.list(
            "Microsoft.Security/assessments",
            collect::ASSESSMENTS_API,
            json!([]),
        );
        mock.set_graph("softwarepatches", Ok(json!({ "data": [] })));
        mock.set_graph("patchassessmentresults'", Ok(json!({ "data": [] })));

        let res = evaluate_all(&mock, &params, now).await;
        assert_eq!(
            find_rule(
                &res,
                essential_eight::DEFENDER_VULNERABILITY_SCANNING_COVERAGE
            )
            .outcome(),
            Outcome::Passed,
            "Free {free_plan} with disabled AgentlessVmScanning must not fail Standard VirtualMachines P2 coverage"
        );
        assert_eq!(
            find_rule(&res, essential_eight::DEFENDER_VULNERABILITY_SLA).outcome(),
            Outcome::Passed,
            "Free {free_plan} with disabled AgentlessVmScanning must not degrade Standard VirtualMachines P2 SLA"
        );
    }

    // 2. Free CloudPosture with disabled AgentlessVmScanning alongside Standard VirtualMachines P2
    // (without explicit extensions) and a Healthy subscription VA assessment -> both pass.
    let mut mock = compliant_mock(now);
    mock.list(
        "Microsoft.Security/pricings",
        collect::PRICINGS_API,
        json!([
            {
                "name": "VirtualMachines",
                "properties": { "pricingTier": "Standard", "subPlan": "P2" }
            },
            {
                "name": "CloudPosture",
                "properties": {
                    "pricingTier": "Free",
                    "extensions": [{ "name": "AgentlessVmScanning", "isEnabled": "False" }]
                }
            },
            { "name": "Containers", "properties": { "pricingTier": "Free" } }
        ]),
    );
    mock.set_graph("softwarepatches", Ok(json!({ "data": [] })));
    mock.set_graph("patchassessmentresults'", Ok(json!({ "data": [] })));

    let res = evaluate_all(&mock, &params, now).await;
    assert_eq!(
        find_rule(
            &res,
            essential_eight::DEFENDER_VULNERABILITY_SCANNING_COVERAGE
        )
        .outcome(),
        Outcome::Passed,
        "Free CloudPosture disabled extension must not cancel Standard VirtualMachines P2 + Healthy VA"
    );
    assert_eq!(
        find_rule(&res, essential_eight::DEFENDER_VULNERABILITY_SLA).outcome(),
        Outcome::Passed,
        "Free CloudPosture disabled extension must not degrade SLA for Standard VirtualMachines P2 + Healthy VA"
    );
}

#[tokio::test]
async fn p2_283_40_all_free_subscription_with_disabled_extension_is_insufficient() {
    let now = fixed_now();
    let params = Parameters::default();

    let mut mock = compliant_mock(now);
    mock.list(
        "Microsoft.Security/pricings",
        collect::PRICINGS_API,
        json!([
            {
                "name": "VirtualMachines",
                "properties": {
                    "pricingTier": "Free",
                    "extensions": [{ "name": "AgentlessVmScanning", "isEnabled": "False" }]
                }
            },
            {
                "name": "CloudPosture",
                "properties": {
                    "pricingTier": "Free",
                    "extensions": [{ "name": "AgentlessVmScanning", "isEnabled": "False" }]
                }
            },
            { "name": "Containers", "properties": { "pricingTier": "Free" } }
        ]),
    );
    mock.list(
        "Microsoft.Security/assessments",
        collect::ASSESSMENTS_API,
        json!([]),
    );
    mock.list(
        "Microsoft.Security/subAssessments",
        collect::SUB_ASSESSMENTS_API,
        json!([]),
    );
    mock.set_graph("softwarepatches", Ok(json!({ "data": [] })));
    mock.set_graph("patchassessmentresults'", Ok(json!({ "data": [] })));

    let res = evaluate_all(&mock, &params, now).await;
    assert_eq!(
        find_rule(
            &res,
            essential_eight::DEFENDER_VULNERABILITY_SCANNING_COVERAGE
        )
        .outcome(),
        Outcome::InsufficientEvidence,
        "all-Free subscription with disabled AgentlessVmScanning and no other evidence must return InsufficientEvidence, not Failed"
    );
    assert_eq!(
        find_rule(&res, essential_eight::DEFENDER_VULNERABILITY_SLA).outcome(),
        Outcome::InsufficientEvidence,
        "all-Free subscription with no other evidence must return InsufficientEvidence for SLA"
    );
}

#[tokio::test]
async fn p2_283_40_two_standard_plans_one_enabling_agentless_passes() {
    let now = fixed_now();
    let params = Parameters::default();

    let cases = [
        (
            "VirtualMachines enabled, CloudPosture disabled",
            json!([
                {
                    "name": "VirtualMachines",
                    "properties": {
                        "pricingTier": "Standard",
                        "subPlan": "P2",
                        "extensions": [{ "name": "AgentlessVmScanning", "isEnabled": "True" }]
                    }
                },
                {
                    "name": "CloudPosture",
                    "properties": {
                        "pricingTier": "Standard",
                        "extensions": [{ "name": "AgentlessVmScanning", "isEnabled": "False" }]
                    }
                },
                { "name": "Containers", "properties": { "pricingTier": "Free" } }
            ]),
        ),
        (
            "CloudPosture enabled, VirtualMachines disabled",
            json!([
                {
                    "name": "VirtualMachines",
                    "properties": {
                        "pricingTier": "Standard",
                        "subPlan": "P2",
                        "extensions": [{ "name": "AgentlessVmScanning", "isEnabled": "False" }]
                    }
                },
                {
                    "name": "CloudPosture",
                    "properties": {
                        "pricingTier": "Standard",
                        "extensions": [
                            { "name": "AgentlessVmScanning", "isEnabled": "True" },
                            { "name": "ContainerRegistriesVulnerabilityAssessments", "isEnabled": "False" }
                        ]
                    }
                },
                { "name": "Containers", "properties": { "pricingTier": "Free" } }
            ]),
        ),
    ];

    for (label, pricings) in cases {
        let mut mock = compliant_mock(now);
        mock.list(
            "Microsoft.Security/pricings",
            collect::PRICINGS_API,
            pricings,
        );
        mock.list(
            "Microsoft.Security/assessments",
            collect::ASSESSMENTS_API,
            json!([]),
        );
        mock.set_graph("softwarepatches", Ok(json!({ "data": [] })));
        mock.set_graph("patchassessmentresults'", Ok(json!({ "data": [] })));

        let res = evaluate_all(&mock, &params, now).await;
        assert_eq!(
            find_rule(
                &res,
                essential_eight::DEFENDER_VULNERABILITY_SCANNING_COVERAGE
            )
            .outcome(),
            Outcome::Passed,
            "dual Standard plans ({label}) must pass scanning coverage"
        );
        assert_eq!(
            find_rule(&res, essential_eight::DEFENDER_VULNERABILITY_SLA).outcome(),
            Outcome::Passed,
            "dual Standard plans ({label}) must pass vulnerability SLA"
        );
    }
}

#[tokio::test]
async fn p2_283_40_healthy_per_vm_va_assessment_decides_coverage_per_vm() {
    let now = fixed_now();
    let params = Parameters::default();

    let vm_va_assessment = |vm_id: &str| {
        json!({
            "id": format!("{vm_id}/providers/Microsoft.Security/assessments/ffff0522-1e88-47fc-8382-2a80ba848f5d"),
            "name": "ffff0522-1e88-47fc-8382-2a80ba848f5d",
            "properties": {
                "displayName": "Machines should have a vulnerability assessment solution",
                "resourceDetails": { "id": vm_id },
                "status": { "code": "Healthy" }
            }
        })
    };

    let disabled_vm_pricings = json!([
        {
            "name": "VirtualMachines",
            "properties": {
                "pricingTier": "Standard",
                "subPlan": "P2",
                "extensions": [{ "name": "AgentlessVmScanning", "isEnabled": "False" }]
            }
        },
        { "name": "CloudPosture", "properties": { "pricingTier": "Free" } },
        { "name": "Containers", "properties": { "pricingTier": "Free" } }
    ]);

    // 1. Both VMs covered by Healthy per-VM Defender VA assessments alongside disabled
    // AgentlessVmScanning -> both coverage and SLA pass.
    let mut mock = compliant_mock(now);
    mock.list(
        "Microsoft.Security/pricings",
        collect::PRICINGS_API,
        disabled_vm_pricings.clone(),
    );
    mock.list(
        "Microsoft.Security/assessments",
        collect::ASSESSMENTS_API,
        json!([
            vm_va_assessment(VM_PUBLIC_ID),
            vm_va_assessment(VM_INTERNAL_ID)
        ]),
    );
    mock.set_graph("softwarepatches", Ok(json!({ "data": [] })));
    mock.set_graph("patchassessmentresults'", Ok(json!({ "data": [] })));

    let res = evaluate_all(&mock, &params, now).await;
    assert_eq!(
        find_rule(
            &res,
            essential_eight::DEFENDER_VULNERABILITY_SCANNING_COVERAGE
        )
        .outcome(),
        Outcome::Passed,
        "VMs covered by Healthy per-VM VA assessments must pass coverage even when AgentlessVmScanning is disabled"
    );
    assert_eq!(
        find_rule(&res, essential_eight::DEFENDER_VULNERABILITY_SLA).outcome(),
        Outcome::Passed,
        "VMs covered by Healthy per-VM VA assessments must pass SLA even when AgentlessVmScanning is disabled"
    );

    // 2. Mixed per-VM coverage: nw-web-01 has a Healthy per-VM VA assessment, nw-app-01 has none.
    // Coverage must decide per VM (nw-web-01 covered, nw-app-01 uncovered) in both rules.
    let mut mock = compliant_mock(now);
    mock.list(
        "Microsoft.Security/pricings",
        collect::PRICINGS_API,
        disabled_vm_pricings,
    );
    mock.list(
        "Microsoft.Security/assessments",
        collect::ASSESSMENTS_API,
        json!([vm_va_assessment(VM_PUBLIC_ID)]),
    );
    mock.set_graph("softwarepatches", Ok(json!({ "data": [] })));
    mock.set_graph("patchassessmentresults'", Ok(json!({ "data": [] })));

    let res = evaluate_all(&mock, &params, now).await;
    let coverage = find_rule(
        &res,
        essential_eight::DEFENDER_VULNERABILITY_SCANNING_COVERAGE,
    );
    assert_eq!(
        coverage.outcome(),
        Outcome::Failed,
        "uncovered nw-app-01 must fail scanning coverage"
    );
    assert!(
        coverage.observations().iter().any(|obs| {
            obs.detail.contains("nw-web-01")
                && obs
                    .detail
                    .contains("covered by active Defender VM vulnerability scanning")
        }),
        "nw-web-01 must be reported as covered by active Defender VM scanning; got: {:?}",
        coverage.observations()
    );
    assert!(
        coverage.observations().iter().any(|obs| {
            obs.detail.contains("nw-app-01")
                && obs
                    .detail
                    .contains("no active Defender VM vulnerability assessment")
        }),
        "nw-app-01 must be reported as missing VM scan; got: {:?}",
        coverage.observations()
    );

    let sla = find_rule(&res, essential_eight::DEFENDER_VULNERABILITY_SLA);
    assert_eq!(
        sla.outcome(),
        Outcome::InsufficientEvidence,
        "uncovered nw-app-01 must make vulnerability SLA InsufficientEvidence"
    );
    assert!(
        sla.observations().iter().any(|obs| {
            obs.detail.contains("nw-app-01")
                && obs
                    .detail
                    .contains("no active Defender VM vulnerability scanner coverage")
        }),
        "SLA must report missing scanner coverage for nw-app-01; got: {:?}",
        sla.observations()
    );
    assert!(
        !sla.observations().iter().any(|obs| {
            obs.detail.contains("nw-web-01")
                && obs
                    .detail
                    .contains("no active Defender VM vulnerability scanner coverage")
        }),
        "SLA must not report missing scanner coverage for covered nw-web-01; got: {:?}",
        sla.observations()
    );
}

#[tokio::test]
async fn p2_283_40_genuine_disabled_extension_without_other_coverage_still_fails() {
    let now = fixed_now();
    let params = Parameters::default();

    let mut mock = compliant_mock(now);
    mock.list(
        "Microsoft.Security/pricings",
        collect::PRICINGS_API,
        json!([
            {
                "name": "VirtualMachines",
                "properties": {
                    "pricingTier": "Standard",
                    "subPlan": "P2",
                    "extensions": [{ "name": "AgentlessVmScanning", "isEnabled": "False" }]
                }
            },
            { "name": "CloudPosture", "properties": { "pricingTier": "Free" } },
            { "name": "Containers", "properties": { "pricingTier": "Free" } }
        ]),
    );
    mock.list(
        "Microsoft.Security/assessments",
        collect::ASSESSMENTS_API,
        json!([]),
    );
    mock.set_graph("softwarepatches", Ok(json!({ "data": [] })));
    mock.set_graph("patchassessmentresults'", Ok(json!({ "data": [] })));

    let res = evaluate_all(&mock, &params, now).await;
    assert_eq!(
        find_rule(
            &res,
            essential_eight::DEFENDER_VULNERABILITY_SCANNING_COVERAGE
        )
        .outcome(),
        Outcome::Failed,
        "Standard VirtualMachines plan with disabled AgentlessVmScanning and no other active coverage must remain Failed"
    );
    assert_eq!(
        find_rule(&res, essential_eight::DEFENDER_VULNERABILITY_SLA).outcome(),
        Outcome::InsufficientEvidence,
        "Standard VirtualMachines plan with disabled AgentlessVmScanning and no other active coverage must keep SLA InsufficientEvidence"
    );
}

fn dcr_with_powershell_xpaths(ps_xpaths: &[&str]) -> Value {
    let mut xpaths = vec![
        "Microsoft-Windows-CodeIntegrity/Operational!*",
        "Security!*[System[(EventID=4688)]]",
    ];
    xpaths.extend_from_slice(ps_xpaths);
    json!([{
        "id": DCR_ID,
        "name": "nw-e8-dcr",
        "properties": {
            "dataSources": {
                "windowsEventLogs": [{
                    "name": "e8-events",
                    "streams": ["Microsoft-Event"],
                    "xPathQueries": xpaths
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
                { "streams": ["Microsoft-Event"], "destinations": ["central-law"] },
                { "streams": ["Custom-PowerShellTranscripts_CL"], "destinations": ["central-law"] }
            ]
        }
    }])
}

#[tokio::test]
async fn p2_283_41_powershell_level_only_xpath_covering_warning_and_info_passes() {
    let now = fixed_now();
    let params = Parameters::default();

    let passing_cases: [(&str, &[&str]); 4] = [
        (
            "Level<=4 covers Warning (3) and Information (4)",
            &["Microsoft-Windows-PowerShell/Operational!*[System[(Level<=4)]]"],
        ),
        (
            "standard Azure Portal Level=1..4 XPath covers Warning (3) and Information (4)",
            &[
                "Microsoft-Windows-PowerShell/Operational!*[System[(Level=1 or Level=2 or Level=3 or Level=4)]]",
            ],
        ),
        (
            "Level=3 or Level=4 covers Warning (3) and Information (4)",
            &["Microsoft-Windows-PowerShell/Operational!*[System[(Level=3 or Level=4)]]"],
        ),
        (
            "separate Level=3 and Level=4 XPaths together cover Warning (3) and Information (4)",
            &[
                "Microsoft-Windows-PowerShell/Operational!*[System[(Level=3)]]",
                "Microsoft-Windows-PowerShell/Operational!*[System[(Level=4)]]",
            ],
        ),
    ];

    let mut failures = Vec::new();
    for (label, ps_xpaths) in passing_cases {
        let mut mock = compliant_mock(now);
        mock.list(
            "Microsoft.Insights/dataCollectionRules",
            collect::MONITOR_DCR_API,
            dcr_with_powershell_xpaths(ps_xpaths),
        );
        let res = evaluate_all(&mock, &params, now).await;
        let outcome = find_rule(&res, essential_eight::MONITOR_DCR_WINDOWS_EVENT_LOGGING).outcome();
        if outcome != Outcome::Passed {
            failures.push(format!("{label}: got {outcome:?}"));
        }
    }
    assert!(
        failures.is_empty(),
        "positive PowerShell level-only XPaths covering Warning (3) and Information (4) must pass; failures: {failures:?}"
    );
}

#[tokio::test]
async fn p2_283_41_powershell_insufficient_negated_or_unrelated_xpath_still_fails() {
    let now = fixed_now();
    let params = Parameters::default();

    let failing_cases: [(&str, &str); 12] = [
        (
            "Error and Critical only (Level=1 or Level=2)",
            "Microsoft-Windows-PowerShell/Operational!*[System[(Level=1 or Level=2)]]",
        ),
        (
            "Error, Critical and LogAlways only (Level<=2)",
            "Microsoft-Windows-PowerShell/Operational!*[System[(Level<=2)]]",
        ),
        (
            "Warning only (Level=3) misses Information 4103 and 4104",
            "Microsoft-Windows-PowerShell/Operational!*[System[(Level=3)]]",
        ),
        (
            "Information only (Level=4) misses Warning 4104",
            "Microsoft-Windows-PowerShell/Operational!*[System[(Level=4)]]",
        ),
        (
            "Information and Verbose only (Level>=4) misses Warning 4104",
            "Microsoft-Windows-PowerShell/Operational!*[System[(Level>=4)]]",
        ),
        (
            "contradictory Level=3 and Level=4 yields empty mask",
            "Microsoft-Windows-PowerShell/Operational!*[System[(Level=3 and Level=4)]]",
        ),
        (
            "negated filter using not( must fail",
            "Microsoft-Windows-PowerShell/Operational!*[System[not(Level=5)]]",
        ),
        (
            "negated filter using != must fail",
            "Microsoft-Windows-PowerShell/Operational!*[System[(Level!=1)]]",
        ),
        (
            "Level<=4 combined with negated EventID not( must fail",
            "Microsoft-Windows-PowerShell/Operational!*[System[(Level<=4 and not(EventID=4104))]]",
        ),
        (
            "Level<=4 combined with negated EventID != must fail",
            "Microsoft-Windows-PowerShell/Operational!*[System[(Level<=4 and EventID!=4104)]]",
        ),
        (
            "unrelated EventID=40961 alone must fail",
            "Microsoft-Windows-PowerShell/Operational!*[System[(EventID=40961)]]",
        ),
        (
            "unrelated EventID=40961 alongside Level<=4 must fail",
            "Microsoft-Windows-PowerShell/Operational!*[System[(EventID=40961 and Level<=4)]]",
        ),
    ];

    for (label, ps_xpath) in failing_cases {
        let mut mock = compliant_mock(now);
        mock.list(
            "Microsoft.Insights/dataCollectionRules",
            collect::MONITOR_DCR_API,
            dcr_with_powershell_xpaths(&[ps_xpath]),
        );
        let res = evaluate_all(&mock, &params, now).await;
        assert_eq!(
            find_rule(&res, essential_eight::MONITOR_DCR_WINDOWS_EVENT_LOGGING).outcome(),
            Outcome::Failed,
            "PowerShell XPath must fail ({label}): {ps_xpath}"
        );
    }
}

fn vm_less_defender_mock(now: DateTime<Utc>, pricings: Value) -> MockFetch {
    let mut mock = compliant_mock(now);
    mock.list(
        "Microsoft.Compute/virtualMachines",
        collect::COMPUTE_API,
        json!([]),
    );
    mock.list(
        "Microsoft.Network/networkInterfaces",
        collect::NETWORK_API,
        json!([]),
    );
    mock.list(
        "Microsoft.Network/publicIPAddresses",
        collect::NETWORK_API,
        json!([]),
    );
    mock.list(
        "Microsoft.Security/pricings",
        collect::PRICINGS_API,
        pricings,
    );
    mock.list(
        "Microsoft.Security/assessments",
        collect::ASSESSMENTS_API,
        json!([]),
    );
    mock.list(
        "Microsoft.Security/subAssessments",
        collect::SUB_ASSESSMENTS_API,
        json!([]),
    );
    mock.set_graph("softwarepatches", Ok(json!({ "data": [] })));
    mock.set_graph("patchassessmentresults'", Ok(json!({ "data": [] })));
    mock
}

#[tokio::test]
async fn p2_283_42_vm_less_cloudposture_disabled_container_va_fails_coverage_and_sla_insufficient()
{
    let now = fixed_now();
    let params = Parameters::default();

    // Scenario 1: VM-less subscription with CloudPosture Standard disabling
    // ContainerRegistriesVulnerabilityAssessments, VirtualMachines/Containers Free,
    // no Update Manager records, and no Defender assessments.
    let disabled_pricings = json!([
        { "name": "VirtualMachines", "properties": { "pricingTier": "Free" } },
        { "name": "Containers", "properties": { "pricingTier": "Free" } },
        {
            "name": "CloudPosture",
            "properties": {
                "pricingTier": "Standard",
                "extensions": [{
                    "name": "ContainerRegistriesVulnerabilityAssessments",
                    "isEnabled": "False"
                }]
            }
        }
    ]);
    let mock = vm_less_defender_mock(now, disabled_pricings.clone());
    let res = evaluate_all(&mock, &params, now).await;

    let coverage = find_rule(
        &res,
        essential_eight::DEFENDER_VULNERABILITY_SCANNING_COVERAGE,
    );
    assert_eq!(
        coverage.outcome(),
        Outcome::Failed,
        "VM-less CloudPosture Standard with disabled ContainerRegistriesVulnerabilityAssessments must fail scanning coverage"
    );
    assert_unique_observation_keys(coverage);
    assert!(
        coverage.observations().iter().any(|obs| {
            obs.key == "extension-cloudposture-containerregistriesvulnerabilityassessments"
                && obs.detail.contains("CloudPosture")
                && obs
                    .detail
                    .contains("ContainerRegistriesVulnerabilityAssessments")
        }),
        "scanning coverage must record the disabled CloudPosture container VA extension; got: {:?}",
        coverage.observations()
    );

    let sla = find_rule(&res, essential_eight::DEFENDER_VULNERABILITY_SLA);
    assert_eq!(
        sla.outcome(),
        Outcome::InsufficientEvidence,
        "VM-less subscription with only disabled CloudPosture container VA must return InsufficientEvidence for SLA"
    );
    assert!(
        sla.observations()
            .iter()
            .any(|obs| obs.key == "scanner-inactive"),
        "SLA must explain that no active scanner is enabled; got: {:?}",
        sla.observations()
    );

    // Duplicate disabled CloudPosture container VA entries must deduplicate observation keys.
    let duplicate_disabled = json!([
        { "name": "VirtualMachines", "properties": { "pricingTier": "Free" } },
        { "name": "Containers", "properties": { "pricingTier": "Free" } },
        {
            "name": "CloudPosture",
            "properties": {
                "pricingTier": "Standard",
                "extensions": [
                    { "name": "ContainerRegistriesVulnerabilityAssessments", "isEnabled": "False" },
                    { "name": "containerregistriesvulnerabilityassessments", "isEnabled": "False" }
                ]
            }
        }
    ]);
    let dup_mock = vm_less_defender_mock(now, duplicate_disabled);
    let dup_res = evaluate_all(&dup_mock, &params, now).await;
    let dup_cov = find_rule(
        &dup_res,
        essential_eight::DEFENDER_VULNERABILITY_SCANNING_COVERAGE,
    );
    assert_eq!(dup_cov.outcome(), Outcome::Failed);
    assert_unique_observation_keys(dup_cov);
    assert_eq!(
        dup_cov
            .observations()
            .iter()
            .filter(|obs| {
                obs.key == "extension-cloudposture-containerregistriesvulnerabilityassessments"
            })
            .count(),
        1,
        "disabled CloudPosture container VA extension must be deduplicated"
    );

    // When a scan source has a read gap, disabled extensions must yield InsufficientEvidence rather
    // than Failed or Passed.
    let mut gapped = vm_less_defender_mock(now, disabled_pricings);
    gapped.set_graph(
        "patchassessmentresults'",
        Err(SourceError::PermissionDenied),
    );
    let gapped_res = evaluate_all(&gapped, &params, now).await;
    assert_eq!(
        find_rule(
            &gapped_res,
            essential_eight::DEFENDER_VULNERABILITY_SCANNING_COVERAGE
        )
        .outcome(),
        Outcome::InsufficientEvidence,
        "scan read gap must keep VM-less scanning coverage at InsufficientEvidence"
    );
    assert_eq!(
        find_rule(&gapped_res, essential_eight::DEFENDER_VULNERABILITY_SLA).outcome(),
        Outcome::InsufficientEvidence,
        "scan read gap must keep VM-less SLA at InsufficientEvidence"
    );
}

#[tokio::test]
async fn p2_283_42_vm_less_paid_plan_without_active_scanner_is_insufficient_not_passed() {
    let now = fixed_now();
    let params = Parameters::default();

    // Scenario 2: VM-less subscription with only VirtualMachines Standard P1 or CloudPosture
    // Standard with no enabled VA extension, no Update Manager scans, and no Defender assessments.
    let cases = [
        (
            "VirtualMachines Standard P1 only",
            json!([
                {
                    "name": "VirtualMachines",
                    "properties": { "pricingTier": "Standard", "subPlan": "P1" }
                },
                { "name": "Containers", "properties": { "pricingTier": "Free" } },
                { "name": "CloudPosture", "properties": { "pricingTier": "Free" } }
            ]),
        ),
        (
            "CloudPosture Standard with no enabled VA extension",
            json!([
                { "name": "VirtualMachines", "properties": { "pricingTier": "Free" } },
                { "name": "Containers", "properties": { "pricingTier": "Free" } },
                {
                    "name": "CloudPosture",
                    "properties": { "pricingTier": "Standard", "extensions": [] }
                }
            ]),
        ),
    ];

    for (label, pricings) in cases {
        let mock = vm_less_defender_mock(now, pricings);
        let res = evaluate_all(&mock, &params, now).await;

        let coverage = find_rule(
            &res,
            essential_eight::DEFENDER_VULNERABILITY_SCANNING_COVERAGE,
        );
        assert_eq!(
            coverage.outcome(),
            Outcome::InsufficientEvidence,
            "VM-less subscription ({label}) must return InsufficientEvidence, never Passed, for scanning coverage"
        );
        assert!(
            coverage
                .observations()
                .iter()
                .any(|obs| obs.key == "scanner-inactive"),
            "VM-less scanning coverage ({label}) must include a clear observation; got: {:?}",
            coverage.observations()
        );

        let sla = find_rule(&res, essential_eight::DEFENDER_VULNERABILITY_SLA);
        assert_eq!(
            sla.outcome(),
            Outcome::InsufficientEvidence,
            "VM-less subscription ({label}) must return InsufficientEvidence, never Passed, for SLA"
        );
        assert!(
            sla.observations()
                .iter()
                .any(|obs| obs.key == "scanner-inactive"),
            "VM-less SLA ({label}) must include a clear observation; got: {:?}",
            sla.observations()
        );
    }

    // An unhealthy assessment on a VM-less subscription with VirtualMachines P1 must keep Failed.
    let mut unhealthy_mock = vm_less_defender_mock(
        now,
        json!([
            {
                "name": "VirtualMachines",
                "properties": { "pricingTier": "Standard", "subPlan": "P1" }
            },
            { "name": "Containers", "properties": { "pricingTier": "Free" } },
            { "name": "CloudPosture", "properties": { "pricingTier": "Free" } }
        ]),
    );
    unhealthy_mock.list(
        "Microsoft.Security/assessments",
        collect::ASSESSMENTS_API,
        json!([{
            "name": "va-registry",
            "properties": {
                "displayName": "Container registries should have vulnerability assessment enabled",
                "status": { "code": "Unhealthy" }
            }
        }]),
    );
    let unhealthy_res = evaluate_all(&unhealthy_mock, &params, now).await;
    let unhealthy_cov = find_rule(
        &unhealthy_res,
        essential_eight::DEFENDER_VULNERABILITY_SCANNING_COVERAGE,
    );
    assert_eq!(
        unhealthy_cov.outcome(),
        Outcome::Failed,
        "existing unhealthy VA assessment failure must stand on VM-less subscriptions"
    );
    assert!(
        !unhealthy_cov
            .observations()
            .iter()
            .any(|obs| obs.key == "scanner-inactive"),
        "already-failed unhealthy assessment must not append scanner-inactive; got: {:?}",
        unhealthy_cov.observations()
    );
}

#[tokio::test]
async fn p2_283_42_vm_less_cloudposture_enabled_container_va_activates_non_vm_coverage() {
    let now = fixed_now();
    let params = Parameters::default();

    // Scenario 3: VM-less subscription with CloudPosture Standard and
    // ContainerRegistriesVulnerabilityAssessments="True" (no AgentlessVmScanning).
    let enabled_pricings = json!([
        { "name": "VirtualMachines", "properties": { "pricingTier": "Free" } },
        { "name": "Containers", "properties": { "pricingTier": "Free" } },
        {
            "name": "CloudPosture",
            "properties": {
                "pricingTier": "Standard",
                "extensions": [{
                    "name": "ContainerRegistriesVulnerabilityAssessments",
                    "isEnabled": "True"
                }]
            }
        }
    ]);
    let mock = vm_less_defender_mock(now, enabled_pricings.clone());
    let res = evaluate_all(&mock, &params, now).await;

    let coverage = find_rule(
        &res,
        essential_eight::DEFENDER_VULNERABILITY_SCANNING_COVERAGE,
    );
    assert_eq!(
        coverage.outcome(),
        Outcome::Passed,
        "VM-less CloudPosture Standard with enabled ContainerRegistriesVulnerabilityAssessments must pass scanning coverage"
    );
    assert!(
        coverage
            .observations()
            .iter()
            .any(|obs| obs.key == "scanner-active"),
        "VM-less scanning coverage must explicitly record active Defender plan coverage; got: {:?}",
        coverage.observations()
    );

    let sla = find_rule(&res, essential_eight::DEFENDER_VULNERABILITY_SLA);
    assert_eq!(
        sla.outcome(),
        Outcome::Passed,
        "VM-less CloudPosture Standard with enabled ContainerRegistriesVulnerabilityAssessments must not degrade SLA to InsufficientEvidence"
    );
    assert!(
        !sla.observations()
            .iter()
            .any(|obs| obs.key == "scanner-inactive"),
        "SLA must not report scanner-inactive when CloudPosture container VA is enabled; got: {:?}",
        sla.observations()
    );

    // Guard: enabling ContainerRegistriesVulnerabilityAssessments on CloudPosture must NOT enable
    // VM agentless coverage when VMs are present without AgentlessVmScanning or other VM scanners.
    let mut with_vms = compliant_mock(now);
    with_vms.list(
        "Microsoft.Security/pricings",
        collect::PRICINGS_API,
        enabled_pricings,
    );
    with_vms.list(
        "Microsoft.Security/assessments",
        collect::ASSESSMENTS_API,
        json!([]),
    );
    with_vms.list(
        "Microsoft.Security/subAssessments",
        collect::SUB_ASSESSMENTS_API,
        json!([]),
    );
    with_vms.set_graph("softwarepatches", Ok(json!({ "data": [] })));
    with_vms.set_graph("patchassessmentresults'", Ok(json!({ "data": [] })));

    let vm_res = evaluate_all(&with_vms, &params, now).await;
    assert_eq!(
        find_rule(
            &vm_res,
            essential_eight::DEFENDER_VULNERABILITY_SCANNING_COVERAGE
        )
        .outcome(),
        Outcome::Failed,
        "CloudPosture ContainerRegistriesVulnerabilityAssessments must not satisfy VM scanning coverage"
    );
    assert_eq!(
        find_rule(&vm_res, essential_eight::DEFENDER_VULNERABILITY_SLA).outcome(),
        Outcome::InsufficientEvidence,
        "CloudPosture ContainerRegistriesVulnerabilityAssessments must not satisfy VM SLA scanner coverage"
    );
}

#[tokio::test]
async fn p2_283_43_vm_read_gap_does_not_take_vm_less_failure_path() {
    let now = fixed_now();
    let params = Parameters::default();

    let vm_va_assessment = |vm_id: &str| {
        json!({
            "id": format!("{vm_id}/providers/Microsoft.Security/assessments/ffff0522-1e88-47fc-8382-2a80ba848f5d"),
            "name": "ffff0522-1e88-47fc-8382-2a80ba848f5d",
            "properties": {
                "displayName": "Machines should have a vulnerability assessment solution",
                "resourceDetails": { "id": vm_id },
                "status": { "code": "Healthy" }
            }
        })
    };

    let disabled_vm_pricings = json!([
        {
            "name": "VirtualMachines",
            "properties": {
                "pricingTier": "Standard",
                "subPlan": "P2",
                "extensions": [{ "name": "AgentlessVmScanning", "isEnabled": "False" }]
            }
        },
        { "name": "CloudPosture", "properties": { "pricingTier": "Free" } },
        { "name": "Containers", "properties": { "pricingTier": "Free" } }
    ]);

    let healthy_vm_assessments = json!([
        vm_va_assessment(VM_PUBLIC_ID),
        vm_va_assessment(VM_INTERNAL_ID)
    ]);

    // 1. Compliant agent-based Defender VA subscription whose VM listing fails with
    // PermissionDenied or Unavailable must settle to InsufficientEvidence via eval.gap,
    // never Failed on the VM-less disabled-extension path.
    for (label, error, expected_reason) in [
        (
            "PermissionDenied",
            SourceError::PermissionDenied,
            CoverageReason::MissingPermission,
        ),
        (
            "Unavailable",
            SourceError::Unavailable,
            CoverageReason::SourceUnavailable,
        ),
    ] {
        let mut mock = compliant_mock(now);
        mock.fail(
            "Microsoft.Compute/virtualMachines",
            collect::COMPUTE_API,
            error,
        );
        mock.list(
            "Microsoft.Security/pricings",
            collect::PRICINGS_API,
            disabled_vm_pricings.clone(),
        );
        mock.list(
            "Microsoft.Security/assessments",
            collect::ASSESSMENTS_API,
            healthy_vm_assessments.clone(),
        );
        mock.list(
            "Microsoft.Security/subAssessments",
            collect::SUB_ASSESSMENTS_API,
            json!([]),
        );
        mock.set_graph("softwarepatches", Ok(json!({ "data": [] })));
        mock.set_graph("patchassessmentresults'", Ok(json!({ "data": [] })));

        let res = evaluate_all(&mock, &params, now).await;
        let coverage = find_rule(
            &res,
            essential_eight::DEFENDER_VULNERABILITY_SCANNING_COVERAGE,
        );
        assert_eq!(
            coverage.outcome(),
            Outcome::InsufficientEvidence,
            "compliant agent-based subscription with VM read gap ({label}) must return InsufficientEvidence, not Failed"
        );
        assert_eq!(
            coverage.collection().coverage.state(),
            CoverageState::Unknown,
            "empty VM listing with read gap ({label}) must record Unknown coverage"
        );
        assert_eq!(
            coverage.collection().coverage.reasons(),
            [expected_reason],
            "VM read gap ({label}) must propagate its coverage reason"
        );
        assert_unique_observation_keys(coverage);
        assert!(
            coverage
                .observations()
                .iter()
                .any(|obs| obs.key == "gap-virtual machines"),
            "VM read gap ({label}) must record gap-virtual machines; got: {:?}",
            coverage.observations()
        );
        assert!(
            !coverage.observations().iter().any(|obs| {
                obs.key == "extension-virtualmachines-agentlessvmscanning"
                    || obs.key == "scanner-active"
                    || obs.key == "scanner-inactive"
            }),
            "VM read gap ({label}) must not enter the VM-less path; got: {:?}",
            coverage.observations()
        );
        assert_eq!(
            find_rule(&res, essential_eight::DEFENDER_VULNERABILITY_SLA).outcome(),
            Outcome::InsufficientEvidence,
            "SLA must also remain InsufficientEvidence when VM listing fails ({label})"
        );
    }

    // Active non-VM plan with unreadable VM listing must also settle to InsufficientEvidence
    // without entering the VM-less scanner-active branch.
    let mut active_with_vm_gap = compliant_mock(now);
    active_with_vm_gap.fail(
        "Microsoft.Compute/virtualMachines",
        collect::COMPUTE_API,
        SourceError::PermissionDenied,
    );
    active_with_vm_gap.list(
        "Microsoft.Security/pricings",
        collect::PRICINGS_API,
        json!([
            { "name": "VirtualMachines", "properties": { "pricingTier": "Free" } },
            { "name": "Containers", "properties": { "pricingTier": "Free" } },
            {
                "name": "CloudPosture",
                "properties": {
                    "pricingTier": "Standard",
                    "extensions": [{
                        "name": "ContainerRegistriesVulnerabilityAssessments",
                        "isEnabled": "True"
                    }]
                }
            }
        ]),
    );
    active_with_vm_gap.list(
        "Microsoft.Security/assessments",
        collect::ASSESSMENTS_API,
        json!([]),
    );
    active_with_vm_gap.set_graph("softwarepatches", Ok(json!({ "data": [] })));
    active_with_vm_gap.set_graph("patchassessmentresults'", Ok(json!({ "data": [] })));
    let active_gap_res = evaluate_all(&active_with_vm_gap, &params, now).await;
    let active_gap_cov = find_rule(
        &active_gap_res,
        essential_eight::DEFENDER_VULNERABILITY_SCANNING_COVERAGE,
    );
    assert_eq!(
        active_gap_cov.outcome(),
        Outcome::InsufficientEvidence,
        "unreadable VM listing with active non-VM plan must settle to InsufficientEvidence"
    );
    assert!(
        active_gap_cov
            .observations()
            .iter()
            .any(|obs| obs.key == "gap-virtual machines"),
        "unreadable VM listing with active non-VM plan must record gap-virtual machines; got: {:?}",
        active_gap_cov.observations()
    );
    assert!(
        !active_gap_cov
            .observations()
            .iter()
            .any(|obs| obs.key == "scanner-active"),
        "unreadable VM listing must not take the VM-less scanner-active branch; got: {:?}",
        active_gap_cov.observations()
    );

    // 2. Truly VM-less subscription (vms.gap.is_none()) with disabled AgentlessVmScanning
    // and no active scanner or patch scans must still fail.
    let vm_less = vm_less_defender_mock(now, disabled_vm_pricings.clone());
    let vm_less_res = evaluate_all(&vm_less, &params, now).await;
    let vm_less_cov = find_rule(
        &vm_less_res,
        essential_eight::DEFENDER_VULNERABILITY_SCANNING_COVERAGE,
    );
    assert_eq!(
        vm_less_cov.outcome(),
        Outcome::Failed,
        "genuinely VM-less subscription with disabled AgentlessVmScanning must still fail"
    );
    assert_unique_observation_keys(vm_less_cov);
    assert!(
        vm_less_cov
            .observations()
            .iter()
            .any(|obs| obs.key == "extension-virtualmachines-agentlessvmscanning"),
        "genuinely VM-less subscription must record the disabled extension; got: {:?}",
        vm_less_cov.observations()
    );

    // 3. Real Unhealthy VA assessment must still fail both when the VM listing has a read gap
    // and on a genuinely VM-less subscription.
    for (label, with_vm_gap) in [("with VM read gap", true), ("when truly VM-less", false)] {
        let mut unhealthy_mock = vm_less_defender_mock(now, disabled_vm_pricings.clone());
        if with_vm_gap {
            unhealthy_mock.fail(
                "Microsoft.Compute/virtualMachines",
                collect::COMPUTE_API,
                SourceError::PermissionDenied,
            );
        }
        unhealthy_mock.list(
            "Microsoft.Security/assessments",
            collect::ASSESSMENTS_API,
            json!([{
                "name": "va-vm",
                "properties": {
                    "displayName": "Machines should have a vulnerability assessment solution",
                    "status": { "code": "Unhealthy" }
                }
            }]),
        );
        let unhealthy_res = evaluate_all(&unhealthy_mock, &params, now).await;
        let unhealthy_cov = find_rule(
            &unhealthy_res,
            essential_eight::DEFENDER_VULNERABILITY_SCANNING_COVERAGE,
        );
        assert_eq!(
            unhealthy_cov.outcome(),
            Outcome::Failed,
            "Unhealthy VA assessment must still fail ({label})"
        );
        assert_unique_observation_keys(unhealthy_cov);
        assert!(
            unhealthy_cov.observations().iter().any(|obs| {
                obs.label == "Scanner coverage assessment" && obs.detail.contains("Unhealthy")
            }),
            "Unhealthy VA assessment observation must be preserved ({label}); got: {:?}",
            unhealthy_cov.observations()
        );
        if with_vm_gap {
            assert!(
                unhealthy_cov
                    .observations()
                    .iter()
                    .any(|obs| obs.key == "gap-virtual machines"),
                "VM read gap observation must still be recorded alongside Unhealthy failure; got: {:?}",
                unhealthy_cov.observations()
            );
            assert!(
                !unhealthy_cov
                    .observations()
                    .iter()
                    .any(|obs| obs.key == "extension-virtualmachines-agentlessvmscanning"),
                "VM read gap must not add VM-less disabled-extension failure alongside Unhealthy assessment; got: {:?}",
                unhealthy_cov.observations()
            );
        }
    }
}

// ---------------------------------------------------------------------------
// IAN-219 (6 critical Azure rules) and IAN-445 (Entra ID group resolution)
// ---------------------------------------------------------------------------

const OWNER_ROLE_GUID: &str = "8e3af657-a8ff-443c-a75c-2fe8c4bcb635";
const CONTRIBUTOR_ROLE_GUID: &str = "b24988ac-6180-42a0-ab88-20f7382dd24c";
const READER_ROLE_GUID: &str = "acdd72a7-3385-48ef-bd42-f606fba81ae7";
const BACKUP_OPERATOR_ROLE_GUID: &str = "00c29273-979b-4161-815c-10b084fb9324";

const USER_1: &str = "11111111-1111-4111-8111-111111111111";
const USER_2: &str = "22222222-2222-4222-8222-222222222222";
const USER_3: &str = "33333333-3333-4333-8333-333333333333";
const USER_4: &str = "44444444-4444-4444-8444-444444444444";
const GROUP_1: &str = "55555555-5555-4555-8555-555555555555";
const SP_1: &str = "66666666-6666-4666-8666-666666666666";
const OTHER_TENANT: &str = "99999999-8888-4777-8666-555555555555";

const SQL_SERVER_ID: &str = "/subscriptions/6f1c2a4e-8b1d-4c39-9a57-0d2e4b6c8a11/resourceGroups/nw-db/providers/Microsoft.Sql/servers/nw-sql-01";
const NSG_ID: &str = "/subscriptions/6f1c2a4e-8b1d-4c39-9a57-0d2e4b6c8a11/resourceGroups/nw-net/providers/Microsoft.Network/networkSecurityGroups/nw-edge-nsg";

fn role_def_id(guid: &str) -> String {
    format!(
        "/subscriptions/{SUBSCRIPTION}/providers/Microsoft.Authorization/roleDefinitions/{guid}"
    )
}

fn standard_role_definitions() -> Value {
    json!([
        {
            "id": role_def_id(OWNER_ROLE_GUID),
            "name": OWNER_ROLE_GUID,
            "properties": { "roleName": "Owner", "type": "BuiltInRole" }
        },
        {
            "id": role_def_id(CONTRIBUTOR_ROLE_GUID),
            "name": CONTRIBUTOR_ROLE_GUID,
            "properties": { "roleName": "Contributor", "type": "BuiltInRole" }
        },
        {
            "id": role_def_id(READER_ROLE_GUID),
            "name": READER_ROLE_GUID,
            "properties": { "roleName": "Reader", "type": "BuiltInRole" }
        }
    ])
}

fn role_assignment(
    name: &str,
    principal_id: &str,
    principal_type: &str,
    role_guid: &str,
    scope: &str,
    created_on: &str,
) -> Value {
    role_assignment_with_role_def_id(
        name,
        principal_id,
        principal_type,
        &role_def_id(role_guid),
        scope,
        created_on,
    )
}

fn role_assignment_with_role_def_id(
    name: &str,
    principal_id: &str,
    principal_type: &str,
    role_definition_id: &str,
    scope: &str,
    created_on: &str,
) -> Value {
    json!({
        "id": format!("{scope}/providers/Microsoft.Authorization/roleAssignments/{name}"),
        "name": name,
        "properties": {
            "principalId": principal_id,
            "principalType": principal_type,
            "roleDefinitionId": role_definition_id,
            "scope": scope,
            "createdOn": created_on
        }
    })
}

fn unfiltered_role_assignments_url(subscription: &str) -> String {
    format!(
        "{RESOURCE_MANAGER}/subscriptions/{subscription}/providers/Microsoft.Authorization/roleAssignments?api-version={}",
        collect::PERMISSIONS_API
    )
}

fn graph_user(id: &str, upn: &str, user_type: &str, account_enabled: bool) -> Value {
    json!({
        "id": id,
        "userPrincipalName": upn,
        "userType": user_type,
        "accountEnabled": account_enabled
    })
}

fn nsg_with_rules(security_rules: Value, default_security_rules: Value) -> Value {
    let subnet_id = format!(
        "/subscriptions/{SUBSCRIPTION}/resourceGroups/nw-net/providers/Microsoft.Network/virtualNetworks/nw-vnet/subnets/web"
    );
    json!([{
        "id": NSG_ID,
        "name": "nw-edge-nsg",
        "properties": {
            "securityRules": security_rules,
            "defaultSecurityRules": default_security_rules,
            "subnets": [{ "id": subnet_id }],
            "networkInterfaces": [{ "id": NIC_PUBLIC_ID }]
        }
    }])
}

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

struct MockGroupDirectory {
    tenants: HashMap<String, String>,
    groups: HashMap<String, GroupMembers>,
    resolve_calls: AtomicUsize,
}

impl MockGroupDirectory {
    fn for_workspace(workspace: &str, tenant_id: &str) -> Self {
        let mut tenants = HashMap::new();
        tenants.insert(workspace.to_owned(), tenant_id.to_owned());
        Self {
            tenants,
            groups: HashMap::new(),
            resolve_calls: AtomicUsize::new(0),
        }
    }

    fn set_group(&mut self, group_id: &str, members: GroupMembers) {
        self.groups
            .insert(group_id.trim().to_ascii_lowercase(), members);
    }

    fn calls(&self) -> usize {
        self.resolve_calls.load(Ordering::SeqCst)
    }
}

impl GroupDirectory for MockGroupDirectory {
    fn tenant_for(&self, workspace: &str) -> Option<&str> {
        self.tenants.get(workspace).map(String::as_str)
    }

    fn resolve_groups<'a>(
        &'a self,
        _workspace: &'a str,
        group_ids: &'a [String],
    ) -> BoxFuture<'a, BTreeMap<String, GroupMembers>> {
        self.resolve_calls.fetch_add(1, Ordering::SeqCst);
        let mut result = BTreeMap::new();
        for group_id in group_ids {
            let norm = group_id.trim().to_ascii_lowercase();
            if let Some(members) = self.groups.get(&norm) {
                result.insert(norm, members.clone());
            }
        }
        Box::pin(async move { result })
    }
}

fn vault_group_mock(
    now: DateTime<Utc>,
    vault_id: &str,
    principal_type: &str,
    role_guid: &str,
) -> MockFetch {
    let mut mock = compliant_mock(now);
    mock.set(
        collect::vault_role_assignments_url(vault_id),
        Ok(json!({
            "value": [
                {
                    "name": "vault-group-role",
                    "properties": {
                        "principalId": GROUP_1,
                        "principalType": principal_type,
                        "roleDefinitionId": role_def_id(role_guid),
                        "scope": vault_id
                    }
                }
            ]
        })),
    );
    mock
}

#[test]
fn ian_219_graph_error_classification_and_permissions_helpers() {
    // Expired or invalid Graph tokens ALWAYS classify as CredentialExpired (never MissingPermission).
    assert_eq!(
        classify_graph(StatusCode::UNAUTHORIZED, &Value::Null),
        SourceError::CredentialExpired
    );
    for code in ["InvalidAuthenticationToken", "ExpiredAuthenticationToken"] {
        let body = json!({ "error": { "code": code, "message": "token invalid" } });
        assert_eq!(
            classify_graph(StatusCode::UNAUTHORIZED, &body),
            SourceError::CredentialExpired,
            "401 {code}"
        );
        assert_eq!(
            classify_graph(StatusCode::FORBIDDEN, &body),
            SourceError::CredentialExpired,
            "403 {code} must stay CredentialExpired"
        );
    }

    // 403 Authorization_RequestDenied -> PermissionDenied.
    assert_eq!(
        classify_graph(
            StatusCode::FORBIDDEN,
            &json!({ "error": { "code": "Authorization_RequestDenied" } })
        ),
        SourceError::PermissionDenied
    );

    // 404 Request_ResourceNotFound -> NotFound; unknown 404 code -> Unavailable.
    assert_eq!(
        classify_graph(
            StatusCode::NOT_FOUND,
            &json!({ "error": { "code": "Request_ResourceNotFound" } })
        ),
        SourceError::NotFound
    );
    assert_eq!(
        classify_graph(
            StatusCode::NOT_FOUND,
            &json!({ "error": { "code": "UnknownGraphNotFoundCode" } })
        ),
        SourceError::Unavailable
    );

    // 429 TooManyRequests -> RateLimited.
    assert_eq!(
        classify_graph(
            StatusCode::TOO_MANY_REQUESTS,
            &json!({ "error": { "code": "TooManyRequests" } })
        ),
        SourceError::RateLimited
    );
    assert_eq!(
        classify_graph(StatusCode::TOO_MANY_REQUESTS, &Value::Null),
        SourceError::RateLimited
    );

    // ARM permissions include all new IAN-219 ARM reads and satisfy built-in Reader `*/read`,
    // while Graph permissions are surfaced separately via `rules::graph_permissions()`.
    assert_eq!(critical::RULES.len(), 6);
    assert_eq!(critical::CATALOG.len(), 6);
    let arm_perms = rules::permissions();
    for expected in [
        "Microsoft.Sql/servers/auditingSettings/read",
        "Microsoft.Sql/servers/databases/read",
        "Microsoft.Sql/servers/databases/transparentDataEncryption/read",
        "Microsoft.Authorization/roleAssignments/read",
        "Microsoft.Authorization/roleDefinitions/read",
    ] {
        assert!(
            arm_perms.contains(&expected),
            "rules::permissions() missing {expected}"
        );
    }
    assert!(
        !arm_perms.contains(&critical::GRAPH_USER_READ_ALL),
        "ARM permissions must exclude Microsoft Graph permissions"
    );
    let reader = json!({ "value": [{ "actions": ["*/read"], "notActions": [] }] });
    assert!(missing_permissions(&reader, &arm_perms).is_empty());

    let graph_perms = rules::graph_permissions();
    assert!(
        graph_perms.contains(&critical::GRAPH_USER_READ_ALL),
        "rules::graph_permissions() must include User.Read.All; got: {graph_perms:?}"
    );
}

#[test]
fn ian_219_max_subscription_owners_and_internet_sources_settings_parsing() {
    assert_eq!(DEFAULT_MAX_SUBSCRIPTION_OWNERS, 3);
    assert_eq!(
        Parameters::default().max_subscription_owners,
        DEFAULT_MAX_SUBSCRIPTION_OWNERS
    );

    let policy = AccessPolicy::new("http://localhost:3000", false, false).unwrap();
    let read = |extra: &[(&str, &str)]| {
        let mut map: HashMap<String, String> = [
            ("WORKSPACE", "northwind"),
            ("TENANT_ID", TENANT),
            ("SUBSCRIPTIONS", SUBSCRIPTION),
            ("USE_AZURE_CLI", "true"),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect();
        for (k, v) in extra {
            map.insert((*k).to_owned(), (*v).to_owned());
        }
        Config::from_settings(&policy, true, |key| map.get(key).cloned())
    };

    let cfg = read(&[("MAX_SUBSCRIPTION_OWNERS", "5")]).unwrap().unwrap();
    assert_eq!(cfg.parameters.max_subscription_owners, 5);

    let cfg_min = read(&[("MAX_SUBSCRIPTION_OWNERS", "1")]).unwrap().unwrap();
    assert_eq!(cfg_min.parameters.max_subscription_owners, 1);

    for bad in ["0", "-1", "-3", "abc", "", "   "] {
        assert!(
            read(&[("MAX_SUBSCRIPTION_OWNERS", bad)]).is_err(),
            "MAX_SUBSCRIPTION_OWNERS={bad} must be rejected"
        );
    }

    // Empty INTERNET_SOURCES (",") parses to an empty list so NSG checks report InsufficientEvidence.
    let emptied = read(&[("INTERNET_SOURCES", ",")]).unwrap().unwrap();
    assert!(emptied.parameters.internet_sources.is_empty());
}

#[tokio::test]
async fn ian_219_rbac_owner_count_max_counting_dedup_groups_roles_and_observations() {
    let now = fixed_now();
    let created = "2026-10-15T08:30:00Z";
    let sub_scope = format!("/subscriptions/{SUBSCRIPTION}");
    let mg_scope = "/providers/Microsoft.Management/managementGroups/northwind-root";
    let params = Parameters::default();

    // Compliant fixture starts with 1 Member Owner -> Passed, Complete; resource-less NSG/SQL are NotApplicable.
    let base_mock = compliant_mock(now);
    let base_results = evaluate_all(&base_mock, &params, now).await;
    for rule in [
        critical::RBAC_OWNER_COUNT_MAX,
        critical::RBAC_NO_GUEST_OWNERS,
        critical::RBAC_NO_DISABLED_ACCOUNTS,
    ] {
        let res = find_rule(&base_results, rule);
        assert_eq!(res.outcome(), Outcome::Passed, "{}", rule.id);
        assert_eq!(res.collection().coverage.state(), CoverageState::Complete);
        assert_unique_observation_keys(res);
    }
    for rule in [
        critical::NSG_NO_ALL_PORTS,
        critical::SQL_AUDITING_ENABLED,
        critical::SQL_TDE_ENABLED,
    ] {
        let res = find_rule(&base_results, rule);
        assert_eq!(res.outcome(), Outcome::NotApplicable, "{}", rule.id);
        assert_eq!(res.collection().coverage.state(), CoverageState::Complete);
    }

    // Below max (2 Owners), at max (3 Owners), and above max (4 distinct Owners).
    for (label, assignments, expected) in [
        (
            "below max (2 owners)",
            json!([
                role_assignment(
                    "own-1",
                    USER_1,
                    "User",
                    OWNER_ROLE_GUID,
                    &sub_scope,
                    created
                ),
                role_assignment(
                    "own-2",
                    USER_2,
                    "User",
                    OWNER_ROLE_GUID,
                    &sub_scope,
                    created
                ),
            ]),
            Outcome::Passed,
        ),
        (
            "at max (3 owners)",
            json!([
                role_assignment(
                    "own-1",
                    USER_1,
                    "User",
                    OWNER_ROLE_GUID,
                    &sub_scope,
                    created
                ),
                role_assignment(
                    "own-2",
                    USER_2,
                    "User",
                    OWNER_ROLE_GUID,
                    &sub_scope,
                    created
                ),
                role_assignment(
                    "own-3",
                    USER_3,
                    "User",
                    OWNER_ROLE_GUID,
                    &sub_scope,
                    created
                ),
            ]),
            Outcome::Passed,
        ),
        (
            "above max (4 distinct owners)",
            json!([
                role_assignment(
                    "own-1",
                    USER_1,
                    "User",
                    OWNER_ROLE_GUID,
                    &sub_scope,
                    created
                ),
                role_assignment(
                    "own-2",
                    USER_2,
                    "User",
                    OWNER_ROLE_GUID,
                    &sub_scope,
                    created
                ),
                role_assignment(
                    "own-3",
                    USER_3,
                    "User",
                    OWNER_ROLE_GUID,
                    &sub_scope,
                    created
                ),
                role_assignment(
                    "own-4",
                    USER_4,
                    "User",
                    OWNER_ROLE_GUID,
                    &sub_scope,
                    created
                ),
            ]),
            Outcome::Failed,
        ),
    ] {
        let mut mock = compliant_mock(now);
        mock.list(
            "Microsoft.Authorization/roleDefinitions",
            collect::PERMISSIONS_API,
            standard_role_definitions(),
        );
        mock.set(
            collect::subscription_role_assignments_url(SUBSCRIPTION),
            Ok(json!({ "value": assignments })),
        );
        let res = evaluate_all(&mock, &params, now).await;
        let check = find_rule(&res, critical::RBAC_OWNER_COUNT_MAX);
        assert_eq!(check.outcome(), expected, "{label}");
        assert_eq!(check.collection().coverage.state(), CoverageState::Complete);
        assert_unique_observation_keys(check);
    }

    // Duplicate principalId across inherited + subscription scopes counts as 1 distinct principal
    // (4 Owner assignments across 3 distinct principals -> Passed), and a Group counts as 1 principal
    // (not expanded), while Reader and Contributor assignments are ignored.
    let mut mock = compliant_mock(now);
    mock.list(
        "Microsoft.Authorization/roleDefinitions",
        collect::PERMISSIONS_API,
        standard_role_definitions(),
    );
    mock.set(
        collect::subscription_role_assignments_url(SUBSCRIPTION),
        Ok(json!({
            "value": [
                role_assignment("own-mg-1", USER_1, "User", OWNER_ROLE_GUID, mg_scope, created),
                role_assignment("own-sub-1", &USER_1.to_uppercase(), "User", OWNER_ROLE_GUID, &sub_scope, created),
                role_assignment("own-sub-2", USER_2, "User", OWNER_ROLE_GUID, &sub_scope, created),
                role_assignment("own-grp-1", GROUP_1, "Group", OWNER_ROLE_GUID, &sub_scope, created),
                role_assignment("rdr-1", USER_3, "User", READER_ROLE_GUID, &sub_scope, created),
                role_assignment("ctr-1", USER_4, "User", CONTRIBUTOR_ROLE_GUID, &sub_scope, created),
            ]
        })),
    );
    let res = evaluate_all(&mock, &params, now).await;
    let check = find_rule(&res, critical::RBAC_OWNER_COUNT_MAX);
    assert_eq!(check.outcome(), Outcome::Passed);
    assert_eq!(check.collection().coverage.state(), CoverageState::Complete);
    assert_unique_observation_keys(check);

    // Observations must record assignment id, principal id, principal type, scope, createdOn, and count.
    let expected_assign_id =
        format!("{mg_scope}/providers/Microsoft.Authorization/roleAssignments/own-mg-1");
    assert!(
        check.observations().iter().any(|obs| {
            obs.detail.contains(&expected_assign_id)
                && obs.detail.contains(USER_1)
                && obs.detail.contains("User")
                && obs.detail.contains(mg_scope)
                && obs.detail.contains(created)
        }),
        "expected Owner assignment observation metadata; got: {:?}",
        check.observations()
    );
    assert!(
        check
            .observations()
            .iter()
            .any(|obs| { obs.detail.contains(GROUP_1) && obs.detail.contains("Group") }),
        "expected Group Owner observation; got: {:?}",
        check.observations()
    );
    assert!(
        !check
            .observations()
            .iter()
            .any(|obs| obs.detail.contains(USER_3) || obs.detail.contains(USER_4)),
        "non-Owner roles must not be recorded as Owners; got: {:?}",
        check.observations()
    );
    assert!(
        check.observations().iter().any(|obs| {
            obs.key == "owner-count"
                && obs.detail.contains('3')
                && obs.detail.contains(SUBSCRIPTION)
        }),
        "expected owner-count summary observation; got: {:?}",
        check.observations()
    );

    // Custom lower max_subscription_owners (2) causes the 3 distinct principals above to fail.
    let strict_params = Parameters {
        max_subscription_owners: 2,
        ..Parameters::default()
    };
    let strict_res = evaluate_all(&mock, &strict_params, now).await;
    assert_eq!(
        find_rule(&strict_res, critical::RBAC_OWNER_COUNT_MAX).outcome(),
        Outcome::Failed
    );
}

#[tokio::test]
async fn ian_219_rbac_owner_count_max_gaps_and_partial_failure() {
    let now = fixed_now();
    let created = "2026-10-15T08:30:00Z";
    let sub_scope = format!("/subscriptions/{SUBSCRIPTION}");
    let params = Parameters::default();

    // Missing Reader (403) on roleAssignments -> InsufficientEvidence + MissingPermission.
    let mut mock = compliant_mock(now);
    mock.set(
        collect::subscription_role_assignments_url(SUBSCRIPTION),
        Err(SourceError::PermissionDenied),
    );
    let res = evaluate_all(&mock, &params, now).await;
    let check = find_rule(&res, critical::RBAC_OWNER_COUNT_MAX);
    assert_eq!(check.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        check.collection().coverage.reasons(),
        [CoverageReason::MissingPermission]
    );

    // Missing Reader (403) on roleDefinitions -> InsufficientEvidence + MissingPermission.
    let mut mock = compliant_mock(now);
    mock.fail(
        "Microsoft.Authorization/roleDefinitions",
        collect::PERMISSIONS_API,
        SourceError::PermissionDenied,
    );
    let res = evaluate_all(&mock, &params, now).await;
    let check = find_rule(&res, critical::RBAC_OWNER_COUNT_MAX);
    assert_eq!(check.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        check.collection().coverage.reasons(),
        [CoverageReason::MissingPermission]
    );

    // Rate limit (429) on roleAssignments -> InsufficientEvidence + RateLimit.
    let mut mock = compliant_mock(now);
    mock.set(
        collect::subscription_role_assignments_url(SUBSCRIPTION),
        Err(SourceError::RateLimited),
    );
    let res = evaluate_all(&mock, &params, now).await;
    let check = find_rule(&res, critical::RBAC_OWNER_COUNT_MAX);
    assert_eq!(check.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        check.collection().coverage.reasons(),
        [CoverageReason::RateLimit]
    );

    // Unresolved built-in Owner role definition (only Reader + a CustomRole named Owner) -> InsufficientEvidence.
    let mut mock = compliant_mock(now);
    mock.list(
        "Microsoft.Authorization/roleDefinitions",
        collect::PERMISSIONS_API,
        json!([
            {
                "id": role_def_id(READER_ROLE_GUID),
                "name": READER_ROLE_GUID,
                "properties": { "roleName": "Reader", "type": "BuiltInRole" }
            },
            {
                "id": role_def_id("99999999-1111-4222-8333-444444444444"),
                "name": "99999999-1111-4222-8333-444444444444",
                "properties": { "roleName": "Owner", "type": "CustomRole" }
            }
        ]),
    );
    let res = evaluate_all(&mock, &params, now).await;
    let check = find_rule(&res, critical::RBAC_OWNER_COUNT_MAX);
    assert_eq!(check.outcome(), Outcome::InsufficientEvidence);
    assert!(
        check
            .observations()
            .iter()
            .any(|obs| obs.key == "owner-role-unresolved"),
        "expected unresolved Owner role observation; got: {:?}",
        check.observations()
    );

    // Pagination gap (repeated nextLink) with <= max Owners -> InsufficientEvidence + Partial + PaginationGap.
    let page1_url = collect::subscription_role_assignments_url(SUBSCRIPTION);
    let mut mock = compliant_mock(now);
    mock.set(
        page1_url.clone(),
        Ok(json!({
            "value": [
                role_assignment("own-1", USER_1, "User", OWNER_ROLE_GUID, &sub_scope, created)
            ],
            "nextLink": page1_url
        })),
    );
    let res = evaluate_all(&mock, &params, now).await;
    let check = find_rule(&res, critical::RBAC_OWNER_COUNT_MAX);
    assert_eq!(check.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(check.collection().coverage.state(), CoverageState::Partial);
    assert_eq!(
        check.collection().coverage.reasons(),
        [CoverageReason::PaginationGap]
    );

    // Observed failure (> max) on page 1 followed by pagination gap on page 2 -> stays Failed
    // with Partial coverage + PaginationGap.
    let page2_url = format!(
        "{RESOURCE_MANAGER}/subscriptions/{SUBSCRIPTION}/providers/Microsoft.Authorization/roleAssignments?skiptoken=page2"
    );
    let mut mock = compliant_mock(now);
    mock.set(
        collect::subscription_role_assignments_url(SUBSCRIPTION),
        Ok(json!({
            "value": [
                role_assignment("own-1", USER_1, "User", OWNER_ROLE_GUID, &sub_scope, created),
                role_assignment("own-2", USER_2, "User", OWNER_ROLE_GUID, &sub_scope, created),
                role_assignment("own-3", USER_3, "User", OWNER_ROLE_GUID, &sub_scope, created),
                role_assignment("own-4", USER_4, "User", OWNER_ROLE_GUID, &sub_scope, created),
            ],
            "nextLink": page2_url
        })),
    );
    mock.set(
        page2_url.clone(),
        Ok(json!({
            "value": [],
            "nextLink": page2_url
        })),
    );
    let res = evaluate_all(&mock, &params, now).await;
    let check = find_rule(&res, critical::RBAC_OWNER_COUNT_MAX);
    assert_eq!(check.outcome(), Outcome::Failed);
    assert_eq!(check.collection().coverage.state(), CoverageState::Partial);
    assert_eq!(
        check.collection().coverage.reasons(),
        [CoverageReason::PaginationGap]
    );
    assert_unique_observation_keys(check);
}

#[tokio::test]
async fn ian_219_rbac_no_guest_owners_pass_fail_and_error_modes() {
    let now = fixed_now();
    let created = "2026-10-15T08:30:00Z";
    let sub_scope = format!("/subscriptions/{SUBSCRIPTION}");
    let params = Parameters::default();

    // Member User + ServicePrincipal + Group holding Owner -> Passed (non-users not expanded);
    // Guest holding non-Owner (Reader) does not fail this check.
    let mut mock = compliant_mock(now);
    mock.list(
        "Microsoft.Authorization/roleDefinitions",
        collect::PERMISSIONS_API,
        standard_role_definitions(),
    );
    mock.set(
        collect::subscription_all_role_assignments_url(SUBSCRIPTION),
        Ok(json!({
            "value": [
                role_assignment("own-member", USER_1, "User", OWNER_ROLE_GUID, &sub_scope, created),
                role_assignment("own-sp", SP_1, "ServicePrincipal", OWNER_ROLE_GUID, &sub_scope, created),
                role_assignment("own-grp", GROUP_1, "Group", OWNER_ROLE_GUID, &sub_scope, created),
                role_assignment("rdr-guest", USER_2, "User", READER_ROLE_GUID, &sub_scope, created),
            ]
        })),
    );
    mock.set_graph_user(
        USER_1,
        Ok(graph_user(
            USER_1,
            "alice@northwind.example",
            "Member",
            true,
        )),
    );
    mock.set_graph_user(
        USER_2,
        Ok(graph_user(
            USER_2,
            "partner_ext#EXT#@contoso.onmicrosoft.com",
            "Guest",
            true,
        )),
    );
    let res = evaluate_all(&mock, &params, now).await;
    let check = find_rule(&res, critical::RBAC_NO_GUEST_OWNERS);
    assert_eq!(check.outcome(), Outcome::Passed);
    assert_eq!(check.collection().coverage.state(), CoverageState::Complete);
    assert_unique_observation_keys(check);

    // Guest User holding Owner -> Failed, recording principalId, principalType, userType, UPN domain, scope.
    let mut mock = compliant_mock(now);
    mock.set(
        collect::subscription_all_role_assignments_url(SUBSCRIPTION),
        Ok(json!({
            "value": [
                role_assignment("own-guest", USER_2, "User", OWNER_ROLE_GUID, &sub_scope, created)
            ]
        })),
    );
    mock.set_graph_user(
        USER_2,
        Ok(graph_user(
            USER_2,
            "ext_vendor#EXT#@partner.onmicrosoft.com",
            "Guest",
            true,
        )),
    );
    let res = evaluate_all(&mock, &params, now).await;
    let check = find_rule(&res, critical::RBAC_NO_GUEST_OWNERS);
    assert_eq!(check.outcome(), Outcome::Failed);
    assert_eq!(check.collection().coverage.state(), CoverageState::Complete);
    assert_unique_observation_keys(check);
    assert!(
        check.observations().iter().any(|obs| {
            obs.detail.contains(USER_2)
                && obs.detail.contains("User")
                && obs.detail.contains("Guest")
                && obs.detail.contains("partner.onmicrosoft.com")
                && obs.detail.contains(&sub_scope)
        }),
        "expected Guest Owner observation metadata; got: {:?}",
        check.observations()
    );

    // Missing Graph consent (403 PermissionDenied) -> InsufficientEvidence + MissingPermission naming User.Read.All.
    let mut mock = compliant_mock(now);
    mock.set(
        collect::subscription_all_role_assignments_url(SUBSCRIPTION),
        Ok(json!({
            "value": [role_assignment("own-1", USER_1, "User", OWNER_ROLE_GUID, &sub_scope, created)]
        })),
    );
    mock.set_graph_user(USER_1, Err(SourceError::PermissionDenied));
    let res = evaluate_all(&mock, &params, now).await;
    let check = find_rule(&res, critical::RBAC_NO_GUEST_OWNERS);
    assert_eq!(check.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        check.collection().coverage.reasons(),
        [CoverageReason::MissingPermission]
    );
    assert!(
        check
            .observations()
            .iter()
            .any(|obs| obs.detail.contains(critical::GRAPH_USER_READ_ALL)
                && obs.detail.contains(USER_1)),
        "expected User.Read.All detail on 403; got: {:?}",
        check.observations()
    );

    // Deleted user (404 NotFound) -> InsufficientEvidence + SourceUnavailable naming not found / deleted.
    let mut mock = compliant_mock(now);
    mock.set(
        collect::subscription_all_role_assignments_url(SUBSCRIPTION),
        Ok(json!({
            "value": [role_assignment("own-1", USER_1, "User", OWNER_ROLE_GUID, &sub_scope, created)]
        })),
    );
    mock.set_graph_user(USER_1, Err(SourceError::NotFound));
    let res = evaluate_all(&mock, &params, now).await;
    let check = find_rule(&res, critical::RBAC_NO_GUEST_OWNERS);
    assert_eq!(check.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        check.collection().coverage.reasons(),
        [CoverageReason::SourceUnavailable]
    );
    assert!(
        check.observations().iter().any(|obs| {
            let lower = obs.detail.to_ascii_lowercase();
            obs.detail.contains(USER_1) && lower.contains("not found") && lower.contains("deleted")
        }),
        "expected deleted / not found detail on 404; got: {:?}",
        check.observations()
    );

    // Expired Graph token (401 CredentialExpired) -> InsufficientEvidence + SourceUnavailable (NEVER MissingPermission).
    let mut mock = compliant_mock(now);
    mock.set(
        collect::subscription_all_role_assignments_url(SUBSCRIPTION),
        Ok(json!({
            "value": [role_assignment("own-1", USER_1, "User", OWNER_ROLE_GUID, &sub_scope, created)]
        })),
    );
    mock.set_graph_user(USER_1, Err(SourceError::CredentialExpired));
    let res = evaluate_all(&mock, &params, now).await;
    let check = find_rule(&res, critical::RBAC_NO_GUEST_OWNERS);
    assert_eq!(check.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        check.collection().coverage.reasons(),
        [CoverageReason::SourceUnavailable]
    );
    assert!(
        !check
            .collection()
            .coverage
            .reasons()
            .contains(&CoverageReason::MissingPermission)
    );

    // Graph 429 RateLimited -> InsufficientEvidence + RateLimit.
    let mut mock = compliant_mock(now);
    mock.set(
        collect::subscription_all_role_assignments_url(SUBSCRIPTION),
        Ok(json!({
            "value": [role_assignment("own-1", USER_1, "User", OWNER_ROLE_GUID, &sub_scope, created)]
        })),
    );
    mock.set_graph_user(USER_1, Err(SourceError::RateLimited));
    let res = evaluate_all(&mock, &params, now).await;
    let check = find_rule(&res, critical::RBAC_NO_GUEST_OWNERS);
    assert_eq!(check.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        check.collection().coverage.reasons(),
        [CoverageReason::RateLimit]
    );

    // Missing userType in Graph response -> InsufficientEvidence.
    let mut mock = compliant_mock(now);
    mock.set(
        collect::subscription_all_role_assignments_url(SUBSCRIPTION),
        Ok(json!({
            "value": [role_assignment("own-1", USER_1, "User", OWNER_ROLE_GUID, &sub_scope, created)]
        })),
    );
    mock.set_graph_user(
        USER_1,
        Ok(json!({
            "id": USER_1,
            "userPrincipalName": "alice@northwind.example",
            "accountEnabled": true
        })),
    );
    let res = evaluate_all(&mock, &params, now).await;
    let check = find_rule(&res, critical::RBAC_NO_GUEST_OWNERS);
    assert_eq!(check.outcome(), Outcome::InsufficientEvidence);
    assert!(
        check
            .observations()
            .iter()
            .any(|obs| obs.detail.contains(USER_1) && obs.detail.contains("userType")),
        "expected missing userType observation; got: {:?}",
        check.observations()
    );

    // Missing Reader on roleAssignments -> InsufficientEvidence + MissingPermission.
    let mut mock = compliant_mock(now);
    mock.set(
        collect::subscription_all_role_assignments_url(SUBSCRIPTION),
        Err(SourceError::PermissionDenied),
    );
    let res = evaluate_all(&mock, &params, now).await;
    let check = find_rule(&res, critical::RBAC_NO_GUEST_OWNERS);
    assert_eq!(check.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        check.collection().coverage.reasons(),
        [CoverageReason::MissingPermission]
    );

    // Pagination gap on roleAssignments -> InsufficientEvidence + PaginationGap.
    let page1_url = collect::subscription_all_role_assignments_url(SUBSCRIPTION);
    let mut mock = compliant_mock(now);
    mock.set(
        page1_url.clone(),
        Ok(json!({
            "value": [role_assignment("own-1", USER_1, "User", OWNER_ROLE_GUID, &sub_scope, created)],
            "nextLink": page1_url
        })),
    );
    mock.set_graph_user(
        USER_1,
        Ok(graph_user(
            USER_1,
            "alice@northwind.example",
            "Member",
            true,
        )),
    );
    let res = evaluate_all(&mock, &params, now).await;
    let check = find_rule(&res, critical::RBAC_NO_GUEST_OWNERS);
    assert_eq!(check.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        check.collection().coverage.reasons(),
        [CoverageReason::PaginationGap]
    );
}

#[tokio::test]
async fn ian_219_rbac_no_guest_owners_fails_on_resource_group_owner() {
    let now = fixed_now();
    let created = "2026-10-15T08:30:00Z";
    let sub_scope = format!("/subscriptions/{SUBSCRIPTION}");
    let rg_scope = format!("/subscriptions/{SUBSCRIPTION}/resourceGroups/nw-prod");
    let params = Parameters::default();

    // `$filter=atScope()` keeps only the compliant subscription-level Member Owner from
    // `compliant_mock`; the resource-group Guest Owner appears only on the unfiltered
    // List For Subscription endpoint.
    let mut mock = compliant_mock(now);
    mock.set(
        unfiltered_role_assignments_url(SUBSCRIPTION),
        Ok(json!({
            "value": [
                role_assignment("sub-owner-1", ADMIN_PRINCIPAL, "User", OWNER_ROLE_GUID, &sub_scope, created),
                role_assignment("rg-owner-guest", USER_2, "User", OWNER_ROLE_GUID, &rg_scope, created),
            ]
        })),
    );
    mock.set_graph_user(
        USER_2,
        Ok(graph_user(
            USER_2,
            "ext_rg#EXT#@partner.onmicrosoft.com",
            "Guest",
            true,
        )),
    );

    let res = evaluate_all(&mock, &params, now).await;
    let guest = find_rule(&res, critical::RBAC_NO_GUEST_OWNERS);
    assert_eq!(guest.outcome(), Outcome::Failed);
    assert_eq!(guest.collection().coverage.state(), CoverageState::Complete);
    assert_unique_observation_keys(guest);
    assert!(
        guest.observations().iter().any(|obs| {
            obs.detail.contains(USER_2)
                && obs.detail.contains("Guest")
                && obs.detail.contains("partner.onmicrosoft.com")
                && obs.detail.contains(&rg_scope)
        }),
        "expected resource-group Guest Owner observation with scope; got: {:?}",
        guest.observations()
    );

    // `azure-rbac-owner-count-max` keeps `$filter=atScope()` and counts only the 1 subscription Owner.
    let count = find_rule(&res, critical::RBAC_OWNER_COUNT_MAX);
    assert_eq!(count.outcome(), Outcome::Passed);
    assert!(
        count
            .observations()
            .iter()
            .any(|obs| obs.detail.contains("1 distinct principal(s)")),
        "expected owner-count-max to keep atScope() count of 1; got: {:?}",
        count.observations()
    );
}

#[tokio::test]
async fn ian_219_rbac_no_guest_owners_fails_on_single_resource_owner() {
    let now = fixed_now();
    let created = "2026-10-15T08:30:00Z";
    let sub_scope = format!("/subscriptions/{SUBSCRIPTION}");
    let rg_scope = format!("/subscriptions/{SUBSCRIPTION}/resourceGroups/nw-prod");
    let res_scope = format!(
        "/subscriptions/{SUBSCRIPTION}/resourceGroups/nw-prod/providers/Microsoft.Storage/storageAccounts/nwproddata"
    );
    let params = Parameters::default();

    let mut mock = compliant_mock(now);
    mock.set(
        unfiltered_role_assignments_url(SUBSCRIPTION),
        Ok(json!({
            "value": [
                role_assignment("sub-owner-1", ADMIN_PRINCIPAL, "User", OWNER_ROLE_GUID, &sub_scope, created),
                role_assignment("rg-owner-member", USER_1, "User", OWNER_ROLE_GUID, &rg_scope, created),
                role_assignment("res-owner-guest", USER_2, "User", OWNER_ROLE_GUID, &res_scope, created),
            ]
        })),
    );
    mock.set_graph_user(
        USER_1,
        Ok(graph_user(
            USER_1,
            "alice@northwind.example",
            "Member",
            true,
        )),
    );
    mock.set_graph_user(
        USER_2,
        Ok(graph_user(
            USER_2,
            "ext_storage#EXT#@vendor.onmicrosoft.com",
            "Guest",
            true,
        )),
    );

    let res = evaluate_all(&mock, &params, now).await;
    let guest = find_rule(&res, critical::RBAC_NO_GUEST_OWNERS);
    assert_eq!(guest.outcome(), Outcome::Failed);
    assert_eq!(guest.collection().coverage.state(), CoverageState::Complete);
    assert_unique_observation_keys(guest);
    assert!(
        guest.observations().iter().any(|obs| {
            obs.detail.contains(USER_2)
                && obs.detail.contains("Guest")
                && obs.detail.contains("vendor.onmicrosoft.com")
                && obs.detail.contains(&res_scope)
        }),
        "expected single-resource Guest Owner observation with scope; got: {:?}",
        guest.observations()
    );

    let count = find_rule(&res, critical::RBAC_OWNER_COUNT_MAX);
    assert_eq!(count.outcome(), Outcome::Passed);
}

#[tokio::test]
async fn ian_219_rbac_no_guest_owners_passes_for_members_on_resource_group_and_resource() {
    let now = fixed_now();
    let created = "2026-10-15T08:30:00Z";
    let sub_scope = format!("/subscriptions/{SUBSCRIPTION}");
    let rg_scope = format!("/subscriptions/{SUBSCRIPTION}/resourceGroups/nw-prod");
    let res_scope = format!(
        "/subscriptions/{SUBSCRIPTION}/resourceGroups/nw-prod/providers/Microsoft.KeyVault/vaults/nw-kv"
    );
    let params = Parameters::default();

    // 4 distinct Owners across subscopes (exceeding max_subscription_owners=3), all Members,
    // plus a Guest holding non-Owner Reader on the resource group (not even mocked in Graph).
    let mut mock = compliant_mock(now);
    mock.list(
        "Microsoft.Authorization/roleDefinitions",
        collect::PERMISSIONS_API,
        standard_role_definitions(),
    );
    mock.set(
        unfiltered_role_assignments_url(SUBSCRIPTION),
        Ok(json!({
            "value": [
                role_assignment("sub-owner-1", ADMIN_PRINCIPAL, "User", OWNER_ROLE_GUID, &sub_scope, created),
                role_assignment("rg-owner-member-1", USER_1, "User", OWNER_ROLE_GUID, &rg_scope, created),
                role_assignment("rg-owner-member-2", USER_3, "User", OWNER_ROLE_GUID, &rg_scope, created),
                role_assignment("res-owner-member", USER_4, "User", OWNER_ROLE_GUID, &res_scope, created),
                role_assignment("rg-reader-guest", USER_2, "User", READER_ROLE_GUID, &rg_scope, created),
            ]
        })),
    );
    for (id, upn) in [
        (USER_1, "alice@northwind.example"),
        (USER_3, "carol@northwind.example"),
        (USER_4, "dave@northwind.example"),
    ] {
        mock.set_graph_user(id, Ok(graph_user(id, upn, "Member", true)));
    }

    let res = evaluate_all(&mock, &params, now).await;
    let guest = find_rule(&res, critical::RBAC_NO_GUEST_OWNERS);
    assert_eq!(guest.outcome(), Outcome::Passed);
    assert_eq!(guest.collection().coverage.state(), CoverageState::Complete);
    assert_unique_observation_keys(guest);
    assert!(
        guest
            .observations()
            .iter()
            .any(|obs| obs.key == "member-owners-summary" && obs.detail.contains('4')),
        "expected summarized passing Member Owner count (4) in observations; got: {:?}",
        guest.observations()
    );

    // `azure-rbac-owner-count-max` keeps `atScope()` so 3 extra subscope Owners do not exceed 3.
    let count = find_rule(&res, critical::RBAC_OWNER_COUNT_MAX);
    assert_eq!(count.outcome(), Outcome::Passed);
    assert!(
        count
            .observations()
            .iter()
            .any(|obs| obs.detail.contains("1 distinct principal(s)")),
        "expected owner-count-max to keep atScope() count of 1; got: {:?}",
        count.observations()
    );
}

#[tokio::test]
async fn ian_219_rbac_no_guest_owners_matches_role_definition_id_forms_below_subscription() {
    let now = fixed_now();
    let created = "2026-10-15T08:30:00Z";
    let rg_scope = format!("/subscriptions/{SUBSCRIPTION}/resourceGroups/nw-prod");
    let res_scope = format!(
        "/subscriptions/{SUBSCRIPTION}/resourceGroups/nw-prod/providers/Microsoft.KeyVault/vaults/nw-kv"
    );
    let params = Parameters::default();

    let owner_upper = OWNER_ROLE_GUID.to_ascii_uppercase();
    let forms = [
        (
            "provider-root form",
            format!("/providers/Microsoft.Authorization/roleDefinitions/{OWNER_ROLE_GUID}"),
            rg_scope.clone(),
        ),
        (
            "resource-group-scoped uppercase form",
            format!(
                "/subscriptions/{SUBSCRIPTION}/resourceGroups/nw-prod/providers/Microsoft.Authorization/roleDefinitions/{owner_upper}"
            ),
            rg_scope.clone(),
        ),
        (
            "resource-scoped trailing-slash form",
            format!(
                "{res_scope}/providers/Microsoft.Authorization/roleDefinitions/{OWNER_ROLE_GUID}/"
            ),
            res_scope.clone(),
        ),
    ];

    for (label, role_definition_id, scope) in forms {
        let mut mock = compliant_mock(now);
        mock.list(
            "Microsoft.Authorization/roleDefinitions",
            collect::PERMISSIONS_API,
            standard_role_definitions(),
        );
        mock.set(
            unfiltered_role_assignments_url(SUBSCRIPTION),
            Ok(json!({
                "value": [
                    role_assignment_with_role_def_id(
                        "subscope-guest-owner",
                        USER_2,
                        "User",
                        &role_definition_id,
                        &scope,
                        created,
                    )
                ]
            })),
        );
        mock.set_graph_user(
            USER_2,
            Ok(graph_user(
                USER_2,
                "ext_form#EXT#@partner.onmicrosoft.com",
                "Guest",
                true,
            )),
        );

        let res = evaluate_all(&mock, &params, now).await;
        let guest = find_rule(&res, critical::RBAC_NO_GUEST_OWNERS);
        assert_eq!(guest.outcome(), Outcome::Failed, "{label}");
        assert!(
            guest
                .observations()
                .iter()
                .any(|obs| obs.detail.contains(USER_2) && obs.detail.contains(&scope)),
            "{label}: expected scope {scope} in observations; got: {:?}",
            guest.observations()
        );
    }

    // Provider-root Contributor assignment for a Guest on a resource group must not fail.
    let mut mock = compliant_mock(now);
    mock.list(
        "Microsoft.Authorization/roleDefinitions",
        collect::PERMISSIONS_API,
        standard_role_definitions(),
    );
    mock.set(
        unfiltered_role_assignments_url(SUBSCRIPTION),
        Ok(json!({
            "value": [
                role_assignment_with_role_def_id(
                    "rg-guest-contrib",
                    USER_2,
                    "User",
                    &format!(
                        "/providers/Microsoft.Authorization/roleDefinitions/{CONTRIBUTOR_ROLE_GUID}"
                    ),
                    &rg_scope,
                    created,
                )
            ]
        })),
    );
    let res = evaluate_all(&mock, &params, now).await;
    let guest = find_rule(&res, critical::RBAC_NO_GUEST_OWNERS);
    assert_eq!(guest.outcome(), Outcome::Passed);
}

#[tokio::test]
async fn ian_219_rbac_no_guest_owners_paginates_all_scopes_and_fails_closed_on_gaps() {
    let now = fixed_now();
    let created = "2026-10-15T08:30:00Z";
    let sub_scope = format!("/subscriptions/{SUBSCRIPTION}");
    let rg_scope = format!("/subscriptions/{SUBSCRIPTION}/resourceGroups/nw-prod");
    let res_scope = format!(
        "/subscriptions/{SUBSCRIPTION}/resourceGroups/nw-prod/providers/Microsoft.Storage/storageAccounts/nwproddata"
    );
    let params = Parameters::default();
    let page1_url = unfiltered_role_assignments_url(SUBSCRIPTION);
    let page2_url = format!("{page1_url}&$skiptoken=page2");

    // (a) Multi-page listing: page 2 holds a single-resource Guest Owner -> Failed, Complete.
    let mut mock = compliant_mock(now);
    mock.set(
        page1_url.clone(),
        Ok(json!({
            "value": [role_assignment("sub-owner-1", ADMIN_PRINCIPAL, "User", OWNER_ROLE_GUID, &sub_scope, created)],
            "nextLink": page2_url
        })),
    );
    mock.set(
        page2_url.clone(),
        Ok(json!({
            "value": [role_assignment("res-owner-guest", USER_2, "User", OWNER_ROLE_GUID, &res_scope, created)]
        })),
    );
    mock.set_graph_user(
        USER_2,
        Ok(graph_user(
            USER_2,
            "ext_page2#EXT#@partner.onmicrosoft.com",
            "Guest",
            true,
        )),
    );
    let res = evaluate_all(&mock, &params, now).await;
    let guest = find_rule(&res, critical::RBAC_NO_GUEST_OWNERS);
    assert_eq!(guest.outcome(), Outcome::Failed);
    assert_eq!(guest.collection().coverage.state(), CoverageState::Complete);
    assert!(
        guest
            .observations()
            .iter()
            .any(|obs| obs.detail.contains(USER_2) && obs.detail.contains(&res_scope)),
        "expected page 2 single-resource scope in observations; got: {:?}",
        guest.observations()
    );

    // (b) Listing ends early on page 2 (transport/API failure) when page 1 passed -> InsufficientEvidence.
    let mut mock = compliant_mock(now);
    mock.set(
        page1_url.clone(),
        Ok(json!({
            "value": [role_assignment("sub-owner-1", ADMIN_PRINCIPAL, "User", OWNER_ROLE_GUID, &sub_scope, created)],
            "nextLink": page2_url
        })),
    );
    mock.set(page2_url.clone(), Err(SourceError::Unavailable));
    let res = evaluate_all(&mock, &params, now).await;
    let guest = find_rule(&res, critical::RBAC_NO_GUEST_OWNERS);
    assert_eq!(guest.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(guest.collection().coverage.state(), CoverageState::Partial);
    assert_eq!(
        guest.collection().coverage.reasons(),
        [CoverageReason::SourceUnavailable]
    );

    // (c) Listing loops on nextLink -> InsufficientEvidence + PaginationGap.
    let mut mock = compliant_mock(now);
    mock.set(
        page1_url.clone(),
        Ok(json!({
            "value": [role_assignment("sub-owner-1", ADMIN_PRINCIPAL, "User", OWNER_ROLE_GUID, &sub_scope, created)],
            "nextLink": page1_url
        })),
    );
    let res = evaluate_all(&mock, &params, now).await;
    let guest = find_rule(&res, critical::RBAC_NO_GUEST_OWNERS);
    assert_eq!(guest.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(guest.collection().coverage.state(), CoverageState::Partial);
    assert_eq!(
        guest.collection().coverage.reasons(),
        [CoverageReason::PaginationGap]
    );

    // (d) Listing ends early after page 1 already saw a resource-group Guest Owner -> Failed + Partial.
    let mut mock = compliant_mock(now);
    mock.set(
        page1_url.clone(),
        Ok(json!({
            "value": [role_assignment("rg-owner-guest", USER_2, "User", OWNER_ROLE_GUID, &rg_scope, created)],
            "nextLink": page1_url
        })),
    );
    mock.set_graph_user(
        USER_2,
        Ok(graph_user(
            USER_2,
            "ext_partial#EXT#@partner.onmicrosoft.com",
            "Guest",
            true,
        )),
    );
    let res = evaluate_all(&mock, &params, now).await;
    let guest = find_rule(&res, critical::RBAC_NO_GUEST_OWNERS);
    assert_eq!(guest.outcome(), Outcome::Failed);
    assert_eq!(guest.collection().coverage.state(), CoverageState::Partial);
    assert_eq!(
        guest.collection().coverage.reasons(),
        [CoverageReason::PaginationGap]
    );
    assert!(
        guest
            .observations()
            .iter()
            .any(|obs| obs.detail.contains(USER_2) && obs.detail.contains(&rg_scope))
    );
}

#[tokio::test]
async fn ian_219_rbac_no_disabled_accounts_pass_fail_partial_and_error_modes() {
    let now = fixed_now();
    let created = "2026-10-15T08:30:00Z";
    let sub_scope = format!("/subscriptions/{SUBSCRIPTION}");
    let params = Parameters::default();

    // Enabled users holding Reader/Contributor/Owner -> Passed; ServicePrincipal & Group ignored.
    let mut mock = compliant_mock(now);
    mock.list(
        "Microsoft.Authorization/roleDefinitions",
        collect::PERMISSIONS_API,
        standard_role_definitions(),
    );
    mock.set(
        collect::subscription_all_role_assignments_url(SUBSCRIPTION),
        Ok(json!({
            "value": [
                role_assignment("rdr-1", USER_1, "User", READER_ROLE_GUID, &sub_scope, created),
                role_assignment("ctr-1", USER_2, "User", CONTRIBUTOR_ROLE_GUID, &sub_scope, created),
                role_assignment("own-1", USER_3, "User", OWNER_ROLE_GUID, &sub_scope, created),
                role_assignment("own-sp", SP_1, "ServicePrincipal", OWNER_ROLE_GUID, &sub_scope, created),
                role_assignment("ctr-grp", GROUP_1, "Group", CONTRIBUTOR_ROLE_GUID, &sub_scope, created),
            ]
        })),
    );
    mock.set_graph_user(
        USER_1,
        Ok(graph_user(
            USER_1,
            "reader@northwind.example",
            "Member",
            true,
        )),
    );
    mock.set_graph_user(
        USER_2,
        Ok(graph_user(
            USER_2,
            "contrib@northwind.example",
            "Member",
            true,
        )),
    );
    mock.set_graph_user(
        USER_3,
        Ok(graph_user(
            USER_3,
            "owner@northwind.example",
            "Member",
            true,
        )),
    );
    let res = evaluate_all(&mock, &params, now).await;
    let check = find_rule(&res, critical::RBAC_NO_DISABLED_ACCOUNTS);
    assert_eq!(check.outcome(), Outcome::Passed);
    assert_eq!(check.collection().coverage.state(), CoverageState::Complete);
    assert_unique_observation_keys(check);

    // Disabled user holding any role (Reader, not just Owner) -> Failed, recording principalId, UPN, role, scope.
    let mut mock = compliant_mock(now);
    mock.list(
        "Microsoft.Authorization/roleDefinitions",
        collect::PERMISSIONS_API,
        standard_role_definitions(),
    );
    mock.set(
        collect::subscription_all_role_assignments_url(SUBSCRIPTION),
        Ok(json!({
            "value": [
                role_assignment("rdr-disabled", USER_2, "User", READER_ROLE_GUID, &sub_scope, created)
            ]
        })),
    );
    mock.set_graph_user(
        USER_2,
        Ok(graph_user(
            USER_2,
            "departed@northwind.example",
            "Member",
            false,
        )),
    );
    let res = evaluate_all(&mock, &params, now).await;
    let check = find_rule(&res, critical::RBAC_NO_DISABLED_ACCOUNTS);
    assert_eq!(check.outcome(), Outcome::Failed);
    assert_eq!(check.collection().coverage.state(), CoverageState::Complete);
    assert_unique_observation_keys(check);
    assert!(
        check.observations().iter().any(|obs| {
            obs.detail.contains(USER_2)
                && obs.detail.contains("departed@northwind.example")
                && obs.detail.contains("Reader")
                && obs.detail.contains(&sub_scope)
        }),
        "expected disabled user observation with principalId, UPN, role, scope; got: {:?}",
        check.observations()
    );

    // Missing Graph consent (403) -> InsufficientEvidence + MissingPermission naming User.Read.All.
    let mut mock = compliant_mock(now);
    mock.set(
        collect::subscription_all_role_assignments_url(SUBSCRIPTION),
        Ok(json!({
            "value": [role_assignment("rdr-1", USER_1, "User", READER_ROLE_GUID, &sub_scope, created)]
        })),
    );
    mock.set_graph_user(USER_1, Err(SourceError::PermissionDenied));
    let res = evaluate_all(&mock, &params, now).await;
    let check = find_rule(&res, critical::RBAC_NO_DISABLED_ACCOUNTS);
    assert_eq!(check.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        check.collection().coverage.reasons(),
        [CoverageReason::MissingPermission]
    );
    assert!(
        check
            .observations()
            .iter()
            .any(|obs| obs.detail.contains(critical::GRAPH_USER_READ_ALL)),
        "expected User.Read.All on Graph 403; got: {:?}",
        check.observations()
    );

    // Deleted user (404), expired Graph token (401), and rate limit (429) -> matching CoverageReason.
    for (label, err, expected_reason) in [
        (
            "404 NotFound",
            SourceError::NotFound,
            CoverageReason::SourceUnavailable,
        ),
        (
            "401 CredentialExpired",
            SourceError::CredentialExpired,
            CoverageReason::SourceUnavailable,
        ),
        (
            "429 RateLimited",
            SourceError::RateLimited,
            CoverageReason::RateLimit,
        ),
    ] {
        let mut mock = compliant_mock(now);
        mock.set(
            collect::subscription_all_role_assignments_url(SUBSCRIPTION),
            Ok(json!({
                "value": [role_assignment("rdr-1", USER_1, "User", READER_ROLE_GUID, &sub_scope, created)]
            })),
        );
        mock.set_graph_user(USER_1, Err(err));
        let res = evaluate_all(&mock, &params, now).await;
        let check = find_rule(&res, critical::RBAC_NO_DISABLED_ACCOUNTS);
        assert_eq!(check.outcome(), Outcome::InsufficientEvidence, "{label}");
        assert_eq!(
            check.collection().coverage.reasons(),
            [expected_reason],
            "{label}"
        );
        assert!(
            !check
                .collection()
                .coverage
                .reasons()
                .contains(&CoverageReason::MissingPermission),
            "{label} must never report MissingPermission"
        );
    }

    // Missing accountEnabled in Graph response -> InsufficientEvidence.
    let mut mock = compliant_mock(now);
    mock.set(
        collect::subscription_all_role_assignments_url(SUBSCRIPTION),
        Ok(json!({
            "value": [role_assignment("rdr-1", USER_1, "User", READER_ROLE_GUID, &sub_scope, created)]
        })),
    );
    mock.set_graph_user(
        USER_1,
        Ok(json!({
            "id": USER_1,
            "userPrincipalName": "alice@northwind.example",
            "userType": "Member"
        })),
    );
    let res = evaluate_all(&mock, &params, now).await;
    let check = find_rule(&res, critical::RBAC_NO_DISABLED_ACCOUNTS);
    assert_eq!(check.outcome(), Outcome::InsufficientEvidence);
    assert!(
        check
            .observations()
            .iter()
            .any(|obs| obs.detail.contains(USER_1) && obs.detail.contains("accountEnabled")),
        "expected missing accountEnabled observation; got: {:?}",
        check.observations()
    );

    // One disabled user + one 404 user -> stays Failed with Partial coverage.
    let mut mock = compliant_mock(now);
    mock.list(
        "Microsoft.Authorization/roleDefinitions",
        collect::PERMISSIONS_API,
        standard_role_definitions(),
    );
    mock.set(
        collect::subscription_all_role_assignments_url(SUBSCRIPTION),
        Ok(json!({
            "value": [
                role_assignment("rdr-disabled", USER_1, "User", READER_ROLE_GUID, &sub_scope, created),
                role_assignment("ctr-deleted", USER_2, "User", CONTRIBUTOR_ROLE_GUID, &sub_scope, created),
            ]
        })),
    );
    mock.set_graph_user(
        USER_1,
        Ok(graph_user(
            USER_1,
            "disabled@northwind.example",
            "Member",
            false,
        )),
    );
    mock.set_graph_user(USER_2, Err(SourceError::NotFound));
    let res = evaluate_all(&mock, &params, now).await;
    let check = find_rule(&res, critical::RBAC_NO_DISABLED_ACCOUNTS);
    assert_eq!(check.outcome(), Outcome::Failed);
    assert_eq!(check.collection().coverage.state(), CoverageState::Partial);
    assert_eq!(
        check.collection().coverage.reasons(),
        [CoverageReason::SourceUnavailable]
    );
    assert_unique_observation_keys(check);
}

#[tokio::test]
async fn ian_219_nsg_no_all_ports_from_internet_rules_ranges_and_gaps() {
    let now = fixed_now();
    let params = Parameters::default();

    // Direct coverage check for port range merging helper.
    assert!(critical::covers_all_ports(&["*"]));
    assert!(critical::covers_all_ports(&["0-65535"]));
    assert!(critical::covers_all_ports(&["1-65535"]));
    assert!(critical::covers_all_ports(&["0-1023", "1024-65535"]));
    assert!(!critical::covers_all_ports(&["0-1023", "1025-65535"]));
    assert!(!critical::covers_all_ports(&["443", "80-443"]));

    // No NSGs -> NotApplicable.
    let empty_mock = compliant_mock(now);
    let empty_res = evaluate_all(&empty_mock, &params, now).await;
    let empty_check = find_rule(&empty_res, critical::NSG_NO_ALL_PORTS);
    assert_eq!(empty_check.outcome(), Outcome::NotApplicable);
    assert_eq!(
        empty_check.collection().coverage.state(),
        CoverageState::Complete
    );

    // Narrow port rules (443, 80-443), ICMP with `*`, outbound Allow `*`, and inbound Deny `*` -> Passed.
    let mut mock = compliant_mock(now);
    mock.list(
        "Microsoft.Network/networkSecurityGroups",
        collect::NETWORK_API,
        nsg_with_rules(
            json!([
                {
                    "name": "allow-https",
                    "properties": {
                        "direction": "Inbound",
                        "access": "Allow",
                        "protocol": "Tcp",
                        "priority": 100,
                        "sourceAddressPrefix": "Internet",
                        "destinationPortRange": "443"
                    }
                },
                {
                    "name": "allow-web-range",
                    "properties": {
                        "direction": "Inbound",
                        "access": "Allow",
                        "protocol": "Tcp",
                        "priority": 110,
                        "sourceAddressPrefix": "Internet",
                        "destinationPortRange": "80-443"
                    }
                },
                {
                    "name": "allow-icmp",
                    "properties": {
                        "direction": "Inbound",
                        "access": "Allow",
                        "protocol": "Icmp",
                        "priority": 120,
                        "sourceAddressPrefix": "Internet",
                        "destinationPortRange": "*"
                    }
                },
                {
                    "name": "outbound-allow-all",
                    "properties": {
                        "direction": "Outbound",
                        "access": "Allow",
                        "protocol": "*",
                        "priority": 130,
                        "sourceAddressPrefix": "Internet",
                        "destinationPortRange": "*"
                    }
                },
                {
                    "name": "inbound-deny-all",
                    "properties": {
                        "direction": "Inbound",
                        "access": "Deny",
                        "protocol": "*",
                        "priority": 140,
                        "sourceAddressPrefix": "Internet",
                        "destinationPortRange": "*"
                    }
                },
                {
                    "name": "split-with-gap",
                    "properties": {
                        "direction": "Inbound",
                        "access": "Allow",
                        "protocol": "Tcp",
                        "priority": 150,
                        "sourceAddressPrefix": "Internet",
                        "destinationPortRanges": ["0-1023", "1025-65535"]
                    }
                }
            ]),
            json!([]),
        ),
    );
    let res = evaluate_all(&mock, &params, now).await;
    let check = find_rule(&res, critical::NSG_NO_ALL_PORTS);
    assert_eq!(check.outcome(), Outcome::Passed);
    assert_eq!(check.collection().coverage.state(), CoverageState::Complete);
    assert_unique_observation_keys(check);

    // Inbound Allow `*` from Internet / `*` / 0.0.0.0/0 with protocol `*`, Tcp, or Udp -> Failed
    // with NSG id, rule name, priority, protocol, source, ports, attached subnets and NICs.
    let expected_subnet = format!(
        "/subscriptions/{SUBSCRIPTION}/resourceGroups/nw-net/providers/Microsoft.Network/virtualNetworks/nw-vnet/subnets/web"
    );
    for (source, protocol) in [("Internet", "*"), ("*", "Tcp"), ("0.0.0.0/0", "Udp")] {
        let mut mock = compliant_mock(now);
        mock.list(
            "Microsoft.Network/networkSecurityGroups",
            collect::NETWORK_API,
            nsg_with_rules(
                json!([{
                    "name": "allow-all-inbound",
                    "properties": {
                        "direction": "Inbound",
                        "access": "Allow",
                        "protocol": protocol,
                        "priority": 100,
                        "sourceAddressPrefix": source,
                        "destinationPortRange": "*"
                    }
                }]),
                json!([]),
            ),
        );
        let res = evaluate_all(&mock, &params, now).await;
        let check = find_rule(&res, critical::NSG_NO_ALL_PORTS);
        assert_eq!(
            check.outcome(),
            Outcome::Failed,
            "source={source}, protocol={protocol}"
        );
        assert_unique_observation_keys(check);
        assert!(
            check.observations().iter().any(|obs| {
                obs.detail.contains(NSG_ID)
                    && obs.detail.contains("allow-all-inbound")
                    && obs.detail.contains("100")
                    && obs.detail.contains(protocol)
                    && obs.detail.contains(source)
                    && obs.detail.contains('*')
                    && obs.detail.contains(&expected_subnet)
                    && obs.detail.contains(NIC_PUBLIC_ID)
            }),
            "expected full NSG metadata for source={source}, protocol={protocol}; got: {:?}",
            check.observations()
        );
    }

    // Destination port ranges 0-65535, 1-65535, and split ["0-1023", "1024-65535"] -> Failed.
    for (label, rule_props) in [
        (
            "0-65535",
            json!({
                "direction": "Inbound",
                "access": "Allow",
                "protocol": "Tcp",
                "priority": 200,
                "sourceAddressPrefix": "Internet",
                "destinationPortRange": "0-65535"
            }),
        ),
        (
            "1-65535",
            json!({
                "direction": "Inbound",
                "access": "Allow",
                "protocol": "Udp",
                "priority": 210,
                "sourceAddressPrefix": "0.0.0.0/0",
                "destinationPortRange": "1-65535"
            }),
        ),
        (
            "split 0-1023 + 1024-65535",
            json!({
                "direction": "Inbound",
                "access": "Allow",
                "protocol": "Tcp",
                "priority": 220,
                "sourceAddressPrefixes": ["Internet"],
                "destinationPortRanges": ["0-1023", "1024-65535"]
            }),
        ),
    ] {
        let mut mock = compliant_mock(now);
        mock.list(
            "Microsoft.Network/networkSecurityGroups",
            collect::NETWORK_API,
            nsg_with_rules(
                json!([{ "name": "wide-range", "properties": rule_props }]),
                json!([]),
            ),
        );
        let res = evaluate_all(&mock, &params, now).await;
        assert_eq!(
            find_rule(&res, critical::NSG_NO_ALL_PORTS).outcome(),
            Outcome::Failed,
            "destination port range {label} must fail"
        );
    }

    // defaultSecurityRules matching all ports from Internet -> Failed.
    let mut mock = compliant_mock(now);
    mock.list(
        "Microsoft.Network/networkSecurityGroups",
        collect::NETWORK_API,
        nsg_with_rules(
            json!([]),
            json!([{
                "name": "DefaultAllowAllInbound",
                "properties": {
                    "direction": "Inbound",
                    "access": "Allow",
                    "protocol": "*",
                    "priority": 65000,
                    "sourceAddressPrefix": "Internet",
                    "destinationPortRange": "*"
                }
            }]),
        ),
    );
    let res = evaluate_all(&mock, &params, now).await;
    assert_eq!(
        find_rule(&res, critical::NSG_NO_ALL_PORTS).outcome(),
        Outcome::Failed
    );

    // Empty internet_sources -> InsufficientEvidence naming internetSourcePrefixes.
    let empty_sources_params = Parameters {
        internet_sources: Vec::new(),
        ..Parameters::default()
    };
    let res = evaluate_all(&mock, &empty_sources_params, now).await;
    let check = find_rule(&res, critical::NSG_NO_ALL_PORTS);
    assert_eq!(check.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        check.collection().coverage.reasons(),
        [CoverageReason::SettingNotSet]
    );
    assert_eq!(check.blocking_settings(), ["Internet source prefixes"]);
    assert!(
        check
            .observations()
            .iter()
            .any(|obs| obs.detail.contains("internetSourcePrefixes")),
        "expected internetSourcePrefixes observation; got: {:?}",
        check.observations()
    );
    let rdp = find_rule(&res, rules::NSG_NO_RDP);
    assert_eq!(rdp.blocking_settings(), ["Internet source prefixes"]);
    let empty_ports_and_cats = Parameters {
        rdp_ports: Vec::new(),
        ssh_ports: Vec::new(),
        activity_log_categories: Vec::new(),
        ..Parameters::default()
    };
    let res_empty = evaluate_all(&mock, &empty_ports_and_cats, now).await;
    assert_eq!(
        find_rule(&res_empty, rules::NSG_NO_RDP).blocking_settings(),
        ["RDP ports"]
    );
    assert_eq!(
        find_rule(&res_empty, rules::NSG_NO_SSH).blocking_settings(),
        ["SSH ports"]
    );
    assert_eq!(
        find_rule(&res_empty, rules::ACTIVITY_LOG_EXPORTED).blocking_settings(),
        ["Required Activity Log categories"]
    );

    // Missing Reader (403) and pagination gap on NSG listing -> InsufficientEvidence.
    let mut mock = compliant_mock(now);
    mock.fail(
        "Microsoft.Network/networkSecurityGroups",
        collect::NETWORK_API,
        SourceError::PermissionDenied,
    );
    let res = evaluate_all(&mock, &params, now).await;
    let check = find_rule(&res, critical::NSG_NO_ALL_PORTS);
    assert_eq!(check.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        check.collection().coverage.reasons(),
        [CoverageReason::MissingPermission]
    );

    let nsg_url = provider_url(
        "Microsoft.Network/networkSecurityGroups",
        collect::NETWORK_API,
    );
    let mut mock = compliant_mock(now);
    mock.set(
        nsg_url.clone(),
        Ok(json!({ "value": [], "nextLink": nsg_url })),
    );
    let res = evaluate_all(&mock, &params, now).await;
    let check = find_rule(&res, critical::NSG_NO_ALL_PORTS);
    assert_eq!(check.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        check.collection().coverage.reasons(),
        [CoverageReason::PaginationGap]
    );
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
async fn ian_219_sql_tde_enabled_master_skip_pass_fail_and_gaps() {
    let now = fixed_now();
    let params = Parameters::default();
    let master_id = format!("{SQL_SERVER_ID}/databases/master");
    let appdb_id = format!("{SQL_SERVER_ID}/databases/appdb");
    let master_tde_url = collect::sql_tde_url(&master_id);

    // No servers -> NotApplicable.
    let empty_mock = compliant_mock(now);
    let empty_res = evaluate_all(&empty_mock, &params, now).await;
    assert_eq!(
        find_rule(&empty_res, critical::SQL_TDE_ENABLED).outcome(),
        Outcome::NotApplicable
    );

    // Server with master (never queried for TDE!) + user DB with TDE Enabled -> Passed.
    let mut mock = sql_server_mock(now);
    mock.set(
        collect::sql_databases_url(SQL_SERVER_ID),
        Ok(json!({
            "value": [
                { "id": master_id, "name": "master" },
                { "id": appdb_id, "name": "appdb" }
            ]
        })),
    );
    mock.set(
        collect::sql_tde_url(&appdb_id),
        Ok(json!({ "name": "current", "properties": { "state": "Enabled" } })),
    );
    let res = evaluate_all(&mock, &params, now).await;
    let check = find_rule(&res, critical::SQL_TDE_ENABLED);
    assert_eq!(check.outcome(), Outcome::Passed);
    assert_eq!(check.collection().coverage.state(), CoverageState::Complete);
    assert_unique_observation_keys(check);
    assert!(
        !mock.requested_urls().contains(&master_tde_url),
        "master database must never be queried for TDE"
    );
    assert!(
        check
            .observations()
            .iter()
            .any(|obs| obs.detail.contains("appdb") && obs.detail.contains("Enabled")),
        "expected appdb TDE observation; got: {:?}",
        check.observations()
    );

    // User DB with TDE Disabled -> Failed.
    let mut mock = sql_server_mock(now);
    mock.set(
        collect::sql_databases_url(SQL_SERVER_ID),
        Ok(json!({
            "value": [
                { "id": master_id, "name": "master" },
                { "id": appdb_id, "name": "appdb" }
            ]
        })),
    );
    mock.set(
        collect::sql_tde_url(&appdb_id),
        Ok(json!({ "name": "current", "properties": { "state": "Disabled" } })),
    );
    let res = evaluate_all(&mock, &params, now).await;
    let check = find_rule(&res, critical::SQL_TDE_ENABLED);
    assert_eq!(check.outcome(), Outcome::Failed);
    assert_unique_observation_keys(check);

    // Server with ONLY master database -> NotApplicable (and master TDE never queried).
    let mut mock = sql_server_mock(now);
    mock.set(
        collect::sql_databases_url(SQL_SERVER_ID),
        Ok(json!({ "value": [{ "id": master_id, "name": "master" }] })),
    );
    let res = evaluate_all(&mock, &params, now).await;
    let check = find_rule(&res, critical::SQL_TDE_ENABLED);
    assert_eq!(check.outcome(), Outcome::NotApplicable);
    assert_eq!(check.collection().coverage.state(), CoverageState::Complete);
    assert!(!mock.requested_urls().contains(&master_tde_url));

    // databases listing 403 -> InsufficientEvidence + MissingPermission.
    let mut mock = sql_server_mock(now);
    mock.set(
        collect::sql_databases_url(SQL_SERVER_ID),
        Err(SourceError::PermissionDenied),
    );
    let res = evaluate_all(&mock, &params, now).await;
    let check = find_rule(&res, critical::SQL_TDE_ENABLED);
    assert_eq!(check.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        check.collection().coverage.reasons(),
        [CoverageReason::MissingPermission]
    );

    // databases listing pagination gap -> InsufficientEvidence + PaginationGap.
    let dbs_url = collect::sql_databases_url(SQL_SERVER_ID);
    let mut mock = sql_server_mock(now);
    mock.set(
        dbs_url.clone(),
        Ok(json!({
            "value": [{ "id": master_id, "name": "master" }],
            "nextLink": dbs_url
        })),
    );
    let res = evaluate_all(&mock, &params, now).await;
    let check = find_rule(&res, critical::SQL_TDE_ENABLED);
    assert_eq!(check.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        check.collection().coverage.reasons(),
        [CoverageReason::PaginationGap]
    );

    // transparentDataEncryption/current 403 / 429 / missing state -> InsufficientEvidence.
    for (label, response, expected_reason) in [
        (
            "TDE 403",
            Err(SourceError::PermissionDenied),
            Some(CoverageReason::MissingPermission),
        ),
        (
            "TDE 429",
            Err(SourceError::RateLimited),
            Some(CoverageReason::RateLimit),
        ),
        (
            "TDE missing state",
            Ok(json!({ "name": "current", "properties": {} })),
            None,
        ),
    ] {
        let mut mock = sql_server_mock(now);
        mock.set(
            collect::sql_databases_url(SQL_SERVER_ID),
            Ok(json!({ "value": [{ "id": appdb_id, "name": "appdb" }] })),
        );
        mock.set(collect::sql_tde_url(&appdb_id), response);
        let res = evaluate_all(&mock, &params, now).await;
        let check = find_rule(&res, critical::SQL_TDE_ENABLED);
        assert_eq!(check.outcome(), Outcome::InsufficientEvidence, "{label}");
        if let Some(reason) = expected_reason {
            assert_eq!(check.collection().coverage.reasons(), [reason], "{label}");
        }
    }
}

#[tokio::test]
async fn ian_445_backup_vault_rbac_group_resolution_pass_and_fail_cases() {
    let now = fixed_now();
    let approved_params =
        configured_params().with_approved_backup_admins(&[ADMIN_PRINCIPAL, USER_1, SP_1]);

    // 1. Entra connected, matching tenant, Group assigned Backup Operator on RSV and Owner on DPV,
    //    all transitive members (User + ServicePrincipal) approved -> Passed with unique keys.
    let mut mock = vault_group_mock(now, RSV_ID, "Group", BACKUP_OPERATOR_ROLE_GUID);
    mock.set(
        collect::vault_role_assignments_url(DPV_ID),
        Ok(json!({
            "value": [{
                "name": "dpv-group-owner",
                "properties": {
                    "principalId": GROUP_1,
                    "principalType": "Group",
                    "roleDefinitionId": role_def_id(OWNER_ROLE_GUID),
                    "scope": DPV_ID
                }
            }]
        })),
    );
    let mut dir = MockGroupDirectory::for_workspace("northwind", TENANT);
    dir.set_group(
        GROUP_1,
        GroupMembers::resolved(vec![
            GroupMember {
                id: USER_1.to_owned(),
                kind: GroupMemberKind::User,
                display_name: Some("Backup Admin".to_owned()),
            },
            GroupMember {
                id: SP_1.to_owned(),
                kind: GroupMemberKind::ServicePrincipal,
                display_name: Some("Backup Automation".to_owned()),
            },
        ]),
    );
    let res = evaluate_all_with_groups(
        &mock,
        &approved_params,
        now,
        GroupContext::Connected {
            directory: &dir,
            workspace: "northwind",
        },
    )
    .await;
    let rbac = find_rule(&res, essential_eight::BACKUP_VAULT_RBAC_CONTROLS);
    assert_eq!(rbac.outcome(), Outcome::Passed);
    assert_eq!(rbac.collection().coverage.state(), CoverageState::Complete);
    assert_unique_observation_keys(rbac);
    assert_eq!(dir.calls(), 1);
    assert!(
        rbac.observations().iter().any(|obs| {
            obs.key == "approved-backup-admins-summary"
                && obs.detail.contains('4')
                && obs.detail.contains('2')
        }),
        "expected summarized approved group member count (4 across 2 group assignments); got: {:?}",
        rbac.observations()
    );

    // 2. Empty group (0 members) -> Passed with an empty-group observation label (not Approved).
    let mock = vault_group_mock(now, RSV_ID, "Group", BACKUP_OPERATOR_ROLE_GUID);
    let mut dir = MockGroupDirectory::for_workspace("northwind", TENANT);
    dir.set_group(GROUP_1, GroupMembers::resolved(Vec::new()));
    let res = evaluate_all_with_groups(
        &mock,
        &approved_params,
        now,
        GroupContext::Connected {
            directory: &dir,
            workspace: "northwind",
        },
    )
    .await;
    let rbac = find_rule(&res, essential_eight::BACKUP_VAULT_RBAC_CONTROLS);
    assert_eq!(rbac.outcome(), Outcome::Passed);
    assert_eq!(rbac.collection().coverage.state(), CoverageState::Complete);
    assert_unique_observation_keys(rbac);
    assert!(
        rbac.observations().iter().any(|obs| {
            obs.detail.contains(GROUP_1)
                && obs.label.to_ascii_lowercase().contains("empty")
                && !obs.label.to_ascii_lowercase().contains("approved")
        }),
        "expected empty-group observation label (not Approved); got: {:?}",
        rbac.observations()
    );

    // 3. Unapproved User on RSV (Backup Operator) -> Failed naming member and group.
    let mock = vault_group_mock(now, RSV_ID, "Group", BACKUP_OPERATOR_ROLE_GUID);
    let mut dir = MockGroupDirectory::for_workspace("northwind", TENANT);
    dir.set_group(
        GROUP_1,
        GroupMembers::resolved(vec![GroupMember {
            id: UNAPPROVED_PRINCIPAL.to_owned(),
            kind: GroupMemberKind::User,
            display_name: Some("Unapproved User".to_owned()),
        }]),
    );
    let res = evaluate_all_with_groups(
        &mock,
        &approved_params,
        now,
        GroupContext::Connected {
            directory: &dir,
            workspace: "northwind",
        },
    )
    .await;
    let rbac = find_rule(&res, essential_eight::BACKUP_VAULT_RBAC_CONTROLS);
    assert_eq!(rbac.outcome(), Outcome::Failed);
    assert_unique_observation_keys(rbac);
    assert!(
        rbac.observations()
            .iter()
            .any(|obs| obs.detail.contains(UNAPPROVED_PRINCIPAL) && obs.detail.contains(GROUP_1)),
        "expected unapproved User and Group in observation; got: {:?}",
        rbac.observations()
    );

    // 4. Unapproved ServicePrincipal on DPV (Owner) -> Failed naming member and group.
    let mock = vault_group_mock(now, DPV_ID, "Group", OWNER_ROLE_GUID);
    let mut dir = MockGroupDirectory::for_workspace("northwind", TENANT);
    dir.set_group(
        GROUP_1,
        GroupMembers::resolved(vec![GroupMember {
            id: UNAPPROVED_PRINCIPAL.to_owned(),
            kind: GroupMemberKind::ServicePrincipal,
            display_name: Some("Unapproved SP".to_owned()),
        }]),
    );
    let res = evaluate_all_with_groups(
        &mock,
        &approved_params,
        now,
        GroupContext::Connected {
            directory: &dir,
            workspace: "northwind",
        },
    )
    .await;
    let rbac = find_rule(&res, essential_eight::BACKUP_VAULT_RBAC_CONTROLS);
    assert_eq!(rbac.outcome(), Outcome::Failed);
    assert_unique_observation_keys(rbac);
    assert!(
        rbac.observations()
            .iter()
            .any(|obs| obs.detail.contains(UNAPPROVED_PRINCIPAL) && obs.detail.contains(GROUP_1)),
        "expected unapproved ServicePrincipal and Group in observation; got: {:?}",
        rbac.observations()
    );

    // 5. Mixed approved + unapproved members -> Failed.
    let mock = vault_group_mock(now, RSV_ID, "Group", BACKUP_OPERATOR_ROLE_GUID);
    let mut dir = MockGroupDirectory::for_workspace("northwind", TENANT);
    dir.set_group(
        GROUP_1,
        GroupMembers::resolved(vec![
            GroupMember {
                id: USER_1.to_owned(),
                kind: GroupMemberKind::User,
                display_name: None,
            },
            GroupMember {
                id: UNAPPROVED_PRINCIPAL.to_owned(),
                kind: GroupMemberKind::ServicePrincipal,
                display_name: None,
            },
        ]),
    );
    let res = evaluate_all_with_groups(
        &mock,
        &approved_params,
        now,
        GroupContext::Connected {
            directory: &dir,
            workspace: "northwind",
        },
    )
    .await;
    let rbac = find_rule(&res, essential_eight::BACKUP_VAULT_RBAC_CONTROLS);
    assert_eq!(rbac.outcome(), Outcome::Failed);
    assert_unique_observation_keys(rbac);

    // 6. Partial pagination gap where an unapproved member was already read -> Failed with Partial + PaginationGap.
    let mut dir = MockGroupDirectory::for_workspace("northwind", TENANT);
    dir.set_group(
        GROUP_1,
        GroupMembers {
            members: vec![GroupMember {
                id: UNAPPROVED_PRINCIPAL.to_owned(),
                kind: GroupMemberKind::User,
                display_name: Some("Unapproved Before Gap".to_owned()),
            }],
            error: Some(GroupResolutionError::ReadFailed(SourceError::PaginationGap)),
        },
    );
    let res = evaluate_all_with_groups(
        &mock,
        &approved_params,
        now,
        GroupContext::Connected {
            directory: &dir,
            workspace: "northwind",
        },
    )
    .await;
    let rbac = find_rule(&res, essential_eight::BACKUP_VAULT_RBAC_CONTROLS);
    assert_eq!(rbac.outcome(), Outcome::Failed);
    assert_eq!(rbac.collection().coverage.state(), CoverageState::Partial);
    assert_eq!(
        rbac.collection().coverage.reasons(),
        [CoverageReason::PaginationGap]
    );
    assert_unique_observation_keys(rbac);

    // 7. Partial pagination gap where only approved members were read -> InsufficientEvidence with PaginationGap.
    let mut dir = MockGroupDirectory::for_workspace("northwind", TENANT);
    dir.set_group(
        GROUP_1,
        GroupMembers {
            members: vec![GroupMember {
                id: USER_1.to_owned(),
                kind: GroupMemberKind::User,
                display_name: Some("Approved Before Gap".to_owned()),
            }],
            error: Some(GroupResolutionError::ReadFailed(SourceError::PaginationGap)),
        },
    );
    let res = evaluate_all_with_groups(
        &mock,
        &approved_params,
        now,
        GroupContext::Connected {
            directory: &dir,
            workspace: "northwind",
        },
    )
    .await;
    let rbac = find_rule(&res, essential_eight::BACKUP_VAULT_RBAC_CONTROLS);
    assert_eq!(rbac.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(rbac.collection().coverage.state(), CoverageState::Partial);
    assert_eq!(
        rbac.collection().coverage.reasons(),
        [CoverageReason::PaginationGap]
    );
    assert_unique_observation_keys(rbac);
}

#[tokio::test]
async fn ian_445_backup_vault_rbac_group_resolution_insufficient_and_guard_cases() {
    let now = fixed_now();
    let params = configured_params();
    let mock = vault_group_mock(now, RSV_ID, "Group", BACKUP_OPERATOR_ROLE_GUID);

    // 1. GroupMemberKind::Other member -> InsufficientEvidence.
    let mut dir = MockGroupDirectory::for_workspace("northwind", TENANT);
    dir.set_group(
        GROUP_1,
        GroupMembers::resolved(vec![GroupMember {
            id: USER_2.to_owned(),
            kind: GroupMemberKind::Other,
            display_name: Some("Unknown Directory Object".to_owned()),
        }]),
    );
    let res = evaluate_all_with_groups(
        &mock,
        &params,
        now,
        GroupContext::Connected {
            directory: &dir,
            workspace: "northwind",
        },
    )
    .await;
    let rbac = find_rule(&res, essential_eight::BACKUP_VAULT_RBAC_CONTROLS);
    assert_eq!(rbac.outcome(), Outcome::InsufficientEvidence);
    assert_unique_observation_keys(rbac);

    // 2. Group read fails with 403 PermissionDenied -> InsufficientEvidence + MissingPermission naming GroupMember.ReadBasic.All.
    let mut dir = MockGroupDirectory::for_workspace("northwind", TENANT);
    dir.set_group(
        GROUP_1,
        GroupMembers::failed(GroupResolutionError::ReadFailed(
            SourceError::PermissionDenied,
        )),
    );
    let res = evaluate_all_with_groups(
        &mock,
        &params,
        now,
        GroupContext::Connected {
            directory: &dir,
            workspace: "northwind",
        },
    )
    .await;
    let rbac = find_rule(&res, essential_eight::BACKUP_VAULT_RBAC_CONTROLS);
    assert_eq!(rbac.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        rbac.collection().coverage.reasons(),
        [CoverageReason::MissingPermission]
    );
    assert!(
        rbac.observations()
            .iter()
            .any(|obs| obs.detail.contains("GroupMember.ReadBasic.All")
                && obs.detail.contains(GROUP_1)),
        "expected GroupMember.ReadBasic.All on 403; got: {:?}",
        rbac.observations()
    );

    // 3. Group read fails with 404 NotFound, 401 CredentialExpired (NOT MissingPermission), 429 RateLimited.
    for (label, err, expected_reason) in [
        (
            "404 NotFound",
            SourceError::NotFound,
            CoverageReason::SourceUnavailable,
        ),
        (
            "401 CredentialExpired",
            SourceError::CredentialExpired,
            CoverageReason::SourceUnavailable,
        ),
        (
            "429 RateLimited",
            SourceError::RateLimited,
            CoverageReason::RateLimit,
        ),
    ] {
        let mut dir = MockGroupDirectory::for_workspace("northwind", TENANT);
        dir.set_group(
            GROUP_1,
            GroupMembers::failed(GroupResolutionError::ReadFailed(err)),
        );
        let res = evaluate_all_with_groups(
            &mock,
            &params,
            now,
            GroupContext::Connected {
                directory: &dir,
                workspace: "northwind",
            },
        )
        .await;
        let rbac = find_rule(&res, essential_eight::BACKUP_VAULT_RBAC_CONTROLS);
        assert_eq!(rbac.outcome(), Outcome::InsufficientEvidence, "{label}");
        assert_eq!(
            rbac.collection().coverage.reasons(),
            [expected_reason],
            "{label}"
        );
        assert!(
            !rbac
                .collection()
                .coverage
                .reasons()
                .contains(&CoverageReason::MissingPermission),
            "{label} must never report MissingPermission"
        );
    }

    // 4. GroupContext::NotConfigured -> InsufficientEvidence naming Entra ID not connected.
    let res = evaluate_all_with_groups(&mock, &params, now, GroupContext::NotConfigured).await;
    let rbac = find_rule(&res, essential_eight::BACKUP_VAULT_RBAC_CONTROLS);
    assert_eq!(rbac.outcome(), Outcome::InsufficientEvidence);
    assert!(
        rbac.observations().iter().any(|obs| {
            obs.detail.contains("Entra ID")
                && obs.detail.to_ascii_lowercase().contains("not connected")
                && obs.detail.contains(GROUP_1)
        }),
        "expected Entra ID not connected detail; got: {:?}",
        rbac.observations()
    );

    // 5. GroupContext::Disconnected -> InsufficientEvidence naming Entra ID disconnected.
    let res = evaluate_all_with_groups(&mock, &params, now, GroupContext::Disconnected).await;
    let rbac = find_rule(&res, essential_eight::BACKUP_VAULT_RBAC_CONTROLS);
    assert_eq!(rbac.outcome(), Outcome::InsufficientEvidence);
    assert!(
        rbac.observations().iter().any(|obs| {
            obs.detail.contains("Entra ID")
                && obs.detail.to_ascii_lowercase().contains("disconnected")
                && obs.detail.contains(GROUP_1)
        }),
        "expected Entra ID disconnected detail; got: {:?}",
        rbac.observations()
    );

    // 6. Entra configured for a different tenant -> InsufficientEvidence naming different tenant
    //    and resolve_groups is NEVER called.
    let other_tenant_dir = MockGroupDirectory::for_workspace("northwind", OTHER_TENANT);
    let res = evaluate_all_with_groups(
        &mock,
        &params,
        now,
        GroupContext::Connected {
            directory: &other_tenant_dir,
            workspace: "northwind",
        },
    )
    .await;
    let rbac = find_rule(&res, essential_eight::BACKUP_VAULT_RBAC_CONTROLS);
    assert_eq!(rbac.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(other_tenant_dir.calls(), 0);
    assert!(
        rbac.observations().iter().any(|obs| {
            obs.detail.to_ascii_lowercase().contains("different tenant")
                && obs.detail.contains(GROUP_1)
        }),
        "expected different tenant detail; got: {:?}",
        rbac.observations()
    );

    // 7. Entra configured for a different workspace (tenant_for returns None) -> InsufficientEvidence
    //    and resolve_groups is NEVER called.
    let other_workspace_dir = MockGroupDirectory::for_workspace("other-workspace", TENANT);
    let res = evaluate_all_with_groups(
        &mock,
        &params,
        now,
        GroupContext::Connected {
            directory: &other_workspace_dir,
            workspace: "northwind",
        },
    )
    .await;
    let rbac = find_rule(&res, essential_eight::BACKUP_VAULT_RBAC_CONTROLS);
    assert_eq!(rbac.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(other_workspace_dir.calls(), 0);

    // 8. ForeignGroup even when Entra IS connected with matching tenant -> stays InsufficientEvidence
    //    naming ForeignGroup, and resolve_groups is NEVER called.
    let foreign_mock = vault_group_mock(now, RSV_ID, "ForeignGroup", BACKUP_OPERATOR_ROLE_GUID);
    let mut connected_dir = MockGroupDirectory::for_workspace("northwind", TENANT);
    connected_dir.set_group(
        GROUP_1,
        GroupMembers::resolved(vec![GroupMember {
            id: ADMIN_PRINCIPAL.to_owned(),
            kind: GroupMemberKind::User,
            display_name: None,
        }]),
    );
    let res = evaluate_all_with_groups(
        &foreign_mock,
        &params,
        now,
        GroupContext::Connected {
            directory: &connected_dir,
            workspace: "northwind",
        },
    )
    .await;
    let rbac = find_rule(&res, essential_eight::BACKUP_VAULT_RBAC_CONTROLS);
    assert_eq!(rbac.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(connected_dir.calls(), 0);
    assert!(
        rbac.observations()
            .iter()
            .any(|obs| obs.detail.contains("ForeignGroup") && obs.detail.contains(GROUP_1)),
        "expected ForeignGroup observation; got: {:?}",
        rbac.observations()
    );

    // 9. approved_backup_admin_principals unset (None) even when Entra IS connected -> skips
    //    Entra resolution and stays InsufficientEvidence with Complete coverage.
    let unset_params = Parameters::default();
    let res = evaluate_all_with_groups(
        &mock,
        &unset_params,
        now,
        GroupContext::Connected {
            directory: &connected_dir,
            workspace: "northwind",
        },
    )
    .await;
    let rbac = find_rule(&res, essential_eight::BACKUP_VAULT_RBAC_CONTROLS);
    assert_eq!(connected_dir.calls(), 0);
    assert_eq!(rbac.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(rbac.collection().coverage.state(), CoverageState::Partial);
    assert_eq!(
        rbac.collection().coverage.reasons(),
        &[CoverageReason::SettingNotSet]
    );
    assert!(
        rbac.observations().iter().any(|obs| obs
            .detail
            .contains("approved_backup_admin_principals")
            && obs.detail.contains("Settings page")),
        "expected approved_backup_admin_principals missing setting observation; got: {:?}",
        rbac.observations()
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

#[tokio::test]
async fn b219c_312_2_unset_approved_backup_admins_skips_entra_and_keeps_complete_coverage() {
    let now = fixed_now();
    let mock = vault_group_mock(now, RSV_ID, "Group", BACKUP_OPERATOR_ROLE_GUID);
    let mut failing_dir = MockGroupDirectory::for_workspace("northwind", TENANT);
    failing_dir.set_group(
        GROUP_1,
        GroupMembers::failed(GroupResolutionError::ReadFailed(
            SourceError::PermissionDenied,
        )),
    );

    let unset_params = Parameters::default();
    let res = evaluate_all_with_groups(
        &mock,
        &unset_params,
        now,
        GroupContext::Connected {
            directory: &failing_dir,
            workspace: "northwind",
        },
    )
    .await;
    assert_eq!(
        failing_dir.calls(),
        0,
        "Entra group directory must never be invoked when approved_backup_admin_principals is unset"
    );
    let rbac = find_rule(&res, essential_eight::BACKUP_VAULT_RBAC_CONTROLS);
    assert_eq!(rbac.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(rbac.collection().coverage.state(), CoverageState::Partial);
    assert_eq!(
        rbac.collection().coverage.reasons(),
        &[CoverageReason::SettingNotSet]
    );
    assert_eq!(rules::first_gap(&res), None);

    // Even if a Snapshot already carries an Entra read failure, the rule omits Entra gaps while
    // approved_backup_admin_principals is unset.
    let snap = collect::snapshot_with_groups(
        &mock,
        SUBSCRIPTION,
        TENANT,
        &configured_params(),
        now,
        GroupContext::Connected {
            directory: &failing_dir,
            workspace: "northwind",
        },
    )
    .await;
    assert!(
        snap.entra_group_members
            .get(GROUP_1)
            .and_then(|g| g.error)
            .is_some()
    );
    let direct_res = rules::results(
        "northwind",
        &snap,
        &unset_params,
        &EssentialEightSettings::defaults(),
        now,
        now,
    );
    let direct_rbac = find_rule(&direct_res, essential_eight::BACKUP_VAULT_RBAC_CONTROLS);
    assert_eq!(direct_rbac.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        direct_rbac.collection().coverage.state(),
        CoverageState::Partial
    );
    assert_eq!(
        direct_rbac.collection().coverage.reasons(),
        &[CoverageReason::SettingNotSet]
    );
}

#[tokio::test]
async fn b219c_312_3_backup_vault_rbac_portable_fits_for_every_row_kind() {
    let now = fixed_now();
    const COUNT: usize = 300;
    let guid = |i: usize| format!("{i:08x}-1111-4111-8111-111111111111");

    let single_rsv_mock = |assignments: Value| {
        let mut mock = compliant_mock(now);
        mock.list(
            "Microsoft.DataProtection/backupVaults",
            collect::DATA_PROTECTION_API,
            json!([]),
        );
        mock.set(
            collect::vault_role_assignments_url(RSV_ID),
            Ok(json!({ "value": assignments })),
        );
        mock
    };

    // (a) 300 passing approved group members -> summarized in one row, fits portable::MAX_BYTES.
    let all_approved_ids: Vec<String> = (0..COUNT).map(guid).collect();
    let approved_members: Vec<GroupMember> = all_approved_ids
        .iter()
        .enumerate()
        .map(|(i, id)| GroupMember {
            id: id.clone(),
            kind: GroupMemberKind::User,
            display_name: Some(format!("Approved Backup Admin User {i:03}")),
        })
        .collect();
    let mock = single_rsv_mock(json!([{
        "name": "vault-group-role",
        "properties": {
            "principalId": GROUP_1,
            "principalType": "Group",
            "roleDefinitionId": role_def_id(BACKUP_OPERATOR_ROLE_GUID),
            "scope": RSV_ID
        }
    }]));
    let mut dir = MockGroupDirectory::for_workspace("northwind", TENANT);
    dir.set_group(GROUP_1, GroupMembers::resolved(approved_members));
    let all_approved_refs: Vec<&str> = all_approved_ids.iter().map(String::as_str).collect();
    let approved_params = configured_params().with_approved_backup_admins(&all_approved_refs);
    let res = evaluate_all_with_groups(
        &mock,
        &approved_params,
        now,
        GroupContext::Connected {
            directory: &dir,
            workspace: "northwind",
        },
    )
    .await;
    let rbac = find_rule(&res, essential_eight::BACKUP_VAULT_RBAC_CONTROLS);
    assert_eq!(rbac.outcome(), Outcome::Passed);
    assert_eq!(rbac.collection().coverage.state(), CoverageState::Complete);
    assert!(portable::fits("northwind", rbac));
    let non_setting_obs: Vec<_> = rbac
        .observations()
        .iter()
        .filter(|obs| !obs.key.starts_with("setting-"))
        .collect();
    assert_eq!(non_setting_obs.len(), 1);
    assert_eq!(non_setting_obs[0].key, "approved-backup-admins-summary");
    assert!(non_setting_obs[0].detail.contains(&COUNT.to_string()));

    // (b) 300 privileged groups failing with tenant/token-wide 403 / 401 / 429 -> recorded ONCE.
    let many_group_assignments: Value = (0..COUNT)
        .map(|i| {
            json!({
                "name": format!("group-assign-{i:03}"),
                "properties": {
                    "principalId": guid(i),
                    "principalType": "Group",
                    "roleDefinitionId": role_def_id(BACKUP_OPERATOR_ROLE_GUID),
                    "scope": RSV_ID
                }
            })
        })
        .collect();
    for (err, expected_reason) in [
        (
            SourceError::PermissionDenied,
            CoverageReason::MissingPermission,
        ),
        (
            SourceError::CredentialExpired,
            CoverageReason::SourceUnavailable,
        ),
        (SourceError::RateLimited, CoverageReason::RateLimit),
    ] {
        let mock = single_rsv_mock(many_group_assignments.clone());
        let mut dir = MockGroupDirectory::for_workspace("northwind", TENANT);
        for i in 0..COUNT {
            dir.set_group(
                &guid(i),
                GroupMembers::failed(GroupResolutionError::ReadFailed(err)),
            );
        }
        let res = evaluate_all_with_groups(
            &mock,
            &configured_params(),
            now,
            GroupContext::Connected {
                directory: &dir,
                workspace: "northwind",
            },
        )
        .await;
        let rbac = find_rule(&res, essential_eight::BACKUP_VAULT_RBAC_CONTROLS);
        assert_eq!(rbac.outcome(), Outcome::InsufficientEvidence);
        assert_eq!(rbac.collection().coverage.reasons(), [expected_reason]);
        assert!(portable::fits("northwind", rbac));
        let non_setting_obs: Vec<_> = rbac
            .observations()
            .iter()
            .filter(|obs| !obs.key.starts_with("setting-"))
            .collect();
        assert_eq!(
            non_setting_obs.len(),
            1,
            "tenant/token-wide Entra failure {err:?} must be recorded once, not per group"
        );
        assert!(non_setting_obs[0].detail.contains(&(COUNT - 1).to_string()));
    }

    // (c) 300 unapproved failing group members -> trimmed to largest fitting prefix + omitted count.
    let unapproved_members: Vec<GroupMember> = (0..COUNT)
        .map(|i| GroupMember {
            id: guid(i),
            kind: GroupMemberKind::User,
            display_name: Some(format!("Unapproved Backup Principal {i:03}")),
        })
        .collect();
    let mock = single_rsv_mock(json!([{
        "name": "vault-group-role",
        "properties": {
            "principalId": GROUP_1,
            "principalType": "Group",
            "roleDefinitionId": role_def_id(BACKUP_OPERATOR_ROLE_GUID),
            "scope": RSV_ID
        }
    }]));
    let mut dir = MockGroupDirectory::for_workspace("northwind", TENANT);
    dir.set_group(GROUP_1, GroupMembers::resolved(unapproved_members));
    let res = evaluate_all_with_groups(
        &mock,
        &configured_params(),
        now,
        GroupContext::Connected {
            directory: &dir,
            workspace: "northwind",
        },
    )
    .await;
    let rbac = find_rule(&res, essential_eight::BACKUP_VAULT_RBAC_CONTROLS);
    assert_eq!(rbac.outcome(), Outcome::Failed);
    assert_eq!(rbac.collection().coverage.state(), CoverageState::Complete);
    assert!(portable::fits("northwind", rbac));
    assert_unique_observation_keys(rbac);
    assert_eq!(
        portable::export("northwind", rbac)
            .unwrap()
            .replay_judged(rules::RULES, &rules::JUDGES)
            .unwrap()
            .outcome,
        Outcome::Failed
    );
    let kept_failing = rbac
        .observations()
        .iter()
        .filter(|obs| obs.label == "Unapproved backup access")
        .count();
    assert!(
        kept_failing > 0 && kept_failing < COUNT,
        "expected trimmed failing prefix, got {kept_failing} of {COUNT}"
    );
    let notice = rbac
        .observations()
        .iter()
        .find(|obs| obs.key == "observations-not-listed")
        .expect("expected omitted-rows notice");
    assert!(
        notice.detail.contains(&(COUNT - kept_failing).to_string()),
        "omitted notice should report {} left out; got: {}",
        COUNT - kept_failing,
        notice.detail
    );

    // (d1) 300 undecided Other members -> trimmed to largest fitting prefix + omitted count.
    let other_members: Vec<GroupMember> = (0..COUNT)
        .map(|i| GroupMember {
            id: guid(i),
            kind: GroupMemberKind::Other,
            display_name: Some(format!("Unknown Directory Object {i:03}")),
        })
        .collect();
    let mut dir = MockGroupDirectory::for_workspace("northwind", TENANT);
    dir.set_group(GROUP_1, GroupMembers::resolved(other_members));
    let res = evaluate_all_with_groups(
        &mock,
        &configured_params(),
        now,
        GroupContext::Connected {
            directory: &dir,
            workspace: "northwind",
        },
    )
    .await;
    let rbac = find_rule(&res, essential_eight::BACKUP_VAULT_RBAC_CONTROLS);
    assert_eq!(rbac.outcome(), Outcome::InsufficientEvidence);
    assert!(portable::fits("northwind", rbac));
    assert_unique_observation_keys(rbac);
    let kept_other = rbac
        .observations()
        .iter()
        .filter(|obs| obs.key != "observations-not-listed" && !obs.key.starts_with("setting-"))
        .count();
    assert!(kept_other > 0 && kept_other < COUNT);
    let notice = rbac
        .observations()
        .iter()
        .find(|obs| obs.key == "observations-not-listed")
        .expect("expected omitted-rows notice for Other members");
    assert!(notice.detail.contains(&(COUNT - kept_other).to_string()));

    // (d2) 300 per-object 404 NotFound groups -> trimmed to largest fitting prefix + omitted count.
    let mock = single_rsv_mock(many_group_assignments.clone());
    let mut dir = MockGroupDirectory::for_workspace("northwind", TENANT);
    for i in 0..COUNT {
        dir.set_group(
            &guid(i),
            GroupMembers::failed(GroupResolutionError::ReadFailed(SourceError::NotFound)),
        );
    }
    let res = evaluate_all_with_groups(
        &mock,
        &configured_params(),
        now,
        GroupContext::Connected {
            directory: &dir,
            workspace: "northwind",
        },
    )
    .await;
    let rbac = find_rule(&res, essential_eight::BACKUP_VAULT_RBAC_CONTROLS);
    assert_eq!(rbac.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        rbac.collection().coverage.reasons(),
        [CoverageReason::SourceUnavailable]
    );
    assert!(portable::fits("northwind", rbac));
    assert_unique_observation_keys(rbac);
    let kept_404 = rbac
        .observations()
        .iter()
        .filter(|obs| obs.key != "observations-not-listed" && !obs.key.starts_with("setting-"))
        .count();
    assert!(kept_404 > 0 && kept_404 < COUNT);
    let notice = rbac
        .observations()
        .iter()
        .find(|obs| obs.key == "observations-not-listed")
        .expect("expected omitted-rows notice for 404 groups");
    assert!(notice.detail.contains(&(COUNT - kept_404).to_string()));

    // (e) 300 empty resolved groups -> trimmed to largest fitting prefix + omitted count.
    let mock = single_rsv_mock(many_group_assignments);
    let mut dir = MockGroupDirectory::for_workspace("northwind", TENANT);
    for i in 0..COUNT {
        dir.set_group(&guid(i), GroupMembers::resolved(Vec::new()));
    }
    let res = evaluate_all_with_groups(
        &mock,
        &configured_params(),
        now,
        GroupContext::Connected {
            directory: &dir,
            workspace: "northwind",
        },
    )
    .await;
    let rbac = find_rule(&res, essential_eight::BACKUP_VAULT_RBAC_CONTROLS);
    assert_eq!(rbac.outcome(), Outcome::Passed);
    assert_eq!(rbac.collection().coverage.state(), CoverageState::Complete);
    assert!(portable::fits("northwind", rbac));
    assert_unique_observation_keys(rbac);
    let kept_empty = rbac
        .observations()
        .iter()
        .filter(|obs| obs.label.to_ascii_lowercase().contains("empty"))
        .count();
    assert!(kept_empty > 0 && kept_empty < COUNT);
    let notice = rbac
        .observations()
        .iter()
        .find(|obs| obs.key == "observations-not-listed")
        .expect("expected omitted-rows notice for empty groups");
    assert!(notice.detail.contains(&(COUNT - kept_empty).to_string()));
}

#[tokio::test]
async fn b219c_312_6_backup_vault_rbac_mixed_direct_and_group_coverage_partial_vs_unknown() {
    let now = fixed_now();
    let params = configured_params();

    let single_rsv_mock = |assignments: Value| {
        let mut mock = compliant_mock(now);
        mock.list(
            "Microsoft.DataProtection/backupVaults",
            collect::DATA_PROTECTION_API,
            json!([]),
        );
        mock.set(
            collect::vault_role_assignments_url(RSV_ID),
            Ok(json!({ "value": assignments })),
        );
        mock
    };

    for (err, expected_reason) in [
        (
            SourceError::PermissionDenied,
            CoverageReason::MissingPermission,
        ),
        (SourceError::NotFound, CoverageReason::SourceUnavailable),
    ] {
        // (a) Direct unapproved User + failing Group (0 members) -> Failed + Partial.
        let mock = single_rsv_mock(json!([
            {
                "name": "direct-unapproved",
                "properties": {
                    "principalId": UNAPPROVED_PRINCIPAL,
                    "principalType": "User",
                    "roleDefinitionId": role_def_id(OWNER_ROLE_GUID),
                    "scope": RSV_ID
                }
            },
            {
                "name": "group-failing",
                "properties": {
                    "principalId": GROUP_1,
                    "principalType": "Group",
                    "roleDefinitionId": role_def_id(BACKUP_OPERATOR_ROLE_GUID),
                    "scope": RSV_ID
                }
            }
        ]));
        let mut dir = MockGroupDirectory::for_workspace("northwind", TENANT);
        dir.set_group(
            GROUP_1,
            GroupMembers::failed(GroupResolutionError::ReadFailed(err)),
        );
        let res = evaluate_all_with_groups(
            &mock,
            &params,
            now,
            GroupContext::Connected {
                directory: &dir,
                workspace: "northwind",
            },
        )
        .await;
        let rbac = find_rule(&res, essential_eight::BACKUP_VAULT_RBAC_CONTROLS);
        assert_eq!(rbac.outcome(), Outcome::Failed, "{err:?}");
        assert_eq!(
            rbac.collection().coverage.state(),
            CoverageState::Partial,
            "{err:?} with direct unapproved assignment must be Partial, not Unknown"
        );
        assert_eq!(rbac.collection().coverage.reasons(), [expected_reason]);

        // (b) Direct approved User + failing Group (0 members) -> InsufficientEvidence + Partial.
        let mock = single_rsv_mock(json!([
            {
                "name": "direct-approved",
                "properties": {
                    "principalId": ADMIN_PRINCIPAL,
                    "principalType": "User",
                    "roleDefinitionId": role_def_id(BACKUP_OPERATOR_ROLE_GUID),
                    "scope": RSV_ID
                }
            },
            {
                "name": "group-failing",
                "properties": {
                    "principalId": GROUP_1,
                    "principalType": "Group",
                    "roleDefinitionId": role_def_id(BACKUP_OPERATOR_ROLE_GUID),
                    "scope": RSV_ID
                }
            }
        ]));
        let res = evaluate_all_with_groups(
            &mock,
            &params,
            now,
            GroupContext::Connected {
                directory: &dir,
                workspace: "northwind",
            },
        )
        .await;
        let rbac = find_rule(&res, essential_eight::BACKUP_VAULT_RBAC_CONTROLS);
        assert_eq!(rbac.outcome(), Outcome::InsufficientEvidence, "{err:?}");
        assert_eq!(
            rbac.collection().coverage.state(),
            CoverageState::Partial,
            "{err:?} with direct approved assignment must be Partial, not Unknown"
        );
        assert_eq!(rbac.collection().coverage.reasons(), [expected_reason]);
    }

    // (c) Only a failing Group (nothing observed anywhere in the subscription) -> Unknown.
    let mock = single_rsv_mock(json!([{
        "name": "group-only-failing",
        "properties": {
            "principalId": GROUP_1,
            "principalType": "Group",
            "roleDefinitionId": role_def_id(BACKUP_OPERATOR_ROLE_GUID),
            "scope": RSV_ID
        }
    }]));
    let mut dir = MockGroupDirectory::for_workspace("northwind", TENANT);
    dir.set_group(
        GROUP_1,
        GroupMembers::failed(GroupResolutionError::ReadFailed(
            SourceError::PermissionDenied,
        )),
    );
    let res = evaluate_all_with_groups(
        &mock,
        &params,
        now,
        GroupContext::Connected {
            directory: &dir,
            workspace: "northwind",
        },
    )
    .await;
    let rbac = find_rule(&res, essential_eight::BACKUP_VAULT_RBAC_CONTROLS);
    assert_eq!(rbac.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(rbac.collection().coverage.state(), CoverageState::Unknown);
}

#[tokio::test]
async fn backup_vault_rbac_coverage_stays_unknown_when_only_log_immutability_group_resolves() {
    const GROUP_2: &str = "77777777-7777-4777-8777-777777777777";
    const DATA_PURGER_GUID: &str = "150f5e0c-0603-4f03-8c7f-cf70034c4e90";

    let now = fixed_now();
    let recent = (now - Duration::hours(2)).to_rfc3339();
    let params = configured_params()
        .with_event_log_min_retention_days(90)
        .with_approved_log_admins(&[ADMIN_PRINCIPAL]);

    let mut mock = compliant_mock(now);
    // Single RSV with only a failing Group assignment (0 direct vault assignments).
    mock.list(
        "Microsoft.DataProtection/backupVaults",
        collect::DATA_PROTECTION_API,
        json!([]),
    );
    mock.set(
        collect::vault_role_assignments_url(RSV_ID),
        Ok(json!({
            "value": [{
                "name": "vault-group-only",
                "properties": {
                    "principalId": GROUP_1,
                    "principalType": "Group",
                    "roleDefinitionId": role_def_id(BACKUP_OPERATOR_ROLE_GUID),
                    "scope": RSV_ID
                }
            }]
        })),
    );
    // Compliant Log Analytics workspace via active diagnostic setting + subscription lock, with
    // a separate privileged log-admin Group whose Entra read succeeds.
    mock.list(
        "Microsoft.Insights/diagnosticSettings",
        collect::DIAGNOSTIC_SETTINGS_API,
        json!([{
            "name": "logs-to-law",
            "properties": {
                "workspaceId": LAW_ID,
                "logs": [{ "categoryGroup": "allLogs", "enabled": true }]
            }
        }]),
    );
    mock.set(
        collect::subscription_all_role_assignments_url(SUBSCRIPTION),
        Ok(json!({
            "value": [role_assignment(
                "law-purger-group",
                GROUP_2,
                "Group",
                DATA_PURGER_GUID,
                LAW_ID,
                &recent,
            )]
        })),
    );

    let mut dir = MockGroupDirectory::for_workspace("northwind", TENANT);
    dir.set_group(
        GROUP_1,
        GroupMembers::failed(GroupResolutionError::ReadFailed(
            SourceError::PermissionDenied,
        )),
    );
    dir.set_group(
        GROUP_2,
        GroupMembers::resolved(vec![GroupMember {
            id: ADMIN_PRINCIPAL.to_owned(),
            kind: GroupMemberKind::User,
            display_name: Some("Approved Log Admin".to_owned()),
        }]),
    );

    let res = evaluate_all_with_groups(
        &mock,
        &params,
        now,
        GroupContext::Connected {
            directory: &dir,
            workspace: "northwind",
        },
    )
    .await;
    assert_eq!(dir.calls(), 1);

    let rbac = find_rule(&res, essential_eight::BACKUP_VAULT_RBAC_CONTROLS);
    assert_eq!(rbac.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(rbac.collection().coverage.state(), CoverageState::Unknown);
    assert_eq!(
        rbac.collection().coverage.reasons(),
        [CoverageReason::MissingPermission]
    );

    let logs = find_rule(&res, rules::EVENT_LOG_IMMUTABILITY_AND_ACCESS_PROTECTION);
    assert_eq!(logs.outcome(), Outcome::Passed);
    assert_eq!(logs.collection().coverage.state(), CoverageState::Complete);
}

#[tokio::test]
async fn b219c_312_10_vault_rbac_trims_principal_type_and_handles_empty_group_id() {
    let now = fixed_now();
    let params = configured_params();

    // (a) Whitespace-padded principalType " Group " is trimmed and resolved via Entra ID.
    let mock = vault_group_mock(now, RSV_ID, " Group ", BACKUP_OPERATOR_ROLE_GUID);
    let mut dir = MockGroupDirectory::for_workspace("northwind", TENANT);
    dir.set_group(
        GROUP_1,
        GroupMembers::resolved(vec![GroupMember {
            id: UNAPPROVED_PRINCIPAL.to_owned(),
            kind: GroupMemberKind::User,
            display_name: Some("Padded Group Member".to_owned()),
        }]),
    );
    let res = evaluate_all_with_groups(
        &mock,
        &params,
        now,
        GroupContext::Connected {
            directory: &dir,
            workspace: "northwind",
        },
    )
    .await;
    assert_eq!(dir.calls(), 1);
    let rbac = find_rule(&res, essential_eight::BACKUP_VAULT_RBAC_CONTROLS);
    assert_eq!(rbac.outcome(), Outcome::Failed);
    assert!(
        rbac.observations()
            .iter()
            .any(|obs| obs.detail.contains(UNAPPROVED_PRINCIPAL) && obs.detail.contains(GROUP_1)),
        "trimmed ' Group ' assignment must evaluate group members; got: {:?}",
        rbac.observations()
    );

    // Approved member in " Group " passes (instead of failing by comparing GROUP_1 as a direct ID).
    let mut dir = MockGroupDirectory::for_workspace("northwind", TENANT);
    dir.set_group(
        GROUP_1,
        GroupMembers::resolved(vec![GroupMember {
            id: ADMIN_PRINCIPAL.to_owned(),
            kind: GroupMemberKind::User,
            display_name: Some("Approved Member".to_owned()),
        }]),
    );
    let res = evaluate_all_with_groups(
        &mock,
        &params,
        now,
        GroupContext::Connected {
            directory: &dir,
            workspace: "northwind",
        },
    )
    .await;
    assert_eq!(
        find_rule(&res, essential_eight::BACKUP_VAULT_RBAC_CONTROLS).outcome(),
        Outcome::Passed
    );

    // (b) Group assignment with empty principalId reports missing principalId, never Entra missing.
    let mut mock = compliant_mock(now);
    mock.set(
        collect::vault_role_assignments_url(RSV_ID),
        Ok(json!({
            "value": [{
                "name": "group-missing-id",
                "properties": {
                    "principalId": "   ",
                    "principalType": " Group ",
                    "roleDefinitionId": role_def_id(BACKUP_OPERATOR_ROLE_GUID),
                    "scope": RSV_ID
                }
            }]
        })),
    );
    let connected_dir = MockGroupDirectory::for_workspace("northwind", TENANT);
    let res = evaluate_all_with_groups(
        &mock,
        &params,
        now,
        GroupContext::Connected {
            directory: &connected_dir,
            workspace: "northwind",
        },
    )
    .await;
    assert_eq!(connected_dir.calls(), 0);
    let rbac = find_rule(&res, essential_eight::BACKUP_VAULT_RBAC_CONTROLS);
    assert_eq!(rbac.outcome(), Outcome::InsufficientEvidence);
    assert_unique_observation_keys(rbac);
    assert!(
        rbac.observations().iter().any(|obs| {
            obs.detail.contains("principalId")
                && !obs.detail.to_ascii_lowercase().contains("not connected")
        }),
        "empty Group principalId must report missing principalId without blaming Entra connection; got: {:?}",
        rbac.observations()
    );
}

#[tokio::test]
async fn b219c_312_13_entra_unavailable_error_uses_entra_specific_wording() {
    let now = fixed_now();
    let mock = vault_group_mock(now, RSV_ID, "Group", BACKUP_OPERATOR_ROLE_GUID);
    let mut dir = MockGroupDirectory::for_workspace("northwind", TENANT);
    dir.set_group(
        GROUP_1,
        GroupMembers::failed(GroupResolutionError::ReadFailed(SourceError::Unavailable)),
    );
    let res = evaluate_all_with_groups(
        &mock,
        &configured_params(),
        now,
        GroupContext::Connected {
            directory: &dir,
            workspace: "northwind",
        },
    )
    .await;
    let rbac = find_rule(&res, essential_eight::BACKUP_VAULT_RBAC_CONTROLS);
    assert_eq!(rbac.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        rbac.collection().coverage.reasons(),
        [CoverageReason::SourceUnavailable]
    );
    assert!(
        rbac.observations()
            .iter()
            .any(|obs| obs.detail.contains("Microsoft Entra ID") && obs.detail.contains(GROUP_1)),
        "expected Microsoft Entra ID-specific error detail; got: {:?}",
        rbac.observations()
    );
    for obs in rbac.observations() {
        assert!(
            !obs.detail.contains("Azure could not be reached"),
            "Entra group error must not say 'Azure could not be reached'; got: {}",
            obs.detail
        );
    }
}

#[tokio::test]
async fn ian_441_all_8_parameterized_e8_rules_version_catalog_and_unset_semantics() {
    let now = fixed_now();
    let parameterized_rules: [RuleIdentity; 9] = [
        essential_eight::BACKUP_VAULT_RBAC_CONTROLS,
        essential_eight::MACHINE_CONFIG_WINDOWS_HARDENING,
        essential_eight::VM_OS_VERSION_AND_EOL,
        essential_eight::BACKUP_COVERAGE_AND_JOBS,
        essential_eight::BACKUP_RESTORE_JOBS,
        essential_eight::BACKUP_VAULT_IMMUTABILITY_LOCK,
        essential_eight::BACKUP_VAULT_SECURITY_AND_RESILIENCE,
        essential_eight::UNSUPPORTED_ONLINE_SERVICE_RUNTIMES,
        essential_eight::VM_OS_RELEASE_CURRENCY,
    ];

    assert_eq!(essential_eight::V1_RULES.len(), 8);
    assert_eq!(essential_eight::V2_RULES.len(), 2);
    assert_eq!(essential_eight::PARAMETERS.len(), 9);
    assert_eq!(essential_eight::JUDGES.len(), 9);
    assert_eq!(essential_eight::HISTORICAL_JUDGES.len(), 2);

    for (idx, rule) in parameterized_rules.iter().enumerate() {
        assert_eq!(essential_eight::PARAMETERS[idx].rule_id, rule.id);
        assert_eq!(essential_eight::JUDGES[idx].rule_id, rule.id);
        assert_eq!(essential_eight::JUDGES[idx].rule_version, rule.version);

        let catalog = essential_eight::CATALOG
            .iter()
            .find(|entry| entry.rule.id == rule.id)
            .expect("missing catalog entry");
        assert_eq!(catalog.versions[0].version, rule.version);
        if rule.id == essential_eight::VM_OS_VERSION_AND_EOL.id
            || rule.id == essential_eight::UNSUPPORTED_ONLINE_SERVICE_RUNTIMES.id
        {
            assert!(rule.version.ends_with("@3"));
            assert_eq!(
                catalog.versions.len(),
                3,
                "{} must keep @3, @2 and @1",
                rule.id
            );
            assert!(catalog.versions[1].version.ends_with("@2"));
            assert!(catalog.versions[2].version.ends_with("@1"));
        } else if rule.id == essential_eight::VM_OS_RELEASE_CURRENCY.id {
            assert!(rule.version.ends_with("@1"));
            assert_eq!(catalog.versions.len(), 1);
        } else {
            let v1 = essential_eight::V1_RULES[idx];
            assert!(rule.version.ends_with("@2"));
            assert_eq!(v1.id, rule.id);
            assert_eq!(catalog.versions.len(), 2, "{} must keep @2 and @1", rule.id);
            assert_eq!(catalog.versions[1].version, v1.version);
        }
        for text in [
            catalog.how_to_fix,
            catalog.versions[0].checks,
            catalog.versions[0].passes_when,
            catalog.versions[0].fails_when,
            catalog.versions[0].insufficient_when,
        ] {
            assert!(
                !text.contains("OPEN_COMPLIANCE_AZURE_"),
                "{} catalog text must not reference removed env vars: {text}",
                rule.id
            );
        }
    }

    let all_parameterized_rules: [RuleIdentity; 12] = [
        essential_eight::BACKUP_VAULT_RBAC_CONTROLS,
        essential_eight::MACHINE_CONFIG_WINDOWS_HARDENING,
        essential_eight::VM_OS_VERSION_AND_EOL,
        essential_eight::BACKUP_COVERAGE_AND_JOBS,
        essential_eight::BACKUP_RESTORE_JOBS,
        essential_eight::BACKUP_VAULT_IMMUTABILITY_LOCK,
        essential_eight::BACKUP_VAULT_SECURITY_AND_RESILIENCE,
        essential_eight::UNSUPPORTED_ONLINE_SERVICE_RUNTIMES,
        essential_eight::VM_OS_RELEASE_CURRENCY,
        rules::DEFENDER_ALERTS_TIMELY_TRIAGE,
        rules::EVENT_LOG_IMMUTABILITY_AND_ACCESS_PROTECTION,
        rules::MONITOR_SERVER_LOG_COLLECTION_AND_ALERTS,
    ];
    assert_eq!(rules::PARAMETERS.len(), 12);
    assert_eq!(rules::JUDGES.len(), 12);
    assert_eq!(rules::PARAMETER_INPUTS.len(), 16);
    for (idx, rule) in all_parameterized_rules.iter().enumerate() {
        assert_eq!(rules::PARAMETERS[idx].rule_id, rule.id);
        assert_eq!(rules::JUDGES[idx].rule_id, rule.id);
        assert_eq!(rules::JUDGES[idx].rule_version, rule.version);

        let catalog = rules::CATALOG
            .iter()
            .find(|entry| entry.rule.id == rule.id)
            .expect("missing catalog entry in rules::CATALOG");
        assert_eq!(catalog.versions[0].version, rule.version);
        for text in [
            catalog.how_to_fix,
            catalog.versions[0].checks,
            catalog.versions[0].passes_when,
            catalog.versions[0].fails_when,
            catalog.versions[0].insufficient_when,
        ] {
            assert!(
                !text.contains("OPEN_COMPLIANCE_AZURE_"),
                "{} catalog text must not reference removed env vars: {text}",
                rule.id
            );
        }
    }

    // Lifecycle-catalog rules (VM OS EOL, VM OS currency, online runtimes) pass out of the box
    // when overrides are unset; the 6 org-specific rules remain InsufficientEvidence when unset.
    let mock = compliant_mock(now);
    let unset_res = evaluate_all(&mock, &EssentialEightSettings::defaults(), now).await;
    for rule in [
        essential_eight::VM_OS_VERSION_AND_EOL,
        essential_eight::VM_OS_RELEASE_CURRENCY,
        essential_eight::UNSUPPORTED_ONLINE_SERVICE_RUNTIMES,
    ] {
        let check = find_rule(&unset_res, rule);
        assert_eq!(
            check.outcome(),
            Outcome::Passed,
            "{} should evaluate shipped catalog and pass when overrides are unset",
            rule.id
        );
    }

    let expected_keys: [(RuleIdentity, &[&str]); 6] = [
        (
            essential_eight::BACKUP_VAULT_RBAC_CONTROLS,
            &["approved_backup_admin_principals"],
        ),
        (
            essential_eight::MACHINE_CONFIG_WINDOWS_HARDENING,
            &["required_machine_config_packages"],
        ),
        (
            essential_eight::BACKUP_COVERAGE_AND_JOBS,
            &["backup_min_retention_days", "backup_max_age_hours"],
        ),
        (
            essential_eight::BACKUP_RESTORE_JOBS,
            &["backup_restore_test_interval_days"],
        ),
        (
            essential_eight::BACKUP_VAULT_IMMUTABILITY_LOCK,
            &["require_backup_mua"],
        ),
        (
            essential_eight::BACKUP_VAULT_SECURITY_AND_RESILIENCE,
            &["backup_required_redundancy", "backup_soft_delete_min_days"],
        ),
    ];

    for (rule, param_keys) in expected_keys {
        let check = find_rule(&unset_res, rule);
        assert_eq!(
            check.outcome(),
            Outcome::InsufficientEvidence,
            "{} must be InsufficientEvidence when unset",
            rule.id
        );
        assert_eq!(
            check.collection().coverage.reasons(),
            [CoverageReason::SettingNotSet],
            "{} must record SettingNotSet when unset",
            rule.id
        );
        assert!(
            !check
                .collection()
                .coverage
                .reasons()
                .contains(&CoverageReason::UnconfirmedRoster),
            "{} must not record UnconfirmedRoster when unset",
            rule.id
        );
        assert_eq!(
            check.blocking_settings(),
            param_keys,
            "{} must record exact blocking settings",
            rule.id
        );
        assert_unique_observation_keys(check);
        for obs in check.observations() {
            if let Some(suffix) = obs.key.strip_prefix("setting-") {
                assert!(
                    check.settings().iter().any(|s| s.key == suffix),
                    "{} emitted unexpected setting-prefixed observation key {}",
                    rule.id,
                    obs.key
                );
            }
        }
        for key in param_keys {
            assert!(
                check
                    .observations()
                    .iter()
                    .any(|obs| !obs.key.starts_with("setting-")
                        && obs.detail.contains(key)
                        && obs.detail.contains("Settings page")),
                "{} must explain unset {key} and point to Settings page; got: {:?}",
                rule.id,
                check.observations()
            );
        }
    }

    // backup_job_history_days is required only when zero Restore jobs and no older history return.
    let mut no_restore_mock = compliant_mock(now);
    no_restore_mock.set(
        collect::recovery_restore_jobs_url(RSV_ID, Some((now - Duration::days(30), now))),
        Ok(json!({ "value": [] })),
    );
    let interval_only =
        EssentialEightSettings::defaults().with_backup_restore_test_interval_days(30);
    let res = evaluate_all(&no_restore_mock, &interval_only, now).await;
    let restore = find_rule(&res, essential_eight::BACKUP_RESTORE_JOBS);
    assert_eq!(restore.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        restore.collection().coverage.reasons(),
        [CoverageReason::SettingNotSet]
    );
    assert!(
        !restore
            .collection()
            .coverage
            .reasons()
            .contains(&CoverageReason::UnconfirmedRoster)
    );
    assert_eq!(restore.blocking_settings(), ["backup_job_history_days"]);
    assert!(
        restore
            .observations()
            .iter()
            .any(|obs| !obs.key.starts_with("setting-")
                && obs.detail.contains("backup_job_history_days")
                && obs.detail.contains("Settings page")),
        "expected missing backup_job_history_days detail; got: {:?}",
        restore.observations()
    );
}

#[tokio::test]
async fn ian_441_state_none_semantics_for_all_five_azure_names_parameters() {
    let now = fixed_now();
    const READER_ROLE: &str = "acdd72a7-3385-48ef-bd42-f606fba81ae7";

    // 1a. approved_backup_admin_principals = State::None passes when vaults hold only ReadOnly roles.
    let mut readonly_mock = compliant_mock(now);
    let readonly_assignment = json!([{
        "name": "readonly-1",
        "properties": {
            "principalId": ADMIN_PRINCIPAL,
            "principalType": "User",
            "roleDefinitionId": role_def_id(READER_ROLE),
            "scope": RSV_ID
        }
    }]);
    readonly_mock.set(
        collect::vault_role_assignments_url(RSV_ID),
        Ok(json!({ "value": readonly_assignment })),
    );
    readonly_mock.set(
        collect::vault_role_assignments_url(DPV_ID),
        Ok(json!({ "value": [] })),
    );
    let none_admins = EssentialEightSettings::defaults().with_no_approved_backup_admins();
    let res = evaluate_all(&readonly_mock, &none_admins, now).await;
    let rbac_pass = find_rule(&res, essential_eight::BACKUP_VAULT_RBAC_CONTROLS);
    assert_eq!(rbac_pass.outcome(), Outcome::Passed);
    assert_eq!(
        portable::export("northwind", rbac_pass)
            .unwrap()
            .replay_judged(rules::RULES, &rules::JUDGES)
            .unwrap()
            .outcome,
        Outcome::Passed
    );

    // 1b. approved_backup_admin_principals = State::None fails on any direct privileged principal.
    let res = evaluate_all(&compliant_mock(now), &none_admins, now).await;
    let rbac_fail = find_rule(&res, essential_eight::BACKUP_VAULT_RBAC_CONTROLS);
    assert_eq!(rbac_fail.outcome(), Outcome::Failed);
    assert_eq!(
        portable::export("northwind", rbac_fail)
            .unwrap()
            .replay_judged(rules::RULES, &rules::JUDGES)
            .unwrap()
            .outcome,
        Outcome::Failed
    );

    // 1c. approved_backup_admin_principals = State::None activates Entra group resolution and fails
    //     when a group holds a privileged vault role with any member.
    let group_mock = vault_group_mock(now, RSV_ID, "Group", BACKUP_OPERATOR_ROLE_GUID);
    let mut dir = MockGroupDirectory::for_workspace("northwind", TENANT);
    dir.set_group(
        GROUP_1,
        GroupMembers::resolved(vec![GroupMember {
            id: ADMIN_PRINCIPAL.to_owned(),
            kind: GroupMemberKind::User,
            display_name: Some("Backup Admin".to_owned()),
        }]),
    );
    let res = evaluate_all_with_groups(
        &group_mock,
        &none_admins,
        now,
        GroupContext::Connected {
            directory: &dir,
            workspace: "northwind",
        },
    )
    .await;
    assert_eq!(dir.calls(), 1);
    let rbac_group_fail = find_rule(&res, essential_eight::BACKUP_VAULT_RBAC_CONTROLS);
    assert_eq!(rbac_group_fail.outcome(), Outcome::Failed);
    assert_eq!(
        portable::export("northwind", rbac_group_fail)
            .unwrap()
            .replay_judged(rules::RULES, &rules::JUDGES)
            .unwrap()
            .outcome,
        Outcome::Failed
    );

    // 2-3. Org-specific Names parameters return InsufficientEvidence under State::None;
    //      override-only lifecycle Names parameters confirm 0 overrides and use the shipped catalog.
    let none_others = configured_params()
        .with_no_machine_config_packages()
        .with_no_vm_os_support_date_overrides()
        .with_no_vm_os_release_currency_overrides()
        .with_no_backup_required_redundancy()
        .with_no_runtime_support_date_overrides();
    let res = evaluate_all(&compliant_mock(now), &none_others, now).await;
    for (rule, key) in [
        (
            essential_eight::MACHINE_CONFIG_WINDOWS_HARDENING,
            "required_machine_config_packages",
        ),
        (
            essential_eight::BACKUP_VAULT_SECURITY_AND_RESILIENCE,
            "backup_required_redundancy",
        ),
    ] {
        let check = find_rule(&res, rule);
        assert_eq!(
            check.outcome(),
            Outcome::InsufficientEvidence,
            "{} must be InsufficientEvidence when {key} is State::None",
            rule.id
        );
        assert!(
            check
                .observations()
                .iter()
                .any(|obs| !obs.key.starts_with("setting-")
                    && obs.detail.contains(key)
                    && obs.detail.contains("Settings page")),
            "{} must name {key} and Settings page under State::None; got: {:?}",
            rule.id,
            check.observations()
        );
        assert_eq!(
            portable::export("northwind", check)
                .unwrap()
                .replay_judged(rules::RULES, &rules::JUDGES)
                .unwrap()
                .outcome,
            Outcome::InsufficientEvidence
        );
    }
    for rule in [
        essential_eight::VM_OS_VERSION_AND_EOL,
        essential_eight::VM_OS_RELEASE_CURRENCY,
        essential_eight::UNSUPPORTED_ONLINE_SERVICE_RUNTIMES,
    ] {
        let check = find_rule(&res, rule);
        assert_eq!(
            check.outcome(),
            Outcome::Passed,
            "{} must evaluate shipped catalog and pass under State::None",
            rule.id
        );
        assert_eq!(
            portable::export("northwind", check)
                .unwrap()
                .replay_judged(rules::RULES, &rules::JUDGES)
                .unwrap()
                .outcome,
            Outcome::Passed
        );
    }

    // 5b. Unhealthy Defender EOL assessment still fails even when supported_online_runtimes is State::None.
    let mut eol_mock = compliant_mock(now);
    eol_mock.list(
        "Microsoft.Security/assessments",
        collect::ASSESSMENTS_API,
        json!([{
            "id": format!("{WEBAPP_ID}/providers/Microsoft.Security/assessments/eol-app"),
            "name": "eol-app",
            "properties": {
                "displayName": "App Service apps should not run an unsupported runtime",
                "status": { "code": "Unhealthy" }
            }
        }]),
    );
    let res = evaluate_all(&eol_mock, &none_others, now).await;
    let eol = find_rule(&res, essential_eight::UNSUPPORTED_ONLINE_SERVICE_RUNTIMES);
    assert_eq!(eol.outcome(), Outcome::Failed);
    assert_eq!(
        portable::export("northwind", eol)
            .unwrap()
            .replay_judged(rules::RULES, &rules::JUDGES)
            .unwrap()
            .outcome,
        Outcome::Failed
    );
}

#[tokio::test]
async fn ian_441_offline_replay_judges_and_tampering_refusal_for_all_8_rules() {
    use sha2::{Digest as _, Sha256};

    let now = fixed_now();
    let v2_rules: [RuleIdentity; 9] = [
        essential_eight::BACKUP_VAULT_RBAC_CONTROLS,
        essential_eight::MACHINE_CONFIG_WINDOWS_HARDENING,
        essential_eight::VM_OS_VERSION_AND_EOL,
        essential_eight::VM_OS_RELEASE_CURRENCY,
        essential_eight::BACKUP_COVERAGE_AND_JOBS,
        essential_eight::BACKUP_RESTORE_JOBS,
        essential_eight::BACKUP_VAULT_IMMUTABILITY_LOCK,
        essential_eight::BACKUP_VAULT_SECURITY_AND_RESILIENCE,
        essential_eight::UNSUPPORTED_ONLINE_SERVICE_RUNTIMES,
    ];

    let readdress = |bundle: &mut portable::Bundle, rule: RuleIdentity| {
        let mut doc = bundle.record.clone();
        doc.sort_all_objects();
        let digest = Sha256::digest(serde_json::to_vec(&doc).unwrap());
        bundle.check_id = format!("{}-{}", rule.check_prefix, hex_lower(digest));
    };

    // 1. Passing bundles for all 8 @2 rules replay deterministically and reject tampering.
    let pass_res = evaluate_all(&compliant_mock(now), &configured_params(), now).await;
    for rule in v2_rules {
        let check = find_rule(&pass_res, rule);
        assert_eq!(check.outcome(), Outcome::Passed, "{}", rule.id);
        let bundle = portable::export("northwind", check).unwrap();
        assert!(
            bundle.replay(rules::RULES).is_err(),
            "{} @2 judged bundle must refuse unjudged replay",
            rule.id
        );
        let verified = bundle.replay_judged(rules::RULES, &rules::JUDGES).unwrap();
        assert_eq!(verified.outcome, Outcome::Passed);

        // Tampered outcome (even with recomputed check_id) is refused.
        let mut tampered_outcome = portable::export("northwind", check).unwrap();
        tampered_outcome.record["outcome"] = json!("failed");
        readdress(&mut tampered_outcome, rule);
        assert!(
            tampered_outcome
                .replay_judged(rules::RULES, &rules::JUDGES)
                .is_err(),
            "{} must refuse tampered outcome",
            rule.id
        );

        // Tampered judged payload with unknown field is refused.
        let mut tampered_judged = portable::export("northwind", check).unwrap();
        tampered_judged.record["judged"]["extra"] = json!(true);
        readdress(&mut tampered_judged, rule);
        assert!(
            tampered_judged
                .replay_judged(rules::RULES, &rules::JUDGES)
                .is_err(),
            "{} must refuse unknown field in judged",
            rule.id
        );

        // Missing judged payload is refused.
        let mut missing_judged = portable::export("northwind", check).unwrap();
        missing_judged
            .record
            .as_object_mut()
            .unwrap()
            .remove("judged");
        readdress(&mut missing_judged, rule);
        assert!(
            missing_judged
                .replay_judged(rules::RULES, &rules::JUDGES)
                .is_err(),
            "{} must refuse missing judged payload",
            rule.id
        );

        // Tampered non-conforming settings (wrong label) is refused.
        let mut bad_setting = portable::export("northwind", check).unwrap();
        bad_setting.record["settings"][0]["label"] = json!("Tampered Label");
        readdress(&mut bad_setting, rule);
        assert!(
            bad_setting
                .replay_judged(rules::RULES, &rules::JUDGES)
                .is_err(),
            "{} must refuse non-conforming settings",
            rule.id
        );

        // Tampered valid settings flipping verdict on passing record is refused.
        let mut flipped = portable::export("northwind", check).unwrap();
        let key = flipped.record["settings"][0]["key"]
            .as_str()
            .unwrap()
            .to_owned();
        let label = flipped.record["settings"][0]["label"]
            .as_str()
            .unwrap()
            .to_owned();
        if rule.id == essential_eight::VM_OS_VERSION_AND_EOL.id {
            flipped.record["settings"][0] = json!({
                "key": key,
                "label": label,
                "state": "operator",
                "value": { "kind": "names", "names": ["windows server:2025=2025-01-01"] }
            });
        } else if rule.id == essential_eight::UNSUPPORTED_ONLINE_SERVICE_RUNTIMES.id {
            flipped.record["settings"][0] = json!({
                "key": key,
                "label": label,
                "state": "operator",
                "value": { "kind": "names", "names": ["aks:1.35=2025-01-01"] }
            });
        } else if rule.id == essential_eight::VM_OS_RELEASE_CURRENCY.id {
            flipped.record["settings"][0] = json!({
                "key": key,
                "label": label,
                "state": "operator",
                "value": { "kind": "names", "names": ["windows server:2025=older"] }
            });
        } else {
            flipped.record["settings"][0] = json!({
                "key": key,
                "label": label,
                "state": "unset"
            });
        }
        readdress(&mut flipped, rule);
        assert!(
            flipped.replay_judged(rules::RULES, &rules::JUDGES).is_err(),
            "{} must refuse valid settings that contradict recorded outcome",
            rule.id
        );
    }

    // 2. Unset default bundles replay cleanly: catalog-backed lifecycle rules pass via the shipped
    //    catalog, while org-specific threshold rules stay InsufficientEvidence.
    let unset_res = evaluate_all(
        &compliant_mock(now),
        &EssentialEightSettings::defaults(),
        now,
    )
    .await;
    for rule in v2_rules {
        let check = find_rule(&unset_res, rule);
        let verified = portable::export("northwind", check)
            .unwrap()
            .replay_judged(rules::RULES, &rules::JUDGES)
            .unwrap();
        let expected = if matches!(
            rule.id,
            id if id == essential_eight::VM_OS_VERSION_AND_EOL.id
                || id == essential_eight::UNSUPPORTED_ONLINE_SERVICE_RUNTIMES.id
                || id == essential_eight::VM_OS_RELEASE_CURRENCY.id
        ) {
            Outcome::Passed
        } else {
            Outcome::InsufficientEvidence
        };
        assert_eq!(verified.outcome, expected, "{}", rule.id);
    }

    // 3. Empty subscription replays NotApplicable (or InsufficientEvidence for immutability/resilience).
    let mut empty_mock = compliant_mock(now);
    empty_mock.list(
        "Microsoft.Compute/virtualMachines",
        collect::COMPUTE_API,
        json!([]),
    );
    empty_mock.list(
        "Microsoft.RecoveryServices/vaults",
        collect::RECOVERY_SERVICES_API,
        json!([]),
    );
    empty_mock.list(
        "Microsoft.DataProtection/backupVaults",
        collect::DATA_PROTECTION_API,
        json!([]),
    );
    empty_mock.list("Microsoft.Web/sites", collect::WEB_APPS_API, json!([]));
    empty_mock.list(
        "Microsoft.ContainerService/managedClusters",
        collect::AKS_API,
        json!([]),
    );
    let empty_res = evaluate_all(&empty_mock, &configured_params(), now).await;
    for (rule, expected) in [
        (
            essential_eight::BACKUP_VAULT_RBAC_CONTROLS,
            Outcome::NotApplicable,
        ),
        (
            essential_eight::MACHINE_CONFIG_WINDOWS_HARDENING,
            Outcome::NotApplicable,
        ),
        (
            essential_eight::VM_OS_VERSION_AND_EOL,
            Outcome::NotApplicable,
        ),
        (
            essential_eight::VM_OS_RELEASE_CURRENCY,
            Outcome::NotApplicable,
        ),
        (
            essential_eight::BACKUP_COVERAGE_AND_JOBS,
            Outcome::NotApplicable,
        ),
        (essential_eight::BACKUP_RESTORE_JOBS, Outcome::NotApplicable),
        (
            essential_eight::BACKUP_VAULT_IMMUTABILITY_LOCK,
            Outcome::InsufficientEvidence,
        ),
        (
            essential_eight::BACKUP_VAULT_SECURITY_AND_RESILIENCE,
            Outcome::InsufficientEvidence,
        ),
        (
            essential_eight::UNSUPPORTED_ONLINE_SERVICE_RUNTIMES,
            Outcome::NotApplicable,
        ),
    ] {
        let check = find_rule(&empty_res, rule);
        assert_eq!(check.outcome(), expected, "{}", rule.id);
        let verified = portable::export("northwind", check)
            .unwrap()
            .replay_judged(rules::RULES, &rules::JUDGES)
            .unwrap();
        assert_eq!(verified.outcome, expected, "{}", rule.id);
    }

    // 4. Unread (pre-collection auth failure) records replay via the Unreadable judged variant.
    let config = Config {
        workspace: "northwind".into(),
        tenant_id: TENANT.into(),
        subscriptions: vec![SUBSCRIPTION.into()],
        credentials: super::Credentials::AzureCli,
        parameters: Parameters::default(),
    };
    for unread_checks in [
        super::run::unread(&config, AuthError::Refused),
        super::run::unread_with_settings(&config, AuthError::Unavailable, &configured_params()),
    ] {
        assert_eq!(unread_checks.len(), rules::RULES.len());
        for check in &unread_checks {
            let verified = portable::export("northwind", check)
                .unwrap()
                .replay_judged(rules::RULES, &rules::JUDGES)
                .unwrap();
            assert_eq!(verified.outcome, Outcome::InsufficientEvidence);
        }
        // Tampering an unread @2 record's settings to non-conforming is refused.
        let unread_immut = find_rule(
            &unread_checks,
            essential_eight::BACKUP_VAULT_IMMUTABILITY_LOCK,
        );
        let mut tampered_unread = portable::export("northwind", unread_immut).unwrap();
        tampered_unread.record["settings"][0] = json!({
            "key": "require_backup_mua",
            "label": "Require Multi-User Authorization",
            "state": "operator",
            "value": { "kind": "label", "label": "maybe" }
        });
        readdress(
            &mut tampered_unread,
            essential_eight::BACKUP_VAULT_IMMUTABILITY_LOCK,
        );
        assert!(
            tampered_unread
                .replay_judged(rules::RULES, &rules::JUDGES)
                .is_err(),
            "unread @2 bundle must refuse non-conforming settings"
        );
    }

    // 5. Time-sensitive and threshold tampering on passing records (finished_at & threshold values).
    let mut no_proxy_mock = compliant_mock(now);
    no_proxy_mock.set(
        format!(
            "{RESOURCE_MANAGER}{RSV_ID}/backupResourceGuardProxies?api-version={}",
            collect::RECOVERY_SERVICES_API
        ),
        Ok(json!({ "value": [] })),
    );
    let res = evaluate_all(&no_proxy_mock, &configured_params(), now).await;
    let immut_pass = find_rule(&res, essential_eight::BACKUP_VAULT_IMMUTABILITY_LOCK);
    assert_eq!(immut_pass.outcome(), Outcome::Passed);
    let mut flip_mua = portable::export("northwind", immut_pass).unwrap();
    flip_mua.record["settings"][0]["value"]["label"] = json!("true");
    readdress(
        &mut flip_mua,
        essential_eight::BACKUP_VAULT_IMMUTABILITY_LOCK,
    );
    assert!(
        flip_mua
            .replay_judged(rules::RULES, &rules::JUDGES)
            .is_err(),
        "flipping require_backup_mua to true when proxy is absent must fail replay"
    );

    // Threshold flip on backup_min_retention_days (30 -> 60) and backup_soft_delete_min_days (14 -> 30).
    let cov_pass = find_rule(&pass_res, essential_eight::BACKUP_COVERAGE_AND_JOBS);
    let mut flip_ret = portable::export("northwind", cov_pass).unwrap();
    flip_ret.record["settings"][0]["value"]["days"] = json!(60);
    readdress(&mut flip_ret, essential_eight::BACKUP_COVERAGE_AND_JOBS);
    assert!(
        flip_ret
            .replay_judged(rules::RULES, &rules::JUDGES)
            .is_err(),
        "raising backup_min_retention_days above observed retention must fail replay"
    );

    let resil_pass = find_rule(
        &pass_res,
        essential_eight::BACKUP_VAULT_SECURITY_AND_RESILIENCE,
    );
    let mut flip_sd = portable::export("northwind", resil_pass).unwrap();
    flip_sd.record["settings"][1]["value"]["days"] = json!(30);
    readdress(
        &mut flip_sd,
        essential_eight::BACKUP_VAULT_SECURITY_AND_RESILIENCE,
    );
    assert!(
        flip_sd.replay_judged(rules::RULES, &rules::JUDGES).is_err(),
        "raising backup_soft_delete_min_days above observed 14 days must fail replay"
    );
}

fn readdress_bundle(bundle: &mut portable::Bundle, rule: RuleIdentity) {
    use sha2::{Digest as _, Sha256};

    let mut doc = bundle.record.clone();
    doc.sort_all_objects();
    let digest = Sha256::digest(serde_json::to_vec(&doc).unwrap());
    bundle.check_id = format!("{}-{}", rule.check_prefix, hex_lower(digest));
}

#[tokio::test]
async fn ian_441_gate2_replay_rejects_omitted_judged_fields_b9_b10_b11_m1() {
    let now = fixed_now();
    let pass_res = evaluate_all(&compliant_mock(now), &configured_params(), now).await;

    // B-9: stripping minSoftDeleteDays or observedRedundancies while vaultsPresent == true
    // must be refused by judge_backup_resilience.
    let resil_rule = essential_eight::BACKUP_VAULT_SECURITY_AND_RESILIENCE;
    let resil_check = find_rule(&pass_res, resil_rule);
    for omit in [
        &["minSoftDeleteDays"][..],
        &["observedRedundancies"][..],
        &["minSoftDeleteDays", "observedRedundancies"][..],
    ] {
        let mut bundle = portable::export("northwind", resil_check).unwrap();
        let data = bundle.record["judged"]["data"].as_object_mut().unwrap();
        for key in omit {
            data.remove(*key);
        }
        readdress_bundle(&mut bundle, resil_rule);
        assert!(
            bundle.replay_judged(rules::RULES, &rules::JUDGES).is_err(),
            "B-9: omitting {omit:?} on resilience bundle must fail replay"
        );
    }

    // B-10: stripping items when vmsPresent == true must be refused by judge_vm_os,
    // while unset overrides still replay as Passed using the shipped catalog.
    let vm_rule = essential_eight::VM_OS_VERSION_AND_EOL;
    let vm_check = find_rule(&pass_res, vm_rule);
    let mut vm_bundle = portable::export("northwind", vm_check).unwrap();
    vm_bundle.record["judged"]["data"]
        .as_object_mut()
        .unwrap()
        .remove("items");
    readdress_bundle(&mut vm_bundle, vm_rule);
    assert!(
        vm_bundle
            .replay_judged(rules::RULES, &rules::JUDGES)
            .is_err(),
        "B-10: omitting items with vmsPresent=true must fail replay"
    );

    let unset_res = evaluate_all(
        &compliant_mock(now),
        &EssentialEightSettings::defaults(),
        now,
    )
    .await;
    let vm_unset = find_rule(&unset_res, vm_rule);
    assert_eq!(
        portable::export("northwind", vm_unset)
            .unwrap()
            .replay_judged(rules::RULES, &rules::JUDGES)
            .unwrap()
            .outcome,
        Outcome::Passed
    );

    // B-10 (currency): stripping items when vmsPresent == true must be refused by
    // judge_vm_os_currency, while unset overrides still replay as Passed using the catalog.
    let vm_curr_rule = essential_eight::VM_OS_RELEASE_CURRENCY;
    let vm_curr_check = find_rule(&pass_res, vm_curr_rule);
    let mut vm_curr_bundle = portable::export("northwind", vm_curr_check).unwrap();
    vm_curr_bundle.record["judged"]["data"]
        .as_object_mut()
        .unwrap()
        .remove("items");
    readdress_bundle(&mut vm_curr_bundle, vm_curr_rule);
    assert!(
        vm_curr_bundle
            .replay_judged(rules::RULES, &rules::JUDGES)
            .is_err(),
        "B-10: omitting items on VM_OS_RELEASE_CURRENCY with vmsPresent=true must fail replay"
    );
    let vm_curr_unset = find_rule(&unset_res, vm_curr_rule);
    assert_eq!(
        portable::export("northwind", vm_curr_unset)
            .unwrap()
            .replay_judged(rules::RULES, &rules::JUDGES)
            .unwrap()
            .outcome,
        Outcome::Passed
    );

    // B-11: stripping items when appsOrAksPresent == true must be refused by judge_online_runtimes,
    // while unset overrides still replay as Passed using the shipped catalog.
    let rt_rule = essential_eight::UNSUPPORTED_ONLINE_SERVICE_RUNTIMES;
    let rt_check = find_rule(&pass_res, rt_rule);
    let mut rt_bundle = portable::export("northwind", rt_check).unwrap();
    let rt_data = rt_bundle.record["judged"]["data"].as_object_mut().unwrap();
    rt_data.remove("items");
    readdress_bundle(&mut rt_bundle, rt_rule);
    assert!(
        rt_bundle
            .replay_judged(rules::RULES, &rules::JUDGES)
            .is_err(),
        "B-11: omitting items with appsOrAksPresent=true must fail replay"
    );

    let rt_unset = find_rule(&unset_res, rt_rule);
    assert_eq!(
        portable::export("northwind", rt_unset)
            .unwrap()
            .replay_judged(rules::RULES, &rules::JUDGES)
            .unwrap()
            .outcome,
        Outcome::Passed
    );

    // M-1: stripping oldestBackupTime, minObservedRetentionDays, or protectedItemsPresent when
    // protected items exist must be refused by judge_backup_coverage.
    let cov_rule = essential_eight::BACKUP_COVERAGE_AND_JOBS;
    let cov_check = find_rule(&pass_res, cov_rule);
    let cov_valid = portable::export("northwind", cov_check).unwrap();
    assert_eq!(
        cov_valid.record["judged"]["data"]["protectedItemsPresent"],
        json!(true)
    );
    for omit in [
        &["oldestBackupTime"][..],
        &["minObservedRetentionDays"][..],
        &["oldestBackupTime", "minObservedRetentionDays"][..],
        &["protectedItemsPresent"][..],
    ] {
        let mut bundle = portable::export("northwind", cov_check).unwrap();
        let data = bundle.record["judged"]["data"].as_object_mut().unwrap();
        for key in omit {
            data.remove(*key);
        }
        readdress_bundle(&mut bundle, cov_rule);
        assert!(
            bundle.replay_judged(rules::RULES, &rules::JUDGES).is_err(),
            "M-1: omitting {omit:?} on coverage bundle must fail replay"
        );
    }
}

#[tokio::test]
async fn ian_441_gate2_future_backup_and_restore_timestamps_never_pass_b12() {
    let now = fixed_now();
    let future = "2099-01-01T00:00:00Z";
    let params = configured_params();

    // 1. Live backup_coverage_and_jobs rejects a future lastBackupTime with InsufficientEvidence
    //    and replays consistently.
    let mut future_cov_mock = compliant_mock(now);
    future_cov_mock.set(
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
                        "lastBackupTime": future
                    }
                },
                {
                    "name": "vm-app",
                    "properties": {
                        "sourceResourceId": VM_INTERNAL_ID,
                        "policyId": format!("{RSV_ID}/backupPolicies/daily-30d"),
                        "protectionState": "Protected",
                        "lastBackupStatus": "Healthy",
                        "lastBackupTime": future
                    }
                }
            ]
        })),
    );
    let cov_rule = essential_eight::BACKUP_COVERAGE_AND_JOBS;
    let res = evaluate_all(&future_cov_mock, &params, now).await;
    let cov = find_rule(&res, cov_rule);
    assert_eq!(cov.outcome(), Outcome::InsufficientEvidence);
    assert!(
        cov.observations()
            .iter()
            .any(|obs| obs.label == "Future backup timestamp"),
        "expected Future backup timestamp observation; got: {:?}",
        cov.observations()
    );
    assert_eq!(
        portable::export("northwind", cov)
            .unwrap()
            .replay_judged(rules::RULES, &rules::JUDGES)
            .unwrap()
            .outcome,
        Outcome::InsufficientEvidence
    );

    // 2. Replay rejects tampered future oldestBackupTime on backup_coverage_and_jobs.
    let pass_res = evaluate_all(&compliant_mock(now), &params, now).await;
    let mut tampered_cov = portable::export("northwind", find_rule(&pass_res, cov_rule)).unwrap();
    tampered_cov.record["judged"]["data"]["oldestBackupTime"] = json!(future);
    readdress_bundle(&mut tampered_cov, cov_rule);
    assert!(
        tampered_cov
            .replay_judged(rules::RULES, &rules::JUDGES)
            .is_err(),
        "B-12: future oldestBackupTime must fail coverage replay"
    );

    // 3. Live backup_restore_jobs rejects a future-only Completed Restore job with
    //    InsufficientEvidence and replays consistently.
    let restore_rule = essential_eight::BACKUP_RESTORE_JOBS;
    let restore_url =
        collect::recovery_restore_jobs_url(RSV_ID, Some((now - Duration::days(30), now)));
    let mut future_restore_mock = compliant_mock(now);
    future_restore_mock.set(
        restore_url.clone(),
        Ok(json!({
            "value": [{
                "name": "future-restore",
                "properties": {
                    "operation": "Restore",
                    "status": "Completed",
                    "startTime": future,
                    "endTime": future
                }
            }]
        })),
    );
    let res = evaluate_all(&future_restore_mock, &params, now).await;
    let restore = find_rule(&res, restore_rule);
    assert_eq!(restore.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        portable::export("northwind", restore)
            .unwrap()
            .replay_judged(rules::RULES, &rules::JUDGES)
            .unwrap()
            .outcome,
        Outcome::InsufficientEvidence
    );

    // 4. A future Completed Restore job MUST NOT shadow a genuine Failed Restore job from yesterday.
    let yesterday = (now - Duration::days(1)).to_rfc3339();
    let mut shadowed_mock = compliant_mock(now);
    shadowed_mock.set(
        restore_url,
        Ok(json!({
            "value": [
                {
                    "name": "real-failed-restore",
                    "properties": {
                        "operation": "Restore",
                        "status": "Failed",
                        "startTime": yesterday,
                        "endTime": yesterday
                    }
                },
                {
                    "name": "bogus-future-restore",
                    "properties": {
                        "operation": "Restore",
                        "status": "Completed",
                        "startTime": future,
                        "endTime": future
                    }
                }
            ]
        })),
    );
    let res = evaluate_all(&shadowed_mock, &params, now).await;
    let shadowed = find_rule(&res, restore_rule);
    assert_eq!(shadowed.outcome(), Outcome::Failed);
    assert_eq!(
        portable::export("northwind", shadowed)
            .unwrap()
            .replay_judged(rules::RULES, &rules::JUDGES)
            .unwrap()
            .outcome,
        Outcome::Failed
    );

    // 5. Replay rejects tampered future oldestJobTime / newestRestore.timestamp on restore jobs.
    let restore_pass = find_rule(&pass_res, restore_rule);
    let mut tampered_both = portable::export("northwind", restore_pass).unwrap();
    tampered_both.record["judged"]["data"]["activeVaults"][0]["oldestJobTime"] = json!(future);
    tampered_both.record["judged"]["data"]["activeVaults"][0]["newestRestore"]["timestamp"] =
        json!(future);
    readdress_bundle(&mut tampered_both, restore_rule);
    assert!(
        tampered_both
            .replay_judged(rules::RULES, &rules::JUDGES)
            .is_err(),
        "B-12: future oldestJobTime and newestRestore.timestamp must fail restore replay"
    );

    let mut tampered_newest = portable::export("northwind", restore_pass).unwrap();
    tampered_newest.record["judged"]["data"]["activeVaults"][0]["newestRestore"]["timestamp"] =
        json!(future);
    readdress_bundle(&mut tampered_newest, restore_rule);
    assert!(
        tampered_newest
            .replay_judged(rules::RULES, &rules::JUDGES)
            .is_err(),
        "B-12: future newestRestore.timestamp must fail restore replay"
    );
}

#[tokio::test]
async fn ian_546_azure_lifecycle_catalog_ism_1407_split_and_v2_replay() {
    let dec8 = Utc.with_ymd_and_hms(2026, 12, 8, 12, 0, 0).unwrap();
    let defaults = EssentialEightSettings::defaults();

    // 1. Windows Server 2019 (EOS 2029-01-09) PASSES ISM-1501 (azure-vm-os-version-and-eol@3)
    //    while FAILING ISM-1407 (azure-vm-os-release-currency@1), and both replay offline.
    let mut win2019_mock = compliant_mock(dec8);
    win2019_mock.set(
        format!(
            "{RESOURCE_MANAGER}{VM_INTERNAL_ID}/instanceView?api-version={}",
            collect::COMPUTE_API
        ),
        Ok(json!({
            "osName": "Windows Server 2019 Datacenter",
            "osVersion": "10.0.17763.6532",
            "statuses": [{ "code": "PowerState/running" }]
        })),
    );
    let res = evaluate_all(&win2019_mock, &defaults, dec8).await;
    let eol = find_rule(&res, essential_eight::VM_OS_VERSION_AND_EOL);
    let curr = find_rule(&res, essential_eight::VM_OS_RELEASE_CURRENCY);
    assert_eq!(eol.outcome(), Outcome::Passed);
    assert_eq!(curr.outcome(), Outcome::Failed);
    assert!(
        eol.observations()
            .iter()
            .any(|o| o.detail.contains("lifecycle catalog")),
        "ISM-1501 pass must record lifecycle catalog provenance"
    );
    assert!(
        curr.observations()
            .iter()
            .any(|o| o.detail.contains("ISM-1407") && o.detail.contains("lifecycle catalog")),
        "ISM-1407 failure must record lifecycle catalog provenance"
    );
    assert_eq!(
        portable::export("northwind", eol)
            .unwrap()
            .replay_judged(rules::RULES, &rules::JUDGES)
            .unwrap()
            .outcome,
        Outcome::Passed
    );
    assert_eq!(
        portable::export("northwind", curr)
            .unwrap()
            .replay_judged(rules::RULES, &rules::JUDGES)
            .unwrap()
            .outcome,
        Outcome::Failed
    );

    // 2. Ubuntu 20.04 Standard FAILS ISM-1501 on 2026-12-08, while Ubuntu Pro 20.04 Marketplace
    //    VM PASSES ISM-1501 (EOS 2030-05-31) yet still FAILS ISM-1407.
    let mut ubuntu_pro_mock = compliant_mock(dec8);
    ubuntu_pro_mock.list(
        "Microsoft.Compute/virtualMachines",
        collect::COMPUTE_API,
        json!([{
            "id": VM_PUBLIC_ID,
            "name": "nw-pro-01",
            "properties": {
                "storageProfile": {
                    "imageReference": {
                        "offer": "0001-com-ubuntu-pro-focal",
                        "sku": "pro-20_04-lts-gen2"
                    }
                }
            }
        }]),
    );
    ubuntu_pro_mock.set(
        format!(
            "{RESOURCE_MANAGER}{VM_PUBLIC_ID}/instanceView?api-version={}",
            collect::COMPUTE_API
        ),
        Ok(json!({
            "osName": "ubuntu",
            "osVersion": "20.04",
            "statuses": [{ "code": "PowerState/running" }]
        })),
    );
    let pro_res = evaluate_all(&ubuntu_pro_mock, &defaults, dec8).await;
    assert_eq!(
        find_rule(&pro_res, essential_eight::VM_OS_VERSION_AND_EOL).outcome(),
        Outcome::Passed
    );
    assert_eq!(
        find_rule(&pro_res, essential_eight::VM_OS_RELEASE_CURRENCY).outcome(),
        Outcome::Failed
    );

    // release_currency_overrides allows overriding Ubuntu Pro 20.04 currency cleanly.
    let pro_ovr = defaults
        .clone()
        .with_vm_os_release_currency_overrides(&["ubuntu-pro-2004-lts=previous"]);
    let pro_ovr_res = evaluate_all(&ubuntu_pro_mock, &pro_ovr, dec8).await;
    let pro_ovr_curr = find_rule(&pro_ovr_res, essential_eight::VM_OS_RELEASE_CURRENCY);
    assert_eq!(pro_ovr_curr.outcome(), Outcome::Passed);
    assert_eq!(
        portable::export("northwind", pro_ovr_curr)
            .unwrap()
            .replay_judged(rules::RULES, &rules::JUDGES)
            .unwrap()
            .outcome,
        Outcome::Passed
    );

    // 3. AKS 1.34 exact EOS boundary (2026-11-30) + workspace override (aks:1.34=2027-11-30).
    let nov30 = Utc.with_ymd_and_hms(2026, 11, 30, 12, 0, 0).unwrap();
    let dec1 = Utc.with_ymd_and_hms(2026, 12, 1, 0, 1, 0).unwrap();
    let mut aks134_mock = compliant_mock(dec1);
    aks134_mock.list(
        "Microsoft.ContainerService/managedClusters",
        collect::AKS_API,
        json!([{ "id": AKS_ID, "name": "nw-aks", "properties": { "currentKubernetesVersion": "1.34.1" } }]),
    );
    assert_eq!(
        find_rule(
            &evaluate_all(&aks134_mock, &defaults, nov30).await,
            essential_eight::UNSUPPORTED_ONLINE_SERVICE_RUNTIMES
        )
        .outcome(),
        Outcome::Passed
    );
    assert_eq!(
        find_rule(
            &evaluate_all(&aks134_mock, &defaults, dec1).await,
            essential_eight::UNSUPPORTED_ONLINE_SERVICE_RUNTIMES
        )
        .outcome(),
        Outcome::Failed
    );
    let aks_lts = defaults
        .clone()
        .with_runtime_support_date_overrides(&["aks:1.34=2027-11-30"]);
    let aks_lts_res = evaluate_all(&aks134_mock, &aks_lts, dec1).await;
    let aks_lts_check = find_rule(
        &aks_lts_res,
        essential_eight::UNSUPPORTED_ONLINE_SERVICE_RUNTIMES,
    );
    assert_eq!(aks_lts_check.outcome(), Outcome::Passed);
    assert_eq!(
        portable::export("northwind", aks_lts_check)
            .unwrap()
            .replay_judged(rules::RULES, &rules::JUDGES)
            .unwrap()
            .outcome,
        Outcome::Passed
    );

    // 4. Historical @2 bundles continue to replay via V2_RULES + HISTORICAL_JUDGES.
    let make_v2_bundle =
        |base: &CheckResult, rule: RuleIdentity, settings: Value, judged: Value| {
            let mut bundle = portable::export("northwind", base).unwrap();
            bundle.record["rule"]["id"] = json!(rule.id);
            bundle.record["rule"]["version"] = json!(rule.version);
            bundle.record["outcome"] = json!("passed");
            bundle.record["settings"] = settings;
            bundle.record["judged"] = judged;
            readdress_bundle(&mut bundle, rule);
            bundle
        };
    let v2_vm_bundle = make_v2_bundle(
        find_rule(&pro_res, essential_eight::VM_OS_VERSION_AND_EOL),
        essential_eight::VM_OS_VERSION_AND_EOL_V2,
        json!([{
            "key": "supported_vm_os_releases",
            "label": "Supported VM OS releases",
            "state": "operator",
            "value": { "kind": "names", "names": ["windows server 2025"] }
        }]),
        json!({
            "kind": "evaluated",
            "data": {
                "vmsPresent": true,
                "hasVmGap": false,
                "observedOsSets": [["windows server 2025"]],
                "hasUnresolvedVm": false
            }
        }),
    );
    assert_eq!(
        v2_vm_bundle
            .replay_judged(
                essential_eight::V2_RULES,
                &essential_eight::HISTORICAL_JUDGES
            )
            .unwrap()
            .outcome,
        Outcome::Passed
    );
    // 349-15: Negative tampering on historical @2 VM OS bundle must fail replay.
    let mut v2_vm_tampered = v2_vm_bundle;
    v2_vm_tampered.record["settings"][0]["value"]["names"] = json!(["windows server 2022"]);
    readdress_bundle(
        &mut v2_vm_tampered,
        essential_eight::VM_OS_VERSION_AND_EOL_V2,
    );
    assert!(
        v2_vm_tampered
            .replay_judged(
                essential_eight::V2_RULES,
                &essential_eight::HISTORICAL_JUDGES
            )
            .is_err(),
        "tampering legacy supported_vm_os_releases on @2 VM OS bundle must fail replay"
    );
    let v2_rt_bundle = make_v2_bundle(
        aks_lts_check,
        essential_eight::UNSUPPORTED_ONLINE_SERVICE_RUNTIMES_V2,
        json!([{
            "key": "supported_online_runtimes",
            "label": "Supported online service runtimes",
            "state": "operator",
            "value": { "kind": "names", "names": ["aks:1.34", "node|22-lts"] }
        }]),
        json!({
            "kind": "evaluated",
            "data": {
                "appsOrAksPresent": true,
                "hasSourceGap": false,
                "hasUnhealthyEolAssessment": false,
                "appServiceRuntimes": ["node|22-lts"],
                "aksVersions": ["1.34.1"],
                "hasUnresolvedResource": false
            }
        }),
    );
    assert_eq!(
        v2_rt_bundle
            .replay_judged(
                essential_eight::V2_RULES,
                &essential_eight::HISTORICAL_JUDGES
            )
            .unwrap()
            .outcome,
        Outcome::Passed
    );
    // 349-15: Negative tampering on historical @2 online runtimes bundle must fail replay.
    let mut v2_rt_tampered = v2_rt_bundle;
    v2_rt_tampered.record["settings"][0]["value"]["names"] = json!(["aks:1.35"]);
    readdress_bundle(
        &mut v2_rt_tampered,
        essential_eight::UNSUPPORTED_ONLINE_SERVICE_RUNTIMES_V2,
    );
    assert!(
        v2_rt_tampered
            .replay_judged(
                essential_eight::V2_RULES,
                &essential_eight::HISTORICAL_JUDGES
            )
            .is_err(),
        "tampering legacy supported_online_runtimes on @2 runtimes bundle must fail replay"
    );

    // 5. Windows App Service reporting only netFrameworkVersion="v4.0" (Azure's value for CLR 4 /
    //    .NET Framework 4.8) must evaluate as InsufficientEvidence (NoPublishedEndDate), never
    //    falsely failing as 2016 .NET Framework 4.0 EOL, and passes once overridden.
    let mut netfx4_mock = compliant_mock(dec8);
    netfx4_mock.list(
        "Microsoft.Web/sites",
        collect::WEB_APPS_API,
        json!([{ "id": WEBAPP_ID, "name": "nw-netfx", "kind": "app", "properties": { "reserved": false } }]),
    );
    netfx4_mock.set(
        format!(
            "{RESOURCE_MANAGER}{WEBAPP_ID}/config/web?api-version={}",
            collect::WEB_APPS_API
        ),
        Ok(json!({
            "name": "web",
            "properties": {
                "netFrameworkVersion": "v4.0"
            }
        })),
    );
    let netfx4_res = evaluate_all(&netfx4_mock, &defaults, dec8).await;
    let netfx4_check = find_rule(
        &netfx4_res,
        essential_eight::UNSUPPORTED_ONLINE_SERVICE_RUNTIMES,
    );
    assert_eq!(netfx4_check.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        portable::export("northwind", netfx4_check)
            .unwrap()
            .replay_judged(rules::RULES, &rules::JUDGES)
            .unwrap()
            .outcome,
        Outcome::InsufficientEvidence
    );
    let netfx4_ovr = defaults
        .clone()
        .with_runtime_support_date_overrides(&["dotnet:v4.0=2029-01-09"]);
    let netfx4_ovr_res = evaluate_all(&netfx4_mock, &netfx4_ovr, dec8).await;
    let netfx4_ovr_check = find_rule(
        &netfx4_ovr_res,
        essential_eight::UNSUPPORTED_ONLINE_SERVICE_RUNTIMES,
    );
    assert_eq!(netfx4_ovr_check.outcome(), Outcome::Passed);
    assert_eq!(
        portable::export("northwind", netfx4_ovr_check)
            .unwrap()
            .replay_judged(rules::RULES, &rules::JUDGES)
            .unwrap()
            .outcome,
        Outcome::Passed
    );

    // 6. Real Azure Windows VM Agent `Microsoft Windows NT 10.0.26200.0` (Windows 11 25H2)
    //    passes BOTH ISM-1501 and ISM-1407 and replays offline cleanly.
    let mut win11_nt_mock = compliant_mock(dec8);
    win11_nt_mock.set(
        format!(
            "{RESOURCE_MANAGER}{VM_INTERNAL_ID}/instanceView?api-version={}",
            collect::COMPUTE_API
        ),
        Ok(json!({
            "osName": "Windows 11 Enterprise",
            "osVersion": "Microsoft Windows NT 10.0.26200.0",
            "statuses": [{ "code": "PowerState/running" }]
        })),
    );
    let win11_res = evaluate_all(&win11_nt_mock, &defaults, dec8).await;
    let win11_eol = find_rule(&win11_res, essential_eight::VM_OS_VERSION_AND_EOL);
    let win11_curr = find_rule(&win11_res, essential_eight::VM_OS_RELEASE_CURRENCY);
    assert_eq!(win11_eol.outcome(), Outcome::Passed);
    assert_eq!(win11_curr.outcome(), Outcome::Passed);
    assert_eq!(
        portable::export("northwind", win11_eol)
            .unwrap()
            .replay_judged(rules::RULES, &rules::JUDGES)
            .unwrap()
            .outcome,
        Outcome::Passed
    );
    assert_eq!(
        portable::export("northwind", win11_curr)
            .unwrap()
            .replay_judged(rules::RULES, &rules::JUDGES)
            .unwrap()
            .outcome,
        Outcome::Passed
    );

    // 7. 349-3 Azure connector regressions:
    //    (a) Blank osVersion returns InsufficientEvidence (never Passed, even with a raw bare-name
    //        override); (b) Ubuntu Pro VM upgraded in-place with stale osName ("Ubuntu 20.04 LTS")
    //        and newer osVersion ("24.04") resolves to 24.04 and passes both ISM-1501 and ISM-1407.
    let mut blank_ver_mock = compliant_mock(dec8);
    blank_ver_mock.set(
        format!(
            "{RESOURCE_MANAGER}{VM_INTERNAL_ID}/instanceView?api-version={}",
            collect::COMPUTE_API
        ),
        Ok(json!({
            "osName": "Ubuntu",
            "osVersion": "",
            "statuses": [{ "code": "PowerState/running" }]
        })),
    );
    let blank_default_res = evaluate_all(&blank_ver_mock, &defaults, dec8).await;
    let blank_default_eol = find_rule(&blank_default_res, essential_eight::VM_OS_VERSION_AND_EOL);
    let blank_default_curr = find_rule(&blank_default_res, essential_eight::VM_OS_RELEASE_CURRENCY);
    assert_eq!(blank_default_eol.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(blank_default_curr.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        portable::export("northwind", blank_default_eol)
            .unwrap()
            .replay_judged(rules::RULES, &rules::JUDGES)
            .unwrap()
            .outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        portable::export("northwind", blank_default_curr)
            .unwrap()
            .replay_judged(rules::RULES, &rules::JUDGES)
            .unwrap()
            .outcome,
        Outcome::InsufficientEvidence
    );

    let raw_bare_ovr = defaults
        .clone()
        .with_vm_os_support_date_overrides(&["ubuntu=2030-12-31"])
        .with_vm_os_release_currency_overrides(&["ubuntu=latest"]);
    let blank_res = evaluate_all(&blank_ver_mock, &raw_bare_ovr, dec8).await;
    let blank_eol = find_rule(&blank_res, essential_eight::VM_OS_VERSION_AND_EOL);
    let blank_curr = find_rule(&blank_res, essential_eight::VM_OS_RELEASE_CURRENCY);
    assert_eq!(blank_eol.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(blank_curr.outcome(), Outcome::InsufficientEvidence);
    assert!(
        portable::export("northwind", blank_eol)
            .unwrap()
            .replay_judged(rules::RULES, &rules::JUDGES)
            .is_err(),
        "bare OS-name override must fail replay_judged conformance"
    );
    assert!(
        portable::export("northwind", blank_curr)
            .unwrap()
            .replay_judged(rules::RULES, &rules::JUDGES)
            .is_err(),
        "bare OS-name currency override must fail replay_judged conformance"
    );

    let mut upgraded_pro_mock = compliant_mock(dec8);
    upgraded_pro_mock.list(
        "Microsoft.Compute/virtualMachines",
        collect::COMPUTE_API,
        json!([{
            "id": VM_PUBLIC_ID,
            "name": "nw-pro-upgraded",
            "properties": {
                "storageProfile": {
                    "imageReference": {
                        "offer": "0001-com-ubuntu-pro-focal",
                        "sku": "pro-20_04-lts-gen2"
                    }
                }
            }
        }]),
    );
    upgraded_pro_mock.set(
        format!(
            "{RESOURCE_MANAGER}{VM_PUBLIC_ID}/instanceView?api-version={}",
            collect::COMPUTE_API
        ),
        Ok(json!({
            "osName": "Ubuntu 20.04 LTS",
            "osVersion": "24.04",
            "statuses": [{ "code": "PowerState/running" }]
        })),
    );
    let upg_res = evaluate_all(&upgraded_pro_mock, &defaults, dec8).await;
    let upg_eol = find_rule(&upg_res, essential_eight::VM_OS_VERSION_AND_EOL);
    let upg_curr = find_rule(&upg_res, essential_eight::VM_OS_RELEASE_CURRENCY);
    assert_eq!(upg_eol.outcome(), Outcome::Passed);
    assert_eq!(upg_curr.outcome(), Outcome::Passed);
    assert!(
        upg_eol
            .observations()
            .iter()
            .any(|o| o.detail.contains("azure-vm-ubuntu-24-04")),
        "upgraded Ubuntu Pro VM must resolve to 24.04, not stale 20.04 Pro"
    );
    assert_eq!(
        portable::export("northwind", upg_eol)
            .unwrap()
            .replay_judged(rules::RULES, &rules::JUDGES)
            .unwrap()
            .outcome,
        Outcome::Passed
    );
    assert_eq!(
        portable::export("northwind", upg_curr)
            .unwrap()
            .replay_judged(rules::RULES, &rules::JUDGES)
            .unwrap()
            .outcome,
        Outcome::Passed
    );
}

#[tokio::test]
async fn azure_lifecycle_rules_trim_passing_provenance_after_failures_and_undecided() {
    let dec8 = Utc.with_ymd_and_hms(2026, 12, 8, 12, 0, 0).unwrap();
    let defaults = EssentialEightSettings::defaults();

    // 220 passing VMs returned BEFORE 1 failing EOL Ubuntu 16.04 VM and 1 unmapped VM:
    // the 64 KiB trimmer must keep failing and undecided observations ahead of passing provenance.
    let mut mock = compliant_mock(dec8);
    let mut vm_list = Vec::new();
    for idx in 0..220 {
        let id = format!(
            "/subscriptions/{SUBSCRIPTION}/resourceGroups/rg-prod/providers/Microsoft.Compute/virtualMachines/vm-pass-{idx:03}"
        );
        vm_list.push(json!({ "id": id, "name": format!("vm-pass-{idx:03}"), "properties": {} }));
        mock.set(
            format!(
                "{RESOURCE_MANAGER}{id}/instanceView?api-version={}",
                collect::COMPUTE_API
            ),
            Ok(json!({
                "osName": "Windows Server 2025 Datacenter",
                "osVersion": "Microsoft Windows NT 10.0.26100.0",
                "statuses": [{ "code": "PowerState/running" }]
            })),
        );
    }
    let unmapped_id = format!(
        "/subscriptions/{SUBSCRIPTION}/resourceGroups/rg-prod/providers/Microsoft.Compute/virtualMachines/vm-unmapped-tail"
    );
    vm_list.push(json!({ "id": unmapped_id, "name": "vm-unmapped-tail", "properties": {} }));
    mock.set(
        format!(
            "{RESOURCE_MANAGER}{unmapped_id}/instanceView?api-version={}",
            collect::COMPUTE_API
        ),
        Ok(json!({
            "osName": "CustomCorpOS",
            "osVersion": "9.9",
            "statuses": [{ "code": "PowerState/running" }]
        })),
    );
    let fail_id = format!(
        "/subscriptions/{SUBSCRIPTION}/resourceGroups/rg-prod/providers/Microsoft.Compute/virtualMachines/vm-eol-tail"
    );
    vm_list.push(json!({ "id": fail_id, "name": "vm-eol-tail", "properties": {} }));
    mock.set(
        format!(
            "{RESOURCE_MANAGER}{fail_id}/instanceView?api-version={}",
            collect::COMPUTE_API
        ),
        Ok(json!({
            "osName": "Ubuntu",
            "osVersion": "16.04",
            "statuses": [{ "code": "PowerState/running" }]
        })),
    );
    mock.list(
        "Microsoft.Compute/virtualMachines",
        collect::COMPUTE_API,
        json!(vm_list),
    );

    // Also 220 passing Linux App Services returned BEFORE 1 failing EOL App Service (DOTNET-ISOLATED|8.0).
    let mut sites = Vec::new();
    for idx in 0..220 {
        let id = format!(
            "/subscriptions/{SUBSCRIPTION}/resourceGroups/rg-prod/providers/Microsoft.Web/sites/app-pass-{idx:03}"
        );
        sites.push(json!({
            "id": id,
            "name": format!("app-pass-{idx:03}"),
            "kind": "app,linux",
            "properties": { "reserved": true }
        }));
        mock.set(
            format!(
                "{RESOURCE_MANAGER}{id}/config/web?api-version={}",
                collect::WEB_APPS_API
            ),
            Ok(json!({ "name": "web", "properties": { "linuxFxVersion": "NODE|22-lts" } })),
        );
    }
    let fail_site_id = format!(
        "/subscriptions/{SUBSCRIPTION}/resourceGroups/rg-prod/providers/Microsoft.Web/sites/app-eol-tail"
    );
    sites.push(json!({
        "id": fail_site_id,
        "name": "app-eol-tail",
        "kind": "app,linux",
        "properties": { "reserved": true }
    }));
    mock.set(
        format!(
            "{RESOURCE_MANAGER}{fail_site_id}/config/web?api-version={}",
            collect::WEB_APPS_API
        ),
        Ok(json!({ "name": "web", "properties": { "linuxFxVersion": "DOTNET-ISOLATED|8.0" } })),
    );
    mock.list("Microsoft.Web/sites", collect::WEB_APPS_API, json!(sites));

    let res = evaluate_all(&mock, &defaults, dec8).await;

    for (rule, expected_fail_snippet, expected_undecided_snippet) in [
        (
            essential_eight::VM_OS_VERSION_AND_EOL,
            "vm-eol-tail",
            Some("vm-unmapped-tail"),
        ),
        (
            essential_eight::VM_OS_RELEASE_CURRENCY,
            "vm-eol-tail",
            Some("vm-unmapped-tail"),
        ),
        (
            essential_eight::UNSUPPORTED_ONLINE_SERVICE_RUNTIMES,
            "app-eol-tail",
            None,
        ),
    ] {
        let check = find_rule(&res, rule);
        assert_eq!(check.outcome(), Outcome::Failed, "{}", rule.id);
        assert!(
            portable::fits("northwind", check),
            "{}: trimmed check must fit within portable::MAX_BYTES",
            rule.id
        );
        assert!(
            check
                .observations()
                .iter()
                .any(|o| o.key == "observations-not-listed"),
            "{}: oversized check must record observations-not-listed",
            rule.id
        );
        assert!(
            check
                .observations()
                .iter()
                .any(|o| o.detail.contains(expected_fail_snippet)),
            "{}: failing observation ({expected_fail_snippet}) must survive trimming",
            rule.id
        );
        if let Some(undecided_snippet) = expected_undecided_snippet {
            assert!(
                check
                    .observations()
                    .iter()
                    .any(|o| o.detail.contains(undecided_snippet)),
                "{}: undecided observation ({undecided_snippet}) must survive trimming ahead of passing provenance",
                rule.id
            );
        }
        assert_eq!(
            portable::export("northwind", check)
                .unwrap()
                .replay_judged(rules::RULES, &rules::JUDGES)
                .unwrap()
                .outcome,
            Outcome::Failed,
            "{}: trimmed check must replay cleanly",
            rule.id
        );
    }
}

#[tokio::test]
async fn failed_backup_resilience_with_unset_soft_delete_min_days_omits_setting_not_set() {
    let now = fixed_now();
    let settings =
        EssentialEightSettings::defaults().with_backup_required_redundancy(&["GeoRedundant"]);
    let disabled_dpv = json!([{
        "id": DPV_ID,
        "name": "nw-dpv",
        "properties": {
            "storageSettings": [{ "type": "GeoRedundant" }],
            "featureSettings": { "crossRegionRestoreSettings": { "state": "Enabled" } },
            "securitySettings": {
                "immutabilitySettings": { "state": "Locked" },
                "softDeleteSettings": { "state": "Off", "retentionDurationInDays": 0 }
            }
        }
    }]);

    // 1. Clean read + unset backup_soft_delete_min_days + failing vault (soft delete Off):
    //    must settle to Failed with Complete coverage, zero reasons, empty blocking_settings,
    //    and clean offline replay.
    let mut mock = compliant_mock(now);
    mock.list(
        "Microsoft.DataProtection/backupVaults",
        collect::DATA_PROTECTION_API,
        disabled_dpv.clone(),
    );
    let res = evaluate_all(&mock, &settings, now).await;
    let check = find_rule(&res, essential_eight::BACKUP_VAULT_SECURITY_AND_RESILIENCE);
    assert_eq!(check.outcome(), Outcome::Failed);
    assert_eq!(check.collection().coverage.state(), CoverageState::Complete);
    assert!(
        check.collection().coverage.reasons().is_empty(),
        "Failed check must not retain SettingNotSet: {:?}",
        check.collection().coverage.reasons()
    );
    assert!(
        check.blocking_settings().is_empty(),
        "Failed check must not record blocking_settings: {:?}",
        check.blocking_settings()
    );
    assert_eq!(
        portable::export("northwind", check)
            .unwrap()
            .replay_judged(rules::RULES, &rules::JUDGES)
            .unwrap()
            .outcome,
        Outcome::Failed
    );

    // Also verify Recovery Services vault softDeleteState = "Disabled" with unset min days.
    let mut rsv_mock = compliant_mock(now);
    rsv_mock.list(
        "Microsoft.RecoveryServices/vaults",
        collect::RECOVERY_SERVICES_API,
        json!([{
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
                        "softDeleteState": "Disabled",
                        "softDeleteRetentionPeriodInDays": 0
                    }
                }
            }
        }]),
    );
    let rsv_res = evaluate_all(&rsv_mock, &settings, now).await;
    let rsv_check = find_rule(
        &rsv_res,
        essential_eight::BACKUP_VAULT_SECURITY_AND_RESILIENCE,
    );
    assert_eq!(rsv_check.outcome(), Outcome::Failed);
    assert_eq!(
        rsv_check.collection().coverage.state(),
        CoverageState::Complete
    );
    assert!(rsv_check.collection().coverage.reasons().is_empty());
    assert!(rsv_check.blocking_settings().is_empty());
    assert_eq!(
        portable::export("northwind", rsv_check)
            .unwrap()
            .replay_judged(rules::RULES, &rules::JUDGES)
            .unwrap()
            .outcome,
        Outcome::Failed
    );

    // 2. Co-occurring real API gap (PaginationGap) on Data Protection vaults alongside
    //    failing vault + unset backup_soft_delete_min_days: real gap is preserved while
    //    SettingNotSet and blocking_settings are absent.
    let dpv_url = provider_url(
        "Microsoft.DataProtection/backupVaults",
        collect::DATA_PROTECTION_API,
    );
    let mut paged_gap_mock = compliant_mock(now);
    paged_gap_mock.set(
        dpv_url.clone(),
        Ok(json!({ "value": disabled_dpv, "nextLink": dpv_url })),
    );
    let gap_res = evaluate_all(&paged_gap_mock, &settings, now).await;
    let gap_check = find_rule(
        &gap_res,
        essential_eight::BACKUP_VAULT_SECURITY_AND_RESILIENCE,
    );
    assert_eq!(gap_check.outcome(), Outcome::Failed);
    assert_eq!(
        gap_check.collection().coverage.state(),
        CoverageState::Partial
    );
    assert_eq!(
        gap_check.collection().coverage.reasons(),
        [CoverageReason::PaginationGap]
    );
    assert!(gap_check.blocking_settings().is_empty());
    assert_eq!(
        portable::export("northwind", gap_check)
            .unwrap()
            .replay_judged(rules::RULES, &rules::JUDGES)
            .unwrap()
            .outcome,
        Outcome::Failed
    );

    // 3. Co-occurring SourceUnavailable gap on Recovery Services vaults while Data Protection
    //    vault fails: SourceUnavailable is preserved while SettingNotSet is absent.
    let mut unavail_mock = compliant_mock(now);
    unavail_mock.fail(
        "Microsoft.RecoveryServices/vaults",
        collect::RECOVERY_SERVICES_API,
        SourceError::Unavailable,
    );
    unavail_mock.list(
        "Microsoft.DataProtection/backupVaults",
        collect::DATA_PROTECTION_API,
        json!([{
            "id": DPV_ID,
            "name": "nw-dpv",
            "properties": {
                "storageSettings": [{ "type": "GeoRedundant" }],
                "featureSettings": { "crossRegionRestoreSettings": { "state": "Enabled" } },
                "securitySettings": {
                    "immutabilitySettings": { "state": "Locked" },
                    "softDeleteSettings": { "state": "Off", "retentionDurationInDays": 0 }
                }
            }
        }]),
    );
    let unavail_res = evaluate_all(&unavail_mock, &settings, now).await;
    let unavail_check = find_rule(
        &unavail_res,
        essential_eight::BACKUP_VAULT_SECURITY_AND_RESILIENCE,
    );
    assert_eq!(unavail_check.outcome(), Outcome::Failed);
    assert_eq!(
        unavail_check.collection().coverage.reasons(),
        [CoverageReason::SourceUnavailable]
    );
    assert!(unavail_check.blocking_settings().is_empty());
    assert_eq!(
        portable::export("northwind", unavail_check)
            .unwrap()
            .replay_judged(rules::RULES, &rules::JUDGES)
            .unwrap()
            .outcome,
        Outcome::Failed
    );
}
