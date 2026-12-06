//! Unit tests for Azure ARM error classification, ISM constants, operator parameter
//! normalization, checked arithmetic, and all 11 Essential Eight Azure tests.

use std::{collections::HashMap, sync::Mutex};

use chrono::{DateTime, Duration, TimeZone, Utc};
use reqwest::StatusCode;
use serde_json::{Value, json};

use crate::{
    access::AccessPolicy,
    connector_contract::{CheckResult, CoverageReason, CoverageState, Outcome, RuleIdentity},
};

use super::{
    Config, Parameters,
    auth::{AuthError, classify_token_error},
    collect, constants,
    routes::{action_matches, missing_permissions},
    rules::{self, essential_eight},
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
    resource_graph: HashMap<String, Result<Value, SourceError>>,
    graph_bodies: Mutex<Vec<Value>>,
}

impl MockFetch {
    fn new() -> Self {
        Self {
            gets: HashMap::new(),
            resource_graph: HashMap::new(),
            graph_bodies: Mutex::new(Vec::new()),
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
}

impl Fetch for MockFetch {
    async fn get(&self, url: String) -> Result<Value, SourceError> {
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

fn configured_params() -> Parameters {
    Parameters {
        approved_backup_admin_principals: Some(vec![ADMIN_PRINCIPAL.to_owned()]),
        required_machine_config_packages: Some(vec![
            "e8-app-control".to_owned(),
            "e8-windows-hardening".to_owned(),
        ]),
        supported_vm_os_releases: Some(vec![
            "windows server 2025".to_owned(),
            "windows server 2022".to_owned(),
            "ubuntu 24.04".to_owned(),
        ]),
        backup_min_retention_days: Some(30),
        backup_max_age_hours: Some(24),
        backup_restore_test_interval_days: Some(30),
        backup_job_history_days: Some(30),
        backup_required_redundancy: Some(vec!["GeoRedundant".to_owned()]),
        backup_soft_delete_min_days: Some(14),
        require_backup_mua: false,
        supported_online_runtimes: Some(vec!["node|22-lts".to_owned(), "aks:1.34".to_owned()]),
        ..Parameters::default()
    }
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
        json!([]),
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
            "properties": { "currentKubernetesVersion": "1.34.1" }
        }]),
    );
    mock
}

async fn evaluate_all(
    mock: &MockFetch,
    params: &Parameters,
    as_of: DateTime<Utc>,
) -> Vec<CheckResult> {
    let snap = collect::snapshot(mock, SUBSCRIPTION, TENANT, params, as_of).await;
    rules::results(&snap, params, as_of, as_of)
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

    let defaults = Parameters::default();
    assert!(defaults.approved_backup_admin_principals.is_none());
    assert!(defaults.required_machine_config_packages.is_none());
    assert!(defaults.supported_vm_os_releases.is_none());
    assert!(defaults.backup_min_retention_days.is_none());
    assert!(defaults.backup_max_age_hours.is_none());
    assert!(defaults.backup_restore_test_interval_days.is_none());
    assert!(defaults.backup_job_history_days.is_none());
    assert!(defaults.backup_required_redundancy.is_none());
    assert!(defaults.backup_soft_delete_min_days.is_none());
    assert!(!defaults.require_backup_mua);
    assert!(defaults.supported_online_runtimes.is_none());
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

    // RBAC permission matching: unknown/blank action never grants permission; Reader grants all 22 rules.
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
        ]
        .into_iter()
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect();
        for (k, v) in extra {
            map.insert((*k).to_owned(), (*v).to_owned());
        }
        Config::from_settings(&policy, true, |key| map.get(key).cloned())
    };

    let principals_input = format!(
        " {} , {} , {} ",
        UNAPPROVED_PRINCIPAL.to_uppercase(),
        ADMIN_PRINCIPAL.to_uppercase(),
        UNAPPROVED_PRINCIPAL
    );
    let cfg = read(&[
        ("APPROVED_BACKUP_ADMIN_PRINCIPALS", &principals_input),
        ("MACHINE_CONFIG_PACKAGES", " Pkg-B , pkg-a , PKG-B "),
        (
            "SUPPORTED_VM_OS_RELEASES",
            " Ubuntu 24.04 , Windows Server 2025 , ubuntu 24.04 ",
        ),
        ("BACKUP_MIN_RETENTION_DAYS", "30"),
        ("BACKUP_MAX_AGE_HOURS", "24"),
        ("BACKUP_RESTORE_TEST_INTERVAL_DAYS", "14"),
        ("BACKUP_JOB_HISTORY_DAYS", "30"),
        (
            "BACKUP_REDUNDANCY",
            "zoneredundant, GeoRedundant, georedundant, readaccessgeoredundant, ReadAccessGeoZoneRedundant",
        ),
        ("BACKUP_SOFT_DELETE_MIN_DAYS", "14"),
        ("REQUIRE_BACKUP_MUA", "true"),
        (
            "SUPPORTED_ONLINE_RUNTIMES",
            " NODE|22-lts , AKS:1.34 , node|22-lts ",
        ),
    ])
    .unwrap()
    .unwrap();

    assert_eq!(
        cfg.parameters.approved_backup_admin_principals,
        Some(vec![
            ADMIN_PRINCIPAL.to_owned(),
            UNAPPROVED_PRINCIPAL.to_owned()
        ])
    );
    assert_eq!(
        cfg.parameters.required_machine_config_packages,
        Some(vec!["pkg-a".to_owned(), "pkg-b".to_owned()])
    );
    assert_eq!(
        cfg.parameters.supported_vm_os_releases,
        Some(vec![
            "ubuntu 24.04".to_owned(),
            "windows server 2025".to_owned()
        ])
    );
    assert_eq!(cfg.parameters.backup_min_retention_days, Some(30));
    assert_eq!(cfg.parameters.backup_max_age_hours, Some(24));
    assert_eq!(cfg.parameters.backup_restore_test_interval_days, Some(14));
    assert_eq!(cfg.parameters.backup_job_history_days, Some(30));
    assert_eq!(
        cfg.parameters.backup_required_redundancy,
        Some(vec![
            "GeoRedundant".to_owned(),
            "ReadAccessGeoRedundant".to_owned(),
            "ReadAccessGeoZoneRedundant".to_owned(),
            "ZoneRedundant".to_owned()
        ])
    );
    assert_eq!(cfg.parameters.backup_soft_delete_min_days, Some(14));
    assert!(cfg.parameters.require_backup_mua);
    assert_eq!(
        cfg.parameters.supported_online_runtimes,
        Some(vec!["aks:1.34".to_owned(), "node|22-lts".to_owned()])
    );

    // Invalid numeric, GUID, empty list and enum values are rejected.
    for (key, bad) in [
        ("APPROVED_BACKUP_ADMIN_PRINCIPALS", ","),
        ("APPROVED_BACKUP_ADMIN_PRINCIPALS", "   "),
        ("APPROVED_BACKUP_ADMIN_PRINCIPALS", "not-a-guid"),
        ("BACKUP_MIN_RETENTION_DAYS", "0"),
        ("BACKUP_MAX_AGE_HOURS", "not-a-number"),
        ("BACKUP_RESTORE_TEST_INTERVAL_DAYS", "0"),
        ("BACKUP_JOB_HISTORY_DAYS", "0"),
        ("BACKUP_SOFT_DELETE_MIN_DAYS", "0"),
        ("BACKUP_REDUNDANCY", "LocallyRedundant"),
        ("REQUIRE_BACKUP_MUA", "maybe"),
    ] {
        assert!(read(&[(key, bad)]).is_err(), "{key}={bad} must be refused");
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
    assert_eq!(rules::RULES.len(), 22);
    assert_eq!(rules::CATALOG.len(), 22);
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

    // INSUFFICIENT when supported_vm_os_releases is unset (default).
    let mock = compliant_mock(now);
    let res = evaluate_all(&mock, &Parameters::default(), now).await;
    assert_eq!(
        find_rule(&res, essential_eight::VM_OS_VERSION_AND_EOL).outcome(),
        Outcome::InsufficientEvidence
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
    let longer_interval = Parameters {
        backup_restore_test_interval_days: Some(90),
        backup_job_history_days: Some(30),
        ..configured_params()
    };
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

    // PASS with default parameters (no operator numbers needed for ISM-1708).
    let mock = compliant_mock(now);
    let res = evaluate_all(&mock, &Parameters::default(), now).await;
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
    let mua_params = Parameters {
        require_backup_mua: true,
        ..Parameters::default()
    };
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

    // INSUFFICIENT when App Service / AKS exist and supported_online_runtimes is unset.
    let mock = compliant_mock(now);
    let res = evaluate_all(&mock, &Parameters::default(), now).await;
    assert_eq!(
        find_rule(&res, essential_eight::UNSUPPORTED_ONLINE_SERVICE_RUNTIMES).outcome(),
        Outcome::InsufficientEvidence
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

    // FAIL when AKS runs an unsupported Kubernetes version.
    let mut mock = compliant_mock(now);
    mock.list(
        "Microsoft.ContainerService/managedClusters",
        collect::AKS_API,
        json!([{ "id": AKS_ID, "name": "nw-aks", "properties": { "currentKubernetesVersion": "1.28.9" } }]),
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

    // Defect #5b: loose prefixes ("ubuntu 2", "22") must NOT match "Ubuntu 20.04" or "Windows Server 2022".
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
    let loose_params = Parameters {
        supported_vm_os_releases: Some(vec!["ubuntu 2".to_owned(), "22".to_owned()]),
        ..configured_params()
    };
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
        parameters: configured_params(),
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
    let multi_rt_params = Parameters {
        supported_online_runtimes: Some(vec![
            "php:8.3".to_owned(),
            "node:22-lts".to_owned(),
            "aks:1.34".to_owned(),
        ]),
        ..configured_params()
    };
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

    // 2. Windows App Service running EOL Java 8 must Fail even when dotnet:v4.0 is allowlisted.
    let dotnet_params = Parameters {
        supported_online_runtimes: Some(vec!["dotnet:v4.0".to_owned(), "aks:1.34".to_owned()]),
        ..configured_params()
    };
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
                "javaVersion": "1.8"
            }
        })),
    );
    let res = evaluate_all(&mock, &dotnet_params, now).await;
    assert_eq!(
        find_rule(&res, essential_eight::UNSUPPORTED_ONLINE_SERVICE_RUNTIMES).outcome(),
        Outcome::Failed,
        "Windows App Service running EOL javaVersion 1.8 must fail"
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

    // 4. AKS cluster with supported control plane 1.34.1 and EOL node pool 1.28.9 must Fail.
    let mut mock = compliant_mock(now);
    mock.list(
        "Microsoft.ContainerService/managedClusters",
        collect::AKS_API,
        json!([{
            "id": AKS_ID,
            "name": "nw-aks",
            "properties": {
                "currentKubernetesVersion": "1.34.1",
                "agentPoolProfiles": [
                    { "name": "system", "currentOrchestratorVersion": "1.34.1" },
                    { "name": "legacy", "currentOrchestratorVersion": "1.28.9" }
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
    let mua_params = Parameters {
        require_backup_mua: true,
        ..configured_params()
    };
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
