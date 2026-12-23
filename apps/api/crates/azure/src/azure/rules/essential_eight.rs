//! The 11 Azure Essential Eight rules (IAN-387 part 2, updated for per-workspace test settings in
//! IAN-441), ranked by ISM controls covered.
//!
//! Every SLA and scan interval comes from `super::super::constants` citing its ISM control ID.
//! Where an ISM control gives no number or requires an organisation-specific list (backup admin
//! principals, custom Machine Configuration package names, supported OS/runtime lifecycle lists,
//! backup retention/freshness, restore-test interval, vault redundancy/soft-delete days, or
//! Multi-User Authorization), the parameter is a per-workspace test setting starting unset
//! (`default: None`), and the rule returns `InsufficientEvidence` naming the setting and its
//! Settings page until configured. Every `@2` rule records its settings and judged inputs so
//! offline replay verifies the exact recorded outcome through [`JUDGES`].

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use chrono::{DateTime, Duration, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::PgConnection;

use super::{Evaluation, PRICINGS_READ, properties, rule, version};
#[cfg(any(test, feature = "test-support"))]
use crate::test_settings::Value as SettingValue;
use crate::{
    azure::{
        collect::{Snapshot, normalize_arm_id, resource_name},
        constants,
        groups::{GroupMemberKind, GroupResolutionError},
        routes::action_matches,
        source::{Listing, SourceError},
        valid_guid,
    },
    connector_contract::{
        Outcome, RuleIdentity,
        catalog::CatalogRule,
        portable::{Judge, Judged},
    },
    lifecycle_catalog::{
        self, CurrencyDecision, CurrencyProvenance, CurrencyStatus, DecisionProvenance,
        LifecycleDecision, ReleaseCurrency, SupportStatus,
    },
    test_settings::{
        self, Bounds, Control, Kind, MAX_DAYS, Parameter, ParameterInput,
        RELEASE_CURRENCY_OVERRIDES_KEY, RuleParameterInput, RuleParameters,
        SUPPORT_DATE_OVERRIDES_KEY, Settings, State,
    },
};

const ASSESSMENTS_READ: &str = "Microsoft.Security/assessments/read";
const SUB_ASSESSMENTS_READ: &str = "Microsoft.Security/assessments/subAssessments/read";
const RESOURCE_GRAPH_READ: &str = "Microsoft.ResourceGraph/resources/read";
const VIRTUAL_MACHINES_READ: &str = "Microsoft.Compute/virtualMachines/read";
const VM_INSTANCE_VIEW_READ: &str = "Microsoft.Compute/virtualMachines/instanceView/read";
const VM_PATCH_RESULTS_READ: &str =
    "Microsoft.Compute/virtualMachines/patchAssessmentResults/latest/read";
const VM_SOFTWARE_PATCHES_READ: &str =
    "Microsoft.Compute/virtualMachines/patchAssessmentResults/latest/softwarePatches/read";
const NETWORK_INTERFACES_READ: &str = "Microsoft.Network/networkInterfaces/read";
const PUBLIC_IPS_READ: &str = "Microsoft.Network/publicIPAddresses/read";
const LOAD_BALANCERS_READ: &str = "Microsoft.Network/loadBalancers/read";
const APPLICATION_GATEWAYS_READ: &str = "Microsoft.Network/applicationGateways/read";
const RECOVERY_VAULTS_READ: &str = "Microsoft.RecoveryServices/Vaults/read";
const RECOVERY_POLICIES_READ: &str = "Microsoft.RecoveryServices/Vaults/backupPolicies/read";
const RECOVERY_PROTECTED_ITEMS_READ: &str =
    "Microsoft.RecoveryServices/Vaults/backupProtectedItems/read";
const RECOVERY_BACKUP_JOBS_READ: &str = "Microsoft.RecoveryServices/Vaults/backupJobs/read";
const RECOVERY_GUARD_PROXIES_READ: &str =
    "Microsoft.RecoveryServices/Vaults/backupResourceGuardProxies/read";
const RECOVERY_BACKUP_STORAGE_CONFIG_READ: &str =
    "Microsoft.RecoveryServices/Vaults/backupstorageconfig/read";
const DATA_PROTECTION_VAULTS_READ: &str = "Microsoft.DataProtection/backupVaults/read";
const DATA_PROTECTION_POLICIES_READ: &str =
    "Microsoft.DataProtection/backupVaults/backupPolicies/read";
const DATA_PROTECTION_INSTANCES_READ: &str =
    "Microsoft.DataProtection/backupVaults/backupInstances/read";
const DATA_PROTECTION_JOBS_READ: &str = "Microsoft.DataProtection/backupVaults/backupJobs/read";
const DATA_PROTECTION_GUARD_PROXIES_READ: &str =
    "Microsoft.DataProtection/backupVaults/backupResourceGuardProxies/read";
const ROLE_ASSIGNMENTS_READ: &str = "Microsoft.Authorization/roleAssignments/read";
const ROLE_DEFINITIONS_READ: &str = "Microsoft.Authorization/roleDefinitions/read";
const GUEST_CONFIG_READ: &str = "Microsoft.GuestConfiguration/guestConfigurationAssignments/read";
const MONITOR_DCR_READ: &str = "Microsoft.Insights/dataCollectionRules/read";
const MONITOR_DCRA_READ: &str = "Microsoft.Insights/dataCollectionRuleAssociations/read";
const WEB_SITES_READ: &str = "Microsoft.Web/sites/read";
const WEB_SITES_CONFIG_READ: &str = "Microsoft.Web/sites/config/read";
const AKS_CLUSTERS_READ: &str = "Microsoft.ContainerService/managedClusters/read";

pub const DEFENDER_VULNERABILITY_SLA: RuleIdentity = rule(
    "azure-defender-vulnerability-sla",
    "azure-defender-vulnerability-sla@1",
    &[
        PRICINGS_READ,
        ASSESSMENTS_READ,
        SUB_ASSESSMENTS_READ,
        RESOURCE_GRAPH_READ,
        VIRTUAL_MACHINES_READ,
        VM_PATCH_RESULTS_READ,
        VM_SOFTWARE_PATCHES_READ,
        NETWORK_INTERFACES_READ,
        PUBLIC_IPS_READ,
        LOAD_BALANCERS_READ,
        APPLICATION_GATEWAYS_READ,
    ],
    "Defender vulnerability remediation SLA",
    "Patchable vulnerabilities and pending OS updates on Azure workloads stay within ISM remediation timeframes (48 hours critical or exploited, 14 days non-critical online/internet-facing, 30 days other internal).",
);

pub const BACKUP_VAULT_RBAC_CONTROLS: RuleIdentity = rule(
    "azure-backup-vault-rbac-controls",
    "azure-backup-vault-rbac-controls@2",
    &[
        RECOVERY_VAULTS_READ,
        DATA_PROTECTION_VAULTS_READ,
        ROLE_ASSIGNMENTS_READ,
        ROLE_DEFINITIONS_READ,
    ],
    "Backup vault RBAC access controls",
    "Only approved backup administrator principals hold direct or inherited backup access, restore, modify or delete roles on Azure Backup vaults.",
);

pub const BACKUP_VAULT_RBAC_CONTROLS_V1: RuleIdentity = RuleIdentity {
    version: "azure-backup-vault-rbac-controls@1",
    ..BACKUP_VAULT_RBAC_CONTROLS
};

pub const MACHINE_CONFIG_WINDOWS_HARDENING: RuleIdentity = rule(
    "azure-machine-config-windows-hardening",
    "azure-machine-config-windows-hardening@2",
    &[GUEST_CONFIG_READ, VIRTUAL_MACHINES_READ],
    "Machine Configuration hardening compliance",
    "Every Windows Azure VM reports Compliant for the operator's required application control and Windows hardening Machine Configuration packages.",
);

pub const MACHINE_CONFIG_WINDOWS_HARDENING_V1: RuleIdentity = RuleIdentity {
    version: "azure-machine-config-windows-hardening@1",
    ..MACHINE_CONFIG_WINDOWS_HARDENING
};

pub const DEFENDER_VULNERABILITY_SCANNING_COVERAGE: RuleIdentity = rule(
    "azure-defender-vulnerability-scanning-coverage",
    "azure-defender-vulnerability-scanning-coverage@1",
    &[
        PRICINGS_READ,
        ASSESSMENTS_READ,
        RESOURCE_GRAPH_READ,
        VIRTUAL_MACHINES_READ,
        VM_PATCH_RESULTS_READ,
        NETWORK_INTERFACES_READ,
        PUBLIC_IPS_READ,
        LOAD_BALANCERS_READ,
        APPLICATION_GATEWAYS_READ,
    ],
    "Defender vulnerability scanning coverage",
    "Azure online services and internet-facing VMs are scanned for vulnerabilities at least daily (24 hours), and internal workloads at least fortnightly (14 days).",
);

pub const MONITOR_DCR_WINDOWS_EVENT_LOGGING: RuleIdentity = rule(
    "azure-monitor-dcr-windows-event-logging",
    "azure-monitor-dcr-windows-event-logging@1",
    &[MONITOR_DCR_READ, MONITOR_DCRA_READ, VIRTUAL_MACHINES_READ],
    "Azure Monitor DCR Windows security logging",
    "Every Windows Azure VM is linked to an Azure Monitor Data Collection Rule forwarding application control (allowed and blocked), PowerShell Operational and Security process creation events to Log Analytics.",
);

pub const VM_OS_VERSION_AND_EOL: RuleIdentity = rule(
    "azure-vm-os-version-and-eol",
    "azure-vm-os-version-and-eol@3",
    &[VIRTUAL_MACHINES_READ, VM_INSTANCE_VIEW_READ],
    "Azure VM vendor-supported operating systems",
    "Every Azure VM runs a vendor-supported operating system according to the shipped lifecycle catalog and any per-workspace support-date overrides.",
);

pub const VM_OS_VERSION_AND_EOL_V2: RuleIdentity = RuleIdentity {
    version: "azure-vm-os-version-and-eol@2",
    title: "Azure VM OS release and support lifecycle",
    statement: "Every Azure VM runs a supported operating system within the latest or previous vendor release (N or N-1).",
    ..VM_OS_VERSION_AND_EOL
};

pub const VM_OS_VERSION_AND_EOL_V1: RuleIdentity = RuleIdentity {
    version: "azure-vm-os-version-and-eol@1",
    ..VM_OS_VERSION_AND_EOL_V2
};

pub const VM_OS_RELEASE_CURRENCY: RuleIdentity = rule(
    "azure-vm-os-release-currency",
    "azure-vm-os-release-currency@1",
    &[VIRTUAL_MACHINES_READ, VM_INSTANCE_VIEW_READ],
    "Azure VM latest or previous operating system releases",
    "Every Azure VM runs the latest or previous (N or N-1) operating system release according to the shipped lifecycle catalog and any per-workspace release-currency overrides.",
);

pub const BACKUP_COVERAGE_AND_JOBS: RuleIdentity = rule(
    "azure-backup-coverage-and-jobs",
    "azure-backup-coverage-and-jobs@2",
    &[
        RECOVERY_VAULTS_READ,
        RECOVERY_POLICIES_READ,
        RECOVERY_PROTECTED_ITEMS_READ,
        DATA_PROTECTION_VAULTS_READ,
        DATA_PROTECTION_POLICIES_READ,
        DATA_PROTECTION_INSTANCES_READ,
        DATA_PROTECTION_JOBS_READ,
        VIRTUAL_MACHINES_READ,
    ],
    "Azure Backup coverage, retention and freshness",
    "Every in-scope Azure workload has active backup protection with configured retention meeting the operator minimum and a recent successful backup within the maximum age.",
);

pub const BACKUP_COVERAGE_AND_JOBS_V1: RuleIdentity = RuleIdentity {
    version: "azure-backup-coverage-and-jobs@1",
    ..BACKUP_COVERAGE_AND_JOBS
};

pub const BACKUP_RESTORE_JOBS: RuleIdentity = rule(
    "azure-backup-restore-jobs",
    "azure-backup-restore-jobs@2",
    &[
        RECOVERY_VAULTS_READ,
        RECOVERY_PROTECTED_ITEMS_READ,
        RECOVERY_BACKUP_JOBS_READ,
        DATA_PROTECTION_VAULTS_READ,
        DATA_PROTECTION_INSTANCES_READ,
        DATA_PROTECTION_JOBS_READ,
    ],
    "Azure Backup restore testing jobs",
    "Every active Azure Backup vault has a newest Restore job within the operator's restore-test interval that completed successfully.",
);

pub const BACKUP_RESTORE_JOBS_V1: RuleIdentity = RuleIdentity {
    version: "azure-backup-restore-jobs@1",
    ..BACKUP_RESTORE_JOBS
};

pub const BACKUP_VAULT_IMMUTABILITY_LOCK: RuleIdentity = rule(
    "azure-backup-vault-immutability-lock",
    "azure-backup-vault-immutability-lock@2",
    &[
        RECOVERY_VAULTS_READ,
        RECOVERY_GUARD_PROXIES_READ,
        DATA_PROTECTION_VAULTS_READ,
        DATA_PROTECTION_GUARD_PROXIES_READ,
    ],
    "Backup vault immutability lock",
    "Every Azure Backup vault has irreversible Locked immutability and Always-On soft delete preventing backup administrators from modifying or deleting backups during retention.",
);

pub const BACKUP_VAULT_IMMUTABILITY_LOCK_V1: RuleIdentity = RuleIdentity {
    version: "azure-backup-vault-immutability-lock@1",
    ..BACKUP_VAULT_IMMUTABILITY_LOCK
};

pub const BACKUP_VAULT_SECURITY_AND_RESILIENCE: RuleIdentity = rule(
    "azure-backup-vault-security-and-resilience",
    "azure-backup-vault-security-and-resilience@2",
    &[
        RECOVERY_VAULTS_READ,
        RECOVERY_BACKUP_STORAGE_CONFIG_READ,
        DATA_PROTECTION_VAULTS_READ,
    ],
    "Backup vault security and resilience",
    "Every Azure Backup vault uses the required storage redundancy, Cross-Region Restore where geo-redundant, soft delete meeting minimum retention days and enabled immutability.",
);

pub const BACKUP_VAULT_SECURITY_AND_RESILIENCE_V1: RuleIdentity = RuleIdentity {
    version: "azure-backup-vault-security-and-resilience@1",
    ..BACKUP_VAULT_SECURITY_AND_RESILIENCE
};

pub const UNSUPPORTED_ONLINE_SERVICE_RUNTIMES: RuleIdentity = rule(
    "azure-unsupported-online-service-runtimes",
    "azure-unsupported-online-service-runtimes@3",
    &[
        WEB_SITES_READ,
        WEB_SITES_CONFIG_READ,
        AKS_CLUSTERS_READ,
        ASSESSMENTS_READ,
    ],
    "Supported online service runtimes",
    "No Azure App Service web app or AKS cluster runs a runtime stack or Kubernetes version past its vendor end-of-support date in the shipped lifecycle catalog or workspace overrides, and no Defender end-of-support assessment is unhealthy.",
);

pub const UNSUPPORTED_ONLINE_SERVICE_RUNTIMES_V2: RuleIdentity = RuleIdentity {
    version: "azure-unsupported-online-service-runtimes@2",
    statement: "No Azure App Service web app or AKS cluster runs a vendor-unsupported runtime stack or Kubernetes version, and no Defender end-of-support assessment is unhealthy.",
    ..UNSUPPORTED_ONLINE_SERVICE_RUNTIMES
};

pub const UNSUPPORTED_ONLINE_SERVICE_RUNTIMES_V1: RuleIdentity = RuleIdentity {
    version: "azure-unsupported-online-service-runtimes@1",
    ..UNSUPPORTED_ONLINE_SERVICE_RUNTIMES_V2
};

/// The 12 Azure Essential Eight rules in ranked order (by ISM controls covered).
pub const RULES: [RuleIdentity; 12] = [
    DEFENDER_VULNERABILITY_SLA,
    BACKUP_VAULT_RBAC_CONTROLS,
    MACHINE_CONFIG_WINDOWS_HARDENING,
    DEFENDER_VULNERABILITY_SCANNING_COVERAGE,
    MONITOR_DCR_WINDOWS_EVENT_LOGGING,
    VM_OS_VERSION_AND_EOL,
    VM_OS_RELEASE_CURRENCY,
    BACKUP_COVERAGE_AND_JOBS,
    BACKUP_RESTORE_JOBS,
    BACKUP_VAULT_IMMUTABILITY_LOCK,
    BACKUP_VAULT_SECURITY_AND_RESILIENCE,
    UNSUPPORTED_ONLINE_SERVICE_RUNTIMES,
];

/// Historical `@1` versions of the 8 parameterized Azure Essential Eight rules, kept replayable
/// for records stored before per-workspace test settings (`@2`).
pub const V1_RULES: [RuleIdentity; 8] = [
    BACKUP_VAULT_RBAC_CONTROLS_V1,
    MACHINE_CONFIG_WINDOWS_HARDENING_V1,
    VM_OS_VERSION_AND_EOL_V1,
    BACKUP_COVERAGE_AND_JOBS_V1,
    BACKUP_RESTORE_JOBS_V1,
    BACKUP_VAULT_IMMUTABILITY_LOCK_V1,
    BACKUP_VAULT_SECURITY_AND_RESILIENCE_V1,
    UNSUPPORTED_ONLINE_SERVICE_RUNTIMES_V1,
];

/// Historical `@2` versions of Azure lifecycle rules replaced by `@3` shipped-catalog evaluation,
/// kept replayable alongside [`V1_RULES`] via [`HISTORICAL_JUDGES`].
pub const V2_RULES: [RuleIdentity; 2] = [
    VM_OS_VERSION_AND_EOL_V2,
    UNSUPPORTED_ONLINE_SERVICE_RUNTIMES_V2,
];

pub const CATALOG_DEFENDER_VULNERABILITY_SLA: CatalogRule = CatalogRule {
    rule: DEFENDER_VULNERABILITY_SLA,
    resource_scope: "Microsoft Defender for Cloud sub-assessments and Azure Update Manager pending OS patches across each configured subscription.",
    how_to_fix: "Remediate overdue vulnerabilities and pending OS updates within the ISM timeframes (48 hours for critical or exploited findings, 14 days for non-critical online/internet-facing workloads, 30 days for other internal workloads). When evidence is insufficient, enable Defender for Servers P2/AgentlessVmScanning or Update Manager periodic assessment on every VM and verify the identity has Reader on the subscription.",
    versions: &[version(
        DEFENDER_VULNERABILITY_SLA,
        "Reads Defender for Cloud pricing plans, vulnerability assessments, Unhealthy patchable vulnerability sub-assessments, Azure Update Manager pending software patches and patch assessments via Resource Graph, and VM network interfaces, public IPs, Load Balancers and Application Gateways to distinguish internet-facing from internal workloads. Compares finding age against ISM SLAs: 48 hours for critical or exploited findings where Defender carries exploitability metadata (ISM-1876, ISM-1877, ISM-1696), 14 days for non-critical online or internet-facing (ISM-1690, ISM-1694), and 30 days for internal applications and OS updates (ISM-1693, ISM-1695, ISM-1902).",
        "Every VM has active vulnerability scanning or Update Manager assessment coverage and zero Unhealthy patchable findings or pending OS patches exceed their ISM timeframe.",
        "At least one Unhealthy patchable finding or pending OS patch exceeds its ISM timeframe.",
        "No active vulnerability scanner or Update Manager coverage exists for one or more VMs, a pending patch lacks a published timestamp (such as Linux Update Manager records with null publishedDateTime), or a subscription read failed with missing permission, expired token or pagination gap.",
    )],
};

pub const CATALOG_BACKUP_VAULT_RBAC_CONTROLS: CatalogRule = CatalogRule {
    rule: BACKUP_VAULT_RBAC_CONTROLS,
    resource_scope: "Direct and inherited Azure RBAC role assignments on Recovery Services and Data Protection backup vaults in each configured subscription.",
    how_to_fix: "Move backup vaults into a dedicated subscription or remove direct and inherited Owner, Contributor, Backup Contributor, Backup Operator, User Access Administrator and custom backup write/restore roles from principals outside the approved backup administrator list. Configure Approved backup admin principals (approved_backup_admin_principals) on this test's Settings page (or confirm none). When group-assigned backup vault roles report insufficient evidence, connect Microsoft Entra ID for the same workspace and tenant (with GroupMember.ReadBasic.All) so group members can be resolved.",
    versions: &[
        version(
            BACKUP_VAULT_RBAC_CONTROLS,
            "Lists Recovery Services and Data Protection backup vaults, reads direct and inherited role assignments at each vault scope ($filter=atScope()) and resolves custom role definitions. When Microsoft Entra ID is connected for the workspace and tenant, group-assigned backup vault roles are resolved to their transitive members through the Entra ID connector and judged against the workspace's Approved backup admin principals (approved_backup_admin_principals) setting. Checks that no unapproved principal holds backup access, restore, modify or delete privileges, and records the settings and judged inputs for offline replay.",
            "Every principal holding a direct or inherited backup-access, restore, modify or delete role on an in-scope vault — including every transitive member of an assigned group resolved through Microsoft Entra ID — is listed in Approved backup admin principals (or no privileged roles exist when confirmed none), and no unexpanded group holds such a role.",
            "Any principal outside Approved backup admin principals (directly or via a group resolved through Microsoft Entra ID, or any privileged principal when confirmed none) holds direct or inherited backup-access, restore, modify or delete RBAC privileges on a vault.",
            "Approved backup admin principals (approved_backup_admin_principals) is not set on this test's Settings page, a backup-access or modify role is assigned to a ForeignGroup or to a Group without Microsoft Entra ID connected for the same workspace and tenant (or whose members could not be read from Entra ID, naming why), a custom role definition could not be resolved, or a subscription/vault read failed.",
        ),
        version(
            BACKUP_VAULT_RBAC_CONTROLS_V1,
            "Lists Recovery Services and Data Protection backup vaults, reads direct and inherited role assignments at each vault scope ($filter=atScope()) and resolves custom role definitions. When Microsoft Entra ID is connected for the workspace and tenant, group-assigned backup vault roles are resolved to their transitive members through the Entra ID connector and judged against approvedBackupAdminPrincipals. Checks that no unapproved principal holds backup access, restore, modify or delete privileges.",
            "Every principal holding a direct or inherited backup-access, restore, modify or delete role on an in-scope vault — including every transitive member of an assigned group resolved through Microsoft Entra ID — is listed in approvedBackupAdminPrincipals, and no unexpanded group holds such a role.",
            "Any principal outside approvedBackupAdminPrincipals (directly or via a group resolved through Microsoft Entra ID) holds direct or inherited backup-access, restore, modify or delete RBAC privileges on a vault.",
            "The approvedBackupAdminPrincipals parameter is not set, a backup-access or modify role is assigned to a ForeignGroup or to a Group without Microsoft Entra ID connected for the same workspace and tenant (or whose members could not be read from Entra ID, naming why), a custom role definition could not be resolved, or a subscription/vault read failed.",
        ),
    ],
};

pub const CATALOG_MACHINE_CONFIG_WINDOWS_HARDENING: CatalogRule = CatalogRule {
    rule: MACHINE_CONFIG_WINDOWS_HARDENING,
    resource_scope: "Azure Machine Configuration (Guest Configuration) assignments on Windows Azure VMs in each configured subscription.",
    how_to_fix: "Assign and remediate the required application control and Windows hardening Machine Configuration packages on every listed Windows VM until every matching assignment reports complianceStatus Compliant. Configure Required Machine Configuration packages (required_machine_config_packages) on this test's Settings page.",
    versions: &[
        version(
            MACHINE_CONFIG_WINDOWS_HARDENING,
            "Lists Windows Azure VMs and Guest Configuration assignments, and checks that every Windows VM has each workspace-configured Required Machine Configuration package (required_machine_config_packages) assigned with all matching assignments reporting complianceStatus Compliant. Records the settings and judged inputs for offline replay.",
            "Every Windows Azure VM has every required Machine Configuration package assigned and all matching assignments reporting Compliant.",
            "At least one Windows VM is missing a required Machine Configuration package or has any matching assignment reporting NonCompliant.",
            "Required Machine Configuration packages (required_machine_config_packages) is unset or set to none on this test's Settings page, a matching assignment reports Pending or an unknown status, or a listing could not be read in full.",
        ),
        version(
            MACHINE_CONFIG_WINDOWS_HARDENING_V1,
            "Lists Windows Azure VMs and Guest Configuration assignments, and checks that every Windows VM has each operator-configured Machine Configuration package assigned with all matching assignments reporting complianceStatus Compliant.",
            "Every Windows Azure VM has every required Machine Configuration package assigned and all matching assignments reporting Compliant.",
            "At least one Windows VM is missing a required Machine Configuration package or has any matching assignment reporting NonCompliant.",
            "The requiredMachineConfigPackages parameter is not set, a matching assignment reports Pending or an unknown status, or a listing could not be read in full.",
        ),
    ],
};

pub const CATALOG_DEFENDER_VULNERABILITY_SCANNING_COVERAGE: CatalogRule = CatalogRule {
    rule: DEFENDER_VULNERABILITY_SCANNING_COVERAGE,
    resource_scope: "Defender for Cloud pricing plans, vulnerability assessment recommendations and Update Manager patch assessment history across each configured subscription.",
    how_to_fix: "Enable Defender for Servers/Containers/CSPM vulnerability assessment and/or Azure Update Manager periodic assessment so internet-facing workloads are scanned at least every 24 hours and internal workloads at least every 14 days.",
    versions: &[version(
        DEFENDER_VULNERABILITY_SCANNING_COVERAGE,
        "Reads Defender pricing plans and vulnerability-assessment coverage recommendations, VM network interfaces, and Update Manager latest patch assessment timestamps via Resource Graph. Verifies daily (24-hour) scanning for online/internet-facing workloads (ISM-1698, ISM-1701) and fortnightly (14-day) scanning for internal workloads (ISM-1700, ISM-1702).",
        "Applicable Defender vulnerability scanning plans and recommendations are Healthy and every VM has active Defender vulnerability assessment or an Update Manager scan within its ISM cadence (24 hours internet-facing, 14 days internal).",
        "A vulnerability assessment coverage recommendation is Unhealthy, a vulnerability assessment extension is disabled, or a VM lacks an active scanner within its required cadence.",
        "All Defender vulnerability plans are on the Free tier with no Update Manager assessment records present, or a required ARM or Resource Graph listing could not be read in full.",
    )],
};

pub const CATALOG_MONITOR_DCR_WINDOWS_EVENT_LOGGING: CatalogRule = CatalogRule {
    rule: MONITOR_DCR_WINDOWS_EVENT_LOGGING,
    resource_scope: "Azure Monitor Data Collection Rules (local and cross-subscription) and VM associations for Windows VMs in each configured subscription.",
    how_to_fix: "Associate every Windows VM with a Data Collection Rule routing the channels of the application control technology in use (CodeIntegrity/Operational for App Control for Business, or AppLocker EXE/DLL, MSI/Script and Packaged app-Execution for AppLocker — covering both allowed and blocked events), Microsoft-Windows-PowerShell/Operational (Event IDs 4103 and 4104), Security process creation (Event ID 4688), and a text-log data source (`dataSources.logFiles`) for PowerShell transcripts to a Log Analytics workspace. For DCRs hosted in another subscription, grant `Microsoft.Insights/dataCollectionRules/read` on that subscription or DCR.",
    versions: &[version(
        MONITOR_DCR_WINDOWS_EVENT_LOGGING,
        "Reads Azure Monitor Data Collection Rules (following VM associations to cross-subscription DCRs when readable) and checks that routed windowsEventLogs xPathQueries collect allowed and blocked application control events for either WDAC (`CodeIntegrity/Operational`) or AppLocker (all three AppLocker execution channels) (ISM-1660), PowerShell Operational 4103 and 4104 events (ISM-1623), Security process creation 4688 events (ISM-1889), and routed `dataSources.logFiles` PowerShell transcripts into Log Analytics.",
        "Every Windows VM is associated with a Data Collection Rule forwarding a complete application control channel set (allowed and blocked events), PowerShell Operational 4103/4104, PowerShell transcript log files and Security 4688 events to a Log Analytics workspace.",
        "A Windows VM has no Data Collection Rule association, lacks both a complete WDAC and complete AppLocker channel set, filters a configured application control channel to blocked-only or allowed-only events, omits PowerShell 4103/4104 or Security 4688, or lacks a Log Analytics destination.",
        "PowerShell Operational event logs are forwarded but file-based PowerShell transcription forwarding (`dataSources.logFiles`) cannot be confirmed, an associated Data Collection Rule (including in another subscription) could not be read, or a listing could not be read in full.",
    )],
};

pub const CATALOG_VM_OS_VERSION_AND_EOL: CatalogRule = CatalogRule {
    rule: VM_OS_VERSION_AND_EOL,
    resource_scope: "Virtual machines and their guest OS instance views in each configured subscription.",
    how_to_fix: "Upgrade or replace listed VMs running operating systems past their vendor end-of-support date, ensure running VM guest agents report OS metadata, or configure OS support-date overrides (support_date_overrides) on this test's Settings page for extended support agreements.",
    versions: &[
        version(
            VM_OS_VERSION_AND_EOL,
            "Reads each Azure VM's instanceView osName and osVersion (falling back to storageProfile.imageReference when deallocated, and detecting Ubuntu Pro Marketplace images) and evaluates them against the shipped vendor lifecycle catalog and optional per-workspace OS support-date overrides (support_date_overrides) on this test's Settings page, recording which source decided each VM (ISM-1501). Records the settings and judged inputs for offline replay.",
            "Every Azure VM reports an operating system whose end-of-support date (from the shipped lifecycle catalog or a workspace override) is on or after the run's UTC date.",
            "At least one Azure VM runs an operating system whose end-of-support date (from the shipped lifecycle catalog or a workspace override) is earlier than the run's UTC date.",
            "A running VM guest agent does not report osName/osVersion, a deallocated VM has no imageReference, a VM runs an OS with no published vendor end-of-support date (such as Azure Linux 3.0 or Flatcar without an override) or an unmapped OS, or Compute reads failed.",
        ),
        version(
            VM_OS_VERSION_AND_EOL_V2,
            "Reads each Azure VM's instanceView osName and osVersion (falling back to storageProfile.imageReference when deallocated) and checks them against the workspace's Supported VM OS releases (supported_vm_os_releases) setting (ISM-1407, ISM-1501). Records the settings and judged inputs for offline replay.",
            "Every Azure VM reports an operating system matching the configured Supported VM OS releases list.",
            "At least one Azure VM reports a vendor-unsupported operating system or a release outside the configured Supported VM OS releases list.",
            "Supported VM OS releases (supported_vm_os_releases) is unset or set to none on this test's Settings page, a running VM guest agent does not report osName/osVersion with no imageReference, or Compute reads failed.",
        ),
        version(
            VM_OS_VERSION_AND_EOL_V1,
            "Reads each Azure VM's instanceView osName and osVersion (falling back to storageProfile.imageReference when deallocated) and checks them against the operator's supported N / N-1 OS release list (ISM-1407, ISM-1501).",
            "Every Azure VM reports an operating system matching the configured supported N or N-1 OS release list.",
            "At least one Azure VM reports a vendor-unsupported operating system or a release outside the supported N / N-1 list.",
            "The supportedVmOsReleases parameter is not set, a running VM guest agent does not report osName/osVersion with no imageReference, or Compute reads failed.",
        ),
    ],
};

pub const CATALOG_VM_OS_RELEASE_CURRENCY: CatalogRule = CatalogRule {
    rule: VM_OS_RELEASE_CURRENCY,
    resource_scope: "Virtual machines and their guest OS instance views in each configured subscription.",
    how_to_fix: "Upgrade listed Azure VMs running operating system releases older than the vendor's latest or previous (N or N-1) release, ensure running VM guest agents report OS metadata, or configure OS release-currency overrides (release_currency_overrides) on this test's Settings page.",
    versions: &[version(
        VM_OS_RELEASE_CURRENCY,
        "Reads each Azure VM's instanceView osName and osVersion (falling back to storageProfile.imageReference when deallocated) and evaluates latest or previous (N or N-1) release currency against the shipped lifecycle catalog and optional per-workspace release-currency overrides (release_currency_overrides) on this test's Settings page (ISM-1407). Judged apart from vendor end-of-support dates (ISM-1501) so long-term support releases older than N-1 can pass ISM-1501 while failing ISM-1407.",
        "Every Azure VM runs an operating system classified as latest or previous (N or N-1) by the shipped lifecycle catalog or a workspace override.",
        "At least one Azure VM runs an operating system classified as older than the vendor's latest or previous (N or N-1) release.",
        "A running VM guest agent does not report osName/osVersion, a deallocated VM has no imageReference, a VM runs a rolling OS without discrete N / N-1 tracks (such as Flatcar without an override) or an unmapped OS, or Compute reads failed.",
    )],
};

pub const CATALOG_BACKUP_COVERAGE_AND_JOBS: CatalogRule = CatalogRule {
    rule: BACKUP_COVERAGE_AND_JOBS,
    resource_scope: "Azure VMs, Recovery Services vaults and Data Protection backup vaults (policies, protected items and backup instances) in each configured subscription.",
    how_to_fix: "Protect every listed VM with an Azure Backup policy meeting the required retention period, investigate failed or stale backups, and configure Minimum backup retention (backup_min_retention_days) and Maximum backup age (backup_max_age_hours) on this test's Settings page.",
    versions: &[
        version(
            BACKUP_COVERAGE_AND_JOBS,
            "Lists Azure VMs and all Recovery Services and Data Protection vaults, backup policies, protected items and backup instances. Checks VM coverage, active protection state, lastBackupStatus, lastBackupTime freshness against Maximum backup age (backup_max_age_hours) and policy retention duration against Minimum backup retention (backup_min_retention_days) (ISM-1511). Records the settings and judged inputs for offline replay.",
            "Every VM is protected and every protected item or backup instance has active protection, a successful backup within backup_max_age_hours and policy retention of at least backup_min_retention_days.",
            "A VM has no backup protection, protection is stopped or errored, the latest backup failed or exceeded backup_max_age_hours, or configured retention is below backup_min_retention_days.",
            "Either Minimum backup retention (backup_min_retention_days) or Maximum backup age (backup_max_age_hours) is not set on this test's Settings page (ISM-1511 sets no fixed number), a protected item has no lastBackupTime or unreadable retention policy, or an ARM listing failed.",
        ),
        version(
            BACKUP_COVERAGE_AND_JOBS_V1,
            "Lists Azure VMs and all Recovery Services and Data Protection vaults, backup policies, protected items and backup instances. Checks VM coverage, active protection state, lastBackupStatus, lastBackupTime freshness and policy retention duration (ISM-1511).",
            "Every VM is protected and every protected item or backup instance has active protection, a successful backup within backupMaxAgeHours and policy retention of at least backupMinRetentionDays.",
            "A VM has no backup protection, protection is stopped or errored, the latest backup failed or exceeded backupMaxAgeHours, or configured retention is below backupMinRetentionDays.",
            "Either backupMinRetentionDays or backupMaxAgeHours is not set (ISM-1511 sets no fixed number), a protected item has no lastBackupTime or unreadable retention policy, or an ARM listing failed.",
        ),
    ],
};

pub const CATALOG_BACKUP_RESTORE_JOBS: CatalogRule = CatalogRule {
    rule: BACKUP_RESTORE_JOBS,
    resource_scope: "Restore job history on active Recovery Services and Data Protection backup vaults in each configured subscription.",
    how_to_fix: "Run a disaster recovery restore test on each listed active vault, remediate failed or canceled restore jobs, and configure Restore-testing interval (backup_restore_test_interval_days) and Backup job history window (backup_job_history_days, where vault retention applies) on this test's Settings page.",
    versions: &[
        version(
            BACKUP_RESTORE_JOBS,
            "Lists Restore jobs for every Recovery Services and Data Protection vault that holds protected items and checks that the newest finished Restore job within Restore-testing interval (backup_restore_test_interval_days) succeeded (ISM-1515). Uses Backup job history window (backup_job_history_days) when zero Restore jobs and no older job history are returned. Records the settings and judged inputs for offline replay.",
            "Every active vault has a newest finished Restore job within backup_restore_test_interval_days with status Completed.",
            "An active vault's newest finished Restore job within the interval Failed or was Canceled, or no Restore job exists within an interval proved to sit inside the vault's retained job history.",
            "Restore-testing interval (backup_restore_test_interval_days) is not set on this test's Settings page (ISM-1515 sets no fixed interval), the newest Restore job completed with warnings or an unrecognised status, zero Restore jobs and no older job history were returned while Backup job history window (backup_job_history_days) is unset or shorter than the interval, or an ARM listing failed.",
        ),
        version(
            BACKUP_RESTORE_JOBS_V1,
            "Lists Restore jobs for every Recovery Services and Data Protection vault that holds protected items and checks that the newest finished Restore job within backupRestoreTestIntervalDays succeeded (ISM-1515).",
            "Every active vault has a newest finished Restore job within backupRestoreTestIntervalDays with status Completed.",
            "An active vault's newest finished Restore job within the interval Failed or was Canceled, or no Restore job exists within an interval proved to sit inside the vault's retained job history.",
            "The backupRestoreTestIntervalDays parameter is not set (ISM-1515 sets no fixed interval), the newest Restore job completed with warnings or an unrecognised status, the interval exceeds the vault API's retained job history with zero Restore jobs returned, or an ARM listing failed.",
        ),
    ],
};

pub const CATALOG_BACKUP_VAULT_IMMUTABILITY_LOCK: CatalogRule = CatalogRule {
    rule: BACKUP_VAULT_IMMUTABILITY_LOCK,
    resource_scope: "Recovery Services vaults, Data Protection backup vaults and their Resource Guard proxies in each configured subscription.",
    how_to_fix: "Lock immutability (state Locked) and enable permanent Always-On soft delete on every listed backup vault, attach a Resource Guard proxy when Multi-User Authorization is required, and set Require Multi-User Authorization (require_backup_mua) to true or false on this test's Settings page.",
    versions: &[
        version(
            BACKUP_VAULT_IMMUTABILITY_LOCK,
            "Reads securitySettings.immutabilitySettings.state, softDeleteSettings (softDeleteState on Recovery Services, state on Data Protection) and Resource Guard proxies across all backup vaults, judged with the workspace's Require Multi-User Authorization (require_backup_mua) setting (ISM-1708). Records the settings and judged inputs for offline replay.",
            "Require Multi-User Authorization (require_backup_mua) is set and every Recovery Services and Data Protection backup vault has Locked immutability and permanent Always-On soft delete (plus an active Resource Guard proxy when require_backup_mua is true).",
            "Any vault has Disabled or Unlocked immutability, non-permanent soft delete, or lacks a Resource Guard proxy when Require Multi-User Authorization is true.",
            "No Recovery Services or Data Protection backup vaults exist in the subscription, Require Multi-User Authorization (require_backup_mua) is not set on this test's Settings page while no vault failed immutability or soft delete, securitySettings is omitted, or an ARM listing could not be read in full.",
        ),
        version(
            BACKUP_VAULT_IMMUTABILITY_LOCK_V1,
            "Reads securitySettings.immutabilitySettings.state, softDeleteSettings (softDeleteState on Recovery Services, state on Data Protection) and Resource Guard proxies across all backup vaults (ISM-1708).",
            "Every Recovery Services and Data Protection backup vault has Locked immutability and permanent Always-On soft delete (plus an active Resource Guard proxy when requireBackupMua is enabled).",
            "Any vault has Disabled or Unlocked immutability, non-permanent soft delete, or lacks a Resource Guard proxy when Multi-User Authorization is required.",
            "No Recovery Services or Data Protection backup vaults exist in the subscription, securitySettings is omitted, or an ARM listing could not be read in full.",
        ),
    ],
};

pub const CATALOG_BACKUP_VAULT_SECURITY_AND_RESILIENCE: CatalogRule = CatalogRule {
    rule: BACKUP_VAULT_SECURITY_AND_RESILIENCE,
    resource_scope: "Storage redundancy, Cross-Region Restore, soft delete and immutability settings of Recovery Services and Data Protection backup vaults in each configured subscription.",
    how_to_fix: "Configure GeoRedundant (with Cross-Region Restore enabled) or ZoneRedundant storage, enable soft delete with retention at least the required minimum days and enable immutability on every listed vault. Configure Required backup storage redundancy (backup_required_redundancy) and Minimum soft-delete retention (backup_soft_delete_min_days) on this test's Settings page.",
    versions: &[
        version(
            BACKUP_VAULT_SECURITY_AND_RESILIENCE,
            "Reads storage redundancy, Cross-Region Restore, soft delete state and retention days, and immutability state across all Recovery Services and Data Protection backup vaults, judged against Required backup storage redundancy (backup_required_redundancy) and Minimum soft-delete retention (backup_soft_delete_min_days) (ISM-1811). Records the settings and judged inputs for offline replay.",
            "Every vault meets Required backup storage redundancy (with Cross-Region Restore enabled for GeoRedundant), has soft delete enabled for at least backup_soft_delete_min_days, and has immutability enabled (Unlocked or Locked).",
            "Any vault uses disallowed storage redundancy (such as LocallyRedundant), has Cross-Region Restore disabled on GeoRedundant storage, has soft delete off or below minimum retention days, or has immutability disabled.",
            "No backup vaults exist in the subscription, Required backup storage redundancy (backup_required_redundancy) is unset or set to none or Minimum soft-delete retention (backup_soft_delete_min_days) is unset on this test's Settings page (ISM-1811 sets no fixed tier or day count), vault settings are absent or Invalid, or an ARM listing failed.",
        ),
        version(
            BACKUP_VAULT_SECURITY_AND_RESILIENCE_V1,
            "Reads storage redundancy, Cross-Region Restore, soft delete state and retention days, and immutability state across all Recovery Services and Data Protection backup vaults (ISM-1811).",
            "Every vault meets the operator's required storage redundancy (with Cross-Region Restore enabled for GeoRedundant), has soft delete enabled for at least backupSoftDeleteMinDays, and has immutability enabled (Unlocked or Locked).",
            "Any vault uses disallowed storage redundancy (such as LocallyRedundant), has Cross-Region Restore disabled on GeoRedundant storage, has soft delete off or below minimum retention days, or has immutability disabled.",
            "No backup vaults exist in the subscription, backupRequiredRedundancy or backupSoftDeleteMinDays is not set (ISM-1811 sets no fixed tier or day count), vault settings are absent or Invalid, or an ARM listing failed.",
        ),
    ],
};

pub const CATALOG_UNSUPPORTED_ONLINE_SERVICE_RUNTIMES: CatalogRule = CatalogRule {
    rule: UNSUPPORTED_ONLINE_SERVICE_RUNTIMES,
    resource_scope: "Azure App Service active OS site configurations, Azure Kubernetes Service control planes and node pools, and online-service Defender end-of-support assessments in each configured subscription.",
    how_to_fix: "Upgrade or decommission listed App Service apps and AKS control planes or node pools running runtimes or Kubernetes versions past their vendor end-of-support date, resolve unhealthy online-service Defender end-of-support assessments, or configure Runtime support-date overrides (support_date_overrides) on this test's Settings page for extended support channels or custom container images.",
    versions: &[
        version(
            UNSUPPORTED_ONLINE_SERVICE_RUNTIMES,
            "Reads each App Service site's active OS runtime stack (`linuxFxVersion` on Linux; `windowsFxVersion`, `javaVersion`, `phpVersion`, `pythonVersion`, `nodeVersion`, `powerShellVersion`, or active `netFrameworkVersion` on Windows), AKS `currentKubernetesVersion` and every `agentPoolProfiles[].currentOrchestratorVersion`, and online-service Defender for Cloud end-of-support assessments, evaluated against the shipped vendor lifecycle catalog and optional per-workspace Runtime support-date overrides (support_date_overrides), recording which source decided each runtime (ISM-1905). Records the settings and judged inputs for offline replay.",
            "Every App Service active runtime stack and AKS control plane and node pool version has an end-of-support date on or after the run's UTC date, and zero online-service Defender end-of-support assessments are Unhealthy.",
            "Any App Service app, AKS control plane or AKS node pool runs a runtime stack or Kubernetes version whose end-of-support date is earlier than the run's UTC date, or an online-service Defender end-of-support assessment is Unhealthy.",
            "An App Service uses an unmapped custom Linux or Windows container or a stack with no published end-of-support date (such as .NET Framework 4.8 or Tomcat 10.1 without an override), an App Service omits runtime metadata, an AKS cluster or node pool omits its version or runs an unmapped or TBD version, or an ARM read failed.",
        ),
        version(
            UNSUPPORTED_ONLINE_SERVICE_RUNTIMES_V2,
            "Reads each App Service site's active OS runtime stack (`linuxFxVersion` on Linux; `windowsFxVersion`, `javaVersion`, `phpVersion`, `pythonVersion`, `nodeVersion`, `powerShellVersion`, or active `netFrameworkVersion` on Windows), AKS `currentKubernetesVersion` and every `agentPoolProfiles[].currentOrchestratorVersion`, and online-service Defender for Cloud end-of-support assessments, judged against Supported online service runtimes (supported_online_runtimes) (ISM-1905). Records the settings and judged inputs for offline replay.",
            "Every App Service active runtime stack and AKS control plane and node pool version matches Supported online service runtimes and zero online-service Defender end-of-support assessments are Unhealthy.",
            "Any App Service app, AKS control plane or AKS node pool runs an unsupported runtime stack or Kubernetes version, or an online-service Defender end-of-support assessment is Unhealthy.",
            "Supported online service runtimes (supported_online_runtimes) is unset or set to none on this test's Settings page while App Service apps or AKS clusters exist and no Defender end-of-support assessment is Unhealthy, an App Service uses an unmapped custom Linux or Windows container or omits runtime metadata, an AKS cluster or node pool omits its version, or an ARM read failed.",
        ),
        version(
            UNSUPPORTED_ONLINE_SERVICE_RUNTIMES_V1,
            "Reads each App Service site's active OS runtime stack (`linuxFxVersion` on Linux; `windowsFxVersion`, `javaVersion`, `phpVersion`, `pythonVersion`, `nodeVersion`, `powerShellVersion`, or active `netFrameworkVersion` on Windows), AKS `currentKubernetesVersion` and every `agentPoolProfiles[].currentOrchestratorVersion`, and online-service Defender for Cloud end-of-support assessments (ISM-1905).",
            "Every App Service active runtime stack and AKS control plane and node pool version matches the configured supportedOnlineRuntimes list and zero online-service Defender end-of-support assessments are Unhealthy.",
            "Any App Service app, AKS control plane or AKS node pool runs an unsupported runtime stack or Kubernetes version, or an online-service Defender end-of-support assessment is Unhealthy.",
            "The supportedOnlineRuntimes parameter is not set while App Service apps or AKS clusters exist, an App Service uses an unmapped custom Linux or Windows container or omits runtime metadata, an AKS cluster or node pool omits its version, or an ARM read failed.",
        ),
    ],
};

pub const CATALOG: [CatalogRule; 12] = [
    CATALOG_DEFENDER_VULNERABILITY_SLA,
    CATALOG_BACKUP_VAULT_RBAC_CONTROLS,
    CATALOG_MACHINE_CONFIG_WINDOWS_HARDENING,
    CATALOG_DEFENDER_VULNERABILITY_SCANNING_COVERAGE,
    CATALOG_MONITOR_DCR_WINDOWS_EVENT_LOGGING,
    CATALOG_VM_OS_VERSION_AND_EOL,
    CATALOG_VM_OS_RELEASE_CURRENCY,
    CATALOG_BACKUP_COVERAGE_AND_JOBS,
    CATALOG_BACKUP_RESTORE_JOBS,
    CATALOG_BACKUP_VAULT_IMMUTABILITY_LOCK,
    CATALOG_BACKUP_VAULT_SECURITY_AND_RESILIENCE,
    CATALOG_UNSUPPORTED_ONLINE_SERVICE_RUNTIMES,
];

// ---------------------------------------------------------------------------
// Per-workspace Essential Eight test settings (all default: None)
// ---------------------------------------------------------------------------

/// Maximum Azure Backup policy retention in days (99 years * 365 days), matching Microsoft Learn
/// Azure Backup retention documentation and `constants::DAYS_PER_YEAR`.
const AZURE_BACKUP_MAX_RETENTION_DAYS: u16 = 36_135;
/// Documented Azure Backup vault soft-delete retention bounds in days (Microsoft Learn: 14 to 180).
const AZURE_SOFT_DELETE_MIN_DAYS: u16 = 14;
const AZURE_SOFT_DELETE_MAX_DAYS: u16 = 180;

pub(crate) fn valid_backup_redundancy(value: &str) -> bool {
    constants::BACKUP_REDUNDANCY_TIERS
        .iter()
        .any(|tier| tier.eq_ignore_ascii_case(value))
}

fn valid_azure_vm_override_key(key: &str) -> bool {
    match key.split_once(':') {
        Some((platform, version)) => {
            !platform.is_empty() && !version.is_empty() && !version.contains(':')
        }
        None => lifecycle_catalog::is_recognized_azure_vm_license(key),
    }
}

/// Validates an Azure VM OS `support_date_overrides` entry (`<platform>:<version>=<YYYY-MM-DD>`
/// or recognized versioned license token `<license-token>=<YYYY-MM-DD>`): requires a versioned
/// key and a strict 10-char ISO calendar date.
pub(crate) fn valid_azure_vm_override_entry(value: &str) -> bool {
    let Some((key, _)) = test_settings::parse_override_entry(value) else {
        return false;
    };
    valid_azure_vm_override_key(&key)
}

/// Validates an Azure VM OS `release_currency_overrides` entry
/// (`<platform>:<version>=<latest|previous|older>` or recognized versioned license token).
pub(crate) fn valid_azure_vm_currency_override_entry(value: &str) -> bool {
    let Some((key, _)) = test_settings::parse_currency_override_entry(value) else {
        return false;
    };
    valid_azure_vm_override_key(&key)
}

/// Validates an Azure online-service runtime `support_date_overrides` entry
/// (`app-service:<stack>=<YYYY-MM-DD>`, `aks:<minor>=<YYYY-MM-DD>`, or `<stack>=<YYYY-MM-DD>`).
pub(crate) fn valid_azure_runtime_override_entry(value: &str) -> bool {
    let Some((key, _)) = test_settings::parse_override_entry(value) else {
        return false;
    };
    !key.contains(' ')
}

pub const APPROVED_BACKUP_ADMIN_PRINCIPALS: Parameter = Parameter {
    key: "approved_backup_admin_principals",
    label: "Approved backup admin principals",
    description: "Microsoft Entra object IDs (GUIDs) of approved backup administrator principals permitted to hold privileged backup vault RBAC roles.",
    kind: Kind::Names,
    default: None,
    valid_name: valid_guid,
    name_hint: "Microsoft Entra object ID (GUID)",
    ignore_case: true,
};

pub const REQUIRED_MACHINE_CONFIG_PACKAGES: Parameter = Parameter {
    key: "required_machine_config_packages",
    label: "Required Machine Configuration packages",
    description: "Azure Machine Configuration (Guest Configuration) package names required to report Compliant on every Windows Azure VM.",
    kind: Kind::Names,
    default: None,
    valid_name: test_settings::any_name,
    name_hint: "Azure Machine Configuration package name",
    ignore_case: true,
};

/// Historical `@2` parameter kept so stored `@2` VM OS records continue to replay offline.
const SUPPORTED_VM_OS_RELEASES_V2: Parameter = Parameter {
    key: "supported_vm_os_releases",
    label: "Supported VM OS releases",
    description: "Vendor-supported N and N-1 operating system release identifiers permitted on Azure virtual machines.",
    kind: Kind::Names,
    default: None,
    valid_name: test_settings::any_name,
    name_hint: "OS release identifier (for example windows server 2025, ubuntu 24.04)",
    ignore_case: true,
};

pub const VM_OS_SUPPORT_DATE_OVERRIDES: Parameter = Parameter {
    key: SUPPORT_DATE_OVERRIDES_KEY,
    label: "OS support-date overrides",
    description: "Optional per-workspace end-of-support date overrides (<platform>:<version>=<YYYY-MM-DD> or <license-token>=<YYYY-MM-DD>) taking precedence over the shipped lifecycle catalog.",
    kind: Kind::Names,
    default: None,
    valid_name: valid_azure_vm_override_entry,
    name_hint: "<platform>:<version>=<YYYY-MM-DD> or <license-token>=<YYYY-MM-DD> (e.g. ubuntu:20.04=2030-04-30)",
    ignore_case: true,
};

pub const VM_OS_RELEASE_CURRENCY_OVERRIDES: Parameter = Parameter {
    key: RELEASE_CURRENCY_OVERRIDES_KEY,
    label: "OS release-currency overrides",
    description: "Optional per-workspace latest or previous (N / N-1) release currency overrides (<platform>:<version>=<latest|previous|older> or <license-token>=<latest|previous|older>) taking precedence over the shipped lifecycle catalog.",
    kind: Kind::Names,
    default: None,
    valid_name: valid_azure_vm_currency_override_entry,
    name_hint: "<platform>:<version>=<latest|previous|older> (e.g. windows server:2019=older)",
    ignore_case: true,
};

pub const BACKUP_MIN_RETENTION_DAYS: Parameter = Parameter {
    key: "backup_min_retention_days",
    label: "Minimum backup retention",
    description: "Minimum Azure Backup policy retention period in days required for protected workloads.",
    kind: Kind::Days,
    default: None,
    valid_name: test_settings::valid_days_in_range::<1, AZURE_BACKUP_MAX_RETENTION_DAYS>,
    name_hint: "Whole number of days from 1 to 36135 (99 years)",
    ignore_case: false,
};

pub const BACKUP_MAX_AGE_HOURS: Parameter = Parameter {
    key: "backup_max_age_hours",
    label: "Maximum backup age (hours)",
    description: "Maximum allowed age in whole hours since the latest successful backup for each protected workload.",
    kind: Kind::Label,
    default: None,
    valid_name: test_settings::valid_positive_hours,
    name_hint: "Positive whole number of hours (for example 24)",
    ignore_case: false,
};

pub const BACKUP_RESTORE_TEST_INTERVAL_DAYS: Parameter = Parameter {
    key: "backup_restore_test_interval_days",
    label: "Restore-testing interval",
    description: "Maximum allowed number of days since the latest completed successful Restore job on each active Azure Backup vault.",
    kind: Kind::Days,
    default: None,
    valid_name: test_settings::valid_positive_days,
    name_hint: "Positive whole number of days (1 or greater)",
    ignore_case: false,
};

pub const BACKUP_JOB_HISTORY_DAYS: Parameter = Parameter {
    key: "backup_job_history_days",
    label: "Backup job history window",
    description: "Retained vault backup job history window in days, used when zero Restore jobs and no older job history are returned.",
    kind: Kind::Days,
    default: None,
    valid_name: test_settings::valid_positive_days,
    name_hint: "Positive whole number of days retained by the vault job API (1 or greater)",
    ignore_case: false,
};

pub const REQUIRE_BACKUP_MUA: Parameter = Parameter {
    key: "require_backup_mua",
    label: "Require Multi-User Authorization",
    description: "Whether every Azure Backup vault must also attach a Resource Guard proxy for Multi-User Authorization (true or false).",
    kind: Kind::Label,
    default: None,
    valid_name: test_settings::valid_bool_label,
    name_hint: "true or false",
    ignore_case: true,
};

pub const BACKUP_REQUIRED_REDUNDANCY: Parameter = Parameter {
    key: "backup_required_redundancy",
    label: "Required backup storage redundancy",
    description: "Accepted Azure Backup vault storage redundancy tiers (GeoRedundant, ZoneRedundant, ReadAccessGeoRedundant, or ReadAccessGeoZoneRedundant).",
    kind: Kind::Names,
    default: None,
    valid_name: valid_backup_redundancy,
    name_hint: "GeoRedundant, ZoneRedundant, ReadAccessGeoRedundant, or ReadAccessGeoZoneRedundant",
    ignore_case: true,
};

pub const BACKUP_SOFT_DELETE_MIN_DAYS: Parameter = Parameter {
    key: "backup_soft_delete_min_days",
    label: "Minimum soft-delete retention",
    description: "Minimum Azure Backup vault soft-delete retention period in days (Azure allows 14 to 180 days).",
    kind: Kind::Days,
    default: None,
    valid_name: test_settings::valid_days_in_range::<
        AZURE_SOFT_DELETE_MIN_DAYS,
        AZURE_SOFT_DELETE_MAX_DAYS,
    >,
    name_hint: "Whole number of days from 14 to 180",
    ignore_case: false,
};

/// Historical `@2` parameter kept so stored `@2` online-runtime records continue to replay offline.
const SUPPORTED_ONLINE_RUNTIMES_V2: Parameter = Parameter {
    key: "supported_online_runtimes",
    label: "Supported online service runtimes",
    description: "Supported Azure App Service runtime stacks and AKS Kubernetes minor versions (aks:<major.minor>).",
    kind: Kind::Names,
    default: None,
    valid_name: test_settings::any_name,
    name_hint: "App Service runtime stack or aks:<major.minor> (for example node|22-lts, aks:1.34)",
    ignore_case: true,
};

pub const RUNTIME_SUPPORT_DATE_OVERRIDES: Parameter = Parameter {
    key: SUPPORT_DATE_OVERRIDES_KEY,
    label: "Runtime support-date overrides",
    description: "Optional per-workspace end-of-support date overrides (app-service:<stack>=<YYYY-MM-DD>, aks:<major.minor>=<YYYY-MM-DD>, or <stack>=<YYYY-MM-DD>) taking precedence over the shipped lifecycle catalog.",
    kind: Kind::Names,
    default: None,
    valid_name: valid_azure_runtime_override_entry,
    name_hint: "aks:1.34=2027-11-30 or node|20-lts=2027-04-30 (no spaces)",
    ignore_case: true,
};

pub const PARAMETERS: [RuleParameters; 9] = [
    RuleParameters {
        rule_id: BACKUP_VAULT_RBAC_CONTROLS.id,
        parameters: &[APPROVED_BACKUP_ADMIN_PRINCIPALS],
    },
    RuleParameters {
        rule_id: MACHINE_CONFIG_WINDOWS_HARDENING.id,
        parameters: &[REQUIRED_MACHINE_CONFIG_PACKAGES],
    },
    RuleParameters {
        rule_id: VM_OS_VERSION_AND_EOL.id,
        parameters: &[VM_OS_SUPPORT_DATE_OVERRIDES],
    },
    RuleParameters {
        rule_id: BACKUP_COVERAGE_AND_JOBS.id,
        parameters: &[BACKUP_MIN_RETENTION_DAYS, BACKUP_MAX_AGE_HOURS],
    },
    RuleParameters {
        rule_id: BACKUP_RESTORE_JOBS.id,
        parameters: &[BACKUP_RESTORE_TEST_INTERVAL_DAYS, BACKUP_JOB_HISTORY_DAYS],
    },
    RuleParameters {
        rule_id: BACKUP_VAULT_IMMUTABILITY_LOCK.id,
        parameters: &[REQUIRE_BACKUP_MUA],
    },
    RuleParameters {
        rule_id: BACKUP_VAULT_SECURITY_AND_RESILIENCE.id,
        parameters: &[BACKUP_REQUIRED_REDUNDANCY, BACKUP_SOFT_DELETE_MIN_DAYS],
    },
    RuleParameters {
        rule_id: UNSUPPORTED_ONLINE_SERVICE_RUNTIMES.id,
        parameters: &[RUNTIME_SUPPORT_DATE_OVERRIDES],
    },
    RuleParameters {
        rule_id: VM_OS_RELEASE_CURRENCY.id,
        parameters: &[VM_OS_RELEASE_CURRENCY_OVERRIDES],
    },
];

/// Input control metadata, provider-documented numeric bounds, and allowed options for Azure
/// Essential Eight settings whose controls extend [`ParameterInput::default_for`].
pub const PARAMETER_INPUTS: &[RuleParameterInput] = &[
    RuleParameterInput {
        rule_id: VM_OS_VERSION_AND_EOL.id,
        key: VM_OS_SUPPORT_DATE_OVERRIDES.key,
        input: ParameterInput {
            control: Control::SupportDateOverrides,
            bounds: None,
            options: &[],
        },
    },
    RuleParameterInput {
        rule_id: BACKUP_COVERAGE_AND_JOBS.id,
        key: BACKUP_MIN_RETENTION_DAYS.key,
        input: ParameterInput {
            control: Control::Days,
            bounds: Some(Bounds {
                min: 1,
                max: Some(AZURE_BACKUP_MAX_RETENTION_DAYS as u32),
            }),
            options: &[],
        },
    },
    RuleParameterInput {
        rule_id: BACKUP_COVERAGE_AND_JOBS.id,
        key: BACKUP_MAX_AGE_HOURS.key,
        input: ParameterInput {
            control: Control::Hours,
            bounds: Some(Bounds { min: 1, max: None }),
            options: &[],
        },
    },
    RuleParameterInput {
        rule_id: BACKUP_RESTORE_JOBS.id,
        key: BACKUP_RESTORE_TEST_INTERVAL_DAYS.key,
        input: ParameterInput {
            control: Control::Days,
            bounds: Some(Bounds {
                min: 1,
                max: Some(MAX_DAYS as u32),
            }),
            options: &[],
        },
    },
    RuleParameterInput {
        rule_id: BACKUP_RESTORE_JOBS.id,
        key: BACKUP_JOB_HISTORY_DAYS.key,
        input: ParameterInput {
            control: Control::Days,
            bounds: Some(Bounds {
                min: 1,
                max: Some(MAX_DAYS as u32),
            }),
            options: &[],
        },
    },
    RuleParameterInput {
        rule_id: BACKUP_VAULT_IMMUTABILITY_LOCK.id,
        key: REQUIRE_BACKUP_MUA.key,
        input: ParameterInput {
            control: Control::Boolean,
            bounds: None,
            options: &[],
        },
    },
    RuleParameterInput {
        rule_id: BACKUP_VAULT_SECURITY_AND_RESILIENCE.id,
        key: BACKUP_REQUIRED_REDUNDANCY.key,
        input: ParameterInput {
            control: Control::MultiChoice,
            bounds: None,
            options: constants::BACKUP_REDUNDANCY_TIERS,
        },
    },
    RuleParameterInput {
        rule_id: BACKUP_VAULT_SECURITY_AND_RESILIENCE.id,
        key: BACKUP_SOFT_DELETE_MIN_DAYS.key,
        input: ParameterInput {
            control: Control::Days,
            bounds: Some(Bounds {
                min: AZURE_SOFT_DELETE_MIN_DAYS as u32,
                max: Some(AZURE_SOFT_DELETE_MAX_DAYS as u32),
            }),
            options: &[],
        },
    },
    RuleParameterInput {
        rule_id: UNSUPPORTED_ONLINE_SERVICE_RUNTIMES.id,
        key: RUNTIME_SUPPORT_DATE_OVERRIDES.key,
        input: ParameterInput {
            control: Control::SupportDateOverrides,
            bounds: None,
            options: &[],
        },
    },
];

pub const JUDGES: [Judge; 9] = [
    Judge {
        rule_id: BACKUP_VAULT_RBAC_CONTROLS.id,
        rule_version: BACKUP_VAULT_RBAC_CONTROLS.version,
        judge: judge_backup_vault_rbac,
    },
    Judge {
        rule_id: MACHINE_CONFIG_WINDOWS_HARDENING.id,
        rule_version: MACHINE_CONFIG_WINDOWS_HARDENING.version,
        judge: judge_machine_config,
    },
    Judge {
        rule_id: VM_OS_VERSION_AND_EOL.id,
        rule_version: VM_OS_VERSION_AND_EOL.version,
        judge: judge_vm_os,
    },
    Judge {
        rule_id: BACKUP_COVERAGE_AND_JOBS.id,
        rule_version: BACKUP_COVERAGE_AND_JOBS.version,
        judge: judge_backup_coverage,
    },
    Judge {
        rule_id: BACKUP_RESTORE_JOBS.id,
        rule_version: BACKUP_RESTORE_JOBS.version,
        judge: judge_backup_restore,
    },
    Judge {
        rule_id: BACKUP_VAULT_IMMUTABILITY_LOCK.id,
        rule_version: BACKUP_VAULT_IMMUTABILITY_LOCK.version,
        judge: judge_backup_immutability,
    },
    Judge {
        rule_id: BACKUP_VAULT_SECURITY_AND_RESILIENCE.id,
        rule_version: BACKUP_VAULT_SECURITY_AND_RESILIENCE.version,
        judge: judge_backup_resilience,
    },
    Judge {
        rule_id: UNSUPPORTED_ONLINE_SERVICE_RUNTIMES.id,
        rule_version: UNSUPPORTED_ONLINE_SERVICE_RUNTIMES.version,
        judge: judge_online_runtimes,
    },
    Judge {
        rule_id: VM_OS_RELEASE_CURRENCY.id,
        rule_version: VM_OS_RELEASE_CURRENCY.version,
        judge: judge_vm_os_currency,
    },
];

/// Offline replay judges for historical `@2` Azure lifecycle rules kept replayable after `@3`.
pub const HISTORICAL_JUDGES: [Judge; 2] = [
    Judge {
        rule_id: VM_OS_VERSION_AND_EOL_V2.id,
        rule_version: VM_OS_VERSION_AND_EOL_V2.version,
        judge: judge_vm_os_v2,
    },
    Judge {
        rule_id: UNSUPPORTED_ONLINE_SERVICE_RUNTIMES_V2.id,
        rule_version: UNSUPPORTED_ONLINE_SERVICE_RUNTIMES_V2.version,
        judge: judge_online_runtimes_v2,
    },
];

/// Resolved operator settings for the parameterized Azure Essential Eight rules during one run.
#[derive(Clone, Debug)]
pub struct EssentialEightSettings {
    pub backup_vault_rbac: Settings,
    pub machine_config: Settings,
    pub vm_os: Settings,
    pub vm_os_currency: Settings,
    pub backup_coverage: Settings,
    pub backup_restore: Settings,
    pub backup_immutability: Settings,
    pub backup_resilience: Settings,
    pub online_runtimes: Settings,
    pub defender_alerts: Settings,
    pub event_log_immutability: Settings,
    pub server_log_alerts: Settings,
}

impl EssentialEightSettings {
    /// All parameters unset, as in a workspace that has not configured settings yet.
    pub fn defaults() -> Self {
        Self {
            backup_vault_rbac: Settings::defaults(PARAMETERS[0].parameters),
            machine_config: Settings::defaults(PARAMETERS[1].parameters),
            vm_os: Settings::defaults(PARAMETERS[2].parameters),
            vm_os_currency: Settings::defaults(PARAMETERS[8].parameters),
            backup_coverage: Settings::defaults(PARAMETERS[3].parameters),
            backup_restore: Settings::defaults(PARAMETERS[4].parameters),
            backup_immutability: Settings::defaults(PARAMETERS[5].parameters),
            backup_resilience: Settings::defaults(PARAMETERS[6].parameters),
            online_runtimes: Settings::defaults(PARAMETERS[7].parameters),
            defender_alerts: Settings::defaults(super::defender_alerts::PARAMETERS.parameters),
            event_log_immutability: Settings::defaults(
                super::event_log_immutability::PARAMETERS.parameters,
            ),
            server_log_alerts: Settings::defaults(super::server_log_alerts::PARAMETERS.parameters),
        }
    }

    /// Loads current stored test settings for all parameterized Azure Essential Eight rules.
    pub async fn resolve(
        connection: &mut PgConnection,
        workspace: &str,
    ) -> Result<Self, sqlx::Error> {
        Ok(Self {
            backup_vault_rbac: test_settings::resolve(&mut *connection, workspace, &PARAMETERS[0])
                .await?,
            machine_config: test_settings::resolve(&mut *connection, workspace, &PARAMETERS[1])
                .await?,
            vm_os: test_settings::resolve(&mut *connection, workspace, &PARAMETERS[2]).await?,
            vm_os_currency: test_settings::resolve(&mut *connection, workspace, &PARAMETERS[8])
                .await?,
            backup_coverage: test_settings::resolve(&mut *connection, workspace, &PARAMETERS[3])
                .await?,
            backup_restore: test_settings::resolve(&mut *connection, workspace, &PARAMETERS[4])
                .await?,
            backup_immutability: test_settings::resolve(
                &mut *connection,
                workspace,
                &PARAMETERS[5],
            )
            .await?,
            backup_resilience: test_settings::resolve(&mut *connection, workspace, &PARAMETERS[6])
                .await?,
            online_runtimes: test_settings::resolve(&mut *connection, workspace, &PARAMETERS[7])
                .await?,
            defender_alerts: test_settings::resolve(
                &mut *connection,
                workspace,
                &super::defender_alerts::PARAMETERS,
            )
            .await?,
            event_log_immutability: test_settings::resolve(
                &mut *connection,
                workspace,
                &super::event_log_immutability::PARAMETERS,
            )
            .await?,
            server_log_alerts: test_settings::resolve(
                &mut *connection,
                workspace,
                &super::server_log_alerts::PARAMETERS,
            )
            .await?,
        })
    }

    /// True when `approved_backup_admin_principals` is set to either an operator list or
    /// `State::None` (zero approved principals), activating Microsoft Entra ID group resolution.
    pub fn approved_backup_admins_configured(&self) -> bool {
        self.backup_vault_rbac
            .get(APPROVED_BACKUP_ADMIN_PRINCIPALS.key)
            .is_some_and(|setting| !matches!(setting.state, State::Unset))
    }

    /// True when `approved_log_admin_principals` is set to either an operator list or
    /// `State::None` (zero approved principals), activating Microsoft Entra ID group resolution
    /// for event log immutability and access protection.
    pub fn approved_log_admins_configured(&self) -> bool {
        super::event_log_immutability::approved_log_admins_configured(&self.event_log_immutability)
    }

    /// Configured restore-testing interval in days, used to bound Recovery Services Restore job
    /// queries during collection.
    pub fn backup_restore_test_interval_days(&self) -> Option<u16> {
        self.backup_restore
            .days(BACKUP_RESTORE_TEST_INTERVAL_DAYS.key)
    }
}

#[cfg(any(test, feature = "test-support"))]
impl EssentialEightSettings {
    pub fn with_approved_backup_admins(mut self, principals: &[&str]) -> Self {
        self.backup_vault_rbac = self.backup_vault_rbac.with_for(
            PARAMETERS[0].parameters,
            APPROVED_BACKUP_ADMIN_PRINCIPALS.key,
            SettingValue::Names {
                names: principals.iter().map(|id| (*id).to_owned()).collect(),
            },
        );
        self
    }

    pub fn with_no_approved_backup_admins(mut self) -> Self {
        self.backup_vault_rbac = self.backup_vault_rbac.with_for(
            PARAMETERS[0].parameters,
            APPROVED_BACKUP_ADMIN_PRINCIPALS.key,
            SettingValue::Names { names: Vec::new() },
        );
        self
    }

    pub fn with_machine_config_packages(mut self, packages: &[&str]) -> Self {
        self.machine_config = self.machine_config.with_for(
            PARAMETERS[1].parameters,
            REQUIRED_MACHINE_CONFIG_PACKAGES.key,
            SettingValue::Names {
                names: packages.iter().map(|pkg| (*pkg).to_owned()).collect(),
            },
        );
        self
    }

    pub fn with_vm_os_support_date_overrides(mut self, overrides: &[&str]) -> Self {
        self.vm_os = self.vm_os.with_for(
            PARAMETERS[2].parameters,
            VM_OS_SUPPORT_DATE_OVERRIDES.key,
            SettingValue::Names {
                names: overrides.iter().map(|entry| (*entry).to_owned()).collect(),
            },
        );
        self
    }

    pub fn with_no_vm_os_support_date_overrides(mut self) -> Self {
        self.vm_os = self.vm_os.with_for(
            PARAMETERS[2].parameters,
            VM_OS_SUPPORT_DATE_OVERRIDES.key,
            SettingValue::Names { names: Vec::new() },
        );
        self
    }

    pub fn with_vm_os_release_currency_overrides(mut self, overrides: &[&str]) -> Self {
        self.vm_os_currency = self.vm_os_currency.with_for(
            PARAMETERS[8].parameters,
            VM_OS_RELEASE_CURRENCY_OVERRIDES.key,
            SettingValue::Names {
                names: overrides.iter().map(|entry| (*entry).to_owned()).collect(),
            },
        );
        self
    }

    pub fn with_no_vm_os_release_currency_overrides(mut self) -> Self {
        self.vm_os_currency = self.vm_os_currency.with_for(
            PARAMETERS[8].parameters,
            VM_OS_RELEASE_CURRENCY_OVERRIDES.key,
            SettingValue::Names { names: Vec::new() },
        );
        self
    }

    pub fn with_backup_min_retention_days(mut self, days: u16) -> Self {
        self.backup_coverage = self.backup_coverage.with_for(
            PARAMETERS[3].parameters,
            BACKUP_MIN_RETENTION_DAYS.key,
            SettingValue::Days { days },
        );
        self
    }

    pub fn with_backup_max_age_hours(mut self, hours: &str) -> Self {
        self.backup_coverage = self.backup_coverage.with_for(
            PARAMETERS[3].parameters,
            BACKUP_MAX_AGE_HOURS.key,
            SettingValue::Label {
                label: hours.to_owned(),
            },
        );
        self
    }

    pub fn with_backup_restore_test_interval_days(mut self, days: u16) -> Self {
        self.backup_restore = self.backup_restore.with_for(
            PARAMETERS[4].parameters,
            BACKUP_RESTORE_TEST_INTERVAL_DAYS.key,
            SettingValue::Days { days },
        );
        self
    }

    pub fn with_backup_job_history_days(mut self, days: u16) -> Self {
        self.backup_restore = self.backup_restore.with_for(
            PARAMETERS[4].parameters,
            BACKUP_JOB_HISTORY_DAYS.key,
            SettingValue::Days { days },
        );
        self
    }

    pub fn with_require_backup_mua(mut self, required: bool) -> Self {
        self.backup_immutability = self.backup_immutability.with_for(
            PARAMETERS[5].parameters,
            REQUIRE_BACKUP_MUA.key,
            SettingValue::Label {
                label: if required {
                    "true".to_owned()
                } else {
                    "false".to_owned()
                },
            },
        );
        self
    }

    pub fn with_backup_required_redundancy(mut self, tiers: &[&str]) -> Self {
        self.backup_resilience = self.backup_resilience.with_for(
            PARAMETERS[6].parameters,
            BACKUP_REQUIRED_REDUNDANCY.key,
            SettingValue::Names {
                names: tiers.iter().map(|tier| (*tier).to_owned()).collect(),
            },
        );
        self
    }

    pub fn with_backup_soft_delete_min_days(mut self, days: u16) -> Self {
        self.backup_resilience = self.backup_resilience.with_for(
            PARAMETERS[6].parameters,
            BACKUP_SOFT_DELETE_MIN_DAYS.key,
            SettingValue::Days { days },
        );
        self
    }

    pub fn with_runtime_support_date_overrides(mut self, overrides: &[&str]) -> Self {
        self.online_runtimes = self.online_runtimes.with_for(
            PARAMETERS[7].parameters,
            RUNTIME_SUPPORT_DATE_OVERRIDES.key,
            SettingValue::Names {
                names: overrides.iter().map(|entry| (*entry).to_owned()).collect(),
            },
        );
        self
    }

    pub fn with_no_runtime_support_date_overrides(mut self) -> Self {
        self.online_runtimes = self.online_runtimes.with_for(
            PARAMETERS[7].parameters,
            RUNTIME_SUPPORT_DATE_OVERRIDES.key,
            SettingValue::Names { names: Vec::new() },
        );
        self
    }

    pub fn with_defender_alert_slas(
        mut self,
        minimum_severity: &str,
        high_hours: &str,
        medium_hours: Option<&str>,
        low_hours: Option<&str>,
        max_in_progress_hours: Option<&str>,
    ) -> Self {
        let params = super::defender_alerts::PARAMETERS.parameters;
        self.defender_alerts = self
            .defender_alerts
            .with_for(
                params,
                super::defender_alerts::MINIMUM_SEVERITY.key,
                SettingValue::Label {
                    label: minimum_severity.to_owned(),
                },
            )
            .with_for(
                params,
                super::defender_alerts::HIGH_TRIAGE_SLA_HOURS.key,
                SettingValue::Label {
                    label: high_hours.to_owned(),
                },
            );
        if let Some(hours) = medium_hours {
            self.defender_alerts = self.defender_alerts.with_for(
                params,
                super::defender_alerts::MEDIUM_TRIAGE_SLA_HOURS.key,
                SettingValue::Label {
                    label: hours.to_owned(),
                },
            );
        }
        if let Some(hours) = low_hours {
            self.defender_alerts = self.defender_alerts.with_for(
                params,
                super::defender_alerts::LOW_TRIAGE_SLA_HOURS.key,
                SettingValue::Label {
                    label: hours.to_owned(),
                },
            );
        }
        if let Some(hours) = max_in_progress_hours {
            self.defender_alerts = self.defender_alerts.with_for(
                params,
                super::defender_alerts::MAX_IN_PROGRESS_HOURS.key,
                SettingValue::Label {
                    label: hours.to_owned(),
                },
            );
        }
        self
    }

    pub fn with_server_log_alert_rules(mut self, patterns: &[&str]) -> Self {
        self.server_log_alerts = self.server_log_alerts.with_for(
            super::server_log_alerts::PARAMETERS.parameters,
            super::server_log_alerts::REQUIRED_SCHEDULED_QUERY_RULES.key,
            SettingValue::Names {
                names: patterns
                    .iter()
                    .map(|pattern| (*pattern).to_owned())
                    .collect(),
            },
        );
        self
    }

    pub fn with_event_log_min_retention_days(mut self, days: u16) -> Self {
        self.event_log_immutability = self.event_log_immutability.with_for(
            super::event_log_immutability::PARAMETERS.parameters,
            super::event_log_immutability::MIN_RETENTION_DAYS.key,
            SettingValue::Days { days },
        );
        self
    }

    pub fn with_approved_log_admins(mut self, principals: &[&str]) -> Self {
        self.event_log_immutability = self.event_log_immutability.with_for(
            super::event_log_immutability::PARAMETERS.parameters,
            super::event_log_immutability::APPROVED_LOG_ADMIN_PRINCIPALS.key,
            SettingValue::Names {
                names: principals.iter().map(|id| (*id).to_owned()).collect(),
            },
        );
        self
    }
}

fn is_state_none(settings: &Settings, key: &str) -> bool {
    matches!(
        settings.get(key).map(|setting| &setting.state),
        Some(State::None)
    )
}

pub(super) fn to_judged_value<T: Serialize>(value: &T) -> Value {
    serde_json::to_value(value).unwrap_or(Value::Null)
}

pub(super) fn strictly_sorted_unique<T: Ord>(items: &[T]) -> bool {
    items.windows(2).all(|pair| pair[0] < pair[1])
}

pub(super) fn is_non_empty_lowercase(value: &str) -> bool {
    !value.is_empty() && !value.bytes().any(|b| b.is_ascii_uppercase())
}

// ---------------------------------------------------------------------------
// Recorded judged inputs and offline replay judges for the 8 @2 rules
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct BackupVaultRbacInputs {
    vaults_present: bool,
    has_vault_gap: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    privileged_principals: Vec<String>,
    has_unidentified_direct_principal: bool,
    has_unresolved: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(
    tag = "kind",
    content = "data",
    rename_all = "snake_case",
    deny_unknown_fields
)]
enum BackupVaultRbacJudged {
    Unreadable,
    Evaluated(BackupVaultRbacInputs),
}

impl BackupVaultRbacInputs {
    fn consistent(&self) -> bool {
        strictly_sorted_unique(&self.privileged_principals)
            && self
                .privileged_principals
                .iter()
                .all(|id| is_non_empty_lowercase(id))
            && (self.vaults_present
                || (self.privileged_principals.is_empty()
                    && !self.has_unidentified_direct_principal
                    && !self.has_unresolved))
    }
}

fn judge_backup_vault_rbac(judged: &Judged<'_>) -> Option<Outcome> {
    if !judged.settings.conforms(PARAMETERS[0].parameters) {
        return None;
    }
    let payload = serde_json::from_value::<BackupVaultRbacJudged>(judged.judged.clone()).ok()?;
    let inputs = match payload {
        BackupVaultRbacJudged::Unreadable => return Some(Outcome::InsufficientEvidence),
        BackupVaultRbacJudged::Evaluated(inputs) => inputs,
    };
    if !inputs.consistent() {
        return None;
    }
    if !inputs.vaults_present {
        return Some(if inputs.has_vault_gap {
            Outcome::InsufficientEvidence
        } else {
            Outcome::NotApplicable
        });
    }
    let Some(approved) = judged.settings.names(APPROVED_BACKUP_ADMIN_PRINCIPALS.key) else {
        return Some(Outcome::InsufficientEvidence);
    };
    let approved_set: HashSet<&str> = approved.iter().map(String::as_str).collect();
    if inputs.has_unidentified_direct_principal
        || inputs
            .privileged_principals
            .iter()
            .any(|id| !approved_set.contains(id.as_str()))
    {
        Some(Outcome::Failed)
    } else if inputs.has_unresolved || inputs.has_vault_gap {
        Some(Outcome::InsufficientEvidence)
    } else {
        Some(Outcome::Passed)
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum PackageCompliance {
    Compliant,
    NonCompliant,
    Other,
}

fn merge_package_compliance(a: PackageCompliance, b: PackageCompliance) -> PackageCompliance {
    match (a, b) {
        (PackageCompliance::NonCompliant, _) | (_, PackageCompliance::NonCompliant) => {
            PackageCompliance::NonCompliant
        }
        (PackageCompliance::Other, _) | (_, PackageCompliance::Other) => PackageCompliance::Other,
        (PackageCompliance::Compliant, PackageCompliance::Compliant) => {
            PackageCompliance::Compliant
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct MachineConfigInputs {
    has_vm_gap: bool,
    has_assignment_gap: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    packages: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    windows_vms: Vec<Vec<(usize, PackageCompliance)>>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(
    tag = "kind",
    content = "data",
    rename_all = "snake_case",
    deny_unknown_fields
)]
enum MachineConfigJudged {
    Unreadable,
    Evaluated(MachineConfigInputs),
}

impl MachineConfigInputs {
    fn consistent(&self) -> bool {
        strictly_sorted_unique(&self.packages)
            && self.packages.iter().all(|pkg| is_non_empty_lowercase(pkg))
            && self.windows_vms.iter().all(|vm| {
                vm.windows(2).all(|pair| pair[0].0 < pair[1].0)
                    && vm.iter().all(|(idx, _)| *idx < self.packages.len())
            })
            && (!self.windows_vms.is_empty() || self.packages.is_empty())
    }
}

fn judge_machine_config(judged: &Judged<'_>) -> Option<Outcome> {
    if !judged.settings.conforms(PARAMETERS[1].parameters) {
        return None;
    }
    let payload = serde_json::from_value::<MachineConfigJudged>(judged.judged.clone()).ok()?;
    let inputs = match payload {
        MachineConfigJudged::Unreadable => return Some(Outcome::InsufficientEvidence),
        MachineConfigJudged::Evaluated(inputs) => inputs,
    };
    if !inputs.consistent() {
        return None;
    }
    if inputs.windows_vms.is_empty() {
        return Some(if inputs.has_vm_gap {
            Outcome::InsufficientEvidence
        } else {
            Outcome::NotApplicable
        });
    }
    let Some(required) = judged
        .settings
        .names(REQUIRED_MACHINE_CONFIG_PACKAGES.key)
        .filter(|pkgs| !pkgs.is_empty())
    else {
        return Some(Outcome::InsufficientEvidence);
    };
    let mut failed = false;
    let mut undecided = inputs.has_vm_gap || inputs.has_assignment_gap;
    for vm in &inputs.windows_vms {
        for req in &required {
            let status = inputs
                .packages
                .binary_search(req)
                .ok()
                .and_then(|pkg_idx| vm.binary_search_by_key(&pkg_idx, |(idx, _)| *idx).ok())
                .map(|pos| vm[pos].1);
            match status {
                Some(PackageCompliance::Compliant) => {}
                Some(PackageCompliance::NonCompliant) => failed = true,
                Some(PackageCompliance::Other) => undecided = true,
                None => {
                    if inputs.has_assignment_gap {
                        undecided = true;
                    } else {
                        failed = true;
                    }
                }
            }
        }
    }
    if failed {
        Some(Outcome::Failed)
    } else if undecided {
        Some(Outcome::InsufficientEvidence)
    } else {
        Some(Outcome::Passed)
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct VmOsV2Inputs {
    vms_present: bool,
    has_vm_gap: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    observed_os_sets: Vec<Vec<String>>,
    has_unresolved_vm: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(
    tag = "kind",
    content = "data",
    rename_all = "snake_case",
    deny_unknown_fields
)]
enum VmOsV2Judged {
    Unreadable,
    Evaluated(VmOsV2Inputs),
}

impl VmOsV2Inputs {
    fn consistent(&self, settings: &Settings) -> bool {
        let configured = settings
            .names(SUPPORTED_VM_OS_RELEASES_V2.key)
            .is_some_and(|list| !list.is_empty());
        let vm_state_valid = if self.vms_present && configured {
            !self.observed_os_sets.is_empty() || self.has_unresolved_vm
        } else {
            self.observed_os_sets.is_empty() && !self.has_unresolved_vm
        };
        strictly_sorted_unique(&self.observed_os_sets)
            && self.observed_os_sets.iter().all(|set| {
                !set.is_empty()
                    && strictly_sorted_unique(set)
                    && set.iter().all(|cand| is_non_empty_lowercase(cand))
            })
            && vm_state_valid
    }
}

fn vm_os_candidates_supported(candidates: &[String], supported: &[String]) -> bool {
    candidates.iter().any(|candidate| {
        supported.iter().any(|allowed| {
            let allowed_norm = normalize(allowed);
            if candidate == &allowed_norm {
                return true;
            }
            candidate.strip_prefix(&allowed_norm).is_some_and(|rest| {
                rest.starts_with(' ') || rest.starts_with('.') || rest.starts_with('-')
            })
        })
    })
}

fn judge_vm_os_v2(judged: &Judged<'_>) -> Option<Outcome> {
    if !judged.settings.conforms(&[SUPPORTED_VM_OS_RELEASES_V2]) {
        return None;
    }
    let payload = serde_json::from_value::<VmOsV2Judged>(judged.judged.clone()).ok()?;
    let inputs = match payload {
        VmOsV2Judged::Unreadable => return Some(Outcome::InsufficientEvidence),
        VmOsV2Judged::Evaluated(inputs) => inputs,
    };
    if !inputs.consistent(&judged.settings) {
        return None;
    }
    if !inputs.vms_present {
        return Some(if inputs.has_vm_gap {
            Outcome::InsufficientEvidence
        } else {
            Outcome::NotApplicable
        });
    }
    let Some(supported) = judged
        .settings
        .names(SUPPORTED_VM_OS_RELEASES_V2.key)
        .filter(|list| !list.is_empty())
    else {
        return Some(Outcome::InsufficientEvidence);
    };
    if inputs
        .observed_os_sets
        .iter()
        .any(|candidates| !vm_os_candidates_supported(candidates, &supported))
    {
        Some(Outcome::Failed)
    } else if inputs.has_unresolved_vm || inputs.has_vm_gap {
        Some(Outcome::InsufficientEvidence)
    } else {
        Some(Outcome::Passed)
    }
}

fn catalog_metadata_from_decision(
    decision: &LifecycleDecision,
) -> (Option<String>, Option<NaiveDate>, bool) {
    match &decision.provenance {
        DecisionProvenance::LifecycleCatalog {
            entry_id,
            end_of_support_date,
            ..
        } => (
            Some(entry_id.clone()),
            *end_of_support_date,
            end_of_support_date.is_none(),
        ),
        DecisionProvenance::Unmapped { .. } | DecisionProvenance::WorkspaceOverride { .. } => {
            (None, None, false)
        }
    }
}

fn catalog_currency_metadata_from_decision(
    decision: &CurrencyDecision,
) -> (Option<String>, Option<ReleaseCurrency>, bool) {
    match &decision.provenance {
        CurrencyProvenance::LifecycleCatalog {
            entry_id,
            release_currency,
            ..
        } => (
            Some(entry_id.clone()),
            *release_currency,
            release_currency.is_none(),
        ),
        CurrencyProvenance::Unmapped { .. } | CurrencyProvenance::WorkspaceOverride { .. } => {
            (None, None, false)
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct VmOsCatalogItem {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    os_name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    os_version: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    image_offer: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    image_sku: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    catalog_entry_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    catalog_end_of_support_date: Option<NaiveDate>,
    #[serde(default)]
    catalog_no_published_end_date: bool,
}

impl VmOsCatalogItem {
    fn consistent(&self) -> bool {
        let has_identity =
            !self.os_name.is_empty() || !self.image_offer.is_empty() || !self.image_sku.is_empty();
        if !has_identity
            || self.os_name != lifecycle_catalog::normalize_identifier(&self.os_name)
            || self.os_version != lifecycle_catalog::normalize_identifier(&self.os_version)
            || self.image_offer != lifecycle_catalog::normalize_identifier(&self.image_offer)
            || self.image_sku != lifecycle_catalog::normalize_identifier(&self.image_sku)
        {
            return false;
        }
        match &self.catalog_entry_id {
            Some(id) => {
                !id.is_empty()
                    && (self.catalog_end_of_support_date.is_some()
                        != self.catalog_no_published_end_date)
            }
            None => {
                self.catalog_end_of_support_date.is_none() && !self.catalog_no_published_end_date
            }
        }
    }

    fn status(
        &self,
        run_date: NaiveDate,
        overrides: &BTreeMap<String, NaiveDate>,
    ) -> SupportStatus {
        if let Some(decision) = lifecycle_catalog::LifecycleCatalog::evaluate_azure_vm_override(
            &self.os_name,
            &self.os_version,
            &self.image_offer,
            &self.image_sku,
            run_date,
            overrides,
        ) {
            return decision.status;
        }
        if let Some(date) = self.catalog_end_of_support_date {
            lifecycle_catalog::status_for_date(date, run_date)
        } else if self.catalog_no_published_end_date {
            SupportStatus::NoPublishedEndDate
        } else {
            SupportStatus::Unknown
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct VmOsInputs {
    catalog_version: String,
    vms_present: bool,
    has_vm_gap: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    items: Vec<VmOsCatalogItem>,
    has_unresolved_vm: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(
    tag = "kind",
    content = "data",
    rename_all = "snake_case",
    deny_unknown_fields
)]
enum VmOsJudged {
    Unreadable,
    Evaluated(VmOsInputs),
}

impl VmOsInputs {
    fn consistent(&self) -> bool {
        let vm_state_valid = if self.vms_present {
            !self.items.is_empty() || self.has_unresolved_vm
        } else {
            self.items.is_empty() && !self.has_unresolved_vm
        };
        !self.catalog_version.is_empty()
            && strictly_sorted_unique(&self.items)
            && self.items.iter().all(VmOsCatalogItem::consistent)
            && vm_state_valid
    }
}

fn judge_vm_os(judged: &Judged<'_>) -> Option<Outcome> {
    if !judged.settings.conforms(PARAMETERS[2].parameters) {
        return None;
    }
    let payload = serde_json::from_value::<VmOsJudged>(judged.judged.clone()).ok()?;
    let inputs = match payload {
        VmOsJudged::Unreadable => return Some(Outcome::InsufficientEvidence),
        VmOsJudged::Evaluated(inputs) => inputs,
    };
    if !inputs.consistent() {
        return None;
    }
    if !inputs.vms_present {
        return Some(if inputs.has_vm_gap {
            Outcome::InsufficientEvidence
        } else {
            Outcome::NotApplicable
        });
    }
    let run_date = judged.finished_at.date_naive();
    let overrides =
        test_settings::parse_override_entries(&judged.settings, SUPPORT_DATE_OVERRIDES_KEY);
    let mut failed = false;
    let mut undecided = inputs.has_unresolved_vm || inputs.has_vm_gap;
    for item in &inputs.items {
        match item.status(run_date, &overrides) {
            SupportStatus::Supported => {}
            SupportStatus::Unsupported => failed = true,
            SupportStatus::NoPublishedEndDate | SupportStatus::Unknown => undecided = true,
        }
    }
    if failed {
        Some(Outcome::Failed)
    } else if undecided {
        Some(Outcome::InsufficientEvidence)
    } else {
        Some(Outcome::Passed)
    }
}

#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct VmOsCurrencyItem {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    os_name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    os_version: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    image_offer: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    image_sku: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    catalog_entry_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    catalog_release_currency: Option<ReleaseCurrency>,
    #[serde(default)]
    catalog_no_published_currency_rule: bool,
}

impl VmOsCurrencyItem {
    fn consistent(&self) -> bool {
        let has_identity =
            !self.os_name.is_empty() || !self.image_offer.is_empty() || !self.image_sku.is_empty();
        if !has_identity
            || self.os_name != lifecycle_catalog::normalize_identifier(&self.os_name)
            || self.os_version != lifecycle_catalog::normalize_identifier(&self.os_version)
            || self.image_offer != lifecycle_catalog::normalize_identifier(&self.image_offer)
            || self.image_sku != lifecycle_catalog::normalize_identifier(&self.image_sku)
        {
            return false;
        }
        match &self.catalog_entry_id {
            Some(id) => {
                !id.is_empty()
                    && (self.catalog_release_currency.is_some()
                        != self.catalog_no_published_currency_rule)
            }
            None => {
                self.catalog_release_currency.is_none() && !self.catalog_no_published_currency_rule
            }
        }
    }

    fn status(&self, overrides: &BTreeMap<String, ReleaseCurrency>) -> CurrencyStatus {
        if let Some(decision) =
            lifecycle_catalog::LifecycleCatalog::evaluate_azure_vm_currency_override(
                &self.os_name,
                &self.os_version,
                &self.image_offer,
                &self.image_sku,
                overrides,
            )
        {
            return decision.status;
        }
        if let Some(currency) = self.catalog_release_currency {
            lifecycle_catalog::status_for_currency(currency)
        } else if self.catalog_no_published_currency_rule {
            CurrencyStatus::NoPublishedCurrencyRule
        } else {
            CurrencyStatus::Unknown
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct VmOsCurrencyInputs {
    catalog_version: String,
    vms_present: bool,
    has_vm_gap: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    items: Vec<VmOsCurrencyItem>,
    has_unresolved_vm: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(
    tag = "kind",
    content = "data",
    rename_all = "snake_case",
    deny_unknown_fields
)]
enum VmOsCurrencyJudged {
    Unreadable,
    Evaluated(VmOsCurrencyInputs),
}

impl VmOsCurrencyInputs {
    fn consistent(&self) -> bool {
        let vm_state_valid = if self.vms_present {
            !self.items.is_empty() || self.has_unresolved_vm
        } else {
            self.items.is_empty() && !self.has_unresolved_vm
        };
        !self.catalog_version.is_empty()
            && strictly_sorted_unique(&self.items)
            && self.items.iter().all(VmOsCurrencyItem::consistent)
            && vm_state_valid
    }
}

fn judge_vm_os_currency(judged: &Judged<'_>) -> Option<Outcome> {
    if !judged.settings.conforms(PARAMETERS[8].parameters) {
        return None;
    }
    let payload = serde_json::from_value::<VmOsCurrencyJudged>(judged.judged.clone()).ok()?;
    let inputs = match payload {
        VmOsCurrencyJudged::Unreadable => return Some(Outcome::InsufficientEvidence),
        VmOsCurrencyJudged::Evaluated(inputs) => inputs,
    };
    if !inputs.consistent() {
        return None;
    }
    if !inputs.vms_present {
        return Some(if inputs.has_vm_gap {
            Outcome::InsufficientEvidence
        } else {
            Outcome::NotApplicable
        });
    }
    let overrides = test_settings::parse_currency_override_entries(
        &judged.settings,
        RELEASE_CURRENCY_OVERRIDES_KEY,
    );
    let mut failed = false;
    let mut undecided = inputs.has_unresolved_vm || inputs.has_vm_gap;
    for item in &inputs.items {
        match item.status(&overrides) {
            CurrencyStatus::Current => {}
            CurrencyStatus::Outdated => failed = true,
            CurrencyStatus::NoPublishedCurrencyRule | CurrencyStatus::Unknown => undecided = true,
        }
    }
    if failed {
        Some(Outcome::Failed)
    } else if undecided {
        Some(Outcome::InsufficientEvidence)
    } else {
        Some(Outcome::Passed)
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct BackupCoverageInputs {
    in_scope: bool,
    protected_items_present: bool,
    has_unconditional_failure: bool,
    has_unconditional_undecided: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    oldest_backup_time: Option<DateTime<Utc>>,
    any_missing_backup_time: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    min_observed_retention_days: Option<u32>,
    any_unresolved_retention: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(
    tag = "kind",
    content = "data",
    rename_all = "snake_case",
    deny_unknown_fields
)]
enum BackupCoverageJudged {
    Unreadable,
    Evaluated(BackupCoverageInputs),
}

impl BackupCoverageInputs {
    fn consistent(&self, finished_at: DateTime<Utc>) -> bool {
        if !self.in_scope {
            return !self.protected_items_present
                && !self.has_unconditional_failure
                && !self.has_unconditional_undecided
                && self.oldest_backup_time.is_none()
                && !self.any_missing_backup_time
                && self.min_observed_retention_days.is_none()
                && !self.any_unresolved_retention;
        }
        if !self.protected_items_present {
            return self.oldest_backup_time.is_none()
                && !self.any_missing_backup_time
                && self.min_observed_retention_days.is_none()
                && !self.any_unresolved_retention;
        }
        self.oldest_backup_time.is_none_or(|ts| ts <= finished_at)
            && (self.oldest_backup_time.is_some() || self.any_missing_backup_time)
            && (self.min_observed_retention_days.is_some() || self.any_unresolved_retention)
    }
}

fn judge_backup_coverage(judged: &Judged<'_>) -> Option<Outcome> {
    if !judged.settings.conforms(PARAMETERS[3].parameters) {
        return None;
    }
    let payload = serde_json::from_value::<BackupCoverageJudged>(judged.judged.clone()).ok()?;
    let inputs = match payload {
        BackupCoverageJudged::Unreadable => return Some(Outcome::InsufficientEvidence),
        BackupCoverageJudged::Evaluated(inputs) => inputs,
    };
    if !inputs.consistent(judged.finished_at) {
        return None;
    }
    if !inputs.in_scope {
        return Some(Outcome::NotApplicable);
    }
    let mut failed = inputs.has_unconditional_failure;
    let mut undecided = inputs.has_unconditional_undecided;

    match test_settings::parse_hours_setting(&judged.settings, BACKUP_MAX_AGE_HOURS.key) {
        Some(max_hours) => {
            if let Some(max_age) = Duration::try_hours(i64::from(max_hours)) {
                if inputs
                    .oldest_backup_time
                    .is_some_and(|ts| judged.finished_at.signed_duration_since(ts) > max_age)
                {
                    failed = true;
                }
            } else {
                undecided = true;
            }
            if inputs.any_missing_backup_time {
                undecided = true;
            }
        }
        None => undecided = true,
    }

    match judged.settings.days(BACKUP_MIN_RETENTION_DAYS.key) {
        Some(min_days) => {
            if inputs
                .min_observed_retention_days
                .is_some_and(|days| days < u32::from(min_days))
            {
                failed = true;
            }
            if inputs.any_unresolved_retention {
                undecided = true;
            }
        }
        None => undecided = true,
    }

    if failed {
        Some(Outcome::Failed)
    } else if undecided {
        Some(Outcome::InsufficientEvidence)
    } else {
        Some(Outcome::Passed)
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum RecordedRestoreOutcome {
    Completed,
    CompletedWithWarnings,
    Failed,
    Unknown,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RecordedRestoreJob {
    timestamp: DateTime<Utc>,
    outcome: RecordedRestoreOutcome,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RecordedRestoreVault {
    has_jobs_gap: bool,
    unparseable_restore_ts: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    oldest_job_time: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    newest_restore: Option<RecordedRestoreJob>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct BackupRestoreInputs {
    has_item_gap: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    active_vaults: Vec<RecordedRestoreVault>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(
    tag = "kind",
    content = "data",
    rename_all = "snake_case",
    deny_unknown_fields
)]
enum BackupRestoreJudged {
    Unreadable,
    Evaluated(BackupRestoreInputs),
}

impl BackupRestoreInputs {
    fn consistent(&self, finished_at: DateTime<Utc>) -> bool {
        self.active_vaults.iter().all(|vault| {
            vault.oldest_job_time.is_none_or(|ts| ts <= finished_at)
                && vault.newest_restore.as_ref().is_none_or(|job| {
                    job.timestamp <= finished_at
                        && vault
                            .oldest_job_time
                            .is_some_and(|oldest| oldest <= job.timestamp)
                })
        })
    }
}

fn judge_backup_restore(judged: &Judged<'_>) -> Option<Outcome> {
    if !judged.settings.conforms(PARAMETERS[4].parameters) {
        return None;
    }
    let payload = serde_json::from_value::<BackupRestoreJudged>(judged.judged.clone()).ok()?;
    let inputs = match payload {
        BackupRestoreJudged::Unreadable => return Some(Outcome::InsufficientEvidence),
        BackupRestoreJudged::Evaluated(inputs) => inputs,
    };
    if !inputs.consistent(judged.finished_at) {
        return None;
    }
    if inputs.active_vaults.is_empty() {
        return Some(if inputs.has_item_gap {
            Outcome::InsufficientEvidence
        } else {
            Outcome::NotApplicable
        });
    }
    let Some(interval_days) = judged.settings.days(BACKUP_RESTORE_TEST_INTERVAL_DAYS.key) else {
        return Some(Outcome::InsufficientEvidence);
    };
    let Some(interval) = Duration::try_days(i64::from(interval_days)) else {
        return Some(Outcome::InsufficientEvidence);
    };
    let history_days = judged.settings.days(BACKUP_JOB_HISTORY_DAYS.key);

    let mut failed = false;
    let mut undecided = inputs.has_item_gap;
    for vault in &inputs.active_vaults {
        if vault.has_jobs_gap {
            undecided = true;
        }
        let older_history_present = vault
            .oldest_job_time
            .is_some_and(|ts| judged.finished_at.signed_duration_since(ts) > interval);
        let newest_in_window = vault
            .newest_restore
            .as_ref()
            .filter(|job| judged.finished_at.signed_duration_since(job.timestamp) <= interval);
        match newest_in_window {
            Some(job) => match job.outcome {
                RecordedRestoreOutcome::Completed if !vault.unparseable_restore_ts => {}
                RecordedRestoreOutcome::Completed => undecided = true,
                RecordedRestoreOutcome::Failed => failed = true,
                RecordedRestoreOutcome::CompletedWithWarnings | RecordedRestoreOutcome::Unknown => {
                    undecided = true
                }
            },
            None if vault.unparseable_restore_ts || vault.has_jobs_gap => undecided = true,
            None if older_history_present
                || history_days.is_some_and(|history| interval_days <= history) =>
            {
                failed = true;
            }
            None => undecided = true,
        }
    }
    if failed {
        Some(Outcome::Failed)
    } else if undecided {
        Some(Outcome::InsufficientEvidence)
    } else {
        Some(Outcome::Passed)
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct BackupImmutabilityInputs {
    vaults_present: bool,
    has_vault_gap: bool,
    has_immutability_or_soft_delete_failure: bool,
    has_immutability_or_soft_delete_undecided: bool,
    any_vault_missing_proxy: bool,
    any_proxy_gap: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(
    tag = "kind",
    content = "data",
    rename_all = "snake_case",
    deny_unknown_fields
)]
enum BackupImmutabilityJudged {
    Unreadable,
    Evaluated(BackupImmutabilityInputs),
}

impl BackupImmutabilityInputs {
    fn consistent(&self) -> bool {
        self.vaults_present
            || (!self.has_immutability_or_soft_delete_failure
                && !self.has_immutability_or_soft_delete_undecided
                && !self.any_vault_missing_proxy
                && !self.any_proxy_gap)
    }
}

fn judge_backup_immutability(judged: &Judged<'_>) -> Option<Outcome> {
    if !judged.settings.conforms(PARAMETERS[5].parameters) {
        return None;
    }
    let payload = serde_json::from_value::<BackupImmutabilityJudged>(judged.judged.clone()).ok()?;
    let inputs = match payload {
        BackupImmutabilityJudged::Unreadable => return Some(Outcome::InsufficientEvidence),
        BackupImmutabilityJudged::Evaluated(inputs) => inputs,
    };
    if !inputs.consistent() {
        return None;
    }
    if !inputs.vaults_present {
        return Some(Outcome::InsufficientEvidence);
    }
    if inputs.has_immutability_or_soft_delete_failure {
        return Some(Outcome::Failed);
    }
    match test_settings::parse_bool_setting(&judged.settings, REQUIRE_BACKUP_MUA.key) {
        None => Some(Outcome::InsufficientEvidence),
        Some(false) => Some(
            if inputs.has_immutability_or_soft_delete_undecided || inputs.has_vault_gap {
                Outcome::InsufficientEvidence
            } else {
                Outcome::Passed
            },
        ),
        Some(true) => Some(if inputs.any_vault_missing_proxy {
            Outcome::Failed
        } else if inputs.has_immutability_or_soft_delete_undecided
            || inputs.any_proxy_gap
            || inputs.has_vault_gap
        {
            Outcome::InsufficientEvidence
        } else {
            Outcome::Passed
        }),
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
enum CrrState {
    Enabled,
    Disabled,
    Unknown,
}

#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ObservedRedundancy {
    tier: String,
    crr: CrrState,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct BackupResilienceInputs {
    vaults_present: bool,
    has_vault_gap: bool,
    has_unconditional_failure: bool,
    has_unconditional_undecided: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    min_soft_delete_days: Option<u32>,
    any_missing_soft_delete_days: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    observed_redundancies: Vec<ObservedRedundancy>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(
    tag = "kind",
    content = "data",
    rename_all = "snake_case",
    deny_unknown_fields
)]
enum BackupResilienceJudged {
    Unreadable,
    Evaluated(BackupResilienceInputs),
}

impl BackupResilienceInputs {
    fn consistent(&self) -> bool {
        let vault_state_valid = if self.vaults_present {
            (self.min_soft_delete_days.is_some() || self.any_missing_soft_delete_days)
                && (!self.observed_redundancies.is_empty() || self.has_unconditional_undecided)
        } else {
            !self.has_unconditional_failure
                && !self.has_unconditional_undecided
                && self.min_soft_delete_days.is_none()
                && !self.any_missing_soft_delete_days
                && self.observed_redundancies.is_empty()
        };
        strictly_sorted_unique(&self.observed_redundancies)
            && self
                .observed_redundancies
                .iter()
                .all(|obs| is_non_empty_lowercase(&obs.tier) && obs.tier != "invalid")
            && vault_state_valid
    }
}

fn judge_backup_resilience(judged: &Judged<'_>) -> Option<Outcome> {
    if !judged.settings.conforms(PARAMETERS[6].parameters) {
        return None;
    }
    let payload = serde_json::from_value::<BackupResilienceJudged>(judged.judged.clone()).ok()?;
    let inputs = match payload {
        BackupResilienceJudged::Unreadable => return Some(Outcome::InsufficientEvidence),
        BackupResilienceJudged::Evaluated(inputs) => inputs,
    };
    if !inputs.consistent() {
        return None;
    }
    if !inputs.vaults_present {
        return Some(Outcome::InsufficientEvidence);
    }
    let mut failed = inputs.has_unconditional_failure;
    let mut undecided = inputs.has_unconditional_undecided || inputs.has_vault_gap;

    match judged.settings.days(BACKUP_SOFT_DELETE_MIN_DAYS.key) {
        Some(min_days) => {
            if inputs
                .min_soft_delete_days
                .is_some_and(|days| days < u32::from(min_days))
            {
                failed = true;
            }
            if inputs.any_missing_soft_delete_days {
                undecided = true;
            }
        }
        None => undecided = true,
    }

    match judged
        .settings
        .names(BACKUP_REQUIRED_REDUNDANCY.key)
        .filter(|list| !list.is_empty())
    {
        Some(required) => {
            for obs in &inputs.observed_redundancies {
                if !redundancy_satisfies(&obs.tier, &required) {
                    failed = true;
                } else if is_geo_redundant_tier(&obs.tier) {
                    match obs.crr {
                        CrrState::Enabled => {}
                        CrrState::Disabled => failed = true,
                        CrrState::Unknown => undecided = true,
                    }
                }
            }
        }
        None => undecided = true,
    }

    if failed {
        Some(Outcome::Failed)
    } else if undecided {
        Some(Outcome::InsufficientEvidence)
    } else {
        Some(Outcome::Passed)
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct OnlineRuntimesV2Inputs {
    apps_or_aks_present: bool,
    has_source_gap: bool,
    has_unhealthy_eol_assessment: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    app_service_runtimes: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    aks_versions: Vec<String>,
    has_unresolved_resource: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(
    tag = "kind",
    content = "data",
    rename_all = "snake_case",
    deny_unknown_fields
)]
enum OnlineRuntimesV2Judged {
    Unreadable,
    Evaluated(OnlineRuntimesV2Inputs),
}

impl OnlineRuntimesV2Inputs {
    fn consistent(&self, settings: &Settings) -> bool {
        let configured = settings
            .names(SUPPORTED_ONLINE_RUNTIMES_V2.key)
            .is_some_and(|list| !list.is_empty());
        let resource_state_valid = if self.apps_or_aks_present && configured {
            !self.app_service_runtimes.is_empty()
                || !self.aks_versions.is_empty()
                || self.has_unresolved_resource
        } else {
            self.app_service_runtimes.is_empty()
                && self.aks_versions.is_empty()
                && !self.has_unresolved_resource
        };
        strictly_sorted_unique(&self.app_service_runtimes)
            && self
                .app_service_runtimes
                .iter()
                .all(|rt| is_non_empty_lowercase(rt))
            && strictly_sorted_unique(&self.aks_versions)
            && self
                .aks_versions
                .iter()
                .all(|ver| is_non_empty_lowercase(ver))
            && resource_state_valid
    }
}

fn judge_online_runtimes_v2(judged: &Judged<'_>) -> Option<Outcome> {
    if !judged.settings.conforms(&[SUPPORTED_ONLINE_RUNTIMES_V2]) {
        return None;
    }
    let payload = serde_json::from_value::<OnlineRuntimesV2Judged>(judged.judged.clone()).ok()?;
    let inputs = match payload {
        OnlineRuntimesV2Judged::Unreadable => return Some(Outcome::InsufficientEvidence),
        OnlineRuntimesV2Judged::Evaluated(inputs) => inputs,
    };
    if !inputs.consistent(&judged.settings) {
        return None;
    }
    if !inputs.apps_or_aks_present && !inputs.has_unhealthy_eol_assessment && !inputs.has_source_gap
    {
        return Some(Outcome::NotApplicable);
    }
    if inputs.has_unhealthy_eol_assessment {
        return Some(Outcome::Failed);
    }
    let Some(supported) = judged
        .settings
        .names(SUPPORTED_ONLINE_RUNTIMES_V2.key)
        .filter(|list| !list.is_empty())
    else {
        return Some(Outcome::InsufficientEvidence);
    };
    let supported_set: HashSet<String> = supported.into_iter().collect();
    let mut failed = false;
    let mut undecided = inputs.has_unresolved_resource || inputs.has_source_gap;
    for rt in &inputs.app_service_runtimes {
        if !supported_set.contains(rt) {
            if is_custom_container_runtime(rt) {
                undecided = true;
            } else {
                failed = true;
            }
        }
    }
    for ver in &inputs.aks_versions {
        if !aks_version_supported(ver, &supported_set) {
            failed = true;
        }
    }
    if failed {
        Some(Outcome::Failed)
    } else if undecided {
        Some(Outcome::InsufficientEvidence)
    } else {
        Some(Outcome::Passed)
    }
}

#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct OnlineRuntimeCatalogItem {
    service: String,
    runtime_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    catalog_entry_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    catalog_end_of_support_date: Option<NaiveDate>,
    #[serde(default)]
    catalog_no_published_end_date: bool,
}

impl OnlineRuntimeCatalogItem {
    fn consistent(&self) -> bool {
        if !matches!(self.service.as_str(), "app-service" | "aks")
            || self.runtime_id.is_empty()
            || self.runtime_id != lifecycle_catalog::normalize_identifier(&self.runtime_id)
        {
            return false;
        }
        match &self.catalog_entry_id {
            Some(id) => {
                !id.is_empty()
                    && (self.catalog_end_of_support_date.is_some()
                        != self.catalog_no_published_end_date)
            }
            None => {
                self.catalog_end_of_support_date.is_none() && !self.catalog_no_published_end_date
            }
        }
    }

    fn status(
        &self,
        run_date: NaiveDate,
        overrides: &BTreeMap<String, NaiveDate>,
    ) -> SupportStatus {
        if let Some(decision) = lifecycle_catalog::LifecycleCatalog::evaluate_azure_runtime_override(
            &self.service,
            &self.runtime_id,
            run_date,
            overrides,
        ) {
            return decision.status;
        }
        if let Some(date) = self.catalog_end_of_support_date {
            lifecycle_catalog::status_for_date(date, run_date)
        } else if self.catalog_no_published_end_date {
            SupportStatus::NoPublishedEndDate
        } else {
            SupportStatus::Unknown
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct OnlineRuntimesInputs {
    catalog_version: String,
    apps_or_aks_present: bool,
    has_source_gap: bool,
    has_unhealthy_eol_assessment: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    items: Vec<OnlineRuntimeCatalogItem>,
    has_unresolved_resource: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(
    tag = "kind",
    content = "data",
    rename_all = "snake_case",
    deny_unknown_fields
)]
enum OnlineRuntimesJudged {
    Unreadable,
    Evaluated(OnlineRuntimesInputs),
}

impl OnlineRuntimesInputs {
    fn consistent(&self) -> bool {
        let resource_state_valid = if self.apps_or_aks_present {
            !self.items.is_empty() || self.has_unresolved_resource
        } else {
            self.items.is_empty() && !self.has_unresolved_resource
        };
        !self.catalog_version.is_empty()
            && strictly_sorted_unique(&self.items)
            && self.items.iter().all(OnlineRuntimeCatalogItem::consistent)
            && resource_state_valid
    }
}

fn judge_online_runtimes(judged: &Judged<'_>) -> Option<Outcome> {
    if !judged.settings.conforms(PARAMETERS[7].parameters) {
        return None;
    }
    let payload = serde_json::from_value::<OnlineRuntimesJudged>(judged.judged.clone()).ok()?;
    let inputs = match payload {
        OnlineRuntimesJudged::Unreadable => return Some(Outcome::InsufficientEvidence),
        OnlineRuntimesJudged::Evaluated(inputs) => inputs,
    };
    if !inputs.consistent() {
        return None;
    }
    if !inputs.apps_or_aks_present && !inputs.has_unhealthy_eol_assessment && !inputs.has_source_gap
    {
        return Some(Outcome::NotApplicable);
    }
    let run_date = judged.finished_at.date_naive();
    let overrides =
        test_settings::parse_override_entries(&judged.settings, SUPPORT_DATE_OVERRIDES_KEY);
    let mut failed = inputs.has_unhealthy_eol_assessment;
    let mut undecided = inputs.has_unresolved_resource || inputs.has_source_gap;
    for item in &inputs.items {
        match item.status(run_date, &overrides) {
            SupportStatus::Supported => {}
            SupportStatus::Unsupported => failed = true,
            SupportStatus::NoPublishedEndDate | SupportStatus::Unknown => undecided = true,
        }
    }
    if failed {
        Some(Outcome::Failed)
    } else if undecided {
        Some(Outcome::InsufficientEvidence)
    } else {
        Some(Outcome::Passed)
    }
}

/// Settings and explicit `unreadable` judged payload for `@2` Azure Essential Eight rules when a
/// subscription or token could not be read.
pub(super) fn unreadable_replay(
    rule: &RuleIdentity,
    e8_settings: &EssentialEightSettings,
) -> Option<(Settings, Value)> {
    match rule.id {
        id if id == BACKUP_VAULT_RBAC_CONTROLS.id => Some((
            e8_settings.backup_vault_rbac.clone(),
            to_judged_value(&BackupVaultRbacJudged::Unreadable),
        )),
        id if id == MACHINE_CONFIG_WINDOWS_HARDENING.id => Some((
            e8_settings.machine_config.clone(),
            to_judged_value(&MachineConfigJudged::Unreadable),
        )),
        id if id == VM_OS_VERSION_AND_EOL.id => Some((
            e8_settings.vm_os.clone(),
            to_judged_value(&VmOsJudged::Unreadable),
        )),
        id if id == VM_OS_RELEASE_CURRENCY.id => Some((
            e8_settings.vm_os_currency.clone(),
            to_judged_value(&VmOsCurrencyJudged::Unreadable),
        )),
        id if id == BACKUP_COVERAGE_AND_JOBS.id => Some((
            e8_settings.backup_coverage.clone(),
            to_judged_value(&BackupCoverageJudged::Unreadable),
        )),
        id if id == BACKUP_RESTORE_JOBS.id => Some((
            e8_settings.backup_restore.clone(),
            to_judged_value(&BackupRestoreJudged::Unreadable),
        )),
        id if id == BACKUP_VAULT_IMMUTABILITY_LOCK.id => Some((
            e8_settings.backup_immutability.clone(),
            to_judged_value(&BackupImmutabilityJudged::Unreadable),
        )),
        id if id == BACKUP_VAULT_SECURITY_AND_RESILIENCE.id => Some((
            e8_settings.backup_resilience.clone(),
            to_judged_value(&BackupResilienceJudged::Unreadable),
        )),
        id if id == UNSUPPORTED_ONLINE_SERVICE_RUNTIMES.id => Some((
            e8_settings.online_runtimes.clone(),
            to_judged_value(&OnlineRuntimesJudged::Unreadable),
        )),
        _ => None,
    }
}

pub(super) fn normalize(value: &str) -> String {
    value.trim().to_ascii_lowercase()
}

/// Extracts the normalized resource group segment from an Azure ARM resource ID, if present.
fn resource_group_of(id: &str) -> Option<String> {
    let lower = normalize(id);
    let after = lower.split_once("/resourcegroups/")?.1;
    let rg = after.split('/').next()?.trim();
    (!rg.is_empty()).then(|| rg.to_owned())
}

/// Resource-unique normalized observation key segment (`{rg}/{name}` when an ARM ID carries a
/// resource group, else normalized ARM ID or `{name}-{index}`).
pub(super) fn resource_key(value: &Value, index: usize) -> String {
    let name = normalize(&resource_name(value));
    if let Some(id) = value["id"].as_str()
        && let Some(rg) = resource_group_of(id)
    {
        return format!("{rg}/{name}");
    }
    if let Some(id) = value["id"]
        .as_str()
        .map(normalize)
        .filter(|id| !id.is_empty())
    {
        return id;
    }
    format!("{name}-{index}")
}

/// Vault-unique key disambiguating Recovery Services (`rsv`) from Data Protection (`dpv`) vaults
/// that may share a name in the same resource group.
fn vault_key(kind: &str, vault: &Value, index: usize) -> String {
    format!("{kind}/{}", resource_key(vault, index))
}

/// Normalized ARM path relative to `/subscriptions/<sub-id>/`, falling back to `{fallback}-{index}`
/// so sub-resources across VMs/vaults never collide on bare names.
fn arm_path_key(id: Option<&str>, fallback: &str, index: usize) -> String {
    if let Some(raw) = id.map(normalize).filter(|s| !s.is_empty()) {
        if let Some(rest) = raw.strip_prefix("/subscriptions/")
            && let Some((_, tail)) = rest.split_once('/')
            && !tail.is_empty()
        {
            return tail.to_owned();
        }
        return raw;
    }
    format!("{}-{index}", normalize(fallback))
}

pub(super) fn parse_rfc3339(value: &Value) -> Option<DateTime<Utc>> {
    value
        .as_str()
        .map(str::trim)
        .filter(|raw| !raw.is_empty())
        .and_then(|raw| DateTime::parse_from_rfc3339(raw).ok())
        .map(|dt| dt.with_timezone(&Utc))
}

pub(super) fn checked_inc(count: &mut usize) -> bool {
    match count.checked_add(1) {
        Some(next) => {
            *count = next;
            true
        }
        None => false,
    }
}

/// Parses an ISO-8601 duration such as `P30D`, `P4W`, `P6M`, `P2Y`, `P30DT0H`, `PT12H`, or `PT48H`
/// into whole days using checked arithmetic. Positive sub-day durations (such as `PT12H`) return
/// `Some(0)` so positive minimum-day requirements fail rather than degrading to undecided; zero,
/// overflow or malformed inputs return `None`.
pub(crate) fn parse_iso_duration_days(raw: &str) -> Option<u32> {
    let trimmed = raw.trim().to_ascii_uppercase();
    let rest = trimmed.strip_prefix('P')?;
    if rest.is_empty() {
        return None;
    }
    let (date_part, time_part) = match rest.split_once('T') {
        Some((date, time)) => {
            if time.is_empty() || time.contains('T') {
                return None;
            }
            (date, Some(time))
        }
        None => (rest, None),
    };
    let mut total_days: u64 = 0;
    let mut total_seconds: u64 = 0;
    let mut any_component = false;
    let mut any_positive = false;

    let mut digits = String::new();
    for ch in date_part.chars() {
        if ch.is_ascii_digit() {
            digits.push(ch);
            continue;
        }
        if digits.is_empty() {
            return None;
        }
        let value = digits.parse::<u64>().ok()?;
        digits.clear();
        any_component = true;
        if value > 0 {
            any_positive = true;
        }
        let unit_days = match ch {
            'D' => value,
            'W' => value.checked_mul(u64::from(constants::DAYS_PER_WEEK))?,
            'M' => value.checked_mul(u64::from(constants::DAYS_PER_MONTH))?,
            'Y' => value.checked_mul(u64::from(constants::DAYS_PER_YEAR))?,
            _ => return None,
        };
        total_days = total_days.checked_add(unit_days)?;
    }
    if !digits.is_empty() {
        return None;
    }

    if let Some(time) = time_part {
        for ch in time.chars() {
            if ch.is_ascii_digit() {
                digits.push(ch);
                continue;
            }
            if digits.is_empty() {
                return None;
            }
            let value = digits.parse::<u64>().ok()?;
            digits.clear();
            any_component = true;
            if value > 0 {
                any_positive = true;
            }
            let unit_secs = match ch {
                'H' => value.checked_mul(3_600)?,
                'M' => value.checked_mul(60)?,
                'S' => value,
                _ => return None,
            };
            total_seconds = total_seconds.checked_add(unit_secs)?;
        }
        if !digits.is_empty() {
            return None;
        }
    }

    if !any_component || !any_positive {
        return None;
    }
    let extra_days = total_seconds / 86_400;
    let days = total_days.checked_add(extra_days)?;
    u32::try_from(days).ok()
}

fn duration_entry_days(entry: &Value) -> Option<u32> {
    let duration = &entry["retentionDuration"];
    let count = u32::try_from(duration["count"].as_u64()?).ok()?;
    if count == 0 {
        return None;
    }
    match duration["durationType"]
        .as_str()?
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "days" => Some(count),
        "weeks" => count.checked_mul(constants::DAYS_PER_WEEK),
        "months" => count.checked_mul(constants::DAYS_PER_MONTH),
        "years" => count.checked_mul(constants::DAYS_PER_YEAR),
        _ => None,
    }
}

fn recovery_policy_max_retention_days(policy: &Value) -> Option<u32> {
    let mut best: Option<u32> = None;
    let mut inspect_retention = |ret: &Value| {
        // SimpleRetentionPolicy places retentionDuration directly on retentionPolicy.
        if let Some(days) = duration_entry_days(ret) {
            best = Some(best.map_or(days, |current| current.max(days)));
        }
        for schedule in [
            "dailySchedule",
            "weeklySchedule",
            "monthlySchedule",
            "yearlySchedule",
        ] {
            if let Some(days) = duration_entry_days(&ret[schedule]) {
                best = Some(best.map_or(days, |current| current.max(days)));
            }
        }
    };
    let props = properties(policy);
    inspect_retention(&props["retentionPolicy"]);
    if let Some(sub_policies) = props["subProtectionPolicy"].as_array() {
        for sub in sub_policies {
            inspect_retention(&sub["retentionPolicy"]);
        }
    }
    best
}

fn data_protection_policy_max_retention_days(policy: &Value) -> Option<u32> {
    let mut best: Option<u32> = None;
    let rules = properties(policy)["policyRules"].as_array()?;
    for rule_item in rules {
        if let Some(lifecycles) = rule_item["lifecycles"].as_array() {
            for lifecycle in lifecycles {
                if let Some(raw) = lifecycle["deleteAfter"]["duration"].as_str()
                    && let Some(days) = parse_iso_duration_days(raw)
                {
                    best = Some(best.map_or(days, |current| current.max(days)));
                }
            }
        }
    }
    best
}

fn nic_id_from_ip_config_id(ip_cfg_id: &str) -> Option<String> {
    let lower = normalize(ip_cfg_id);
    if !lower.contains("/networkinterfaces/") {
        return None;
    }
    lower
        .split_once("/ipconfigurations/")
        .map(|(nic_id, _)| nic_id.to_owned())
}

pub(super) fn internet_facing_vm_ids(snapshot: &Snapshot) -> HashSet<String> {
    let mut public_nics = HashSet::new();
    let mut public_frontend_refs = HashSet::new();
    for pip in &snapshot.public_ip_addresses.items {
        if let Some(ip_cfg_id) = properties(pip)["ipConfiguration"]["id"].as_str() {
            let lower = normalize(ip_cfg_id);
            if let Some(nic_id) = nic_id_from_ip_config_id(&lower) {
                public_nics.insert(nic_id);
            }
            if !lower.is_empty() {
                public_frontend_refs.insert(lower);
            }
        }
    }

    let mut public_lb_pools = HashSet::new();
    let mut public_lb_nat_rules = HashSet::new();
    for lb in &snapshot.load_balancers.items {
        let props = properties(lb);
        let is_public = props["frontendIPConfigurations"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|fe| {
                let fe_props = properties(fe);
                fe_props["publicIPAddress"]["id"]
                    .as_str()
                    .is_some_and(|id| !id.trim().is_empty())
                    || fe_props["publicIPPrefix"]["id"]
                        .as_str()
                        .is_some_and(|id| !id.trim().is_empty())
                    || fe["id"]
                        .as_str()
                        .map(normalize)
                        .is_some_and(|id| public_frontend_refs.contains(&id))
            });
        if !is_public {
            continue;
        }
        for pool in props["backendAddressPools"]
            .as_array()
            .into_iter()
            .flatten()
        {
            if let Some(pool_id) = pool["id"].as_str().map(normalize).filter(|s| !s.is_empty()) {
                public_lb_pools.insert(pool_id);
            }
            for cfg in properties(pool)["backendIPConfigurations"]
                .as_array()
                .into_iter()
                .flatten()
            {
                if let Some(nic_id) = cfg["id"].as_str().and_then(nic_id_from_ip_config_id) {
                    public_nics.insert(nic_id);
                }
            }
        }
        for nat in props["inboundNatRules"].as_array().into_iter().flatten() {
            if let Some(nat_id) = nat["id"].as_str().map(normalize).filter(|s| !s.is_empty()) {
                public_lb_nat_rules.insert(nat_id);
            }
            if let Some(nic_id) = properties(nat)["backendIPConfiguration"]["id"]
                .as_str()
                .and_then(nic_id_from_ip_config_id)
            {
                public_nics.insert(nic_id);
            }
        }
    }

    let mut public_appgw_pools = HashSet::new();
    for gw in &snapshot.application_gateways.items {
        let props = properties(gw);
        let is_public = props["frontendIPConfigurations"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|fe| {
                let fe_props = properties(fe);
                fe_props["publicIPAddress"]["id"]
                    .as_str()
                    .is_some_and(|id| !id.trim().is_empty())
                    || fe["id"]
                        .as_str()
                        .map(normalize)
                        .is_some_and(|id| public_frontend_refs.contains(&id))
            });
        if !is_public {
            continue;
        }
        for pool in props["backendAddressPools"]
            .as_array()
            .into_iter()
            .flatten()
        {
            if let Some(pool_id) = pool["id"].as_str().map(normalize).filter(|s| !s.is_empty()) {
                public_appgw_pools.insert(pool_id);
            }
            for cfg in properties(pool)["backendIPConfigurations"]
                .as_array()
                .into_iter()
                .flatten()
            {
                if let Some(nic_id) = cfg["id"].as_str().and_then(nic_id_from_ip_config_id) {
                    public_nics.insert(nic_id);
                }
            }
        }
    }

    let mut internet_vms = HashSet::new();
    for nic in &snapshot.network_interfaces.items {
        let nic_id = nic["id"].as_str().map(normalize).unwrap_or_default();
        let has_public_exposure = (!nic_id.is_empty() && public_nics.contains(&nic_id))
            || properties(nic)["ipConfigurations"]
                .as_array()
                .into_iter()
                .flatten()
                .any(|cfg| {
                    let cfg_props = properties(cfg);
                    let direct_pip = cfg_props["publicIPAddress"]["id"]
                        .as_str()
                        .is_some_and(|id| !id.trim().is_empty());
                    let via_lb_pool = cfg_props["loadBalancerBackendAddressPools"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(|pool| pool["id"].as_str().map(normalize))
                        .any(|pool_id| public_lb_pools.contains(&pool_id));
                    let via_lb_nat = cfg_props["loadBalancerInboundNatRules"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(|nat| nat["id"].as_str().map(normalize))
                        .any(|nat_id| public_lb_nat_rules.contains(&nat_id));
                    let via_appgw_pool = cfg_props["applicationGatewayBackendAddressPools"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(|pool| pool["id"].as_str().map(normalize))
                        .any(|pool_id| public_appgw_pools.contains(&pool_id));
                    direct_pip || via_lb_pool || via_lb_nat || via_appgw_pool
                });
        if has_public_exposure {
            if !nic_id.is_empty() {
                public_nics.insert(nic_id);
            }
            if let Some(vm_id) = properties(nic)["virtualMachine"]["id"].as_str() {
                internet_vms.insert(normalize(vm_id));
            }
        }
    }
    for vm in &snapshot.virtual_machines.vms.items {
        let Some(vm_id) = vm["id"].as_str().map(normalize) else {
            continue;
        };
        let attached_public = properties(vm)["networkProfile"]["networkInterfaces"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|nic| nic["id"].as_str().map(normalize))
            .any(|nic_id| public_nics.contains(&nic_id));
        if attached_public {
            internet_vms.insert(vm_id);
        }
    }
    internet_vms
}

fn is_vm_va_extension_name(ext_name: &str) -> bool {
    let lower = ext_name.trim().to_ascii_lowercase();
    lower == "agentlessvmscanning"
        || (lower.contains("vulnerability") && !lower.contains("container"))
}

fn is_container_va_extension_name(ext_name: &str) -> bool {
    let lower = ext_name.trim().to_ascii_lowercase();
    lower.contains("container") && lower.contains("vulnerability")
}

fn assessment_target_resource_id(assessment: &Value) -> String {
    let props = properties(assessment);
    props["resourceDetails"]["id"]
        .as_str()
        .map(normalize)
        .or_else(|| {
            assessment["id"].as_str().map(normalize).and_then(|id| {
                id.split_once("/providers/microsoft.security")
                    .map(|(r, _)| r.to_owned())
            })
        })
        .unwrap_or_default()
}

struct DefenderVmCoverage {
    unhealthy_va_vms: HashSet<String>,
    unhealthy_va_subscription: bool,
    healthy_va_vms: HashSet<String>,
    healthy_va_subscription: bool,
    disabled_vm_extensions: Vec<(String, String)>,
    disabled_extensions: Vec<(String, String, Option<String>)>,
    unhealthy_assessments: Vec<(String, String, String)>,
    any_paid_defender_plan: bool,
    vm_plan_capable: bool,
    vm_agentless_explicitly_enabled: bool,
    any_non_vm_plan_enabled: bool,
}

impl DefenderVmCoverage {
    fn from_snapshot(snapshot: &Snapshot) -> Self {
        let mut cov = Self {
            unhealthy_va_vms: HashSet::new(),
            unhealthy_va_subscription: false,
            healthy_va_vms: HashSet::new(),
            healthy_va_subscription: false,
            disabled_vm_extensions: Vec::new(),
            disabled_extensions: Vec::new(),
            unhealthy_assessments: Vec::new(),
            any_paid_defender_plan: false,
            vm_plan_capable: false,
            vm_agentless_explicitly_enabled: false,
            any_non_vm_plan_enabled: false,
        };

        for (a_idx, assessment) in snapshot.security_assessments.items.iter().enumerate() {
            let props = properties(assessment);
            let display = props["displayName"].as_str().unwrap_or_default();
            let lower = display.to_ascii_lowercase();
            let is_va_coverage = lower.contains("vulnerability assessment")
                || lower.contains("vulnerability management")
                || lower.contains("vulnerability scanning");
            if !is_va_coverage {
                continue;
            }
            let code = props["status"]["code"].as_str().unwrap_or("Unknown");
            let target_id = assessment_target_resource_id(assessment);
            let is_vm_target = target_id.contains("/providers/microsoft.compute/virtualmachines/");
            let is_non_vm_resource = target_id.contains("/providers/") && !is_vm_target;
            let looks_like_vm_assessment = !is_non_vm_resource
                && (!lower.contains("sql") && !lower.contains("container registry"));
            if code.eq_ignore_ascii_case("Unhealthy") {
                let key = format!(
                    "assessment-{}",
                    arm_path_key(assessment["id"].as_str(), &resource_name(assessment), a_idx)
                );
                cov.unhealthy_assessments
                    .push((key, display.to_owned(), target_id.clone()));
                if is_vm_target {
                    cov.unhealthy_va_vms.insert(target_id);
                } else if looks_like_vm_assessment {
                    cov.unhealthy_va_subscription = true;
                }
            } else if code.eq_ignore_ascii_case("Healthy") {
                if is_vm_target {
                    cov.healthy_va_vms.insert(target_id);
                } else if looks_like_vm_assessment {
                    cov.healthy_va_subscription = true;
                }
            }
        }

        let mut seen_disabled: HashSet<(String, String)> = HashSet::new();
        for pricing in &snapshot.pricings.items {
            let plan_name = pricing["name"].as_str().unwrap_or_default();
            if !constants::DEFENDER_VULNERABILITY_PLANS
                .iter()
                .any(|p| p.eq_ignore_ascii_case(plan_name))
            {
                continue;
            }
            let props = properties(pricing);
            let is_standard = props["pricingTier"]
                .as_str()
                .is_some_and(|tier| tier.eq_ignore_ascii_case("Standard"));
            if !is_standard {
                continue;
            }
            cov.any_paid_defender_plan = true;

            let is_vm_plan = plan_name.eq_ignore_ascii_case("VirtualMachines");
            let is_cspm_plan = plan_name.eq_ignore_ascii_case("CloudPosture");
            let is_containers_plan = plan_name.eq_ignore_ascii_case("Containers");

            let mut plan_vm_ext_disabled = false;
            let mut plan_vm_ext_enabled = false;
            let mut plan_container_ext_disabled = false;
            let mut plan_container_ext_enabled = false;
            if let Some(extensions) = props["extensions"].as_array() {
                for ext in extensions {
                    let ext_name = ext["name"].as_str().unwrap_or_default();
                    let is_vm_ext = is_vm_va_extension_name(ext_name);
                    let is_container_ext = is_container_va_extension_name(ext_name);
                    if !is_vm_ext && !is_container_ext {
                        continue;
                    }
                    let enabled = ext["isEnabled"].as_str().unwrap_or_default();
                    if enabled.eq_ignore_ascii_case("False") {
                        if is_vm_ext && (is_vm_plan || is_cspm_plan) {
                            plan_vm_ext_disabled = true;
                            if seen_disabled.insert((normalize(plan_name), normalize(ext_name))) {
                                cov.disabled_vm_extensions
                                    .push((plan_name.to_owned(), ext_name.to_owned()));
                                cov.disabled_extensions.push((
                                    plan_name.to_owned(),
                                    ext_name.to_owned(),
                                    pricing["id"].as_str().map(str::to_owned),
                                ));
                            }
                        } else if (is_containers_plan && (is_container_ext || is_vm_ext))
                            || (is_cspm_plan && is_container_ext)
                        {
                            plan_container_ext_disabled = true;
                            if seen_disabled.insert((normalize(plan_name), normalize(ext_name))) {
                                cov.disabled_extensions.push((
                                    plan_name.to_owned(),
                                    ext_name.to_owned(),
                                    pricing["id"].as_str().map(str::to_owned),
                                ));
                            }
                        }
                    } else if enabled.eq_ignore_ascii_case("True") {
                        if is_vm_ext && (is_vm_plan || is_cspm_plan) {
                            plan_vm_ext_enabled = true;
                        } else if is_container_ext && is_cspm_plan {
                            plan_container_ext_enabled = true;
                        }
                    }
                }
            }

            if is_vm_plan {
                let is_p2 = props["subPlan"]
                    .as_str()
                    .is_some_and(|sub| sub.eq_ignore_ascii_case("P2"));
                if plan_vm_ext_enabled && !plan_vm_ext_disabled {
                    cov.vm_plan_capable = true;
                    cov.vm_agentless_explicitly_enabled = true;
                } else if is_p2 && !plan_vm_ext_disabled {
                    cov.vm_plan_capable = true;
                }
            } else if is_cspm_plan {
                if plan_vm_ext_enabled && !plan_vm_ext_disabled {
                    cov.vm_plan_capable = true;
                    cov.vm_agentless_explicitly_enabled = true;
                }
                if plan_container_ext_enabled && !plan_container_ext_disabled {
                    cov.any_non_vm_plan_enabled = true;
                }
            } else if is_containers_plan && !plan_container_ext_disabled {
                cov.any_non_vm_plan_enabled = true;
            }
        }
        cov
    }

    fn any_active_plan(&self) -> bool {
        self.vm_plan_capable || self.any_non_vm_plan_enabled
    }

    fn has_positive_vm_coverage(&self, vm_id: &str) -> bool {
        if self.unhealthy_va_subscription || self.unhealthy_va_vms.contains(vm_id) {
            return false;
        }
        if self.healthy_va_vms.contains(vm_id) || self.vm_agentless_explicitly_enabled {
            return true;
        }
        self.vm_plan_capable && self.healthy_va_subscription
    }
}

enum Exploitability {
    Exploited,
    NotExploited,
    Unavailable,
}

fn sub_assessment_exploitability(additional: &Value) -> Exploitability {
    let sources = [additional, &additional["data"]];
    let bool_keys = [
        "isExploited",
        "exploited",
        "publicExploit",
        "isExploitInKit",
        "exploitInKit",
        "exploitVerified",
        "knownExploited",
        "exploitedInTheWild",
        "exploitability",
    ];
    let mut saw_false = false;
    for src in sources {
        for key in bool_keys {
            match src[key].as_bool() {
                Some(true) => return Exploitability::Exploited,
                Some(false) => saw_false = true,
                None => {}
            }
        }
        for key in ["exploitability", "exploitStatus"] {
            if let Some(raw) = src[key].as_str().map(normalize) {
                if raw.contains("exploited")
                    || raw.contains("exploit_in_kit")
                    || raw.contains("exploitinkit")
                    || raw.contains("in_the_wild")
                    || raw.contains("inthew")
                    || raw == "active"
                    || raw == "verified"
                    || raw == "true"
                {
                    return Exploitability::Exploited;
                }
                if !raw.is_empty() && raw != "unknown" && raw != "unavailable" {
                    saw_false = true;
                }
            }
        }
    }
    if saw_false {
        Exploitability::NotExploited
    } else {
        Exploitability::Unavailable
    }
}

/// Whether an Update Manager record is of an assessment that looked at the machine. A failed or
/// unfinished one is written with a fresh date too, and found nothing because it read nothing.
/// Azure Resource Graph does not document the status for assessments, so a record without one
/// counts.
fn patch_assessment_ran(record: &Value) -> bool {
    properties(record)["status"]
        .as_str()
        .is_none_or(|status| matches!(status, "Succeeded" | "CompletedWithWarnings"))
}

fn vm_id_from_patch_resource(id: &str) -> Option<String> {
    let lower = normalize(id);
    lower
        .split_once("/patchassessmentresults")
        .map(|(vm_id, _)| vm_id.to_owned())
}

fn defender_vulnerability_sla(snapshot: &Snapshot, as_of: DateTime<Utc>) -> Evaluation {
    let mut eval = Evaluation::new();
    eval.gap(&snapshot.pricings, "Defender pricing configuration");
    eval.gap(&snapshot.security_assessments, "Defender assessments");
    eval.gap(
        &snapshot.security_sub_assessments,
        "Defender sub-assessments",
    );
    eval.gap(
        &snapshot.patch_software_patches,
        "Update Manager software patches",
    );
    eval.gap(
        &snapshot.patch_assessment_results,
        "Update Manager patch assessments",
    );
    eval.gap(&snapshot.virtual_machines.vms, "virtual machines");
    eval.gap(&snapshot.network_interfaces, "network interfaces");
    eval.gap(&snapshot.public_ip_addresses, "public IP addresses");
    eval.gap(&snapshot.load_balancers, "load balancers");
    eval.gap(&snapshot.application_gateways, "application gateways");

    let internet_vms = internet_facing_vm_ids(snapshot);
    let vm_coverage = DefenderVmCoverage::from_snapshot(snapshot);

    let mut patch_assessed_vms: HashSet<String> = HashSet::new();
    for record in snapshot
        .patch_assessment_results
        .items
        .iter()
        .filter(|record| patch_assessment_ran(record))
    {
        if let Some(vm_id) = record["id"].as_str().and_then(vm_id_from_patch_resource) {
            patch_assessed_vms.insert(vm_id);
        }
    }
    for patch in &snapshot.patch_software_patches.items {
        if let Some(vm_id) = patch["id"].as_str().and_then(vm_id_from_patch_resource) {
            patch_assessed_vms.insert(vm_id);
        }
    }

    if snapshot.virtual_machines.vms.items.is_empty() {
        let scanning_active = vm_coverage.any_active_plan()
            || !snapshot.patch_software_patches.items.is_empty()
            || snapshot
                .patch_assessment_results
                .items
                .iter()
                .any(patch_assessment_ran);
        if !scanning_active {
            eval.undecided();
            eval.fact(
                "scanner-inactive".to_owned(),
                "Vulnerability scanning",
                "No paid Defender vulnerability plan is enabled and no Update Manager patch records were returned.".to_owned(),
            );
        }
    } else {
        for (vm_idx, vm) in snapshot.virtual_machines.vms.items.iter().enumerate() {
            let vm_name = resource_name(vm);
            let vm_key = resource_key(vm, vm_idx);
            let vm_id = vm["id"].as_str().map(normalize).unwrap_or_default();
            if !vm_coverage.has_positive_vm_coverage(&vm_id) && !patch_assessed_vms.contains(&vm_id)
            {
                eval.undecided();
                eval.fact(
                    format!("scanner-uncovered-{vm_key}"),
                    "VM scanner coverage missing",
                    format!(
                        "{vm_name}: no active Defender VM vulnerability scanner coverage or Update Manager patch assessment record."
                    ),
                );
            }
        }
    }

    let critical_sla = Duration::hours(constants::CRITICAL_OR_EXPLOITED_PATCH_SLA_HOURS);
    let online_sla = Duration::days(constants::NON_CRITICAL_ONLINE_PATCH_SLA_DAYS);
    let internal_sla = Duration::days(constants::OTHER_PATCH_SLA_DAYS);

    let mut evaluated_findings: usize = 0;
    let mut overdue_findings: usize = 0;
    let mut exploitability_unavailable: usize = 0;

    for (sub_idx, sub) in snapshot.security_sub_assessments.items.iter().enumerate() {
        let props = properties(sub);
        let code = props["status"]["code"].as_str().unwrap_or_default();
        if !code.eq_ignore_ascii_case("Unhealthy") {
            continue;
        }
        if props["additionalData"]["patchable"] == Value::Bool(false) {
            continue;
        }
        if !checked_inc(&mut evaluated_findings) {
            eval.undecided();
            break;
        }
        let name = resource_name(sub);
        let sub_key = format!(
            "subassessment-{}",
            arm_path_key(sub["id"].as_str(), &name, sub_idx)
        );
        let resource_id = assessment_target_resource_id(sub);
        let is_vm = resource_id.contains("/providers/microsoft.compute/virtualmachines/");
        let is_online_or_internet = !is_vm || internet_vms.contains(&resource_id);
        let severity = props["status"]["severity"].as_str().unwrap_or_default();
        let exploitability = sub_assessment_exploitability(&props["additionalData"]);
        let is_exploited = matches!(exploitability, Exploitability::Exploited);
        let exploit_missing = matches!(exploitability, Exploitability::Unavailable);
        let sla = if severity.eq_ignore_ascii_case("Critical") || is_exploited {
            Some(critical_sla)
        } else if severity.eq_ignore_ascii_case("High")
            || severity.eq_ignore_ascii_case("Medium")
            || severity.eq_ignore_ascii_case("Low")
        {
            if exploit_missing {
                let _ = checked_inc(&mut exploitability_unavailable);
            }
            Some(if is_online_or_internet {
                online_sla
            } else {
                internal_sla
            })
        } else {
            None
        };
        let Some(sla) = sla else {
            eval.undecided();
            eval.fact(
                sub_key,
                "Defender finding",
                format!("{name}: unrecognised severity '{severity}'."),
            );
            continue;
        };
        let ts = parse_rfc3339(&props["additionalData"]["publishedTime"])
            .or_else(|| parse_rfc3339(&props["timeGenerated"]));
        let Some(ts) = ts else {
            eval.undecided();
            eval.fact(
                sub_key,
                "Defender finding",
                format!("{name}: missing publishedTime and timeGenerated timestamp."),
            );
            continue;
        };
        let age = as_of.signed_duration_since(ts);
        if age > sla {
            eval.fail_id(Some(&resource_id));
            let _ = checked_inc(&mut overdue_findings);
            let qualifier = if is_exploited && !severity.eq_ignore_ascii_case("Critical") {
                format!("{severity}, exploited")
            } else {
                severity.to_owned()
            };
            let exploit_note = if !severity.eq_ignore_ascii_case("Critical") && exploit_missing {
                " (exploitability metadata not available)"
            } else {
                ""
            };
            eval.fact(
                sub_key,
                "Overdue vulnerability",
                format!(
                    "{name} ({qualifier}): age {}h exceeds ISM SLA {}h{exploit_note}.",
                    age.num_hours(),
                    sla.num_hours()
                ),
            );
        }
    }

    for (patch_idx, patch) in snapshot.patch_software_patches.items.iter().enumerate() {
        if !checked_inc(&mut evaluated_findings) {
            eval.undecided();
            break;
        }
        let props = properties(patch);
        let patch_name = props["patchName"]
            .as_str()
            .or_else(|| patch["id"].as_str())
            .unwrap_or("unnamed patch");
        let patch_key = format!(
            "patch-{}",
            arm_path_key(patch["id"].as_str(), patch_name, patch_idx)
        );
        let vm_id = patch["id"]
            .as_str()
            .and_then(vm_id_from_patch_resource)
            .unwrap_or_default();
        let internet_facing = internet_vms.contains(&vm_id);
        let critical = props["classifications"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .any(|cls| cls.eq_ignore_ascii_case("Critical"));
        if !critical {
            let _ = checked_inc(&mut exploitability_unavailable);
        }
        let sla = if critical {
            critical_sla
        } else if internet_facing {
            online_sla
        } else {
            internal_sla
        };
        let Some(published) = parse_rfc3339(&props["publishedDateTime"]) else {
            eval.undecided();
            eval.fact(
                patch_key,
                "Pending OS patch",
                format!(
                    "{patch_name}: publishedDateTime is absent, so ISM remediation SLA cannot be verified."
                ),
            );
            continue;
        };
        let age = as_of.signed_duration_since(published);
        if age > sla {
            eval.fail_id(Some(&vm_id));
            let _ = checked_inc(&mut overdue_findings);
            let exploit_note = if critical {
                ""
            } else {
                " (exploitability metadata not available)"
            };
            eval.fact(
                patch_key,
                "Overdue OS patch",
                format!(
                    "{patch_name}: age {}h exceeds ISM SLA {}h{exploit_note}.",
                    age.num_hours(),
                    sla.num_hours()
                ),
            );
        }
    }

    let exploit_summary = if exploitability_unavailable > 0 {
        format!(
            " Exploitability metadata was not available for {exploitability_unavailable} non-critical finding(s)/patch(es), so severity-based SLAs were applied."
        )
    } else {
        String::new()
    };
    eval.fact(
        "sla-summary".to_owned(),
        "Vulnerability SLA summary",
        format!(
            "Evaluated {evaluated_findings} patchable findings/patches; {overdue_findings} exceeded ISM remediation timeframes.{exploit_summary}"
        ),
    );
    eval
}

pub(crate) enum RoleAccess {
    Privileged(String),
    ReadOnly,
    Unknown,
}

const BACKUP_PRIVILEGED_TARGETS: &[&str] = &[
    "Microsoft.RecoveryServices/Vaults/write",
    "Microsoft.RecoveryServices/Vaults/delete",
    "Microsoft.RecoveryServices/Vaults/backupPolicies/write",
    "Microsoft.RecoveryServices/Vaults/backupPolicies/delete",
    "Microsoft.RecoveryServices/Vaults/backupFabrics/protectionContainers/protectedItems/write",
    "Microsoft.RecoveryServices/Vaults/backupFabrics/protectionContainers/protectedItems/delete",
    "Microsoft.RecoveryServices/Vaults/backupFabrics/protectionContainers/protectedItems/recoveryPoints/restore/action",
    "Microsoft.RecoveryServices/Vaults/backupFabrics/protectionContainers/protectedItems/recoveryPoints/provisionItemLevelRecoveryAccess/action",
    "Microsoft.DataProtection/backupVaults/write",
    "Microsoft.DataProtection/backupVaults/delete",
    "Microsoft.DataProtection/backupVaults/backupPolicies/write",
    "Microsoft.DataProtection/backupVaults/backupPolicies/delete",
    "Microsoft.DataProtection/backupVaults/backupInstances/write",
    "Microsoft.DataProtection/backupVaults/backupInstances/delete",
    "Microsoft.DataProtection/backupVaults/backupInstances/restore/action",
    "Microsoft.Authorization/roleAssignments/write",
    "Microsoft.Authorization/roleAssignments/delete",
    "Microsoft.Authorization/roleDefinitions/write",
    "Microsoft.Authorization/elevateAccess/action",
];

fn action_grants_backup_privilege(action: &str) -> bool {
    let lower = normalize(action);
    if lower.is_empty() || lower.ends_with("/read") {
        return false;
    }
    if lower == "*"
        || lower == "*/write"
        || lower == "*/delete"
        || lower == "*/action"
        || lower.starts_with("microsoft.recoveryservices/vaults/")
        || lower == "microsoft.recoveryservices/vaults"
        || lower.starts_with("microsoft.recoveryservices/*")
        || lower.starts_with("microsoft.dataprotection/backupvaults/")
        || lower == "microsoft.dataprotection/backupvaults"
        || lower.starts_with("microsoft.dataprotection/*")
        || lower.starts_with("microsoft.authorization/roleassignments/")
        || lower.starts_with("microsoft.authorization/roledefinitions/")
        || lower.starts_with("microsoft.authorization/elevateaccess/")
        || lower.starts_with("microsoft.authorization/*")
    {
        return true;
    }
    BACKUP_PRIVILEGED_TARGETS
        .iter()
        .any(|target| action_matches(&lower, target))
}

fn action_is_unexcluded(action: &str, not_actions: &[&str]) -> bool {
    let lower = normalize(action);
    if !lower.contains('*') {
        return !not_actions
            .iter()
            .any(|excluded| action_matches(excluded, &lower));
    }
    let matches_any_unexcluded_target = BACKUP_PRIVILEGED_TARGETS.iter().any(|target| {
        action_matches(&lower, target)
            && !not_actions
                .iter()
                .any(|excluded| action_matches(excluded, target))
    });
    if matches_any_unexcluded_target {
        return true;
    }
    // A vault- or authorization-scoped wildcard outside the sample list still grants privileges
    // unless explicitly excluded.
    let privileged_scope = lower.starts_with("microsoft.recoveryservices/")
        || lower.starts_with("microsoft.dataprotection/")
        || lower.starts_with("microsoft.authorization/");
    privileged_scope
        && !not_actions
            .iter()
            .any(|excluded| action_matches(excluded, &lower))
}

pub(crate) fn classify_role(role_definition_id: &str, definitions: &[Value]) -> RoleAccess {
    let norm = normalize(role_definition_id);
    let guid = norm.rsplit('/').next().unwrap_or(norm.as_str());
    for (known_id, name) in constants::BACKUP_PRIVILEGED_ROLE_IDS {
        if guid.eq_ignore_ascii_case(known_id) {
            return RoleAccess::Privileged((*name).to_owned());
        }
    }
    for (known_id, _) in constants::BACKUP_READ_ONLY_ROLE_IDS {
        if guid.eq_ignore_ascii_case(known_id) {
            return RoleAccess::ReadOnly;
        }
    }
    let found = definitions.iter().find(|def| {
        def["id"].as_str().is_some_and(|id| normalize(id) == norm)
            || def["name"]
                .as_str()
                .is_some_and(|name| normalize(name) == guid)
    });
    let Some(def) = found else {
        return RoleAccess::Unknown;
    };
    let props = properties(def);
    let role_name = props["roleName"].as_str().unwrap_or(guid).to_owned();
    let Some(perms) = props["permissions"].as_array() else {
        return RoleAccess::Unknown;
    };
    if perms.is_empty() {
        return RoleAccess::Unknown;
    }
    for entry in perms {
        // Control-plane `actions` are evaluated strictly against `notActions`; `notDataActions`
        // never excludes control-plane `actions` in Azure RBAC.
        let actions: Vec<&str> = entry["actions"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect();
        let not_actions: Vec<&str> = entry["notActions"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect();
        for action in &actions {
            if action_grants_backup_privilege(action) && action_is_unexcluded(action, &not_actions)
            {
                return RoleAccess::Privileged(role_name);
            }
        }
        // Data-plane `dataActions` are evaluated strictly against `notDataActions`.
        let data_actions: Vec<&str> = entry["dataActions"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect();
        let not_data_actions: Vec<&str> = entry["notDataActions"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect();
        for action in &data_actions {
            if action_grants_backup_privilege(action)
                && action_is_unexcluded(action, &not_data_actions)
            {
                return RoleAccess::Privileged(role_name);
            }
        }
    }
    RoleAccess::ReadOnly
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum TenantGroupReadError {
    PermissionDenied,
    CredentialExpired,
    RateLimited,
}

impl TenantGroupReadError {
    pub(super) fn from_source(error: SourceError) -> Option<Self> {
        match error {
            SourceError::PermissionDenied => Some(Self::PermissionDenied),
            SourceError::CredentialExpired => Some(Self::CredentialExpired),
            SourceError::RateLimited => Some(Self::RateLimited),
            _ => None,
        }
    }

    pub(super) fn key(self) -> &'static str {
        match self {
            Self::PermissionDenied => "gap-entra-groups-permission-denied",
            Self::CredentialExpired => "gap-entra-groups-credential-expired",
            Self::RateLimited => "gap-entra-groups-rate-limited",
        }
    }

    pub(super) fn log_key(self) -> &'static str {
        match self {
            Self::PermissionDenied => "gap-log-entra-groups-permission-denied",
            Self::CredentialExpired => "gap-log-entra-groups-credential-expired",
            Self::RateLimited => "gap-log-entra-groups-rate-limited",
        }
    }
}

pub(super) struct CollapsedEntraGroupGap {
    pub(super) error: SourceError,
    pub(super) count: usize,
    pub(super) first_target: String,
    pub(super) first_group_id: String,
    pub(super) first_role_name: String,
}

pub(super) fn describe_entra_group_error(error: SourceError) -> &'static str {
    match error {
        SourceError::PermissionDenied => {
            "Microsoft Entra ID refused to read group members (missing GroupMember.ReadBasic.All permission)"
        }
        SourceError::NotFound => "the group was not found in Microsoft Entra ID",
        SourceError::CredentialExpired => {
            "the Microsoft Entra ID credential expired or was invalid"
        }
        SourceError::RateLimited => "Microsoft Graph rate-limited the group member read",
        SourceError::PaginationGap => {
            "the Microsoft Entra ID transitive member listing was incomplete"
        }
        SourceError::Unavailable => {
            "Microsoft Entra ID could not be reached or returned an unexpected response while reading group members"
        }
        SourceError::ProviderNotRegistered => {
            "Microsoft Entra ID group member reads are not available for this tenant"
        }
        SourceError::ResponseTooLarge => {
            open_compliance_core::connector_response_limit::RESPONSE_TOO_LARGE_PHRASE
        }
    }
}

fn backup_vault_rbac_controls(snapshot: &Snapshot, settings: &Settings) -> Evaluation {
    let mut eval = Evaluation::new();
    eval.settings = Some(settings.clone());
    eval.gap(&snapshot.recovery_vaults.vaults, "Recovery Services vaults");
    eval.gap(
        &snapshot.backup_vaults.vaults,
        "Data Protection backup vaults",
    );

    let no_vaults = snapshot.recovery_vaults.vaults.items.is_empty()
        && snapshot.backup_vaults.vaults.items.is_empty();
    let has_vault_gap = snapshot.recovery_vaults.vaults.gap.is_some()
        || snapshot.backup_vaults.vaults.gap.is_some();
    if no_vaults {
        if !has_vault_gap {
            eval.outcome = Outcome::NotApplicable;
            eval.fact(
                "none-backup-vaults".to_owned(),
                "Nothing to check",
                "The subscription has no Azure Backup vaults.".to_owned(),
            );
        } else {
            eval.undecided();
        }
        eval.judged = Some(to_judged_value(&BackupVaultRbacJudged::Evaluated(
            BackupVaultRbacInputs {
                vaults_present: false,
                has_vault_gap,
                privileged_principals: Vec::new(),
                has_unidentified_direct_principal: false,
                has_unresolved: false,
            },
        )));
        return eval;
    }

    eval.gap(&snapshot.role_definitions, "role definitions");

    let Some(approved_list) = settings.names(APPROVED_BACKUP_ADMIN_PRINCIPALS.key) else {
        eval.missing_setting(&APPROVED_BACKUP_ADMIN_PRINCIPALS);
        eval.judged = Some(to_judged_value(&BackupVaultRbacJudged::Evaluated(
            BackupVaultRbacInputs {
                vaults_present: true,
                has_vault_gap,
                privileged_principals: Vec::new(),
                has_unidentified_direct_principal: false,
                has_unresolved: snapshot.role_definitions.gap.is_some(),
            },
        )));
        return eval;
    };
    let approved_set: HashSet<String> = approved_list.into_iter().map(|p| normalize(&p)).collect();

    let vaults: Vec<(&str, usize, &Value, &Listing)> = snapshot
        .recovery_vaults
        .vaults
        .items
        .iter()
        .enumerate()
        .zip(snapshot.recovery_vaults.role_assignments.iter())
        .map(|((idx, vault), assignments)| ("rsv", idx, vault, assignments))
        .chain(
            snapshot
                .backup_vaults
                .vaults
                .items
                .iter()
                .enumerate()
                .zip(snapshot.backup_vaults.role_assignments.iter())
                .map(|((idx, vault), assignments)| ("dpv", idx, vault, assignments)),
        )
        .collect();

    let backup_group_ids: HashSet<String> = vaults
        .iter()
        .flat_map(|(_, _, _, assignments)| assignments.items.iter())
        .filter_map(|assignment| {
            let props = properties(assignment);
            let is_group = props["principalType"]
                .as_str()
                .is_some_and(|kind| kind.trim().eq_ignore_ascii_case("Group"));
            if !is_group {
                return None;
            }
            let role_def_id = props["roleDefinitionId"].as_str().unwrap_or_default();
            if !matches!(
                classify_role(role_def_id, &snapshot.role_definitions.items),
                RoleAccess::Privileged(_)
            ) {
                return None;
            }
            props["principalId"]
                .as_str()
                .map(normalize)
                .filter(|pid| !pid.is_empty())
        })
        .collect();
    let any_group_read = backup_group_ids.iter().any(|group_id| {
        snapshot
            .entra_group_members
            .get(group_id)
            .is_some_and(|group| group.error.is_none() || !group.members.is_empty())
    });
    let any_direct_assignment = vaults.iter().any(|(_, _, _, assignments)| {
        assignments.items.iter().any(|assignment| {
            let props = properties(assignment);
            let principal_type = props["principalType"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("Unknown");
            let role_def_id = props["roleDefinitionId"].as_str().unwrap_or_default();
            match classify_role(role_def_id, &snapshot.role_definitions.items) {
                RoleAccess::ReadOnly => true,
                RoleAccess::Privileged(_) => {
                    !principal_type.eq_ignore_ascii_case("Group")
                        && !principal_type.eq_ignore_ascii_case("ForeignGroup")
                }
                RoleAccess::Unknown => false,
            }
        })
    });
    let any_observed = any_group_read || any_direct_assignment;

    let mut tenant_entra_gaps: BTreeMap<TenantGroupReadError, CollapsedEntraGroupGap> =
        BTreeMap::new();
    let mut approved_direct_count: usize = 0;
    let mut approved_group_member_count: usize = 0;
    let mut approved_group_assignments: usize = 0;
    let mut failing_rows: Vec<(String, String, String)> = Vec::new();
    let mut undecided_rows: Vec<(String, String, String)> = Vec::new();
    let mut passing_detail_rows: Vec<(String, String, String)> = Vec::new();
    let mut privileged_principals: BTreeSet<String> = BTreeSet::new();
    let mut has_unidentified_direct_principal = false;
    let mut has_unresolved = snapshot.role_definitions.gap.is_some();

    for (kind, v_idx, vault, assignments) in vaults {
        let vault_name = resource_name(vault);
        let v_key = vault_key(kind, vault, v_idx);
        if let Some(err) = assignments.gap {
            has_unresolved = true;
            eval.note_gap(any_observed || !assignments.items.is_empty(), err.reason());
            eval.undecided();
            undecided_rows.push((
                format!("gap-role-assignments-{v_key}"),
                "Not read".to_owned(),
                format!(
                    "The role assignments of {vault_name} could not be read in full: {}.",
                    err.describe()
                ),
            ));
        }
        for (a_idx, assignment) in assignments.items.iter().enumerate() {
            let props = properties(assignment);
            let principal_id = props["principalId"]
                .as_str()
                .map(normalize)
                .unwrap_or_default();
            let principal_type = props["principalType"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("Unknown");
            let role_def_id = props["roleDefinitionId"].as_str().unwrap_or_default();
            let assign_disc = assignment["name"]
                .as_str()
                .map(normalize)
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| {
                    let role_guid = role_def_id
                        .trim()
                        .rsplit('/')
                        .next()
                        .unwrap_or("role")
                        .to_ascii_lowercase();
                    format!("{role_guid}-{a_idx}")
                });
            let key_pid = if principal_id.is_empty() {
                "unknown"
            } else {
                principal_id.as_str()
            };
            let obs_key = format!("role-{v_key}-{key_pid}-{assign_disc}-{a_idx}");
            match classify_role(role_def_id, &snapshot.role_definitions.items) {
                RoleAccess::ReadOnly => {}
                RoleAccess::Unknown => {
                    has_unresolved = true;
                    eval.undecided();
                    undecided_rows.push((
                        obs_key,
                        "Vault role assignment".to_owned(),
                        format!(
                            "{vault_name}: principal {principal_id} holds unrecognised role definition {role_def_id}."
                        ),
                    ));
                }
                RoleAccess::Privileged(role_name) => {
                    if principal_type.eq_ignore_ascii_case("ForeignGroup") {
                        has_unresolved = true;
                        eval.undecided();
                        undecided_rows.push((
                            obs_key,
                            "Group role assignment".to_owned(),
                            format!(
                                "{vault_name}: {principal_type} {principal_id} holds {role_name}; group membership cannot be expanded via ARM."
                            ),
                        ));
                    } else if principal_type.eq_ignore_ascii_case("Group") {
                        if principal_id.is_empty() {
                            has_unresolved = true;
                            eval.undecided();
                            undecided_rows.push((
                                obs_key,
                                "Group role assignment".to_owned(),
                                format!(
                                    "{vault_name}: Group role assignment for {role_name} omitted principalId, so group membership cannot be verified."
                                ),
                            ));
                            continue;
                        }
                        match snapshot.entra_group_members.get(&principal_id) {
                            None => {
                                has_unresolved = true;
                                eval.undecided();
                                undecided_rows.push((
                                    obs_key,
                                    "Group role assignment".to_owned(),
                                    format!(
                                        "{vault_name}: Group {principal_id} holds {role_name}; Microsoft Entra ID is not connected for this workspace, so group membership cannot be expanded."
                                    ),
                                ));
                            }
                            Some(group) => {
                                match &group.error {
                                    Some(GroupResolutionError::EntraNotConfigured) => {
                                        has_unresolved = true;
                                        eval.undecided();
                                        undecided_rows.push((
                                            obs_key,
                                            "Group role assignment".to_owned(),
                                            format!(
                                                "{vault_name}: Group {principal_id} holds {role_name}; Microsoft Entra ID is not connected for this workspace, so group membership cannot be expanded."
                                            ),
                                        ));
                                        continue;
                                    }
                                    Some(GroupResolutionError::EntraDisconnected) => {
                                        has_unresolved = true;
                                        eval.undecided();
                                        undecided_rows.push((
                                            obs_key,
                                            "Group role assignment".to_owned(),
                                            format!(
                                                "{vault_name}: Group {principal_id} holds {role_name}; Microsoft Entra ID is disconnected, so group membership cannot be read."
                                            ),
                                        ));
                                        continue;
                                    }
                                    Some(GroupResolutionError::DifferentTenant) => {
                                        has_unresolved = true;
                                        eval.undecided();
                                        undecided_rows.push((
                                            obs_key,
                                            "Group role assignment".to_owned(),
                                            format!(
                                                "{vault_name}: Group {principal_id} holds {role_name}; the connected Microsoft Entra ID connector belongs to a different tenant, so group membership cannot be read."
                                            ),
                                        ));
                                        continue;
                                    }
                                    Some(GroupResolutionError::ReadFailed(err)) => {
                                        has_unresolved = true;
                                        eval.note_gap(
                                            any_observed || !group.members.is_empty(),
                                            err.reason(),
                                        );
                                        eval.undecided();
                                        if let Some(kind) = TenantGroupReadError::from_source(*err)
                                        {
                                            tenant_entra_gaps
                                                .entry(kind)
                                                .and_modify(|gap| {
                                                    gap.count = gap.count.saturating_add(1);
                                                })
                                                .or_insert_with(|| CollapsedEntraGroupGap {
                                                    error: *err,
                                                    count: 1,
                                                    first_target: vault_name.clone(),
                                                    first_group_id: principal_id.clone(),
                                                    first_role_name: role_name.clone(),
                                                });
                                        } else {
                                            let reason = describe_entra_group_error(*err);
                                            undecided_rows.push((
                                                obs_key.clone(),
                                                "Group role assignment".to_owned(),
                                                format!(
                                                    "{vault_name}: Group {principal_id} holds {role_name}; {reason}."
                                                ),
                                            ));
                                        }
                                    }
                                    None => {}
                                }
                                if group.members.is_empty() && group.error.is_none() {
                                    passing_detail_rows.push((
                                        obs_key,
                                        "Empty group role assignment".to_owned(),
                                        format!(
                                            "{vault_name}: Group {principal_id} holds {role_name} and has no user or service principal members in Microsoft Entra ID."
                                        ),
                                    ));
                                } else {
                                    let mut group_had_approved = false;
                                    for (m_idx, member) in group.members.iter().enumerate() {
                                        let member_id_norm = normalize(&member.id);
                                        let key_id = if member_id_norm.is_empty() {
                                            "unknown"
                                        } else {
                                            member_id_norm.as_str()
                                        };
                                        let member_key =
                                            format!("{obs_key}-member-{m_idx}-{key_id}");
                                        let display_suffix = member
                                            .display_name
                                            .as_deref()
                                            .map(str::trim)
                                            .filter(|name| !name.is_empty())
                                            .map(|name| format!(" ({name})"))
                                            .unwrap_or_default();
                                        let kind_label = match member.kind {
                                            GroupMemberKind::User => "User",
                                            GroupMemberKind::ServicePrincipal => "ServicePrincipal",
                                            GroupMemberKind::Other => {
                                                has_unresolved = true;
                                                eval.undecided();
                                                undecided_rows.push((
                                                    member_key,
                                                    "Group role assignment".to_owned(),
                                                    format!(
                                                        "{vault_name}: Group {principal_id} holds {role_name} and contains an unrecognised directory member {}{display_suffix}.",
                                                        member.id
                                                    ),
                                                ));
                                                continue;
                                            }
                                        };
                                        if member_id_norm.is_empty() {
                                            has_unresolved = true;
                                            eval.undecided();
                                            undecided_rows.push((
                                                member_key,
                                                "Group role assignment".to_owned(),
                                                format!(
                                                    "{vault_name}: Group {principal_id} holds {role_name} and contains a {kind_label} member without an object ID{display_suffix}."
                                                ),
                                            ));
                                        } else {
                                            privileged_principals.insert(member_id_norm.clone());
                                            if !approved_set.contains(&member_id_norm) {
                                                eval.fail_resource(assignment);
                                                failing_rows.push((
                                                    member_key,
                                                    "Unapproved backup access".to_owned(),
                                                    format!(
                                                        "{vault_name}: unapproved {kind_label} {}{display_suffix} (via Group {principal_id}) holds {role_name}.",
                                                        member.id
                                                    ),
                                                ));
                                            } else {
                                                group_had_approved = true;
                                                approved_group_member_count =
                                                    approved_group_member_count.saturating_add(1);
                                            }
                                        }
                                    }
                                    if group_had_approved {
                                        approved_group_assignments =
                                            approved_group_assignments.saturating_add(1);
                                    }
                                }
                            }
                        }
                    } else {
                        if principal_id.is_empty() {
                            has_unidentified_direct_principal = true;
                        } else {
                            privileged_principals.insert(principal_id.clone());
                        }
                        if !approved_set.contains(&principal_id) {
                            eval.fail_resource(assignment);
                            failing_rows.push((
                                obs_key,
                                "Unapproved backup access".to_owned(),
                                format!(
                                    "{vault_name}: unapproved {principal_type} {principal_id} holds {role_name}."
                                ),
                            ));
                        } else {
                            approved_direct_count = approved_direct_count.saturating_add(1);
                        }
                    }
                }
            }
        }
    }

    for (kind, gap) in tenant_entra_gaps {
        let reason = describe_entra_group_error(gap.error);
        let detail = if gap.count == 1 {
            format!(
                "{}: Group {} holds {}; {reason}.",
                gap.first_target, gap.first_group_id, gap.first_role_name
            )
        } else {
            format!(
                "{}: Group {} holds {} (and {} other group assignment(s)); {reason}.",
                gap.first_target,
                gap.first_group_id,
                gap.first_role_name,
                gap.count - 1
            )
        };
        eval.fact(kind.key().to_owned(), "Group role assignment", detail);
    }

    if approved_direct_count > 0 || approved_group_member_count > 0 {
        eval.fact(
            "approved-backup-admins-summary".to_owned(),
            "Approved backup admin summary",
            format!(
                "Verified {approved_direct_count} approved direct assignment(s) and {approved_group_member_count} approved transitive group member(s) across {approved_group_assignments} resolved group assignment(s)."
            ),
        );
    }

    for (key, label, detail) in failing_rows
        .into_iter()
        .chain(undecided_rows)
        .chain(passing_detail_rows)
    {
        eval.trimmable_fact(key, &label, detail);
    }

    eval.judged = Some(to_judged_value(&BackupVaultRbacJudged::Evaluated(
        BackupVaultRbacInputs {
            vaults_present: true,
            has_vault_gap,
            privileged_principals: privileged_principals.into_iter().collect(),
            has_unidentified_direct_principal,
            has_unresolved,
        },
    )));
    eval
}

fn collect_windows_vm_packages(
    windows_vms: &[(usize, &Value)],
    assignments: &[Value],
) -> (Vec<String>, Vec<Vec<(usize, PackageCompliance)>>) {
    let mut per_vm_maps: Vec<BTreeMap<String, PackageCompliance>> =
        Vec::with_capacity(windows_vms.len());
    let mut all_packages: BTreeSet<String> = BTreeSet::new();
    for &(_, vm) in windows_vms {
        let vm_id = vm["id"].as_str().map(normalize).unwrap_or_default();
        let mut vm_map: BTreeMap<String, PackageCompliance> = BTreeMap::new();
        for item in assignments {
            let props = properties(item);
            let target_matches = props["targetResourceId"]
                .as_str()
                .map(normalize)
                .is_some_and(|target| target == vm_id)
                || item["id"].as_str().map(normalize).is_some_and(|id| {
                    !vm_id.is_empty()
                        && id.starts_with(&format!(
                            "{vm_id}/providers/microsoft.guestconfiguration/"
                        ))
                });
            if !target_matches {
                continue;
            }
            let status = match props["complianceStatus"].as_str().map(normalize).as_deref() {
                Some("compliant") => PackageCompliance::Compliant,
                Some("noncompliant") => PackageCompliance::NonCompliant,
                _ => PackageCompliance::Other,
            };
            let gc_name = props["guestConfiguration"]["name"]
                .as_str()
                .map(normalize)
                .filter(|s| !s.is_empty());
            let item_name = item["name"]
                .as_str()
                .map(normalize)
                .filter(|s| !s.is_empty());
            let mut names: BTreeSet<String> = BTreeSet::new();
            if let Some(name) = gc_name {
                names.insert(name);
            }
            if let Some(name) = item_name {
                names.insert(name);
            }
            for name in names {
                all_packages.insert(name.clone());
                vm_map
                    .entry(name)
                    .and_modify(|existing| *existing = merge_package_compliance(*existing, status))
                    .or_insert(status);
            }
        }
        per_vm_maps.push(vm_map);
    }
    let packages: Vec<String> = all_packages.into_iter().collect();
    let encoded_vms: Vec<Vec<(usize, PackageCompliance)>> = per_vm_maps
        .into_iter()
        .map(|vm_map| {
            vm_map
                .into_iter()
                .filter_map(|(name, compliance)| {
                    packages
                        .binary_search(&name)
                        .ok()
                        .map(|idx| (idx, compliance))
                })
                .collect()
        })
        .collect();
    (packages, encoded_vms)
}

fn machine_config_windows_hardening(snapshot: &Snapshot, settings: &Settings) -> Evaluation {
    let mut eval = Evaluation::new();
    eval.settings = Some(settings.clone());
    let vms = &snapshot.virtual_machines.vms;
    eval.gap(vms, "virtual machines");

    let windows_vms: Vec<(usize, &Value)> = vms
        .items
        .iter()
        .enumerate()
        .filter(|(_, vm)| is_windows_vm(vm))
        .collect();
    if windows_vms.is_empty() && vms.gap.is_none() {
        eval.outcome = Outcome::NotApplicable;
        eval.fact(
            "none-windows-vms".to_owned(),
            "Nothing to check",
            "The subscription has no Windows virtual machines.".to_owned(),
        );
        eval.judged = Some(to_judged_value(&MachineConfigJudged::Evaluated(
            MachineConfigInputs {
                has_vm_gap: false,
                has_assignment_gap: false,
                packages: Vec::new(),
                windows_vms: Vec::new(),
            },
        )));
        return eval;
    }

    eval.gap(
        &snapshot.guest_config_assignments,
        "Machine Configuration assignments",
    );
    let (packages, recorded_vms) =
        collect_windows_vm_packages(&windows_vms, &snapshot.guest_config_assignments.items);
    let judged = MachineConfigJudged::Evaluated(MachineConfigInputs {
        has_vm_gap: vms.gap.is_some(),
        has_assignment_gap: snapshot.guest_config_assignments.gap.is_some(),
        packages,
        windows_vms: recorded_vms,
    });
    eval.judged = Some(to_judged_value(&judged));

    let Some(required) = settings
        .names(REQUIRED_MACHINE_CONFIG_PACKAGES.key)
        .filter(|pkgs| !pkgs.is_empty())
    else {
        eval.missing_setting_or_none(
            &REQUIRED_MACHINE_CONFIG_PACKAGES,
            is_state_none(settings, REQUIRED_MACHINE_CONFIG_PACKAGES.key),
        );
        return eval;
    };

    let unique_packages: BTreeSet<String> = required.iter().map(|p| normalize(p)).collect();

    for (vm_idx, vm) in windows_vms {
        let vm_name = resource_name(vm);
        let vm_key = resource_key(vm, vm_idx);
        let vm_id = vm["id"].as_str().map(normalize).unwrap_or_default();
        for pkg_norm in &unique_packages {
            let matches: Vec<&Value> = snapshot
                .guest_config_assignments
                .items
                .iter()
                .filter(|item| {
                    let props = properties(item);
                    let target_matches = props["targetResourceId"]
                        .as_str()
                        .map(normalize)
                        .is_some_and(|target| target == vm_id)
                        || item["id"].as_str().map(normalize).is_some_and(|id| {
                            !vm_id.is_empty()
                                && id.starts_with(&format!(
                                    "{vm_id}/providers/microsoft.guestconfiguration/"
                                ))
                        });
                    let pkg_matches = props["guestConfiguration"]["name"]
                        .as_str()
                        .map(normalize)
                        .is_some_and(|name| name == *pkg_norm)
                        || item["name"]
                            .as_str()
                            .map(normalize)
                            .is_some_and(|name| name == *pkg_norm);
                    target_matches && pkg_matches
                })
                .collect();
            let obs_key = format!("mc-{vm_key}-{pkg_norm}");
            if matches.is_empty() {
                if snapshot.guest_config_assignments.gap.is_some() {
                    eval.undecided();
                    eval.trimmable_fact(
                        obs_key,
                        "Machine Configuration not verified",
                        format!(
                            "{vm_name}: package {pkg_norm} could not be verified because assignments were not read in full."
                        ),
                    );
                } else {
                    eval.fail_resource(vm);
                    eval.trimmable_fact(
                        obs_key,
                        "Missing Machine Configuration",
                        format!("{vm_name}: missing required package {pkg_norm}."),
                    );
                }
                continue;
            }
            let statuses: Vec<&str> = matches
                .iter()
                .map(|assignment| {
                    properties(assignment)["complianceStatus"]
                        .as_str()
                        .unwrap_or("Unknown")
                })
                .collect();
            if statuses
                .iter()
                .any(|status| status.eq_ignore_ascii_case("NonCompliant"))
            {
                eval.fail_resource(vm);
                eval.trimmable_fact(
                    obs_key,
                    "Machine Configuration",
                    format!(
                        "{vm_name}: {pkg_norm} has NonCompliant assignment (statuses: {}).",
                        statuses.join(", ")
                    ),
                );
            } else if statuses
                .iter()
                .all(|status| status.eq_ignore_ascii_case("Compliant"))
            {
                eval.trimmable_fact(
                    obs_key,
                    "Machine Configuration",
                    format!("{vm_name}: {pkg_norm} is Compliant."),
                );
            } else {
                eval.undecided();
                eval.trimmable_fact(
                    obs_key,
                    "Machine Configuration",
                    format!(
                        "{vm_name}: {pkg_norm} reports status {}.",
                        statuses.join(", ")
                    ),
                );
            }
        }
    }
    eval
}

fn defender_vulnerability_scanning_coverage(
    snapshot: &Snapshot,
    as_of: DateTime<Utc>,
) -> Evaluation {
    let mut eval = Evaluation::new();
    eval.gap(&snapshot.pricings, "Defender pricing configuration");
    eval.gap(&snapshot.security_assessments, "Defender assessments");
    eval.gap(
        &snapshot.patch_assessment_results,
        "Update Manager patch assessments",
    );
    eval.gap(&snapshot.virtual_machines.vms, "virtual machines");
    eval.gap(&snapshot.network_interfaces, "network interfaces");
    eval.gap(&snapshot.public_ip_addresses, "public IP addresses");
    eval.gap(&snapshot.load_balancers, "load balancers");
    eval.gap(&snapshot.application_gateways, "application gateways");

    let vm_coverage = DefenderVmCoverage::from_snapshot(snapshot);
    for (key, display, target_id) in &vm_coverage.unhealthy_assessments {
        eval.fail_id(Some(target_id));
        eval.fact(
            key.clone(),
            "Scanner coverage assessment",
            format!("{display}: Unhealthy."),
        );
    }

    let mut latest_patch_scan: HashMap<String, DateTime<Utc>> = HashMap::new();
    // Machines whose assessment is still running or did not finish: it neither shows a scan nor
    // proves there is none.
    let mut unfinished_patch_scan: HashSet<String> = HashSet::new();
    for record in &snapshot.patch_assessment_results.items {
        let Some(vm_id) = record["id"].as_str().and_then(vm_id_from_patch_resource) else {
            continue;
        };
        if !patch_assessment_ran(record) {
            unfinished_patch_scan.insert(vm_id);
            continue;
        }
        let ts = parse_rfc3339(&properties(record)["lastModifiedDateTime"])
            .or_else(|| parse_rfc3339(&properties(record)["startDateTime"]));
        if let Some(ts) = ts {
            latest_patch_scan
                .entry(vm_id)
                .and_modify(|existing| {
                    if ts > *existing {
                        *existing = ts;
                    }
                })
                .or_insert(ts);
        }
    }

    if !vm_coverage.any_paid_defender_plan
        && latest_patch_scan.is_empty()
        && unfinished_patch_scan.is_empty()
        && vm_coverage.unhealthy_assessments.is_empty()
        && vm_coverage.healthy_va_vms.is_empty()
    {
        eval.undecided();
        eval.fact(
            "scanner-absent".to_owned(),
            "Vulnerability scanning coverage",
            "Defender vulnerability plans are Free and no Update Manager patch assessments exist."
                .to_owned(),
        );
        return eval;
    }

    let defender_read_gap =
        snapshot.pricings.gap.is_some() || snapshot.security_assessments.gap.is_some();
    let scan_read_gap = defender_read_gap || snapshot.patch_assessment_results.gap.is_some();

    let internet_vms = internet_facing_vm_ids(snapshot);
    let daily = Duration::hours(constants::DAILY_SCAN_INTERVAL_HOURS);
    let fortnightly = Duration::days(constants::FORTNIGHTLY_SCAN_INTERVAL_DAYS);

    let mut any_vm_failed = false;
    for (vm_idx, vm) in snapshot.virtual_machines.vms.items.iter().enumerate() {
        let vm_name = resource_name(vm);
        let vm_key = resource_key(vm, vm_idx);
        let vm_id = vm["id"].as_str().map(normalize).unwrap_or_default();
        let internet_facing = internet_vms.contains(&vm_id);
        let cadence = if internet_facing { daily } else { fortnightly };
        let cadence_label = if internet_facing {
            "24h (daily)"
        } else {
            "14d (fortnightly)"
        };
        let defender_vm_covered = vm_coverage.has_positive_vm_coverage(&vm_id);
        let obs_key = format!("scan-{vm_key}");
        match latest_patch_scan.get(&vm_id) {
            Some(last_scan) => {
                let age = as_of.signed_duration_since(*last_scan);
                if age <= cadence {
                    eval.fact(
                        obs_key,
                        "VM vulnerability scan",
                        format!(
                            "{vm_name}: scanned {}h ago (within {cadence_label}).",
                            age.num_hours()
                        ),
                    );
                } else if defender_vm_covered {
                    eval.fact(
                        obs_key,
                        "VM vulnerability scan",
                        format!("{vm_name}: covered by active Defender VM vulnerability scanning."),
                    );
                } else if defender_read_gap {
                    eval.undecided();
                    eval.fact(
                        obs_key,
                        "VM scan not verified",
                        format!(
                            "{vm_name}: patch assessment is {}h old and Defender coverage could not be read in full.",
                            age.num_hours()
                        ),
                    );
                } else {
                    any_vm_failed = true;
                    eval.fail_resource(vm);
                    eval.fact(
                        obs_key,
                        "Stale VM scan",
                        format!(
                            "{vm_name}: latest patch assessment is {}h old, exceeding {cadence_label}, with no active Defender VM vulnerability assessment.",
                            age.num_hours()
                        ),
                    );
                }
            }
            None if defender_vm_covered => {
                eval.fact(
                    obs_key,
                    "VM vulnerability scan",
                    format!("{vm_name}: covered by active Defender VM vulnerability scanning."),
                );
            }
            None if scan_read_gap => {
                eval.undecided();
                eval.fact(
                    obs_key,
                    "VM scan not verified",
                    format!(
                        "{vm_name}: vulnerability scan coverage could not be verified because a source was not read in full."
                    ),
                );
            }
            None if unfinished_patch_scan.contains(&vm_id) => {
                eval.undecided();
                eval.fact(
                    obs_key,
                    "VM scan not finished",
                    format!(
                        "{vm_name}: the latest Update Manager assessment has not finished successfully, so it does not show whether the machine was scanned within {cadence_label}."
                    ),
                );
            }
            None => {
                any_vm_failed = true;
                eval.fail_resource(vm);
                eval.fact(
                    obs_key,
                    "Missing VM scan",
                    format!(
                        "{vm_name}: no active Defender VM vulnerability assessment or Update Manager scan within {cadence_label}."
                    ),
                );
            }
        }
    }

    if snapshot.virtual_machines.vms.items.is_empty() && snapshot.virtual_machines.vms.gap.is_none()
    {
        if !vm_coverage.any_active_plan() && latest_patch_scan.is_empty() {
            if !scan_read_gap && !vm_coverage.disabled_extensions.is_empty() {
                for (plan_name, ext_name, plan_id) in &vm_coverage.disabled_extensions {
                    eval.fail_id(plan_id.as_deref());
                    eval.fact(
                        format!("extension-{}-{}", normalize(plan_name), normalize(ext_name)),
                        "Disabled scanner extension",
                        format!("{plan_name} extension {ext_name} is disabled."),
                    );
                }
            } else if vm_coverage.unhealthy_assessments.is_empty() {
                eval.undecided();
                eval.fact(
                    "scanner-inactive".to_owned(),
                    "Vulnerability scanning coverage",
                    "No active Defender vulnerability scanning plan or Update Manager patch assessment provides coverage for this subscription.".to_owned(),
                );
            }
        } else if vm_coverage.any_active_plan() && vm_coverage.unhealthy_assessments.is_empty() {
            eval.fact(
                "scanner-active".to_owned(),
                "Vulnerability scanning coverage",
                "Active Defender vulnerability scanning plan is enabled for this subscription."
                    .to_owned(),
            );
        }
    } else if any_vm_failed && !vm_coverage.vm_agentless_explicitly_enabled {
        for (plan_name, ext_name) in &vm_coverage.disabled_vm_extensions {
            eval.fact(
                format!("extension-{}-{}", normalize(plan_name), normalize(ext_name)),
                "Disabled scanner extension",
                format!("{plan_name} extension {ext_name} is disabled."),
            );
        }
    }
    eval
}

pub(super) fn is_windows_vm(vm: &Value) -> bool {
    let props = properties(vm);
    if let Some(os_type) = props["storageProfile"]["osDisk"]["osType"].as_str() {
        return os_type.eq_ignore_ascii_case("Windows");
    }
    props["osProfile"]["windowsConfiguration"].is_object()
}

fn dcr_routed_streams(dcr: &Value) -> HashSet<String> {
    let props = properties(dcr);
    let law_destinations: HashSet<String> = props["destinations"]["logAnalytics"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|dest| {
            dest["workspaceResourceId"]
                .as_str()
                .is_some_and(|id| !id.trim().is_empty())
        })
        .filter_map(|dest| dest["name"].as_str().map(normalize))
        .collect();
    if law_destinations.is_empty() {
        return HashSet::new();
    }
    props["dataFlows"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|flow| {
            flow["destinations"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .any(|dest| law_destinations.contains(&normalize(dest)))
        })
        .flat_map(|flow| {
            flow["streams"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .map(normalize)
        })
        .collect()
}

fn dcr_routed_xpaths(dcr: &Value) -> Vec<String> {
    let routed_streams = dcr_routed_streams(dcr);
    if routed_streams.is_empty() {
        return Vec::new();
    }
    properties(dcr)["dataSources"]["windowsEventLogs"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|source| {
            source["streams"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .any(|stream| routed_streams.contains(&normalize(stream)))
        })
        .flat_map(|source| {
            source["xPathQueries"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .map(str::to_owned)
        })
        .collect()
}

fn dcr_routes_powershell_transcripts(dcr: &Value) -> bool {
    let routed_streams = dcr_routed_streams(dcr);
    if routed_streams.is_empty() {
        return false;
    }
    properties(dcr)["dataSources"]["logFiles"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|source| {
            source["streams"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .any(|stream| routed_streams.contains(&normalize(stream)))
        })
        .any(|source| {
            let name_matches = source["name"].as_str().is_some_and(|name| {
                let lower = name.to_ascii_lowercase();
                lower.contains("transcript") || lower.contains("powershell")
            });
            let pattern_matches = source["filePatterns"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .any(|pattern| {
                    let lower = pattern.to_ascii_lowercase();
                    lower.contains("transcript") || lower.contains("powershell")
                });
            name_matches || pattern_matches
        })
}

fn compact_xpath(filter: &str) -> String {
    filter
        .chars()
        .filter(|ch| !ch.is_whitespace())
        .collect::<String>()
        .to_ascii_lowercase()
}

/// Matches a positive `EventID=<id>` predicate on exact word and digit boundaries (preserving
/// whitespace around `and`/`or` keywords and `=`) and rejects `!=` or `not(...)` negation.
fn contains_positive_event_id(filter: &str, event_id: &str) -> bool {
    let compact = compact_xpath(filter);
    if compact.contains("not(") || compact.contains("!=") {
        return false;
    }
    let lower = filter.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let mut search = 0;
    while let Some(pos) = lower[search..].find("eventid") {
        let start = search + pos;
        let before_ok =
            start == 0 || (!bytes[start - 1].is_ascii_alphanumeric() && bytes[start - 1] != b'_');
        let mut j = start + "eventid".len();
        search = j;
        if !before_ok {
            continue;
        }
        while j < bytes.len() && bytes[j].is_ascii_whitespace() {
            j += 1;
        }
        if j >= bytes.len() || bytes[j] != b'=' {
            continue;
        }
        j += 1;
        while j < bytes.len() && bytes[j].is_ascii_whitespace() {
            j += 1;
        }
        let num_start = j;
        while j < bytes.len() && bytes[j].is_ascii_digit() {
            j += 1;
        }
        if num_start < j && &lower[num_start..j] == event_id {
            return true;
        }
        search = j;
    }
    false
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum LevelToken {
    LParen,
    RParen,
    And,
    Or,
    Mask(u8),
}

fn level_comparison_mask(op: &str, level: u8) -> u8 {
    let mut mask = 0u8;
    for bit in 0..=5u8 {
        let matches = match op {
            "=" => bit == level,
            "<=" => bit <= level,
            ">=" => bit >= level,
            "<" => bit < level,
            ">" => bit > level,
            _ => false,
        };
        if matches {
            mask |= 1 << bit;
        }
    }
    mask
}

fn tokenize_level_xpath(filter: &str) -> Option<Vec<LevelToken>> {
    let lower = filter.to_ascii_lowercase();
    if lower.contains("not(") || lower.contains("!=") {
        return None;
    }
    let bytes = lower.as_bytes();
    let mut tokens = Vec::new();
    let mut saw_level = false;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if b == b'(' || b == b'[' {
            tokens.push(LevelToken::LParen);
            i += 1;
            continue;
        }
        if b == b')' || b == b']' {
            tokens.push(LevelToken::RParen);
            i += 1;
            continue;
        }
        if b.is_ascii_alphabetic() {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let word = &lower[start..i];
            if word == "or" {
                tokens.push(LevelToken::Or);
            } else if word == "and" {
                tokens.push(LevelToken::And);
            } else if word == "level" {
                let mut j = i;
                while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                let op = if j + 1 < bytes.len() && matches!(&lower[j..j + 2], "<=" | ">=") {
                    let found = &lower[j..j + 2];
                    j += 2;
                    found
                } else if j < bytes.len() && matches!(bytes[j], b'=' | b'<' | b'>') {
                    let found = &lower[j..j + 1];
                    j += 1;
                    found
                } else {
                    continue;
                };
                while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                let num_start = j;
                while j < bytes.len() && bytes[j].is_ascii_digit() {
                    j += 1;
                }
                if num_start == j {
                    return None;
                }
                let level = lower[num_start..j].parse::<u8>().ok()?;
                saw_level = true;
                tokens.push(LevelToken::Mask(level_comparison_mask(op, level)));
                i = j;
            }
            continue;
        }
        i += 1;
    }
    saw_level.then_some(tokens)
}

fn eval_level_or(tokens: &[LevelToken], pos: &mut usize) -> Option<u8> {
    let mut acc: Option<u8> = None;
    while *pos < tokens.len() {
        if tokens[*pos] == LevelToken::RParen {
            break;
        }
        if tokens[*pos] == LevelToken::Or {
            *pos += 1;
            continue;
        }
        let rhs = eval_level_and(tokens, pos);
        if let Some(mask) = rhs {
            acc = Some(acc.map_or(mask, |lhs| lhs | mask));
        }
        if *pos < tokens.len() && tokens[*pos] == LevelToken::Or {
            *pos += 1;
        } else {
            break;
        }
    }
    acc
}

fn eval_level_and(tokens: &[LevelToken], pos: &mut usize) -> Option<u8> {
    let mut acc: Option<u8> = None;
    while *pos < tokens.len() {
        if matches!(tokens[*pos], LevelToken::RParen | LevelToken::Or) {
            break;
        }
        if tokens[*pos] == LevelToken::And {
            *pos += 1;
            continue;
        }
        let rhs = eval_level_atom(tokens, pos);
        if let Some(mask) = rhs {
            acc = Some(acc.map_or(mask, |lhs| lhs & mask));
        }
        if *pos < tokens.len() && tokens[*pos] == LevelToken::And {
            *pos += 1;
        } else {
            break;
        }
    }
    acc
}

fn eval_level_atom(tokens: &[LevelToken], pos: &mut usize) -> Option<u8> {
    if *pos >= tokens.len() {
        return None;
    }
    match tokens[*pos] {
        LevelToken::Mask(mask) => {
            *pos += 1;
            Some(mask)
        }
        LevelToken::LParen => {
            *pos += 1;
            let inner = eval_level_or(tokens, pos);
            if *pos < tokens.len() && tokens[*pos] == LevelToken::RParen {
                *pos += 1;
            }
            inner
        }
        _ => None,
    }
}

/// Evaluates Windows Event Log `Level` predicates into a 6-bit mask (bits 0..=5).
/// Returns `0` when negated, malformed, or absent.
fn xpath_level_mask(filter: &str) -> u8 {
    let Some(tokens) = tokenize_level_xpath(filter) else {
        return 0;
    };
    let mut pos = 0;
    let mut acc: Option<u8> = None;
    while pos < tokens.len() {
        if let Some(mask) = eval_level_or(&tokens, &mut pos) {
            acc = Some(acc.map_or(mask, |lhs| lhs & mask));
        } else {
            pos += 1;
        }
    }
    acc.unwrap_or(0)
}

fn channel_xpath_filters<'a>(routed_xpaths: &'a [String], channel: &str) -> Vec<&'a str> {
    routed_xpaths
        .iter()
        .filter_map(|xpath| {
            let (chan, filter) = xpath.split_once('!')?;
            chan.trim().eq_ignore_ascii_case(channel).then_some(filter)
        })
        .collect()
}

/// Evaluates whether an App Control channel is configured in the routed XPaths and whether its
/// filters collect BOTH allowed and blocked events for that exact channel.
fn eval_app_control_channel(
    routed_xpaths: &[String],
    channel: &str,
    allowed_ids: &[&str],
    blocked_ids: &[&str],
) -> (bool, bool) {
    const ERROR_WARNING_INFO: u8 = (1 << 2) | (1 << 3) | (1 << 4);
    const ERROR_WARNING: u8 = (1 << 2) | (1 << 3);
    const INFO_OR_LOGALWAYS: u8 = (1 << 4) | (1 << 0);

    let filters = channel_xpath_filters(routed_xpaths, channel);
    if filters.is_empty() {
        return (false, false);
    }
    let mut has_allowed = false;
    let mut has_blocked = false;
    for filter in filters {
        let compact = compact_xpath(filter);
        if compact == "*" {
            return (true, true);
        }
        if compact.is_empty() || compact.contains("not(") || compact.contains("!=") {
            continue;
        }
        let has_event_id = compact.contains("eventid");
        let has_level = compact.contains("level");
        if has_event_id {
            let level_mask = if has_level {
                xpath_level_mask(filter)
            } else {
                0b0011_1111
            };
            if (level_mask & INFO_OR_LOGALWAYS) != 0
                && allowed_ids
                    .iter()
                    .any(|id| contains_positive_event_id(filter, id))
            {
                has_allowed = true;
            }
            if (level_mask & ERROR_WARNING) != 0
                && blocked_ids
                    .iter()
                    .any(|id| contains_positive_event_id(filter, id))
            {
                has_blocked = true;
            }
        } else if has_level {
            let mask = xpath_level_mask(filter);
            if (mask & ERROR_WARNING_INFO) == ERROR_WARNING_INFO {
                has_allowed = true;
                has_blocked = true;
            } else {
                if (mask & (1 << 4)) != 0 {
                    has_allowed = true;
                }
                if (mask & ERROR_WARNING) == ERROR_WARNING {
                    has_blocked = true;
                }
            }
        }
    }
    (true, has_allowed && has_blocked)
}

fn eval_powershell_channel(routed_xpaths: &[String]) -> bool {
    const WARNING_AND_INFO: u8 = (1 << 3) | (1 << 4);
    const INFO_OR_LOGALWAYS: u8 = (1 << 4) | (1 << 0);
    const WARN_INFO_OR_LOGALWAYS: u8 = (1 << 3) | (1 << 4) | (1 << 0);

    let filters = channel_xpath_filters(routed_xpaths, constants::POWERSHELL_EVENT_CHANNEL);
    let mut has_module = false;
    let mut has_script_block = false;
    let mut level_only_mask = 0u8;
    for filter in filters {
        let compact = compact_xpath(filter);
        if compact == "*" {
            return true;
        }
        if compact.is_empty() || compact.contains("not(") || compact.contains("!=") {
            continue;
        }
        let has_event_id = compact.contains("eventid");
        let has_level = compact.contains("level");
        if has_event_id {
            let level_mask = if has_level {
                xpath_level_mask(filter)
            } else {
                0b0011_1111
            };
            if (level_mask & INFO_OR_LOGALWAYS) != 0
                && contains_positive_event_id(filter, constants::POWERSHELL_MODULE_EVENT_ID)
            {
                has_module = true;
            }
            if (level_mask & WARN_INFO_OR_LOGALWAYS) != 0
                && contains_positive_event_id(filter, constants::POWERSHELL_SCRIPT_BLOCK_EVENT_ID)
            {
                has_script_block = true;
            }
        } else if has_level {
            level_only_mask |= xpath_level_mask(filter);
            if (level_only_mask & WARNING_AND_INFO) == WARNING_AND_INFO {
                has_module = true;
                has_script_block = true;
            }
        }
    }
    has_module && has_script_block
}

fn xpath_matches_process_creation(xpath: &str) -> bool {
    let Some((chan, filter)) = xpath.split_once('!') else {
        return false;
    };
    if !chan
        .trim()
        .eq_ignore_ascii_case(constants::SECURITY_EVENT_CHANNEL)
    {
        return false;
    }
    let compact = compact_xpath(filter);
    compact == "*" || contains_positive_event_id(filter, constants::PROCESS_CREATION_EVENT_ID)
}

fn monitor_dcr_windows_event_logging(snapshot: &Snapshot) -> Evaluation {
    let mut eval = Evaluation::new();
    let vms = &snapshot.virtual_machines.vms;
    eval.gap(vms, "virtual machines");

    let windows_vms: Vec<(usize, &Value)> = vms
        .items
        .iter()
        .enumerate()
        .filter(|(_, vm)| is_windows_vm(vm))
        .collect();
    if windows_vms.is_empty() && vms.gap.is_none() {
        eval.outcome = Outcome::NotApplicable;
        eval.fact(
            "none-windows-vms".to_owned(),
            "Nothing to check",
            "The subscription has no Windows virtual machines.".to_owned(),
        );
        return eval;
    }

    eval.gap(&snapshot.data_collection_rules, "Data Collection Rules");

    let dcr_by_id: HashMap<String, &Value> = snapshot
        .data_collection_rules
        .items
        .iter()
        .filter_map(|dcr| {
            dcr["id"]
                .as_str()
                .map(normalize_arm_id)
                .filter(|id| !id.is_empty())
                .map(|id| (id, dcr))
        })
        .collect();
    let mut gapped_remote_dcrs: HashSet<String> = HashSet::new();

    for (index, vm) in windows_vms {
        let vm_name = resource_name(vm);
        let vm_key = resource_key(vm, index);
        let Some(associations) = snapshot.virtual_machines.dcr_associations.get(index) else {
            eval.undecided();
            continue;
        };
        eval.gap(
            associations,
            &format!("Data Collection Rule associations of {vm_key}"),
        );
        if associations.items.is_empty() {
            if associations.gap.is_none() {
                eval.fail_resource(vm);
                eval.fact(
                    format!("dcr-{vm_key}"),
                    "Missing DCR association",
                    format!("{vm_name}: no Azure Monitor Data Collection Rule associated."),
                );
            }
            continue;
        }
        let mut routed_xpaths = Vec::new();
        let mut has_transcript_log_file = false;
        let mut unreadable_dcrs: Vec<String> = Vec::new();
        for assoc in &associations.items {
            let Some(raw_dcr_id) = properties(assoc)["dataCollectionRuleId"]
                .as_str()
                .map(str::trim)
                .filter(|id| !id.is_empty())
            else {
                continue;
            };
            let dcr_id = normalize_arm_id(raw_dcr_id);
            if dcr_id.is_empty() {
                continue;
            }
            if let Some(dcr) = dcr_by_id.get(&dcr_id) {
                routed_xpaths.extend(dcr_routed_xpaths(dcr));
                has_transcript_log_file |= dcr_routes_powershell_transcripts(dcr);
            } else {
                match snapshot.referenced_dcrs.get(&dcr_id) {
                    Some(Ok(dcr)) => {
                        routed_xpaths.extend(dcr_routed_xpaths(dcr));
                        has_transcript_log_file |= dcr_routes_powershell_transcripts(dcr);
                    }
                    Some(Err(err)) => {
                        if gapped_remote_dcrs.insert(dcr_id.clone()) {
                            eval.single_gap(*err, &format!("Data Collection Rule {dcr_id}"));
                        }
                        unreadable_dcrs.push(raw_dcr_id.to_owned());
                    }
                    None => {
                        unreadable_dcrs.push(raw_dcr_id.to_owned());
                    }
                }
            }
        }

        let (wdac_configured, wdac_valid) = eval_app_control_channel(
            &routed_xpaths,
            constants::WDAC_EVENT_CHANNEL,
            constants::WDAC_ALLOWED_EVENT_IDS,
            constants::WDAC_BLOCKED_EVENT_IDS,
        );
        let applocker_specs: [(&str, &[&str], &[&str]); 3] = [
            (
                constants::APPLOCKER_EVENT_CHANNELS[0],
                constants::APPLOCKER_EXE_ALLOWED_EVENT_IDS,
                constants::APPLOCKER_EXE_BLOCKED_EVENT_IDS,
            ),
            (
                constants::APPLOCKER_EVENT_CHANNELS[1],
                constants::APPLOCKER_MSI_SCRIPT_ALLOWED_EVENT_IDS,
                constants::APPLOCKER_MSI_SCRIPT_BLOCKED_EVENT_IDS,
            ),
            (
                constants::APPLOCKER_EVENT_CHANNELS[2],
                constants::APPLOCKER_PACKAGED_ALLOWED_EVENT_IDS,
                constants::APPLOCKER_PACKAGED_BLOCKED_EVENT_IDS,
            ),
        ];
        let mut applocker_valid_count = 0usize;
        let mut misconfigured_channels: Vec<&str> = Vec::new();
        if wdac_configured && !wdac_valid {
            misconfigured_channels.push(constants::WDAC_EVENT_CHANNEL);
        }
        for (channel, allowed_ids, blocked_ids) in applocker_specs {
            let (configured, valid) =
                eval_app_control_channel(&routed_xpaths, channel, allowed_ids, blocked_ids);
            if valid {
                applocker_valid_count += 1;
            } else if configured {
                misconfigured_channels.push(channel);
            }
        }
        let applocker_complete = applocker_valid_count == applocker_specs.len();
        let app_control_ok =
            (wdac_valid || applocker_complete) && misconfigured_channels.is_empty();
        let has_powershell = eval_powershell_channel(&routed_xpaths);
        let has_process_creation = routed_xpaths
            .iter()
            .any(|xpath| xpath_matches_process_creation(xpath));

        if app_control_ok && has_powershell && has_process_creation {
            if !unreadable_dcrs.is_empty() {
                eval.undecided();
                eval.fact(
                    format!("dcr-{vm_key}"),
                    "Unreadable cross-subscription DCR",
                    format!(
                        "{vm_name}: associated Data Collection Rule(s) could not be read: {}.",
                        unreadable_dcrs.join(", ")
                    ),
                );
            } else if has_transcript_log_file {
                eval.fact(
                    format!("dcr-{vm_key}"),
                    "Windows event logging DCR",
                    format!(
                        "{vm_name}: DCR routes application control (allowed/blocked), PowerShell Operational (4103/4104), PowerShell transcripts and Security 4688 events to Log Analytics."
                    ),
                );
            } else {
                eval.undecided();
                eval.fact(
                    format!("dcr-{vm_key}"),
                    "PowerShell transcripts unverified",
                    format!(
                        "{vm_name}: Windows Event Log channels are routed, but file-based PowerShell transcription forwarding (dataSources.logFiles) cannot be confirmed."
                    ),
                );
            }
        } else if !unreadable_dcrs.is_empty() || associations.gap.is_some() {
            eval.undecided();
            let detail = if unreadable_dcrs.is_empty() {
                format!("{vm_name}: Data Collection Rule associations could not be read in full.")
            } else {
                format!(
                    "{vm_name}: associated Data Collection Rule(s) could not be read: {}.",
                    unreadable_dcrs.join(", ")
                )
            };
            eval.fact(format!("dcr-{vm_key}"), "Unresolved DCR", detail);
        } else {
            eval.fail_resource(vm);
            let mut gaps = Vec::new();
            if !misconfigured_channels.is_empty() {
                gaps.push(format!(
                    "incomplete application control filters ({})",
                    misconfigured_channels.join(", ")
                ));
            } else if !app_control_ok {
                gaps.push(
                    "application control channels (complete WDAC CodeIntegrity/Operational or complete AppLocker channel set)"
                        .to_owned(),
                );
            }
            if !has_powershell {
                gaps.push(format!(
                    "{} (Event IDs 4103 and 4104)",
                    constants::POWERSHELL_EVENT_CHANNEL
                ));
            }
            if !has_process_creation {
                gaps.push("Security process creation (Event ID 4688)".to_owned());
            }
            eval.fact(
                format!("dcr-{vm_key}"),
                "Incomplete DCR logging",
                format!(
                    "{vm_name}: associated DCRs do not route {} to Log Analytics.",
                    gaps.join("; ")
                ),
            );
        }
    }
    eval
}

fn normalize_image_reference(offer: &str, sku: &str) -> (String, Vec<String>) {
    let raw_offer = offer.trim();
    let raw_sku = sku.trim();
    let lower_offer = normalize(raw_offer);
    let lower_sku = normalize(raw_sku);

    let clean_sku = lower_sku.replace('_', ".").replace('-', " ");
    let mut offer_aliases: Vec<String> = Vec::new();
    if lower_offer == "windowsserver" || lower_offer.contains("windows-server") {
        offer_aliases.push("windows server".to_owned());
    } else if lower_offer == "ubuntuserver" || lower_offer.contains("ubuntu") {
        offer_aliases.push("ubuntu".to_owned());
    } else if lower_offer == "rhel" || lower_offer.starts_with("rhel-") {
        offer_aliases.push("rhel".to_owned());
        offer_aliases.push("red hat enterprise linux".to_owned());
    } else if !lower_offer.is_empty() {
        offer_aliases.push(lower_offer.replace(['-', '_'], " "));
    }

    let mut candidates = Vec::new();
    for alias in &offer_aliases {
        if !clean_sku.is_empty() {
            candidates.push(format!("{alias} {clean_sku}"));
        }
    }
    if !lower_offer.is_empty() && !lower_sku.is_empty() {
        candidates.push(format!("{lower_offer} {lower_sku}"));
    }
    if !clean_sku.is_empty() {
        candidates.push(clean_sku.clone());
    }
    if !lower_sku.is_empty() && lower_sku != clean_sku {
        candidates.push(lower_sku.clone());
    }

    let display = candidates
        .first()
        .cloned()
        .unwrap_or_else(|| format!("{raw_offer} {raw_sku}").trim().to_owned());
    (display, candidates)
}

struct ExtractedAzureVmOs {
    os_name: String,
    os_version: String,
    image_offer: String,
    image_sku: String,
    display_os: String,
    is_deallocated: bool,
}

fn extract_azure_vm_os(
    snapshot: &Snapshot,
    vm: &Value,
    index: usize,
    vm_key: &str,
    eval: &mut Evaluation,
) -> Option<ExtractedAzureVmOs> {
    let mut os_name = String::new();
    let mut os_version = String::new();
    let mut image_offer = String::new();
    let mut image_sku = String::new();
    let mut display_os = String::new();
    let is_deallocated;

    match snapshot.virtual_machines.instance_views.get(index) {
        Some(Ok(view)) => {
            is_deallocated = view["statuses"]
                .as_array()
                .into_iter()
                .flatten()
                .any(|status| {
                    status["code"]
                        .as_str()
                        .is_some_and(|code| code.eq_ignore_ascii_case("PowerState/deallocated"))
                });
            let raw_name = view["osName"].as_str().map(str::trim).unwrap_or_default();
            let raw_ver = view["osVersion"]
                .as_str()
                .map(str::trim)
                .unwrap_or_default();
            if !raw_name.is_empty() {
                os_name = raw_name.to_owned();
                os_version = raw_ver.to_owned();
                display_os = if !raw_ver.is_empty() {
                    if normalize(raw_name).contains(&normalize(raw_ver)) {
                        raw_name.to_owned()
                    } else {
                        format!("{raw_name} {raw_ver}")
                    }
                } else {
                    raw_name.to_owned()
                };
            }
        }
        Some(Err(error)) => {
            eval.single_gap(*error, &format!("instanceView of {vm_key}"));
            return None;
        }
        None => {
            eval.undecided();
            return None;
        }
    }

    let img = &properties(vm)["storageProfile"]["imageReference"];
    let raw_offer = img["offer"].as_str().map(str::trim).unwrap_or_default();
    let raw_sku = img["sku"].as_str().map(str::trim).unwrap_or_default();

    if !os_name.is_empty() {
        // Retain imageReference offer/sku alongside guest osName/osVersion so Ubuntu Pro
        // Marketplace images are recognized without falling back for running VMs missing osName.
        image_offer = raw_offer.to_owned();
        image_sku = raw_sku.to_owned();
    } else if is_deallocated && (!raw_offer.is_empty() || !raw_sku.is_empty()) {
        // Only fall back to storageProfile.imageReference when the VM is genuinely deallocated.
        image_offer = raw_offer.to_owned();
        image_sku = raw_sku.to_owned();
        display_os = normalize_image_reference(raw_offer, raw_sku).0;
    }

    Some(ExtractedAzureVmOs {
        os_name,
        os_version,
        image_offer,
        image_sku,
        display_os,
        is_deallocated,
    })
}

fn vm_os_version_and_eol(
    snapshot: &Snapshot,
    settings: &Settings,
    as_of: DateTime<Utc>,
) -> Evaluation {
    let mut eval = Evaluation::new();
    eval.settings = Some(settings.clone());
    let catalog = lifecycle_catalog::shipped();
    let run_date = as_of.date_naive();
    let vms = &snapshot.virtual_machines.vms;
    eval.gap(vms, "virtual machines");
    let has_vm_gap = vms.gap.is_some();
    if vms.items.is_empty() {
        if !has_vm_gap {
            eval.not_applicable_when_empty(vms, "virtual machines");
        } else {
            eval.undecided();
        }
        eval.judged = Some(to_judged_value(&VmOsJudged::Evaluated(VmOsInputs {
            catalog_version: catalog.catalog_version.clone(),
            vms_present: false,
            has_vm_gap,
            items: Vec::new(),
            has_unresolved_vm: false,
        })));
        return eval;
    }

    let overrides = test_settings::parse_override_entries(settings, SUPPORT_DATE_OVERRIDES_KEY);
    let no_overrides = BTreeMap::new();
    let mut judged_items: BTreeSet<VmOsCatalogItem> = BTreeSet::new();
    let mut has_unresolved_vm = false;
    let mut failing_facts: Vec<(String, String, String)> = Vec::new();
    let mut undecided_facts: Vec<(String, String, String)> = Vec::new();
    let mut passing_facts: Vec<(String, String, String)> = Vec::new();

    for (index, vm) in vms.items.iter().enumerate() {
        let vm_name = resource_name(vm);
        let vm_key = resource_key(vm, index);
        let Some(extracted) = extract_azure_vm_os(snapshot, vm, index, &vm_key, &mut eval) else {
            has_unresolved_vm = true;
            continue;
        };
        let norm_name = lifecycle_catalog::normalize_identifier(&extracted.os_name);
        let norm_ver = lifecycle_catalog::normalize_identifier(&extracted.os_version);
        let norm_offer = lifecycle_catalog::normalize_identifier(&extracted.image_offer);
        let norm_sku = lifecycle_catalog::normalize_identifier(&extracted.image_sku);

        if norm_name.is_empty() && norm_offer.is_empty() && norm_sku.is_empty() {
            has_unresolved_vm = true;
            eval.undecided();
            let detail = if extracted.is_deallocated {
                format!(
                    "{vm_name}: deallocated VM reported no osName/osVersion and no imageReference is present."
                )
            } else {
                format!("{vm_name}: running VM guest agent reported no osName/osVersion.")
            };
            undecided_facts.push((format!("os-{vm_key}"), "VM OS version".to_owned(), detail));
            continue;
        }

        let decision = catalog.evaluate_azure_vm(
            &extracted.os_name,
            &extracted.os_version,
            &extracted.image_offer,
            &extracted.image_sku,
            run_date,
            &overrides,
        );
        let provenance = decision.provenance_summary();
        let (catalog_entry_id, catalog_end_of_support_date, catalog_no_published_end_date) = if matches!(
            decision.provenance,
            DecisionProvenance::WorkspaceOverride { .. }
        ) {
            let baseline = catalog.evaluate_azure_vm(
                &extracted.os_name,
                &extracted.os_version,
                &extracted.image_offer,
                &extracted.image_sku,
                run_date,
                &no_overrides,
            );
            catalog_metadata_from_decision(&baseline)
        } else {
            catalog_metadata_from_decision(&decision)
        };

        judged_items.insert(VmOsCatalogItem {
            os_name: norm_name,
            os_version: norm_ver,
            image_offer: norm_offer,
            image_sku: norm_sku,
            catalog_entry_id,
            catalog_end_of_support_date,
            catalog_no_published_end_date,
        });

        let display_os = &extracted.display_os;
        match decision.status {
            SupportStatus::Supported => {
                passing_facts.push((
                    format!("os-{vm_key}"),
                    "VM OS version".to_owned(),
                    format!("{vm_name}: {display_os} is vendor-supported as of {run_date}; decided by {provenance}."),
                ));
            }
            SupportStatus::Unsupported => {
                eval.fail_resource(vm);
                failing_facts.push((
                    format!("os-{vm_key}"),
                    "Unsupported VM OS".to_owned(),
                    format!("{vm_name}: {display_os} is unsupported as of {run_date}; decided by {provenance} (ISM-1501)."),
                ));
            }
            SupportStatus::NoPublishedEndDate => {
                eval.undecided();
                undecided_facts.push((
                    format!("os-{vm_key}"),
                    "VM OS end-of-support date not published".to_owned(),
                    format!(
                        "{vm_name}: {display_os} has no published end-of-support date ({provenance}); add an override under {} on this test's Settings page once vendor support dates are established.",
                        VM_OS_SUPPORT_DATE_OVERRIDES.key
                    ),
                ));
            }
            SupportStatus::Unknown => {
                eval.undecided();
                undecided_facts.push((
                    format!("os-{vm_key}"),
                    "Unmapped VM OS".to_owned(),
                    format!(
                        "{vm_name}: {display_os} is not mapped in the lifecycle catalog ({provenance}); add an override under {} on this test's Settings page.",
                        VM_OS_SUPPORT_DATE_OVERRIDES.key
                    ),
                ));
            }
        }
    }

    eval.trimmable.extend(failing_facts);
    eval.trimmable.extend(undecided_facts);
    eval.trimmable.extend(passing_facts);

    eval.judged = Some(to_judged_value(&VmOsJudged::Evaluated(VmOsInputs {
        catalog_version: catalog.catalog_version.clone(),
        vms_present: true,
        has_vm_gap,
        items: judged_items.into_iter().collect(),
        has_unresolved_vm,
    })));
    eval
}

fn vm_os_release_currency(snapshot: &Snapshot, settings: &Settings) -> Evaluation {
    let mut eval = Evaluation::new();
    eval.settings = Some(settings.clone());
    let catalog = lifecycle_catalog::shipped();
    let vms = &snapshot.virtual_machines.vms;
    eval.gap(vms, "virtual machines");
    let has_vm_gap = vms.gap.is_some();
    if vms.items.is_empty() {
        if !has_vm_gap {
            eval.not_applicable_when_empty(vms, "virtual machines");
        } else {
            eval.undecided();
        }
        eval.judged = Some(to_judged_value(&VmOsCurrencyJudged::Evaluated(
            VmOsCurrencyInputs {
                catalog_version: catalog.catalog_version.clone(),
                vms_present: false,
                has_vm_gap,
                items: Vec::new(),
                has_unresolved_vm: false,
            },
        )));
        return eval;
    }

    let overrides =
        test_settings::parse_currency_override_entries(settings, RELEASE_CURRENCY_OVERRIDES_KEY);
    let no_overrides = BTreeMap::new();
    let mut judged_items: BTreeSet<VmOsCurrencyItem> = BTreeSet::new();
    let mut has_unresolved_vm = false;
    let mut failing_facts: Vec<(String, String, String)> = Vec::new();
    let mut undecided_facts: Vec<(String, String, String)> = Vec::new();
    let mut passing_facts: Vec<(String, String, String)> = Vec::new();

    for (index, vm) in vms.items.iter().enumerate() {
        let vm_name = resource_name(vm);
        let vm_key = resource_key(vm, index);
        let Some(extracted) = extract_azure_vm_os(snapshot, vm, index, &vm_key, &mut eval) else {
            has_unresolved_vm = true;
            continue;
        };
        let norm_name = lifecycle_catalog::normalize_identifier(&extracted.os_name);
        let norm_ver = lifecycle_catalog::normalize_identifier(&extracted.os_version);
        let norm_offer = lifecycle_catalog::normalize_identifier(&extracted.image_offer);
        let norm_sku = lifecycle_catalog::normalize_identifier(&extracted.image_sku);

        if norm_name.is_empty() && norm_offer.is_empty() && norm_sku.is_empty() {
            has_unresolved_vm = true;
            eval.undecided();
            let detail = if extracted.is_deallocated {
                format!(
                    "{vm_name}: deallocated VM reported no osName/osVersion and no imageReference is present."
                )
            } else {
                format!("{vm_name}: running VM guest agent reported no osName/osVersion.")
            };
            undecided_facts.push((
                format!("os-currency-{vm_key}"),
                "VM OS release currency".to_owned(),
                detail,
            ));
            continue;
        }

        let decision = catalog.evaluate_azure_vm_currency(
            &extracted.os_name,
            &extracted.os_version,
            &extracted.image_offer,
            &extracted.image_sku,
            &overrides,
        );
        let provenance = decision.provenance_summary();
        let (catalog_entry_id, catalog_release_currency, catalog_no_published_currency_rule) = if matches!(
            decision.provenance,
            CurrencyProvenance::WorkspaceOverride { .. }
        ) {
            let baseline = catalog.evaluate_azure_vm_currency(
                &extracted.os_name,
                &extracted.os_version,
                &extracted.image_offer,
                &extracted.image_sku,
                &no_overrides,
            );
            catalog_currency_metadata_from_decision(&baseline)
        } else {
            catalog_currency_metadata_from_decision(&decision)
        };

        judged_items.insert(VmOsCurrencyItem {
            os_name: norm_name,
            os_version: norm_ver,
            image_offer: norm_offer,
            image_sku: norm_sku,
            catalog_entry_id,
            catalog_release_currency,
            catalog_no_published_currency_rule,
        });

        let display_os = &extracted.display_os;
        match decision.status {
            CurrencyStatus::Current => {
                passing_facts.push((
                    format!("os-currency-{vm_key}"),
                    "VM OS release currency".to_owned(),
                    format!("{vm_name}: {display_os} is a latest or previous (N / N-1) OS release; decided by {provenance}."),
                ));
            }
            CurrencyStatus::Outdated => {
                eval.fail_resource(vm);
                failing_facts.push((
                    format!("os-currency-{vm_key}"),
                    "Older VM OS release".to_owned(),
                    format!("{vm_name}: {display_os} is older than the vendor's latest or previous (N / N-1) release; decided by {provenance} (ISM-1407)."),
                ));
            }
            CurrencyStatus::NoPublishedCurrencyRule => {
                eval.undecided();
                undecided_facts.push((
                    format!("os-currency-{vm_key}"),
                    "No discrete VM OS release currency rule".to_owned(),
                    format!(
                        "{vm_name}: {display_os} has no discrete N / N-1 release track ({provenance}); add an override under {} on this test's Settings page if applicable.",
                        VM_OS_RELEASE_CURRENCY_OVERRIDES.key
                    ),
                ));
            }
            CurrencyStatus::Unknown => {
                eval.undecided();
                undecided_facts.push((
                    format!("os-currency-{vm_key}"),
                    "Unmapped VM OS release".to_owned(),
                    format!(
                        "{vm_name}: {display_os} is not mapped in the lifecycle catalog ({provenance}); add an override under {} on this test's Settings page.",
                        VM_OS_RELEASE_CURRENCY_OVERRIDES.key
                    ),
                ));
            }
        }
    }

    eval.trimmable.extend(failing_facts);
    eval.trimmable.extend(undecided_facts);
    eval.trimmable.extend(passing_facts);

    eval.judged = Some(to_judged_value(&VmOsCurrencyJudged::Evaluated(
        VmOsCurrencyInputs {
            catalog_version: catalog.catalog_version.clone(),
            vms_present: true,
            has_vm_gap,
            items: judged_items.into_iter().collect(),
            has_unresolved_vm,
        },
    )));
    eval
}

fn is_active_protection_state(state: &str) -> bool {
    state.eq_ignore_ascii_case("Protected") || state.eq_ignore_ascii_case("ProtectionConfigured")
}

fn is_failed_protection_state(state: &str) -> bool {
    state.eq_ignore_ascii_case("ProtectionStopped")
        || state.eq_ignore_ascii_case("ProtectionError")
        || state.eq_ignore_ascii_case("BackupsSuspended")
        || state.eq_ignore_ascii_case("ProtectionPaused")
        || state.eq_ignore_ascii_case("SoftDeleted")
        || state.eq_ignore_ascii_case("Invalid")
        || state.eq_ignore_ascii_case("ConfiguringProtectionFailed")
}

fn is_in_progress_job_status(status: &str) -> bool {
    status.eq_ignore_ascii_case("InProgress")
        || status.eq_ignore_ascii_case("Started")
        || status.eq_ignore_ascii_case("Canceling")
}

fn dp_backup_job_matches_instance(
    job_props: &Value,
    instance_id: Option<&str>,
    source_id: Option<&str>,
) -> bool {
    let job_instance = job_props["backupInstanceId"]
        .as_str()
        .map(normalize)
        .filter(|s| !s.is_empty());
    let inst_norm = instance_id.map(normalize).filter(|s| !s.is_empty());
    if let (Some(j_inst), Some(inst)) = (&job_instance, &inst_norm) {
        return j_inst == inst;
    }
    let job_source = job_props["dataSourceId"]
        .as_str()
        .map(normalize)
        .filter(|s| !s.is_empty());
    let src_norm = source_id.map(normalize).filter(|s| !s.is_empty());
    if let (Some(j_src), Some(src)) = (job_source, src_norm) {
        return j_src == src;
    }
    false
}

/// Finds the newest Data Protection `Backup` job for a `BackupInstance` from the vault's
/// `/backupJobs` listing (Microsoft Learn `AzureBackupJob` schema; `BackupInstance` has no
/// `lastBackupStatus`/`lastBackupTime`). Prefers terminal jobs over in-progress jobs.
fn latest_dp_backup_job<'a>(
    jobs: &'a [Value],
    instance_id: Option<&str>,
    source_id: Option<&str>,
) -> Option<&'a Value> {
    let mut best_terminal: Option<(Option<DateTime<Utc>>, bool, &'a Value)> = None;
    let mut best_in_progress: Option<(Option<DateTime<Utc>>, &'a Value)> = None;
    for job in jobs {
        let props = properties(job);
        let is_backup = props["operationCategory"]
            .as_str()
            .is_some_and(|cat| cat.eq_ignore_ascii_case("Backup"));
        if !is_backup || !dp_backup_job_matches_instance(props, instance_id, source_id) {
            continue;
        }
        let status = props["status"].as_str().unwrap_or_default();
        let ts = parse_rfc3339(&props["endTime"]).or_else(|| parse_rfc3339(&props["startTime"]));
        if is_in_progress_job_status(status) {
            let replace = match &best_in_progress {
                None => true,
                Some((existing_ts, _)) => ts > *existing_ts,
            };
            if replace {
                best_in_progress = Some((ts, job));
            }
            continue;
        }
        let is_passing =
            status.eq_ignore_ascii_case("Completed") || status.eq_ignore_ascii_case("Healthy");
        let replace = match &best_terminal {
            None => true,
            Some((existing_ts, existing_pass, _)) => {
                ts > *existing_ts || (ts == *existing_ts && *existing_pass && !is_passing)
            }
        };
        if replace {
            best_terminal = Some((ts, is_passing, job));
        }
    }
    best_terminal
        .map(|(_, _, job)| job)
        .or_else(|| best_in_progress.map(|(_, job)| job))
}

fn backup_coverage_and_jobs(
    snapshot: &Snapshot,
    settings: &Settings,
    as_of: DateTime<Utc>,
) -> Evaluation {
    let mut eval = Evaluation::new();
    eval.settings = Some(settings.clone());
    let vms = &snapshot.virtual_machines.vms;
    eval.gap(vms, "virtual machines");
    eval.gap(&snapshot.recovery_vaults.vaults, "Recovery Services vaults");
    eval.gap(
        &snapshot.backup_vaults.vaults,
        "Data Protection backup vaults",
    );

    let no_vms = vms.items.is_empty() && vms.gap.is_none();
    let no_vaults = snapshot.recovery_vaults.vaults.items.is_empty()
        && snapshot.recovery_vaults.vaults.gap.is_none()
        && snapshot.backup_vaults.vaults.items.is_empty()
        && snapshot.backup_vaults.vaults.gap.is_none();
    if no_vms && no_vaults {
        eval.outcome = Outcome::NotApplicable;
        eval.fact(
            "none-backup-scope".to_owned(),
            "Nothing to check",
            "The subscription has no virtual machines or Azure Backup vaults.".to_owned(),
        );
        eval.judged = Some(to_judged_value(&BackupCoverageJudged::Evaluated(
            BackupCoverageInputs {
                in_scope: false,
                protected_items_present: false,
                has_unconditional_failure: false,
                has_unconditional_undecided: false,
                oldest_backup_time: None,
                any_missing_backup_time: false,
                min_observed_retention_days: None,
                any_unresolved_retention: false,
            },
        )));
        return eval;
    }

    let min_retention_days = settings.days(BACKUP_MIN_RETENTION_DAYS.key);
    let max_age_hours = test_settings::parse_hours_setting(settings, BACKUP_MAX_AGE_HOURS.key);
    let mut policy_retention: HashMap<String, Option<u32>> = HashMap::new();
    let mut has_unconditional_undecided = vms.gap.is_some()
        || snapshot.recovery_vaults.vaults.gap.is_some()
        || snapshot.backup_vaults.vaults.gap.is_some();

    for ((v_idx, vault), policies) in snapshot
        .recovery_vaults
        .vaults
        .items
        .iter()
        .enumerate()
        .zip(snapshot.recovery_vaults.policies.iter())
    {
        let v_key = vault_key("rsv", vault, v_idx);
        if policies.gap.is_some() {
            has_unconditional_undecided = true;
        }
        eval.gap(policies, &format!("backup policies of {v_key}"));
        for policy in &policies.items {
            if let Some(id) = policy["id"].as_str() {
                policy_retention.insert(normalize(id), recovery_policy_max_retention_days(policy));
            }
        }
    }
    for ((v_idx, vault), policies) in snapshot
        .backup_vaults
        .vaults
        .items
        .iter()
        .enumerate()
        .zip(snapshot.backup_vaults.policies.iter())
    {
        let v_key = vault_key("dpv", vault, v_idx);
        if policies.gap.is_some() {
            has_unconditional_undecided = true;
        }
        eval.gap(policies, &format!("backup policies of {v_key}"));
        for policy in &policies.items {
            if let Some(id) = policy["id"].as_str() {
                policy_retention.insert(
                    normalize(id),
                    data_protection_policy_max_retention_days(policy),
                );
            }
        }
    }

    struct CoverageAccum {
        protected_sources: HashSet<String>,
        protected_items_present: bool,
        has_unconditional_failure: bool,
        has_unconditional_undecided: bool,
        oldest_backup_time: Option<DateTime<Utc>>,
        any_missing_backup_time: bool,
        min_observed_retention_days: Option<u32>,
        any_unresolved_retention: bool,
    }

    let mut acc = CoverageAccum {
        protected_sources: HashSet::new(),
        protected_items_present: false,
        has_unconditional_failure: false,
        has_unconditional_undecided,
        oldest_backup_time: None,
        any_missing_backup_time: false,
        min_observed_retention_days: None,
        any_unresolved_retention: false,
    };
    let mut protected_read_gap = snapshot.recovery_vaults.vaults.gap.is_some()
        || snapshot.backup_vaults.vaults.gap.is_some();

    let check_item = |eval: &mut Evaluation,
                      acc: &mut CoverageAccum,
                      v_key: &str,
                      vault_name: &str,
                      item_key: &str,
                      item_name: &str,
                      source_id: Option<&str>,
                      policy_id: Option<&str>,
                      protection_state: Option<&str>,
                      last_status: Option<&str>,
                      last_time: &Value| {
        acc.protected_items_present = true;
        match protection_state.map(str::trim).filter(|s| !s.is_empty()) {
            Some(state) if is_active_protection_state(state) => {
                if let Some(src) = source_id {
                    acc.protected_sources.insert(normalize(src));
                }
            }
            Some(state) if is_failed_protection_state(state) => {
                acc.has_unconditional_failure = true;
                eval.fail_id(source_id);
                eval.trimmable_fact(
                    format!("backup-{v_key}-{item_key}"),
                    "Backup protection inactive",
                    format!("{vault_name}/{item_name}: protectionState is {state}."),
                );
            }
            Some(state) => {
                acc.has_unconditional_undecided = true;
                eval.undecided();
                eval.trimmable_fact(
                    format!("backup-{v_key}-{item_key}"),
                    "Unverified protection state",
                    format!(
                        "{vault_name}/{item_name}: protectionState '{state}' is not an active protected state."
                    ),
                );
            }
            None => {
                acc.has_unconditional_undecided = true;
                eval.undecided();
                eval.trimmable_fact(
                    format!("backup-{v_key}-{item_key}"),
                    "Missing protection state",
                    format!("{vault_name}/{item_name}: protectionState is not reported."),
                );
            }
        }

        let trimmed_status = last_status.map(str::trim).filter(|s| !s.is_empty());
        match trimmed_status.map(normalize).as_deref() {
            Some("completed" | "healthy") => {}
            Some("completedwithwarnings") => {
                acc.has_unconditional_undecided = true;
                eval.undecided();
                eval.trimmable_fact(
                    format!("backup-status-{v_key}-{item_key}"),
                    "Backup completed with warnings",
                    format!(
                        "{vault_name}/{item_name}: last backup status is CompletedWithWarnings; inspect skipped items or warnings."
                    ),
                );
            }
            Some("failed" | "unhealthy" | "canceled" | "cancelled") => {
                acc.has_unconditional_failure = true;
                eval.fail_id(source_id);
                eval.trimmable_fact(
                    format!("backup-status-{v_key}-{item_key}"),
                    "Failed backup",
                    format!(
                        "{vault_name}/{item_name}: last backup status is {}.",
                        trimmed_status.unwrap_or("Failed")
                    ),
                );
            }
            Some(_) => {
                acc.has_unconditional_undecided = true;
                eval.undecided();
                eval.trimmable_fact(
                    format!("backup-status-{v_key}-{item_key}"),
                    "Unknown backup status",
                    format!(
                        "{vault_name}/{item_name}: unrecognised last backup status '{}'.",
                        trimmed_status.unwrap_or_default()
                    ),
                );
            }
            None => {
                acc.has_unconditional_undecided = true;
                eval.undecided();
                eval.trimmable_fact(
                    format!("backup-status-{v_key}-{item_key}"),
                    "Unknown backup status",
                    format!("{vault_name}/{item_name}: last backup status is not reported."),
                );
            }
        }

        let parsed_time = parse_rfc3339(last_time);
        match parsed_time {
            Some(ts) if ts > as_of => {
                acc.has_unconditional_undecided = true;
                acc.any_missing_backup_time = true;
                eval.undecided();
                eval.trimmable_fact(
                    format!("backup-age-{v_key}-{item_key}"),
                    "Future backup timestamp",
                    format!(
                        "{vault_name}/{item_name}: last backup timestamp {} is in the future relative to the run time.",
                        ts.to_rfc3339()
                    ),
                );
            }
            Some(ts) => {
                acc.oldest_backup_time = Some(
                    acc.oldest_backup_time
                        .map_or(ts, |existing| existing.min(ts)),
                );
                if let Some(max_hours) = max_age_hours {
                    match Duration::try_hours(i64::from(max_hours)) {
                        Some(max_age) => {
                            let age = as_of.signed_duration_since(ts);
                            if age > max_age {
                                eval.fail_id(source_id);
                                eval.trimmable_fact(
                                    format!("backup-age-{v_key}-{item_key}"),
                                    "Stale backup",
                                    format!(
                                        "{vault_name}/{item_name}: last backup is {}h old (limit {max_hours}h).",
                                        age.num_hours()
                                    ),
                                );
                            }
                        }
                        None => eval.undecided(),
                    }
                }
            }
            None => {
                acc.any_missing_backup_time = true;
                if max_age_hours.is_some() {
                    eval.undecided();
                    eval.trimmable_fact(
                        format!("backup-age-{v_key}-{item_key}"),
                        "Missing backup timestamp",
                        format!("{vault_name}/{item_name}: last backup time is not reported."),
                    );
                }
            }
        }

        let retention = policy_id
            .map(normalize)
            .and_then(|id| policy_retention.get(&id).copied().flatten());
        match retention {
            Some(days) => {
                acc.min_observed_retention_days = Some(
                    acc.min_observed_retention_days
                        .map_or(days, |cur| cur.min(days)),
                );
            }
            None => acc.any_unresolved_retention = true,
        }
        if let Some(min_days) = min_retention_days {
            match retention {
                Some(days) if days >= u32::from(min_days) => {}
                Some(days) => {
                    eval.fail_id(source_id);
                    eval.trimmable_fact(
                        format!("backup-retention-{v_key}-{item_key}"),
                        "Short backup retention",
                        format!(
                            "{vault_name}/{item_name}: policy retains {days} days (minimum {min_days} days)."
                        ),
                    );
                }
                None => {
                    eval.undecided();
                    eval.trimmable_fact(
                        format!("backup-retention-{v_key}-{item_key}"),
                        "Unresolved backup retention",
                        format!(
                            "{vault_name}/{item_name}: policy retention duration could not be read."
                        ),
                    );
                }
            }
        }
    };

    for ((v_idx, vault), items) in snapshot
        .recovery_vaults
        .vaults
        .items
        .iter()
        .enumerate()
        .zip(snapshot.recovery_vaults.protected_items.iter())
    {
        let vault_name = resource_name(vault);
        let v_key = vault_key("rsv", vault, v_idx);
        if items.gap.is_some() {
            protected_read_gap = true;
            acc.has_unconditional_undecided = true;
        }
        eval.gap(items, &format!("protected items of {v_key}"));
        for (item_idx, item) in items.items.iter().enumerate() {
            let props = properties(item);
            let item_name = resource_name(item);
            let item_key = arm_path_key(item["id"].as_str(), &item_name, item_idx);
            check_item(
                &mut eval,
                &mut acc,
                &v_key,
                &vault_name,
                &item_key,
                &item_name,
                props["sourceResourceId"].as_str(),
                props["policyId"].as_str(),
                props["protectionState"].as_str(),
                props["lastBackupStatus"].as_str(),
                &props["lastBackupTime"],
            );
        }
    }

    for (((v_idx, vault), instances), jobs) in snapshot
        .backup_vaults
        .vaults
        .items
        .iter()
        .enumerate()
        .zip(snapshot.backup_vaults.backup_instances.iter())
        .zip(snapshot.backup_vaults.backup_jobs.iter())
    {
        let vault_name = resource_name(vault);
        let v_key = vault_key("dpv", vault, v_idx);
        if instances.gap.is_some() {
            protected_read_gap = true;
            acc.has_unconditional_undecided = true;
        }
        if jobs.gap.is_some() {
            acc.has_unconditional_undecided = true;
        }
        eval.gap(instances, &format!("backup instances of {v_key}"));
        eval.gap(jobs, &format!("backup jobs of {v_key}"));
        for (inst_idx, instance) in instances.items.iter().enumerate() {
            let props = properties(instance);
            let inst_name = resource_name(instance);
            let inst_key = arm_path_key(instance["id"].as_str(), &inst_name, inst_idx);
            let source_id = props["dataSourceInfo"]["resourceID"]
                .as_str()
                .or_else(|| props["dataSourceInfo"]["resourceId"].as_str());
            let matched_job = latest_dp_backup_job(&jobs.items, instance["id"].as_str(), source_id);
            let last_status = matched_job.and_then(|job| properties(job)["status"].as_str());
            let last_time = matched_job
                .map(|job| {
                    let jp = properties(job);
                    if jp["endTime"].as_str().is_some_and(|s| !s.trim().is_empty()) {
                        &jp["endTime"]
                    } else {
                        &jp["startTime"]
                    }
                })
                .unwrap_or(&Value::Null);
            check_item(
                &mut eval,
                &mut acc,
                &v_key,
                &vault_name,
                &inst_key,
                &inst_name,
                source_id,
                props["policyInfo"]["policyId"].as_str(),
                props["currentProtectionState"].as_str(),
                last_status,
                last_time,
            );
        }
    }

    if !protected_read_gap {
        for (vm_idx, vm) in vms.items.iter().enumerate() {
            let vm_name = resource_name(vm);
            let vm_key = resource_key(vm, vm_idx);
            let vm_id = vm["id"].as_str().map(normalize).unwrap_or_default();
            if !acc.protected_sources.contains(&vm_id) {
                acc.has_unconditional_failure = true;
                eval.fail_resource(vm);
                eval.trimmable_fact(
                    format!("unprotected-vm-{vm_key}"),
                    "Unprotected VM",
                    format!("{vm_name}: not protected by any active Azure Backup vault item."),
                );
            }
        }
    }

    if min_retention_days.is_none() {
        eval.missing_setting(&BACKUP_MIN_RETENTION_DAYS);
    }
    if max_age_hours.is_none() {
        eval.missing_setting(&BACKUP_MAX_AGE_HOURS);
    }

    eval.judged = Some(to_judged_value(&BackupCoverageJudged::Evaluated(
        BackupCoverageInputs {
            in_scope: true,
            protected_items_present: acc.protected_items_present,
            has_unconditional_failure: acc.has_unconditional_failure,
            has_unconditional_undecided: acc.has_unconditional_undecided,
            oldest_backup_time: acc.oldest_backup_time,
            any_missing_backup_time: acc.any_missing_backup_time,
            min_observed_retention_days: acc.min_observed_retention_days,
            any_unresolved_retention: acc.any_unresolved_retention,
        },
    )));
    eval
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum RestoreOutcome {
    Completed,
    CompletedWithWarnings,
    Failed,
    Unknown(String),
}

impl RestoreOutcome {
    /// Tie-break severity when two Restore jobs share the exact same timestamp: fail-closed.
    fn severity_rank(&self) -> u8 {
        match self {
            Self::Completed => 0,
            Self::CompletedWithWarnings | Self::Unknown(_) => 1,
            Self::Failed => 2,
        }
    }
}

fn summarize_restore_vault(jobs: &Listing, as_of: DateTime<Utc>) -> RecordedRestoreVault {
    let mut unparseable_restore_ts = false;
    let mut oldest_job_time: Option<DateTime<Utc>> = None;
    let mut newest_restore: Option<(DateTime<Utc>, RestoreOutcome)> = None;
    for job in &jobs.items {
        let props = properties(job);
        let is_restore = props["operation"]
            .as_str()
            .is_some_and(|op| op.eq_ignore_ascii_case("Restore"))
            || props["operationCategory"]
                .as_str()
                .is_some_and(|cat| cat.eq_ignore_ascii_case("Restore"));
        let ts = parse_rfc3339(&props["endTime"]).or_else(|| parse_rfc3339(&props["startTime"]));
        let Some(ts) = ts else {
            if is_restore {
                unparseable_restore_ts = true;
            }
            continue;
        };
        if ts > as_of {
            if is_restore {
                unparseable_restore_ts = true;
            }
            continue;
        }
        oldest_job_time = Some(oldest_job_time.map_or(ts, |existing| existing.min(ts)));
        if !is_restore {
            continue;
        }
        let raw_status = props["status"].as_str().map(str::trim).unwrap_or_default();
        if is_in_progress_job_status(raw_status) {
            continue;
        }
        let parsed = match normalize(raw_status).as_str() {
            "completed" => RestoreOutcome::Completed,
            "completedwithwarnings" => RestoreOutcome::CompletedWithWarnings,
            "failed" | "canceled" | "cancelled" => RestoreOutcome::Failed,
            _ => RestoreOutcome::Unknown(raw_status.to_owned()),
        };
        let replace = match &newest_restore {
            None => true,
            Some((existing_ts, existing_outcome)) => {
                ts > *existing_ts
                    || (ts == *existing_ts
                        && parsed.severity_rank() > existing_outcome.severity_rank())
            }
        };
        if replace {
            newest_restore = Some((ts, parsed));
        }
    }
    RecordedRestoreVault {
        has_jobs_gap: jobs.gap.is_some(),
        unparseable_restore_ts,
        oldest_job_time,
        newest_restore: newest_restore.map(|(timestamp, outcome)| RecordedRestoreJob {
            timestamp,
            outcome: match outcome {
                RestoreOutcome::Completed => RecordedRestoreOutcome::Completed,
                RestoreOutcome::CompletedWithWarnings => {
                    RecordedRestoreOutcome::CompletedWithWarnings
                }
                RestoreOutcome::Failed => RecordedRestoreOutcome::Failed,
                RestoreOutcome::Unknown(_) => RecordedRestoreOutcome::Unknown,
            },
        }),
    }
}

fn backup_restore_jobs(
    snapshot: &Snapshot,
    settings: &Settings,
    as_of: DateTime<Utc>,
) -> Evaluation {
    let mut eval = Evaluation::new();
    eval.settings = Some(settings.clone());
    eval.gap(&snapshot.recovery_vaults.vaults, "Recovery Services vaults");
    eval.gap(
        &snapshot.backup_vaults.vaults,
        "Data Protection backup vaults",
    );

    let mut active_vaults = Vec::new();
    let mut item_gaps = snapshot.recovery_vaults.vaults.gap.is_some()
        || snapshot.backup_vaults.vaults.gap.is_some();

    for (((v_idx, vault), items), jobs) in snapshot
        .recovery_vaults
        .vaults
        .items
        .iter()
        .enumerate()
        .zip(snapshot.recovery_vaults.protected_items.iter())
        .zip(snapshot.recovery_vaults.restore_jobs.iter())
    {
        let name = resource_name(vault);
        let v_key = vault_key("rsv", vault, v_idx);
        if items.gap.is_some() {
            item_gaps = true;
            eval.gap(items, &format!("protected items of {v_key}"));
        }
        if !items.items.is_empty() {
            active_vaults.push((v_key, name, vault, jobs));
        }
    }
    for (((v_idx, vault), instances), jobs) in snapshot
        .backup_vaults
        .vaults
        .items
        .iter()
        .enumerate()
        .zip(snapshot.backup_vaults.backup_instances.iter())
        .zip(snapshot.backup_vaults.backup_jobs.iter())
    {
        let name = resource_name(vault);
        let v_key = vault_key("dpv", vault, v_idx);
        if instances.gap.is_some() {
            item_gaps = true;
            eval.gap(instances, &format!("backup instances of {v_key}"));
        }
        if !instances.items.is_empty() {
            active_vaults.push((v_key, name, vault, jobs));
        }
    }

    let recorded_vaults: Vec<RecordedRestoreVault> = active_vaults
        .iter()
        .map(|(_, _, _, jobs)| summarize_restore_vault(jobs, as_of))
        .collect();
    eval.judged = Some(to_judged_value(&BackupRestoreJudged::Evaluated(
        BackupRestoreInputs {
            has_item_gap: item_gaps,
            active_vaults: recorded_vaults,
        },
    )));

    if active_vaults.is_empty() {
        if !item_gaps {
            eval.outcome = Outcome::NotApplicable;
            eval.fact(
                "none-active-vaults".to_owned(),
                "Nothing to check",
                "No Azure Backup vault holds protected items.".to_owned(),
            );
        } else {
            eval.undecided();
        }
        return eval;
    }

    let Some(interval_days) = settings.days(BACKUP_RESTORE_TEST_INTERVAL_DAYS.key) else {
        eval.missing_setting(&BACKUP_RESTORE_TEST_INTERVAL_DAYS);
        return eval;
    };
    let Some(interval) = Duration::try_days(i64::from(interval_days)) else {
        eval.undecided();
        return eval;
    };
    let job_history_days = settings.days(BACKUP_JOB_HISTORY_DAYS.key);

    for (v_key, vault_name, vault, jobs) in active_vaults {
        eval.gap(jobs, &format!("restore jobs of {v_key}"));
        let mut newest: Option<(DateTime<Utc>, RestoreOutcome, String)> = None;
        let mut unparseable_restore_ts = false;
        let mut older_history_present = false;
        for job in &jobs.items {
            let props = properties(job);
            let is_restore = props["operation"]
                .as_str()
                .is_some_and(|op| op.eq_ignore_ascii_case("Restore"))
                || props["operationCategory"]
                    .as_str()
                    .is_some_and(|cat| cat.eq_ignore_ascii_case("Restore"));
            let ts =
                parse_rfc3339(&props["endTime"]).or_else(|| parse_rfc3339(&props["startTime"]));
            let Some(ts) = ts else {
                if is_restore {
                    unparseable_restore_ts = true;
                }
                continue;
            };
            if ts > as_of {
                if is_restore {
                    unparseable_restore_ts = true;
                }
                continue;
            }
            let age = as_of.signed_duration_since(ts);
            if age > interval {
                older_history_present = true;
                continue;
            }
            if !is_restore {
                continue;
            }
            let raw_status = props["status"].as_str().map(str::trim).unwrap_or_default();
            if is_in_progress_job_status(raw_status) {
                continue;
            }
            let parsed = match normalize(raw_status).as_str() {
                "completed" => RestoreOutcome::Completed,
                "completedwithwarnings" => RestoreOutcome::CompletedWithWarnings,
                "failed" | "canceled" | "cancelled" => RestoreOutcome::Failed,
                _ => RestoreOutcome::Unknown(raw_status.to_owned()),
            };
            let replace = match &newest {
                None => true,
                Some((existing_ts, existing_outcome, _)) => {
                    ts > *existing_ts
                        || (ts == *existing_ts
                            && parsed.severity_rank() > existing_outcome.severity_rank())
                }
            };
            if replace {
                newest = Some((ts, parsed, raw_status.to_owned()));
            }
        }

        let obs_key = format!("restore-{v_key}");
        match newest {
            Some((_, RestoreOutcome::Completed, _)) if !unparseable_restore_ts => {
                eval.trimmable_fact(
                    obs_key,
                    "Restore test",
                    format!(
                        "{vault_name}: newest finished Restore job within {interval_days} days succeeded (Completed)."
                    ),
                );
            }
            Some((_, RestoreOutcome::Completed, _)) => {
                eval.undecided();
                eval.trimmable_fact(
                    obs_key,
                    "Unverified restore job timestamp",
                    format!(
                        "{vault_name}: a Restore job lacked a valid non-future timestamp, so the newest restore outcome within {interval_days} days could not be verified."
                    ),
                );
            }
            Some((_, RestoreOutcome::Failed, raw)) => {
                eval.fail_resource(vault);
                eval.trimmable_fact(
                    obs_key,
                    "Failed restore test",
                    format!(
                        "{vault_name}: newest finished Restore job within {interval_days} days had status {raw}."
                    ),
                );
            }
            Some((_, RestoreOutcome::CompletedWithWarnings, _)) => {
                eval.undecided();
                eval.trimmable_fact(
                    obs_key,
                    "Restore test completed with warnings",
                    format!(
                        "{vault_name}: newest finished Restore job within {interval_days} days had status CompletedWithWarnings; verify restore completeness."
                    ),
                );
            }
            Some((_, RestoreOutcome::Unknown(raw), _)) => {
                eval.undecided();
                eval.trimmable_fact(
                    obs_key,
                    "Unrecognised restore status",
                    format!(
                        "{vault_name}: newest finished Restore job within {interval_days} days reported unrecognised status '{raw}'."
                    ),
                );
            }
            None if unparseable_restore_ts || jobs.gap.is_some() => {
                eval.undecided();
                if unparseable_restore_ts {
                    eval.trimmable_fact(
                        obs_key,
                        "Unverified restore job timestamp",
                        format!(
                            "{vault_name}: Restore job(s) lacked a valid non-future timestamp, so restore-test freshness could not be verified."
                        ),
                    );
                }
            }
            None if older_history_present
                || job_history_days.is_some_and(|history| interval_days <= history) =>
            {
                eval.fail_resource(vault);
                eval.trimmable_fact(
                    obs_key,
                    "No restore test",
                    format!("{vault_name}: no Completed Restore job within {interval_days} days."),
                );
            }
            None => {
                eval.undecided();
                let detail = match job_history_days {
                    Some(history) => format!(
                        "{vault_name}: no Restore job returned and interval ({interval_days}d) exceeds backup_job_history_days ({history}d)."
                    ),
                    None => {
                        eval.note_setting_not_set(BACKUP_JOB_HISTORY_DAYS.key);
                        format!(
                            "{vault_name}: no Restore job returned and no older job history was observed. {}",
                            test_settings::missing_setting_detail(&BACKUP_JOB_HISTORY_DAYS)
                        )
                    }
                };
                eval.trimmable_fact(obs_key, "Restore history window", detail);
            }
        }
    }
    eval
}

fn backup_vault_immutability_lock(snapshot: &Snapshot, settings: &Settings) -> Evaluation {
    let mut eval = Evaluation::new();
    eval.settings = Some(settings.clone());
    eval.gap(&snapshot.recovery_vaults.vaults, "Recovery Services vaults");
    eval.gap(
        &snapshot.backup_vaults.vaults,
        "Data Protection backup vaults",
    );

    let no_vaults = snapshot.recovery_vaults.vaults.items.is_empty()
        && snapshot.backup_vaults.vaults.items.is_empty();
    let has_vault_gap = snapshot.recovery_vaults.vaults.gap.is_some()
        || snapshot.backup_vaults.vaults.gap.is_some();
    if no_vaults {
        eval.undecided();
        if !has_vault_gap {
            eval.fact(
                "none-backup-vaults".to_owned(),
                "No backup vaults",
                "No Recovery Services or Data Protection backup vaults exist in the subscription, so backup immutability cannot be verified.".to_owned(),
            );
        }
        eval.judged = Some(to_judged_value(&BackupImmutabilityJudged::Evaluated(
            BackupImmutabilityInputs {
                vaults_present: false,
                has_vault_gap,
                has_immutability_or_soft_delete_failure: false,
                has_immutability_or_soft_delete_undecided: false,
                any_vault_missing_proxy: false,
                any_proxy_gap: false,
            },
        )));
        return eval;
    }

    let require_mua = test_settings::parse_bool_setting(settings, REQUIRE_BACKUP_MUA.key);
    let mut has_immutability_or_soft_delete_failure = false;
    let mut has_immutability_or_soft_delete_undecided = false;
    let mut any_vault_missing_proxy = false;
    let mut any_proxy_gap = false;

    {
        let mut check_vault = |eval: &mut Evaluation,
                               kind: &str,
                               v_idx: usize,
                               vault: &Value,
                               proxies: &super::super::source::Listing,
                               soft_delete_field: &str,
                               expected_soft_delete: &str| {
            let name = resource_name(vault);
            let v_key = vault_key(kind, vault, v_idx);
            let sec = &properties(vault)["securitySettings"];
            let immut = sec["immutabilitySettings"]["state"].as_str();
            let soft = sec["softDeleteSettings"][soft_delete_field].as_str();
            match immut.map(normalize).as_deref() {
                Some("locked") => {}
                Some("disabled" | "unlocked") => {
                    has_immutability_or_soft_delete_failure = true;
                    eval.fail_resource(vault);
                }
                _ => {
                    has_immutability_or_soft_delete_undecided = true;
                    eval.undecided();
                }
            }
            match soft.map(normalize).as_deref() {
                Some(val) if val.eq_ignore_ascii_case(expected_soft_delete) => {}
                Some("off" | "on" | "disabled" | "enabled") => {
                    has_immutability_or_soft_delete_failure = true;
                    eval.fail_resource(vault);
                }
                _ => {
                    has_immutability_or_soft_delete_undecided = true;
                    eval.undecided();
                }
            }
            let has_proxy = proxies.items.iter().any(|proxy| {
                properties(proxy)["resourceGuardResourceId"]
                    .as_str()
                    .is_some_and(|id| !id.trim().is_empty())
            });
            if proxies.gap.is_some() {
                any_proxy_gap = true;
            } else if !has_proxy {
                any_vault_missing_proxy = true;
            }
            // Only record Resource Guard proxy read gaps when Multi-User Authorization is required.
            if require_mua == Some(true) {
                eval.gap(proxies, &format!("Resource Guard proxies of {v_key}"));
                if !has_proxy {
                    if proxies.gap.is_some() {
                        eval.undecided();
                    } else {
                        eval.fail_resource(vault);
                    }
                }
            }
            let proxy_status = match require_mua {
                None => "not checked (require_backup_mua is not set)",
                Some(false) => "not required",
                Some(true) if has_proxy => "present",
                Some(true) => "absent",
            };
            eval.trimmable_fact(
                format!("immutability-{v_key}"),
                "Backup vault immutability",
                format!(
                    "{name}: immutability {}, soft delete {}, Resource Guard proxy {proxy_status}.",
                    immut.unwrap_or("not reported"),
                    soft.unwrap_or("not reported"),
                ),
            );
        };

        for ((v_idx, vault), proxies) in snapshot
            .recovery_vaults
            .vaults
            .items
            .iter()
            .enumerate()
            .zip(snapshot.recovery_vaults.resource_guard_proxies.iter())
        {
            check_vault(
                &mut eval,
                "rsv",
                v_idx,
                vault,
                proxies,
                "softDeleteState",
                "AlwaysON",
            );
        }
        for ((v_idx, vault), proxies) in snapshot
            .backup_vaults
            .vaults
            .items
            .iter()
            .enumerate()
            .zip(snapshot.backup_vaults.resource_guard_proxies.iter())
        {
            check_vault(&mut eval, "dpv", v_idx, vault, proxies, "state", "AlwaysOn");
        }
    }

    if require_mua.is_none() {
        eval.missing_setting(&REQUIRE_BACKUP_MUA);
    }

    eval.judged = Some(to_judged_value(&BackupImmutabilityJudged::Evaluated(
        BackupImmutabilityInputs {
            vaults_present: true,
            has_vault_gap,
            has_immutability_or_soft_delete_failure,
            has_immutability_or_soft_delete_undecided,
            any_vault_missing_proxy,
            any_proxy_gap,
        },
    )));
    eval
}

fn is_geo_redundant_tier(tier: &str) -> bool {
    tier.eq_ignore_ascii_case("GeoRedundant")
        || tier.eq_ignore_ascii_case("ReadAccessGeoRedundant")
        || tier.eq_ignore_ascii_case("ReadAccessGeoZoneRedundant")
}

/// Checks whether an observed storage redundancy tier meets the operator's required tiers.
/// `ReadAccessGeoZoneRedundant` (RA-GZRS) satisfies `GeoRedundant`, `ZoneRedundant` and
/// `ReadAccessGeoRedundant`; `ReadAccessGeoRedundant` (RA-GRS) satisfies `GeoRedundant`.
fn redundancy_satisfies(observed: &str, required: &[String]) -> bool {
    if required.iter().any(|r| r.eq_ignore_ascii_case(observed)) {
        return true;
    }
    if observed.eq_ignore_ascii_case("ReadAccessGeoZoneRedundant") {
        return required.iter().any(|r| {
            r.eq_ignore_ascii_case("GeoRedundant")
                || r.eq_ignore_ascii_case("ZoneRedundant")
                || r.eq_ignore_ascii_case("ReadAccessGeoRedundant")
        });
    }
    if observed.eq_ignore_ascii_case("ReadAccessGeoRedundant") {
        return required
            .iter()
            .any(|r| r.eq_ignore_ascii_case("GeoRedundant"));
    }
    false
}

fn backup_vault_security_and_resilience(snapshot: &Snapshot, settings: &Settings) -> Evaluation {
    let mut eval = Evaluation::new();
    eval.settings = Some(settings.clone());
    eval.gap(&snapshot.recovery_vaults.vaults, "Recovery Services vaults");
    eval.gap(
        &snapshot.backup_vaults.vaults,
        "Data Protection backup vaults",
    );

    let no_vaults = snapshot.recovery_vaults.vaults.items.is_empty()
        && snapshot.backup_vaults.vaults.items.is_empty();
    let has_vault_gap = snapshot.recovery_vaults.vaults.gap.is_some()
        || snapshot.backup_vaults.vaults.gap.is_some();
    if no_vaults {
        eval.undecided();
        if !has_vault_gap {
            eval.fact(
                "none-backup-vaults".to_owned(),
                "No backup vaults",
                "No Recovery Services or Data Protection backup vaults exist in the subscription, so backup resilience cannot be verified.".to_owned(),
            );
        }
        eval.judged = Some(to_judged_value(&BackupResilienceJudged::Evaluated(
            BackupResilienceInputs {
                vaults_present: false,
                has_vault_gap,
                has_unconditional_failure: false,
                has_unconditional_undecided: false,
                min_soft_delete_days: None,
                any_missing_soft_delete_days: false,
                observed_redundancies: Vec::new(),
            },
        )));
        return eval;
    }

    let required_redundancy = settings
        .names(BACKUP_REQUIRED_REDUNDANCY.key)
        .filter(|list| !list.is_empty());
    let soft_delete_min_days = settings.days(BACKUP_SOFT_DELETE_MIN_DAYS.key);

    if required_redundancy.is_none() {
        eval.missing_setting_or_none(
            &BACKUP_REQUIRED_REDUNDANCY,
            is_state_none(settings, BACKUP_REQUIRED_REDUNDANCY.key),
        );
    }
    if soft_delete_min_days.is_none() {
        eval.missing_setting(&BACKUP_SOFT_DELETE_MIN_DAYS);
    }

    struct ResilienceAccum {
        has_unconditional_failure: bool,
        has_unconditional_undecided: bool,
        min_soft_delete_days: Option<u32>,
        any_missing_soft_delete_days: bool,
        observed_redundancies: BTreeSet<ObservedRedundancy>,
    }

    let mut acc = ResilienceAccum {
        has_unconditional_failure: false,
        has_unconditional_undecided: false,
        min_soft_delete_days: None,
        any_missing_soft_delete_days: false,
        observed_redundancies: BTreeSet::new(),
    };

    let check_common = |eval: &mut Evaluation,
                        acc: &mut ResilienceAccum,
                        vault: &Value,
                        v_key: &str,
                        name: &str,
                        redundancies: &[Option<&str>],
                        crr: Option<&str>,
                        soft_state: Option<&str>,
                        soft_days: Option<u32>,
                        immut_state: Option<&str>| {
        match soft_state.map(normalize).as_deref() {
            Some("on" | "alwayson" | "enabled") => {}
            Some("off" | "disabled") => {
                acc.has_unconditional_failure = true;
                eval.fail_resource(vault);
            }
            _ => {
                acc.has_unconditional_undecided = true;
                eval.undecided();
            }
        }
        match immut_state.map(normalize).as_deref() {
            Some("unlocked" | "locked") => {}
            Some("disabled") => {
                acc.has_unconditional_failure = true;
                eval.fail_resource(vault);
            }
            _ => {
                acc.has_unconditional_undecided = true;
                eval.undecided();
            }
        }
        match soft_days {
            Some(days) => {
                acc.min_soft_delete_days =
                    Some(acc.min_soft_delete_days.map_or(days, |cur| cur.min(days)));
            }
            None => acc.any_missing_soft_delete_days = true,
        }
        if let Some(min_days) = soft_delete_min_days {
            match soft_days {
                Some(days) if days >= u32::from(min_days) => {}
                Some(_) => eval.fail_resource(vault),
                None => eval.undecided(),
            }
        }
        let crr_state = match crr.map(normalize).as_deref() {
            Some("enabled") => CrrState::Enabled,
            Some("disabled") => CrrState::Disabled,
            _ => CrrState::Unknown,
        };
        if redundancies.is_empty() {
            acc.has_unconditional_undecided = true;
            eval.undecided();
        } else {
            for redundancy in redundancies {
                match redundancy {
                    None => {
                        acc.has_unconditional_undecided = true;
                        eval.undecided();
                    }
                    Some(red) => {
                        let tier = normalize(red);
                        if tier.is_empty() || tier == "invalid" {
                            acc.has_unconditional_undecided = true;
                            eval.undecided();
                            continue;
                        }
                        acc.observed_redundancies.insert(ObservedRedundancy {
                            tier: tier.clone(),
                            crr: crr_state,
                        });
                        if let Some(required) = required_redundancy.as_ref() {
                            if !redundancy_satisfies(&tier, required) {
                                eval.fail_resource(vault);
                            } else if is_geo_redundant_tier(&tier) {
                                match crr_state {
                                    CrrState::Enabled => {}
                                    CrrState::Disabled => eval.fail_resource(vault),
                                    CrrState::Unknown => eval.undecided(),
                                }
                            }
                        }
                    }
                }
            }
        }
        let redundancy_display = if redundancies.is_empty() {
            "not reported".to_owned()
        } else {
            redundancies
                .iter()
                .map(|r| r.unwrap_or("not reported"))
                .collect::<Vec<_>>()
                .join(", ")
        };
        eval.trimmable_fact(
            format!("resilience-{v_key}"),
            "Backup vault resilience",
            format!(
                "{name}: redundancy {redundancy_display}, cross-region restore {}, soft delete {} ({} days), immutability {}.",
                crr.unwrap_or("not reported"),
                soft_state.unwrap_or("not reported"),
                soft_days.map_or_else(|| "not reported".to_owned(), |d| d.to_string()),
                immut_state.unwrap_or("not reported")
            ),
        );
    };

    for ((v_idx, vault), vault_config) in snapshot
        .recovery_vaults
        .vaults
        .items
        .iter()
        .enumerate()
        .zip(snapshot.recovery_vaults.vault_configs.iter())
    {
        let name = resource_name(vault);
        let v_key = vault_key("rsv", vault, v_idx);
        let props = properties(vault);
        let mut redundancy = props["redundancySettings"]["standardTierStorageRedundancy"].as_str();
        let mut crr = props["redundancySettings"]["crossRegionRestore"].as_str();
        let needs_crr = redundancy.is_some_and(is_geo_redundant_tier) && crr.is_none();
        if redundancy.is_none() || needs_crr {
            match vault_config {
                Ok(cfg) => {
                    let cfg_props = properties(cfg);
                    if redundancy.is_none() {
                        redundancy = cfg_props["storageModelType"]
                            .as_str()
                            .or_else(|| cfg_props["storageType"].as_str());
                    }
                    if crr.is_none() {
                        crr = match cfg_props["crossRegionRestoreFlag"].as_bool() {
                            Some(true) => Some("Enabled"),
                            Some(false) => Some("Disabled"),
                            None => None,
                        };
                    }
                }
                Err(error) => {
                    acc.has_unconditional_undecided = true;
                    eval.single_gap(*error, &format!("vaultstorageconfig of {v_key}"));
                }
            }
        }
        let sec = &props["securitySettings"];
        let soft_state = sec["softDeleteSettings"]["softDeleteState"].as_str();
        let soft_days = sec["softDeleteSettings"]["softDeleteRetentionPeriodInDays"]
            .as_u64()
            .and_then(|d| u32::try_from(d).ok());
        let immut = sec["immutabilitySettings"]["state"].as_str();
        check_common(
            &mut eval,
            &mut acc,
            vault,
            &v_key,
            &name,
            &[redundancy],
            crr,
            soft_state,
            soft_days,
            immut,
        );
    }

    for (v_idx, vault) in snapshot.backup_vaults.vaults.items.iter().enumerate() {
        let name = resource_name(vault);
        let v_key = vault_key("dpv", vault, v_idx);
        let props = properties(vault);
        let redundancies: Vec<Option<&str>> = props["storageSettings"]
            .as_array()
            .map(|arr| {
                arr.iter()
                    .map(|item| item["type"].as_str().filter(|s| !s.trim().is_empty()))
                    .collect()
            })
            .unwrap_or_default();
        let crr = props["featureSettings"]["crossRegionRestoreSettings"]["state"].as_str();
        let sec = &props["securitySettings"];
        let soft_state = sec["softDeleteSettings"]["state"].as_str();
        let soft_days = sec["softDeleteSettings"]["retentionDurationInDays"]
            .as_u64()
            .and_then(|d| u32::try_from(d).ok());
        let immut = sec["immutabilitySettings"]["state"].as_str();
        check_common(
            &mut eval,
            &mut acc,
            vault,
            &v_key,
            &name,
            &redundancies,
            crr,
            soft_state,
            soft_days,
            immut,
        );
    }

    eval.judged = Some(to_judged_value(&BackupResilienceJudged::Evaluated(
        BackupResilienceInputs {
            vaults_present: true,
            has_vault_gap,
            has_unconditional_failure: acc.has_unconditional_failure,
            has_unconditional_undecided: acc.has_unconditional_undecided,
            min_soft_delete_days: acc.min_soft_delete_days,
            any_missing_soft_delete_days: acc.any_missing_soft_delete_days,
            observed_redundancies: acc.observed_redundancies.into_iter().collect(),
        },
    )));
    eval
}

fn aks_minor(version: &str) -> Option<String> {
    let mut parts = version.trim().split('.');
    let major = parts.next()?.trim();
    let minor = parts.next()?.trim();
    if major.is_empty() || minor.is_empty() {
        return None;
    }
    Some(format!("{major}.{minor}"))
}

fn is_online_service_eol_assessment(assessment: &Value) -> bool {
    let props = properties(assessment);
    let display = props["displayName"]
        .as_str()
        .or_else(|| props["metadata"]["displayName"].as_str())
        .unwrap_or_default();
    let lower = display.to_ascii_lowercase();
    let is_eol = lower.contains("end of support")
        || lower.contains("unsupported")
        || lower.contains("supported version");
    if !is_eol {
        return false;
    }
    let target_id = assessment_target_resource_id(assessment);
    if target_id.contains("/providers/") {
        return target_id.contains("/providers/microsoft.web/sites")
            || target_id.contains("/providers/microsoft.web/staticsites")
            || target_id.contains("/providers/microsoft.containerservice/managedclusters")
            || target_id.contains("/providers/microsoft.app/containerapps")
            || target_id.contains("/providers/microsoft.apimanagement/service")
            || target_id.contains("/providers/microsoft.network/frontdoors")
            || target_id.contains("/providers/microsoft.cdn/");
    }
    let mentions_online = lower.contains("kubernetes")
        || lower.contains("aks")
        || lower.contains("app service")
        || lower.contains("web app")
        || lower.contains("function app")
        || lower.contains("container app")
        || lower.contains("api management")
        || lower.contains("online service");
    let mentions_non_online = lower.contains("virtual machine")
        || lower.contains("operating system")
        || lower.contains("sql")
        || lower.contains("postgres")
        || lower.contains("mysql");
    mentions_online && !mentions_non_online
}

fn is_linux_app_service(site: &Value, config_props: &Value) -> bool {
    let kind_linux = site["kind"].as_str().is_some_and(|kind| {
        kind.split(',')
            .any(|part| part.trim().eq_ignore_ascii_case("linux"))
    });
    let reserved_linux = properties(site)["reserved"] == Value::Bool(true);
    let has_linux_fx = config_props["linuxFxVersion"]
        .as_str()
        .map(str::trim)
        .is_some_and(|raw| !raw.is_empty() && !raw.eq_ignore_ascii_case("OFF"));
    kind_linux || reserved_linux || has_linux_fx
}

fn is_custom_container_runtime(rt: &str) -> bool {
    rt.starts_with("docker|") || rt.starts_with("compose|") || rt.starts_with("sitecontainers")
}

fn aks_version_supported(version: &str, supported_set: &HashSet<String>) -> bool {
    let full = normalize(version);
    let minor = aks_minor(&full);
    supported_set.contains(&full)
        || supported_set.contains(&format!("aks:{full}"))
        || minor.as_deref().is_some_and(|m| {
            supported_set.contains(m) || supported_set.contains(&format!("aks:{m}"))
        })
}

fn unsupported_online_service_runtimes(
    snapshot: &Snapshot,
    settings: &Settings,
    as_of: DateTime<Utc>,
) -> Evaluation {
    let mut eval = Evaluation::new();
    eval.settings = Some(settings.clone());
    let catalog = lifecycle_catalog::shipped();
    let run_date = as_of.date_naive();
    eval.gap(&snapshot.web_apps.sites, "App Service sites");
    eval.gap(&snapshot.aks_clusters, "AKS clusters");
    eval.gap(&snapshot.security_assessments, "Defender assessments");

    let mut unhealthy_eol = false;
    for (a_idx, assessment) in snapshot.security_assessments.items.iter().enumerate() {
        let props = properties(assessment);
        if is_online_service_eol_assessment(assessment)
            && props["status"]["code"]
                .as_str()
                .is_some_and(|code| code.eq_ignore_ascii_case("Unhealthy"))
        {
            unhealthy_eol = true;
            eval.fail_id(Some(&assessment_target_resource_id(assessment)));
            let display = props["displayName"].as_str().unwrap_or_default();
            eval.trimmable_fact(
                format!(
                    "eol-assessment-{}",
                    arm_path_key(assessment["id"].as_str(), &resource_name(assessment), a_idx)
                ),
                "Defender EOL assessment",
                format!("{display}: Unhealthy."),
            );
        }
    }

    let no_apps = snapshot.web_apps.sites.items.is_empty() && snapshot.web_apps.sites.gap.is_none();
    let no_aks = snapshot.aks_clusters.items.is_empty() && snapshot.aks_clusters.gap.is_none();
    let has_source_gap = snapshot.web_apps.sites.gap.is_some()
        || snapshot.aks_clusters.gap.is_some()
        || snapshot.security_assessments.gap.is_some();
    let apps_or_aks_present =
        !snapshot.web_apps.sites.items.is_empty() || !snapshot.aks_clusters.items.is_empty();
    if no_apps && no_aks && !unhealthy_eol && snapshot.security_assessments.gap.is_none() {
        eval.outcome = Outcome::NotApplicable;
        eval.fact(
            "none-online-runtimes".to_owned(),
            "Nothing to check",
            "The subscription has no App Service web apps or AKS clusters.".to_owned(),
        );
        eval.judged = Some(to_judged_value(&OnlineRuntimesJudged::Evaluated(
            OnlineRuntimesInputs {
                catalog_version: catalog.catalog_version.clone(),
                apps_or_aks_present: false,
                has_source_gap: false,
                has_unhealthy_eol_assessment: false,
                items: Vec::new(),
                has_unresolved_resource: false,
            },
        )));
        return eval;
    }

    let overrides = test_settings::parse_override_entries(settings, SUPPORT_DATE_OVERRIDES_KEY);
    let no_overrides = BTreeMap::new();
    let mut judged_items: BTreeSet<OnlineRuntimeCatalogItem> = BTreeSet::new();
    let mut has_unresolved_resource = false;
    let mut failing_facts: Vec<(String, String, String)> = Vec::new();
    let mut undecided_facts: Vec<(String, String, String)> = Vec::new();
    let mut passing_facts: Vec<(String, String, String)> = Vec::new();

    for (index, site) in snapshot.web_apps.sites.items.iter().enumerate() {
        let name = resource_name(site);
        let site_key = resource_key(site, index);
        let config = match snapshot.web_apps.configs.get(index) {
            Some(Ok(cfg)) => cfg,
            Some(Err(error)) => {
                has_unresolved_resource = true;
                eval.single_gap(*error, &format!("web config of {site_key}"));
                continue;
            }
            None => {
                has_unresolved_resource = true;
                eval.undecided();
                continue;
            }
        };
        let props = properties(config);
        let mut runtimes = Vec::new();
        if is_linux_app_service(site, props) {
            if let Some(raw) = props["linuxFxVersion"].as_str().map(str::trim)
                && !raw.is_empty()
                && !raw.eq_ignore_ascii_case("OFF")
            {
                runtimes.push(normalize(raw));
            }
        } else if let Some(win_fx) = props["windowsFxVersion"].as_str().map(str::trim)
            && !win_fx.is_empty()
            && !win_fx.eq_ignore_ascii_case("OFF")
        {
            runtimes.push(normalize(win_fx));
        } else {
            for (field, prefix) in [
                ("javaVersion", "java:"),
                ("phpVersion", "php:"),
                ("pythonVersion", "python:"),
                ("nodeVersion", "node:"),
                ("powerShellVersion", "powershell:"),
            ] {
                if let Some(raw) = props[field].as_str().map(str::trim)
                    && !raw.is_empty()
                    && !raw.eq_ignore_ascii_case("OFF")
                {
                    runtimes.push(normalize(&format!("{prefix}{raw}")));
                }
            }
            // Azure retains default `netFrameworkVersion: "v4.0"` on Windows non-.NET apps; only
            // evaluate `netFrameworkVersion` when no other Windows stack property is active.
            if runtimes.is_empty()
                && let Some(raw) = props["netFrameworkVersion"].as_str().map(str::trim)
                && !raw.is_empty()
                && !raw.eq_ignore_ascii_case("OFF")
            {
                runtimes.push(normalize(&format!("dotnet:{raw}")));
            }
        }

        if runtimes.is_empty() {
            has_unresolved_resource = true;
            eval.undecided();
            undecided_facts.push((
                format!("webapp-{site_key}"),
                "App Service runtime".to_owned(),
                format!("{name}: no active runtime stack reported in SiteConfig."),
            ));
            continue;
        }
        for (rt_idx, rt) in runtimes.into_iter().enumerate() {
            let obs_key = format!("webapp-{site_key}-{rt_idx}");
            let norm_rt = lifecycle_catalog::normalize_identifier(&rt);
            if norm_rt.is_empty() {
                has_unresolved_resource = true;
                eval.undecided();
                continue;
            }
            let decision =
                catalog.evaluate_azure_runtime("app-service", &norm_rt, run_date, &overrides);
            let provenance = decision.provenance_summary();
            let (catalog_entry_id, catalog_end_of_support_date, catalog_no_published_end_date) = if matches!(
                decision.provenance,
                DecisionProvenance::WorkspaceOverride { .. }
            ) {
                let baseline = catalog.evaluate_azure_runtime(
                    "app-service",
                    &norm_rt,
                    run_date,
                    &no_overrides,
                );
                catalog_metadata_from_decision(&baseline)
            } else {
                catalog_metadata_from_decision(&decision)
            };
            judged_items.insert(OnlineRuntimeCatalogItem {
                service: "app-service".to_owned(),
                runtime_id: norm_rt,
                catalog_entry_id,
                catalog_end_of_support_date,
                catalog_no_published_end_date,
            });
            match decision.status {
                SupportStatus::Supported => {
                    passing_facts.push((
                        obs_key,
                        "App Service runtime".to_owned(),
                        format!("{name}: runtime {rt} is supported as of {run_date}; decided by {provenance}."),
                    ));
                }
                SupportStatus::Unsupported => {
                    eval.fail_resource(site);
                    failing_facts.push((
                        obs_key,
                        "Unsupported App Service runtime".to_owned(),
                        format!("{name}: runtime {rt} is unsupported as of {run_date}; decided by {provenance} (ISM-1905)."),
                    ));
                }
                SupportStatus::NoPublishedEndDate => {
                    eval.undecided();
                    undecided_facts.push((
                        obs_key,
                        "App Service runtime end-of-support date not published".to_owned(),
                        format!(
                            "{name}: runtime {rt} has no published end-of-support date ({provenance}); add an override under {} on this test's Settings page once support dates are established.",
                            RUNTIME_SUPPORT_DATE_OVERRIDES.key
                        ),
                    ));
                }
                SupportStatus::Unknown => {
                    eval.undecided();
                    let label = if is_custom_container_runtime(&rt) {
                        "Custom container runtime"
                    } else {
                        "Unmapped App Service runtime"
                    };
                    undecided_facts.push((
                        obs_key,
                        label.to_owned(),
                        format!(
                            "{name}: runtime {rt} is not mapped in the lifecycle catalog ({provenance}); add an override under {} on this test's Settings page.",
                            RUNTIME_SUPPORT_DATE_OVERRIDES.key
                        ),
                    ));
                }
            }
        }
    }

    for (c_idx, cluster) in snapshot.aks_clusters.items.iter().enumerate() {
        let name = resource_name(cluster);
        let cluster_key = resource_key(cluster, c_idx);
        let props = properties(cluster);
        match props["currentKubernetesVersion"]
            .as_str()
            .map(str::trim)
            .filter(|v| !v.is_empty())
        {
            None => {
                has_unresolved_resource = true;
                eval.undecided();
                undecided_facts.push((
                    format!("aks-{cluster_key}"),
                    "AKS version".to_owned(),
                    format!("{name}: currentKubernetesVersion is not reported."),
                ));
            }
            Some(version) => {
                let norm_ver = lifecycle_catalog::normalize_identifier(version);
                let decision =
                    catalog.evaluate_azure_runtime("aks", &norm_ver, run_date, &overrides);
                let provenance = decision.provenance_summary();
                let (catalog_entry_id, catalog_end_of_support_date, catalog_no_published_end_date) =
                    if matches!(
                        decision.provenance,
                        DecisionProvenance::WorkspaceOverride { .. }
                    ) {
                        let baseline = catalog.evaluate_azure_runtime(
                            "aks",
                            &norm_ver,
                            run_date,
                            &no_overrides,
                        );
                        catalog_metadata_from_decision(&baseline)
                    } else {
                        catalog_metadata_from_decision(&decision)
                    };
                judged_items.insert(OnlineRuntimeCatalogItem {
                    service: "aks".to_owned(),
                    runtime_id: norm_ver,
                    catalog_entry_id,
                    catalog_end_of_support_date,
                    catalog_no_published_end_date,
                });
                match decision.status {
                    SupportStatus::Supported => {
                        passing_facts.push((
                            format!("aks-{cluster_key}"),
                            "AKS Kubernetes version".to_owned(),
                            format!("{name}: Kubernetes control plane {version} is supported as of {run_date}; decided by {provenance}."),
                        ));
                    }
                    SupportStatus::Unsupported => {
                        eval.fail_resource(cluster);
                        failing_facts.push((
                            format!("aks-{cluster_key}"),
                            "Unsupported AKS version".to_owned(),
                            format!("{name}: Kubernetes control plane {version} is unsupported as of {run_date}; decided by {provenance} (ISM-1905)."),
                        ));
                    }
                    SupportStatus::NoPublishedEndDate => {
                        eval.undecided();
                        undecided_facts.push((
                            format!("aks-{cluster_key}"),
                            "AKS version end-of-support date not published".to_owned(),
                            format!(
                                "{name}: Kubernetes control plane {version} has no published end-of-support date ({provenance}); add an override under {} on this test's Settings page.",
                                RUNTIME_SUPPORT_DATE_OVERRIDES.key
                            ),
                        ));
                    }
                    SupportStatus::Unknown => {
                        eval.undecided();
                        undecided_facts.push((
                            format!("aks-{cluster_key}"),
                            "Unmapped AKS version".to_owned(),
                            format!(
                                "{name}: Kubernetes control plane {version} is not mapped in the lifecycle catalog ({provenance}); add an override under {} on this test's Settings page.",
                                RUNTIME_SUPPORT_DATE_OVERRIDES.key
                            ),
                        ));
                    }
                }
            }
        }

        if let Some(pools) = props["agentPoolProfiles"].as_array() {
            for (pool_idx, pool) in pools.iter().enumerate() {
                let pool_name = pool["name"].as_str().unwrap_or("nodepool");
                let pool_key =
                    format!("aks-{cluster_key}-pool-{}-{pool_idx}", normalize(pool_name));
                match pool["currentOrchestratorVersion"]
                    .as_str()
                    .map(str::trim)
                    .filter(|v| !v.is_empty())
                {
                    None => {
                        has_unresolved_resource = true;
                        eval.undecided();
                        undecided_facts.push((
                            pool_key,
                            "AKS node pool version".to_owned(),
                            format!(
                                "{name}/{pool_name}: currentOrchestratorVersion is not reported."
                            ),
                        ));
                    }
                    Some(version) => {
                        let norm_ver = lifecycle_catalog::normalize_identifier(version);
                        let decision =
                            catalog.evaluate_azure_runtime("aks", &norm_ver, run_date, &overrides);
                        let provenance = decision.provenance_summary();
                        let (
                            catalog_entry_id,
                            catalog_end_of_support_date,
                            catalog_no_published_end_date,
                        ) = if matches!(
                            decision.provenance,
                            DecisionProvenance::WorkspaceOverride { .. }
                        ) {
                            let baseline = catalog.evaluate_azure_runtime(
                                "aks",
                                &norm_ver,
                                run_date,
                                &no_overrides,
                            );
                            catalog_metadata_from_decision(&baseline)
                        } else {
                            catalog_metadata_from_decision(&decision)
                        };
                        judged_items.insert(OnlineRuntimeCatalogItem {
                            service: "aks".to_owned(),
                            runtime_id: norm_ver,
                            catalog_entry_id,
                            catalog_end_of_support_date,
                            catalog_no_published_end_date,
                        });
                        match decision.status {
                            SupportStatus::Supported => {
                                passing_facts.push((
                                    pool_key,
                                    "AKS node pool version".to_owned(),
                                    format!("{name}/{pool_name}: Kubernetes {version} is supported as of {run_date}; decided by {provenance}."),
                                ));
                            }
                            SupportStatus::Unsupported => {
                                eval.fail_resource(cluster);
                                failing_facts.push((
                                    pool_key,
                                    "Unsupported AKS node pool version".to_owned(),
                                    format!("{name}/{pool_name}: Kubernetes {version} is unsupported as of {run_date}; decided by {provenance} (ISM-1905)."),
                                ));
                            }
                            SupportStatus::NoPublishedEndDate => {
                                eval.undecided();
                                undecided_facts.push((
                                    pool_key,
                                    "AKS node pool end-of-support date not published".to_owned(),
                                    format!(
                                        "{name}/{pool_name}: Kubernetes {version} has no published end-of-support date ({provenance}); add an override under {} on this test's Settings page.",
                                        RUNTIME_SUPPORT_DATE_OVERRIDES.key
                                    ),
                                ));
                            }
                            SupportStatus::Unknown => {
                                eval.undecided();
                                undecided_facts.push((
                                    pool_key,
                                    "Unmapped AKS node pool version".to_owned(),
                                    format!(
                                        "{name}/{pool_name}: Kubernetes {version} is not mapped in the lifecycle catalog ({provenance}); add an override under {} on this test's Settings page.",
                                        RUNTIME_SUPPORT_DATE_OVERRIDES.key
                                    ),
                                ));
                            }
                        }
                    }
                }
            }
        }
    }

    eval.trimmable.extend(failing_facts);
    eval.trimmable.extend(undecided_facts);
    eval.trimmable.extend(passing_facts);

    eval.judged = Some(to_judged_value(&OnlineRuntimesJudged::Evaluated(
        OnlineRuntimesInputs {
            catalog_version: catalog.catalog_version.clone(),
            apps_or_aks_present,
            has_source_gap,
            has_unhealthy_eol_assessment: unhealthy_eol,
            items: judged_items.into_iter().collect(),
            has_unresolved_resource,
        },
    )));
    eval
}

pub(super) fn evaluate(
    rule: &RuleIdentity,
    snapshot: &Snapshot,
    e8_settings: &EssentialEightSettings,
    as_of: DateTime<Utc>,
) -> Option<Evaluation> {
    match rule.id {
        id if id == DEFENDER_VULNERABILITY_SLA.id => {
            Some(defender_vulnerability_sla(snapshot, as_of))
        }
        id if id == BACKUP_VAULT_RBAC_CONTROLS.id => Some(backup_vault_rbac_controls(
            snapshot,
            &e8_settings.backup_vault_rbac,
        )),
        id if id == MACHINE_CONFIG_WINDOWS_HARDENING.id => Some(machine_config_windows_hardening(
            snapshot,
            &e8_settings.machine_config,
        )),
        id if id == DEFENDER_VULNERABILITY_SCANNING_COVERAGE.id => {
            Some(defender_vulnerability_scanning_coverage(snapshot, as_of))
        }
        id if id == MONITOR_DCR_WINDOWS_EVENT_LOGGING.id => {
            Some(monitor_dcr_windows_event_logging(snapshot))
        }
        id if id == VM_OS_VERSION_AND_EOL.id => {
            Some(vm_os_version_and_eol(snapshot, &e8_settings.vm_os, as_of))
        }
        id if id == VM_OS_RELEASE_CURRENCY.id => Some(vm_os_release_currency(
            snapshot,
            &e8_settings.vm_os_currency,
        )),
        id if id == BACKUP_COVERAGE_AND_JOBS.id => Some(backup_coverage_and_jobs(
            snapshot,
            &e8_settings.backup_coverage,
            as_of,
        )),
        id if id == BACKUP_RESTORE_JOBS.id => Some(backup_restore_jobs(
            snapshot,
            &e8_settings.backup_restore,
            as_of,
        )),
        id if id == BACKUP_VAULT_IMMUTABILITY_LOCK.id => Some(backup_vault_immutability_lock(
            snapshot,
            &e8_settings.backup_immutability,
        )),
        id if id == BACKUP_VAULT_SECURITY_AND_RESILIENCE.id => Some(
            backup_vault_security_and_resilience(snapshot, &e8_settings.backup_resilience),
        ),
        id if id == UNSUPPORTED_ONLINE_SERVICE_RUNTIMES.id => Some(
            unsupported_online_service_runtimes(snapshot, &e8_settings.online_runtimes, as_of),
        ),
        _ => None,
    }
}
