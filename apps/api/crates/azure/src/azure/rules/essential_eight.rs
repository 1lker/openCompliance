//! The 11 Azure Essential Eight rules (IAN-387 part 2), ranked by ISM controls covered.
//!
//! Every SLA and scan interval comes from `super::super::constants` citing its ISM control ID.
//! Where an ISM control gives no number or requires an organisation-specific list (backup admin
//! principals, custom Machine Configuration package names, supported OS/runtime lifecycle lists,
//! backup retention/freshness, restore-test interval, vault redundancy/soft-delete days), the
//! parameter defaults to unset and the rule returns `InsufficientEvidence` until configured.

use std::collections::{HashMap, HashSet};

use chrono::{DateTime, Duration, Utc};
use serde_json::Value;

use super::{Evaluation, PRICINGS_READ, properties, rule, version};
use crate::{
    azure::{
        Parameters,
        collect::{Snapshot, resource_name},
        constants,
        routes::action_matches,
    },
    connector_contract::{Outcome, RuleIdentity, catalog::CatalogRule},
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
const RECOVERY_VAULTS_READ: &str = "Microsoft.RecoveryServices/Vaults/read";
const RECOVERY_POLICIES_READ: &str = "Microsoft.RecoveryServices/Vaults/backupPolicies/read";
const RECOVERY_PROTECTED_ITEMS_READ: &str =
    "Microsoft.RecoveryServices/Vaults/backupProtectedItems/read";
const RECOVERY_BACKUP_JOBS_READ: &str = "Microsoft.RecoveryServices/Vaults/backupJobs/read";
const RECOVERY_GUARD_PROXIES_READ: &str =
    "Microsoft.RecoveryServices/Vaults/backupResourceGuardProxies/read";
const RECOVERY_BACKUP_CONFIG_READ: &str = "Microsoft.RecoveryServices/Vaults/backupconfig/read";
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
const GUEST_CONFIG_READ: &str =
    "Microsoft.GuestConfiguration/guestConfigurationAssignments/read";
const MONITOR_DCR_READ: &str = "Microsoft.Insights/dataCollectionRules/read";
const MONITOR_DCRA_READ: &str = "Microsoft.Insights/dataCollectionRuleAssociations/read";
const WEB_SITES_READ: &str = "Microsoft.Web/sites/read";
const WEB_SITES_CONFIG_READ: &str = "Microsoft.Web/sites/config/read";
const AKS_CLUSTERS_READ: &str = "Microsoft.ContainerService/managedClusters/read";

pub const DEFENDER_VULNERABILITY_SLA: RuleIdentity = rule(
    "azure-defender-vulnerability-sla",
    "azure-defender-vulnerability-sla@1",
    &[
        ASSESSMENTS_READ,
        SUB_ASSESSMENTS_READ,
        PRICINGS_READ,
        RESOURCE_GRAPH_READ,
        VIRTUAL_MACHINES_READ,
        VM_SOFTWARE_PATCHES_READ,
        NETWORK_INTERFACES_READ,
    ],
    "Defender vulnerability remediation SLA",
    "Patchable vulnerabilities and pending OS updates on Azure workloads stay within ISM remediation timeframes (48 hours critical, 14 days non-critical online/internet-facing, 30 days other internal).",
);

pub const BACKUP_VAULT_RBAC_CONTROLS: RuleIdentity = rule(
    "azure-backup-vault-rbac-controls",
    "azure-backup-vault-rbac-controls@1",
    &[
        RECOVERY_VAULTS_READ,
        DATA_PROTECTION_VAULTS_READ,
        ROLE_ASSIGNMENTS_READ,
        ROLE_DEFINITIONS_READ,
    ],
    "Backup vault RBAC access controls",
    "Only approved backup administrator principals hold direct or inherited backup access, restore, modify or delete roles on Azure Backup vaults.",
);

pub const MACHINE_CONFIG_WINDOWS_HARDENING: RuleIdentity = rule(
    "azure-machine-config-windows-hardening",
    "azure-machine-config-windows-hardening@1",
    &[GUEST_CONFIG_READ, VIRTUAL_MACHINES_READ, PUBLIC_IPS_READ],
    "Machine Configuration hardening compliance",
    "Every Azure VM reports Compliant for the operator's required application control and Windows hardening Machine Configuration packages.",
);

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
    "azure-vm-os-version-and-eol@1",
    &[VIRTUAL_MACHINES_READ, VM_INSTANCE_VIEW_READ],
    "Azure VM OS release and support lifecycle",
    "Every Azure VM runs a supported operating system within the latest or previous vendor release (N or N-1).",
);

pub const BACKUP_COVERAGE_AND_JOBS: RuleIdentity = rule(
    "azure-backup-coverage-and-jobs",
    "azure-backup-coverage-and-jobs@1",
    &[
        RECOVERY_VAULTS_READ,
        RECOVERY_POLICIES_READ,
        RECOVERY_PROTECTED_ITEMS_READ,
        DATA_PROTECTION_VAULTS_READ,
        DATA_PROTECTION_POLICIES_READ,
        DATA_PROTECTION_INSTANCES_READ,
        VIRTUAL_MACHINES_READ,
    ],
    "Azure Backup coverage, retention and freshness",
    "Every in-scope Azure workload has active backup protection with configured retention meeting the operator minimum and a recent successful backup within the maximum age.",
);

pub const BACKUP_RESTORE_JOBS: RuleIdentity = rule(
    "azure-backup-restore-jobs",
    "azure-backup-restore-jobs@1",
    &[
        RECOVERY_VAULTS_READ,
        RECOVERY_BACKUP_JOBS_READ,
        DATA_PROTECTION_VAULTS_READ,
        DATA_PROTECTION_JOBS_READ,
    ],
    "Azure Backup restore testing jobs",
    "Every active Azure Backup vault has at least one completed Restore job within the operator's restore-test interval.",
);

pub const BACKUP_VAULT_IMMUTABILITY_LOCK: RuleIdentity = rule(
    "azure-backup-vault-immutability-lock",
    "azure-backup-vault-immutability-lock@1",
    &[
        RECOVERY_VAULTS_READ,
        RECOVERY_GUARD_PROXIES_READ,
        DATA_PROTECTION_VAULTS_READ,
        DATA_PROTECTION_GUARD_PROXIES_READ,
    ],
    "Backup vault immutability lock",
    "Every Azure Backup vault has irreversible Locked immutability and Always-On soft delete preventing backup administrators from modifying or deleting backups during retention.",
);

pub const BACKUP_VAULT_SECURITY_AND_RESILIENCE: RuleIdentity = rule(
    "azure-backup-vault-security-and-resilience",
    "azure-backup-vault-security-and-resilience@1",
    &[
        RECOVERY_VAULTS_READ,
        RECOVERY_BACKUP_CONFIG_READ,
        DATA_PROTECTION_VAULTS_READ,
    ],
    "Backup vault security and resilience",
    "Every Azure Backup vault uses the required storage redundancy, Cross-Region Restore where geo-redundant, soft delete meeting minimum retention days and enabled immutability.",
);

pub const UNSUPPORTED_ONLINE_SERVICE_RUNTIMES: RuleIdentity = rule(
    "azure-unsupported-online-service-runtimes",
    "azure-unsupported-online-service-runtimes@1",
    &[
        WEB_SITES_READ,
        WEB_SITES_CONFIG_READ,
        AKS_CLUSTERS_READ,
        ASSESSMENTS_READ,
    ],
    "Supported online service runtimes",
    "No Azure App Service web app or AKS cluster runs a vendor-unsupported runtime stack or Kubernetes version, and no Defender end-of-support assessment is unhealthy.",
);

/// The 11 Azure Essential Eight rules in ranked order (by ISM controls covered).
pub const RULES: [RuleIdentity; 11] = [
    DEFENDER_VULNERABILITY_SLA,
    BACKUP_VAULT_RBAC_CONTROLS,
    MACHINE_CONFIG_WINDOWS_HARDENING,
    DEFENDER_VULNERABILITY_SCANNING_COVERAGE,
    MONITOR_DCR_WINDOWS_EVENT_LOGGING,
    VM_OS_VERSION_AND_EOL,
    BACKUP_COVERAGE_AND_JOBS,
    BACKUP_RESTORE_JOBS,
    BACKUP_VAULT_IMMUTABILITY_LOCK,
    BACKUP_VAULT_SECURITY_AND_RESILIENCE,
    UNSUPPORTED_ONLINE_SERVICE_RUNTIMES,
];

pub const CATALOG_DEFENDER_VULNERABILITY_SLA: CatalogRule = CatalogRule {
    rule: DEFENDER_VULNERABILITY_SLA,
    resource_scope: "Microsoft Defender for Cloud sub-assessments and Azure Update Manager pending OS patches across each configured subscription.",
    how_to_fix: "Remediate overdue vulnerabilities and pending OS updates within the ISM timeframes (48 hours for critical findings, 14 days for non-critical online/internet-facing workloads, 30 days for other internal workloads). When evidence is insufficient, enable Defender for Servers/Containers/CSPM or Update Manager periodic assessment and verify the identity has Reader on the subscription.",
    versions: &[version(
        DEFENDER_VULNERABILITY_SLA,
        "Reads Defender for Cloud pricing plans, Unhealthy patchable vulnerability sub-assessments, Azure Update Manager pending software patches via Resource Graph, and VM network interfaces to distinguish internet-facing from internal workloads. Compares finding age against ISM SLAs: 48 hours for critical (ISM-1876, ISM-1877, ISM-1696), 14 days for non-critical online or internet-facing (ISM-1690, ISM-1694), and 30 days for internal applications and OS updates (ISM-1693, ISM-1695, ISM-1902).",
        "Vulnerability scanning or Update Manager assessment is active and zero Unhealthy patchable findings or pending OS patches exceed their ISM timeframe.",
        "At least one Unhealthy patchable finding or pending OS patch exceeds its ISM timeframe.",
        "No paid Defender vulnerability plan is enabled and no Update Manager patch records exist, a pending patch lacks a published timestamp (such as Linux Update Manager records with null publishedDateTime), or a subscription read failed with missing permission, expired token or pagination gap.",
    )],
};

pub const CATALOG_BACKUP_VAULT_RBAC_CONTROLS: CatalogRule = CatalogRule {
    rule: BACKUP_VAULT_RBAC_CONTROLS,
    resource_scope: "Direct and inherited Azure RBAC role assignments on Recovery Services and Data Protection backup vaults in each configured subscription.",
    how_to_fix: "Move backup vaults into a dedicated subscription or remove direct and inherited Owner, Contributor, Backup Contributor, Backup Operator, User Access Administrator and custom backup write/restore roles from principals outside the approved backup administrator list. Set OPEN_COMPLIANCE_AZURE_APPROVED_BACKUP_ADMIN_PRINCIPALS to the approved principal IDs.",
    versions: &[version(
        BACKUP_VAULT_RBAC_CONTROLS,
        "Lists Recovery Services and Data Protection backup vaults, reads direct and inherited role assignments at each vault scope ($filter=atScope()) and resolves custom role definitions. Checks that no unapproved principal holds backup access, restore, modify or delete privileges.",
        "Every principal holding a direct or inherited backup-access, restore, modify or delete role on an in-scope vault is listed in approvedBackupAdminPrincipals, and no unexpanded group holds such a role.",
        "Any principal outside approvedBackupAdminPrincipals holds direct or inherited backup-access, restore, modify or delete RBAC privileges on a vault.",
        "The approvedBackupAdminPrincipals parameter is not set, a backup-access or modify role is assigned to a group whose membership ARM cannot expand, a custom role definition could not be resolved, or a subscription/vault read failed.",
    )],
};

pub const CATALOG_MACHINE_CONFIG_WINDOWS_HARDENING: CatalogRule = CatalogRule {
    rule: MACHINE_CONFIG_WINDOWS_HARDENING,
    resource_scope: "Azure Machine Configuration (Guest Configuration) assignments on Azure VMs in each configured subscription.",
    how_to_fix: "Assign and remediate the required application control and Windows hardening Machine Configuration packages on every listed VM until complianceStatus is Compliant. Configure OPEN_COMPLIANCE_AZURE_MACHINE_CONFIG_PACKAGES with the required package names.",
    versions: &[version(
        MACHINE_CONFIG_WINDOWS_HARDENING,
        "Lists Azure VMs, public IP exposure and Guest Configuration assignments, and checks that every VM has each operator-configured Machine Configuration package assigned with complianceStatus Compliant.",
        "Every Azure VM has every required Machine Configuration package assigned and reporting Compliant.",
        "At least one VM is missing a required Machine Configuration package or reports NonCompliant.",
        "The requiredMachineConfigPackages parameter is not set, an assignment reports Pending or an unknown status, or a listing could not be read in full.",
    )],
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
    resource_scope: "Azure Monitor Data Collection Rules and VM associations for Windows VMs in each configured subscription.",
    how_to_fix: "Associate every Windows VM with a Data Collection Rule routing CodeIntegrity Operational, AppLocker EXE/DLL, MSI/Script and Packaged app-Execution (including allowed/Information events), Microsoft-Windows-PowerShell/Operational, Security process creation (Event ID 4688), and a text-log data source (`dataSources.logFiles`) for PowerShell transcripts to a Log Analytics workspace.",
    versions: &[version(
        MONITOR_DCR_WINDOWS_EVENT_LOGGING,
        "Reads Azure Monitor Data Collection Rules and each Windows VM's Data Collection Rule associations. Checks that routed windowsEventLogs xPathQueries collect allowed and blocked application control events (ISM-1660), PowerShell Operational events (ISM-1623) and Security process creation events (ISM-1889), and that routed dataSources.logFiles collect PowerShell transcription files into a central Log Analytics workspace.",
        "Every Windows VM is associated with a Data Collection Rule forwarding all required Windows Event Log channels (without dropping Information-level allowed application control events) and PowerShell transcript log files to a Log Analytics workspace.",
        "A Windows VM has no Data Collection Rule association, omits a required Windows Event Log channel, filters application control logs to blocked-only or Error/Warning events, or lacks a Log Analytics destination.",
        "PowerShell Operational event logs are forwarded but file-based PowerShell transcription forwarding (`dataSources.logFiles`) cannot be confirmed, an associated Data Collection Rule could not be resolved in the subscription, or a listing could not be read in full.",
    )],
};

pub const CATALOG_VM_OS_VERSION_AND_EOL: CatalogRule = CatalogRule {
    rule: VM_OS_VERSION_AND_EOL,
    resource_scope: "Virtual machines and their guest OS instance views in each configured subscription.",
    how_to_fix: "Upgrade or replace listed VMs running vendor-unsupported operating systems or releases older than N-1. Configure OPEN_COMPLIANCE_AZURE_SUPPORTED_VM_OS_RELEASES with the currently supported N and N-1 OS releases.",
    versions: &[version(
        VM_OS_VERSION_AND_EOL,
        "Reads each Azure VM's instanceView osName and osVersion (falling back to storageProfile.imageReference when deallocated) and checks them against the operator's supported N / N-1 OS release list (ISM-1407, ISM-1501).",
        "Every Azure VM reports an operating system matching the configured supported N or N-1 OS release list.",
        "At least one Azure VM reports a vendor-unsupported operating system or a release outside the supported N / N-1 list.",
        "The supportedVmOsReleases parameter is not set, a running VM guest agent does not report osName/osVersion with no imageReference, or Compute reads failed.",
    )],
};

pub const CATALOG_BACKUP_COVERAGE_AND_JOBS: CatalogRule = CatalogRule {
    rule: BACKUP_COVERAGE_AND_JOBS,
    resource_scope: "Azure VMs, Recovery Services vaults and Data Protection backup vaults (policies, protected items and backup instances) in each configured subscription.",
    how_to_fix: "Protect every listed VM with an Azure Backup policy meeting the required retention period, investigate failed or stale backups, and configure OPEN_COMPLIANCE_AZURE_BACKUP_MIN_RETENTION_DAYS and OPEN_COMPLIANCE_AZURE_BACKUP_MAX_AGE_HOURS.",
    versions: &[version(
        BACKUP_COVERAGE_AND_JOBS,
        "Lists Azure VMs and all Recovery Services and Data Protection vaults, backup policies, protected items and backup instances. Checks VM coverage, active protection state, lastBackupStatus, lastBackupTime freshness and policy retention duration (ISM-1511).",
        "Every VM is protected and every protected item or backup instance has active protection, a successful backup within backupMaxAgeHours and policy retention of at least backupMinRetentionDays.",
        "A VM has no backup protection, protection is stopped or errored, the latest backup failed or exceeded backupMaxAgeHours, or configured retention is below backupMinRetentionDays.",
        "Either backupMinRetentionDays or backupMaxAgeHours is not set (ISM-1511 sets no fixed number), a protected item has no lastBackupTime or unreadable retention policy, or an ARM listing failed.",
    )],
};

pub const CATALOG_BACKUP_RESTORE_JOBS: CatalogRule = CatalogRule {
    rule: BACKUP_RESTORE_JOBS,
    resource_scope: "Restore job history on active Recovery Services and Data Protection backup vaults in each configured subscription.",
    how_to_fix: "Run a disaster recovery restore test on each listed active vault, remediate failed restore jobs, and set OPEN_COMPLIANCE_AZURE_BACKUP_RESTORE_TEST_INTERVAL_DAYS (and OPEN_COMPLIANCE_AZURE_BACKUP_JOB_HISTORY_DAYS where vault retention applies).",
    versions: &[version(
        BACKUP_RESTORE_JOBS,
        "Lists Restore jobs for every Recovery Services and Data Protection vault that holds protected items and checks for at least one Completed Restore job within backupRestoreTestIntervalDays (ISM-1515).",
        "Every active vault has at least one Completed Restore job within backupRestoreTestIntervalDays.",
        "An active vault has only failed Restore jobs within the interval, or no Completed Restore job within an interval proved to sit inside the vault's retained job history.",
        "The backupRestoreTestIntervalDays parameter is not set (ISM-1515 sets no fixed interval), the interval exceeds the vault API's retained job history with zero Restore jobs returned, or an ARM listing failed.",
    )],
};

pub const CATALOG_BACKUP_VAULT_IMMUTABILITY_LOCK: CatalogRule = CatalogRule {
    rule: BACKUP_VAULT_IMMUTABILITY_LOCK,
    resource_scope: "Recovery Services vaults, Data Protection backup vaults and their Resource Guard proxies in each configured subscription.",
    how_to_fix: "Lock immutability (state Locked) and enable permanent Always-On soft delete on every listed backup vault, and attach a Resource Guard proxy when Multi-User Authorization is required.",
    versions: &[version(
        BACKUP_VAULT_IMMUTABILITY_LOCK,
        "Reads securitySettings.immutabilitySettings.state, softDeleteSettings (softDeleteState on Recovery Services, state on Data Protection) and Resource Guard proxies across all backup vaults (ISM-1708).",
        "Every Recovery Services and Data Protection backup vault has Locked immutability and permanent Always-On soft delete (plus an active Resource Guard proxy when requireBackupMua is enabled).",
        "Any vault has Disabled or Unlocked immutability, non-permanent soft delete, or lacks a Resource Guard proxy when Multi-User Authorization is required.",
        "No Recovery Services or Data Protection backup vaults exist in the subscription, securitySettings is omitted, or an ARM listing could not be read in full.",
    )],
};

pub const CATALOG_BACKUP_VAULT_SECURITY_AND_RESILIENCE: CatalogRule = CatalogRule {
    rule: BACKUP_VAULT_SECURITY_AND_RESILIENCE,
    resource_scope: "Storage redundancy, Cross-Region Restore, soft delete and immutability settings of Recovery Services and Data Protection backup vaults in each configured subscription.",
    how_to_fix: "Configure GeoRedundant (with Cross-Region Restore enabled) or ZoneRedundant storage, enable soft delete with retention at least the required minimum days and enable immutability on every listed vault. Configure OPEN_COMPLIANCE_AZURE_BACKUP_REDUNDANCY and OPEN_COMPLIANCE_AZURE_BACKUP_SOFT_DELETE_MIN_DAYS.",
    versions: &[version(
        BACKUP_VAULT_SECURITY_AND_RESILIENCE,
        "Reads storage redundancy, Cross-Region Restore, soft delete state and retention days, and immutability state across all Recovery Services and Data Protection backup vaults (ISM-1811).",
        "Every vault meets the operator's required storage redundancy (with Cross-Region Restore enabled for GeoRedundant), has soft delete enabled for at least backupSoftDeleteMinDays, and has immutability enabled (Unlocked or Locked).",
        "Any vault uses disallowed storage redundancy (such as LocallyRedundant), has Cross-Region Restore disabled on GeoRedundant storage, has soft delete off or below minimum retention days, or has immutability disabled.",
        "No backup vaults exist in the subscription, backupRequiredRedundancy or backupSoftDeleteMinDays is not set (ISM-1811 sets no fixed tier or day count), vault settings are absent or Invalid, or an ARM listing failed.",
    )],
};

pub const CATALOG_UNSUPPORTED_ONLINE_SERVICE_RUNTIMES: CatalogRule = CatalogRule {
    rule: UNSUPPORTED_ONLINE_SERVICE_RUNTIMES,
    resource_scope: "Azure App Service site configurations, Azure Kubernetes Service clusters and Defender end-of-support assessments in each configured subscription.",
    how_to_fix: "Upgrade or decommission listed App Service apps and AKS clusters running unsupported runtimes or Kubernetes versions, and resolve unhealthy Defender end-of-support assessments. Configure OPEN_COMPLIANCE_AZURE_SUPPORTED_ONLINE_RUNTIMES with the supported runtime stacks and AKS minor versions.",
    versions: &[version(
        UNSUPPORTED_ONLINE_SERVICE_RUNTIMES,
        "Reads App Service web configuration runtime stacks, AKS currentKubernetesVersion and Defender for Cloud end-of-support assessments (ISM-1905).",
        "Every App Service runtime stack and AKS cluster version matches the configured supportedOnlineRuntimes list and zero Defender end-of-support assessments are Unhealthy.",
        "Any App Service app or AKS cluster runs an unsupported runtime stack or Kubernetes version, or a Defender end-of-support assessment is Unhealthy.",
        "The supportedOnlineRuntimes parameter is not set while App Service apps or AKS clusters exist, an App Service uses an unmapped custom container or omits runtime metadata, or an ARM read failed.",
    )],
};

pub const CATALOG: [CatalogRule; 11] = [
    CATALOG_DEFENDER_VULNERABILITY_SLA,
    CATALOG_BACKUP_VAULT_RBAC_CONTROLS,
    CATALOG_MACHINE_CONFIG_WINDOWS_HARDENING,
    CATALOG_DEFENDER_VULNERABILITY_SCANNING_COVERAGE,
    CATALOG_MONITOR_DCR_WINDOWS_EVENT_LOGGING,
    CATALOG_VM_OS_VERSION_AND_EOL,
    CATALOG_BACKUP_COVERAGE_AND_JOBS,
    CATALOG_BACKUP_RESTORE_JOBS,
    CATALOG_BACKUP_VAULT_IMMUTABILITY_LOCK,
    CATALOG_BACKUP_VAULT_SECURITY_AND_RESILIENCE,
    CATALOG_UNSUPPORTED_ONLINE_SERVICE_RUNTIMES,
];

fn normalize(value: &str) -> String {
    value.trim().to_ascii_lowercase()
}

fn parse_rfc3339(value: &Value) -> Option<DateTime<Utc>> {
    value
        .as_str()
        .map(str::trim)
        .filter(|raw| !raw.is_empty())
        .and_then(|raw| DateTime::parse_from_rfc3339(raw).ok())
        .map(|dt| dt.with_timezone(&Utc))
}

fn checked_inc(count: &mut usize) -> bool {
    match count.checked_add(1) {
        Some(next) => {
            *count = next;
            true
        }
        None => false,
    }
}

/// Parses an ISO-8601 date duration such as `P30D`, `P4W`, `P6M`, `P2Y` into positive whole days
/// using checked arithmetic. Overflow, zero or malformed inputs return `None`.
pub(crate) fn parse_iso_duration_days(raw: &str) -> Option<u32> {
    let trimmed = raw.trim().to_ascii_uppercase();
    let rest = trimmed.strip_prefix('P')?;
    if rest.is_empty() || rest.contains('T') {
        return None;
    }
    let mut total: u32 = 0;
    let mut digits = String::new();
    for ch in rest.chars() {
        if ch.is_ascii_digit() {
            digits.push(ch);
            continue;
        }
        if digits.is_empty() {
            return None;
        }
        let value = digits.parse::<u32>().ok()?;
        digits.clear();
        let unit_days = match ch {
            'D' => value,
            'W' => value.checked_mul(constants::DAYS_PER_WEEK)?,
            'M' => value.checked_mul(constants::DAYS_PER_MONTH)?,
            'Y' => value.checked_mul(constants::DAYS_PER_YEAR)?,
            _ => return None,
        };
        total = total.checked_add(unit_days)?;
    }
    if !digits.is_empty() || total == 0 {
        return None;
    }
    Some(total)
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

fn internet_facing_vm_ids(snapshot: &Snapshot) -> HashSet<String> {
    let mut public_nics = HashSet::new();
    for pip in &snapshot.public_ip_addresses.items {
        if let Some(ip_cfg_id) = properties(pip)["ipConfiguration"]["id"].as_str() {
            let lower = normalize(ip_cfg_id);
            if let Some((nic_id, _)) = lower.split_once("/ipconfigurations/") {
                public_nics.insert(nic_id.to_owned());
            }
        }
    }
    let mut internet_vms = HashSet::new();
    for nic in &snapshot.network_interfaces.items {
        let nic_id = nic["id"].as_str().map(normalize).unwrap_or_default();
        let has_pip = properties(nic)["ipConfigurations"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|cfg| {
                properties(cfg)["publicIPAddress"]["id"]
                    .as_str()
                    .is_some_and(|id| !id.trim().is_empty())
            })
            || (!nic_id.is_empty() && public_nics.contains(&nic_id));
        if has_pip {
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

fn defender_va_plan_enabled(snapshot: &Snapshot) -> bool {
    snapshot.pricings.items.iter().any(|item| {
        let name = item["name"].as_str().unwrap_or_default();
        constants::DEFENDER_VULNERABILITY_PLANS
            .iter()
            .any(|plan| plan.eq_ignore_ascii_case(name))
            && properties(item)["pricingTier"]
                .as_str()
                .is_some_and(|tier| tier.eq_ignore_ascii_case("Standard"))
    })
}

fn defender_vm_plan_enabled(snapshot: &Snapshot) -> bool {
    snapshot.pricings.items.iter().any(|item| {
        let name = item["name"].as_str().unwrap_or_default();
        (name.eq_ignore_ascii_case("VirtualMachines") || name.eq_ignore_ascii_case("CloudPosture"))
            && properties(item)["pricingTier"]
                .as_str()
                .is_some_and(|tier| tier.eq_ignore_ascii_case("Standard"))
    })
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
    eval.gap(&snapshot.security_sub_assessments, "Defender sub-assessments");
    eval.gap(&snapshot.patch_software_patches, "Update Manager software patches");
    eval.gap(
        &snapshot.patch_assessment_results,
        "Update Manager patch assessments",
    );
    eval.gap(&snapshot.virtual_machines.vms, "virtual machines");
    eval.gap(&snapshot.network_interfaces, "network interfaces");
    eval.gap(&snapshot.public_ip_addresses, "public IP addresses");

    let internet_vms = internet_facing_vm_ids(snapshot);
    let scanning_active = defender_va_plan_enabled(snapshot)
        || !snapshot.patch_software_patches.items.is_empty()
        || !snapshot.patch_assessment_results.items.is_empty();
    if !scanning_active {
        eval.undecided();
        eval.fact(
            "scanner-inactive".to_owned(),
            "Vulnerability scanning",
            "No paid Defender vulnerability plan is enabled and no Update Manager patch records were returned.".to_owned(),
        );
    }

    let critical_sla = Duration::hours(constants::CRITICAL_OR_EXPLOITED_PATCH_SLA_HOURS);
    let online_sla = Duration::days(constants::NON_CRITICAL_ONLINE_PATCH_SLA_DAYS);
    let internal_sla = Duration::days(constants::OTHER_PATCH_SLA_DAYS);

    let mut evaluated_findings: usize = 0;
    let mut overdue_findings: usize = 0;

    for sub in &snapshot.security_sub_assessments.items {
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
        let resource_id = props["resourceDetails"]["id"]
            .as_str()
            .map(normalize)
            .or_else(|| {
                sub["id"]
                    .as_str()
                    .map(normalize)
                    .and_then(|id| id.split_once("/providers/microsoft.security").map(|(r, _)| r.to_owned()))
            })
            .unwrap_or_default();
        let is_vm = resource_id.contains("/providers/microsoft.compute/virtualmachines/");
        let is_online_or_internet = !is_vm || internet_vms.contains(&resource_id);
        let severity = props["status"]["severity"].as_str().unwrap_or_default();
        let sla = if severity.eq_ignore_ascii_case("Critical") {
            Some(critical_sla)
        } else if severity.eq_ignore_ascii_case("High")
            || severity.eq_ignore_ascii_case("Medium")
            || severity.eq_ignore_ascii_case("Low")
        {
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
                format!("subassessment-{name}"),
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
                format!("subassessment-{name}"),
                "Defender finding",
                format!("{name}: missing publishedTime and timeGenerated timestamp."),
            );
            continue;
        };
        let age = as_of.signed_duration_since(ts);
        if age > sla {
            eval.fail();
            let _ = checked_inc(&mut overdue_findings);
            eval.fact(
                format!("subassessment-{name}"),
                "Overdue vulnerability",
                format!(
                    "{name} ({severity}): age {}h exceeds ISM SLA {}h.",
                    age.num_hours(),
                    sla.num_hours()
                ),
            );
        }
    }

    for patch in &snapshot.patch_software_patches.items {
        if !checked_inc(&mut evaluated_findings) {
            eval.undecided();
            break;
        }
        let props = properties(patch);
        let patch_name = props["patchName"]
            .as_str()
            .or_else(|| patch["id"].as_str())
            .unwrap_or("unnamed patch");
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
                format!("patch-{}", normalize(patch_name)),
                "Pending OS patch",
                format!(
                    "{patch_name}: publishedDateTime is absent, so ISM remediation SLA cannot be verified."
                ),
            );
            continue;
        };
        let age = as_of.signed_duration_since(published);
        if age > sla {
            eval.fail();
            let _ = checked_inc(&mut overdue_findings);
            eval.fact(
                format!("patch-{}", normalize(patch_name)),
                "Overdue OS patch",
                format!(
                    "{patch_name}: age {}h exceeds ISM SLA {}h.",
                    age.num_hours(),
                    sla.num_hours()
                ),
            );
        }
    }

    eval.fact(
        "sla-summary".to_owned(),
        "Vulnerability SLA summary",
        format!(
            "Evaluated {evaluated_findings} patchable findings/patches; {overdue_findings} exceeded ISM remediation timeframes."
        ),
    );
    eval
}

enum RoleAccess {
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
    // A vault-scoped wildcard outside the sample list (for example .../backupFabrics/*/action)
    // still grants backup privileges unless explicitly excluded.
    let vault_scoped = lower.starts_with("microsoft.recoveryservices/")
        || lower.starts_with("microsoft.dataprotection/");
    vault_scoped
        && !not_actions
            .iter()
            .any(|excluded| action_matches(excluded, &lower))
}

fn classify_role(role_definition_id: &str, definitions: &[Value]) -> RoleAccess {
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
    let role_name = props["roleName"]
        .as_str()
        .unwrap_or(guid)
        .to_owned();
    let Some(perms) = props["permissions"].as_array() else {
        return RoleAccess::Unknown;
    };
    if perms.is_empty() {
        return RoleAccess::Unknown;
    }
    for entry in perms {
        let actions: Vec<&str> = entry["actions"]
            .as_array()
            .into_iter()
            .flatten()
            .chain(entry["dataActions"].as_array().into_iter().flatten())
            .filter_map(Value::as_str)
            .collect();
        let not_actions: Vec<&str> = entry["notActions"]
            .as_array()
            .into_iter()
            .flatten()
            .chain(entry["notDataActions"].as_array().into_iter().flatten())
            .filter_map(Value::as_str)
            .collect();
        for action in &actions {
            if action_grants_backup_privilege(action) && action_is_unexcluded(action, &not_actions)
            {
                return RoleAccess::Privileged(role_name);
            }
        }
    }
    RoleAccess::ReadOnly
}

fn backup_vault_rbac_controls(snapshot: &Snapshot, parameters: &Parameters) -> Evaluation {
    let mut eval = Evaluation::new();
    eval.gap(&snapshot.recovery_vaults.vaults, "Recovery Services vaults");
    eval.gap(&snapshot.backup_vaults.vaults, "Data Protection backup vaults");
    eval.gap(&snapshot.role_definitions, "role definitions");

    let no_vaults = snapshot.recovery_vaults.vaults.items.is_empty()
        && snapshot.backup_vaults.vaults.items.is_empty();
    let no_vault_gaps = snapshot.recovery_vaults.vaults.gap.is_none()
        && snapshot.backup_vaults.vaults.gap.is_none();
    if no_vaults && no_vault_gaps {
        eval.outcome = Outcome::NotApplicable;
        eval.fact(
            "none-backup-vaults".to_owned(),
            "Nothing to check",
            "The subscription has no Azure Backup vaults.".to_owned(),
        );
        return eval;
    }

    let approved: Option<HashSet<String>> = parameters
        .approved_backup_admin_principals
        .as_ref()
        .map(|list| list.iter().map(|p| normalize(p)).collect());
    if approved.is_none() {
        eval.missing_parameter("approvedBackupAdminPrincipals");
    }

    let all_vaults = snapshot
        .recovery_vaults
        .vaults
        .items
        .iter()
        .zip(snapshot.recovery_vaults.role_assignments.iter())
        .chain(
            snapshot
                .backup_vaults
                .vaults
                .items
                .iter()
                .zip(snapshot.backup_vaults.role_assignments.iter()),
        );

    for (vault, assignments) in all_vaults {
        let vault_name = resource_name(vault);
        eval.gap(assignments, &format!("role assignments of {vault_name}"));
        for assignment in &assignments.items {
            let props = properties(assignment);
            let principal_id = props["principalId"]
                .as_str()
                .map(normalize)
                .unwrap_or_default();
            let principal_type = props["principalType"].as_str().unwrap_or("Unknown");
            let role_def_id = props["roleDefinitionId"].as_str().unwrap_or_default();
            match classify_role(role_def_id, &snapshot.role_definitions.items) {
                RoleAccess::ReadOnly => {}
                RoleAccess::Unknown => {
                    eval.undecided();
                    eval.fact(
                        format!("role-{vault_name}-{principal_id}"),
                        "Vault role assignment",
                        format!(
                            "{vault_name}: principal {principal_id} holds unrecognised role definition {role_def_id}."
                        ),
                    );
                }
                RoleAccess::Privileged(role_name) => {
                    if principal_type.eq_ignore_ascii_case("Group") {
                        eval.undecided();
                        eval.fact(
                            format!("role-{vault_name}-{principal_id}"),
                            "Group role assignment",
                            format!(
                                "{vault_name}: group {principal_id} holds {role_name}; group membership cannot be expanded via ARM."
                            ),
                        );
                    } else if let Some(approved_set) = &approved {
                        if !approved_set.contains(&principal_id) {
                            eval.fail();
                            eval.fact(
                                format!("role-{vault_name}-{principal_id}"),
                                "Unapproved backup access",
                                format!(
                                    "{vault_name}: unapproved {principal_type} {principal_id} holds {role_name}."
                                ),
                            );
                        } else {
                            eval.fact(
                                format!("role-{vault_name}-{principal_id}"),
                                "Approved backup admin",
                                format!(
                                    "{vault_name}: approved {principal_type} {principal_id} holds {role_name}."
                                ),
                            );
                        }
                    }
                }
            }
        }
    }
    eval
}

fn machine_config_windows_hardening(snapshot: &Snapshot, parameters: &Parameters) -> Evaluation {
    let mut eval = Evaluation::new();
    let vms = &snapshot.virtual_machines.vms;
    eval.gap(vms, "virtual machines");
    eval.gap(
        &snapshot.guest_config_assignments,
        "Machine Configuration assignments",
    );
    eval.gap(&snapshot.network_interfaces, "network interfaces");
    eval.gap(&snapshot.public_ip_addresses, "public IP addresses");

    if vms.items.is_empty() && vms.gap.is_none() {
        eval.not_applicable_when_empty(vms, "virtual machines");
        return eval;
    }

    let Some(required) = parameters
        .required_machine_config_packages
        .as_ref()
        .filter(|pkgs| !pkgs.is_empty())
    else {
        eval.missing_parameter("requiredMachineConfigPackages");
        return eval;
    };

    let internet_vms = internet_facing_vm_ids(snapshot);
    for vm in &vms.items {
        let vm_name = resource_name(vm);
        let vm_id = vm["id"].as_str().map(normalize).unwrap_or_default();
        let exposure = if internet_vms.contains(&vm_id) {
            "internet-facing"
        } else {
            "internal"
        };
        for package in required {
            let pkg_norm = normalize(package);
            let found = snapshot.guest_config_assignments.items.iter().find(|item| {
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
                    .is_some_and(|name| name == pkg_norm)
                    || item["name"]
                        .as_str()
                        .map(normalize)
                        .is_some_and(|name| name == pkg_norm);
                target_matches && pkg_matches
            });
            match found {
                None if snapshot.guest_config_assignments.gap.is_some() => {
                    eval.undecided();
                    eval.fact(
                        format!("mc-{vm_name}-{pkg_norm}"),
                        "Machine Configuration not verified",
                        format!(
                            "{vm_name} ({exposure}): package {package} could not be verified because assignments were not read in full."
                        ),
                    );
                }
                None => {
                    eval.fail();
                    eval.fact(
                        format!("mc-{vm_name}-{pkg_norm}"),
                        "Missing Machine Configuration",
                        format!("{vm_name} ({exposure}): missing required package {package}."),
                    );
                }
                Some(assignment) => {
                    let status = properties(assignment)["complianceStatus"]
                        .as_str()
                        .unwrap_or("Unknown");
                    if status.eq_ignore_ascii_case("Compliant") {
                        eval.fact(
                            format!("mc-{vm_name}-{pkg_norm}"),
                            "Machine Configuration",
                            format!("{vm_name} ({exposure}): {package} is Compliant."),
                        );
                    } else if status.eq_ignore_ascii_case("NonCompliant") {
                        eval.fail();
                        eval.fact(
                            format!("mc-{vm_name}-{pkg_norm}"),
                            "Machine Configuration",
                            format!("{vm_name} ({exposure}): {package} is NonCompliant."),
                        );
                    } else {
                        eval.undecided();
                        eval.fact(
                            format!("mc-{vm_name}-{pkg_norm}"),
                            "Machine Configuration",
                            format!(
                                "{vm_name} ({exposure}): {package} reports status {status}."
                            ),
                        );
                    }
                }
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

    let mut unhealthy_va_assessment = false;
    for assessment in &snapshot.security_assessments.items {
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
        if code.eq_ignore_ascii_case("Unhealthy") {
            unhealthy_va_assessment = true;
            eval.fail();
            eval.fact(
                format!("assessment-{}", resource_name(assessment)),
                "Scanner coverage assessment",
                format!("{display}: Unhealthy."),
            );
        }
    }

    let mut disabled_va_extension = false;
    for pricing in &snapshot.pricings.items {
        let plan_name = pricing["name"].as_str().unwrap_or_default();
        if !constants::DEFENDER_VULNERABILITY_PLANS
            .iter()
            .any(|p| p.eq_ignore_ascii_case(plan_name))
        {
            continue;
        }
        if let Some(extensions) = properties(pricing)["extensions"].as_array() {
            for ext in extensions {
                let ext_name = ext["name"].as_str().unwrap_or_default();
                if ext_name.to_ascii_lowercase().contains("vulnerability")
                    && ext["isEnabled"]
                        .as_str()
                        .is_some_and(|enabled| enabled.eq_ignore_ascii_case("False"))
                {
                    disabled_va_extension = true;
                    eval.fail();
                    eval.fact(
                        format!("extension-{plan_name}-{ext_name}"),
                        "Disabled scanner extension",
                        format!("{plan_name} extension {ext_name} is disabled."),
                    );
                }
            }
        }
    }

    let defender_active = defender_va_plan_enabled(snapshot);
    let defender_vm_active =
        defender_vm_plan_enabled(snapshot) && !unhealthy_va_assessment && !disabled_va_extension;

    let mut latest_patch_scan: HashMap<String, DateTime<Utc>> = HashMap::new();
    for record in &snapshot.patch_assessment_results.items {
        let Some(vm_id) = record["id"].as_str().and_then(vm_id_from_patch_resource) else {
            continue;
        };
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

    if !defender_active && latest_patch_scan.is_empty() {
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

    for vm in &snapshot.virtual_machines.vms.items {
        let vm_name = resource_name(vm);
        let vm_id = vm["id"].as_str().map(normalize).unwrap_or_default();
        let internet_facing = internet_vms.contains(&vm_id);
        let cadence = if internet_facing { daily } else { fortnightly };
        let cadence_label = if internet_facing {
            "24h (daily)"
        } else {
            "14d (fortnightly)"
        };
        match latest_patch_scan.get(&vm_id) {
            Some(last_scan) => {
                let age = as_of.signed_duration_since(*last_scan);
                if age <= cadence {
                    eval.fact(
                        format!("scan-{vm_name}"),
                        "VM vulnerability scan",
                        format!("{vm_name}: scanned {}h ago (within {cadence_label}).", age.num_hours()),
                    );
                } else if defender_vm_active {
                    eval.fact(
                        format!("scan-{vm_name}"),
                        "VM vulnerability scan",
                        format!(
                            "{vm_name}: covered by Healthy Defender vulnerability assessment."
                        ),
                    );
                } else if defender_read_gap {
                    eval.undecided();
                    eval.fact(
                        format!("scan-{vm_name}"),
                        "VM scan not verified",
                        format!(
                            "{vm_name}: patch assessment is {}h old and Defender coverage could not be read in full.",
                            age.num_hours()
                        ),
                    );
                } else {
                    eval.fail();
                    eval.fact(
                        format!("scan-{vm_name}"),
                        "Stale VM scan",
                        format!(
                            "{vm_name}: latest patch assessment is {}h old, exceeding {cadence_label}.",
                            age.num_hours()
                        ),
                    );
                }
            }
            None if defender_vm_active => {
                eval.fact(
                    format!("scan-{vm_name}"),
                    "VM vulnerability scan",
                    format!("{vm_name}: covered by Healthy Defender vulnerability assessment."),
                );
            }
            None if scan_read_gap => {
                eval.undecided();
                eval.fact(
                    format!("scan-{vm_name}"),
                    "VM scan not verified",
                    format!(
                        "{vm_name}: vulnerability scan coverage could not be verified because a source was not read in full."
                    ),
                );
            }
            None => {
                eval.fail();
                eval.fact(
                    format!("scan-{vm_name}"),
                    "Missing VM scan",
                    format!(
                        "{vm_name}: no Defender vulnerability assessment or Update Manager scan within {cadence_label}."
                    ),
                );
            }
        }
    }
    eval
}

fn is_windows_vm(vm: &Value) -> bool {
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

/// Matches a positive `EventID=<id>` predicate on exact digit boundaries and rejects `!=` or
/// `not(...)` negation.
fn contains_positive_event_id(compact: &str, event_id: &str) -> bool {
    if compact.contains("not(") {
        return false;
    }
    let needle = format!("eventid={event_id}");
    let mut search = 0;
    while let Some(pos) = compact[search..].find(&needle) {
        let start = search + pos;
        let end = start + needle.len();
        let before_ok = start == 0
            || compact[..start]
                .chars()
                .next_back()
                .is_some_and(|ch| !ch.is_ascii_alphanumeric() && ch != '_');
        let after_ok = compact[end..]
            .chars()
            .next()
            .is_none_or(|ch| !ch.is_ascii_digit());
        if before_ok && after_ok {
            return true;
        }
        search = end;
    }
    false
}

fn xpath_allows_info_events(filter: &str) -> bool {
    let compact = compact_xpath(filter);
    if compact == "*" {
        return true;
    }
    if compact.is_empty() || compact.contains("not(") {
        return false;
    }
    if compact.contains("eventid") {
        return constants::APP_CONTROL_ALLOWED_EVENT_IDS
            .iter()
            .any(|id| contains_positive_event_id(&compact, id));
    }
    if compact.contains("level") {
        return compact.contains("level=4")
            || compact.contains("level=0")
            || compact.contains("level<=4")
            || compact.contains("level>=4");
    }
    false
}

fn xpath_matches_channel(xpath: &str, channel: &str, require_allowed_events: bool) -> bool {
    let Some((chan, filter)) = xpath.split_once('!') else {
        return false;
    };
    if !chan.trim().eq_ignore_ascii_case(channel) {
        return false;
    }
    if require_allowed_events {
        xpath_allows_info_events(filter)
    } else {
        let compact = compact_xpath(filter);
        !compact.is_empty() && !compact.contains("not(")
    }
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
    compact == "*" || contains_positive_event_id(&compact, constants::PROCESS_CREATION_EVENT_ID)
}

fn monitor_dcr_windows_event_logging(snapshot: &Snapshot) -> Evaluation {
    let mut eval = Evaluation::new();
    let vms = &snapshot.virtual_machines.vms;
    eval.gap(vms, "virtual machines");
    eval.gap(&snapshot.data_collection_rules, "Data Collection Rules");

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

    let dcr_by_id: HashMap<String, &Value> = snapshot
        .data_collection_rules
        .items
        .iter()
        .filter_map(|dcr| dcr["id"].as_str().map(|id| (normalize(id), dcr)))
        .collect();

    for (index, vm) in windows_vms {
        let vm_name = resource_name(vm);
        let Some(associations) = snapshot.virtual_machines.dcr_associations.get(index) else {
            eval.undecided();
            continue;
        };
        eval.gap(
            associations,
            &format!("Data Collection Rule associations of {vm_name}"),
        );
        if associations.items.is_empty() {
            if associations.gap.is_none() {
                eval.fail();
                eval.fact(
                    format!("dcr-{vm_name}"),
                    "Missing DCR association",
                    format!("{vm_name}: no Azure Monitor Data Collection Rule associated."),
                );
            }
            continue;
        }
        let mut routed_xpaths = Vec::new();
        let mut has_transcript_log_file = false;
        let mut unresolved_dcr = false;
        for assoc in &associations.items {
            let Some(dcr_id) = properties(assoc)["dataCollectionRuleId"]
                .as_str()
                .map(normalize)
            else {
                continue;
            };
            match dcr_by_id.get(&dcr_id) {
                Some(dcr) => {
                    routed_xpaths.extend(dcr_routed_xpaths(dcr));
                    has_transcript_log_file |= dcr_routes_powershell_transcripts(dcr);
                }
                None => unresolved_dcr = true,
            }
        }
        let missing_app_control: Vec<&str> = constants::APP_CONTROL_EVENT_CHANNELS
            .iter()
            .copied()
            .filter(|channel| {
                !routed_xpaths
                    .iter()
                    .any(|xpath| xpath_matches_channel(xpath, channel, true))
            })
            .collect();
        let has_powershell = routed_xpaths.iter().any(|xpath| {
            xpath_matches_channel(xpath, constants::POWERSHELL_EVENT_CHANNEL, false)
        });
        let has_process_creation = routed_xpaths
            .iter()
            .any(|xpath| xpath_matches_process_creation(xpath));

        if missing_app_control.is_empty() && has_powershell && has_process_creation {
            if has_transcript_log_file {
                eval.fact(
                    format!("dcr-{vm_name}"),
                    "Windows event logging DCR",
                    format!(
                        "{vm_name}: DCR routes application control (allowed/blocked), PowerShell Operational, PowerShell transcripts and Security 4688 events to Log Analytics."
                    ),
                );
            } else {
                eval.undecided();
                eval.fact(
                    format!("dcr-{vm_name}"),
                    "PowerShell transcripts unverified",
                    format!(
                        "{vm_name}: Windows Event Log channels are routed, but file-based PowerShell transcription forwarding (dataSources.logFiles) cannot be confirmed."
                    ),
                );
            }
        } else if unresolved_dcr || associations.gap.is_some() {
            eval.undecided();
            eval.fact(
                format!("dcr-{vm_name}"),
                "Unresolved DCR",
                format!(
                    "{vm_name}: an associated Data Collection Rule could not be read in this subscription."
                ),
            );
        } else {
            eval.fail();
            let mut gaps = Vec::new();
            if !missing_app_control.is_empty() {
                gaps.push(format!(
                    "application control channels ({})",
                    missing_app_control.join(", ")
                ));
            }
            if !has_powershell {
                gaps.push(constants::POWERSHELL_EVENT_CHANNEL.to_owned());
            }
            if !has_process_creation {
                gaps.push("Security process creation (Event ID 4688)".to_owned());
            }
            eval.fact(
                format!("dcr-{vm_name}"),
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

fn vm_os_version_and_eol(snapshot: &Snapshot, parameters: &Parameters) -> Evaluation {
    let mut eval = Evaluation::new();
    let vms = &snapshot.virtual_machines.vms;
    eval.gap(vms, "virtual machines");
    if vms.items.is_empty() && vms.gap.is_none() {
        eval.not_applicable_when_empty(vms, "virtual machines");
        return eval;
    }

    let Some(supported) = parameters
        .supported_vm_os_releases
        .as_ref()
        .filter(|list| !list.is_empty())
    else {
        eval.missing_parameter("supportedVmOsReleases");
        return eval;
    };

    for (index, vm) in vms.items.iter().enumerate() {
        let vm_name = resource_name(vm);
        let mut candidates = Vec::new();
        let mut instance_view_ok = false;
        match snapshot.virtual_machines.instance_views.get(index) {
            Some(Ok(view)) => {
                instance_view_ok = true;
                let os_name = view["osName"].as_str().map(str::trim).unwrap_or_default();
                let os_ver = view["osVersion"].as_str().map(str::trim).unwrap_or_default();
                if !os_name.is_empty() {
                    candidates.push(normalize(os_name));
                    if !os_ver.is_empty() {
                        candidates.push(normalize(&format!("{os_name} {os_ver}")));
                    }
                }
            }
            Some(Err(error)) => {
                eval.single_gap(*error, &format!("instanceView of {vm_name}"));
            }
            None => eval.undecided(),
        }
        if instance_view_ok && candidates.is_empty() {
            let img = &properties(vm)["storageProfile"]["imageReference"];
            let offer = img["offer"].as_str().map(str::trim).unwrap_or_default();
            let sku = img["sku"].as_str().map(str::trim).unwrap_or_default();
            if !offer.is_empty() && !sku.is_empty() {
                candidates.push(normalize(&format!("{offer} {sku}")));
            }
            if !sku.is_empty() {
                candidates.push(normalize(sku));
            }
        }

        if candidates.is_empty() {
            if instance_view_ok {
                eval.undecided();
                eval.fact(
                    format!("os-{vm_name}"),
                    "VM OS version",
                    format!(
                        "{vm_name}: guest agent reported no osName/osVersion and no imageReference is present."
                    ),
                );
            }
            continue;
        }
        let matched = candidates.iter().any(|candidate| {
            supported.iter().any(|allowed| {
                let allowed_norm = normalize(allowed);
                if candidate == &allowed_norm {
                    return true;
                }
                candidate
                    .strip_prefix(&allowed_norm)
                    .is_some_and(|rest| {
                        rest.starts_with(' ') || rest.starts_with('.') || rest.starts_with('-')
                    })
            })
        });
        let display_os = candidates.first().cloned().unwrap_or_default();
        if matched {
            eval.fact(
                format!("os-{vm_name}"),
                "VM OS version",
                format!("{vm_name}: {display_os} is within supported N / N-1 OS releases."),
            );
        } else {
            eval.fail();
            eval.fact(
                format!("os-{vm_name}"),
                "Unsupported VM OS",
                format!(
                    "{vm_name}: {display_os} is not in the supported N / N-1 OS release list."
                ),
            );
        }
    }
    eval
}

fn backup_coverage_and_jobs(
    snapshot: &Snapshot,
    parameters: &Parameters,
    as_of: DateTime<Utc>,
) -> Evaluation {
    let mut eval = Evaluation::new();
    let vms = &snapshot.virtual_machines.vms;
    eval.gap(vms, "virtual machines");
    eval.gap(&snapshot.recovery_vaults.vaults, "Recovery Services vaults");
    eval.gap(&snapshot.backup_vaults.vaults, "Data Protection backup vaults");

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
        return eval;
    }

    let mut policy_retention: HashMap<String, Option<u32>> = HashMap::new();
    for (vault, policies) in snapshot
        .recovery_vaults
        .vaults
        .items
        .iter()
        .zip(snapshot.recovery_vaults.policies.iter())
    {
        eval.gap(
            policies,
            &format!("backup policies of {}", resource_name(vault)),
        );
        for policy in &policies.items {
            if let Some(id) = policy["id"].as_str() {
                policy_retention.insert(normalize(id), recovery_policy_max_retention_days(policy));
            }
        }
    }
    for (vault, policies) in snapshot
        .backup_vaults
        .vaults
        .items
        .iter()
        .zip(snapshot.backup_vaults.policies.iter())
    {
        eval.gap(
            policies,
            &format!("backup policies of {}", resource_name(vault)),
        );
        for policy in &policies.items {
            if let Some(id) = policy["id"].as_str() {
                policy_retention
                    .insert(normalize(id), data_protection_policy_max_retention_days(policy));
            }
        }
    }

    let mut protected_sources: HashSet<String> = HashSet::new();
    let mut protected_read_gap = snapshot.recovery_vaults.vaults.gap.is_some()
        || snapshot.backup_vaults.vaults.gap.is_some();

    let mut check_item =
        |eval: &mut Evaluation,
         vault_name: &str,
         item_name: &str,
         source_id: Option<&str>,
         policy_id: Option<&str>,
         protection_state: Option<&str>,
         last_status: Option<&str>,
         last_time: &Value| {
            let state = protection_state.unwrap_or("Unknown");
            let stopped = state.eq_ignore_ascii_case("ProtectionStopped")
                || state.eq_ignore_ascii_case("ProtectionError")
                || state.eq_ignore_ascii_case("BackupsSuspended")
                || state.eq_ignore_ascii_case("ProtectionPaused");
            if stopped {
                eval.fail();
                eval.fact(
                    format!("backup-{vault_name}-{item_name}"),
                    "Backup protection stopped",
                    format!("{vault_name}/{item_name}: protectionState is {state}."),
                );
            } else if let Some(src) = source_id {
                protected_sources.insert(normalize(src));
            }

            match last_status.map(normalize).as_deref() {
                Some("completed" | "healthy") => {}
                Some("failed" | "unhealthy") => {
                    eval.fail();
                    eval.fact(
                        format!("backup-status-{vault_name}-{item_name}"),
                        "Failed backup",
                        format!(
                            "{vault_name}/{item_name}: lastBackupStatus is {}.",
                            last_status.unwrap_or("Failed")
                        ),
                    );
                }
                _ => {
                    eval.undecided();
                    eval.fact(
                        format!("backup-status-{vault_name}-{item_name}"),
                        "Unknown backup status",
                        format!(
                            "{vault_name}/{item_name}: lastBackupStatus is not reported."
                        ),
                    );
                }
            }

            if let Some(max_hours) = parameters.backup_max_age_hours {
                match parse_rfc3339(last_time) {
                    Some(ts) => {
                        let age = as_of.signed_duration_since(ts);
                        if age > Duration::hours(i64::from(max_hours)) {
                            eval.fail();
                            eval.fact(
                                format!("backup-age-{vault_name}-{item_name}"),
                                "Stale backup",
                                format!(
                                    "{vault_name}/{item_name}: last backup is {}h old (limit {max_hours}h).",
                                    age.num_hours()
                                ),
                            );
                        }
                    }
                    None => {
                        eval.undecided();
                        eval.fact(
                            format!("backup-age-{vault_name}-{item_name}"),
                            "Missing backup timestamp",
                            format!("{vault_name}/{item_name}: lastBackupTime is not reported."),
                        );
                    }
                }
            }

            if let Some(min_days) = parameters.backup_min_retention_days {
                let retention = policy_id
                    .map(normalize)
                    .and_then(|id| policy_retention.get(&id).copied().flatten());
                match retention {
                    Some(days) if days >= min_days => {}
                    Some(days) => {
                        eval.fail();
                        eval.fact(
                            format!("backup-retention-{vault_name}-{item_name}"),
                            "Short backup retention",
                            format!(
                                "{vault_name}/{item_name}: policy retains {days} days (minimum {min_days} days)."
                            ),
                        );
                    }
                    None => {
                        eval.undecided();
                        eval.fact(
                            format!("backup-retention-{vault_name}-{item_name}"),
                            "Unresolved backup retention",
                            format!(
                                "{vault_name}/{item_name}: policy retention duration could not be read."
                            ),
                        );
                    }
                }
            }
        };

    for (vault, items) in snapshot
        .recovery_vaults
        .vaults
        .items
        .iter()
        .zip(snapshot.recovery_vaults.protected_items.iter())
    {
        let vault_name = resource_name(vault);
        if items.gap.is_some() {
            protected_read_gap = true;
        }
        eval.gap(items, &format!("protected items of {vault_name}"));
        for item in &items.items {
            let props = properties(item);
            check_item(
                &mut eval,
                &vault_name,
                &resource_name(item),
                props["sourceResourceId"].as_str(),
                props["policyId"].as_str(),
                props["protectionState"].as_str(),
                props["lastBackupStatus"].as_str(),
                &props["lastBackupTime"],
            );
        }
    }

    for (vault, instances) in snapshot
        .backup_vaults
        .vaults
        .items
        .iter()
        .zip(snapshot.backup_vaults.backup_instances.iter())
    {
        let vault_name = resource_name(vault);
        if instances.gap.is_some() {
            protected_read_gap = true;
        }
        eval.gap(instances, &format!("backup instances of {vault_name}"));
        for instance in &instances.items {
            let props = properties(instance);
            check_item(
                &mut eval,
                &vault_name,
                &resource_name(instance),
                props["dataSourceInfo"]["resourceID"]
                    .as_str()
                    .or_else(|| props["dataSourceInfo"]["resourceId"].as_str()),
                props["policyInfo"]["policyId"].as_str(),
                props["currentProtectionState"].as_str(),
                props["lastBackupStatus"].as_str(),
                &props["lastBackupTime"],
            );
        }
    }

    if !protected_read_gap {
        for vm in &vms.items {
            let vm_name = resource_name(vm);
            let vm_id = vm["id"].as_str().map(normalize).unwrap_or_default();
            if !protected_sources.contains(&vm_id) {
                eval.fail();
                eval.fact(
                    format!("unprotected-vm-{vm_name}"),
                    "Unprotected VM",
                    format!("{vm_name}: not protected by any active Azure Backup vault item."),
                );
            }
        }
    }

    if parameters.backup_min_retention_days.is_none() {
        eval.missing_parameter("backupMinRetentionDays");
    }
    if parameters.backup_max_age_hours.is_none() {
        eval.missing_parameter("backupMaxAgeHours");
    }
    eval
}

fn backup_restore_jobs(
    snapshot: &Snapshot,
    parameters: &Parameters,
    as_of: DateTime<Utc>,
) -> Evaluation {
    let mut eval = Evaluation::new();
    eval.gap(&snapshot.recovery_vaults.vaults, "Recovery Services vaults");
    eval.gap(&snapshot.backup_vaults.vaults, "Data Protection backup vaults");

    let mut active_vaults: Vec<(String, &super::super::source::Listing)> = Vec::new();
    let mut item_gaps = snapshot.recovery_vaults.vaults.gap.is_some()
        || snapshot.backup_vaults.vaults.gap.is_some();

    for ((vault, items), jobs) in snapshot
        .recovery_vaults
        .vaults
        .items
        .iter()
        .zip(snapshot.recovery_vaults.protected_items.iter())
        .zip(snapshot.recovery_vaults.restore_jobs.iter())
    {
        let name = resource_name(vault);
        if items.gap.is_some() {
            item_gaps = true;
            eval.gap(items, &format!("protected items of {name}"));
        }
        if !items.items.is_empty() {
            active_vaults.push((name, jobs));
        }
    }
    for ((vault, instances), jobs) in snapshot
        .backup_vaults
        .vaults
        .items
        .iter()
        .zip(snapshot.backup_vaults.backup_instances.iter())
        .zip(snapshot.backup_vaults.backup_jobs.iter())
    {
        let name = resource_name(vault);
        if instances.gap.is_some() {
            item_gaps = true;
            eval.gap(instances, &format!("backup instances of {name}"));
        }
        if !instances.items.is_empty() {
            active_vaults.push((name, jobs));
        }
    }

    if active_vaults.is_empty() {
        if !item_gaps {
            eval.outcome = Outcome::NotApplicable;
            eval.fact(
                "none-active-vaults".to_owned(),
                "Nothing to check",
                "No Azure Backup vault holds protected items.".to_owned(),
            );
        }
        return eval;
    }

    let Some(interval_days) = parameters.backup_restore_test_interval_days else {
        eval.missing_parameter("backupRestoreTestIntervalDays");
        return eval;
    };
    let interval = Duration::days(i64::from(interval_days));

    for (vault_name, jobs) in active_vaults {
        eval.gap(jobs, &format!("restore jobs of {vault_name}"));
        let mut completed_in_window = false;
        let mut failed_in_window = false;
        let mut older_history_present = false;
        for job in &jobs.items {
            let props = properties(job);
            let ts = parse_rfc3339(&props["endTime"]).or_else(|| parse_rfc3339(&props["startTime"]));
            let Some(ts) = ts else {
                continue;
            };
            let age = as_of.signed_duration_since(ts);
            if age > interval {
                older_history_present = true;
            }
            let is_restore = props["operation"]
                .as_str()
                .is_some_and(|op| op.eq_ignore_ascii_case("Restore"))
                || props["operationCategory"]
                    .as_str()
                    .is_some_and(|cat| cat.eq_ignore_ascii_case("Restore"));
            if !is_restore || age > interval {
                continue;
            }
            let status = props["status"].as_str().unwrap_or_default();
            if status.eq_ignore_ascii_case("Completed") {
                completed_in_window = true;
            } else if status.eq_ignore_ascii_case("Failed")
                || status.eq_ignore_ascii_case("Cancelled")
            {
                failed_in_window = true;
            }
        }
        if completed_in_window {
            eval.fact(
                format!("restore-{vault_name}"),
                "Restore test",
                format!(
                    "{vault_name}: completed Restore job observed within {interval_days} days."
                ),
            );
        } else if failed_in_window {
            eval.fail();
            eval.fact(
                format!("restore-{vault_name}"),
                "Failed restore test",
                format!(
                    "{vault_name}: only failed Restore jobs observed within {interval_days} days."
                ),
            );
        } else if jobs.gap.is_some() {
            eval.undecided();
        } else if older_history_present
            || parameters
                .backup_job_history_days
                .is_some_and(|history| interval_days <= history)
        {
            eval.fail();
            eval.fact(
                format!("restore-{vault_name}"),
                "No restore test",
                format!(
                    "{vault_name}: no Completed Restore job within {interval_days} days."
                ),
            );
        } else {
            eval.undecided();
            eval.fact(
                format!("restore-{vault_name}"),
                "Restore history window",
                format!(
                    "{vault_name}: no Restore job returned and interval ({interval_days}d) cannot be proved within vault API job history."
                ),
            );
        }
    }
    eval
}

fn backup_vault_immutability_lock(snapshot: &Snapshot, parameters: &Parameters) -> Evaluation {
    let mut eval = Evaluation::new();
    eval.gap(&snapshot.recovery_vaults.vaults, "Recovery Services vaults");
    eval.gap(&snapshot.backup_vaults.vaults, "Data Protection backup vaults");

    let no_vaults = snapshot.recovery_vaults.vaults.items.is_empty()
        && snapshot.backup_vaults.vaults.items.is_empty();
    let no_vault_gaps = snapshot.recovery_vaults.vaults.gap.is_none()
        && snapshot.backup_vaults.vaults.gap.is_none();
    if no_vaults {
        eval.undecided();
        if no_vault_gaps {
            eval.fact(
                "none-backup-vaults".to_owned(),
                "No backup vaults",
                "No Recovery Services or Data Protection backup vaults exist in the subscription, so backup immutability cannot be verified.".to_owned(),
            );
        }
        return eval;
    }

    let check_vault =
        |eval: &mut Evaluation,
         vault: &Value,
         proxies: &super::super::source::Listing,
         soft_delete_field: &str,
         expected_soft_delete: &str| {
            let name = resource_name(vault);
            let sec = &properties(vault)["securitySettings"];
            let immut = sec["immutabilitySettings"]["state"].as_str();
            let soft = sec["softDeleteSettings"][soft_delete_field].as_str();
            match immut.map(normalize).as_deref() {
                Some("locked") => {}
                Some("disabled" | "unlocked") => eval.fail(),
                _ => eval.undecided(),
            }
            match soft.map(normalize).as_deref() {
                Some(val) if val.eq_ignore_ascii_case(expected_soft_delete) => {}
                Some("off" | "on" | "disabled" | "enabled") => eval.fail(),
                _ => eval.undecided(),
            }
            eval.gap(proxies, &format!("Resource Guard proxies of {name}"));
            let has_proxy = proxies.items.iter().any(|proxy| {
                properties(proxy)["resourceGuardResourceId"]
                    .as_str()
                    .is_some_and(|id| !id.trim().is_empty())
            });
            if parameters.require_backup_mua && !has_proxy {
                if proxies.gap.is_some() {
                    eval.undecided();
                } else {
                    eval.fail();
                }
            }
            eval.fact(
                format!("immutability-{name}"),
                "Backup vault immutability",
                format!(
                    "{name}: immutability {}, soft delete {}, Resource Guard proxy {}.",
                    immut.unwrap_or("not reported"),
                    soft.unwrap_or("not reported"),
                    if has_proxy { "present" } else { "absent" }
                ),
            );
        };

    for (vault, proxies) in snapshot
        .recovery_vaults
        .vaults
        .items
        .iter()
        .zip(snapshot.recovery_vaults.resource_guard_proxies.iter())
    {
        check_vault(&mut eval, vault, proxies, "softDeleteState", "AlwaysON");
    }
    for (vault, proxies) in snapshot
        .backup_vaults
        .vaults
        .items
        .iter()
        .zip(snapshot.backup_vaults.resource_guard_proxies.iter())
    {
        check_vault(&mut eval, vault, proxies, "state", "AlwaysOn");
    }
    eval
}

fn backup_vault_security_and_resilience(
    snapshot: &Snapshot,
    parameters: &Parameters,
) -> Evaluation {
    let mut eval = Evaluation::new();
    eval.gap(&snapshot.recovery_vaults.vaults, "Recovery Services vaults");
    eval.gap(&snapshot.backup_vaults.vaults, "Data Protection backup vaults");

    let no_vaults = snapshot.recovery_vaults.vaults.items.is_empty()
        && snapshot.backup_vaults.vaults.items.is_empty();
    let no_vault_gaps = snapshot.recovery_vaults.vaults.gap.is_none()
        && snapshot.backup_vaults.vaults.gap.is_none();
    if no_vaults {
        eval.undecided();
        if no_vault_gaps {
            eval.fact(
                "none-backup-vaults".to_owned(),
                "No backup vaults",
                "No Recovery Services or Data Protection backup vaults exist in the subscription, so backup resilience cannot be verified.".to_owned(),
            );
        }
        return eval;
    }

    if parameters
        .backup_required_redundancy
        .as_ref()
        .is_none_or(Vec::is_empty)
    {
        eval.missing_parameter("backupRequiredRedundancy");
    }
    if parameters.backup_soft_delete_min_days.is_none() {
        eval.missing_parameter("backupSoftDeleteMinDays");
    }

    let check_common = |eval: &mut Evaluation,
                        name: &str,
                        redundancy: Option<&str>,
                        crr: Option<&str>,
                        soft_state: Option<&str>,
                        soft_days: Option<u32>,
                        immut_state: Option<&str>| {
        match soft_state.map(normalize).as_deref() {
            Some("on" | "alwayson" | "enabled") => {}
            Some("off" | "disabled") => eval.fail(),
            _ => eval.undecided(),
        }
        match immut_state.map(normalize).as_deref() {
            Some("unlocked" | "locked") => {}
            Some("disabled") => eval.fail(),
            _ => eval.undecided(),
        }
        if let Some(min_days) = parameters.backup_soft_delete_min_days {
            match soft_days {
                Some(days) if days >= min_days => {}
                Some(_) => eval.fail(),
                None => eval.undecided(),
            }
        }
        match redundancy {
            None => eval.undecided(),
            Some(red) if red.eq_ignore_ascii_case("Invalid") => eval.undecided(),
            Some(red) => {
                if let Some(required) = parameters
                    .backup_required_redundancy
                    .as_ref()
                    .filter(|list| !list.is_empty())
                {
                    if !required.iter().any(|r| r.eq_ignore_ascii_case(red)) {
                        eval.fail();
                    } else if red.eq_ignore_ascii_case("GeoRedundant") {
                        match crr.map(normalize).as_deref() {
                            Some("enabled") => {}
                            Some("disabled") => eval.fail(),
                            _ => eval.undecided(),
                        }
                    }
                }
            }
        }
        eval.fact(
            format!("resilience-{name}"),
            "Backup vault resilience",
            format!(
                "{name}: redundancy {}, cross-region restore {}, soft delete {} ({} days), immutability {}.",
                redundancy.unwrap_or("not reported"),
                crr.unwrap_or("not reported"),
                soft_state.unwrap_or("not reported"),
                soft_days.map_or_else(|| "not reported".to_owned(), |d| d.to_string()),
                immut_state.unwrap_or("not reported")
            ),
        );
    };

    for (vault, vault_config) in snapshot
        .recovery_vaults
        .vaults
        .items
        .iter()
        .zip(snapshot.recovery_vaults.vault_configs.iter())
    {
        let name = resource_name(vault);
        let props = properties(vault);
        let mut redundancy = props["redundancySettings"]["standardTierStorageRedundancy"].as_str();
        let mut crr = props["redundancySettings"]["crossRegionRestore"].as_str();
        let needs_crr =
            redundancy.is_some_and(|r| r.eq_ignore_ascii_case("GeoRedundant")) && crr.is_none();
        if redundancy.is_none() || needs_crr {
            match vault_config {
                Ok(cfg) => {
                    let cfg_props = properties(cfg);
                    if redundancy.is_none() {
                        redundancy = cfg_props["storageModelType"].as_str();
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
                    eval.single_gap(*error, &format!("vaultconfig of {name}"));
                }
            }
        }
        let sec = &props["securitySettings"];
        let soft_state = sec["softDeleteSettings"]["softDeleteState"].as_str();
        let soft_days = sec["softDeleteSettings"]["softDeleteRetentionPeriodInDays"]
            .as_u64()
            .and_then(|d| u32::try_from(d).ok());
        let immut = sec["immutabilitySettings"]["state"].as_str();
        check_common(&mut eval, &name, redundancy, crr, soft_state, soft_days, immut);
    }

    for vault in &snapshot.backup_vaults.vaults.items {
        let name = resource_name(vault);
        let props = properties(vault);
        let redundancy = props["storageSettings"]
            .as_array()
            .and_then(|arr| arr.first())
            .and_then(|item| item["type"].as_str());
        let crr = props["featureSettings"]["crossRegionRestoreSettings"]["state"].as_str();
        let sec = &props["securitySettings"];
        let soft_state = sec["softDeleteSettings"]["state"].as_str();
        let soft_days = sec["softDeleteSettings"]["retentionDurationInDays"]
            .as_u64()
            .and_then(|d| u32::try_from(d).ok());
        let immut = sec["immutabilitySettings"]["state"].as_str();
        check_common(&mut eval, &name, redundancy, crr, soft_state, soft_days, immut);
    }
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

fn unsupported_online_service_runtimes(snapshot: &Snapshot, parameters: &Parameters) -> Evaluation {
    let mut eval = Evaluation::new();
    eval.gap(&snapshot.web_apps.sites, "App Service sites");
    eval.gap(&snapshot.aks_clusters, "AKS clusters");
    eval.gap(&snapshot.security_assessments, "Defender assessments");

    let mut unhealthy_eol = false;
    for assessment in &snapshot.security_assessments.items {
        let props = properties(assessment);
        let display = props["displayName"].as_str().unwrap_or_default();
        let lower = display.to_ascii_lowercase();
        let is_eol = lower.contains("end of support")
            || lower.contains("unsupported")
            || lower.contains("supported version");
        if is_eol
            && props["status"]["code"]
                .as_str()
                .is_some_and(|code| code.eq_ignore_ascii_case("Unhealthy"))
        {
            unhealthy_eol = true;
            eval.fail();
            eval.fact(
                format!("eol-assessment-{}", resource_name(assessment)),
                "Defender EOL assessment",
                format!("{display}: Unhealthy."),
            );
        }
    }

    let no_apps = snapshot.web_apps.sites.items.is_empty() && snapshot.web_apps.sites.gap.is_none();
    let no_aks = snapshot.aks_clusters.items.is_empty() && snapshot.aks_clusters.gap.is_none();
    if no_apps && no_aks && !unhealthy_eol && snapshot.security_assessments.gap.is_none() {
        eval.outcome = Outcome::NotApplicable;
        eval.fact(
            "none-online-runtimes".to_owned(),
            "Nothing to check",
            "The subscription has no App Service web apps or AKS clusters.".to_owned(),
        );
        return eval;
    }

    let Some(supported) = parameters
        .supported_online_runtimes
        .as_ref()
        .filter(|list| !list.is_empty())
    else {
        eval.missing_parameter("supportedOnlineRuntimes");
        return eval;
    };
    let supported_set: HashSet<String> = supported.iter().map(|s| normalize(s)).collect();

    for (index, site) in snapshot.web_apps.sites.items.iter().enumerate() {
        let name = resource_name(site);
        let config = match snapshot.web_apps.configs.get(index) {
            Some(Ok(cfg)) => cfg,
            Some(Err(error)) => {
                eval.single_gap(*error, &format!("web config of {name}"));
                continue;
            }
            None => {
                eval.undecided();
                continue;
            }
        };
        let props = properties(config);
        let mut runtimes = Vec::new();
        for (field, prefix) in [
            ("linuxFxVersion", ""),
            ("netFrameworkVersion", "dotnet:"),
            ("phpVersion", "php:"),
            ("pythonVersion", "python:"),
            ("nodeVersion", "node:"),
            ("powerShellVersion", "powershell:"),
        ] {
            if let Some(raw) = props[field].as_str().map(str::trim)
                && !raw.is_empty()
                && !raw.eq_ignore_ascii_case("OFF")
            {
                if prefix.is_empty() {
                    runtimes.push(normalize(raw));
                } else {
                    runtimes.push(normalize(&format!("{prefix}{raw}")));
                }
            }
        }
        if runtimes.is_empty() {
            eval.undecided();
            eval.fact(
                format!("webapp-{name}"),
                "App Service runtime",
                format!("{name}: no runtime stack reported in SiteConfig."),
            );
            continue;
        }
        for rt in runtimes {
            if supported_set.contains(&rt) {
                eval.fact(
                    format!("webapp-{name}"),
                    "App Service runtime",
                    format!("{name}: runtime {rt} is supported."),
                );
            } else if rt.starts_with("docker|") || rt.starts_with("compose|") {
                eval.undecided();
                eval.fact(
                    format!("webapp-{name}"),
                    "Custom container runtime",
                    format!("{name}: custom container {rt} is outside the runtime stack list."),
                );
            } else {
                eval.fail();
                eval.fact(
                    format!("webapp-{name}"),
                    "Unsupported App Service runtime",
                    format!("{name}: runtime {rt} is not in supportedOnlineRuntimes."),
                );
            }
        }
    }

    for cluster in &snapshot.aks_clusters.items {
        let name = resource_name(cluster);
        let Some(version) = properties(cluster)["currentKubernetesVersion"]
            .as_str()
            .map(str::trim)
            .filter(|v| !v.is_empty())
        else {
            eval.undecided();
            eval.fact(
                format!("aks-{name}"),
                "AKS version",
                format!("{name}: currentKubernetesVersion is not reported."),
            );
            continue;
        };
        let full = normalize(version);
        let minor = aks_minor(&full);
        let ok = supported_set.contains(&full)
            || supported_set.contains(&format!("aks:{full}"))
            || minor.as_deref().is_some_and(|m| {
                supported_set.contains(m) || supported_set.contains(&format!("aks:{m}"))
            });
        if ok {
            eval.fact(
                format!("aks-{name}"),
                "AKS Kubernetes version",
                format!("{name}: Kubernetes {version} is supported."),
            );
        } else {
            eval.fail();
            eval.fact(
                format!("aks-{name}"),
                "Unsupported AKS version",
                format!(
                    "{name}: Kubernetes {version} is not in supportedOnlineRuntimes."
                ),
            );
        }
    }
    eval
}

pub(super) fn evaluate(
    rule: &RuleIdentity,
    snapshot: &Snapshot,
    parameters: &Parameters,
    as_of: DateTime<Utc>,
) -> Option<Evaluation> {
    match rule.id {
        id if id == DEFENDER_VULNERABILITY_SLA.id => Some(defender_vulnerability_sla(snapshot, as_of)),
        id if id == BACKUP_VAULT_RBAC_CONTROLS.id => {
            Some(backup_vault_rbac_controls(snapshot, parameters))
        }
        id if id == MACHINE_CONFIG_WINDOWS_HARDENING.id => {
            Some(machine_config_windows_hardening(snapshot, parameters))
        }
        id if id == DEFENDER_VULNERABILITY_SCANNING_COVERAGE.id => {
            Some(defender_vulnerability_scanning_coverage(snapshot, as_of))
        }
        id if id == MONITOR_DCR_WINDOWS_EVENT_LOGGING.id => {
            Some(monitor_dcr_windows_event_logging(snapshot))
        }
        id if id == VM_OS_VERSION_AND_EOL.id => Some(vm_os_version_and_eol(snapshot, parameters)),
        id if id == BACKUP_COVERAGE_AND_JOBS.id => {
            Some(backup_coverage_and_jobs(snapshot, parameters, as_of))
        }
        id if id == BACKUP_RESTORE_JOBS.id => Some(backup_restore_jobs(snapshot, parameters, as_of)),
        id if id == BACKUP_VAULT_IMMUTABILITY_LOCK.id => {
            Some(backup_vault_immutability_lock(snapshot, parameters))
        }
        id if id == BACKUP_VAULT_SECURITY_AND_RESILIENCE.id => {
            Some(backup_vault_security_and_resilience(snapshot, parameters))
        }
        id if id == UNSUPPORTED_ONLINE_SERVICE_RUNTIMES.id => {
            Some(unsupported_online_service_runtimes(snapshot, parameters))
        }
        _ => None,
    }
}
