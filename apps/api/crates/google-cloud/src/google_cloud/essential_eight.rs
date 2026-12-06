//! Essential Eight tests on Google Cloud (14 rules, ranked by ISM controls covered).
//!
//! Each rule evaluates a project's [`Snapshot`] against ISM-sourced constants from
//! [`super::essential_eight_constants`] and operator [`Parameters`]. Where the ISM specifies no
//! numeric threshold or organizational catalog, the parameter defaults to `None` and the rule
//! returns `insufficient_evidence` unless an unambiguous structural failure is observed.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, TimeDelta, Utc};
use serde_json::Value;

use super::{
    Parameters,
    collect::{InheritedPolicy, Snapshot},
    essential_eight_constants::{
        CRITICAL_OR_EXPLOITED_REMEDIATION_HOURS, DAILY_SCAN_INTERVAL_HOURS,
        DAILY_WEB_SCANNER_MAX_INTERVAL_DAYS, FORTNIGHTLY_SCAN_INTERVAL_DAYS,
        ONE_MONTH_REMEDIATION_DAYS, SECONDS_PER_HOUR, TWO_WEEKS_REMEDIATION_DAYS,
        TimestampRelation, days_to_seconds, extract_os_policy_assignment_id, extract_zone,
        hours_to_seconds, normalize_enum_upper, normalize_gke_version_keys,
        normalize_iam_principal, normalize_list_lower, normalize_os_release, normalize_token_lower,
        parse_protobuf_duration_seconds, parse_retention_seconds, resource_location,
        timestamp_relation,
    },
    rules::{
        Evaluation, FOLDER_POLICY_PERMISSION, Fact, ORGANIZATION_POLICY_PERMISSION, coverage,
        gap_facts, listed, rule,
    },
    source::SourceError,
};
use crate::connector_contract::{
    Outcome, RuleIdentity,
    catalog::{CatalogRule, RuleVersion},
};

const BACKUP_DR_VAULT_SOURCE: &str = "Backup and DR projects.locations.backupVaults.list";
const BACKUP_DR_IAM_SOURCE: &str =
    "Backup and DR backupVaults.list and Cloud Resource Manager getIamPolicy";
const BACKUP_DR_PLAN_SOURCE: &str =
    "Backup and DR backupPlans.list and backupPlanAssociations.list";
const BACKUP_DR_OPS_SOURCE: &str = "Backup and DR projects.locations.operations.list";
const OS_CONFIG_VULN_SOURCE: &str =
    "Compute Engine instances.aggregatedList and OS Config vulnerabilityReports.list";
const SCAN_CADENCE_SOURCE: &str =
    "OS Config vulnerabilityReports.list, Web Security Scanner, and Service Usage services.list";
const SCC_SOURCE: &str = "Security Command Center v2 findings.list";
const OS_CONFIG_POLICY_SOURCE: &str =
    "OS Config osPolicyAssignments.list and osPolicyAssignmentReports.list";
const OS_CONFIG_INVENTORY_SOURCE: &str =
    "Compute Engine instances.aggregatedList and OS Config inventories.list";
const LOGGING_SOURCE: &str = "Cloud Logging v2 sinks.list and entries.list";
const STORAGE_LOCK_SOURCE: &str = "Cloud Storage buckets.list";
const RUNTIMES_SOURCE: &str = "Cloud Functions v2, App Engine Admin v1, and Kubernetes Engine v1";

const BACKUP_RESTRICTED_ROLES: &[&str] = &[
    "roles/owner",
    "roles/editor",
    "roles/viewer",
    "roles/backupdr.admin",
    "roles/backupdr.editor",
    "roles/backupdr.backupvaultadmin",
    "roles/backupdr.restoreuser",
    "roles/backupdr.mountuser",
    "roles/backupdr.backupvaultaccessor",
    "roles/backupdr.backupvaultviewer",
    "roles/backupdr.viewer",
    "roles/backupdr.userv2",
];

// =========================================================================
// Rule identities (14 rules, ranked by ISM controls covered)
// =========================================================================

pub const BACKUPDR_VAULT_IAM_CONTROLS: RuleIdentity = rule(
    "google-cloud.backupdr-vault-iam-controls",
    "google-cloud.backupdr-vault-iam-controls@1",
    &[
        "backupdr.backupVaults.list",
        "resourcemanager.projects.getIamPolicy",
        FOLDER_POLICY_PERMISSION,
        ORGANIZATION_POLICY_PERMISSION,
    ],
    "gcp-backupdr-vault-iam-controls",
    "Backup and DR vaults restrict IAM access and modification to approved backup administrators",
    "Every active Backup and DR BackupVault restricts access (not UNRESTRICTED) and only approved backup administrator principals hold backup access, restore, modify, or broad project roles on the vault host project (and inherited folder/organization policies when read).",
);

pub const VM_OS_VULNERABILITY_REMEDIATION_SLA: RuleIdentity = rule(
    "google-cloud.vm-os-vulnerability-remediation-sla",
    "google-cloud.vm-os-vulnerability-remediation-sla@1",
    &[
        "compute.instances.list",
        "osconfig.vulnerabilityReports.list",
    ],
    "gcp-vm-os-vulnerability-remediation-sla",
    "Compute Engine VM OS vulnerabilities are patched within Essential Eight SLAs",
    "Every running Compute Engine VM has a VM Manager OS Config vulnerability report with zero overdue upgradable OS vulnerabilities: 48 hours for critical, 14 days for non-critical on internet-facing VMs, and 30 days for non-critical on internal VMs.",
);

pub const VULNERABILITY_SCANNING_CADENCE: RuleIdentity = rule(
    "google-cloud.vulnerability-scanning-cadence",
    "google-cloud.vulnerability-scanning-cadence@1",
    &[
        "compute.instances.list",
        "osconfig.vulnerabilityReports.list",
        "serviceusage.services.list",
        "cloudsecurityscanner.scans.list",
        "cloudsecurityscanner.scanruns.list",
        "container.clusters.list",
    ],
    "gcp-vulnerability-scanning-cadence",
    "Vulnerability scanners run daily on internet-facing workloads and fortnightly on internal workloads",
    "Running internet-facing VMs and Web Security Scanner targets are scanned at least every 24 hours, running internal VMs at least every 14 days, and Container Scanning is enabled when GKE workloads exist.",
);

pub const SCC_VULNERABILITY_SLA: RuleIdentity = rule(
    "google-cloud.scc-vulnerability-sla",
    "google-cloud.scc-vulnerability-sla@1",
    &["securitycenter.findings.list"],
    "gcp-scc-vulnerability-sla",
    "Security Command Center fixable application vulnerabilities are remediated within Essential Eight SLAs",
    "No active, unmuted, fixable vulnerability finding in Security Command Center v2 exceeds 48 hours when critical or exploited, 14 days for non-critical online services, or 30 days for internal applications.",
);

pub const OSCONFIG_APP_CONTROL_POLICIES: RuleIdentity = rule(
    "google-cloud.osconfig-app-control-policies",
    "google-cloud.osconfig-app-control-policies@1",
    &[
        "compute.instances.list",
        "osconfig.osPolicyAssignments.list",
        "osconfig.osPolicyAssignmentReports.list",
    ],
    "gcp-osconfig-app-control-policies",
    "Compute Engine VMs comply with designated application control OS policy assignments",
    "Every running Compute Engine VM reports COMPLIANT for an operator-designated application control VM Manager OS Policy Assignment.",
);

pub const OSCONFIG_WINDOWS_INVENTORY: RuleIdentity = rule(
    "google-cloud.osconfig-windows-inventory",
    "google-cloud.osconfig-windows-inventory@1",
    &["compute.instances.list", "osconfig.inventories.list"],
    "gcp-osconfig-windows-inventory",
    "Windows Compute Engine VMs do not have Internet Explorer 11 or .NET Framework 3.5 installed",
    "Every running Windows Compute Engine VM reports a full VM Manager OS Config inventory free of standalone Internet Explorer 11 and .NET Framework 3.5 (including 2.0 and 3.0).",
);

pub const VM_OS_VERSION_AND_EOL: RuleIdentity = rule(
    "google-cloud.vm-os-version-and-eol",
    "google-cloud.vm-os-version-and-eol@1",
    &["compute.instances.list", "osconfig.inventories.list"],
    "gcp-vm-os-version-and-eol",
    "Compute Engine VMs run supported latest or previous operating system releases",
    "Every running Compute Engine VM reports an OS Config inventory matching the operator-configured catalog of vendor-supported N / N-1 operating system releases.",
);

pub const BACKUPDR_PLAN_COVERAGE_AND_JOBS: RuleIdentity = rule(
    "google-cloud.backupdr-plan-coverage-and-jobs",
    "google-cloud.backupdr-plan-coverage-and-jobs@1",
    &[
        "backupdr.backupPlans.list",
        "backupdr.backupPlanAssociations.list",
    ],
    "gcp-backupdr-plan-coverage-and-jobs",
    "Backup and DR backup plans and associations succeed and meet retention and freshness targets",
    "Every Backup and DR plan association is active, references an active plan meeting the operator minimum retention days, and reports successful backups within the operator maximum backup age.",
);

pub const BACKUPDR_RESTORE_OPERATIONS: RuleIdentity = rule(
    "google-cloud.backupdr-restore-operations",
    "google-cloud.backupdr-restore-operations@1",
    &["backupdr.locations.list", "backupdr.operations.list"],
    "gcp-backupdr-restore-operations",
    "Backup and DR restore operations succeed within the restore-testing interval",
    "At least one completed Backup and DR restore operation succeeded without error within the operator-configured restore-testing interval.",
);

pub const BACKUPDR_VAULT_IMMUTABILITY_LOCK: RuleIdentity = rule(
    "google-cloud.backupdr-vault-immutability-lock",
    "google-cloud.backupdr-vault-immutability-lock@1",
    &["backupdr.backupVaults.list"],
    "gcp-backupdr-vault-immutability-lock",
    "Backup and DR vaults enforce irreversible immutability locks",
    "Every active Backup and DR BackupVault has a non-zero minimum enforced retention duration with an effectiveTime lock already in force.",
);

pub const BACKUPDR_VAULT_SECURITY_AND_RESILIENCE: RuleIdentity = rule(
    "google-cloud.backupdr-vault-security-and-resilience",
    "google-cloud.backupdr-vault-security-and-resilience@1",
    &["backupdr.backupVaults.list"],
    "gcp-backupdr-vault-security-and-resilience",
    "Backup and DR vaults meet security, encryption, and resilience requirements",
    "Every active Backup and DR BackupVault restricts access, enforces non-zero retention, and meets operator CMEK encryption and approved location resilience policies.",
);

pub const CLOUD_LOGGING_APP_CONTROL_EVENTS: RuleIdentity = rule(
    "google-cloud.cloud-logging-app-control-events",
    "google-cloud.cloud-logging-app-control-events@1",
    &["logging.logEntries.list", "logging.sinks.list"],
    "gcp-cloud-logging-app-control-events",
    "Cloud Logging centrally collects allowed and blocked application control events",
    "At least one enabled non-_Required Cloud Logging sink includes application control logs without excluding them, and both allowed and blocked application control events were ingested within the operator lookback window.",
);

pub const STORAGE_BUCKET_LOCK_IMMUTABILITY: RuleIdentity = rule(
    "google-cloud.storage-bucket-lock-immutability",
    "google-cloud.storage-bucket-lock-immutability@1",
    &["storage.buckets.list"],
    "gcp-storage-bucket-lock-immutability",
    "Designated backup Cloud Storage buckets enforce irreversible Bucket Lock",
    "Every operator-designated backup Cloud Storage bucket has a locked, non-zero retention policy in force.",
);

pub const UNSUPPORTED_ONLINE_SERVICE_RUNTIMES: RuleIdentity = rule(
    "google-cloud.unsupported-online-service-runtimes",
    "google-cloud.unsupported-online-service-runtimes@1",
    &[
        "cloudfunctions.functions.list",
        "appengine.services.list",
        "appengine.versions.list",
        "container.clusters.list",
    ],
    "gcp-unsupported-online-service-runtimes",
    "Managed Google Cloud online services use supported runtimes and Kubernetes versions",
    "Every active Cloud Function v2, serving App Engine version, and GKE cluster uses a runtime or version listed in the operator-configured supported lifecycle catalog.",
);

// =========================================================================
// Catalog definitions (exported individually for test_catalog.rs)
// =========================================================================

pub const CATALOG_BACKUPDR_VAULT_IAM_CONTROLS: CatalogRule = CatalogRule {
    rule: BACKUPDR_VAULT_IAM_CONTROLS,
    resource_scope: "Backup and DR BackupVaults and project (plus inherited folder and organization) IAM allow policies in each Google Cloud project the connector reads.",
    how_to_fix: "Recreate any UNRESTRICTED BackupVault with restricted access, remove non-backup principals from Backup and DR and basic Owner/Editor/Viewer roles on vault host projects, and configure OPEN_COMPLIANCE_GCP_APPROVED_BACKUP_ADMIN_PRINCIPALS.",
    versions: &[RuleVersion {
        version: BACKUPDR_VAULT_IAM_CONTROLS.version,
        checks: "Lists active Backup and DR BackupVaults and inspects project (and inherited folder/organization) IAM allow policies for Backup and DR access, restore, modify/delete, and broad basic roles. With a list of projects inherited policies are not read, and the result says so.",
        passes_when: "At least one active BackupVault exists, no vault sets accessRestriction to UNRESTRICTED, and every principal holding a backup or broad project role (other than the Google Backup and DR service agent) is listed in the approved backup administrator principals parameter.",
        fails_when: "Any active BackupVault sets accessRestriction to UNRESTRICTED, any public member holds a backup or broad role, or a principal outside the approved backup administrator list holds a backup access, restore, modify/delete, or basic role.",
        insufficient_when: "The approved backup administrator principals parameter is unset (with no unconditional failure), no active BackupVault exists in the project, the Backup and DR or Resource Manager API is disabled or unreadable, or a listing reports unreachable locations or incomplete pagination.",
    }],
};

pub const CATALOG_VM_OS_VULNERABILITY_REMEDIATION_SLA: CatalogRule = CatalogRule {
    rule: VM_OS_VULNERABILITY_REMEDIATION_SLA,
    resource_scope: "Running Compute Engine virtual machines and their VM Manager OS Config vulnerability reports in each Google Cloud project the connector reads.",
    how_to_fix: "Enable VM Manager OS Config on running Compute Engine VMs and patch critical OS vulnerabilities within 48 hours, non-critical vulnerabilities on internet-facing VMs within 14 days, and non-critical vulnerabilities on internal VMs within 30 days.",
    versions: &[RuleVersion {
        version: VM_OS_VULNERABILITY_REMEDIATION_SLA.version,
        checks: "Reads running Compute Engine VMs and their zone-scoped OS Config VulnerabilityReports, checking upgradable OS CVEs against Essential Eight remediation SLAs: 48 hours for critical (ISM-1877, ISM-1696), 14 days for non-critical on internet-facing VMs (ISM-1694), and 30 days for non-critical on internal VMs (ISM-1695, ISM-1902).",
        passes_when: "Every running Compute Engine VM has an OS Config vulnerability report with zero overdue upgradable OS vulnerabilities, or the project has no running VMs.",
        fails_when: "Any running Compute Engine VM has an upgradable OS vulnerability exceeding its Essential Eight SLA.",
        insufficient_when: "Any running VM lacks an OS Config vulnerability report, a vulnerability severity or timestamp cannot be mapped/parsed, or Compute Engine / OS Config APIs are disabled or unreadable.",
    }],
};

pub const CATALOG_VULNERABILITY_SCANNING_CADENCE: CatalogRule = CatalogRule {
    rule: VULNERABILITY_SCANNING_CADENCE,
    resource_scope: "Running Compute Engine VMs (OS Config), Web Security Scanner configurations and runs, and enabled Container Scanning APIs in each Google Cloud project.",
    how_to_fix: "Ensure VM Manager OS Config reports refresh within 24 hours on internet-facing VMs and 14 days on internal VMs, configure Web Security Scanner with a 1-day interval and daily successful runs, and enable containerscanning.googleapis.com for container workloads.",
    versions: &[RuleVersion {
        version: VULNERABILITY_SCANNING_CADENCE.version,
        checks: "Checks OS Config VulnerabilityReport freshness (24 hours for internet-facing VMs per ISM-1701, 14 days for internal VMs per ISM-1702), Web Security Scanner daily schedule and run freshness (24 hours per ISM-1698), and Container Scanning API enablement for container workloads (ISM-1698, ISM-1700).",
        passes_when: "At least one scanner target or service is active and every running VM, Web Security Scanner configuration, and container workload meets its Essential Eight scanning cadence.",
        fails_when: "Any internet-facing VM or Web Security Scanner target exceeds 24 hours since its last successful scan, any scan config interval exceeds 1 day, any internal VM exceeds 14 days, or GKE workloads lack Container Scanning.",
        insufficient_when: "A running VM lacks a vulnerability report, no scanner targets or active container scanning services exist in the project, or a required Google Cloud API is disabled or unreadable.",
    }],
};

pub const CATALOG_SCC_VULNERABILITY_SLA: CatalogRule = CatalogRule {
    rule: SCC_VULNERABILITY_SLA,
    resource_scope: "Active, unmuted vulnerability findings in Security Command Center v2 for each Google Cloud project.",
    how_to_fix: "Enable Security Command Center vulnerability detectors and remediate active non-CVE and fixable CVE findings within 48 hours when critical or exploited, 14 days for non-critical online services, and 30 days for internal applications.",
    versions: &[RuleVersion {
        version: SCC_VULNERABILITY_SLA.version,
        checks: "Lists active, unmuted VULNERABILITY findings in Security Command Center v2 (non-CVE vulnerability findings and CVE findings with an available fix) and evaluates finding age against 48 hours for critical/exploited findings (ISM-1876), 14 days for non-critical online services (ISM-1690), and 30 days for internal applications (ISM-1693).",
        passes_when: "Security Command Center v2 is readable in full and zero active, unmuted non-CVE or fixable CVE vulnerability findings exceed their Essential Eight SLA.",
        fails_when: "Any active, unmuted non-CVE or fixable CVE vulnerability finding exceeds its Essential Eight SLA.",
        insufficient_when: "Security Command Center v2 is disabled or unreadable, pagination is incomplete, or a finding lacks parseable severity or timestamp fields.",
    }],
};

pub const CATALOG_OSCONFIG_APP_CONTROL_POLICIES: CatalogRule = CatalogRule {
    rule: OSCONFIG_APP_CONTROL_POLICIES,
    resource_scope: "Running Compute Engine VMs and VM Manager OS Policy Assignments and compliance reports in each Google Cloud project.",
    how_to_fix: "Deploy an enforcing VM Manager OS Policy Assignment for host application control (such as WDAC, AppLocker, or fapolicyd), configure OPEN_COMPLIANCE_GCP_APP_CONTROL_POLICY_ASSIGNMENT_IDS, and remediate non-compliant VMs.",
    versions: &[RuleVersion {
        version: OSCONFIG_APP_CONTROL_POLICIES.version,
        checks: "Verifies that every running Compute Engine VM reports COMPLIANT for an operator-designated application control VM Manager OS Policy Assignment (ISM-1490, ISM-1656).",
        passes_when: "Application control OS Policy Assignment IDs are configured and every running Compute Engine VM has a COMPLIANT assignment report, or the project has no running VMs.",
        fails_when: "Any running Compute Engine VM reports NON_COMPLIANT or lacks a report for a designated assignment present in its zone.",
        insufficient_when: "No application control OS Policy Assignment IDs are configured, the OS Config agent is not reporting on a VM, compliance state is UNKNOWN, or Compute / OS Config APIs are disabled or unreadable.",
    }],
};

pub const CATALOG_OSCONFIG_WINDOWS_INVENTORY: CatalogRule = CatalogRule {
    rule: OSCONFIG_WINDOWS_INVENTORY,
    resource_scope: "Full VM Manager OS Config inventories of running Windows Compute Engine VMs in each Google Cloud project.",
    how_to_fix: "Disable or remove standalone Internet Explorer 11 and .NET Framework 3.5 (including 2.0 and 3.0) on all Windows Compute Engine VMs and ensure VM Manager OS Inventory is enabled.",
    versions: &[RuleVersion {
        version: OSCONFIG_WINDOWS_INVENTORY.version,
        checks: "Reads full VM Manager OS Config inventories for running Compute Engine VMs and inspects Windows installed applications for standalone Internet Explorer 11 (ISM-1654) and .NET Framework 3.5 / 3.0 / 2.0 (ISM-1655).",
        passes_when: "Every running Compute Engine VM reports an OS Config inventory and no Windows VM has Internet Explorer 11 or .NET Framework 3.5 (incl. 2.0/3.0) installed.",
        fails_when: "Any running Windows Compute Engine VM reports standalone Internet Explorer 11 or .NET Framework 3.5 / 3.0 / 2.0 installed.",
        insufficient_when: "Any running VM lacks a full OS Config inventory record, or Compute Engine / OS Config APIs are disabled or unreadable.",
    }],
};

pub const CATALOG_VM_OS_VERSION_AND_EOL: CatalogRule = CatalogRule {
    rule: VM_OS_VERSION_AND_EOL,
    resource_scope: "VM Manager OS Config OS release inventories of running Compute Engine VMs in each Google Cloud project.",
    how_to_fix: "Upgrade or replace Compute Engine VMs running vendor-unsupported or older-than-N-1 operating systems, and configure OPEN_COMPLIANCE_GCP_SUPPORTED_OS_RELEASES and OPEN_COMPLIANCE_GCP_UNSUPPORTED_OS_RELEASES.",
    versions: &[RuleVersion {
        version: VM_OS_VERSION_AND_EOL.version,
        checks: "Compares each running Compute Engine VM's OS Config osInfo release (<shortName>:<version>) against the operator-configured supported N / N-1 and unsupported OS lifecycle catalogs (ISM-1407, ISM-1501).",
        passes_when: "A supported OS release catalog is configured and every running Compute Engine VM matches a supported release (and none matches an unsupported release).",
        fails_when: "Any running Compute Engine VM runs an OS release listed in the unsupported catalog.",
        insufficient_when: "The OS lifecycle catalog is unset, any running VM lacks an OS Config inventory or runs an unmapped OS release, or Compute / OS Config APIs are disabled or unreadable.",
    }],
};

pub const CATALOG_BACKUPDR_PLAN_COVERAGE_AND_JOBS: CatalogRule = CatalogRule {
    rule: BACKUPDR_PLAN_COVERAGE_AND_JOBS,
    resource_scope: "Backup and DR backup plans and backup plan associations in each Google Cloud project.",
    how_to_fix: "Ensure Backup and DR plans and associations are ACTIVE with succeeding backups meeting your retention and freshness targets, and configure OPEN_COMPLIANCE_GCP_MIN_BACKUP_RETENTION_DAYS and OPEN_COMPLIANCE_GCP_MAX_BACKUP_AGE_HOURS.",
    versions: &[RuleVersion {
        version: BACKUPDR_PLAN_COVERAGE_AND_JOBS.version,
        checks: "Inspects Backup and DR backupPlans and backupPlanAssociations for active state, rule backupRetentionDays, lastBackupState, and lastSuccessfulBackupConsistencyTime against operator retention and freshness parameters (ISM-1511).",
        passes_when: "Retention and backup-age parameters are configured, at least one active association exists, every association and referenced plan is active and meets minimum retention, and every rule succeeded within the maximum backup age.",
        fails_when: "Any association or referenced plan is not active, any rule reports FAILED or PERMISSION_DENIED, retention is below the operator minimum, or the latest successful backup exceeds the operator maximum age.",
        insufficient_when: "Operator retention or maximum backup age parameters are unset (with no unconditional failure), no associations exist, a rule is FIRST_BACKUP_PENDING, or the Backup and DR API is disabled, unreadable, or reports unreachable locations.",
    }],
};

pub const CATALOG_BACKUPDR_RESTORE_OPERATIONS: CatalogRule = CatalogRule {
    rule: BACKUPDR_RESTORE_OPERATIONS,
    resource_scope: "Backup and DR long-running operations across locations in each Google Cloud project.",
    how_to_fix: "Conduct and verify Backup and DR restoration tests within your disaster recovery exercise interval, investigate failed restore operations, and configure OPEN_COMPLIANCE_GCP_RESTORE_TEST_INTERVAL_DAYS.",
    versions: &[RuleVersion {
        version: BACKUPDR_RESTORE_OPERATIONS.version,
        checks: "Lists Backup and DR locations and long-running operations looking for completed restore operations within the operator-configured restore-test interval (ISM-1515).",
        passes_when: "A restore-test interval is configured and at least one completed Backup and DR restore operation succeeded without error within that interval.",
        fails_when: "Restore operations occurred within the configured interval and every completed restore operation terminated with an error.",
        insufficient_when: "The restore-test interval parameter is unset, no restore operation appears in the bounded Operations API history within the interval, or Backup and DR APIs are disabled or unreadable.",
    }],
};

pub const CATALOG_BACKUPDR_VAULT_IMMUTABILITY_LOCK: CatalogRule = CatalogRule {
    rule: BACKUPDR_VAULT_IMMUTABILITY_LOCK,
    resource_scope: "Active Backup and DR BackupVaults in each Google Cloud project.",
    how_to_fix: "Configure a non-zero backupMinimumEnforcedRetentionDuration and lock the BackupVault so its effectiveTime is in force.",
    versions: &[RuleVersion {
        version: BACKUPDR_VAULT_IMMUTABILITY_LOCK.version,
        checks: "Inspects every active Backup and DR BackupVault for a non-zero backupMinimumEnforcedRetentionDuration (meeting optional OPEN_COMPLIANCE_GCP_MIN_BACKUP_RETENTION_DAYS when set) and an effectiveTime lock already in force (ISM-1708).",
        passes_when: "At least one active BackupVault exists and every active BackupVault has an active effectiveTime lock (<= run time) and non-zero minimum enforced retention (meeting any configured minimum).",
        fails_when: "Any active BackupVault has no effectiveTime lock, a future effectiveTime, zero/missing minimum enforced retention, or retention below the configured minimum.",
        insufficient_when: "No active BackupVault exists in the project, a duration or effectiveTime cannot be parsed, or the Backup and DR API is disabled, unreadable, or reports unreachable locations.",
    }],
};

pub const CATALOG_BACKUPDR_VAULT_SECURITY_AND_RESILIENCE: CatalogRule = CatalogRule {
    rule: BACKUPDR_VAULT_SECURITY_AND_RESILIENCE,
    resource_scope: "Active Backup and DR BackupVaults in each Google Cloud project.",
    how_to_fix: "Restrict BackupVault access (avoid UNRESTRICTED), enforce non-zero retention, configure CMEK and approved isolated locations, and set OPEN_COMPLIANCE_GCP_REQUIRE_BACKUP_VAULT_CMEK and OPEN_COMPLIANCE_GCP_ALLOWED_BACKUP_VAULT_LOCATIONS.",
    versions: &[RuleVersion {
        version: BACKUPDR_VAULT_SECURITY_AND_RESILIENCE.version,
        checks: "Inspects active Backup and DR BackupVaults for restricted accessRestriction, non-zero enforced retention, CMEK encryptionConfig, and vault location against operator resilience targets (ISM-1811).",
        passes_when: "Operator resilience parameters are configured, at least one active BackupVault exists, and every active vault restricts access, enforces non-zero retention, and meets CMEK and location policies.",
        fails_when: "Any active BackupVault allows UNRESTRICTED access, has zero/missing enforced retention, lacks CMEK when required, or resides outside allowed locations.",
        insufficient_when: "Operator CMEK or allowed-location parameters are unset (with no unconditional failure), no active BackupVault exists, or the Backup and DR API is disabled, unreadable, or reports unreachable locations.",
    }],
};

pub const CATALOG_CLOUD_LOGGING_APP_CONTROL_EVENTS: CatalogRule = CatalogRule {
    rule: CLOUD_LOGGING_APP_CONTROL_EVENTS,
    resource_scope: "Cloud Logging sinks and ingested application control log entries in each Google Cloud project.",
    how_to_fix: "Configure Ops Agent or host log forwarding to send both allowed and blocked application control events to Cloud Logging, keep routing sinks enabled with filters that include those channels without excluding them, and configure OPEN_COMPLIANCE_GCP_APP_CONTROL_LOG_WINDOW_HOURS.",
    versions: &[RuleVersion {
        version: CLOUD_LOGGING_APP_CONTROL_EVENTS.version,
        checks: "Inspects Cloud Logging sinks for an enabled non-_Required sink whose filter includes application control logs without excluding them, and when configured queries entries:list newest-first within the lookback window for both allowed and blocked application control events (ISM-1660).",
        passes_when: "The lookback window parameter is configured, at least one enabled non-_Required sink includes application control logs without excluding them, and both genuine allowed-execution and blocked application control events were ingested within the window.",
        fails_when: "No enabled non-_Required sink includes application control logs, or within the configured window zero application control events or only blocked/audit-block events (missing genuine allowed-execution events) were ingested.",
        insufficient_when: "The lookback window parameter is unset (with sinks enabled), only allowed events were observed with zero blocked events in the window, an entry timestamp cannot be parsed, or Cloud Logging APIs are disabled or unreadable.",
    }],
};

pub const CATALOG_STORAGE_BUCKET_LOCK_IMMUTABILITY: CatalogRule = CatalogRule {
    rule: STORAGE_BUCKET_LOCK_IMMUTABILITY,
    resource_scope: "Operator-designated backup Cloud Storage buckets in each Google Cloud project.",
    how_to_fix: "Set and irreversibly lock a retention policy on each backup Cloud Storage bucket and configure OPEN_COMPLIANCE_GCP_BACKUP_BUCKETS.",
    versions: &[RuleVersion {
        version: STORAGE_BUCKET_LOCK_IMMUTABILITY.version,
        checks: "Checks every operator-designated backup Cloud Storage bucket for retentionPolicy.isLocked == true, non-zero retentionPeriod (meeting optional minimum retention when set), and an active effectiveTime (ISM-1708).",
        passes_when: "Backup buckets are configured, every designated bucket is present in the project, and each has an irreversible locked retention policy in force.",
        fails_when: "Any designated backup bucket lacks a retention policy, is unlocked, has zero or below-minimum retention, or has a future effectiveTime.",
        insufficient_when: "No backup buckets parameter is configured, a designated bucket is not found in the project, a retention duration cannot be parsed, or Cloud Storage buckets.list fails.",
    }],
};

pub const CATALOG_UNSUPPORTED_ONLINE_SERVICE_RUNTIMES: CatalogRule = CatalogRule {
    rule: UNSUPPORTED_ONLINE_SERVICE_RUNTIMES,
    resource_scope: "Active Cloud Functions v2, serving App Engine versions, and GKE clusters in each Google Cloud project.",
    how_to_fix: "Upgrade or remove Cloud Functions, App Engine versions, and GKE clusters running unsupported runtimes/versions, and configure OPEN_COMPLIANCE_GCP_SUPPORTED_ONLINE_SERVICE_RUNTIMES and OPEN_COMPLIANCE_GCP_UNSUPPORTED_ONLINE_SERVICE_RUNTIMES.",
    versions: &[RuleVersion {
        version: UNSUPPORTED_ONLINE_SERVICE_RUNTIMES.version,
        checks: "Compares active Cloud Functions v2 runtimes, serving App Engine version runtimes, and GKE cluster master versions against the operator-configured supported and unsupported runtime catalogs (ISM-1905).",
        passes_when: "A supported runtime catalog is configured, every enabled online service runtime API reads cleanly, and every active function, serving App Engine version, and GKE cluster uses a supported runtime.",
        fails_when: "Any active Cloud Function, serving App Engine version, or GKE cluster uses a runtime or version listed in the unsupported catalog.",
        insufficient_when: "The supported runtime catalog is unset, any active resource uses an unmapped runtime, or an enabled Cloud Functions, App Engine, or Kubernetes Engine API is unreadable or reports incomplete zones/locations.",
    }],
};

pub const ESSENTIAL_EIGHT_RULES: &[RuleIdentity] = &[
    BACKUPDR_VAULT_IAM_CONTROLS,
    VM_OS_VULNERABILITY_REMEDIATION_SLA,
    VULNERABILITY_SCANNING_CADENCE,
    SCC_VULNERABILITY_SLA,
    OSCONFIG_APP_CONTROL_POLICIES,
    OSCONFIG_WINDOWS_INVENTORY,
    VM_OS_VERSION_AND_EOL,
    BACKUPDR_PLAN_COVERAGE_AND_JOBS,
    BACKUPDR_RESTORE_OPERATIONS,
    BACKUPDR_VAULT_IMMUTABILITY_LOCK,
    BACKUPDR_VAULT_SECURITY_AND_RESILIENCE,
    CLOUD_LOGGING_APP_CONTROL_EVENTS,
    STORAGE_BUCKET_LOCK_IMMUTABILITY,
    UNSUPPORTED_ONLINE_SERVICE_RUNTIMES,
];

pub const ESSENTIAL_EIGHT_CATALOG: &[CatalogRule] = &[
    CATALOG_BACKUPDR_VAULT_IAM_CONTROLS,
    CATALOG_VM_OS_VULNERABILITY_REMEDIATION_SLA,
    CATALOG_VULNERABILITY_SCANNING_CADENCE,
    CATALOG_SCC_VULNERABILITY_SLA,
    CATALOG_OSCONFIG_APP_CONTROL_POLICIES,
    CATALOG_OSCONFIG_WINDOWS_INVENTORY,
    CATALOG_VM_OS_VERSION_AND_EOL,
    CATALOG_BACKUPDR_PLAN_COVERAGE_AND_JOBS,
    CATALOG_BACKUPDR_RESTORE_OPERATIONS,
    CATALOG_BACKUPDR_VAULT_IMMUTABILITY_LOCK,
    CATALOG_BACKUPDR_VAULT_SECURITY_AND_RESILIENCE,
    CATALOG_CLOUD_LOGGING_APP_CONTROL_EVENTS,
    CATALOG_STORAGE_BUCKET_LOCK_IMMUTABILITY,
    CATALOG_UNSUPPORTED_ONLINE_SERVICE_RUNTIMES,
];

// =========================================================================
// Shared evaluation helpers
// =========================================================================

fn finalize(
    failed: bool,
    undecided: bool,
    observed_any: bool,
    gaps: &[SourceError],
    facts: Vec<Fact>,
) -> Evaluation {
    let outcome = if failed {
        Outcome::Failed
    } else if undecided {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    };
    Evaluation {
        outcome,
        coverage: coverage(observed_any, gaps),
        facts,
    }
}

fn push_unique_gaps(target: &mut Vec<SourceError>, extra: &[SourceError]) {
    for gap in extra {
        if !target.contains(gap) {
            target.push(*gap);
        }
    }
}

fn active_vaults(snapshot: &Snapshot) -> Vec<&Value> {
    listed(&snapshot.backup_vaults)
        .filter(|vault| {
            let state = vault["state"].as_str().and_then(normalize_enum_upper);
            !matches!(state.as_deref(), Some("DELETING" | "DELETED"))
        })
        .collect()
}

fn running_vms(snapshot: &Snapshot) -> Vec<&Value> {
    listed(&snapshot.compute_instances)
        .filter(|instance| {
            instance["status"]
                .as_str()
                .and_then(normalize_enum_upper)
                .as_deref()
                == Some("RUNNING")
        })
        .collect()
}

fn vm_is_internet_facing(instance: &Value) -> bool {
    instance["networkInterfaces"]
        .as_array()
        .into_iter()
        .flatten()
        .flat_map(|nic| nic["accessConfigs"].as_array().into_iter().flatten())
        .any(|cfg| {
            cfg["natIP"]
                .as_str()
                .is_some_and(|ip| !ip.trim().is_empty())
        })
}

fn vm_keys(instance: &Value) -> (Option<String>, Vec<String>) {
    let zone = instance["zone"].as_str().and_then(extract_zone);
    let mut keys = Vec::new();
    if let Some(id) = instance["id"].as_str().and_then(normalize_token_lower) {
        keys.push(id);
    } else if let Some(id) = instance["id"].as_u64() {
        keys.push(id.to_string());
    }
    if let Some(name) = instance["name"].as_str().and_then(normalize_token_lower)
        && !keys.contains(&name)
    {
        keys.push(name);
    }
    (zone, keys)
}

fn extract_instance_from_resource(name: &str) -> (Option<String>, Option<String>) {
    let zone = extract_zone(name);
    let mut segments = name.trim().split('/');
    let mut instance = None;
    while let Some(seg) = segments.next() {
        if seg == "instances" {
            instance = segments.next().and_then(normalize_token_lower);
            break;
        }
    }
    (zone, instance)
}

fn find_instance_record<'a>(
    items: &'a [Value],
    vm_zone: &Option<String>,
    vm_ids: &[String],
) -> Option<&'a Value> {
    items.iter().find(|item| {
        let from_name = item["name"]
            .as_str()
            .map(extract_instance_from_resource)
            .unwrap_or((None, None));
        let explicit_instance = item["instance"].as_str().and_then(|raw| {
            if raw.contains("/instances/") {
                extract_instance_from_resource(raw).1
            } else {
                normalize_token_lower(raw)
            }
        });
        let id = explicit_instance.or(from_name.1);
        let zone = from_name.0;
        let id_matches = id.as_ref().is_some_and(|id| vm_ids.contains(id));
        let zone_matches = match (vm_zone, &zone) {
            (Some(a), Some(b)) => a == b,
            _ => true,
        };
        id_matches && zone_matches
    })
}

fn is_backupdr_service_agent(normalized_principal: &str) -> bool {
    normalized_principal.starts_with("serviceaccount:service-")
        && normalized_principal.ends_with("@gcp-sa-backupdr.iam.gserviceaccount.com")
}

fn restricted_backup_bindings(policy: &Value) -> Vec<(String, String)> {
    let mut grants = Vec::new();
    for binding in policy["bindings"].as_array().into_iter().flatten() {
        let Some(role_raw) = binding["role"].as_str() else {
            continue;
        };
        let Some(role_norm) = normalize_token_lower(role_raw) else {
            continue;
        };
        if !BACKUP_RESTRICTED_ROLES.contains(&role_norm.as_str()) {
            continue;
        }
        for member in binding["members"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
        {
            grants.push((role_raw.trim().to_owned(), member.trim().to_owned()));
        }
    }
    grants
}

// =========================================================================
// 14 rule evaluators
// =========================================================================

fn backupdr_vault_iam_controls(snapshot: &Snapshot, parameters: &Parameters) -> Evaluation {
    let mut gaps = snapshot.backup_vaults.gaps.clone();
    let mut facts = Vec::new();
    let mut failed = false;
    let mut undecided = false;
    let vaults = active_vaults(snapshot);
    let observed_any = !snapshot.backup_vaults.items.is_empty() || snapshot.iam_policy.is_ok();

    if vaults.is_empty() {
        if gaps.is_empty() {
            facts.push(Fact {
                key: "no-active-vaults".to_owned(),
                label: "No BackupVaults found",
                detail: "No active Backup and DR BackupVaults were found in the project."
                    .to_owned(),
                source: BACKUP_DR_VAULT_SOURCE,
            });
        } else {
            facts.extend(gap_facts(BACKUP_DR_IAM_SOURCE, &gaps));
        }
        return finalize(false, true, observed_any, &gaps, facts);
    }

    for (index, vault) in vaults.iter().enumerate() {
        let name = vault["name"].as_str().unwrap_or("unnamed vault");
        if vault["accessRestriction"]
            .as_str()
            .and_then(normalize_enum_upper)
            .as_deref()
            == Some("UNRESTRICTED")
        {
            failed = true;
            facts.push(Fact {
                key: format!("vault-unrestricted-{index}"),
                label: "Unrestricted BackupVault",
                detail: format!("BackupVault {name} sets accessRestriction to UNRESTRICTED."),
                source: BACKUP_DR_VAULT_SOURCE,
            });
        }
    }

    let allowlist = parameters
        .approved_backup_admin_principals
        .as_deref()
        .map(normalize_list_lower)
        .filter(|list| !list.is_empty());
    let mut policy_grants: Vec<(String, String, String)> = Vec::new();
    match &snapshot.iam_policy {
        Ok(policy) => {
            for (role, member) in restricted_backup_bindings(policy) {
                policy_grants.push(("project".to_owned(), role, member));
            }
        }
        Err(error) => push_unique_gaps(&mut gaps, &[*error]),
    }
    if let Some(inherited) = &snapshot.inherited_policies {
        for InheritedPolicy { resource, policy } in inherited {
            match policy {
                Ok(policy) => {
                    for (role, member) in restricted_backup_bindings(policy) {
                        policy_grants.push((resource.clone(), role, member));
                    }
                }
                Err(error) => push_unique_gaps(&mut gaps, &[*error]),
            }
        }
    } else {
        facts.push(Fact {
            key: "inherited-not-read".to_owned(),
            label: "Inherited roles not read",
            detail: "Roles granted on a folder or the organization above the project were not read: with a list of projects the connector reads only each project's own allow policy.".to_owned(),
            source: BACKUP_DR_IAM_SOURCE,
        });
    }

    for (index, (scope, role, member)) in policy_grants.into_iter().enumerate() {
        let Some(norm_member) = normalize_iam_principal(&member) else {
            continue;
        };
        if is_backupdr_service_agent(&norm_member) {
            continue;
        }
        if matches!(norm_member.as_str(), "allusers" | "allauthenticatedusers") {
            failed = true;
            facts.push(Fact {
                key: format!("public-backup-binding-{index}"),
                label: "Public backup access",
                detail: format!("{member} holds {role} on {scope} hosting BackupVaults."),
                source: BACKUP_DR_IAM_SOURCE,
            });
            continue;
        }
        if let Some(approved) = &allowlist
            && !approved.contains(&norm_member)
        {
            failed = true;
            facts.push(Fact {
                key: format!("unapproved-backup-principal-{index}"),
                label: "Unapproved backup principal",
                detail: format!(
                    "{member} holds {role} on {scope} and is not in approved backup administrator principals."
                ),
                source: BACKUP_DR_IAM_SOURCE,
            });
        }
    }

    if allowlist.is_none() {
        undecided = true;
        facts.push(Fact {
            key: "approved-backup-admins-unset".to_owned(),
            label: "Approved backup admins unset",
            detail: "OPEN_COMPLIANCE_GCP_APPROVED_BACKUP_ADMIN_PRINCIPALS is not set; non-backup principals cannot be distinguished from designated backup administrators.".to_owned(),
            source: BACKUP_DR_IAM_SOURCE,
        });
    }

    facts.extend(gap_facts(BACKUP_DR_IAM_SOURCE, &gaps));
    finalize(failed, undecided, observed_any, &gaps, facts)
}

/// Returns `true` when an OS Config v1 `VulnerabilityReport.Vulnerability` has at least one
/// available package update, checking both non-deprecated `items[].availableInventoryItemId` and
/// legacy `availableInventoryItemIds`. Under Protobuf v3 JSON serialization, absent or empty fix
/// fields indicate no available package update (unfixable).
fn osconfig_vuln_has_available_fix(vuln: &Value) -> bool {
    let has_item_fix = vuln["items"].as_array().into_iter().flatten().any(|item| {
        item["availableInventoryItemId"]
            .as_str()
            .is_some_and(|id| !id.trim().is_empty())
    });
    let has_legacy_fix = vuln["availableInventoryItemIds"]
        .as_array()
        .into_iter()
        .flatten()
        .any(|id| id.as_str().is_some_and(|id| !id.trim().is_empty()));
    has_item_fix || has_legacy_fix
}

fn vm_os_vulnerability_remediation_sla(snapshot: &Snapshot, now: DateTime<Utc>) -> Evaluation {
    let mut gaps = snapshot.compute_instances.gaps.clone();
    push_unique_gaps(&mut gaps, &snapshot.osconfig_vuln_reports.gaps);
    let mut facts = gap_facts(OS_CONFIG_VULN_SOURCE, &gaps);
    let mut failed = false;
    let mut undecided = false;
    let vms = running_vms(snapshot);
    let observed_any = !snapshot.compute_instances.items.is_empty()
        || !snapshot.osconfig_vuln_reports.items.is_empty();

    if vms.is_empty() {
        if gaps.is_empty() {
            facts.push(Fact {
                key: "no-running-vms".to_owned(),
                label: "No running VMs",
                detail: "The project has no running Compute Engine VMs.".to_owned(),
                source: OS_CONFIG_VULN_SOURCE,
            });
        }
        return finalize(false, false, observed_any, &gaps, facts);
    }

    let critical_sla = hours_to_seconds(CRITICAL_OR_EXPLOITED_REMEDIATION_HOURS);
    let internet_sla = days_to_seconds(TWO_WEEKS_REMEDIATION_DAYS);
    let internal_sla = days_to_seconds(ONE_MONTH_REMEDIATION_DAYS);
    let (Some(critical_sla), Some(internet_sla), Some(internal_sla)) =
        (critical_sla, internet_sla, internal_sla)
    else {
        return finalize(false, true, observed_any, &gaps, facts);
    };

    for (vm_index, vm) in vms.iter().enumerate() {
        let vm_name = vm["name"].as_str().unwrap_or("unnamed-vm");
        let (vm_zone, ids) = vm_keys(vm);
        let internet_facing = vm_is_internet_facing(vm);
        let Some(report) =
            find_instance_record(&snapshot.osconfig_vuln_reports.items, &vm_zone, &ids)
        else {
            undecided = true;
            facts.push(Fact {
                key: format!("missing-vuln-report-{vm_index}"),
                label: "Vulnerability report missing",
                detail: format!(
                    "Running VM {vm_name} has no VM Manager OS Config vulnerability report."
                ),
                source: OS_CONFIG_VULN_SOURCE,
            });
            continue;
        };

        for (vuln_index, vuln) in report["vulnerabilities"]
            .as_array()
            .into_iter()
            .flatten()
            .enumerate()
        {
            if !osconfig_vuln_has_available_fix(vuln) {
                continue;
            }
            let severity = vuln["details"]["severity"]
                .as_str()
                .and_then(normalize_enum_upper);
            let (sla_seconds, ism_label) = match severity.as_deref() {
                Some("CRITICAL") => (
                    critical_sla,
                    if internet_facing {
                        "48 hours (ISM-1877)"
                    } else {
                        "48 hours (ISM-1696)"
                    },
                ),
                Some("HIGH" | "MEDIUM" | "LOW") if internet_facing => {
                    (internet_sla, "14 days (ISM-1694)")
                }
                Some("HIGH" | "MEDIUM" | "LOW") => (internal_sla, "30 days (ISM-1695/ISM-1902)"),
                Some("NONE" | "MINIMAL" | "INFO") => continue,
                _ => {
                    undecided = true;
                    facts.push(Fact {
                        key: format!("unmapped-severity-{vm_index}-{vuln_index}"),
                        label: "Unmapped CVE severity",
                        detail: format!(
                            "VM {vm_name} reports an unmapped OS vulnerability severity."
                        ),
                        source: OS_CONFIG_VULN_SOURCE,
                    });
                    continue;
                }
            };
            let timestamp = vuln["createTime"]
                .as_str()
                .or_else(|| vuln["updateTime"].as_str());
            let Some(TimestampRelation::ElapsedSeconds(elapsed)) =
                timestamp.and_then(|ts| timestamp_relation(ts, now))
            else {
                undecided = true;
                facts.push(Fact {
                    key: format!("unparseable-vuln-time-{vm_index}-{vuln_index}"),
                    label: "Unparseable detection time",
                    detail: format!(
                        "VM {vm_name} vulnerability has a missing, future, or unparseable detection timestamp."
                    ),
                    source: OS_CONFIG_VULN_SOURCE,
                });
                continue;
            };
            if elapsed > sla_seconds {
                failed = true;
                let cve = vuln["details"]["cve"].as_str().unwrap_or("unknown CVE");
                facts.push(Fact {
                    key: format!("overdue-vm-cve-{vm_index}-{vuln_index}"),
                    label: "Overdue OS vulnerability",
                    detail: format!(
                        "VM {vm_name} ({}) has {} vulnerability {cve} open for {} hours, exceeding {ism_label}.",
                        if internet_facing { "internet-facing" } else { "internal" },
                        severity.as_deref().unwrap_or("UNKNOWN"),
                        elapsed / SECONDS_PER_HOUR
                    ),
                    source: OS_CONFIG_VULN_SOURCE,
                });
            }
        }
    }

    finalize(failed, undecided, observed_any, &gaps, facts)
}

fn vulnerability_scanning_cadence(snapshot: &Snapshot, now: DateTime<Utc>) -> Evaluation {
    let mut gaps = snapshot.compute_instances.gaps.clone();
    push_unique_gaps(&mut gaps, &snapshot.osconfig_vuln_reports.gaps);
    push_unique_gaps(&mut gaps, &snapshot.enabled_services.gaps);
    push_unique_gaps(&mut gaps, &snapshot.web_scanner_configs.gaps);
    for config_runs in &snapshot.web_scanner_runs {
        push_unique_gaps(&mut gaps, &config_runs.runs.gaps);
    }

    let container_api_enabled = listed(&snapshot.enabled_services).any(|service| {
        let name_match = service["name"]
            .as_str()
            .and_then(normalize_token_lower)
            .is_some_and(|name| name.ends_with("/services/container.googleapis.com"));
        let state_ok = service["state"]
            .as_str()
            .and_then(normalize_enum_upper)
            .is_none_or(|state| state == "ENABLED");
        name_match && state_ok
    });
    for gap in &snapshot.gke_clusters.gaps {
        if *gap != SourceError::ApiDisabled || container_api_enabled {
            push_unique_gaps(&mut gaps, &[*gap]);
        }
    }

    let mut facts = gap_facts(SCAN_CADENCE_SOURCE, &gaps);
    let mut failed = false;
    let mut undecided = false;

    let daily_secs = hours_to_seconds(DAILY_SCAN_INTERVAL_HOURS);
    let fortnightly_secs = days_to_seconds(FORTNIGHTLY_SCAN_INTERVAL_DAYS);
    let (Some(daily_secs), Some(fortnightly_secs)) = (daily_secs, fortnightly_secs) else {
        return finalize(false, true, false, &gaps, facts);
    };

    let vms = running_vms(snapshot);
    let observed_any = !snapshot.compute_instances.items.is_empty()
        || !snapshot.osconfig_vuln_reports.items.is_empty()
        || !snapshot.web_scanner_configs.items.is_empty()
        || !snapshot.enabled_services.items.is_empty();

    for (vm_index, vm) in vms.iter().enumerate() {
        let vm_name = vm["name"].as_str().unwrap_or("unnamed-vm");
        let (vm_zone, ids) = vm_keys(vm);
        let internet_facing = vm_is_internet_facing(vm);
        let Some(report) =
            find_instance_record(&snapshot.osconfig_vuln_reports.items, &vm_zone, &ids)
        else {
            undecided = true;
            facts.push(Fact {
                key: format!("missing-scan-report-{vm_index}"),
                label: "VM scan report missing",
                detail: format!(
                    "Running VM {vm_name} has no OS Config vulnerability report to prove scanning cadence."
                ),
                source: SCAN_CADENCE_SOURCE,
            });
            continue;
        };
        let (limit_secs, limit_desc) = if internet_facing {
            (daily_secs, "24 hours (ISM-1701)")
        } else {
            (fortnightly_secs, "14 days (ISM-1702)")
        };
        match report["updateTime"]
            .as_str()
            .and_then(|ts| timestamp_relation(ts, now))
        {
            Some(TimestampRelation::ElapsedSeconds(elapsed)) if elapsed > limit_secs => {
                failed = true;
                facts.push(Fact {
                    key: format!("stale-vm-scan-{vm_index}"),
                    label: "Stale VM vulnerability scan",
                    detail: format!(
                        "VM {vm_name} vulnerability report is {} hours old, exceeding {limit_desc}.",
                        elapsed / SECONDS_PER_HOUR
                    ),
                    source: SCAN_CADENCE_SOURCE,
                });
            }
            Some(TimestampRelation::ElapsedSeconds(_)) => {}
            _ => {
                undecided = true;
                facts.push(Fact {
                    key: format!("unparseable-scan-time-{vm_index}"),
                    label: "Scan timestamp unreadable",
                    detail: format!("VM {vm_name} vulnerability report has an invalid updateTime."),
                    source: SCAN_CADENCE_SOURCE,
                });
            }
        }
    }

    for (cfg_index, config) in listed(&snapshot.web_scanner_configs).enumerate() {
        let cfg_name = config["name"].as_str().unwrap_or("unnamed-scan-config");
        let interval = config["schedule"]["intervalDurationDays"].as_i64();
        if !interval.is_some_and(|days| (1..=DAILY_WEB_SCANNER_MAX_INTERVAL_DAYS).contains(&days)) {
            failed = true;
            facts.push(Fact {
                key: format!("web-scan-interval-{cfg_index}"),
                label: "Web scanner interval exceeds daily",
                detail: format!(
                    "Web Security Scanner config {cfg_name} does not schedule daily scans (intervalDurationDays must be 1 for ISM-1698)."
                ),
                source: SCAN_CADENCE_SOURCE,
            });
        }
        let runs_entry = snapshot
            .web_scanner_runs
            .iter()
            .find(|entry| entry.scan_config == cfg_name);
        let finished_run = runs_entry
            .and_then(|entry| {
                entry
                    .runs
                    .items
                    .iter()
                    .filter(|run| {
                        run["executionState"]
                            .as_str()
                            .and_then(normalize_enum_upper)
                            .as_deref()
                            == Some("FINISHED")
                    })
                    .max_by_key(|run| {
                        run["endTime"]
                            .as_str()
                            .and_then(|ts| DateTime::parse_from_rfc3339(ts.trim()).ok())
                            .map(|ts| ts.with_timezone(&Utc))
                    })
            })
            .or_else(|| {
                let latest = &config["latestRun"];
                (latest["executionState"]
                    .as_str()
                    .and_then(normalize_enum_upper)
                    .as_deref()
                    == Some("FINISHED"))
                .then_some(latest)
            });

        let Some(run) = finished_run else {
            undecided = true;
            facts.push(Fact {
                key: format!("web-scan-no-run-{cfg_index}"),
                label: "No finished web scan run",
                detail: format!("Web Security Scanner config {cfg_name} has no finished scan run."),
                source: SCAN_CADENCE_SOURCE,
            });
            continue;
        };
        if run["resultState"]
            .as_str()
            .and_then(normalize_enum_upper)
            .as_deref()
            != Some("SUCCESS")
        {
            failed = true;
            facts.push(Fact {
                key: format!("web-scan-failed-{cfg_index}"),
                label: "Web scan run did not succeed",
                detail: format!("Latest finished scan run for {cfg_name} did not report SUCCESS."),
                source: SCAN_CADENCE_SOURCE,
            });
            continue;
        }
        match run["endTime"]
            .as_str()
            .and_then(|ts| timestamp_relation(ts, now))
        {
            Some(TimestampRelation::ElapsedSeconds(elapsed)) if elapsed > daily_secs => {
                failed = true;
                facts.push(Fact {
                    key: format!("web-scan-stale-{cfg_index}"),
                    label: "Stale web vulnerability scan",
                    detail: format!(
                        "Latest successful scan run for {cfg_name} is {} hours old, exceeding 24 hours (ISM-1698).",
                        elapsed / SECONDS_PER_HOUR
                    ),
                    source: SCAN_CADENCE_SOURCE,
                });
            }
            Some(TimestampRelation::ElapsedSeconds(_)) => {}
            _ => {
                undecided = true;
                facts.push(Fact {
                    key: format!("web-scan-time-invalid-{cfg_index}"),
                    label: "Web scan time unreadable",
                    detail: format!("Latest scan run for {cfg_name} has an invalid endTime."),
                    source: SCAN_CADENCE_SOURCE,
                });
            }
        }
    }

    let container_scanning_enabled = listed(&snapshot.enabled_services).any(|service| {
        let name_match = service["name"]
            .as_str()
            .and_then(normalize_token_lower)
            .is_some_and(|name| name.ends_with("/services/containerscanning.googleapis.com"));
        let state_ok = service["state"]
            .as_str()
            .and_then(normalize_enum_upper)
            .is_none_or(|state| state == "ENABLED");
        name_match && state_ok
    });
    if !snapshot.gke_clusters.items.is_empty() && !container_scanning_enabled {
        failed = true;
        facts.push(Fact {
            key: "container-scanning-disabled".to_owned(),
            label: "Container Scanning API disabled",
            detail: "GKE clusters exist in the project but containerscanning.googleapis.com is not enabled (ISM-1698/ISM-1700).".to_owned(),
            source: SCAN_CADENCE_SOURCE,
        });
    }

    if vms.is_empty()
        && snapshot.web_scanner_configs.items.is_empty()
        && !container_scanning_enabled
    {
        undecided = true;
        facts.push(Fact {
            key: "no-scanner-evidence".to_owned(),
            label: "No active vulnerability scanner targets",
            detail: "No running Compute Engine VMs, Web Security Scanner configs, or enabled Container Scanning API were observed.".to_owned(),
            source: SCAN_CADENCE_SOURCE,
        });
    }

    finalize(failed, undecided, observed_any, &gaps, facts)
}

fn scc_finding_is_online_service(finding: &Value, resource: &Value) -> bool {
    let haystack = format!(
        "{} {} {}",
        finding["resourceName"].as_str().unwrap_or_default(),
        resource["type"].as_str().unwrap_or_default(),
        finding["category"].as_str().unwrap_or_default()
    )
    .to_ascii_lowercase();
    let online_markers = [
        "run.googleapis.com",
        "appengine.googleapis.com",
        "cloudfunctions.googleapis.com",
        "container.googleapis.com",
        "artifactregistry.googleapis.com",
        "gcr.io",
        "web_security_scanner",
        "websecurityscanner",
    ];
    online_markers
        .iter()
        .any(|marker| haystack.contains(marker))
        || finding["sourceProperties"]["externalIp"]
            .as_str()
            .is_some_and(|ip| !ip.trim().is_empty())
}

fn scc_has_fixed_package(vulnerability: &Value) -> bool {
    let pkg = &vulnerability["fixedPackage"];
    pkg.is_object()
        && ["packageVersion", "packageName", "cpeUri"]
            .iter()
            .any(|field| pkg[*field].as_str().is_some_and(|v| !v.trim().is_empty()))
}

fn scc_vulnerability_sla(snapshot: &Snapshot, now: DateTime<Utc>) -> Evaluation {
    let gaps = snapshot.scc_findings.gaps.clone();
    let mut facts = gap_facts(SCC_SOURCE, &gaps);
    let mut failed = false;
    let mut undecided = false;
    let observed_any = !snapshot.scc_findings.items.is_empty();

    let critical_sla = hours_to_seconds(CRITICAL_OR_EXPLOITED_REMEDIATION_HOURS);
    let online_sla = days_to_seconds(TWO_WEEKS_REMEDIATION_DAYS);
    let internal_sla = days_to_seconds(ONE_MONTH_REMEDIATION_DAYS);
    let (Some(critical_sla), Some(online_sla), Some(internal_sla)) =
        (critical_sla, online_sla, internal_sla)
    else {
        return finalize(false, true, observed_any, &gaps, facts);
    };

    for (index, item) in listed(&snapshot.scc_findings).enumerate() {
        let (finding, resource) = if item["finding"].is_object() {
            (&item["finding"], &item["resource"])
        } else {
            (item, &Value::Null)
        };
        if finding["state"]
            .as_str()
            .and_then(normalize_enum_upper)
            .is_some_and(|state| state != "ACTIVE")
        {
            continue;
        }
        if finding["mute"]
            .as_str()
            .and_then(normalize_enum_upper)
            .as_deref()
            == Some("MUTED")
        {
            continue;
        }
        if finding["findingClass"]
            .as_str()
            .and_then(normalize_enum_upper)
            .is_some_and(|class| class != "VULNERABILITY")
        {
            continue;
        }
        let vuln_obj = &finding["vulnerability"];
        let cve_obj = &vuln_obj["cve"];
        // Non-CVE `VULNERABILITY` findings (such as Web Security Scanner XSS/SQLi) have no
        // `vulnerability.cve` object and are evaluated directly against the SLA. For CVE findings,
        // Protobuf v3 JSON omits `upstreamFixAvailable: false`, so an absent flag is treated as
        // unfixable unless `fixedPackage` metadata indicates a fix is available.
        if cve_obj.is_object() {
            match cve_obj.get("upstreamFixAvailable") {
                Some(Value::Bool(true)) => {}
                Some(Value::Bool(false)) | None | Some(Value::Null) => {
                    if !scc_has_fixed_package(vuln_obj) {
                        continue;
                    }
                }
                Some(_) => {
                    undecided = true;
                    facts.push(Fact {
                        key: format!("scc-fix-unknown-{index}"),
                        label: "Upstream fix status unreadable",
                        detail: format!(
                            "SCC finding {} reports a non-boolean upstreamFixAvailable value.",
                            finding["name"].as_str().unwrap_or("unnamed")
                        ),
                        source: SCC_SOURCE,
                    });
                    continue;
                }
            }
        }

        let severity = finding["severity"].as_str().and_then(normalize_enum_upper);
        let exploitation = cve_obj["exploitationActivity"]
            .as_str()
            .and_then(normalize_enum_upper);
        let exploited = cve_obj["observedInTheWild"] == Value::Bool(true)
            || cve_obj["zeroDay"] == Value::Bool(true)
            || matches!(
                exploitation.as_deref(),
                Some("WIDE" | "CONFIRMED" | "AVAILABLE")
            );
        let online = scc_finding_is_online_service(finding, resource);
        let (sla_seconds, ism_label) = if severity.as_deref() == Some("CRITICAL") || exploited {
            (critical_sla, "48 hours (ISM-1876)")
        } else {
            match severity.as_deref() {
                Some("HIGH" | "MEDIUM" | "LOW") if online => (online_sla, "14 days (ISM-1690)"),
                Some("HIGH" | "MEDIUM" | "LOW") => (internal_sla, "30 days (ISM-1693)"),
                Some("NONE" | "MINIMAL" | "INFO") => continue,
                _ => {
                    undecided = true;
                    facts.push(Fact {
                        key: format!("scc-severity-unknown-{index}"),
                        label: "Unmapped SCC severity",
                        detail: format!(
                            "SCC finding {} reports an unmapped severity.",
                            finding["name"].as_str().unwrap_or("unnamed")
                        ),
                        source: SCC_SOURCE,
                    });
                    continue;
                }
            }
        };

        let timestamp = finding["createTime"]
            .as_str()
            .or_else(|| finding["eventTime"].as_str());
        let Some(TimestampRelation::ElapsedSeconds(elapsed)) =
            timestamp.and_then(|ts| timestamp_relation(ts, now))
        else {
            undecided = true;
            facts.push(Fact {
                key: format!("scc-time-invalid-{index}"),
                label: "SCC timestamp unreadable",
                detail: format!(
                    "SCC finding {} has a missing, future, or invalid createTime/eventTime.",
                    finding["name"].as_str().unwrap_or("unnamed")
                ),
                source: SCC_SOURCE,
            });
            continue;
        };

        if elapsed > sla_seconds {
            failed = true;
            let vuln_label = cve_obj["id"]
                .as_str()
                .filter(|id| !id.trim().is_empty())
                .or_else(|| {
                    finding["category"]
                        .as_str()
                        .filter(|cat| !cat.trim().is_empty())
                })
                .unwrap_or("unknown vulnerability");
            let target = finding["resourceName"]
                .as_str()
                .unwrap_or("unknown resource");
            facts.push(Fact {
                key: format!("scc-overdue-{index}"),
                label: "Overdue SCC vulnerability",
                detail: format!(
                    "SCC vulnerability {vuln_label} on {target} has been active for {} hours, exceeding {ism_label}.",
                    elapsed / SECONDS_PER_HOUR
                ),
                source: SCC_SOURCE,
            });
        }
    }

    finalize(failed, undecided, observed_any, &gaps, facts)
}

fn osconfig_app_control_policies(snapshot: &Snapshot, parameters: &Parameters) -> Evaluation {
    let mut gaps = snapshot.compute_instances.gaps.clone();
    push_unique_gaps(&mut gaps, &snapshot.osconfig_policy_assignments.gaps);
    push_unique_gaps(&mut gaps, &snapshot.osconfig_policy_reports.gaps);
    let mut facts = gap_facts(OS_CONFIG_POLICY_SOURCE, &gaps);
    let observed_any = !snapshot.compute_instances.items.is_empty()
        || !snapshot.osconfig_policy_assignments.items.is_empty()
        || !snapshot.osconfig_policy_reports.items.is_empty();

    let configured_ids = parameters
        .app_control_policy_assignment_ids
        .as_deref()
        .map(normalize_list_lower)
        .filter(|list| !list.is_empty());
    let Some(configured_ids) = configured_ids else {
        facts.push(Fact {
            key: "app-control-assignments-unset".to_owned(),
            label: "Application control assignments unset",
            detail: "OPEN_COMPLIANCE_GCP_APP_CONTROL_POLICY_ASSIGNMENT_IDS is not configured; Google Cloud has no default VM OS application control policy.".to_owned(),
            source: OS_CONFIG_POLICY_SOURCE,
        });
        return finalize(false, true, observed_any, &gaps, facts);
    };

    let vms = running_vms(snapshot);
    if vms.is_empty() {
        return finalize(false, false, observed_any, &gaps, facts);
    }

    let mut zones_with_assignment: BTreeSet<String> = BTreeSet::new();
    for assignment in listed(&snapshot.osconfig_policy_assignments) {
        let Some(name) = assignment["name"].as_str() else {
            continue;
        };
        let Some(id) = extract_os_policy_assignment_id(name) else {
            continue;
        };
        if !configured_ids.contains(&id) {
            continue;
        }
        let enforcing_or_validating = assignment["osPolicies"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|policy| {
                matches!(
                    policy["mode"]
                        .as_str()
                        .and_then(normalize_enum_upper)
                        .as_deref(),
                    Some("ENFORCEMENT" | "VALIDATION")
                )
            });
        if enforcing_or_validating && let Some(zone) = extract_zone(name) {
            zones_with_assignment.insert(zone);
        }
    }

    let mut failed = false;
    let mut undecided = false;
    for (vm_index, vm) in vms.iter().enumerate() {
        let vm_name = vm["name"].as_str().unwrap_or("unnamed-vm");
        let (vm_zone, ids) = vm_keys(vm);
        let vm_reports: Vec<&Value> = snapshot
            .osconfig_policy_reports
            .items
            .iter()
            .filter(|report| {
                let from_name = report["name"]
                    .as_str()
                    .map(extract_instance_from_resource)
                    .unwrap_or((None, None));
                let explicit = report["instance"].as_str().and_then(|raw| {
                    if raw.contains("/instances/") {
                        extract_instance_from_resource(raw).1
                    } else {
                        normalize_token_lower(raw)
                    }
                });
                let id_ok = explicit.or(from_name.1).is_some_and(|id| ids.contains(&id));
                let zone_ok = match (&vm_zone, &from_name.0) {
                    (Some(a), Some(b)) => a == b,
                    _ => true,
                };
                id_ok && zone_ok
            })
            .collect();

        let matching: Vec<&Value> = vm_reports
            .iter()
            .copied()
            .filter(|report| {
                report["osPolicyAssignment"]
                    .as_str()
                    .and_then(extract_os_policy_assignment_id)
                    .is_some_and(|id| configured_ids.contains(&id))
            })
            .collect();

        if matching.is_empty() {
            let assignment_in_zone = vm_zone
                .as_ref()
                .is_some_and(|z| zones_with_assignment.contains(z));
            if assignment_in_zone || !vm_reports.is_empty() {
                failed = true;
                facts.push(Fact {
                    key: format!("missing-app-control-report-{vm_index}"),
                    label: "VM missing application control policy",
                    detail: format!(
                        "Running VM {vm_name} has no compliance report for the designated application control OS Policy Assignment."
                    ),
                    source: OS_CONFIG_POLICY_SOURCE,
                });
            } else {
                undecided = true;
                facts.push(Fact {
                    key: format!("osconfig-agent-unreported-{vm_index}"),
                    label: "OS Config not reporting",
                    detail: format!(
                        "Running VM {vm_name} has no OS Policy Assignment reports; VM Manager OS Config may not be enabled."
                    ),
                    source: OS_CONFIG_POLICY_SOURCE,
                });
            }
            continue;
        }

        for (report_index, report) in matching.into_iter().enumerate() {
            let compliances = report["osPolicyCompliances"].as_array();
            let Some(compliances) = compliances.filter(|list| !list.is_empty()) else {
                undecided = true;
                facts.push(Fact {
                    key: format!("empty-app-control-compliances-{vm_index}-{report_index}"),
                    label: "Empty compliance report",
                    detail: format!(
                        "Application control policy report for VM {vm_name} contains no policy compliance entries."
                    ),
                    source: OS_CONFIG_POLICY_SOURCE,
                });
                continue;
            };
            for policy in compliances {
                match policy["complianceState"]
                    .as_str()
                    .and_then(normalize_enum_upper)
                    .as_deref()
                {
                    Some("COMPLIANT") => {}
                    Some("NON_COMPLIANT") => {
                        failed = true;
                        facts.push(Fact {
                            key: format!("non-compliant-app-control-{vm_index}-{report_index}"),
                            label: "Non-compliant application control policy",
                            detail: format!(
                                "VM {vm_name} reported NON_COMPLIANT for application control policy {}.",
                                policy["osPolicyId"].as_str().unwrap_or("unknown")
                            ),
                            source: OS_CONFIG_POLICY_SOURCE,
                        });
                    }
                    _ => {
                        undecided = true;
                        facts.push(Fact {
                            key: format!("unknown-app-control-state-{vm_index}-{report_index}"),
                            label: "Unknown compliance state",
                            detail: format!(
                                "VM {vm_name} reported an UNKNOWN or unrecognized application control compliance state."
                            ),
                            source: OS_CONFIG_POLICY_SOURCE,
                        });
                    }
                }
            }
        }
    }

    finalize(failed, undecided, observed_any, &gaps, facts)
}

fn is_ie11_application(display_name_lower: &str, display_version_lower: &str) -> bool {
    display_name_lower.contains("internet explorer")
        && !display_name_lower.contains("ie mode")
        && !display_name_lower.contains("edge")
        && (display_name_lower.contains("11")
            || display_version_lower.starts_with("11.")
            || display_version_lower == "11")
}

fn is_legacy_dotnet_application(display_name_lower: &str, display_version_lower: &str) -> bool {
    display_name_lower.contains(".net framework 3.5")
        || display_name_lower.contains(".net framework 3.0")
        || display_name_lower.contains(".net framework 2.0")
        || display_name_lower.contains("netfx3")
        || display_name_lower.contains("net-framework-core")
        || (display_name_lower.contains(".net framework")
            && (display_version_lower.starts_with("3.5")
                || display_version_lower.starts_with("3.0")
                || display_version_lower.starts_with("2.0")))
}

fn osconfig_windows_inventory(snapshot: &Snapshot) -> Evaluation {
    let mut gaps = snapshot.compute_instances.gaps.clone();
    push_unique_gaps(&mut gaps, &snapshot.osconfig_inventories.gaps);
    let mut facts = gap_facts(OS_CONFIG_INVENTORY_SOURCE, &gaps);
    let mut failed = false;
    let mut undecided = false;
    let vms = running_vms(snapshot);
    let observed_any = !snapshot.compute_instances.items.is_empty()
        || !snapshot.osconfig_inventories.items.is_empty();

    if vms.is_empty() {
        return finalize(false, false, observed_any, &gaps, facts);
    }

    for (vm_index, vm) in vms.iter().enumerate() {
        let vm_name = vm["name"].as_str().unwrap_or("unnamed-vm");
        let (vm_zone, ids) = vm_keys(vm);
        let Some(inventory) =
            find_instance_record(&snapshot.osconfig_inventories.items, &vm_zone, &ids)
        else {
            undecided = true;
            facts.push(Fact {
                key: format!("missing-inventory-{vm_index}"),
                label: "OS inventory missing",
                detail: format!(
                    "Running VM {vm_name} has no VM Manager OS Config inventory record."
                ),
                source: OS_CONFIG_INVENTORY_SOURCE,
            });
            continue;
        };
        let is_windows = ["shortName", "longName"].iter().any(|field| {
            inventory["osInfo"][*field]
                .as_str()
                .is_some_and(|val| val.to_ascii_lowercase().contains("windows"))
        });
        if !is_windows {
            continue;
        }
        let Some(items) = inventory["items"].as_object() else {
            undecided = true;
            facts.push(Fact {
                key: format!("incomplete-windows-inventory-{vm_index}"),
                label: "Full Windows inventory missing",
                detail: format!(
                    "Windows VM {vm_name} inventory did not return installed package items (view=FULL)."
                ),
                source: OS_CONFIG_INVENTORY_SOURCE,
            });
            continue;
        };
        let mut keys: Vec<&String> = items.keys().collect();
        keys.sort();
        for (pkg_index, key) in keys.into_iter().enumerate() {
            let app = &items[key]["installedPackage"]["windowsApplication"];
            if !app.is_object() {
                continue;
            }
            let display_name = app["displayName"].as_str().unwrap_or_default();
            let display_version = app["displayVersion"].as_str().unwrap_or_default();
            let name_lower = display_name.trim().to_ascii_lowercase();
            let ver_lower = display_version.trim().to_ascii_lowercase();
            if is_ie11_application(&name_lower, &ver_lower) {
                failed = true;
                facts.push(Fact {
                    key: format!("ie11-installed-{vm_index}-{pkg_index}"),
                    label: "Internet Explorer 11 installed",
                    detail: format!(
                        "Windows VM {vm_name} reports standalone Internet Explorer 11 ({display_name}) installed (ISM-1654)."
                    ),
                    source: OS_CONFIG_INVENTORY_SOURCE,
                });
            }
            if is_legacy_dotnet_application(&name_lower, &ver_lower) {
                failed = true;
                facts.push(Fact {
                    key: format!("dotnet35-installed-{vm_index}-{pkg_index}"),
                    label: ".NET Framework 3.5/3.0/2.0 installed",
                    detail: format!(
                        "Windows VM {vm_name} reports legacy .NET Framework ({display_name}) installed (ISM-1655)."
                    ),
                    source: OS_CONFIG_INVENTORY_SOURCE,
                });
            }
        }
    }

    finalize(failed, undecided, observed_any, &gaps, facts)
}

fn vm_os_version_and_eol(snapshot: &Snapshot, parameters: &Parameters) -> Evaluation {
    let mut gaps = snapshot.compute_instances.gaps.clone();
    push_unique_gaps(&mut gaps, &snapshot.osconfig_inventories.gaps);
    let mut facts = gap_facts(OS_CONFIG_INVENTORY_SOURCE, &gaps);
    let mut failed = false;
    let mut undecided = false;
    let vms = running_vms(snapshot);
    let observed_any = !snapshot.compute_instances.items.is_empty()
        || !snapshot.osconfig_inventories.items.is_empty();

    let supported = parameters
        .supported_os_releases
        .as_deref()
        .map(normalize_list_lower)
        .filter(|list| !list.is_empty());
    let unsupported = parameters
        .unsupported_os_releases
        .as_deref()
        .map(normalize_list_lower)
        .filter(|list| !list.is_empty());

    if supported.is_none() {
        undecided = true;
        facts.push(Fact {
            key: "supported-os-catalog-unset".to_owned(),
            label: "Supported OS catalog unset",
            detail: "OPEN_COMPLIANCE_GCP_SUPPORTED_OS_RELEASES is not configured; OS support and N/N-1 release status cannot be decided without an operator catalog.".to_owned(),
            source: OS_CONFIG_INVENTORY_SOURCE,
        });
    }

    for (vm_index, vm) in vms.iter().enumerate() {
        let vm_name = vm["name"].as_str().unwrap_or("unnamed-vm");
        let (vm_zone, ids) = vm_keys(vm);
        let Some(inventory) =
            find_instance_record(&snapshot.osconfig_inventories.items, &vm_zone, &ids)
        else {
            undecided = true;
            facts.push(Fact {
                key: format!("missing-os-inventory-{vm_index}"),
                label: "OS inventory missing",
                detail: format!(
                    "Running VM {vm_name} has no VM Manager OS Config inventory record."
                ),
                source: OS_CONFIG_INVENTORY_SOURCE,
            });
            continue;
        };
        let short = inventory["osInfo"]["shortName"]
            .as_str()
            .unwrap_or_default();
        let version = inventory["osInfo"]["version"].as_str().unwrap_or_default();
        let Some(os_key) = normalize_os_release(short, version) else {
            undecided = true;
            facts.push(Fact {
                key: format!("missing-os-info-{vm_index}"),
                label: "OS release unreadable",
                detail: format!("VM {vm_name} inventory omits osInfo.shortName or osInfo.version."),
                source: OS_CONFIG_INVENTORY_SOURCE,
            });
            continue;
        };
        if unsupported
            .as_ref()
            .is_some_and(|catalog| catalog.contains(&os_key))
        {
            failed = true;
            facts.push(Fact {
                key: format!("unsupported-os-{vm_index}"),
                label: "Unsupported OS release",
                detail: format!(
                    "Running VM {vm_name} runs OS release {os_key}, which is listed as unsupported or older than N-1 (ISM-1407/ISM-1501)."
                ),
                source: OS_CONFIG_INVENTORY_SOURCE,
            });
        } else if !supported
            .as_ref()
            .is_some_and(|catalog| catalog.contains(&os_key))
        {
            undecided = true;
            facts.push(Fact {
                key: format!("unmapped-os-{vm_index}"),
                label: "Unmapped OS release",
                detail: format!(
                    "Running VM {vm_name} runs OS release {os_key}, which is not listed in the operator OS lifecycle catalog."
                ),
                source: OS_CONFIG_INVENTORY_SOURCE,
            });
        }
    }

    finalize(failed, undecided, observed_any, &gaps, facts)
}

fn backupdr_plan_coverage_and_jobs(
    snapshot: &Snapshot,
    parameters: &Parameters,
    now: DateTime<Utc>,
) -> Evaluation {
    let mut gaps = snapshot.backup_plans.gaps.clone();
    push_unique_gaps(&mut gaps, &snapshot.backup_plan_associations.gaps);
    let mut facts = gap_facts(BACKUP_DR_PLAN_SOURCE, &gaps);
    let mut failed = false;
    let mut undecided = false;
    let observed_any = !snapshot.backup_plans.items.is_empty()
        || !snapshot.backup_plan_associations.items.is_empty();

    if snapshot.backup_plan_associations.items.is_empty() && gaps.is_empty() {
        facts.push(Fact {
            key: "no-backup-associations".to_owned(),
            label: "No backup plan associations",
            detail: "No Backup and DR backup plan associations exist in the project.".to_owned(),
            source: BACKUP_DR_PLAN_SOURCE,
        });
        return finalize(false, true, observed_any, &gaps, facts);
    }

    let plans_by_name: BTreeMap<String, &Value> = listed(&snapshot.backup_plans)
        .filter_map(|plan| {
            let key = plan["name"].as_str().and_then(normalize_token_lower)?;
            Some((key, plan))
        })
        .collect();

    let max_age_secs = match parameters.max_backup_age_hours {
        Some(hours) => match hours_to_seconds(i64::from(hours)) {
            Some(secs) => Some(secs),
            None => {
                undecided = true;
                None
            }
        },
        None => None,
    };

    for (assoc_index, assoc) in listed(&snapshot.backup_plan_associations).enumerate() {
        let assoc_name = assoc["name"].as_str().unwrap_or("unnamed-association");
        if assoc["state"]
            .as_str()
            .and_then(normalize_enum_upper)
            .as_deref()
            != Some("ACTIVE")
        {
            failed = true;
            facts.push(Fact {
                key: format!("inactive-association-{assoc_index}"),
                label: "Inactive backup association",
                detail: format!("BackupPlanAssociation {assoc_name} is not ACTIVE."),
                source: BACKUP_DR_PLAN_SOURCE,
            });
        }

        let plan_key = assoc["backupPlan"].as_str().and_then(normalize_token_lower);
        match plan_key.as_ref().and_then(|key| plans_by_name.get(key)) {
            Some(plan) => {
                if plan["state"]
                    .as_str()
                    .and_then(normalize_enum_upper)
                    .as_deref()
                    != Some("ACTIVE")
                {
                    failed = true;
                    facts.push(Fact {
                        key: format!("inactive-plan-{assoc_index}"),
                        label: "Inactive backup plan",
                        detail: format!("BackupPlan referenced by {assoc_name} is not ACTIVE."),
                        source: BACKUP_DR_PLAN_SOURCE,
                    });
                }
                if let Some(min_days) = parameters.min_backup_retention_days {
                    let rules = plan["backupRules"].as_array();
                    if let Some(rules) = rules.filter(|list| !list.is_empty()) {
                        for (rule_index, backup_rule) in rules.iter().enumerate() {
                            let days = backup_rule["backupRetentionDays"].as_i64();
                            if days.is_none_or(|d| d < i64::from(min_days)) {
                                failed = true;
                                facts.push(Fact {
                                    key: format!("short-retention-{assoc_index}-{rule_index}"),
                                    label: "Backup retention below minimum",
                                    detail: format!(
                                        "Backup rule {} on {assoc_name} retains for {:?} days; minimum is {min_days} days.",
                                        backup_rule["ruleId"].as_str().unwrap_or("unnamed"),
                                        days
                                    ),
                                    source: BACKUP_DR_PLAN_SOURCE,
                                });
                            }
                        }
                    } else {
                        failed = true;
                        facts.push(Fact {
                            key: format!("empty-plan-rules-{assoc_index}"),
                            label: "Backup plan has no rules",
                            detail: format!(
                                "BackupPlan referenced by {assoc_name} defines no backupRules."
                            ),
                            source: BACKUP_DR_PLAN_SOURCE,
                        });
                    }
                }
            }
            None => {
                undecided = true;
                facts.push(Fact {
                    key: format!("missing-plan-{assoc_index}"),
                    label: "Referenced backup plan missing",
                    detail: format!(
                        "BackupPlan referenced by association {assoc_name} was not returned by backupPlans.list."
                    ),
                    source: BACKUP_DR_PLAN_SOURCE,
                });
            }
        }

        let rules_info = assoc["rulesConfigInfo"].as_array();
        let Some(rules_info) = rules_info.filter(|list| !list.is_empty()) else {
            undecided = true;
            facts.push(Fact {
                key: format!("missing-rules-config-{assoc_index}"),
                label: "Rule backup status missing",
                detail: format!("Association {assoc_name} reports no rulesConfigInfo entries."),
                source: BACKUP_DR_PLAN_SOURCE,
            });
            continue;
        };

        for (rule_index, info) in rules_info.iter().enumerate() {
            let state = info["lastBackupState"]
                .as_str()
                .and_then(normalize_enum_upper);
            match state.as_deref() {
                Some("FAILED" | "PERMISSION_DENIED") => {
                    failed = true;
                    facts.push(Fact {
                        key: format!("failed-backup-job-{assoc_index}-{rule_index}"),
                        label: "Backup job failed",
                        detail: format!(
                            "Association {assoc_name} rule {} reported lastBackupState {}.",
                            info["ruleId"].as_str().unwrap_or("unnamed"),
                            state.as_deref().unwrap_or("UNKNOWN")
                        ),
                        source: BACKUP_DR_PLAN_SOURCE,
                    });
                }
                Some("SUCCEEDED") => {
                    if let Some(limit_secs) = max_age_secs {
                        match info["lastSuccessfulBackupConsistencyTime"]
                            .as_str()
                            .and_then(|ts| timestamp_relation(ts, now))
                        {
                            Some(TimestampRelation::ElapsedSeconds(elapsed))
                                if elapsed > limit_secs =>
                            {
                                failed = true;
                                facts.push(Fact {
                                    key: format!("overdue-backup-{assoc_index}-{rule_index}"),
                                    label: "Backup exceeds freshness target",
                                    detail: format!(
                                        "Association {assoc_name} latest successful backup is {} hours old, exceeding {} hours.",
                                        elapsed / SECONDS_PER_HOUR,
                                        parameters.max_backup_age_hours.unwrap_or_default()
                                    ),
                                    source: BACKUP_DR_PLAN_SOURCE,
                                });
                            }
                            Some(TimestampRelation::ElapsedSeconds(_)) => {}
                            _ => {
                                undecided = true;
                                facts.push(Fact {
                                    key: format!("invalid-backup-time-{assoc_index}-{rule_index}"),
                                    label: "Backup timestamp unreadable",
                                    detail: format!(
                                        "Association {assoc_name} has a missing or invalid lastSuccessfulBackupConsistencyTime."
                                    ),
                                    source: BACKUP_DR_PLAN_SOURCE,
                                });
                            }
                        }
                    }
                }
                Some("FIRST_BACKUP_PENDING") => {
                    undecided = true;
                    facts.push(Fact {
                        key: format!("first-backup-pending-{assoc_index}-{rule_index}"),
                        label: "First backup pending",
                        detail: format!("Association {assoc_name} is awaiting its first backup."),
                        source: BACKUP_DR_PLAN_SOURCE,
                    });
                }
                _ => {
                    undecided = true;
                    facts.push(Fact {
                        key: format!("unknown-backup-state-{assoc_index}-{rule_index}"),
                        label: "Backup state unknown",
                        detail: format!(
                            "Association {assoc_name} reported an unrecognized lastBackupState."
                        ),
                        source: BACKUP_DR_PLAN_SOURCE,
                    });
                }
            }
        }
    }

    if parameters.min_backup_retention_days.is_none() || parameters.max_backup_age_hours.is_none() {
        undecided = true;
        facts.push(Fact {
            key: "backup-plan-thresholds-unset".to_owned(),
            label: "Backup retention/freshness thresholds unset",
            detail: "Configure both OPEN_COMPLIANCE_GCP_MIN_BACKUP_RETENTION_DAYS and OPEN_COMPLIANCE_GCP_MAX_BACKUP_AGE_HOURS per business criticality (ISM-1511).".to_owned(),
            source: BACKUP_DR_PLAN_SOURCE,
        });
    }

    finalize(failed, undecided, observed_any, &gaps, facts)
}

fn backupdr_restore_operations(
    snapshot: &Snapshot,
    parameters: &Parameters,
    now: DateTime<Utc>,
) -> Evaluation {
    let mut gaps = snapshot.backup_locations.gaps.clone();
    push_unique_gaps(&mut gaps, &snapshot.backup_operations.gaps);
    let mut facts = gap_facts(BACKUP_DR_OPS_SOURCE, &gaps);
    let observed_any =
        !snapshot.backup_locations.items.is_empty() || !snapshot.backup_operations.items.is_empty();

    let Some(interval_days) = parameters.restore_test_interval_days else {
        facts.push(Fact {
            key: "restore-interval-unset".to_owned(),
            label: "Restore test interval unset",
            detail: "OPEN_COMPLIANCE_GCP_RESTORE_TEST_INTERVAL_DAYS is not set; ISM-1515 states no fixed restore-testing interval.".to_owned(),
            source: BACKUP_DR_OPS_SOURCE,
        });
        return finalize(false, true, observed_any, &gaps, facts);
    };
    let Some(window_secs) = days_to_seconds(i64::from(interval_days)) else {
        return finalize(false, true, observed_any, &gaps, facts);
    };

    let mut succeeded: usize = 0;
    let mut failed_ops: usize = 0;
    let mut undecided = false;

    for (index, op) in listed(&snapshot.backup_operations).enumerate() {
        let is_restore = op["metadata"]["verb"]
            .as_str()
            .is_some_and(|v| v.to_ascii_lowercase().contains("restore"))
            || op["metadata"]["@type"]
                .as_str()
                .is_some_and(|t| t.to_ascii_lowercase().contains("restore"));
        if !is_restore {
            continue;
        }
        let ts = op["metadata"]["endTime"]
            .as_str()
            .or_else(|| op["metadata"]["createTime"].as_str());
        let Some(TimestampRelation::ElapsedSeconds(elapsed)) =
            ts.and_then(|raw| timestamp_relation(raw, now))
        else {
            undecided = true;
            facts.push(Fact {
                key: format!("restore-op-time-invalid-{index}"),
                label: "Restore timestamp unreadable",
                detail: format!(
                    "Restore operation {} has a missing or invalid timestamp.",
                    op["name"].as_str().unwrap_or("unnamed")
                ),
                source: BACKUP_DR_OPS_SOURCE,
            });
            continue;
        };
        if elapsed > window_secs {
            continue;
        }
        if op["done"] != Value::Bool(true) {
            continue;
        }
        if !op["error"].is_null() {
            match failed_ops.checked_add(1) {
                Some(next) => failed_ops = next,
                None => undecided = true,
            }
            facts.push(Fact {
                key: format!("restore-op-failed-{index}"),
                label: "Restore operation failed",
                detail: format!(
                    "Backup and DR restore operation {} terminated with an error within the {interval_days}-day interval.",
                    op["name"].as_str().unwrap_or("unnamed")
                ),
                source: BACKUP_DR_OPS_SOURCE,
            });
        } else {
            match succeeded.checked_add(1) {
                Some(next) => succeeded = next,
                None => undecided = true,
            }
        }
    }

    if succeeded > 0 {
        return finalize(false, undecided, observed_any, &gaps, facts);
    }
    if failed_ops > 0 {
        return finalize(true, undecided, observed_any, &gaps, facts);
    }
    facts.push(Fact {
        key: "no-restore-ops-in-window".to_owned(),
        label: "No restore operations observed",
        detail: format!(
            "No completed Backup and DR restore operations were found within the last {interval_days} days (Operations API history retention is bounded)."
        ),
        source: BACKUP_DR_OPS_SOURCE,
    });
    finalize(false, true, observed_any, &gaps, facts)
}

fn backupdr_vault_immutability_lock(
    snapshot: &Snapshot,
    parameters: &Parameters,
    now: DateTime<Utc>,
) -> Evaluation {
    let gaps = snapshot.backup_vaults.gaps.clone();
    let mut facts = gap_facts(BACKUP_DR_VAULT_SOURCE, &gaps);
    let mut failed = false;
    let mut undecided = false;
    let vaults = active_vaults(snapshot);
    let observed_any = !snapshot.backup_vaults.items.is_empty();

    if vaults.is_empty() {
        if gaps.is_empty() {
            facts.push(Fact {
                key: "no-active-vaults".to_owned(),
                label: "No active BackupVaults",
                detail: "No active Backup and DR BackupVaults were found in the project."
                    .to_owned(),
                source: BACKUP_DR_VAULT_SOURCE,
            });
        }
        return finalize(false, true, observed_any, &gaps, facts);
    }

    let min_retention_secs = match parameters.min_backup_retention_days {
        Some(days) => match days_to_seconds(i64::from(days)) {
            Some(secs) => Some(secs),
            None => {
                undecided = true;
                None
            }
        },
        None => None,
    };

    for (index, vault) in vaults.iter().enumerate() {
        let name = vault["name"].as_str().unwrap_or("unnamed vault");
        match vault["backupMinimumEnforcedRetentionDuration"].as_str() {
            None => {
                failed = true;
                facts.push(Fact {
                    key: format!("missing-enforced-retention-{index}"),
                    label: "No minimum enforced retention",
                    detail: format!(
                        "BackupVault {name} has no backupMinimumEnforcedRetentionDuration set."
                    ),
                    source: BACKUP_DR_VAULT_SOURCE,
                });
            }
            Some(raw) => match parse_protobuf_duration_seconds(raw) {
                None => {
                    undecided = true;
                    facts.push(Fact {
                        key: format!("invalid-enforced-retention-{index}"),
                        label: "Unparseable retention duration",
                        detail: format!(
                            "BackupVault {name} has an unparseable backupMinimumEnforcedRetentionDuration ({raw})."
                        ),
                        source: BACKUP_DR_VAULT_SOURCE,
                    });
                }
                Some(0) => {
                    failed = true;
                    facts.push(Fact {
                        key: format!("zero-enforced-retention-{index}"),
                        label: "Zero enforced retention",
                        detail: format!(
                            "BackupVault {name} enforces 0 seconds of retention (ISM-1708)."
                        ),
                        source: BACKUP_DR_VAULT_SOURCE,
                    });
                }
                Some(secs) => {
                    if let Some(min_secs) = min_retention_secs
                        && secs < min_secs
                    {
                        failed = true;
                        facts.push(Fact {
                            key: format!("short-enforced-retention-{index}"),
                            label: "Enforced retention below minimum",
                            detail: format!(
                                "BackupVault {name} enforces {secs}s retention; configured minimum is {min_secs}s."
                            ),
                            source: BACKUP_DR_VAULT_SOURCE,
                        });
                    }
                }
            },
        }

        match vault["effectiveTime"]
            .as_str()
            .filter(|ts| !ts.trim().is_empty())
        {
            None => {
                failed = true;
                facts.push(Fact {
                    key: format!("vault-unlocked-{index}"),
                    label: "BackupVault lock not set",
                    detail: format!(
                        "BackupVault {name} has no effectiveTime lock; administrators can shorten or remove retention (ISM-1708)."
                    ),
                    source: BACKUP_DR_VAULT_SOURCE,
                });
            }
            Some(raw) => match timestamp_relation(raw, now) {
                Some(TimestampRelation::ElapsedSeconds(_)) => {}
                Some(TimestampRelation::FutureSeconds(_)) => {
                    failed = true;
                    facts.push(Fact {
                        key: format!("vault-lock-future-{index}"),
                        label: "BackupVault lock not yet effective",
                        detail: format!(
                            "BackupVault {name} effectiveTime ({raw}) is in the future; lock is not yet irreversible (ISM-1708)."
                        ),
                        source: BACKUP_DR_VAULT_SOURCE,
                    });
                }
                None => {
                    undecided = true;
                    facts.push(Fact {
                        key: format!("vault-lock-invalid-{index}"),
                        label: "Unparseable effectiveTime",
                        detail: format!(
                            "BackupVault {name} has an unparseable effectiveTime ({raw})."
                        ),
                        source: BACKUP_DR_VAULT_SOURCE,
                    });
                }
            },
        }
    }

    finalize(failed, undecided, observed_any, &gaps, facts)
}

fn backupdr_vault_security_and_resilience(
    snapshot: &Snapshot,
    parameters: &Parameters,
) -> Evaluation {
    let gaps = snapshot.backup_vaults.gaps.clone();
    let mut facts = gap_facts(BACKUP_DR_VAULT_SOURCE, &gaps);
    let mut failed = false;
    let mut undecided = false;
    let vaults = active_vaults(snapshot);
    let observed_any = !snapshot.backup_vaults.items.is_empty();

    if vaults.is_empty() {
        if gaps.is_empty() {
            facts.push(Fact {
                key: "no-active-vaults".to_owned(),
                label: "No active BackupVaults",
                detail: "No active Backup and DR BackupVaults were found in the project."
                    .to_owned(),
                source: BACKUP_DR_VAULT_SOURCE,
            });
        }
        return finalize(false, true, observed_any, &gaps, facts);
    }

    let allowed_locations = parameters
        .allowed_backup_vault_locations
        .as_deref()
        .map(normalize_list_lower)
        .filter(|list| !list.is_empty());

    for (index, vault) in vaults.iter().enumerate() {
        let name = vault["name"].as_str().unwrap_or("unnamed vault");
        if vault["accessRestriction"]
            .as_str()
            .and_then(normalize_enum_upper)
            .as_deref()
            == Some("UNRESTRICTED")
        {
            failed = true;
            facts.push(Fact {
                key: format!("vault-unrestricted-{index}"),
                label: "Unrestricted BackupVault",
                detail: format!("BackupVault {name} allows UNRESTRICTED access (ISM-1811)."),
                source: BACKUP_DR_VAULT_SOURCE,
            });
        }
        match vault["backupMinimumEnforcedRetentionDuration"].as_str() {
            None => {
                failed = true;
                facts.push(Fact {
                    key: format!("vault-no-retention-{index}"),
                    label: "No enforced retention",
                    detail: format!(
                        "BackupVault {name} has no backupMinimumEnforcedRetentionDuration."
                    ),
                    source: BACKUP_DR_VAULT_SOURCE,
                });
            }
            Some(raw) => match parse_protobuf_duration_seconds(raw) {
                Some(0) => {
                    failed = true;
                    facts.push(Fact {
                        key: format!("vault-zero-retention-{index}"),
                        label: "Zero enforced retention",
                        detail: format!("BackupVault {name} enforces 0 seconds of retention."),
                        source: BACKUP_DR_VAULT_SOURCE,
                    });
                }
                Some(_) => {}
                None => {
                    undecided = true;
                    facts.push(Fact {
                        key: format!("vault-bad-retention-{index}"),
                        label: "Unparseable retention duration",
                        detail: format!(
                            "BackupVault {name} retention duration could not be parsed."
                        ),
                        source: BACKUP_DR_VAULT_SOURCE,
                    });
                }
            },
        }
        if parameters.require_backup_vault_cmek == Some(true) {
            let has_cmek = vault["encryptionConfig"]["kmsKeyName"]
                .as_str()
                .is_some_and(|key| !key.trim().is_empty());
            if !has_cmek {
                failed = true;
                facts.push(Fact {
                    key: format!("vault-missing-cmek-{index}"),
                    label: "BackupVault missing CMEK",
                    detail: format!(
                        "BackupVault {name} does not configure a Customer-Managed Encryption Key (encryptionConfig.kmsKeyName)."
                    ),
                    source: BACKUP_DR_VAULT_SOURCE,
                });
            }
        }
        if let Some(allowed) = &allowed_locations {
            match resource_location(name) {
                Some(location) if allowed.contains(&location) => {}
                Some(location) => {
                    failed = true;
                    facts.push(Fact {
                        key: format!("vault-disallowed-location-{index}"),
                        label: "BackupVault outside approved locations",
                        detail: format!(
                            "BackupVault {name} is located in {location}, outside allowed vault locations."
                        ),
                        source: BACKUP_DR_VAULT_SOURCE,
                    });
                }
                None => {
                    undecided = true;
                    facts.push(Fact {
                        key: format!("vault-location-unknown-{index}"),
                        label: "BackupVault location unreadable",
                        detail: format!("Could not parse location from BackupVault name {name}."),
                        source: BACKUP_DR_VAULT_SOURCE,
                    });
                }
            }
        }
    }

    if parameters.require_backup_vault_cmek.is_none() || allowed_locations.is_none() {
        undecided = true;
        facts.push(Fact {
            key: "vault-resilience-policy-unset".to_owned(),
            label: "Vault resilience parameters unset",
            detail: "Configure OPEN_COMPLIANCE_GCP_REQUIRE_BACKUP_VAULT_CMEK and OPEN_COMPLIANCE_GCP_ALLOWED_BACKUP_VAULT_LOCATIONS to complete ISM-1811 resilience evaluation.".to_owned(),
            source: BACKUP_DR_VAULT_SOURCE,
        });
    }

    finalize(failed, undecided, observed_any, &gaps, facts)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Tri {
    True,
    False,
    Unknown,
}

impl Tri {
    fn from_bool(value: bool) -> Self {
        if value { Self::True } else { Self::False }
    }

    fn not(self) -> Self {
        match self {
            Self::True => Self::False,
            Self::False => Self::True,
            Self::Unknown => Self::Unknown,
        }
    }

    fn and(self, other: Self) -> Self {
        match (self, other) {
            (Self::False, _) | (_, Self::False) => Self::False,
            (Self::True, Self::True) => Self::True,
            _ => Self::Unknown,
        }
    }

    fn or(self, other: Self) -> Self {
        match (self, other) {
            (Self::True, _) | (_, Self::True) => Self::True,
            (Self::False, Self::False) => Self::False,
            _ => Self::Unknown,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FilterOp {
    Eq,
    Ne,
    Has,
    Ge,
    Gt,
    Le,
    Lt,
    Regex,
    NotRegex,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum FilterToken {
    LParen,
    RParen,
    And,
    Or,
    Not,
    Minus,
    Op(FilterOp),
    Word(String),
    Quoted(String),
}

#[derive(Clone, Debug)]
enum FilterExpr {
    And(Vec<FilterExpr>),
    Or(Vec<FilterExpr>),
    Not(Box<FilterExpr>),
    LogId(String),
    Exists(String),
    Compare {
        field: String,
        op: FilterOp,
        value: String,
    },
    Unknown,
}

struct LogProbe {
    log_id: &'static str,
    log_name_suffix: &'static str,
    resource_type: &'static str,
    channel: Option<&'static str>,
    severity_level: u16,
}

const APP_CONTROL_PROBES: &[LogProbe] = &[
    LogProbe {
        log_id: "windows_event_log",
        log_name_suffix: "windows_event_log",
        resource_type: "gce_instance",
        channel: Some("Microsoft-Windows-CodeIntegrity/Operational"),
        severity_level: 200,
    },
    LogProbe {
        log_id: "windows_event_log",
        log_name_suffix: "windows_event_log",
        resource_type: "gce_instance",
        channel: Some("Microsoft-Windows-AppLocker/EXE and DLL"),
        severity_level: 200,
    },
    LogProbe {
        log_id: "Microsoft-Windows-CodeIntegrity/Operational",
        log_name_suffix: "Microsoft-Windows-CodeIntegrity%2FOperational",
        resource_type: "gce_instance",
        channel: None,
        severity_level: 200,
    },
    LogProbe {
        log_id: "Microsoft-Windows-AppLocker/EXE and DLL",
        log_name_suffix: "Microsoft-Windows-AppLocker%2FEXE%20and%20DLL",
        resource_type: "gce_instance",
        channel: None,
        severity_level: 200,
    },
    LogProbe {
        log_id: "fapolicyd",
        log_name_suffix: "fapolicyd",
        resource_type: "gce_instance",
        channel: None,
        severity_level: 200,
    },
    LogProbe {
        log_id: "auditd",
        log_name_suffix: "auditd",
        resource_type: "gce_instance",
        channel: None,
        severity_level: 200,
    },
];

fn tokenize_log_filter(input: &str) -> Option<Vec<FilterToken>> {
    let chars: Vec<char> = input.chars().collect();
    let mut tokens = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        if chars[i].is_whitespace() {
            i += 1;
            continue;
        }
        match chars[i] {
            '(' => {
                tokens.push(FilterToken::LParen);
                i += 1;
            }
            ')' => {
                tokens.push(FilterToken::RParen);
                i += 1;
            }
            '-' => {
                tokens.push(FilterToken::Minus);
                i += 1;
            }
            ':' => {
                tokens.push(FilterToken::Op(FilterOp::Has));
                i += 1;
            }
            '=' => {
                if chars.get(i + 1) == Some(&'~') {
                    tokens.push(FilterToken::Op(FilterOp::Regex));
                    i += 2;
                } else {
                    tokens.push(FilterToken::Op(FilterOp::Eq));
                    i += 1;
                }
            }
            '!' => match chars.get(i + 1).copied() {
                Some('=') => {
                    tokens.push(FilterToken::Op(FilterOp::Ne));
                    i += 2;
                }
                Some('~') => {
                    tokens.push(FilterToken::Op(FilterOp::NotRegex));
                    i += 2;
                }
                _ => return None,
            },
            '>' => {
                if chars.get(i + 1) == Some(&'=') {
                    tokens.push(FilterToken::Op(FilterOp::Ge));
                    i += 2;
                } else {
                    tokens.push(FilterToken::Op(FilterOp::Gt));
                    i += 1;
                }
            }
            '<' => {
                if chars.get(i + 1) == Some(&'=') {
                    tokens.push(FilterToken::Op(FilterOp::Le));
                    i += 2;
                } else {
                    tokens.push(FilterToken::Op(FilterOp::Lt));
                    i += 1;
                }
            }
            '~' => return None,
            '"' => {
                i += 1;
                let mut value = String::new();
                let mut closed = false;
                while i < chars.len() {
                    match chars[i] {
                        '\\' => {
                            i += 1;
                            if i < chars.len() {
                                value.push(chars[i]);
                                i += 1;
                            } else {
                                return None;
                            }
                        }
                        '"' => {
                            i += 1;
                            closed = true;
                            break;
                        }
                        ch => {
                            value.push(ch);
                            i += 1;
                        }
                    }
                }
                if !closed {
                    return None;
                }
                tokens.push(FilterToken::Quoted(value));
            }
            _ => {
                let start = i;
                while i < chars.len()
                    && !chars[i].is_whitespace()
                    && !matches!(
                        chars[i],
                        '(' | ')' | '"' | '=' | '!' | ':' | '>' | '<' | '~'
                    )
                {
                    i += 1;
                }
                let word: String = chars[start..i].iter().collect();
                match word.as_str() {
                    "AND" => tokens.push(FilterToken::And),
                    "OR" => tokens.push(FilterToken::Or),
                    "NOT" => tokens.push(FilterToken::Not),
                    _ => tokens.push(FilterToken::Word(word)),
                }
            }
        }
    }
    Some(tokens)
}

struct FilterParser {
    tokens: Vec<FilterToken>,
    pos: usize,
    depth: usize,
}

impl FilterParser {
    fn peek(&self) -> Option<&FilterToken> {
        self.tokens.get(self.pos)
    }

    fn peek_next(&self) -> Option<&FilterToken> {
        self.tokens.get(self.pos + 1)
    }

    fn enter(&mut self) -> Option<()> {
        if self.depth >= 64 {
            return None;
        }
        self.depth += 1;
        Some(())
    }

    fn leave(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }

    fn take_value(&mut self) -> Option<(String, bool)> {
        match self.tokens.get(self.pos)? {
            FilterToken::Word(s) => {
                let owned = s.clone();
                self.pos += 1;
                Some((owned, false))
            }
            FilterToken::Quoted(s) => {
                let owned = s.clone();
                self.pos += 1;
                Some((owned, true))
            }
            _ => None,
        }
    }

    // Cloud Logging query language field-existence (`:*`) vs literal quoted `"*"`:
    // Unquoted `field:*` tests explicit field presence (`#missing_fields`); `*` is a special
    // character that must be double-quoted to search for a literal asterisk (`Values and
    // conversions`), so any other unquoted `*` fails closed as unparseable.
    // Reference: https://cloud.google.com/logging/docs/view/logging-query-language#missing_fields
    fn build_comparison(
        field: String,
        op: FilterOp,
        value: String,
        is_quoted: bool,
    ) -> Option<FilterExpr> {
        if !is_quoted && value.contains('*') {
            return if op == FilterOp::Has && value == "*" {
                Some(FilterExpr::Exists(field))
            } else {
                None
            };
        }
        Some(FilterExpr::Compare { field, op, value })
    }

    // Cloud Logging query language Boolean operator precedence (highest to lowest):
    // `NOT` / `-`, then `OR`, then explicit or implicit `AND` (`a AND b OR c` means
    // `a AND (b OR c)`).
    // Reference: https://docs.cloud.google.com/logging/docs/view/logging-query-language#boolean_operators
    fn parse_and(&mut self) -> Option<FilterExpr> {
        self.enter()?;
        let mut items = vec![self.parse_or()?];
        loop {
            match self.peek() {
                Some(FilterToken::And) => {
                    self.pos += 1;
                    items.push(self.parse_or()?);
                }
                Some(
                    FilterToken::Not
                    | FilterToken::Minus
                    | FilterToken::LParen
                    | FilterToken::Word(_)
                    | FilterToken::Quoted(_),
                ) => {
                    items.push(self.parse_or()?);
                }
                _ => break,
            }
        }
        self.leave();
        Some(if items.len() == 1 {
            items.pop()?
        } else {
            FilterExpr::And(items)
        })
    }

    fn parse_or(&mut self) -> Option<FilterExpr> {
        self.enter()?;
        let mut items = vec![self.parse_unary()?];
        while self.peek() == Some(&FilterToken::Or) {
            self.pos += 1;
            items.push(self.parse_unary()?);
        }
        self.leave();
        Some(if items.len() == 1 {
            items.pop()?
        } else {
            FilterExpr::Or(items)
        })
    }

    fn parse_unary(&mut self) -> Option<FilterExpr> {
        self.enter()?;
        let expr = match self.peek() {
            Some(FilterToken::Not | FilterToken::Minus) => {
                self.pos += 1;
                FilterExpr::Not(Box::new(self.parse_unary()?))
            }
            _ => self.parse_primary()?,
        };
        self.leave();
        Some(expr)
    }

    fn parse_primary(&mut self) -> Option<FilterExpr> {
        match self.peek()? {
            FilterToken::LParen => {
                self.pos += 1;
                let expr = self.parse_and()?;
                if self.peek() != Some(&FilterToken::RParen) {
                    return None;
                }
                self.pos += 1;
                Some(expr)
            }
            FilterToken::Word(name) if self.peek_next() == Some(&FilterToken::LParen) => {
                let func_name = name.clone();
                self.pos += 2;
                if func_name.eq_ignore_ascii_case("LOG_ID") {
                    let (arg, _) = self.take_value()?;
                    if self.peek() != Some(&FilterToken::RParen) {
                        return None;
                    }
                    self.pos += 1;
                    Some(FilterExpr::LogId(arg))
                } else {
                    let mut nesting = 1usize;
                    while nesting > 0 {
                        match self.tokens.get(self.pos)? {
                            FilterToken::LParen => nesting += 1,
                            FilterToken::RParen => nesting -= 1,
                            _ => {}
                        }
                        self.pos += 1;
                    }
                    Some(FilterExpr::Unknown)
                }
            }
            FilterToken::Word(_) | FilterToken::Quoted(_) => {
                let (field, field_quoted) = self.take_value()?;
                let next_op = match self.peek() {
                    Some(FilterToken::Op(op)) => Some(*op),
                    _ => None,
                };
                if let Some(op) = next_op {
                    if !field_quoted && field.contains('*') {
                        return None;
                    }
                    self.pos += 1;
                    if self.peek() == Some(&FilterToken::LParen) {
                        self.pos += 1;
                        let expr = self.parse_value_and(&field, op)?;
                        if self.peek() != Some(&FilterToken::RParen) {
                            return None;
                        }
                        self.pos += 1;
                        Some(expr)
                    } else {
                        let (value, is_quoted) = self.take_value()?;
                        Self::build_comparison(field, op, value, is_quoted)
                    }
                } else {
                    Some(FilterExpr::Unknown)
                }
            }
            _ => None,
        }
    }

    // Parenthesized value groups follow the same Cloud Logging precedence (`NOT` > `OR` >
    // explicit/implicit `AND`).
    fn parse_value_and(&mut self, field: &str, op: FilterOp) -> Option<FilterExpr> {
        self.enter()?;
        let mut items = vec![self.parse_value_or(field, op)?];
        loop {
            match self.peek() {
                Some(FilterToken::And) => {
                    self.pos += 1;
                    items.push(self.parse_value_or(field, op)?);
                }
                Some(
                    FilterToken::Not
                    | FilterToken::Minus
                    | FilterToken::LParen
                    | FilterToken::Word(_)
                    | FilterToken::Quoted(_),
                ) => {
                    items.push(self.parse_value_or(field, op)?);
                }
                _ => break,
            }
        }
        self.leave();
        Some(if items.len() == 1 {
            items.pop()?
        } else {
            FilterExpr::And(items)
        })
    }

    fn parse_value_or(&mut self, field: &str, op: FilterOp) -> Option<FilterExpr> {
        self.enter()?;
        let mut items = vec![self.parse_value_unary(field, op)?];
        while self.peek() == Some(&FilterToken::Or) {
            self.pos += 1;
            items.push(self.parse_value_unary(field, op)?);
        }
        self.leave();
        Some(if items.len() == 1 {
            items.pop()?
        } else {
            FilterExpr::Or(items)
        })
    }

    fn parse_value_unary(&mut self, field: &str, op: FilterOp) -> Option<FilterExpr> {
        self.enter()?;
        let expr = match self.peek()? {
            FilterToken::Not | FilterToken::Minus => {
                self.pos += 1;
                FilterExpr::Not(Box::new(self.parse_value_unary(field, op)?))
            }
            FilterToken::LParen => {
                self.pos += 1;
                let inner = self.parse_value_and(field, op)?;
                if self.peek() != Some(&FilterToken::RParen) {
                    return None;
                }
                self.pos += 1;
                inner
            }
            FilterToken::Word(_) | FilterToken::Quoted(_) => {
                let (value, is_quoted) = self.take_value()?;
                Self::build_comparison(field.to_owned(), op, value, is_quoted)?
            }
            _ => return None,
        };
        self.leave();
        Some(expr)
    }
}

fn parse_log_filter(filter: &str) -> Option<FilterExpr> {
    let tokens = tokenize_log_filter(filter)?;
    if tokens.is_empty() {
        return None;
    }
    let mut parser = FilterParser {
        tokens,
        pos: 0,
        depth: 0,
    };
    let expr = parser.parse_and()?;
    (parser.pos == parser.tokens.len()).then_some(expr)
}

fn normalize_log_id(raw: &str) -> String {
    raw.trim()
        .to_ascii_lowercase()
        .replace("%2f", "/")
        .replace("%20", " ")
}

fn parse_cloud_logging_severity(raw: &str) -> Option<u16> {
    let trimmed = raw.trim();
    if let Ok(num) = trimmed.parse::<u16>() {
        return Some(num);
    }
    match trimmed.to_ascii_uppercase().as_str() {
        "DEFAULT" => Some(0),
        "DEBUG" => Some(100),
        "INFO" => Some(200),
        "NOTICE" => Some(300),
        "WARNING" => Some(400),
        "ERROR" => Some(500),
        "CRITICAL" => Some(600),
        "ALERT" => Some(700),
        "EMERGENCY" => Some(800),
        _ => None,
    }
}

enum ProbeFieldValue<'a> {
    LogName {
        log_id: &'a str,
        log_name_suffix: &'a str,
    },
    Str(&'a str),
    Severity(u16),
}

enum ProbeField<'a> {
    /// Explicitly present on this probe (`logName`, `resource.type`, or `jsonPayload.Channel`
    /// when the probe carries an Ops Agent Windows Event Log channel).
    Present(ProbeFieldValue<'a>),
    /// Modeled `LogEntry` field whose comparison value is known (`severity`), but whose explicit
    /// presence (`:*`) stays undecided because real entries may rely on protobuf default values.
    Defaultable(ProbeFieldValue<'a>),
    /// Payload field guaranteed absent on this probe (`protoPayload`, `protoPayload.<path>`, or
    /// `jsonPayload.Channel` when `probe.channel` is `None`).
    Missing,
    /// Unmodeled field (`labels.*`, other `jsonPayload.*`, `resource.labels.*`), defaulted
    /// `LogEntry` field (`httpRequest.*`, `trace`, `operation.*`, `insertId`, `textPayload`,
    /// etc.), or malformed/undefined path.
    Unknown,
}

// Cloud Logging query language field-path and missing-fields rules:
// - `LogEntry` protobuf field names (`logName`, `resource.type`, `severity`, `protoPayload`,
//   `protoPayload.*`) are case-insensitive; `jsonPayload` is a protobuf Struct whose nested keys
//   must preserve letter case (`jsonPayload.Channel` != `jsonPayload.channel`).
// - All comparisons on missing payload fields — including `!=`, `<`, `<=`, `>`, `>=`, `=~`, `!~`,
//   `:`, and `:*` — fail silently (`FALSE`); only Boolean `NOT` / `-` turns `FALSE` into `TRUE`.
// - Unmodeled fields and `LogEntry` defaulted fields stay `Unknown` so the sink reports
//   insufficient evidence rather than passing.
// Reference: https://cloud.google.com/logging/docs/view/logging-query-language#missing_fields
fn lookup_probe_field<'a>(field: &str, probe: &'a LogProbe) -> ProbeField<'a> {
    let trimmed = field.trim();
    if let Some((prefix, rest)) = trimmed.split_once('.')
        && prefix.eq_ignore_ascii_case("jsonpayload")
    {
        return if rest == "Channel" {
            match probe.channel {
                Some(channel) => ProbeField::Present(ProbeFieldValue::Str(channel)),
                None => ProbeField::Missing,
            }
        } else {
            ProbeField::Unknown
        };
    }

    let field_lower = trimmed.to_ascii_lowercase();
    match field_lower.as_str() {
        "logname" => ProbeField::Present(ProbeFieldValue::LogName {
            log_id: probe.log_id,
            log_name_suffix: probe.log_name_suffix,
        }),
        "resource.type" => ProbeField::Present(ProbeFieldValue::Str(probe.resource_type)),
        "severity" => ProbeField::Defaultable(ProbeFieldValue::Severity(probe.severity_level)),
        "protopayload" => ProbeField::Missing,
        name => match name.strip_prefix("protopayload.") {
            Some(rest) if !rest.split('.').any(str::is_empty) && !rest.contains('*') => {
                ProbeField::Missing
            }
            _ => ProbeField::Unknown,
        },
    }
}

fn eval_field_compare(
    field_value: ProbeFieldValue<'_>,
    op: FilterOp,
    value: &str,
    project_id: &str,
) -> Tri {
    match field_value {
        ProbeFieldValue::LogName {
            log_id,
            log_name_suffix,
        } => {
            let full_log_name = format!(
                "projects/{}/logs/{}",
                project_id.to_ascii_lowercase(),
                log_name_suffix
            );
            let decoded_full = normalize_log_id(&full_log_name);
            let decoded_val = normalize_log_id(value);
            let decoded_id = normalize_log_id(log_id);
            match op {
                FilterOp::Eq => Tri::from_bool(decoded_val == decoded_full),
                FilterOp::Ne => Tri::from_bool(decoded_val != decoded_full),
                FilterOp::Has => Tri::from_bool(
                    decoded_full.contains(&decoded_val) || decoded_id.contains(&decoded_val),
                ),
                _ => Tri::Unknown,
            }
        }
        ProbeFieldValue::Str(actual) => {
            let val_lower = value.trim().to_ascii_lowercase();
            let actual_lower = actual.to_ascii_lowercase();
            match op {
                FilterOp::Eq => Tri::from_bool(val_lower == actual_lower),
                FilterOp::Ne => Tri::from_bool(val_lower != actual_lower),
                FilterOp::Has => Tri::from_bool(actual_lower.contains(&val_lower)),
                _ => Tri::Unknown,
            }
        }
        ProbeFieldValue::Severity(actual) => {
            let Some(rhs) = parse_cloud_logging_severity(value) else {
                return Tri::Unknown;
            };
            match op {
                FilterOp::Eq | FilterOp::Has => Tri::from_bool(actual == rhs),
                FilterOp::Ne => Tri::from_bool(actual != rhs),
                FilterOp::Ge => Tri::from_bool(actual >= rhs),
                FilterOp::Gt => Tri::from_bool(actual > rhs),
                FilterOp::Le => Tri::from_bool(actual <= rhs),
                FilterOp::Lt => Tri::from_bool(actual < rhs),
                _ => Tri::Unknown,
            }
        }
    }
}

fn eval_log_filter(expr: &FilterExpr, probe: &LogProbe, project_id: &str) -> Tri {
    match expr {
        FilterExpr::And(items) => items.iter().fold(Tri::True, |acc, item| {
            acc.and(eval_log_filter(item, probe, project_id))
        }),
        FilterExpr::Or(items) => items.iter().fold(Tri::False, |acc, item| {
            acc.or(eval_log_filter(item, probe, project_id))
        }),
        FilterExpr::Not(inner) => eval_log_filter(inner, probe, project_id).not(),
        FilterExpr::Unknown => Tri::Unknown,
        FilterExpr::LogId(raw) => {
            Tri::from_bool(normalize_log_id(raw) == normalize_log_id(probe.log_id))
        }
        FilterExpr::Exists(field) => match lookup_probe_field(field, probe) {
            ProbeField::Present(_) => Tri::True,
            ProbeField::Missing => Tri::False,
            ProbeField::Defaultable(_) | ProbeField::Unknown => Tri::Unknown,
        },
        FilterExpr::Compare { field, op, value } => match lookup_probe_field(field, probe) {
            ProbeField::Present(field_value) | ProbeField::Defaultable(field_value) => {
                eval_field_compare(field_value, *op, value, project_id)
            }
            ProbeField::Missing => Tri::False,
            ProbeField::Unknown => Tri::Unknown,
        },
    }
}

fn is_required_sink(sink: &Value) -> bool {
    sink["name"]
        .as_str()
        .and_then(|name| name.trim().rsplit('/').next())
        .is_some_and(|leaf| leaf.eq_ignore_ascii_case("_required"))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SinkAppControlStatus {
    Routes,
    DoesNotRoute,
    Undecidable,
}

enum ParsedSinkFilter {
    MatchAll,
    Expr(FilterExpr),
    Unparseable,
}

impl ParsedSinkFilter {
    fn eval(&self, probe: &LogProbe, project_id: &str) -> Tri {
        match self {
            Self::MatchAll => Tri::True,
            Self::Expr(expr) => eval_log_filter(expr, probe, project_id),
            Self::Unparseable => Tri::Unknown,
        }
    }
}

fn parse_active_sink_exclusions(sink: &Value) -> Vec<ParsedSinkFilter> {
    let Some(raw_exclusions) = sink.get("exclusions") else {
        return Vec::new();
    };
    if raw_exclusions.is_null() {
        return Vec::new();
    }
    let Some(items) = raw_exclusions.as_array() else {
        return vec![ParsedSinkFilter::Unparseable];
    };
    items
        .iter()
        .filter(|exclusion| exclusion["disabled"] != Value::Bool(true))
        .map(|exclusion| {
            let Some(filter) = exclusion["filter"].as_str() else {
                return ParsedSinkFilter::Unparseable;
            };
            let trimmed = filter.trim();
            if trimmed.is_empty() {
                return ParsedSinkFilter::MatchAll;
            }
            match parse_log_filter(trimmed) {
                Some(expr) => ParsedSinkFilter::Expr(expr),
                None => ParsedSinkFilter::Unparseable,
            }
        })
        .collect()
}

fn sink_display_name(sink: &Value) -> String {
    sink["name"]
        .as_str()
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .unwrap_or("unnamed sink")
        .to_owned()
}

fn evaluate_sink_app_control(sink: &Value, project_id: &str) -> SinkAppControlStatus {
    if sink["disabled"] == Value::Bool(true) || is_required_sink(sink) {
        return SinkAppControlStatus::DoesNotRoute;
    }
    let inclusion = match sink.get("filter") {
        None | Some(Value::Null) => ParsedSinkFilter::MatchAll,
        Some(Value::String(raw)) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                ParsedSinkFilter::MatchAll
            } else {
                match parse_log_filter(trimmed) {
                    Some(expr) => ParsedSinkFilter::Expr(expr),
                    None => ParsedSinkFilter::Unparseable,
                }
            }
        }
        Some(_) => ParsedSinkFilter::Unparseable,
    };

    let exclusions = parse_active_sink_exclusions(sink);
    let mut saw_undecidable = false;
    for probe in APP_CONTROL_PROBES {
        let included = inclusion.eval(probe, project_id);
        let excluded = exclusions.iter().fold(Tri::False, |acc, exclusion| {
            acc.or(exclusion.eval(probe, project_id))
        });
        match included.and(excluded.not()) {
            Tri::True => return SinkAppControlStatus::Routes,
            Tri::False => {}
            Tri::Unknown => saw_undecidable = true,
        }
    }

    if saw_undecidable {
        SinkAppControlStatus::Undecidable
    } else {
        SinkAppControlStatus::DoesNotRoute
    }
}

fn is_app_control_channel(channel: &str) -> bool {
    let lower = channel.to_ascii_lowercase();
    lower.contains("microsoft-windows-codeintegrity")
        || lower.contains("microsoft-windows-applocker")
}

fn entry_matches_app_control_source(entry: &Value) -> bool {
    if let Some(channel) = entry["jsonPayload"]["Channel"]
        .as_str()
        .or_else(|| entry["jsonPayload"]["channel"].as_str())
    {
        return is_app_control_channel(channel);
    }
    let Some(log_name) = entry["logName"].as_str() else {
        return false;
    };
    let lower = log_name.to_ascii_lowercase();
    lower.contains("microsoft-windows-codeintegrity")
        || lower.contains("microsoft-windows-applocker")
        || lower.contains("fapolicyd")
        || lower.contains("auditd")
}

fn extract_windows_event_id(payload: &Value) -> Option<i64> {
    ["EventID", "EventId", "event_id"].iter().find_map(|field| {
        payload[*field].as_i64().or_else(|| {
            payload[*field]
                .as_str()
                .and_then(|s| s.trim().parse::<i64>().ok())
        })
    })
}

/// Microsoft AppLocker allowed-execution event IDs:
/// 8002 (EXE/DLL allowed), 8005 (MSI/Script allowed),
/// 8020 (Packaged app execution allowed), 8023 (Packaged app install allowed).
/// Per Microsoft WDAC documentation, CodeIntegrity/Operational has no allowed-execution event ID:
/// 3076 is an audit-mode block, 3077 is an enforced block, 3089 is signature metadata paired with
/// 3076/3077, and 3099 is policy refresh metadata.
const WINDOWS_APP_CONTROL_ALLOWED_EVENT_IDS: &[i64] = &[8002, 8005, 8020, 8023];

/// Microsoft WDAC and AppLocker blocked (enforced and audit-mode block) event IDs.
const WINDOWS_APP_CONTROL_BLOCKED_EVENT_IDS: &[i64] = &[
    3004, 3033, 3076, 3077, 8003, 8004, 8006, 8007, 8021, 8022, 8024, 8025, 8028, 8029, 8036, 8037,
];

pub(crate) fn classify_app_control_event(entry: &Value) -> (bool, bool) {
    if !entry_matches_app_control_source(entry) {
        return (false, false);
    }
    if let Some(id) = extract_windows_event_id(&entry["jsonPayload"]) {
        let allowed = WINDOWS_APP_CONTROL_ALLOWED_EVENT_IDS.contains(&id);
        let blocked = WINDOWS_APP_CONTROL_BLOCKED_EVENT_IDS.contains(&id);
        return (allowed, blocked);
    }
    let decision = entry["jsonPayload"]["decision"]
        .as_str()
        .or_else(|| entry["jsonPayload"]["action"].as_str())
        .and_then(normalize_token_lower);
    let text_lower = entry["textPayload"]
        .as_str()
        .or_else(|| entry["jsonPayload"]["message"].as_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    let allowed = matches!(decision.as_deref(), Some("allow" | "allowed"))
        || text_lower.contains("dec=allow")
        || text_lower.contains("decision=allow");
    let blocked = matches!(
        decision.as_deref(),
        Some("deny" | "denied" | "block" | "blocked")
    ) || text_lower.contains("dec=deny")
        || text_lower.contains("decision=deny")
        || text_lower.contains("blocked");
    (allowed, blocked)
}

fn cloud_logging_app_control_events(
    snapshot: &Snapshot,
    parameters: &Parameters,
    now: DateTime<Utc>,
) -> Evaluation {
    let mut gaps = snapshot.logging_sinks.gaps.clone();
    push_unique_gaps(&mut gaps, &snapshot.logging_app_control_entries.gaps);
    let mut facts = gap_facts(LOGGING_SOURCE, &gaps);
    let mut failed = false;
    let mut undecided = false;
    let observed_any = !snapshot.logging_sinks.items.is_empty()
        || !snapshot.logging_app_control_entries.items.is_empty();

    if snapshot.logging_sinks.gaps.is_empty() {
        let mut active_sinks = 0usize;
        let mut undecidable_sinks = Vec::new();
        for sink in listed(&snapshot.logging_sinks) {
            match evaluate_sink_app_control(sink, &snapshot.project.id) {
                SinkAppControlStatus::Routes => active_sinks += 1,
                SinkAppControlStatus::Undecidable => {
                    undecidable_sinks.push(sink_display_name(sink));
                }
                SinkAppControlStatus::DoesNotRoute => {}
            }
        }
        if active_sinks == 0 {
            if undecidable_sinks.is_empty() {
                failed = true;
                facts.push(Fact {
                    key: "no-active-app-control-sink".to_owned(),
                    label: "No active log sink for application control",
                    detail: "No enabled non-_Required Cloud Logging sink includes application control logs without excluding them (ISM-1660).".to_owned(),
                    source: LOGGING_SOURCE,
                });
            } else {
                undecided = true;
                for (index, sink_name) in undecidable_sinks.into_iter().enumerate() {
                    facts.push(Fact {
                        key: format!("undecidable-app-control-sink-{index}"),
                        label: "Log sink filter could not be evaluated",
                        detail: format!(
                            "Cloud Logging sink {sink_name} filter or active exclusions could not be parsed or decided for application control logs (ISM-1660)."
                        ),
                        source: LOGGING_SOURCE,
                    });
                }
            }
        }
    }

    let Some(window_hours) = parameters.app_control_log_window_hours else {
        facts.push(Fact {
            key: "app-control-log-window-unset".to_owned(),
            label: "Application control log window unset",
            detail: "OPEN_COMPLIANCE_GCP_APP_CONTROL_LOG_WINDOW_HOURS is not set; ISM-1660 states no fixed recency window.".to_owned(),
            source: LOGGING_SOURCE,
        });
        return finalize(failed, true, observed_any, &gaps, facts);
    };
    let Some(window_secs) = hours_to_seconds(i64::from(window_hours)) else {
        return finalize(failed, true, observed_any, &gaps, facts);
    };
    let Some(window_end) = DateTime::from_timestamp(now.timestamp(), 0) else {
        return finalize(failed, true, observed_any, &gaps, facts);
    };
    let Some(delta) = TimeDelta::try_seconds(window_secs) else {
        return finalize(failed, true, observed_any, &gaps, facts);
    };
    let Some(cutoff) = window_end.checked_sub_signed(delta) else {
        return finalize(failed, true, observed_any, &gaps, facts);
    };

    let mut saw_allowed = false;
    let mut saw_blocked = false;
    let mut entry_time_undecided = false;
    for (index, entry) in listed(&snapshot.logging_app_control_entries).enumerate() {
        let Some(timestamp) = entry["timestamp"]
            .as_str()
            .and_then(|ts| DateTime::parse_from_rfc3339(ts.trim()).ok())
            .map(|ts| ts.with_timezone(&Utc))
        else {
            entry_time_undecided = true;
            facts.push(Fact {
                key: format!("log-entry-time-invalid-{index}"),
                label: "Log entry timestamp unreadable",
                detail: "An application control log entry had a missing or invalid timestamp."
                    .to_owned(),
                source: LOGGING_SOURCE,
            });
            continue;
        };
        if !(cutoff..=window_end).contains(&timestamp) {
            continue;
        }
        let (allowed, blocked) = classify_app_control_event(entry);
        saw_allowed |= allowed;
        saw_blocked |= blocked;
    }

    if snapshot.logging_app_control_entries.gaps.is_empty() && !entry_time_undecided {
        if !saw_allowed && !saw_blocked {
            failed = true;
            facts.push(Fact {
                key: "no-app-control-entries".to_owned(),
                label: "No application control events logged",
                detail: format!(
                    "Zero allowed or blocked application control events were received in Cloud Logging within the last {window_hours} hours (ISM-1660)."
                ),
                source: LOGGING_SOURCE,
            });
        } else if !saw_allowed {
            failed = true;
            facts.push(Fact {
                key: "missing-allowed-app-control-entries".to_owned(),
                label: "Allowed application control events missing",
                detail: format!(
                    "Only blocked application control events were received in the last {window_hours} hours; ISM-1660 requires both allowed and blocked events."
                ),
                source: LOGGING_SOURCE,
            });
        } else if !saw_blocked {
            undecided = true;
            facts.push(Fact {
                key: "missing-blocked-app-control-entries".to_owned(),
                label: "Blocked application control events not observed",
                detail: format!(
                    "Only allowed application control events were received in the last {window_hours} hours; blocked-event ingestion could not be verified without a blocked attempt (ISM-1660)."
                ),
                source: LOGGING_SOURCE,
            });
        }
    }

    finalize(
        failed,
        undecided || entry_time_undecided,
        observed_any,
        &gaps,
        facts,
    )
}

fn storage_bucket_lock_immutability(
    snapshot: &Snapshot,
    parameters: &Parameters,
    now: DateTime<Utc>,
) -> Evaluation {
    let gaps = snapshot.buckets.gaps.clone();
    let mut facts = gap_facts(STORAGE_LOCK_SOURCE, &gaps);
    let mut failed = false;
    let mut undecided = false;
    let observed_any = !snapshot.buckets.items.is_empty();

    let designated = parameters
        .backup_buckets
        .as_deref()
        .map(normalize_list_lower)
        .filter(|list| !list.is_empty());
    let Some(designated) = designated else {
        facts.push(Fact {
            key: "backup-buckets-unset".to_owned(),
            label: "Backup buckets unset",
            detail: "OPEN_COMPLIANCE_GCP_BACKUP_BUCKETS is not configured; Cloud Storage backup buckets must be named explicitly for ISM-1708.".to_owned(),
            source: STORAGE_LOCK_SOURCE,
        });
        return finalize(false, true, observed_any, &gaps, facts);
    };

    let min_retention_secs = match parameters.min_backup_retention_days {
        Some(days) => match days_to_seconds(i64::from(days)) {
            Some(secs) => Some(secs),
            None => {
                undecided = true;
                None
            }
        },
        None => None,
    };

    let buckets_by_name: BTreeMap<String, &Value> = listed(&snapshot.buckets)
        .filter_map(|bucket| {
            let name = bucket["name"].as_str().and_then(normalize_token_lower)?;
            Some((name, bucket))
        })
        .collect();

    for (index, bucket_name) in designated.iter().enumerate() {
        let Some(bucket) = buckets_by_name.get(bucket_name) else {
            undecided = true;
            facts.push(Fact {
                key: format!("backup-bucket-not-found-{index}"),
                label: "Backup bucket not found",
                detail: format!(
                    "Designated backup bucket {bucket_name} was not found in the project."
                ),
                source: STORAGE_LOCK_SOURCE,
            });
            continue;
        };
        let policy = &bucket["retentionPolicy"];
        if !policy.is_object() {
            failed = true;
            facts.push(Fact {
                key: format!("bucket-no-retention-{index}"),
                label: "No bucket retention policy",
                detail: format!(
                    "Backup bucket {bucket_name} has no retentionPolicy configured (ISM-1708)."
                ),
                source: STORAGE_LOCK_SOURCE,
            });
            continue;
        }
        if policy["isLocked"] != Value::Bool(true) {
            failed = true;
            facts.push(Fact {
                key: format!("bucket-unlocked-{index}"),
                label: "Bucket Lock not enabled",
                detail: format!(
                    "Backup bucket {bucket_name} retentionPolicy is not locked (isLocked != true, ISM-1708)."
                ),
                source: STORAGE_LOCK_SOURCE,
            });
        }
        match parse_retention_seconds(&policy["retentionPeriod"]) {
            None => {
                undecided = true;
                facts.push(Fact {
                    key: format!("bucket-bad-retention-{index}"),
                    label: "Unparseable retention period",
                    detail: format!(
                        "Backup bucket {bucket_name} has an unparseable retentionPeriod."
                    ),
                    source: STORAGE_LOCK_SOURCE,
                });
            }
            Some(0) => {
                failed = true;
                facts.push(Fact {
                    key: format!("bucket-zero-retention-{index}"),
                    label: "Zero retention period",
                    detail: format!(
                        "Backup bucket {bucket_name} has a 0-second retentionPeriod (ISM-1708)."
                    ),
                    source: STORAGE_LOCK_SOURCE,
                });
            }
            Some(secs) => {
                if let Some(min_secs) = min_retention_secs
                    && secs < min_secs
                {
                    failed = true;
                    facts.push(Fact {
                        key: format!("bucket-short-retention-{index}"),
                        label: "Retention below minimum",
                        detail: format!(
                            "Backup bucket {bucket_name} retentionPeriod is {secs}s; configured minimum is {min_secs}s."
                        ),
                        source: STORAGE_LOCK_SOURCE,
                    });
                }
            }
        }
        if let Some(raw_time) = policy["effectiveTime"]
            .as_str()
            .filter(|ts| !ts.trim().is_empty())
        {
            match timestamp_relation(raw_time, now) {
                Some(TimestampRelation::ElapsedSeconds(_)) => {}
                Some(TimestampRelation::FutureSeconds(_)) => {
                    failed = true;
                    facts.push(Fact {
                        key: format!("bucket-future-lock-{index}"),
                        label: "Bucket retention effectiveTime in future",
                        detail: format!(
                            "Backup bucket {bucket_name} effectiveTime ({raw_time}) is in the future."
                        ),
                        source: STORAGE_LOCK_SOURCE,
                    });
                }
                None => {
                    undecided = true;
                    facts.push(Fact {
                        key: format!("bucket-invalid-effective-time-{index}"),
                        label: "Unparseable effectiveTime",
                        detail: format!(
                            "Backup bucket {bucket_name} has an unparseable effectiveTime."
                        ),
                        source: STORAGE_LOCK_SOURCE,
                    });
                }
            }
        }
    }

    finalize(failed, undecided, observed_any, &gaps, facts)
}

fn unsupported_online_service_runtimes(snapshot: &Snapshot, parameters: &Parameters) -> Evaluation {
    let mut gaps = snapshot.cloud_functions.gaps.clone();
    push_unique_gaps(&mut gaps, &snapshot.app_engine_services.gaps);
    push_unique_gaps(&mut gaps, &snapshot.app_engine_versions.gaps);
    push_unique_gaps(&mut gaps, &snapshot.gke_clusters.gaps);
    let mut facts = gap_facts(RUNTIMES_SOURCE, &gaps);
    let mut failed = false;
    let mut undecided = false;
    let observed_any = !snapshot.cloud_functions.items.is_empty()
        || !snapshot.app_engine_services.items.is_empty()
        || !snapshot.app_engine_versions.items.is_empty()
        || !snapshot.gke_clusters.items.is_empty();

    let supported = parameters
        .supported_online_service_runtimes
        .as_deref()
        .map(normalize_list_lower)
        .filter(|list| !list.is_empty());
    let unsupported = parameters
        .unsupported_online_service_runtimes
        .as_deref()
        .map(normalize_list_lower)
        .filter(|list| !list.is_empty());

    if supported.is_none() {
        undecided = true;
        facts.push(Fact {
            key: "supported-runtimes-unset".to_owned(),
            label: "Supported runtime catalog unset",
            detail: "OPEN_COMPLIANCE_GCP_SUPPORTED_ONLINE_SERVICE_RUNTIMES is not configured; Google Cloud runtime support cannot be decided without an operator catalog (ISM-1905).".to_owned(),
            source: RUNTIMES_SOURCE,
        });
    }

    let mut judge_runtime = |key_prefix: &str,
                             index: usize,
                             resource_label: &str,
                             keys: Vec<String>| {
        if keys.is_empty() {
            undecided = true;
            facts.push(Fact {
                key: format!("{key_prefix}-missing-{index}"),
                label: "Runtime unreadable",
                detail: format!("{resource_label} did not report a runtime or version."),
                source: RUNTIMES_SOURCE,
            });
            return;
        }
        if unsupported
            .as_ref()
            .is_some_and(|catalog| keys.iter().any(|k| catalog.contains(k)))
        {
            failed = true;
            facts.push(Fact {
                key: format!("{key_prefix}-unsupported-{index}"),
                label: "Unsupported online service runtime",
                detail: format!(
                    "{resource_label} uses unsupported runtime {} (ISM-1905).",
                    keys[0]
                ),
                source: RUNTIMES_SOURCE,
            });
        } else if !supported
            .as_ref()
            .is_some_and(|catalog| keys.iter().any(|k| catalog.contains(k)))
        {
            undecided = true;
            facts.push(Fact {
                key: format!("{key_prefix}-unmapped-{index}"),
                label: "Unmapped online service runtime",
                detail: format!(
                    "{resource_label} uses runtime {}, which is not listed in the operator runtime catalog.",
                    keys[0]
                ),
                source: RUNTIMES_SOURCE,
            });
        }
    };

    for (index, func) in listed(&snapshot.cloud_functions).enumerate() {
        let state = func["state"].as_str().and_then(normalize_enum_upper);
        if matches!(state.as_deref(), Some("DELETING" | "DELETED")) {
            continue;
        }
        let name = func["name"].as_str().unwrap_or("unnamed-function");
        let runtime = func["buildConfig"]["runtime"]
            .as_str()
            .and_then(normalize_token_lower)
            .into_iter()
            .collect();
        judge_runtime("cf", index, &format!("Cloud Function {name}"), runtime);
    }

    for (index, version) in listed(&snapshot.app_engine_versions).enumerate() {
        if version["servingStatus"]
            .as_str()
            .and_then(normalize_enum_upper)
            .as_deref()
            != Some("SERVING")
        {
            continue;
        }
        let id = version["id"]
            .as_str()
            .or_else(|| version["name"].as_str())
            .unwrap_or("unnamed-version");
        let runtime = version["runtime"]
            .as_str()
            .and_then(normalize_token_lower)
            .into_iter()
            .collect();
        judge_runtime("gae", index, &format!("App Engine version {id}"), runtime);
    }

    for (index, cluster) in listed(&snapshot.gke_clusters).enumerate() {
        if cluster["status"]
            .as_str()
            .and_then(normalize_enum_upper)
            .as_deref()
            == Some("STOPPING")
        {
            continue;
        }
        let name = cluster["name"].as_str().unwrap_or("unnamed-cluster");
        let keys = cluster["currentMasterVersion"]
            .as_str()
            .map(normalize_gke_version_keys)
            .unwrap_or_default();
        judge_runtime("gke", index, &format!("GKE cluster {name}"), keys);
        for (pool_index, pool) in cluster["nodePools"]
            .as_array()
            .into_iter()
            .flatten()
            .enumerate()
        {
            if pool["status"]
                .as_str()
                .and_then(normalize_enum_upper)
                .as_deref()
                == Some("STOPPING")
            {
                continue;
            }
            let pool_name = pool["name"].as_str().unwrap_or("unnamed-pool");
            let pool_keys = pool["version"]
                .as_str()
                .map(normalize_gke_version_keys)
                .unwrap_or_default();
            judge_runtime(
                &format!("gke-pool-{index}"),
                pool_index,
                &format!("GKE cluster {name} node pool {pool_name}"),
                pool_keys,
            );
        }
    }

    finalize(failed, undecided, observed_any, &gaps, facts)
}

pub(crate) fn evaluate(
    rule: &RuleIdentity,
    snapshot: &Snapshot,
    parameters: &Parameters,
    now: DateTime<Utc>,
) -> Option<Evaluation> {
    Some(match rule.id {
        id if id == BACKUPDR_VAULT_IAM_CONTROLS.id => {
            backupdr_vault_iam_controls(snapshot, parameters)
        }
        id if id == VM_OS_VULNERABILITY_REMEDIATION_SLA.id => {
            vm_os_vulnerability_remediation_sla(snapshot, now)
        }
        id if id == VULNERABILITY_SCANNING_CADENCE.id => {
            vulnerability_scanning_cadence(snapshot, now)
        }
        id if id == SCC_VULNERABILITY_SLA.id => scc_vulnerability_sla(snapshot, now),
        id if id == OSCONFIG_APP_CONTROL_POLICIES.id => {
            osconfig_app_control_policies(snapshot, parameters)
        }
        id if id == OSCONFIG_WINDOWS_INVENTORY.id => osconfig_windows_inventory(snapshot),
        id if id == VM_OS_VERSION_AND_EOL.id => vm_os_version_and_eol(snapshot, parameters),
        id if id == BACKUPDR_PLAN_COVERAGE_AND_JOBS.id => {
            backupdr_plan_coverage_and_jobs(snapshot, parameters, now)
        }
        id if id == BACKUPDR_RESTORE_OPERATIONS.id => {
            backupdr_restore_operations(snapshot, parameters, now)
        }
        id if id == BACKUPDR_VAULT_IMMUTABILITY_LOCK.id => {
            backupdr_vault_immutability_lock(snapshot, parameters, now)
        }
        id if id == BACKUPDR_VAULT_SECURITY_AND_RESILIENCE.id => {
            backupdr_vault_security_and_resilience(snapshot, parameters)
        }
        id if id == CLOUD_LOGGING_APP_CONTROL_EVENTS.id => {
            cloud_logging_app_control_events(snapshot, parameters, now)
        }
        id if id == STORAGE_BUCKET_LOCK_IMMUTABILITY.id => {
            storage_bucket_lock_immutability(snapshot, parameters, now)
        }
        id if id == UNSUPPORTED_ONLINE_SERVICE_RUNTIMES.id => {
            unsupported_online_service_runtimes(snapshot, parameters)
        }
        _ => return None,
    })
}

#[cfg(test)]
mod tests;
