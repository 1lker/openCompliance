//! Essential Eight tests on Google Cloud (18 rules, ranked by ISM controls covered).
//!
//! Each rule evaluates a project's [`Snapshot`] against ISM-sourced constants from
//! [`super::essential_eight_constants`], per-workspace [`test_settings::Settings`], and (for OS
//! and managed-runtime EOL checks) the shipped [`lifecycle_catalog`]. Where the ISM specifies no
//! numeric threshold or organizational allowlist, the workspace setting starts unset (`default:
//! None`) and the rule returns `insufficient_evidence` unless an unambiguous structural failure
//! is observed.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::PgConnection;

use super::{
    collect::{InheritedPolicy, Project, Snapshot, resources::Resources},
    essential_eight_constants::{
        CRITICAL_OR_EXPLOITED_REMEDIATION_HOURS, DAILY_SCAN_INTERVAL_HOURS,
        DAILY_WEB_SCANNER_MAX_INTERVAL_DAYS, FORTNIGHTLY_SCAN_INTERVAL_DAYS,
        ONE_MONTH_REMEDIATION_DAYS, SECONDS_PER_HOUR, TWO_WEEKS_REMEDIATION_DAYS,
        TimestampRelation, days_to_seconds, extract_os_policy_assignment_id, extract_zone,
        hours_to_seconds, log_window_bounds, normalize_enum_upper, normalize_gke_version_keys,
        normalize_iam_principal, normalize_os_release, normalize_token_lower,
        parse_protobuf_duration_seconds, parse_retention_seconds, resource_location,
        timestamp_relation, valid_gcp_iam_principal, valid_gcp_location_id,
        valid_gcp_runtime_override_entry, valid_gcp_vm_currency_override_entry,
        valid_gcp_vm_override_entry, valid_gcs_bucket_name, valid_os_policy_assignment_id_or_path,
    },
    rules::{
        COLLECTOR_VERSION, Evaluation, FOLDER_POLICY_PERMISSION, Fact,
        ORGANIZATION_POLICY_PERMISSION, RuleEvaluation, coverage, gap_facts, listed, rule,
    },
    security_operations::enabled_vulnerability_scanners,
    source::SourceError,
};
use crate::{
    connector_contract::{
        CheckResult, Collection, CollectionRun, Coverage, CoverageReason, Observation, Outcome,
        RuleIdentity, Target,
        catalog::{CatalogRule, RuleVersion},
        portable::{Judge, Judged},
    },
    lifecycle_catalog::{
        self, CurrencyDecision, CurrencyProvenance, CurrencyStatus, DecisionProvenance,
        LifecycleDecision, ReleaseCurrency, SupportStatus,
    },
    test_settings::{
        self, Bounds, Control, Kind, MAX_DAYS, Parameter, ParameterInput,
        RELEASE_CURRENCY_OVERRIDES_KEY, RuleParameterInput, RuleParameters,
        SUPPORT_DATE_OVERRIDES_KEY, Settings, State, Value as SettingValue,
    },
};

mod log_sinks_and_alerts;
mod log_storage_protection;
mod threat_triage;

pub use log_sinks_and_alerts::{
    CATALOG_LOGGING_SINKS_AND_ALERTS, LOG_ALERT_POLICIES, LOGGING_SINKS_AND_ALERTS,
    SIEM_SINK_DESTINATIONS,
};

pub use log_storage_protection::{
    APPROVED_LOG_ADMIN_PRINCIPALS, CATALOG_LOGGING_BUCKET_AND_SINK_IMMUTABILITY, LOG_BUCKETS,
    LOGGING_BUCKET_AND_SINK_IMMUTABILITY, MIN_LOG_RETENTION_DAYS,
};

pub use threat_triage::{
    CATALOG_SCC_THREAT_FINDINGS_TRIAGED, CRITICAL_TRIAGE_SLA_HOURS, HIGH_TRIAGE_SLA_HOURS,
    LOW_TRIAGE_SLA_HOURS, MEDIUM_TRIAGE_SLA_HOURS, SCC_THREAT_FINDINGS_TRIAGED, THREAT_SEVERITIES,
    TRIAGE_MIN_SEVERITY,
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
// Rule identities (14 rules, ranked by ISM controls covered; 10 bumped @1 -> @2)
// =========================================================================

pub const BACKUPDR_VAULT_IAM_CONTROLS_V1: RuleIdentity = rule(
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

pub const BACKUPDR_VAULT_IAM_CONTROLS: RuleIdentity = rule(
    "google-cloud.backupdr-vault-iam-controls",
    "google-cloud.backupdr-vault-iam-controls@2",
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
    &[
        "securitycenter.findings.list",
        "securitycentermanagement.securityCenterServices.list",
    ],
    "gcp-scc-vulnerability-sla",
    "Security Command Center fixable application vulnerabilities are remediated within Essential Eight SLAs",
    "No active, unmuted, fixable vulnerability finding in Security Command Center v2 exceeds 48 hours when critical or exploited, 14 days for non-critical online services, or 30 days for internal applications.",
);

pub const OSCONFIG_APP_CONTROL_POLICIES_V1: RuleIdentity = rule(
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

pub const OSCONFIG_APP_CONTROL_POLICIES: RuleIdentity = rule(
    "google-cloud.osconfig-app-control-policies",
    "google-cloud.osconfig-app-control-policies@2",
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
    "No running Compute Engine VM reports standalone Internet Explorer 11 or .NET Framework 3.5 (including 2.0 and 3.0) in its VM Manager OS Config inventory, which does not list Windows features.",
);

pub const VM_OS_VERSION_AND_EOL_V1: RuleIdentity = rule(
    "google-cloud.vm-os-version-and-eol",
    "google-cloud.vm-os-version-and-eol@1",
    &["compute.instances.list", "osconfig.inventories.list"],
    "gcp-vm-os-version-and-eol",
    "Compute Engine VMs run supported latest or previous operating system releases",
    "Every running Compute Engine VM reports an OS Config inventory matching the operator-configured catalog of vendor-supported N / N-1 operating system releases.",
);

pub const VM_OS_VERSION_AND_EOL: RuleIdentity = rule(
    "google-cloud.vm-os-version-and-eol",
    "google-cloud.vm-os-version-and-eol@2",
    &["compute.instances.list", "osconfig.inventories.list"],
    "gcp-vm-os-version-and-eol",
    "Compute Engine VMs run vendor-supported operating system releases",
    "Every running Compute Engine VM reports an OS Config inventory whose operating system release is within its vendor end-of-support date in the shipped lifecycle catalog or workspace overrides.",
);

pub const VM_OS_RELEASE_CURRENCY: RuleIdentity = rule(
    "google-cloud.vm-os-release-currency",
    "google-cloud.vm-os-release-currency@1",
    &["compute.instances.list", "osconfig.inventories.list"],
    "gcp-vm-os-release-currency",
    "Compute Engine VMs run latest or previous operating system releases",
    "Every running Compute Engine VM reports an OS Config inventory matching the latest or previous (N or N-1) operating system release in the shipped lifecycle catalog or workspace release-currency overrides.",
);

pub const BACKUPDR_PLAN_COVERAGE_AND_JOBS_V1: RuleIdentity = rule(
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

pub const BACKUPDR_PLAN_COVERAGE_AND_JOBS: RuleIdentity = rule(
    "google-cloud.backupdr-plan-coverage-and-jobs",
    "google-cloud.backupdr-plan-coverage-and-jobs@2",
    &[
        "backupdr.backupPlans.list",
        "backupdr.backupPlanAssociations.list",
    ],
    "gcp-backupdr-plan-coverage-and-jobs",
    "Backup and DR backup plans and associations succeed and meet retention and freshness targets",
    "Every Backup and DR plan association is active, references an active plan meeting the operator minimum retention days, and reports successful backups within the operator maximum backup age.",
);

pub const BACKUPDR_RESTORE_OPERATIONS_V1: RuleIdentity = rule(
    "google-cloud.backupdr-restore-operations",
    "google-cloud.backupdr-restore-operations@1",
    &["backupdr.locations.list", "backupdr.operations.list"],
    "gcp-backupdr-restore-operations",
    "Backup and DR restore operations succeed within the restore-testing interval",
    "At least one completed Backup and DR restore operation succeeded without error within the operator-configured restore-testing interval.",
);

pub const BACKUPDR_RESTORE_OPERATIONS: RuleIdentity = rule(
    "google-cloud.backupdr-restore-operations",
    "google-cloud.backupdr-restore-operations@2",
    &["backupdr.locations.list", "backupdr.operations.list"],
    "gcp-backupdr-restore-operations",
    "Backup and DR restore operations succeed within the restore-testing interval",
    "At least one completed Backup and DR restore operation succeeded without error within the operator-configured restore-testing interval.",
);

pub const BACKUPDR_VAULT_IMMUTABILITY_LOCK_V1: RuleIdentity = rule(
    "google-cloud.backupdr-vault-immutability-lock",
    "google-cloud.backupdr-vault-immutability-lock@1",
    &["backupdr.backupVaults.list"],
    "gcp-backupdr-vault-immutability-lock",
    "Backup and DR vaults enforce irreversible immutability locks",
    "Every active Backup and DR BackupVault has a non-zero minimum enforced retention duration with an effectiveTime lock already in force.",
);

pub const BACKUPDR_VAULT_IMMUTABILITY_LOCK: RuleIdentity = rule(
    "google-cloud.backupdr-vault-immutability-lock",
    "google-cloud.backupdr-vault-immutability-lock@2",
    &["backupdr.backupVaults.list"],
    "gcp-backupdr-vault-immutability-lock",
    "Backup and DR vaults enforce irreversible immutability locks",
    "Every active Backup and DR BackupVault has a minimum enforced retention duration meeting the workspace minimum with an effectiveTime lock already in force.",
);

pub const BACKUPDR_VAULT_SECURITY_AND_RESILIENCE_V1: RuleIdentity = rule(
    "google-cloud.backupdr-vault-security-and-resilience",
    "google-cloud.backupdr-vault-security-and-resilience@1",
    &["backupdr.backupVaults.list"],
    "gcp-backupdr-vault-security-and-resilience",
    "Backup and DR vaults meet security, encryption, and resilience requirements",
    "Every active Backup and DR BackupVault restricts access, enforces non-zero retention, and meets operator CMEK encryption and approved location resilience policies.",
);

pub const BACKUPDR_VAULT_SECURITY_AND_RESILIENCE: RuleIdentity = rule(
    "google-cloud.backupdr-vault-security-and-resilience",
    "google-cloud.backupdr-vault-security-and-resilience@2",
    &["backupdr.backupVaults.list"],
    "gcp-backupdr-vault-security-and-resilience",
    "Backup and DR vaults meet security, encryption, and resilience requirements",
    "Every active Backup and DR BackupVault restricts access, enforces non-zero retention, and meets operator CMEK encryption and approved location resilience policies.",
);

pub const CLOUD_LOGGING_APP_CONTROL_EVENTS_V1: RuleIdentity = rule(
    "google-cloud.cloud-logging-app-control-events",
    "google-cloud.cloud-logging-app-control-events@1",
    &["logging.logEntries.list", "logging.sinks.list"],
    "gcp-cloud-logging-app-control-events",
    "Cloud Logging centrally collects allowed and blocked application control events",
    "At least one enabled non-_Required Cloud Logging sink includes application control logs without excluding them, and both allowed and blocked application control events were ingested within the operator lookback window.",
);

pub const CLOUD_LOGGING_APP_CONTROL_EVENTS: RuleIdentity = rule(
    "google-cloud.cloud-logging-app-control-events",
    "google-cloud.cloud-logging-app-control-events@2",
    &["logging.logEntries.list", "logging.sinks.list"],
    "gcp-cloud-logging-app-control-events",
    "Cloud Logging centrally collects allowed and blocked application control events",
    "At least one enabled non-_Required Cloud Logging sink includes application control logs without excluding them, and both allowed and blocked application control events were ingested within the operator lookback window.",
);

pub const STORAGE_BUCKET_LOCK_IMMUTABILITY_V1: RuleIdentity = rule(
    "google-cloud.storage-bucket-lock-immutability",
    "google-cloud.storage-bucket-lock-immutability@1",
    &["storage.buckets.list"],
    "gcp-storage-bucket-lock-immutability",
    "Designated backup Cloud Storage buckets enforce irreversible Bucket Lock",
    "Every operator-designated backup Cloud Storage bucket has a locked, non-zero retention policy in force.",
);

pub const STORAGE_BUCKET_LOCK_IMMUTABILITY: RuleIdentity = rule(
    "google-cloud.storage-bucket-lock-immutability",
    "google-cloud.storage-bucket-lock-immutability@2",
    &["storage.buckets.list"],
    "gcp-storage-bucket-lock-immutability",
    "Designated backup Cloud Storage buckets enforce irreversible Bucket Lock",
    "Every operator-designated backup Cloud Storage bucket has a locked retention policy in force meeting the workspace minimum retention period.",
);

pub const UNSUPPORTED_ONLINE_SERVICE_RUNTIMES_V1: RuleIdentity = rule(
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

pub const UNSUPPORTED_ONLINE_SERVICE_RUNTIMES: RuleIdentity = rule(
    "google-cloud.unsupported-online-service-runtimes",
    "google-cloud.unsupported-online-service-runtimes@2",
    &[
        "cloudfunctions.functions.list",
        "appengine.services.list",
        "appengine.versions.list",
        "container.clusters.list",
    ],
    "gcp-unsupported-online-service-runtimes",
    "Managed Google Cloud online services use supported runtimes and Kubernetes versions",
    "Every active Cloud Function v2, serving App Engine version, and GKE cluster uses a runtime or version within its vendor end-of-support date in the shipped lifecycle catalog or workspace overrides.",
);

pub const V1_RULES: [RuleIdentity; 10] = [
    BACKUPDR_VAULT_IAM_CONTROLS_V1,
    OSCONFIG_APP_CONTROL_POLICIES_V1,
    VM_OS_VERSION_AND_EOL_V1,
    BACKUPDR_PLAN_COVERAGE_AND_JOBS_V1,
    BACKUPDR_RESTORE_OPERATIONS_V1,
    BACKUPDR_VAULT_IMMUTABILITY_LOCK_V1,
    BACKUPDR_VAULT_SECURITY_AND_RESILIENCE_V1,
    CLOUD_LOGGING_APP_CONTROL_EVENTS_V1,
    STORAGE_BUCKET_LOCK_IMMUTABILITY_V1,
    UNSUPPORTED_ONLINE_SERVICE_RUNTIMES_V1,
];

// =========================================================================
// Catalog definitions (exported individually for test_catalog.rs)
// =========================================================================

pub const CATALOG_BACKUPDR_VAULT_IAM_CONTROLS: CatalogRule = CatalogRule {
    rule: BACKUPDR_VAULT_IAM_CONTROLS,
    resource_scope: "Backup and DR BackupVaults and project (plus inherited folder and organization) IAM allow policies in each Google Cloud project the connector reads.",
    how_to_fix: "Recreate any UNRESTRICTED BackupVault with restricted access, remove non-backup principals from Backup and DR and basic Owner/Editor/Viewer roles on vault host projects, and list approved backup administrator principals on this test's Settings page.",
    versions: &[
        RuleVersion {
            version: BACKUPDR_VAULT_IAM_CONTROLS.version,
            checks: "Lists active Backup and DR BackupVaults and inspects project (and inherited folder/organization) IAM allow policies for Backup and DR access, restore, modify/delete, and broad basic roles against the approved backup admin principals setting. With a list of projects inherited policies are not read, and the result says so.",
            passes_when: "At least one active BackupVault exists, no vault sets accessRestriction to UNRESTRICTED, the approved backup admin principals setting is configured, and every principal holding a backup or broad project role (other than the Google Backup and DR service agent) is in that allowlist. Not applicable when the project has no active BackupVault (earlier releases recorded this as insufficient evidence).",
            fails_when: "Any active BackupVault sets accessRestriction to UNRESTRICTED, any public member holds a backup or broad role, or a principal outside the approved backup admin principals setting (including any non-service-agent principal when confirmed none) holds a backup access, restore, modify/delete, or basic role.",
            insufficient_when: "Approved backup admin principals is unset (with no unconditional failure), the Backup and DR or Resource Manager API is disabled or unreadable, or a listing reports unreachable locations or incomplete pagination.",
            ..RuleVersion::BASE
        },
        RuleVersion {
            version: BACKUPDR_VAULT_IAM_CONTROLS_V1.version,
            checks: "Lists active Backup and DR BackupVaults and inspects project (and inherited folder/organization) IAM allow policies for Backup and DR access, restore, modify/delete, and broad basic roles. With a list of projects inherited policies are not read, and the result says so.",
            passes_when: "At least one active BackupVault exists, no vault sets accessRestriction to UNRESTRICTED, and every principal holding a backup or broad project role (other than the Google Backup and DR service agent) is listed in the approved backup administrator principals parameter.",
            fails_when: "Any active BackupVault sets accessRestriction to UNRESTRICTED, any public member holds a backup or broad role, or a principal outside the approved backup administrator list holds a backup access, restore, modify/delete, or basic role.",
            insufficient_when: "The approved backup administrator principals parameter is unset (with no unconditional failure), no active BackupVault exists in the project, the Backup and DR or Resource Manager API is disabled or unreadable, or a listing reports unreachable locations or incomplete pagination.",
            ..RuleVersion::BASE
        },
    ],
};

pub const CATALOG_VM_OS_VULNERABILITY_REMEDIATION_SLA: CatalogRule = CatalogRule {
    rule: VM_OS_VULNERABILITY_REMEDIATION_SLA,
    resource_scope: "Running Compute Engine virtual machines and their VM Manager OS Config vulnerability reports in each Google Cloud project the connector reads.",
    how_to_fix: "Enable VM Manager OS Config on running Compute Engine VMs and patch critical OS vulnerabilities within 48 hours, non-critical vulnerabilities on internet-facing VMs within 14 days, and non-critical vulnerabilities on internal VMs within 30 days.",
    versions: &[RuleVersion {
        version: VM_OS_VULNERABILITY_REMEDIATION_SLA.version,
        checks: "Reads running Compute Engine VMs and their zone-scoped OS Config VulnerabilityReports, checking upgradable OS CVEs against Essential Eight remediation SLAs: 48 hours for critical (ISM-1877, ISM-1696), 14 days for non-critical on internet-facing VMs (ISM-1694), and 30 days for non-critical on internal VMs (ISM-1695, ISM-1902).",
        passes_when: "Every running Compute Engine VM has an OS Config vulnerability report with zero overdue upgradable OS vulnerabilities. Not applicable when the project runs no Compute Engine VM (earlier releases recorded this as a pass).",
        fails_when: "Any running Compute Engine VM has an upgradable OS vulnerability exceeding its Essential Eight SLA.",
        insufficient_when: "Any running VM lacks an OS Config vulnerability report, a vulnerability severity or timestamp cannot be mapped/parsed, or Compute Engine / OS Config APIs are disabled or unreadable. A VM whose status Google does not state counts as running.",
        ..RuleVersion::BASE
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
        insufficient_when: "A running VM lacks a vulnerability report, no scanner targets or active container scanning services exist in the project, or a required Google Cloud API is disabled or unreadable. A VM whose status Google does not state counts as running.",
        ..RuleVersion::BASE
    }],
};

pub const CATALOG_SCC_VULNERABILITY_SLA: CatalogRule = CatalogRule {
    rule: SCC_VULNERABILITY_SLA,
    resource_scope: "Active, unmuted vulnerability findings in Security Command Center v2 for each Google Cloud project.",
    how_to_fix: "Enable Security Command Center vulnerability detectors and remediate active non-CVE and fixable CVE findings within 48 hours when critical or exploited, 14 days for non-critical online services, and 30 days for internal applications.",
    versions: &[RuleVersion {
        version: SCC_VULNERABILITY_SLA.version,
        checks: "Lists active, unmuted VULNERABILITY findings in Security Command Center v2 (non-CVE vulnerability findings and CVE findings with an available fix) and evaluates finding age against 48 hours for critical/exploited findings (ISM-1876), 14 days for non-critical online services (ISM-1690), and 30 days for internal applications (ISM-1693).",
        passes_when: "A vulnerability scanner of Security Command Center is on or has reported a finding, the findings are readable in full and zero active, unmuted non-CVE or fixable CVE vulnerability findings exceed their Essential Eight SLA.",
        fails_when: "Any active, unmuted non-CVE or fixable CVE vulnerability finding exceeds its Essential Eight SLA.",
        insufficient_when: "Security Command Center v2 is disabled or unreadable, no vulnerability scanner (Web Security Scanner, VM Manager, Vulnerability Assessment or Notebook Security Scanner) is on and none has reported a finding, pagination is incomplete, or a finding lacks parseable severity or timestamp fields.",
        ..RuleVersion::BASE
    }],
};

pub const CATALOG_OSCONFIG_APP_CONTROL_POLICIES: CatalogRule = CatalogRule {
    rule: OSCONFIG_APP_CONTROL_POLICIES,
    resource_scope: "Running Compute Engine VMs and VM Manager OS Policy Assignments and compliance reports in each Google Cloud project.",
    how_to_fix: "Deploy an enforcing VM Manager OS Policy Assignment for host application control (such as WDAC, AppLocker, or fapolicyd), configure the designated assignment IDs on this test's Settings page, and remediate non-compliant VMs.",
    versions: &[
        RuleVersion {
            version: OSCONFIG_APP_CONTROL_POLICIES.version,
            checks: "Verifies that every running Compute Engine VM reports COMPLIANT for an application control VM Manager OS Policy Assignment listed on this test's Settings page (ISM-1490, ISM-1656).",
            passes_when: "At least one application control OS Policy Assignment ID is configured on this test's Settings page and every running Compute Engine VM has a COMPLIANT assignment report. Not applicable when the project runs no Compute Engine VM (earlier releases recorded this as a pass).",
            fails_when: "Any running Compute Engine VM reports NON_COMPLIANT or lacks a report for a designated assignment present in its zone.",
            insufficient_when: "Application control OS Policy Assignment IDs is unset or confirmed none, the OS Config agent is not reporting on a VM, compliance state is UNKNOWN, or Compute / OS Config APIs are disabled or unreadable. A VM whose status Google does not state counts as running.",
            ..RuleVersion::BASE
        },
        RuleVersion {
            version: OSCONFIG_APP_CONTROL_POLICIES_V1.version,
            checks: "Verifies that every running Compute Engine VM reports COMPLIANT for an operator-designated application control VM Manager OS Policy Assignment (ISM-1490, ISM-1656).",
            passes_when: "Application control OS Policy Assignment IDs are configured and every running Compute Engine VM has a COMPLIANT assignment report, or the project has no running VMs.",
            fails_when: "Any running Compute Engine VM reports NON_COMPLIANT or lacks a report for a designated assignment present in its zone.",
            insufficient_when: "No application control OS Policy Assignment IDs are configured, the OS Config agent is not reporting on a VM, compliance state is UNKNOWN, or Compute / OS Config APIs are disabled or unreadable.",
            ..RuleVersion::BASE
        },
    ],
};

pub const CATALOG_OSCONFIG_WINDOWS_INVENTORY: CatalogRule = CatalogRule {
    rule: OSCONFIG_WINDOWS_INVENTORY,
    resource_scope: "Full VM Manager OS Config inventories of running Windows Compute Engine VMs in each Google Cloud project.",
    how_to_fix: "Disable or remove standalone Internet Explorer 11 and .NET Framework 3.5 (including 2.0 and 3.0) on all Windows Compute Engine VMs and ensure VM Manager OS Inventory is enabled. VM Manager does not list Windows features, so for each Windows VM also add the output of Get-WindowsOptionalFeature -Online as evidence on the related control, to show that both programs are off.",
    versions: &[RuleVersion {
        version: OSCONFIG_WINDOWS_INVENTORY.version,
        checks: "Reads full VM Manager OS Config inventories for running Compute Engine VMs and inspects Windows installed applications for standalone Internet Explorer 11 (ISM-1654) and .NET Framework 3.5 / 3.0 / 2.0 (ISM-1655).",
        passes_when: "Every running Compute Engine VM reports an OS Config inventory that names its operating system, and none runs Windows. Not applicable when the project runs no Compute Engine VM (earlier releases recorded this as a pass).",
        fails_when: "Any running Windows Compute Engine VM reports standalone Internet Explorer 11 or .NET Framework 3.5 / 3.0 / 2.0 installed.",
        insufficient_when: "Any running VM lacks a full OS Config inventory record or its inventory does not state the operating system, a running VM runs Windows without either program among its installed applications (the inventory does not list Windows features), or Compute Engine / OS Config APIs are disabled or unreadable. A VM whose status Google does not state counts as running. For each Windows VM, add the output of Get-WindowsOptionalFeature -Online as evidence on the related control, to show that both programs are off.",
        ..RuleVersion::BASE
    }],
};

pub const CATALOG_VM_OS_VERSION_AND_EOL: CatalogRule = CatalogRule {
    rule: VM_OS_VERSION_AND_EOL,
    resource_scope: "VM Manager OS Config OS release inventories and boot-disk licences of running Compute Engine VMs in each Google Cloud project.",
    how_to_fix: "Upgrade or replace Compute Engine VMs running operating systems past their vendor end-of-support date, enable VM Manager OS Inventory on running VMs, or configure per-workspace support-date overrides on this test's Settings page for extended support agreements.",
    versions: &[
        RuleVersion {
            version: VM_OS_VERSION_AND_EOL.version,
            checks: "Evaluates each running Compute Engine VM's OS Config osInfo release (<shortName>:<version>) and boot-disk licences against the shipped vendor lifecycle catalog and optional per-workspace support-date overrides on this test's Settings page, recording which source decided each VM (ISM-1501).",
            passes_when: "Every running Compute Engine VM has an OS Config inventory whose release is on or before its end-of-support date as of the run date. Not applicable when the project runs no Compute Engine VM (earlier releases recorded this as a pass).",
            fails_when: "Any running Compute Engine VM runs an operating system whose end-of-support date is earlier than the run date.",
            insufficient_when: "Any running VM lacks an OS Config inventory, has unreadable osInfo, runs an OS with no published vendor end-of-support date (unless overridden), runs an unmapped OS release, or Compute / OS Config APIs are disabled or unreadable. A VM whose status Google does not state counts as running.",
            ..RuleVersion::BASE
        },
        RuleVersion {
            version: VM_OS_VERSION_AND_EOL_V1.version,
            checks: "Compares each running Compute Engine VM's OS Config osInfo release (<shortName>:<version>) against the operator-configured supported N / N-1 and unsupported OS lifecycle catalogs (ISM-1407, ISM-1501).",
            passes_when: "A supported OS release catalog is configured and every running Compute Engine VM matches a supported release (and none matches an unsupported release).",
            fails_when: "Any running Compute Engine VM runs an OS release listed in the unsupported catalog.",
            insufficient_when: "The OS lifecycle catalog is unset, any running VM lacks an OS Config inventory or runs an unmapped OS release, or Compute / OS Config APIs are disabled or unreadable.",
            ..RuleVersion::BASE
        },
    ],
};

pub const CATALOG_VM_OS_RELEASE_CURRENCY: CatalogRule = CatalogRule {
    rule: VM_OS_RELEASE_CURRENCY,
    resource_scope: "VM Manager OS Config OS release inventories and boot-disk licences of running Compute Engine VMs in each Google Cloud project.",
    how_to_fix: "Upgrade Compute Engine VMs running operating system releases older than the vendor's latest or previous (N or N-1) release, enable VM Manager OS Inventory on running VMs, or configure per-workspace release-currency overrides on this test's Settings page.",
    versions: &[RuleVersion {
        version: VM_OS_RELEASE_CURRENCY.version,
        checks: "Evaluates each running Compute Engine VM's OS Config osInfo release (<shortName>:<version>) and boot-disk licences for latest or previous (N or N-1) OS release currency against the shipped lifecycle catalog and optional per-workspace release-currency overrides on this test's Settings page (ISM-1407). Judged apart from vendor end-of-support dates (ISM-1501) so extended-support releases older than N-1 can pass ISM-1501 while failing ISM-1407.",
        passes_when: "Every running Compute Engine VM has an OS Config inventory classified as latest or previous (N or N-1) by the shipped lifecycle catalog or a workspace override. Not applicable when the project runs no Compute Engine VM (earlier releases recorded this as a pass).",
        fails_when: "Any running Compute Engine VM runs an operating system classified as older than the vendor's latest or previous (N or N-1) release.",
        insufficient_when: "Any running VM lacks an OS Config inventory, has unreadable osInfo, runs a rolling OS stream without discrete N / N-1 releases (such as Fedora CoreOS unless overridden) or an unmapped OS release, or Compute / OS Config APIs are disabled or unreadable. A VM whose status Google does not state counts as running.",
        ..RuleVersion::BASE
    }],
};

pub const CATALOG_BACKUPDR_PLAN_COVERAGE_AND_JOBS: CatalogRule = CatalogRule {
    rule: BACKUPDR_PLAN_COVERAGE_AND_JOBS,
    resource_scope: "Backup and DR backup plans and backup plan associations in each Google Cloud project.",
    how_to_fix: "Ensure Backup and DR plans and associations are ACTIVE with succeeding backups meeting your retention and freshness targets, and set minimum backup retention days and maximum backup age hours on this test's Settings page.",
    versions: &[
        RuleVersion {
            version: BACKUPDR_PLAN_COVERAGE_AND_JOBS.version,
            checks: "Inspects Backup and DR backupPlans and backupPlanAssociations for active state, rule backupRetentionDays, lastBackupState, and lastSuccessfulBackupConsistencyTime against the workspace retention and freshness settings (ISM-1511).",
            passes_when: "Minimum backup retention days and maximum backup age hours are set on this test's Settings page, at least one active association exists, every association and referenced plan is active and meets minimum retention, and every rule succeeded within the maximum backup age.",
            fails_when: "Any association or referenced plan is not active, any rule reports FAILED or PERMISSION_DENIED, retention is below the configured minimum, or the latest successful backup exceeds the configured maximum age.",
            insufficient_when: "Minimum backup retention days or maximum backup age hours is unset (with no unconditional failure), no associations exist, a rule is FIRST_BACKUP_PENDING, or the Backup and DR API is disabled, unreadable, or reports unreachable locations.",
            ..RuleVersion::BASE
        },
        RuleVersion {
            version: BACKUPDR_PLAN_COVERAGE_AND_JOBS_V1.version,
            checks: "Inspects Backup and DR backupPlans and backupPlanAssociations for active state, rule backupRetentionDays, lastBackupState, and lastSuccessfulBackupConsistencyTime against operator retention and freshness parameters (ISM-1511).",
            passes_when: "Retention and backup-age parameters are configured, at least one active association exists, every association and referenced plan is active and meets minimum retention, and every rule succeeded within the maximum backup age.",
            fails_when: "Any association or referenced plan is not active, any rule reports FAILED or PERMISSION_DENIED, retention is below the operator minimum, or the latest successful backup exceeds the operator maximum age.",
            insufficient_when: "Operator retention or maximum backup age parameters are unset (with no unconditional failure), no associations exist, a rule is FIRST_BACKUP_PENDING, or the Backup and DR API is disabled, unreadable, or reports unreachable locations.",
            ..RuleVersion::BASE
        },
    ],
};

pub const CATALOG_BACKUPDR_RESTORE_OPERATIONS: CatalogRule = CatalogRule {
    rule: BACKUPDR_RESTORE_OPERATIONS,
    resource_scope: "Backup and DR long-running operations across locations in each Google Cloud project.",
    how_to_fix: "Conduct and verify Backup and DR restoration tests within your disaster recovery exercise interval, investigate failed restore operations, and set the restore-testing interval on this test's Settings page.",
    versions: &[
        RuleVersion {
            version: BACKUPDR_RESTORE_OPERATIONS.version,
            checks: "Lists Backup and DR locations and long-running operations looking for completed restore operations within the restore-testing interval set on this test's Settings page (ISM-1515).",
            passes_when: "The restore-testing interval is set on this test's Settings page and at least one completed Backup and DR restore operation succeeded without error within that interval.",
            fails_when: "Restore operations occurred within the configured interval and every completed restore operation terminated with an error.",
            insufficient_when: "The restore-testing interval is unset, no restore operation appears in the bounded Operations API history within the interval, or Backup and DR APIs are disabled or unreadable.",
            ..RuleVersion::BASE
        },
        RuleVersion {
            version: BACKUPDR_RESTORE_OPERATIONS_V1.version,
            checks: "Lists Backup and DR locations and long-running operations looking for completed restore operations within the operator-configured restore-test interval (ISM-1515).",
            passes_when: "A restore-test interval is configured and at least one completed Backup and DR restore operation succeeded without error within that interval.",
            fails_when: "Restore operations occurred within the configured interval and every completed restore operation terminated with an error.",
            insufficient_when: "The restore-test interval parameter is unset, no restore operation appears in the bounded Operations API history within the interval, or Backup and DR APIs are disabled or unreadable.",
            ..RuleVersion::BASE
        },
    ],
};

pub const CATALOG_BACKUPDR_VAULT_IMMUTABILITY_LOCK: CatalogRule = CatalogRule {
    rule: BACKUPDR_VAULT_IMMUTABILITY_LOCK,
    resource_scope: "Active Backup and DR BackupVaults in each Google Cloud project.",
    how_to_fix: "Configure a non-zero backupMinimumEnforcedRetentionDuration meeting your retention requirement, lock each BackupVault so its effectiveTime is in force, and set minimum backup retention days on this test's Settings page.",
    versions: &[
        RuleVersion {
            version: BACKUPDR_VAULT_IMMUTABILITY_LOCK.version,
            checks: "Inspects every active Backup and DR BackupVault for a backupMinimumEnforcedRetentionDuration meeting the workspace minimum backup retention setting and an effectiveTime lock already in force (ISM-1708).",
            passes_when: "Minimum backup retention days is set on this test's Settings page, at least one active BackupVault exists, and every active BackupVault has an active effectiveTime lock (<= run time) and enforced retention meeting that minimum. Not applicable when the project has no active BackupVault (earlier releases recorded this as insufficient evidence).",
            fails_when: "Any active BackupVault has no effectiveTime lock, a future effectiveTime, zero/missing minimum enforced retention, or retention below the configured minimum.",
            insufficient_when: "Minimum backup retention days is unset (with no unconditional vault lock failure), a duration or effectiveTime cannot be parsed, or the Backup and DR API is disabled, unreadable, or reports unreachable locations.",
            ..RuleVersion::BASE
        },
        RuleVersion {
            version: BACKUPDR_VAULT_IMMUTABILITY_LOCK_V1.version,
            checks: "Inspects every active Backup and DR BackupVault for a non-zero backupMinimumEnforcedRetentionDuration (meeting optional OPEN_COMPLIANCE_GCP_MIN_BACKUP_RETENTION_DAYS when set) and an effectiveTime lock already in force (ISM-1708).",
            passes_when: "At least one active BackupVault exists and every active BackupVault has an active effectiveTime lock (<= run time) and non-zero minimum enforced retention (meeting any configured minimum).",
            fails_when: "Any active BackupVault has no effectiveTime lock, a future effectiveTime, zero/missing minimum enforced retention, or retention below the configured minimum.",
            insufficient_when: "No active BackupVault exists in the project, a duration or effectiveTime cannot be parsed, or the Backup and DR API is disabled, unreadable, or reports unreachable locations.",
            ..RuleVersion::BASE
        },
    ],
};

pub const CATALOG_BACKUPDR_VAULT_SECURITY_AND_RESILIENCE: CatalogRule = CatalogRule {
    rule: BACKUPDR_VAULT_SECURITY_AND_RESILIENCE,
    resource_scope: "Active Backup and DR BackupVaults in each Google Cloud project.",
    how_to_fix: "Restrict BackupVault access (avoid UNRESTRICTED), enforce non-zero retention, configure CMEK and approved isolated locations, and set CMEK requirement and allowed vault locations on this test's Settings page.",
    versions: &[
        RuleVersion {
            version: BACKUPDR_VAULT_SECURITY_AND_RESILIENCE.version,
            checks: "Inspects active Backup and DR BackupVaults for restricted accessRestriction, non-zero enforced retention, CMEK encryptionConfig, and vault location against workspace resilience settings (ISM-1811).",
            passes_when: "CMEK requirement and at least one allowed BackupVault location are set on this test's Settings page, at least one active BackupVault exists, and every active vault restricts access, enforces non-zero retention, and meets CMEK and location policies. Not applicable when the project has no active BackupVault (earlier releases recorded this as insufficient evidence).",
            fails_when: "Any active BackupVault allows UNRESTRICTED access, has zero/missing enforced retention, lacks CMEK when required, or resides outside allowed locations.",
            insufficient_when: "CMEK requirement is unset or allowed BackupVault locations is unset or confirmed none (with no unconditional failure), or the Backup and DR API is disabled, unreadable, or reports unreachable locations.",
            ..RuleVersion::BASE
        },
        RuleVersion {
            version: BACKUPDR_VAULT_SECURITY_AND_RESILIENCE_V1.version,
            checks: "Inspects active Backup and DR BackupVaults for restricted accessRestriction, non-zero enforced retention, CMEK encryptionConfig, and vault location against operator resilience targets (ISM-1811).",
            passes_when: "Operator resilience parameters are configured, at least one active BackupVault exists, and every active vault restricts access, enforces non-zero retention, and meets CMEK and location policies.",
            fails_when: "Any active BackupVault allows UNRESTRICTED access, has zero/missing enforced retention, lacks CMEK when required, or resides outside allowed locations.",
            insufficient_when: "Operator CMEK or allowed-location parameters are unset (with no unconditional failure), no active BackupVault exists, or the Backup and DR API is disabled, unreadable, or reports unreachable locations.",
            ..RuleVersion::BASE
        },
    ],
};

pub const CATALOG_CLOUD_LOGGING_APP_CONTROL_EVENTS: CatalogRule = CatalogRule {
    rule: CLOUD_LOGGING_APP_CONTROL_EVENTS,
    resource_scope: "Cloud Logging sinks and ingested application control log entries in each Google Cloud project.",
    how_to_fix: "Configure Ops Agent or host log forwarding to send both allowed and blocked application control events to Cloud Logging, keep routing sinks enabled with filters that include those channels without excluding them, and set the application control log window on this test's Settings page.",
    versions: &[
        RuleVersion {
            version: CLOUD_LOGGING_APP_CONTROL_EVENTS.version,
            checks: "Inspects Cloud Logging sinks for an enabled non-_Required sink whose filter includes application control logs without excluding them, and when the log window is configured queries entries:list newest-first within that window for both allowed and blocked application control events (ISM-1660).",
            passes_when: "The application control log window is set on this test's Settings page, at least one enabled non-_Required sink includes application control logs without excluding them, and both genuine allowed-execution and blocked application control events were ingested within the window.",
            fails_when: "No enabled non-_Required sink includes application control logs, or within the configured window zero application control events or only blocked/audit-block events (missing genuine allowed-execution events) were ingested.",
            insufficient_when: "The application control log window is unset (with sinks enabled), only allowed events were observed with zero blocked events in the window, an entry timestamp cannot be parsed, or Cloud Logging APIs are disabled or unreadable.",
            ..RuleVersion::BASE
        },
        RuleVersion {
            version: CLOUD_LOGGING_APP_CONTROL_EVENTS_V1.version,
            checks: "Inspects Cloud Logging sinks for an enabled non-_Required sink whose filter includes application control logs without excluding them, and when configured queries entries:list newest-first within the lookback window for both allowed and blocked application control events (ISM-1660).",
            passes_when: "The lookback window parameter is configured, at least one enabled non-_Required sink includes application control logs without excluding them, and both genuine allowed-execution and blocked application control events were ingested within the window.",
            fails_when: "No enabled non-_Required sink includes application control logs, or within the configured window zero application control events or only blocked/audit-block events (missing genuine allowed-execution events) were ingested.",
            insufficient_when: "The lookback window parameter is unset (with sinks enabled), only allowed events were observed with zero blocked events in the window, an entry timestamp cannot be parsed, or Cloud Logging APIs are disabled or unreadable.",
            ..RuleVersion::BASE
        },
    ],
};

pub const CATALOG_STORAGE_BUCKET_LOCK_IMMUTABILITY: CatalogRule = CatalogRule {
    rule: STORAGE_BUCKET_LOCK_IMMUTABILITY,
    resource_scope: "Operator-designated backup Cloud Storage buckets in each Google Cloud project.",
    how_to_fix: "Set and irreversibly lock a retention policy meeting your minimum retention on each backup Cloud Storage bucket, and configure backup buckets (or confirm none) and minimum backup retention days on this test's Settings page.",
    versions: &[
        RuleVersion {
            version: STORAGE_BUCKET_LOCK_IMMUTABILITY.version,
            checks: "Checks every backup Cloud Storage bucket listed on this test's Settings page for retentionPolicy.isLocked == true, retentionPeriod meeting the workspace minimum retention setting, and an active effectiveTime (ISM-1708).",
            passes_when: "Backup buckets and minimum backup retention days are set on this test's Settings page, every designated bucket is present in the project, and each has an irreversible locked retention policy meeting the minimum retention in force (or backup buckets is confirmed none for Not Applicable).",
            fails_when: "Any designated backup bucket lacks a retention policy, is unlocked, has zero or below-minimum retention, or has a future effectiveTime.",
            insufficient_when: "Backup buckets is unset, minimum backup retention days is unset when backup buckets are listed (with no unconditional failure), a designated bucket is not found in the project, a retention duration cannot be parsed, or Cloud Storage buckets.list fails.",
            ..RuleVersion::BASE
        },
        RuleVersion {
            version: STORAGE_BUCKET_LOCK_IMMUTABILITY_V1.version,
            checks: "Checks every operator-designated backup Cloud Storage bucket for retentionPolicy.isLocked == true, non-zero retentionPeriod (meeting optional minimum retention when set), and an active effectiveTime (ISM-1708).",
            passes_when: "Backup buckets are configured, every designated bucket is present in the project, and each has an irreversible locked retention policy in force.",
            fails_when: "Any designated backup bucket lacks a retention policy, is unlocked, has zero or below-minimum retention, or has a future effectiveTime.",
            insufficient_when: "No backup buckets parameter is configured, a designated bucket is not found in the project, a retention duration cannot be parsed, or Cloud Storage buckets.list fails.",
            ..RuleVersion::BASE
        },
    ],
};

pub const CATALOG_UNSUPPORTED_ONLINE_SERVICE_RUNTIMES: CatalogRule = CatalogRule {
    rule: UNSUPPORTED_ONLINE_SERVICE_RUNTIMES,
    resource_scope: "Active Cloud Functions v2, serving App Engine versions, and GKE clusters in each Google Cloud project.",
    how_to_fix: "Upgrade or remove Cloud Functions, App Engine versions, and GKE clusters running runtimes or Kubernetes versions past their vendor end-of-support date, or configure per-workspace support-date overrides on this test's Settings page for extended support channels.",
    versions: &[
        RuleVersion {
            version: UNSUPPORTED_ONLINE_SERVICE_RUNTIMES.version,
            checks: "Evaluates active Cloud Functions v2 runtimes, serving App Engine version runtimes, and GKE cluster control plane and node pool versions against the shipped vendor lifecycle catalog and optional per-workspace support-date overrides on this test's Settings page, recording which source decided each runtime (ISM-1905).",
            passes_when: "Every enabled online service runtime API reads cleanly and every active function, serving App Engine version, and GKE cluster control plane and node pool uses a runtime on or before its end-of-support date as of the run date.",
            fails_when: "Any active Cloud Function, serving App Engine version, or GKE cluster control plane or node pool uses a runtime or version whose end-of-support date is earlier than the run date.",
            insufficient_when: "Any active resource uses a runtime with no published end-of-support date (such as App Engine custom or unversioned flexible runtimes, unless overridden) or an unmapped runtime, or an enabled Cloud Functions, App Engine, or Kubernetes Engine API is unreadable or reports incomplete zones/locations. An App Engine version whose serving status Google does not state counts as serving.",
            ..RuleVersion::BASE
        },
        RuleVersion {
            version: UNSUPPORTED_ONLINE_SERVICE_RUNTIMES_V1.version,
            checks: "Compares active Cloud Functions v2 runtimes, serving App Engine version runtimes, and GKE cluster master versions against the operator-configured supported and unsupported runtime catalogs (ISM-1905).",
            passes_when: "A supported runtime catalog is configured, every enabled online service runtime API reads cleanly, and every active function, serving App Engine version, and GKE cluster uses a supported runtime.",
            fails_when: "Any active Cloud Function, serving App Engine version, or GKE cluster uses a runtime or version listed in the unsupported catalog.",
            insufficient_when: "The supported runtime catalog is unset, any active resource uses an unmapped runtime, or an enabled Cloud Functions, App Engine, or Kubernetes Engine API is unreadable or reports incomplete zones/locations.",
            ..RuleVersion::BASE
        },
    ],
};

pub const ESSENTIAL_EIGHT_RULES: &[RuleIdentity] = &[
    BACKUPDR_VAULT_IAM_CONTROLS,
    VM_OS_VULNERABILITY_REMEDIATION_SLA,
    VULNERABILITY_SCANNING_CADENCE,
    SCC_VULNERABILITY_SLA,
    OSCONFIG_APP_CONTROL_POLICIES,
    OSCONFIG_WINDOWS_INVENTORY,
    VM_OS_VERSION_AND_EOL,
    VM_OS_RELEASE_CURRENCY,
    BACKUPDR_PLAN_COVERAGE_AND_JOBS,
    BACKUPDR_RESTORE_OPERATIONS,
    BACKUPDR_VAULT_IMMUTABILITY_LOCK,
    BACKUPDR_VAULT_SECURITY_AND_RESILIENCE,
    CLOUD_LOGGING_APP_CONTROL_EVENTS,
    STORAGE_BUCKET_LOCK_IMMUTABILITY,
    UNSUPPORTED_ONLINE_SERVICE_RUNTIMES,
    SCC_THREAT_FINDINGS_TRIAGED,
    LOGGING_SINKS_AND_ALERTS,
    LOGGING_BUCKET_AND_SINK_IMMUTABILITY,
];

pub const ESSENTIAL_EIGHT_CATALOG: &[CatalogRule] = &[
    CATALOG_BACKUPDR_VAULT_IAM_CONTROLS,
    CATALOG_VM_OS_VULNERABILITY_REMEDIATION_SLA,
    CATALOG_VULNERABILITY_SCANNING_CADENCE,
    CATALOG_SCC_VULNERABILITY_SLA,
    CATALOG_OSCONFIG_APP_CONTROL_POLICIES,
    CATALOG_OSCONFIG_WINDOWS_INVENTORY,
    CATALOG_VM_OS_VERSION_AND_EOL,
    CATALOG_VM_OS_RELEASE_CURRENCY,
    CATALOG_BACKUPDR_PLAN_COVERAGE_AND_JOBS,
    CATALOG_BACKUPDR_RESTORE_OPERATIONS,
    CATALOG_BACKUPDR_VAULT_IMMUTABILITY_LOCK,
    CATALOG_BACKUPDR_VAULT_SECURITY_AND_RESILIENCE,
    CATALOG_CLOUD_LOGGING_APP_CONTROL_EVENTS,
    CATALOG_STORAGE_BUCKET_LOCK_IMMUTABILITY,
    CATALOG_UNSUPPORTED_ONLINE_SERVICE_RUNTIMES,
    CATALOG_SCC_THREAT_FINDINGS_TRIAGED,
    CATALOG_LOGGING_SINKS_AND_ALERTS,
    CATALOG_LOGGING_BUCKET_AND_SINK_IMMUTABILITY,
];

// =========================================================================
// Workspace test parameters, replay judges, and settings loader (10 @2 rules)
// =========================================================================

pub const APPROVED_BACKUP_ADMIN_PRINCIPALS: Parameter = Parameter {
    key: "approved_backup_admin_principals",
    label: "Approved backup admin principals",
    description: "Google Cloud IAM principal identifiers permitted to hold Backup and DR or broad project roles on projects hosting BackupVaults.",
    kind: Kind::Names,
    default: None,
    valid_name: valid_gcp_iam_principal,
    name_hint: "Google Cloud IAM principal identifier (user:..., group:..., serviceAccount:..., domain:..., principal://..., or principalSet://...)",
    ignore_case: true,
};

pub const APP_CONTROL_POLICY_ASSIGNMENT_IDS: Parameter = Parameter {
    key: "app_control_policy_assignment_ids",
    label: "Application control OS Policy Assignment IDs",
    description: "VM Manager OS Policy Assignment IDs or full resource names enforcing host application control.",
    kind: Kind::Names,
    default: None,
    valid_name: valid_os_policy_assignment_id_or_path,
    name_hint: "RFC 1035 assignment ID (1-63 letters, digits, or hyphens starting with a letter) or projects/<project>/locations/<location>/osPolicyAssignments/<id>",
    ignore_case: true,
};

pub const VM_OS_SUPPORT_DATE_OVERRIDES: Parameter = Parameter {
    key: SUPPORT_DATE_OVERRIDES_KEY,
    label: "OS support-date overrides",
    description: "Optional per-workspace end-of-support date overrides (<shortName>:<version>=<YYYY-MM-DD> or <license-token>=<YYYY-MM-DD>) taking precedence over the shipped lifecycle catalog.",
    kind: Kind::Names,
    default: None,
    valid_name: valid_gcp_vm_override_entry,
    name_hint: "<shortName>:<version>=<YYYY-MM-DD> or <license-token>=<YYYY-MM-DD>",
    ignore_case: true,
};

pub const VM_OS_RELEASE_CURRENCY_OVERRIDES: Parameter = Parameter {
    key: RELEASE_CURRENCY_OVERRIDES_KEY,
    label: "OS release-currency overrides",
    description: "Optional per-workspace latest or previous (N / N-1) release currency overrides (<shortName>:<version>=<latest|previous|older> or <license-token>=<latest|previous|older>) taking precedence over the shipped lifecycle catalog.",
    kind: Kind::Names,
    default: None,
    valid_name: valid_gcp_vm_currency_override_entry,
    name_hint: "<shortName>:<version>=<latest|previous|older> or <license-token>=<latest|previous|older>",
    ignore_case: true,
};

/// Maximum Google Cloud Backup and DR retention period in days (99 years * 365 days).
const BACKUP_DR_MAX_RETENTION_DAYS: u16 = 36_135;
/// Maximum Cloud Storage Bucket Lock retention period in days (3,155,760,000 seconds).
const STORAGE_BUCKET_LOCK_MAX_RETENTION_DAYS: u16 = 36_525;

pub const PLAN_MIN_BACKUP_RETENTION_DAYS: Parameter = Parameter {
    key: "min_backup_retention_days",
    label: "Minimum backup retention (days)",
    description: "Minimum backup retention period in days required for each Backup and DR plan rule.",
    kind: Kind::Days,
    default: None,
    valid_name: test_settings::valid_days_in_range::<1, BACKUP_DR_MAX_RETENTION_DAYS>,
    name_hint: "1 to 36135 days (Backup and DR maximum 99 years)",
    ignore_case: false,
};

pub const MAX_BACKUP_AGE_HOURS: Parameter = Parameter {
    key: "max_backup_age_hours",
    label: "Maximum backup age (hours)",
    description: "Maximum age in hours allowed since the latest successful Backup and DR backup.",
    kind: Kind::Label,
    default: None,
    valid_name: test_settings::valid_positive_hours,
    name_hint: "positive whole number of hours (e.g. 24)",
    ignore_case: false,
};

pub const RESTORE_TEST_INTERVAL_DAYS: Parameter = Parameter {
    key: "restore_test_interval_days",
    label: "Restore-testing interval (days)",
    description: "Maximum number of days allowed since the last completed successful Backup and DR restore operation.",
    kind: Kind::Days,
    default: None,
    valid_name: test_settings::valid_positive_days,
    name_hint: "positive whole number of days (1 to 65535)",
    ignore_case: false,
};

pub const VAULT_MIN_BACKUP_RETENTION_DAYS: Parameter = Parameter {
    key: "min_backup_retention_days",
    label: "Minimum backup retention (days)",
    description: "Minimum enforced BackupVault retention period in days required for immutable backups.",
    kind: Kind::Days,
    default: None,
    valid_name: test_settings::valid_days_in_range::<1, BACKUP_DR_MAX_RETENTION_DAYS>,
    name_hint: "1 to 36135 days (Backup and DR maximum 99 years)",
    ignore_case: false,
};

pub const REQUIRE_BACKUP_VAULT_CMEK: Parameter = Parameter {
    key: "require_backup_vault_cmek",
    label: "Require BackupVault CMEK",
    description: "Whether every active Backup and DR BackupVault must use a Customer-Managed Encryption Key (true or false).",
    kind: Kind::Label,
    default: None,
    valid_name: test_settings::valid_bool_label,
    name_hint: "true or false",
    ignore_case: true,
};

pub const ALLOWED_BACKUP_VAULT_LOCATIONS: Parameter = Parameter {
    key: "allowed_backup_vault_locations",
    label: "Allowed BackupVault locations",
    description: "Approved Google Cloud location IDs where Backup and DR BackupVaults may reside.",
    kind: Kind::Names,
    default: None,
    valid_name: valid_gcp_location_id,
    name_hint: "Google Cloud location ID (1-63 letters, digits, or hyphens, e.g. australia-southeast1)",
    ignore_case: true,
};

pub const APP_CONTROL_LOG_WINDOW_HOURS: Parameter = Parameter {
    key: "app_control_log_window_hours",
    label: "Application control log window (hours)",
    description: "Lookback window in whole hours for querying allowed and blocked application control events in Cloud Logging.",
    kind: Kind::Label,
    default: None,
    valid_name: test_settings::valid_positive_hours,
    name_hint: "positive whole number of hours (e.g. 24)",
    ignore_case: false,
};

pub const BACKUP_BUCKETS: Parameter = Parameter {
    key: "backup_buckets",
    label: "Backup Cloud Storage buckets",
    description: "Cloud Storage bucket names storing backups that must enforce irreversible Bucket Lock retention policies.",
    kind: Kind::Names,
    default: None,
    valid_name: valid_gcs_bucket_name,
    name_hint: "Cloud Storage bucket name (3-63 chars, or up to 222 with dots)",
    ignore_case: true,
};

pub const BUCKET_MIN_BACKUP_RETENTION_DAYS: Parameter = Parameter {
    key: "min_backup_retention_days",
    label: "Minimum backup retention (days)",
    description: "Minimum locked Cloud Storage retention period in days required for designated backup buckets.",
    kind: Kind::Days,
    default: None,
    valid_name: test_settings::valid_days_in_range::<1, STORAGE_BUCKET_LOCK_MAX_RETENTION_DAYS>,
    name_hint: "1 to 36525 days (Cloud Storage Bucket Lock maximum 3,155,760,000 seconds)",
    ignore_case: false,
};

pub const RUNTIME_SUPPORT_DATE_OVERRIDES: Parameter = Parameter {
    key: SUPPORT_DATE_OVERRIDES_KEY,
    label: "Runtime support-date overrides",
    description: "Optional per-workspace end-of-support date overrides (<service>:<runtime>=<YYYY-MM-DD> or <runtime>=<YYYY-MM-DD>) taking precedence over the shipped lifecycle catalog.",
    kind: Kind::Names,
    default: None,
    valid_name: valid_gcp_runtime_override_entry,
    name_hint: "<service>:<runtime>=<YYYY-MM-DD> (cloud-functions, app-engine, or gke) or <runtime>=<YYYY-MM-DD> without spaces",
    ignore_case: true,
};

/// The position of `google-cloud.scc-threat-findings-triaged` in [`PARAMETERS`].
const SCC_THREAT_TRIAGE_PARAMETERS_INDEX: usize = 11;

pub const PARAMETERS: [RuleParameters; 14] = [
    RuleParameters {
        rule_id: BACKUPDR_VAULT_IAM_CONTROLS.id,
        parameters: &[APPROVED_BACKUP_ADMIN_PRINCIPALS],
    },
    RuleParameters {
        rule_id: OSCONFIG_APP_CONTROL_POLICIES.id,
        parameters: &[APP_CONTROL_POLICY_ASSIGNMENT_IDS],
    },
    RuleParameters {
        rule_id: VM_OS_VERSION_AND_EOL.id,
        parameters: &[VM_OS_SUPPORT_DATE_OVERRIDES],
    },
    RuleParameters {
        rule_id: BACKUPDR_PLAN_COVERAGE_AND_JOBS.id,
        parameters: &[PLAN_MIN_BACKUP_RETENTION_DAYS, MAX_BACKUP_AGE_HOURS],
    },
    RuleParameters {
        rule_id: BACKUPDR_RESTORE_OPERATIONS.id,
        parameters: &[RESTORE_TEST_INTERVAL_DAYS],
    },
    RuleParameters {
        rule_id: BACKUPDR_VAULT_IMMUTABILITY_LOCK.id,
        parameters: &[VAULT_MIN_BACKUP_RETENTION_DAYS],
    },
    RuleParameters {
        rule_id: BACKUPDR_VAULT_SECURITY_AND_RESILIENCE.id,
        parameters: &[REQUIRE_BACKUP_VAULT_CMEK, ALLOWED_BACKUP_VAULT_LOCATIONS],
    },
    RuleParameters {
        rule_id: CLOUD_LOGGING_APP_CONTROL_EVENTS.id,
        parameters: &[APP_CONTROL_LOG_WINDOW_HOURS],
    },
    RuleParameters {
        rule_id: STORAGE_BUCKET_LOCK_IMMUTABILITY.id,
        parameters: &[BACKUP_BUCKETS, BUCKET_MIN_BACKUP_RETENTION_DAYS],
    },
    RuleParameters {
        rule_id: UNSUPPORTED_ONLINE_SERVICE_RUNTIMES.id,
        parameters: &[RUNTIME_SUPPORT_DATE_OVERRIDES],
    },
    RuleParameters {
        rule_id: VM_OS_RELEASE_CURRENCY.id,
        parameters: &[VM_OS_RELEASE_CURRENCY_OVERRIDES],
    },
    RuleParameters {
        rule_id: SCC_THREAT_FINDINGS_TRIAGED.id,
        parameters: &[
            TRIAGE_MIN_SEVERITY,
            CRITICAL_TRIAGE_SLA_HOURS,
            HIGH_TRIAGE_SLA_HOURS,
            MEDIUM_TRIAGE_SLA_HOURS,
            LOW_TRIAGE_SLA_HOURS,
        ],
    },
    RuleParameters {
        rule_id: LOGGING_SINKS_AND_ALERTS.id,
        parameters: &[SIEM_SINK_DESTINATIONS, LOG_ALERT_POLICIES],
    },
    RuleParameters {
        rule_id: LOGGING_BUCKET_AND_SINK_IMMUTABILITY.id,
        parameters: &[
            LOG_BUCKETS,
            MIN_LOG_RETENTION_DAYS,
            APPROVED_LOG_ADMIN_PRINCIPALS,
        ],
    },
];

/// Input control metadata and provider-documented numeric bounds for Google Cloud Essential Eight
/// settings whose controls extend [`ParameterInput::default_for`].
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
        rule_id: BACKUPDR_PLAN_COVERAGE_AND_JOBS.id,
        key: PLAN_MIN_BACKUP_RETENTION_DAYS.key,
        input: ParameterInput {
            control: Control::Days,
            bounds: Some(Bounds {
                min: 1,
                max: Some(BACKUP_DR_MAX_RETENTION_DAYS as u32),
            }),
            options: &[],
        },
    },
    RuleParameterInput {
        rule_id: BACKUPDR_PLAN_COVERAGE_AND_JOBS.id,
        key: MAX_BACKUP_AGE_HOURS.key,
        input: ParameterInput {
            control: Control::Hours,
            bounds: Some(Bounds { min: 1, max: None }),
            options: &[],
        },
    },
    RuleParameterInput {
        rule_id: BACKUPDR_RESTORE_OPERATIONS.id,
        key: RESTORE_TEST_INTERVAL_DAYS.key,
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
        rule_id: BACKUPDR_VAULT_IMMUTABILITY_LOCK.id,
        key: VAULT_MIN_BACKUP_RETENTION_DAYS.key,
        input: ParameterInput {
            control: Control::Days,
            bounds: Some(Bounds {
                min: 1,
                max: Some(BACKUP_DR_MAX_RETENTION_DAYS as u32),
            }),
            options: &[],
        },
    },
    RuleParameterInput {
        rule_id: BACKUPDR_VAULT_SECURITY_AND_RESILIENCE.id,
        key: REQUIRE_BACKUP_VAULT_CMEK.key,
        input: ParameterInput {
            control: Control::Boolean,
            bounds: None,
            options: &[],
        },
    },
    RuleParameterInput {
        rule_id: CLOUD_LOGGING_APP_CONTROL_EVENTS.id,
        key: APP_CONTROL_LOG_WINDOW_HOURS.key,
        input: ParameterInput {
            control: Control::Hours,
            bounds: Some(Bounds { min: 1, max: None }),
            options: &[],
        },
    },
    RuleParameterInput {
        rule_id: STORAGE_BUCKET_LOCK_IMMUTABILITY.id,
        key: BUCKET_MIN_BACKUP_RETENTION_DAYS.key,
        input: ParameterInput {
            control: Control::Days,
            bounds: Some(Bounds {
                min: 1,
                max: Some(STORAGE_BUCKET_LOCK_MAX_RETENTION_DAYS as u32),
            }),
            options: &[],
        },
    },
    RuleParameterInput {
        rule_id: LOGGING_BUCKET_AND_SINK_IMMUTABILITY.id,
        key: MIN_LOG_RETENTION_DAYS.key,
        input: ParameterInput {
            control: Control::Days,
            bounds: Some(Bounds {
                min: 1,
                max: Some(3650),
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
    RuleParameterInput {
        rule_id: SCC_THREAT_FINDINGS_TRIAGED.id,
        key: TRIAGE_MIN_SEVERITY.key,
        input: ParameterInput {
            control: Control::Choice,
            bounds: None,
            options: THREAT_SEVERITIES,
        },
    },
    RuleParameterInput {
        rule_id: SCC_THREAT_FINDINGS_TRIAGED.id,
        key: CRITICAL_TRIAGE_SLA_HOURS.key,
        input: ParameterInput {
            control: Control::Hours,
            bounds: Some(Bounds { min: 1, max: None }),
            options: &[],
        },
    },
    RuleParameterInput {
        rule_id: SCC_THREAT_FINDINGS_TRIAGED.id,
        key: HIGH_TRIAGE_SLA_HOURS.key,
        input: ParameterInput {
            control: Control::Hours,
            bounds: Some(Bounds { min: 1, max: None }),
            options: &[],
        },
    },
    RuleParameterInput {
        rule_id: SCC_THREAT_FINDINGS_TRIAGED.id,
        key: MEDIUM_TRIAGE_SLA_HOURS.key,
        input: ParameterInput {
            control: Control::Hours,
            bounds: Some(Bounds { min: 1, max: None }),
            options: &[],
        },
    },
    RuleParameterInput {
        rule_id: SCC_THREAT_FINDINGS_TRIAGED.id,
        key: LOW_TRIAGE_SLA_HOURS.key,
        input: ParameterInput {
            control: Control::Hours,
            bounds: Some(Bounds { min: 1, max: None }),
            options: &[],
        },
    },
];

pub const JUDGES: [Judge; 14] = [
    Judge {
        rule_id: BACKUPDR_VAULT_IAM_CONTROLS.id,
        rule_version: BACKUPDR_VAULT_IAM_CONTROLS.version,
        judge: judge_backupdr_vault_iam,
    },
    Judge {
        rule_id: OSCONFIG_APP_CONTROL_POLICIES.id,
        rule_version: OSCONFIG_APP_CONTROL_POLICIES.version,
        judge: judge_osconfig_app_control,
    },
    Judge {
        rule_id: VM_OS_VERSION_AND_EOL.id,
        rule_version: VM_OS_VERSION_AND_EOL.version,
        judge: judge_vm_os_version_and_eol,
    },
    Judge {
        rule_id: BACKUPDR_PLAN_COVERAGE_AND_JOBS.id,
        rule_version: BACKUPDR_PLAN_COVERAGE_AND_JOBS.version,
        judge: judge_backupdr_plan_coverage,
    },
    Judge {
        rule_id: BACKUPDR_RESTORE_OPERATIONS.id,
        rule_version: BACKUPDR_RESTORE_OPERATIONS.version,
        judge: judge_backupdr_restore_operations,
    },
    Judge {
        rule_id: BACKUPDR_VAULT_IMMUTABILITY_LOCK.id,
        rule_version: BACKUPDR_VAULT_IMMUTABILITY_LOCK.version,
        judge: judge_backupdr_vault_immutability_lock,
    },
    Judge {
        rule_id: BACKUPDR_VAULT_SECURITY_AND_RESILIENCE.id,
        rule_version: BACKUPDR_VAULT_SECURITY_AND_RESILIENCE.version,
        judge: judge_backupdr_vault_security_and_resilience,
    },
    Judge {
        rule_id: CLOUD_LOGGING_APP_CONTROL_EVENTS.id,
        rule_version: CLOUD_LOGGING_APP_CONTROL_EVENTS.version,
        judge: judge_cloud_logging_app_control,
    },
    Judge {
        rule_id: STORAGE_BUCKET_LOCK_IMMUTABILITY.id,
        rule_version: STORAGE_BUCKET_LOCK_IMMUTABILITY.version,
        judge: judge_storage_bucket_lock,
    },
    Judge {
        rule_id: UNSUPPORTED_ONLINE_SERVICE_RUNTIMES.id,
        rule_version: UNSUPPORTED_ONLINE_SERVICE_RUNTIMES.version,
        judge: judge_unsupported_online_service_runtimes,
    },
    Judge {
        rule_id: VM_OS_RELEASE_CURRENCY.id,
        rule_version: VM_OS_RELEASE_CURRENCY.version,
        judge: judge_vm_os_release_currency,
    },
    Judge {
        rule_id: SCC_THREAT_FINDINGS_TRIAGED.id,
        rule_version: SCC_THREAT_FINDINGS_TRIAGED.version,
        judge: threat_triage::judge_scc_threat_findings_triaged,
    },
    Judge {
        rule_id: LOGGING_SINKS_AND_ALERTS.id,
        rule_version: LOGGING_SINKS_AND_ALERTS.version,
        judge: log_sinks_and_alerts::judge_logging_sinks_and_alerts,
    },
    Judge {
        rule_id: LOGGING_BUCKET_AND_SINK_IMMUTABILITY.id,
        rule_version: LOGGING_BUCKET_AND_SINK_IMMUTABILITY.version,
        judge: log_storage_protection::judge_logging_bucket_and_sink_immutability,
    },
];

/// Resolved per-workspace operator settings for the 14 parameterized Google Cloud Essential Eight
/// rules during one run.
#[derive(Clone, Debug)]
pub struct EssentialEightSettings {
    pub backupdr_vault_iam: Settings,
    pub osconfig_app_control: Settings,
    pub vm_os_version_and_eol: Settings,
    pub vm_os_release_currency: Settings,
    pub backupdr_plan_coverage: Settings,
    pub backupdr_restore_operations: Settings,
    pub backupdr_vault_immutability: Settings,
    pub backupdr_vault_security: Settings,
    pub cloud_logging_app_control: Settings,
    pub storage_bucket_lock: Settings,
    pub unsupported_online_service_runtimes: Settings,
    pub scc_threat_triage: Settings,
    pub logging_sinks_and_alerts: Settings,
    pub log_storage_protection: Settings,
}

impl EssentialEightSettings {
    /// All parameters unset, as in a workspace that has not configured settings yet.
    pub fn defaults() -> Self {
        Self {
            backupdr_vault_iam: Settings::defaults(PARAMETERS[0].parameters),
            osconfig_app_control: Settings::defaults(PARAMETERS[1].parameters),
            vm_os_version_and_eol: Settings::defaults(PARAMETERS[2].parameters),
            vm_os_release_currency: Settings::defaults(PARAMETERS[10].parameters),
            backupdr_plan_coverage: Settings::defaults(PARAMETERS[3].parameters),
            backupdr_restore_operations: Settings::defaults(PARAMETERS[4].parameters),
            backupdr_vault_immutability: Settings::defaults(PARAMETERS[5].parameters),
            backupdr_vault_security: Settings::defaults(PARAMETERS[6].parameters),
            cloud_logging_app_control: Settings::defaults(PARAMETERS[7].parameters),
            storage_bucket_lock: Settings::defaults(PARAMETERS[8].parameters),
            unsupported_online_service_runtimes: Settings::defaults(PARAMETERS[9].parameters),
            scc_threat_triage: Settings::defaults(
                PARAMETERS[SCC_THREAT_TRIAGE_PARAMETERS_INDEX].parameters,
            ),
            logging_sinks_and_alerts: Settings::defaults(
                PARAMETERS[log_sinks_and_alerts::PARAMETERS_INDEX].parameters,
            ),
            log_storage_protection: Settings::defaults(
                PARAMETERS[log_storage_protection::PARAMETERS_INDEX].parameters,
            ),
        }
    }

    /// Loads current stored test settings for all 14 parameterized Google Cloud Essential Eight
    /// rules once at the start of a run.
    pub async fn resolve(
        connection: &mut PgConnection,
        workspace: &str,
    ) -> Result<Self, sqlx::Error> {
        Ok(Self {
            backupdr_vault_iam: test_settings::resolve(&mut *connection, workspace, &PARAMETERS[0])
                .await?,
            osconfig_app_control: test_settings::resolve(
                &mut *connection,
                workspace,
                &PARAMETERS[1],
            )
            .await?,
            vm_os_version_and_eol: test_settings::resolve(
                &mut *connection,
                workspace,
                &PARAMETERS[2],
            )
            .await?,
            vm_os_release_currency: test_settings::resolve(
                &mut *connection,
                workspace,
                &PARAMETERS[10],
            )
            .await?,
            backupdr_plan_coverage: test_settings::resolve(
                &mut *connection,
                workspace,
                &PARAMETERS[3],
            )
            .await?,
            backupdr_restore_operations: test_settings::resolve(
                &mut *connection,
                workspace,
                &PARAMETERS[4],
            )
            .await?,
            backupdr_vault_immutability: test_settings::resolve(
                &mut *connection,
                workspace,
                &PARAMETERS[5],
            )
            .await?,
            backupdr_vault_security: test_settings::resolve(
                &mut *connection,
                workspace,
                &PARAMETERS[6],
            )
            .await?,
            cloud_logging_app_control: test_settings::resolve(
                &mut *connection,
                workspace,
                &PARAMETERS[7],
            )
            .await?,
            storage_bucket_lock: test_settings::resolve(
                &mut *connection,
                workspace,
                &PARAMETERS[8],
            )
            .await?,
            unsupported_online_service_runtimes: test_settings::resolve(
                &mut *connection,
                workspace,
                &PARAMETERS[9],
            )
            .await?,
            scc_threat_triage: test_settings::resolve(
                &mut *connection,
                workspace,
                &PARAMETERS[SCC_THREAT_TRIAGE_PARAMETERS_INDEX],
            )
            .await?,
            logging_sinks_and_alerts: test_settings::resolve(
                &mut *connection,
                workspace,
                &PARAMETERS[log_sinks_and_alerts::PARAMETERS_INDEX],
            )
            .await?,
            log_storage_protection: test_settings::resolve(
                &mut *connection,
                workspace,
                &PARAMETERS[log_storage_protection::PARAMETERS_INDEX],
            )
            .await?,
        })
    }

    /// Resolves only `google-cloud.cloud-logging-app-control-events` settings from PostgreSQL
    /// (used by `POST /api/connectors/google-cloud/verify` for the opt-in log-entry probe).
    pub async fn resolve_cloud_logging(
        connection: &mut PgConnection,
        workspace: &str,
    ) -> Result<Self, sqlx::Error> {
        let cloud_logging = test_settings::resolve(connection, workspace, &PARAMETERS[7]).await?;
        Ok(Self::defaults().with_cloud_logging_settings(cloud_logging))
    }

    /// Returns the configured application control log lookback window in hours, or `None` when
    /// unset.
    pub fn app_control_log_window_hours(&self) -> Option<u32> {
        test_settings::parse_hours_setting(
            &self.cloud_logging_app_control,
            APP_CONTROL_LOG_WINDOW_HOURS.key,
        )
    }

    pub fn for_rule(&self, rule_id: &str) -> Option<&Settings> {
        match rule_id {
            id if id == BACKUPDR_VAULT_IAM_CONTROLS.id => Some(&self.backupdr_vault_iam),
            id if id == OSCONFIG_APP_CONTROL_POLICIES.id => Some(&self.osconfig_app_control),
            id if id == VM_OS_VERSION_AND_EOL.id => Some(&self.vm_os_version_and_eol),
            id if id == VM_OS_RELEASE_CURRENCY.id => Some(&self.vm_os_release_currency),
            id if id == BACKUPDR_PLAN_COVERAGE_AND_JOBS.id => Some(&self.backupdr_plan_coverage),
            id if id == BACKUPDR_RESTORE_OPERATIONS.id => Some(&self.backupdr_restore_operations),
            id if id == BACKUPDR_VAULT_IMMUTABILITY_LOCK.id => {
                Some(&self.backupdr_vault_immutability)
            }
            id if id == BACKUPDR_VAULT_SECURITY_AND_RESILIENCE.id => {
                Some(&self.backupdr_vault_security)
            }
            id if id == CLOUD_LOGGING_APP_CONTROL_EVENTS.id => {
                Some(&self.cloud_logging_app_control)
            }
            id if id == STORAGE_BUCKET_LOCK_IMMUTABILITY.id => Some(&self.storage_bucket_lock),
            id if id == UNSUPPORTED_ONLINE_SERVICE_RUNTIMES.id => {
                Some(&self.unsupported_online_service_runtimes)
            }
            id if id == SCC_THREAT_FINDINGS_TRIAGED.id => Some(&self.scc_threat_triage),
            id if id == LOGGING_SINKS_AND_ALERTS.id => Some(&self.logging_sinks_and_alerts),
            id if id == LOGGING_BUCKET_AND_SINK_IMMUTABILITY.id => {
                Some(&self.log_storage_protection)
            }
            _ => None,
        }
    }

    pub fn with_cloud_logging_settings(mut self, settings: Settings) -> Self {
        self.cloud_logging_app_control = settings;
        self
    }

    pub fn with_approved_backup_admins(mut self, principals: &[&str]) -> Self {
        self.backupdr_vault_iam = self.backupdr_vault_iam.with_for(
            PARAMETERS[0].parameters,
            APPROVED_BACKUP_ADMIN_PRINCIPALS.key,
            SettingValue::Names {
                names: principals.iter().map(|p| (*p).to_owned()).collect(),
            },
        );
        self
    }

    pub fn with_no_approved_backup_admins(self) -> Self {
        self.with_approved_backup_admins(&[])
    }

    pub fn with_app_control_policy_assignment_ids(mut self, ids: &[&str]) -> Self {
        self.osconfig_app_control = self.osconfig_app_control.with_for(
            PARAMETERS[1].parameters,
            APP_CONTROL_POLICY_ASSIGNMENT_IDS.key,
            SettingValue::Names {
                names: ids.iter().map(|id| (*id).to_owned()).collect(),
            },
        );
        self
    }

    pub fn with_vm_os_support_date_overrides(mut self, overrides: &[&str]) -> Self {
        self.vm_os_version_and_eol = self.vm_os_version_and_eol.with_for(
            PARAMETERS[2].parameters,
            VM_OS_SUPPORT_DATE_OVERRIDES.key,
            SettingValue::Names {
                names: overrides.iter().map(|entry| (*entry).to_owned()).collect(),
            },
        );
        self
    }

    pub fn with_no_vm_os_support_date_overrides(self) -> Self {
        self.with_vm_os_support_date_overrides(&[])
    }

    pub fn with_vm_os_release_currency_overrides(mut self, overrides: &[&str]) -> Self {
        self.vm_os_release_currency = self.vm_os_release_currency.with_for(
            PARAMETERS[10].parameters,
            VM_OS_RELEASE_CURRENCY_OVERRIDES.key,
            SettingValue::Names {
                names: overrides.iter().map(|entry| (*entry).to_owned()).collect(),
            },
        );
        self
    }

    pub fn with_no_vm_os_release_currency_overrides(self) -> Self {
        self.with_vm_os_release_currency_overrides(&[])
    }

    pub fn with_plan_min_backup_retention_days(mut self, days: u16) -> Self {
        self.backupdr_plan_coverage = self.backupdr_plan_coverage.with_for(
            PARAMETERS[3].parameters,
            PLAN_MIN_BACKUP_RETENTION_DAYS.key,
            SettingValue::Days { days },
        );
        self
    }

    pub fn with_max_backup_age_hours(mut self, hours: u32) -> Self {
        self.backupdr_plan_coverage = self.backupdr_plan_coverage.with_for(
            PARAMETERS[3].parameters,
            MAX_BACKUP_AGE_HOURS.key,
            SettingValue::Label {
                label: hours.to_string(),
            },
        );
        self
    }

    pub fn with_restore_test_interval_days(mut self, days: u16) -> Self {
        self.backupdr_restore_operations = self.backupdr_restore_operations.with_for(
            PARAMETERS[4].parameters,
            RESTORE_TEST_INTERVAL_DAYS.key,
            SettingValue::Days { days },
        );
        self
    }

    pub fn with_vault_min_backup_retention_days(mut self, days: u16) -> Self {
        self.backupdr_vault_immutability = self.backupdr_vault_immutability.with_for(
            PARAMETERS[5].parameters,
            VAULT_MIN_BACKUP_RETENTION_DAYS.key,
            SettingValue::Days { days },
        );
        self
    }

    pub fn with_require_backup_vault_cmek(mut self, require: bool) -> Self {
        self.backupdr_vault_security = self.backupdr_vault_security.with_for(
            PARAMETERS[6].parameters,
            REQUIRE_BACKUP_VAULT_CMEK.key,
            SettingValue::Label {
                label: if require { "true" } else { "false" }.to_owned(),
            },
        );
        self
    }

    pub fn with_allowed_backup_vault_locations(mut self, locations: &[&str]) -> Self {
        self.backupdr_vault_security = self.backupdr_vault_security.with_for(
            PARAMETERS[6].parameters,
            ALLOWED_BACKUP_VAULT_LOCATIONS.key,
            SettingValue::Names {
                names: locations.iter().map(|loc| (*loc).to_owned()).collect(),
            },
        );
        self
    }

    pub fn with_app_control_log_window_hours(mut self, hours: u32) -> Self {
        self.cloud_logging_app_control = self.cloud_logging_app_control.with_for(
            PARAMETERS[7].parameters,
            APP_CONTROL_LOG_WINDOW_HOURS.key,
            SettingValue::Label {
                label: hours.to_string(),
            },
        );
        self
    }

    pub fn with_backup_buckets(mut self, buckets: &[&str]) -> Self {
        self.storage_bucket_lock = self.storage_bucket_lock.with_for(
            PARAMETERS[8].parameters,
            BACKUP_BUCKETS.key,
            SettingValue::Names {
                names: buckets.iter().map(|bucket| (*bucket).to_owned()).collect(),
            },
        );
        self
    }

    pub fn with_bucket_min_backup_retention_days(mut self, days: u16) -> Self {
        self.storage_bucket_lock = self.storage_bucket_lock.with_for(
            PARAMETERS[8].parameters,
            BUCKET_MIN_BACKUP_RETENTION_DAYS.key,
            SettingValue::Days { days },
        );
        self
    }

    pub fn with_runtime_support_date_overrides(mut self, overrides: &[&str]) -> Self {
        self.unsupported_online_service_runtimes =
            self.unsupported_online_service_runtimes.with_for(
                PARAMETERS[9].parameters,
                RUNTIME_SUPPORT_DATE_OVERRIDES.key,
                SettingValue::Names {
                    names: overrides.iter().map(|entry| (*entry).to_owned()).collect(),
                },
            );
        self
    }

    pub fn with_no_runtime_support_date_overrides(self) -> Self {
        self.with_runtime_support_date_overrides(&[])
    }

    fn with_scc_threat_triage_label(mut self, key: &str, label: String) -> Self {
        self.scc_threat_triage = self.scc_threat_triage.with_for(
            PARAMETERS[SCC_THREAT_TRIAGE_PARAMETERS_INDEX].parameters,
            key,
            SettingValue::Label { label },
        );
        self
    }

    pub fn with_triage_min_severity(self, severity: &str) -> Self {
        self.with_scc_threat_triage_label(TRIAGE_MIN_SEVERITY.key, severity.to_owned())
    }

    pub fn with_critical_triage_sla_hours(self, hours: u32) -> Self {
        self.with_scc_threat_triage_label(CRITICAL_TRIAGE_SLA_HOURS.key, hours.to_string())
    }

    pub fn with_high_triage_sla_hours(self, hours: u32) -> Self {
        self.with_scc_threat_triage_label(HIGH_TRIAGE_SLA_HOURS.key, hours.to_string())
    }

    pub fn with_medium_triage_sla_hours(self, hours: u32) -> Self {
        self.with_scc_threat_triage_label(MEDIUM_TRIAGE_SLA_HOURS.key, hours.to_string())
    }

    pub fn with_low_triage_sla_hours(self, hours: u32) -> Self {
        self.with_scc_threat_triage_label(LOW_TRIAGE_SLA_HOURS.key, hours.to_string())
    }

    fn with_log_analysis_names(mut self, key: &str, names: &[&str]) -> Self {
        self.logging_sinks_and_alerts = self.logging_sinks_and_alerts.with_for(
            PARAMETERS[log_sinks_and_alerts::PARAMETERS_INDEX].parameters,
            key,
            SettingValue::Names {
                names: names.iter().map(|name| (*name).to_owned()).collect(),
            },
        );
        self
    }

    /// Central log sink destinations; an empty list confirms none.
    pub fn with_siem_sink_destinations(self, destinations: &[&str]) -> Self {
        self.with_log_analysis_names(SIEM_SINK_DESTINATIONS.key, destinations)
    }

    /// Required log-based alert policies; an empty list confirms none.
    pub fn with_log_alert_policies(self, policies: &[&str]) -> Self {
        self.with_log_analysis_names(LOG_ALERT_POLICIES.key, policies)
    }

    fn with_log_protection(mut self, key: &str, value: SettingValue) -> Self {
        self.log_storage_protection = self.log_storage_protection.with_for(
            PARAMETERS[log_storage_protection::PARAMETERS_INDEX].parameters,
            key,
            value,
        );
        self
    }

    /// Cloud Logging bucket IDs that must be locked; an empty list confirms none.
    pub fn with_log_buckets(self, buckets: &[&str]) -> Self {
        self.with_log_protection(
            LOG_BUCKETS.key,
            SettingValue::Names {
                names: buckets.iter().map(|bucket| (*bucket).to_owned()).collect(),
            },
        )
    }

    pub fn with_min_log_retention_days(self, days: u16) -> Self {
        self.with_log_protection(MIN_LOG_RETENTION_DAYS.key, SettingValue::Days { days })
    }

    /// Principals approved to hold log administration roles; an empty list confirms none.
    pub fn with_approved_log_admins(self, principals: &[&str]) -> Self {
        self.with_log_protection(
            APPROVED_LOG_ADMIN_PRINCIPALS.key,
            SettingValue::Names {
                names: principals.iter().map(|p| (*p).to_owned()).collect(),
            },
        )
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct UnreadableReason {
    reason: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(
    tag = "kind",
    content = "data",
    rename_all = "snake_case",
    deny_unknown_fields
)]
enum JudgedPayload<T> {
    Evaluated(T),
    Unreadable(UnreadableReason),
}

fn parse_judged<T: serde::de::DeserializeOwned>(
    judged: &Judged<'_>,
    parameters: &[Parameter],
) -> Option<JudgedPayload<T>> {
    if !judged.settings.conforms(parameters) {
        return None;
    }
    let payload: JudgedPayload<T> = serde_json::from_value(judged.judged.clone()).ok()?;
    if let JudgedPayload::Unreadable(ref unreadable) = payload
        && unreadable.reason.trim().is_empty()
    {
        return None;
    }
    Some(payload)
}

fn serialize_evaluated<T: Serialize>(inputs: &T) -> Value {
    serde_json::to_value(JudgedPayload::Evaluated(inputs))
        .expect("Google Cloud Essential Eight judged payload must serialize")
}

fn finalize_judged<T: Serialize>(
    outcome: Outcome,
    observed_any: bool,
    gaps: &[SourceError],
    facts: Vec<Fact>,
    settings: &Settings,
    inputs: &T,
) -> RuleEvaluation {
    RuleEvaluation {
        evaluation: Evaluation {
            resources: Default::default(),
            outcome,
            coverage: coverage(observed_any, gaps),
            facts,
        },
        settings: Some(settings.clone()),
        blocking_settings: Vec::new(),
        judged: Some(serialize_evaluated(inputs)),
    }
}

fn with_setting_not_set(
    mut eval: RuleEvaluation,
    blocking_settings: impl IntoIterator<Item = &'static str>,
    observed_any: bool,
) -> RuleEvaluation {
    let mut blocking = Vec::new();
    for key in blocking_settings {
        if !blocking.contains(&key) {
            blocking.push(key);
        }
    }
    if !blocking.is_empty() {
        eval.evaluation.resources.unknown();
    }
    if !blocking.is_empty() && eval.evaluation.outcome == Outcome::InsufficientEvidence {
        let observed = observed_any
            && eval.evaluation.coverage.state()
                != crate::connector_contract::CoverageState::Unknown;
        eval.evaluation.coverage = eval
            .evaluation
            .coverage
            .and(observed, CoverageReason::SettingNotSet);
        eval.blocking_settings = blocking;
    }
    eval
}

fn unread_source(rule_id: &str) -> &'static str {
    match rule_id {
        id if id == BACKUPDR_VAULT_IAM_CONTROLS.id => BACKUP_DR_IAM_SOURCE,
        id if id == OSCONFIG_APP_CONTROL_POLICIES.id => OS_CONFIG_POLICY_SOURCE,
        id if id == VM_OS_VERSION_AND_EOL.id || id == VM_OS_RELEASE_CURRENCY.id => {
            OS_CONFIG_INVENTORY_SOURCE
        }
        id if id == BACKUPDR_PLAN_COVERAGE_AND_JOBS.id => BACKUP_DR_PLAN_SOURCE,
        id if id == BACKUPDR_RESTORE_OPERATIONS.id => BACKUP_DR_OPS_SOURCE,
        id if id == BACKUPDR_VAULT_IMMUTABILITY_LOCK.id
            || id == BACKUPDR_VAULT_SECURITY_AND_RESILIENCE.id =>
        {
            BACKUP_DR_VAULT_SOURCE
        }
        id if id == CLOUD_LOGGING_APP_CONTROL_EVENTS.id => LOGGING_SOURCE,
        id if id == STORAGE_BUCKET_LOCK_IMMUTABILITY.id => STORAGE_LOCK_SOURCE,
        id if id == UNSUPPORTED_ONLINE_SERVICE_RUNTIMES.id => RUNTIMES_SOURCE,
        id if id == SCC_THREAT_FINDINGS_TRIAGED.id => threat_triage::SCC_THREAT_SOURCE,
        id if id == LOGGING_SINKS_AND_ALERTS.id => log_sinks_and_alerts::LOG_ANALYSIS_SOURCE,
        id if id == LOGGING_BUCKET_AND_SINK_IMMUTABILITY.id => {
            log_storage_protection::LOG_PROTECTION_SOURCE
        }
        _ => "Google Cloud",
    }
}

/// Serializes an explicit `unreadable` replay payload for judged Essential Eight rules.
pub(crate) fn unreadable_judged(reason: &str) -> Value {
    let reason = if reason.trim().is_empty() {
        "check record unreadable"
    } else {
        reason
    };
    serde_json::to_value(JudgedPayload::<()>::Unreadable(UnreadableReason {
        reason: reason.to_owned(),
    }))
    .expect("unreadable judged payload must serialize")
}

/// Returns the parameter definitions for a parameterized Google Cloud Essential Eight rule, if any.
pub(crate) fn rule_parameters(rule_id: &str) -> Option<&'static [Parameter]> {
    PARAMETERS
        .iter()
        .find(|rule| rule.rule_id == rule_id)
        .map(|rule| rule.parameters)
}

/// Builds an unreadable `@2` check result with conforming `settings` and an explicit `unreadable`
/// replay payload so offline replay and connector-record export succeed even when auth or org walk
/// failed before collection.
pub(crate) fn unread_check(
    rule: &RuleIdentity,
    project: &Project,
    error: SourceError,
    e8_settings: &EssentialEightSettings,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
) -> Option<CheckResult> {
    let rule_settings = e8_settings.for_rule(rule.id)?;
    let source = unread_source(rule.id);
    let observations = vec![Observation {
        key: "not-read-0".to_owned(),
        label: "Not read".to_owned(),
        detail: format!(
            "Part of the project could not be read: {}.",
            error.describe()
        ),
        source: format!("{source}, project {}", project.id),
        observed_at: finished_at,
    }];
    let judged = unreadable_judged(error.describe());
    let base = CheckResult::new(
        Collection {
            rule: *rule,
            target: Target {
                id: project.id.clone(),
                name: project.name.clone(),
            },
            run: CollectionRun {
                requested_scope: vec![project.id.clone()],
                window_from: None,
                as_of: finished_at,
                collector_version: COLLECTOR_VERSION,
                started_at,
                finished_at,
            },
            coverage: Coverage::interrupted(false, error.reason()),
        },
        Outcome::InsufficientEvidence,
        observations,
        format!("{} in Google Cloud project {}.", rule.title, project.name),
    )
    .with_judged(judged);
    let with_recorded = base.clone().with_settings(rule_settings.clone());
    if crate::connector_contract::portable::fits(super::rules::MAX_WORKSPACE_ID, &with_recorded) {
        return Some(with_recorded);
    }
    Some(match rule_parameters(rule.id) {
        Some(params) => base.with_settings(Settings::defaults(params)),
        None => with_recorded,
    })
}

fn empty_required_list_detail(parameter: &Parameter) -> String {
    format!(
        "{} ({}) is confirmed empty; configure at least one entry on this test's Settings page.",
        parameter.label, parameter.key
    )
}

fn normalize_override_key(raw: &str) -> String {
    raw.split(':')
        .map(lifecycle_catalog::normalize_identifier)
        .collect::<Vec<_>>()
        .join(":")
}

fn find_exact_override<T: Copy>(overrides: &BTreeMap<String, T>, canonical_key: &str) -> Option<T> {
    if let Some(&value) = overrides.get(canonical_key) {
        return Some(value);
    }
    overrides.iter().find_map(|(raw_key, &value)| {
        (normalize_override_key(raw_key) == canonical_key).then_some(value)
    })
}

fn prefix_version_matches(observed: &str, prefix: &str) -> bool {
    observed == prefix
        || (observed.len() > prefix.len()
            && observed.starts_with(prefix)
            && matches!(observed.as_bytes()[prefix.len()], b'.' | b'-'))
}

fn find_platform_override<T: Copy>(
    overrides: &BTreeMap<String, T>,
    normalized_platform: &str,
    normalized_version: &str,
) -> Option<T> {
    let exact_key = format!("{normalized_platform}:{normalized_version}");
    if let Some(value) = find_exact_override(overrides, &exact_key) {
        return Some(value);
    }
    let mut best: Option<(usize, T)> = None;
    for (raw_key, &value) in overrides {
        let normalized = normalize_override_key(raw_key);
        let Some((platform, prefix)) = normalized.split_once(':') else {
            continue;
        };
        if platform == normalized_platform
            && !prefix.is_empty()
            && prefix_version_matches(normalized_version, prefix)
            && best.as_ref().is_none_or(|(len, _)| prefix.len() > *len)
        {
            best = Some((prefix.len(), value));
        }
    }
    best.map(|(_, value)| value)
}

fn vm_boot_disk_licenses(instance: &Value) -> Vec<String> {
    let mut licenses = BTreeSet::new();
    for disk in instance["disks"].as_array().into_iter().flatten() {
        if disk["boot"].as_bool() != Some(true) {
            continue;
        }
        for raw in disk["licenses"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
        {
            let lower = raw.trim().to_ascii_lowercase();
            if lower.is_empty() {
                continue;
            }
            let tail = if let Some((_, after)) = lower.rsplit_once("/licenses/") {
                after.split(['/', '?', '#']).next().unwrap_or(after)
            } else {
                lower.as_str()
            };
            let token = tail.trim();
            if !token.is_empty() {
                licenses.insert(token.to_owned());
            }
        }
    }
    licenses.into_iter().collect()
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

fn is_strictly_sorted<T: Ord>(items: &[T]) -> bool {
    items.windows(2).all(|pair| pair[0] < pair[1])
}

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
        resources: Default::default(),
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

/// The vault listing finished and the project has no Backup and DR backup vault to check.
fn no_backup_vaults(snapshot: &Snapshot) -> bool {
    snapshot.backup_vaults.gaps.is_empty() && active_vaults(snapshot).is_empty()
}

const NO_VAULTS_DETAIL: &str =
    "The project has no Backup and DR backup vault, so this test does not apply.";

fn active_vaults(snapshot: &Snapshot) -> Vec<&Value> {
    listed(&snapshot.backup_vaults)
        .filter(|vault| {
            let state = vault["state"].as_str().and_then(normalize_enum_upper);
            !matches!(state.as_deref(), Some("DELETING" | "DELETED"))
        })
        .collect()
}

pub(crate) fn running_vms(snapshot: &Snapshot) -> Vec<&Value> {
    listed(&snapshot.compute_instances)
        .filter(|instance| {
            // A VM whose status is not stated may be running, so it is judged.
            instance["status"]
                .as_str()
                .and_then(normalize_enum_upper)
                .is_none_or(|status| status == "RUNNING")
        })
        .collect()
}

/// The Compute Engine listing was read in full and no VM runs: a test of running VMs has nothing to judge.
fn no_running_vms(snapshot: &Snapshot) -> bool {
    snapshot.compute_instances.gaps.is_empty() && running_vms(snapshot).is_empty()
}

fn no_running_vms_fact(source: &'static str) -> Fact {
    Fact {
        key: "no-running-vms".to_owned(),
        label: "No running VMs",
        detail: "The project runs no Compute Engine VM, so this test does not apply.".to_owned(),
        source,
    }
}

/// Not applicable for a test of running VMs when none runs. Other sources' gaps do not matter then:
/// an OS Config API left off in a project without VMs is not missing evidence.
fn not_applicable_no_vms(snapshot: &Snapshot, source: &'static str) -> Evaluation {
    Evaluation {
        resources: Default::default(),
        outcome: Outcome::NotApplicable,
        coverage: coverage(!snapshot.compute_instances.items.is_empty(), &[]),
        facts: vec![no_running_vms_fact(source)],
    }
}

pub(crate) fn vm_is_internet_facing(instance: &Value) -> bool {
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

fn is_zero(count: &usize) -> bool {
    *count == 0
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct BackupVaultIamInputs {
    /// The read finished and the project has none of what this test checks, so the test does
    /// not apply. Absent on runs recorded before this field existed.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    none_exist: bool,
    no_active_vaults: bool,
    has_unrestricted_vault: bool,
    has_public_backup_grant: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    restricted_principals: Vec<String>,
    #[serde(default, skip_serializing_if = "is_zero")]
    unapproved_omitted: usize,
}

impl BackupVaultIamInputs {
    fn consistent(&self) -> bool {
        if self.none_exist && !self.no_active_vaults {
            return false;
        }
        if self.no_active_vaults {
            return !self.has_unrestricted_vault
                && !self.has_public_backup_grant
                && self.restricted_principals.is_empty()
                && self.unapproved_omitted == 0;
        }
        self.restricted_principals
            .len()
            .checked_add(self.unapproved_omitted)
            .is_some()
            && is_strictly_sorted(&self.restricted_principals)
            && self
                .restricted_principals
                .iter()
                .all(|p| !p.is_empty() && !p.bytes().any(|b| b.is_ascii_uppercase()))
    }
}

fn backupdr_vault_iam_outcome(inputs: &BackupVaultIamInputs, settings: &Settings) -> Outcome {
    if inputs.none_exist {
        return Outcome::NotApplicable;
    }
    if inputs.no_active_vaults {
        return Outcome::InsufficientEvidence;
    }
    let allowlist = settings.names(APPROVED_BACKUP_ADMIN_PRINCIPALS.key);
    let has_unapproved = allowlist.as_ref().is_some_and(|approved| {
        inputs.unapproved_omitted > 0
            || inputs
                .restricted_principals
                .iter()
                .any(|principal| !approved.contains(principal))
    });
    if inputs.has_unrestricted_vault || inputs.has_public_backup_grant || has_unapproved {
        Outcome::Failed
    } else if allowlist.is_none() {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    }
}

fn judge_backupdr_vault_iam(judged: &Judged<'_>) -> Option<Outcome> {
    match parse_judged::<BackupVaultIamInputs>(judged, PARAMETERS[0].parameters)? {
        JudgedPayload::Unreadable(_) => Some(Outcome::InsufficientEvidence),
        JudgedPayload::Evaluated(inputs) => {
            if !inputs.consistent() {
                return None;
            }
            if inputs.unapproved_omitted > 0
                && judged
                    .settings
                    .names(APPROVED_BACKUP_ADMIN_PRINCIPALS.key)
                    .is_none()
            {
                return None;
            }
            Some(backupdr_vault_iam_outcome(&inputs, &judged.settings))
        }
    }
}

/// Trims unapproved principals from a serialized `BackupVaultIamInputs` judged payload while
/// keeping every approved principal plus up to `keep_unapproved` shortest unapproved principals
/// (preserving sorted order) and counting omitted unapproved principals in `unapprovedOmitted`,
/// so offline replay produces the exact same `Outcome::Failed`. When an unconditional failure
/// (`has_unrestricted_vault` or `has_public_backup_grant`) already decides `Outcome::Failed`,
/// clears `restricted_principals` and `unapproved_omitted` so replay stays `Outcome::Failed` even
/// when `approved_backup_admin_principals` is unset.
pub(crate) fn trim_backupdr_vault_iam_judged(
    judged: &Value,
    settings: Option<&Settings>,
    keep_unapproved: usize,
) -> Option<Value> {
    let JudgedPayload::Evaluated(mut inputs) =
        serde_json::from_value::<JudgedPayload<BackupVaultIamInputs>>(judged.clone()).ok()?
    else {
        return None;
    };
    if inputs.no_active_vaults || !inputs.consistent() {
        return None;
    }
    if inputs.has_unrestricted_vault || inputs.has_public_backup_grant {
        inputs.restricted_principals.clear();
        inputs.unapproved_omitted = 0;
        if !inputs.consistent() {
            return None;
        }
        return Some(serialize_evaluated(&inputs));
    }
    let allowlist: BTreeSet<String> = settings?
        .names(APPROVED_BACKUP_ADMIN_PRINCIPALS.key)?
        .into_iter()
        .collect();
    let keep_unapproved_indices: BTreeSet<usize> = if keep_unapproved == 0 {
        BTreeSet::new()
    } else {
        let mut unapproved: Vec<(usize, usize)> = Vec::new();
        for (index, principal) in inputs.restricted_principals.iter().enumerate() {
            if !allowlist.contains(principal) {
                unapproved.push((principal.len(), index));
            }
        }
        if keep_unapproved < unapproved.len() {
            unapproved.sort_unstable();
            unapproved.truncate(keep_unapproved);
        }
        unapproved.into_iter().map(|(_, index)| index).collect()
    };
    let mut kept_principals = Vec::with_capacity(inputs.restricted_principals.len());
    let mut omitted_now = 0usize;
    for (index, principal) in inputs.restricted_principals.into_iter().enumerate() {
        if allowlist.contains(&principal) || keep_unapproved_indices.contains(&index) {
            kept_principals.push(principal);
        } else {
            omitted_now = omitted_now.checked_add(1)?;
        }
    }
    inputs.unapproved_omitted = inputs.unapproved_omitted.checked_add(omitted_now)?;
    inputs.restricted_principals = kept_principals;
    if !inputs.consistent() {
        return None;
    }
    Some(serialize_evaluated(&inputs))
}

fn backupdr_vault_iam_controls(snapshot: &Snapshot, settings: &Settings) -> RuleEvaluation {
    let mut gaps = snapshot.backup_vaults.gaps.clone();
    let mut facts = Vec::new();
    let vaults = active_vaults(snapshot);
    let observed_any = !snapshot.backup_vaults.items.is_empty() || snapshot.iam_policy.is_ok();

    if vaults.is_empty() {
        if gaps.is_empty() {
            facts.push(Fact {
                key: "no-active-vaults".to_owned(),
                label: "No BackupVaults found",
                detail: NO_VAULTS_DETAIL.to_owned(),
                source: BACKUP_DR_VAULT_SOURCE,
            });
        } else {
            facts.extend(gap_facts(BACKUP_DR_IAM_SOURCE, &gaps));
        }
        let inputs = BackupVaultIamInputs {
            none_exist: no_backup_vaults(snapshot),
            no_active_vaults: true,
            has_unrestricted_vault: false,
            has_public_backup_grant: false,
            restricted_principals: Vec::new(),
            unapproved_omitted: 0,
        };
        let outcome = backupdr_vault_iam_outcome(&inputs, settings);
        return finalize_judged(outcome, observed_any, &gaps, facts, settings, &inputs);
    }

    let mut resources = Resources::default();
    let mut has_unrestricted_vault = false;
    for (index, vault) in vaults.iter().enumerate() {
        let name = vault["name"].as_str().unwrap_or("unnamed vault");
        if vault["accessRestriction"]
            .as_str()
            .and_then(normalize_enum_upper)
            .as_deref()
            == Some("UNRESTRICTED")
        {
            has_unrestricted_vault = true;
            resources.vault(&snapshot.project, name);
            facts.push(Fact {
                key: format!("vault-unrestricted-{index}"),
                label: "Unrestricted BackupVault",
                detail: format!("BackupVault {name} sets accessRestriction to UNRESTRICTED."),
                source: BACKUP_DR_VAULT_SOURCE,
            });
        }
    }

    let allowlist = settings.names(APPROVED_BACKUP_ADMIN_PRINCIPALS.key);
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

    let mut has_public_backup_grant = false;
    let mut restricted_principals = BTreeSet::new();
    for (index, (scope, role, member)) in policy_grants.into_iter().enumerate() {
        let Some(norm_member) = normalize_iam_principal(&member) else {
            continue;
        };
        if is_backupdr_service_agent(&norm_member) {
            continue;
        }
        if matches!(norm_member.as_str(), "allusers" | "allauthenticatedusers") {
            has_public_backup_grant = true;
            resources.unknown();
            facts.push(Fact {
                key: format!("public-backup-binding-{index}"),
                label: "Public backup access",
                detail: format!("{member} holds {role} on {scope} hosting BackupVaults."),
                source: BACKUP_DR_IAM_SOURCE,
            });
            continue;
        }
        restricted_principals.insert(norm_member.clone());
        if let Some(approved) = &allowlist
            && !approved.contains(&norm_member)
        {
            resources.principal(&snapshot.project, &member);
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
        resources.unknown();
        facts.push(Fact {
            key: "missing-approved-backup-admins".to_owned(),
            label: "Approved backup admins unset",
            detail: test_settings::missing_setting_detail(&APPROVED_BACKUP_ADMIN_PRINCIPALS),
            source: BACKUP_DR_IAM_SOURCE,
        });
    }

    let inputs = BackupVaultIamInputs {
        none_exist: false,
        no_active_vaults: false,
        has_unrestricted_vault,
        has_public_backup_grant,
        restricted_principals: restricted_principals.into_iter().collect(),
        unapproved_omitted: 0,
    };
    let outcome = backupdr_vault_iam_outcome(&inputs, settings);
    facts.extend(gap_facts(BACKUP_DR_IAM_SOURCE, &gaps));
    with_setting_not_set(
        finalize_judged(outcome, observed_any, &gaps, facts, settings, &inputs)
            .with_resources(resources),
        allowlist
            .is_none()
            .then_some(APPROVED_BACKUP_ADMIN_PRINCIPALS.key),
        observed_any,
    )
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
    let mut resources = Resources::default();
    let mut failed = false;
    let mut undecided = false;
    let vms = running_vms(snapshot);
    let observed_any = !snapshot.compute_instances.items.is_empty()
        || !snapshot.osconfig_vuln_reports.items.is_empty();

    if no_running_vms(snapshot) {
        return not_applicable_no_vms(snapshot, OS_CONFIG_VULN_SOURCE);
    }
    if vms.is_empty() {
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
                resources.vm(&snapshot.project, vm);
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

    if undecided {
        resources.unknown();
    }
    finalize(failed, undecided, observed_any, &gaps, facts).with_resources(resources)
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
    let mut resources = Resources::default();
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
                resources.vm(&snapshot.project, vm);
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
            resources.nested(&snapshot.project, &["scanConfigs"], config["name"].as_str());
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
            resources.nested(&snapshot.project, &["scanConfigs"], config["name"].as_str());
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
                resources.nested(&snapshot.project, &["scanConfigs"], config["name"].as_str());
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
        resources.child(
            &snapshot.project,
            "services",
            Some("containerscanning.googleapis.com"),
        );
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

    if undecided {
        resources.unknown();
    }
    finalize(failed, undecided, observed_any, &gaps, facts).with_resources(resources)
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
    let mut gaps = snapshot.scc_findings.gaps.clone();
    let mut facts = gap_facts(SCC_SOURCE, &gaps);
    let mut resources = Resources::default();
    let mut failed = false;
    let mut undecided = false;
    let scanners = enabled_vulnerability_scanners(snapshot);
    if !scanners.is_empty() {
        facts.push(Fact {
            key: "vulnerability-scanners".to_owned(),
            label: "Vulnerability scanners on",
            detail: format!("Effectively ENABLED: {}.", scanners.join(", ")),
            source: SCC_SOURCE,
        });
    } else if listed(&snapshot.scc_findings).next().is_none() {
        // Nothing looked for vulnerabilities, so an empty list proves nothing.
        undecided = true;
        push_unique_gaps(&mut gaps, &snapshot.scc_services.gaps);
        facts.push(Fact {
            key: "no-vulnerability-scanner".to_owned(),
            label: "No vulnerability scanner on",
            detail: "Security Command Center lists no vulnerability finding, and none of its vulnerability scanners (Web Security Scanner, VM Manager, Vulnerability Assessment, Notebook Security Scanner) is known to be ENABLED for the project, so the absence of findings proves nothing.".to_owned(),
            source: SCC_SOURCE,
        });
    }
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
            resources.target(&snapshot.project, finding["resourceName"].as_str());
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

    if undecided {
        resources.unknown();
    }
    finalize(failed, undecided, observed_any, &gaps, facts).with_resources(resources)
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Ord, PartialOrd, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct VmPolicyReportSummary {
    assignment_id: String,
    has_non_compliant: bool,
    has_unknown_or_empty: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Ord, PartialOrd, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct VmAppControlProfile {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    zone: Option<String>,
    has_any_policy_report: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    reports: Vec<VmPolicyReportSummary>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct OsConfigAppControlInputs {
    running_vm_count: usize,
    /// A complete Compute Engine listing found no running VM, so the test does not apply. Left out
    /// when false, so records written before this field replay unchanged.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    no_vms: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    zone_assignments: Vec<(String, String)>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    vm_profiles: Vec<VmAppControlProfile>,
}

impl OsConfigAppControlInputs {
    fn consistent(&self) -> bool {
        if (self.running_vm_count == 0) != self.vm_profiles.is_empty() {
            return false;
        }
        if self.no_vms && self.running_vm_count != 0 {
            return false;
        }
        if self.vm_profiles.len() > self.running_vm_count {
            return false;
        }
        is_strictly_sorted(&self.zone_assignments)
            && self.zone_assignments.iter().all(|(zone, id)| {
                !zone.is_empty()
                    && !id.is_empty()
                    && !zone.bytes().any(|b| b.is_ascii_uppercase())
                    && !id.bytes().any(|b| b.is_ascii_uppercase())
            })
            && is_strictly_sorted(&self.vm_profiles)
            && self.vm_profiles.iter().all(|profile| {
                profile
                    .zone
                    .as_deref()
                    .is_none_or(|z| !z.is_empty() && !z.bytes().any(|b| b.is_ascii_uppercase()))
                    && (profile.reports.is_empty() || profile.has_any_policy_report)
                    && is_strictly_sorted(&profile.reports)
                    && profile.reports.iter().all(|report| {
                        !report.assignment_id.is_empty()
                            && !report.assignment_id.bytes().any(|b| b.is_ascii_uppercase())
                    })
            })
    }
}

fn configured_app_control_ids(settings: &Settings) -> Option<BTreeSet<String>> {
    let raw = settings.names(APP_CONTROL_POLICY_ASSIGNMENT_IDS.key)?;
    let ids: BTreeSet<String> = raw
        .iter()
        .filter_map(|entry| extract_os_policy_assignment_id(entry))
        .collect();
    (!ids.is_empty()).then_some(ids)
}

fn osconfig_app_control_outcome(inputs: &OsConfigAppControlInputs, settings: &Settings) -> Outcome {
    if inputs.no_vms {
        return Outcome::NotApplicable;
    }
    let Some(configured_ids) = configured_app_control_ids(settings) else {
        return Outcome::InsufficientEvidence;
    };
    if inputs.running_vm_count == 0 {
        return Outcome::Passed;
    }
    let zones_with_assignment: BTreeSet<&str> = inputs
        .zone_assignments
        .iter()
        .filter(|(_, id)| configured_ids.contains(id))
        .map(|(zone, _)| zone.as_str())
        .collect();
    let mut failed = false;
    let mut undecided = false;
    for profile in &inputs.vm_profiles {
        let matching: Vec<&VmPolicyReportSummary> = profile
            .reports
            .iter()
            .filter(|report| configured_ids.contains(&report.assignment_id))
            .collect();
        if matching.is_empty() {
            let assignment_in_zone = profile
                .zone
                .as_deref()
                .is_some_and(|zone| zones_with_assignment.contains(zone));
            if assignment_in_zone || profile.has_any_policy_report {
                failed = true;
            } else {
                undecided = true;
            }
            continue;
        }
        for report in matching {
            failed |= report.has_non_compliant;
            undecided |= report.has_unknown_or_empty;
        }
    }
    if failed {
        Outcome::Failed
    } else if undecided {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    }
}

fn judge_osconfig_app_control(judged: &Judged<'_>) -> Option<Outcome> {
    match parse_judged::<OsConfigAppControlInputs>(judged, PARAMETERS[1].parameters)? {
        JudgedPayload::Unreadable(_) => Some(Outcome::InsufficientEvidence),
        JudgedPayload::Evaluated(inputs) => inputs
            .consistent()
            .then(|| osconfig_app_control_outcome(&inputs, &judged.settings)),
    }
}

fn osconfig_app_control_policies(snapshot: &Snapshot, settings: &Settings) -> RuleEvaluation {
    let mut gaps = snapshot.compute_instances.gaps.clone();
    push_unique_gaps(&mut gaps, &snapshot.osconfig_policy_assignments.gaps);
    push_unique_gaps(&mut gaps, &snapshot.osconfig_policy_reports.gaps);
    let mut facts = gap_facts(OS_CONFIG_POLICY_SOURCE, &gaps);
    let observed_any = !snapshot.compute_instances.items.is_empty()
        || !snapshot.osconfig_policy_assignments.items.is_empty()
        || !snapshot.osconfig_policy_reports.items.is_empty();

    let configured_ids = configured_app_control_ids(settings);
    let vms = running_vms(snapshot);
    if no_running_vms(snapshot) {
        let inputs = OsConfigAppControlInputs {
            running_vm_count: 0,
            no_vms: true,
            zone_assignments: Vec::new(),
            vm_profiles: Vec::new(),
        };
        let eval = not_applicable_no_vms(snapshot, OS_CONFIG_POLICY_SOURCE);
        return finalize_judged(
            eval.outcome,
            observed_any,
            &[],
            eval.facts,
            settings,
            &inputs,
        );
    }

    let mut zone_assignments = BTreeSet::new();
    for assignment in listed(&snapshot.osconfig_policy_assignments) {
        let Some(name) = assignment["name"].as_str() else {
            continue;
        };
        let Some(id) = extract_os_policy_assignment_id(name) else {
            continue;
        };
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
            zone_assignments.insert((zone, id));
        }
    }

    let zones_with_configured: BTreeSet<&str> = configured_ids
        .as_ref()
        .into_iter()
        .flat_map(|ids| {
            zone_assignments
                .iter()
                .filter(|(_, id)| ids.contains(id))
                .map(|(zone, _)| zone.as_str())
        })
        .collect();

    let mut resources = Resources::default();
    let mut vm_profiles = BTreeSet::new();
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

        let mut report_summaries: BTreeMap<String, (bool, bool)> = BTreeMap::new();
        for report in &vm_reports {
            let Some(assignment_id) = report["osPolicyAssignment"]
                .as_str()
                .and_then(extract_os_policy_assignment_id)
            else {
                continue;
            };
            let entry = report_summaries
                .entry(assignment_id)
                .or_insert((false, false));
            match report["osPolicyCompliances"]
                .as_array()
                .filter(|list| !list.is_empty())
            {
                None => entry.1 = true,
                Some(compliances) => {
                    for policy in compliances {
                        match policy["complianceState"]
                            .as_str()
                            .and_then(normalize_enum_upper)
                            .as_deref()
                        {
                            Some("COMPLIANT") => {}
                            Some("NON_COMPLIANT") => entry.0 = true,
                            _ => entry.1 = true,
                        }
                    }
                }
            }
        }

        vm_profiles.insert(VmAppControlProfile {
            zone: vm_zone.clone(),
            has_any_policy_report: !vm_reports.is_empty(),
            reports: report_summaries
                .into_iter()
                .map(
                    |(assignment_id, (has_non_compliant, has_unknown_or_empty))| {
                        VmPolicyReportSummary {
                            assignment_id,
                            has_non_compliant,
                            has_unknown_or_empty,
                        }
                    },
                )
                .collect(),
        });

        let Some(ref configured_ids) = configured_ids else {
            continue;
        };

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
                .as_deref()
                .is_some_and(|zone| zones_with_configured.contains(zone));
            if assignment_in_zone || !vm_reports.is_empty() {
                resources.vm(&snapshot.project, vm);
                facts.push(Fact {
                    key: format!("missing-app-control-report-{vm_index}"),
                    label: "VM missing application control policy",
                    detail: format!(
                        "Running VM {vm_name} has no compliance report for the designated application control OS Policy Assignment."
                    ),
                    source: OS_CONFIG_POLICY_SOURCE,
                });
            } else {
                resources.unknown();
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
                resources.unknown();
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
            for (policy_index, policy) in compliances.iter().enumerate() {
                match policy["complianceState"]
                    .as_str()
                    .and_then(normalize_enum_upper)
                    .as_deref()
                {
                    Some("COMPLIANT") => {}
                    Some("NON_COMPLIANT") => {
                        resources.vm(&snapshot.project, vm);
                        facts.push(Fact {
                            key: format!(
                                "non-compliant-app-control-{vm_index}-{report_index}-{policy_index}"
                            ),
                            label: "Non-compliant application control policy",
                            detail: format!(
                                "VM {vm_name} reported NON_COMPLIANT for application control policy {}.",
                                policy["osPolicyId"].as_str().unwrap_or("unknown")
                            ),
                            source: OS_CONFIG_POLICY_SOURCE,
                        });
                    }
                    _ => {
                        resources.unknown();
                        facts.push(Fact {
                            key: format!(
                                "unknown-app-control-state-{vm_index}-{report_index}-{policy_index}"
                            ),
                            label: "Unknown compliance state",
                            detail: format!(
                                "VM {vm_name} reported an UNKNOWN or unrecognized application control compliance state for policy {}.",
                                policy["osPolicyId"].as_str().unwrap_or("unknown")
                            ),
                            source: OS_CONFIG_POLICY_SOURCE,
                        });
                    }
                }
            }
        }
    }

    if configured_ids.is_none() {
        let is_confirmed_none = matches!(
            settings
                .get(APP_CONTROL_POLICY_ASSIGNMENT_IDS.key)
                .map(|s| &s.state),
            Some(State::None)
        );
        facts.push(Fact {
            key: "missing-app-control-assignments".to_owned(),
            label: "Application control assignments unset",
            detail: if is_confirmed_none {
                empty_required_list_detail(&APP_CONTROL_POLICY_ASSIGNMENT_IDS)
            } else {
                test_settings::missing_setting_detail(&APP_CONTROL_POLICY_ASSIGNMENT_IDS)
            },
            source: OS_CONFIG_POLICY_SOURCE,
        });
    }

    let inputs = OsConfigAppControlInputs {
        running_vm_count: vms.len(),
        no_vms: false,
        zone_assignments: zone_assignments.into_iter().collect(),
        vm_profiles: vm_profiles.into_iter().collect(),
    };
    let outcome = osconfig_app_control_outcome(&inputs, settings);
    with_setting_not_set(
        finalize_judged(outcome, observed_any, &gaps, facts, settings, &inputs)
            .with_resources(resources),
        configured_ids
            .is_none()
            .then_some(APP_CONTROL_POLICY_ASSIGNMENT_IDS.key),
        observed_any,
    )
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
    let mut resources = Resources::default();
    let mut failed = false;
    let mut undecided = false;
    let vms = running_vms(snapshot);
    let observed_any = !snapshot.compute_instances.items.is_empty()
        || !snapshot.osconfig_inventories.items.is_empty();

    if no_running_vms(snapshot) {
        return not_applicable_no_vms(snapshot, OS_CONFIG_INVENTORY_SOURCE);
    }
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
        let os_names: Vec<&str> = ["shortName", "longName"]
            .iter()
            .filter_map(|field| inventory["osInfo"][*field].as_str())
            .filter(|name| !name.trim().is_empty())
            .collect();
        if os_names.is_empty() {
            undecided = true;
            facts.push(Fact {
                key: format!("unstated-os-{vm_index}"),
                label: "Operating system not stated",
                detail: format!(
                    "The OS inventory of running VM {vm_name} does not state its operating system, so it may run Windows."
                ),
                source: OS_CONFIG_INVENTORY_SOURCE,
            });
            continue;
        }
        if !os_names
            .iter()
            .any(|name| name.to_ascii_lowercase().contains("windows"))
        {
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
        let (mut ie11_found, mut dotnet_found) = (false, false);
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
                ie11_found = true;
                failed = true;
                resources.vm(&snapshot.project, vm);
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
                dotnet_found = true;
                failed = true;
                resources.vm(&snapshot.project, vm);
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
        // The inventory lists installed applications and updates, not Windows features, and
        // Windows installs both programs as features.
        // Reference: https://docs.cloud.google.com/compute/docs/instances/os-inventory-management
        let unproven = match (ie11_found, dotnet_found) {
            (true, true) => continue,
            (true, false) => ".NET Framework 3.5 is",
            (false, true) => "Internet Explorer 11 is",
            (false, false) => "Internet Explorer 11 and .NET Framework 3.5 are",
        };
        undecided = true;
        facts.push(Fact {
            key: format!("windows-features-not-listed-{vm_index}"),
            label: "Windows features not listed",
            detail: format!(
                "The OS inventory of Windows VM {vm_name} lists installed applications, not Windows features, so it cannot show that {unproven} absent."
            ),
            source: OS_CONFIG_INVENTORY_SOURCE,
        });
    }

    if undecided {
        resources.unknown();
    }
    finalize(failed, undecided, observed_any, &gaps, facts).with_resources(resources)
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Ord, PartialOrd, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct VmOsJudgedItem {
    short_name: String,
    version: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    boot_disk_licenses: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    catalog_entry_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    catalog_end_of_support_date: Option<NaiveDate>,
    #[serde(default)]
    catalog_no_published_end_date: bool,
}

impl VmOsJudgedItem {
    fn consistent(&self) -> bool {
        if self.short_name.is_empty()
            || self.version.is_empty()
            || self.short_name.bytes().any(|b| b.is_ascii_uppercase())
            || self.version.bytes().any(|b| b.is_ascii_uppercase())
            || !is_strictly_sorted(&self.boot_disk_licenses)
            || self
                .boot_disk_licenses
                .iter()
                .any(|lic| lic.is_empty() || lic.bytes().any(|b| b.is_ascii_uppercase()))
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
        if self.short_name.is_empty() || self.version.is_empty() {
            return SupportStatus::Unknown;
        }
        for license in &self.boot_disk_licenses {
            if lifecycle_catalog::gcp_vm_license_matches_os(
                license,
                &self.short_name,
                &self.version,
            ) && let Some(date) = find_exact_override(overrides, license)
            {
                return lifecycle_catalog::status_for_date(date, run_date);
            }
        }
        if let Some(date) = find_platform_override(overrides, &self.short_name, &self.version) {
            return lifecycle_catalog::status_for_date(date, run_date);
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
struct VmOsVersionInputs {
    catalog_version: String,
    /// A complete Compute Engine listing found no running VM, so the test does not apply. Left out
    /// when false, so records written before this field replay unchanged.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    no_vms: bool,
    missing_inventory_count: usize,
    unreadable_os_info_count: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    items: Vec<VmOsJudgedItem>,
}

impl VmOsVersionInputs {
    fn consistent(&self) -> bool {
        !self.catalog_version.is_empty()
            && is_strictly_sorted(&self.items)
            && self.items.iter().all(VmOsJudgedItem::consistent)
            && (!self.no_vms
                || (self.items.is_empty()
                    && self.missing_inventory_count == 0
                    && self.unreadable_os_info_count == 0))
    }
}

fn vm_os_version_outcome(
    inputs: &VmOsVersionInputs,
    settings: &Settings,
    run_date: NaiveDate,
) -> Outcome {
    if inputs.no_vms {
        return Outcome::NotApplicable;
    }
    let overrides = test_settings::parse_override_entries(settings, SUPPORT_DATE_OVERRIDES_KEY);
    let mut failed = false;
    let mut undecided = inputs.missing_inventory_count > 0 || inputs.unreadable_os_info_count > 0;
    for item in &inputs.items {
        match item.status(run_date, &overrides) {
            SupportStatus::Supported => {}
            SupportStatus::Unsupported => failed = true,
            SupportStatus::NoPublishedEndDate | SupportStatus::Unknown => undecided = true,
        }
    }
    if failed {
        Outcome::Failed
    } else if undecided {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    }
}

fn judge_vm_os_version_and_eol(judged: &Judged<'_>) -> Option<Outcome> {
    match parse_judged::<VmOsVersionInputs>(judged, PARAMETERS[2].parameters)? {
        JudgedPayload::Unreadable(_) => Some(Outcome::InsufficientEvidence),
        JudgedPayload::Evaluated(inputs) => inputs.consistent().then(|| {
            vm_os_version_outcome(&inputs, &judged.settings, judged.finished_at.date_naive())
        }),
    }
}

fn vm_os_version_and_eol(
    snapshot: &Snapshot,
    settings: &Settings,
    now: DateTime<Utc>,
) -> RuleEvaluation {
    let mut gaps = snapshot.compute_instances.gaps.clone();
    push_unique_gaps(&mut gaps, &snapshot.osconfig_inventories.gaps);
    let gap_observations = gap_facts(OS_CONFIG_INVENTORY_SOURCE, &gaps);
    let mut resources = Resources::default();
    let mut failure_facts = Vec::new();
    let mut indeterminate_facts = Vec::new();
    let mut supported_facts = Vec::new();
    let vms = running_vms(snapshot);
    let observed_any = !snapshot.compute_instances.items.is_empty()
        || !snapshot.osconfig_inventories.items.is_empty();

    let catalog = lifecycle_catalog::shipped();
    if no_running_vms(snapshot) {
        let inputs = VmOsVersionInputs {
            catalog_version: catalog.catalog_version.clone(),
            no_vms: true,
            missing_inventory_count: 0,
            unreadable_os_info_count: 0,
            items: Vec::new(),
        };
        let eval = not_applicable_no_vms(snapshot, OS_CONFIG_INVENTORY_SOURCE);
        return finalize_judged(
            eval.outcome,
            observed_any,
            &[],
            eval.facts,
            settings,
            &inputs,
        );
    }
    let run_date = now.date_naive();
    let overrides = test_settings::parse_override_entries(settings, SUPPORT_DATE_OVERRIDES_KEY);
    let no_overrides = BTreeMap::new();

    let mut missing_inventory_count = 0usize;
    let mut unreadable_os_info_count = 0usize;
    let mut judged_items = BTreeSet::new();

    for (vm_index, vm) in vms.iter().enumerate() {
        let vm_name = vm["name"].as_str().unwrap_or("unnamed-vm");
        let (vm_zone, ids) = vm_keys(vm);
        let Some(inventory) =
            find_instance_record(&snapshot.osconfig_inventories.items, &vm_zone, &ids)
        else {
            missing_inventory_count = missing_inventory_count.saturating_add(1);
            indeterminate_facts.push(Fact {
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
        let boot_licenses = vm_boot_disk_licenses(vm);
        let short_norm = lifecycle_catalog::normalize_identifier(short);
        let version_norm = lifecycle_catalog::normalize_identifier(version);
        if short_norm.is_empty() || version_norm.is_empty() {
            unreadable_os_info_count = unreadable_os_info_count.saturating_add(1);
            indeterminate_facts.push(Fact {
                key: format!("missing-os-info-{vm_index}"),
                label: "OS release unreadable",
                detail: format!("VM {vm_name} inventory omits osInfo.shortName or osInfo.version."),
                source: OS_CONFIG_INVENTORY_SOURCE,
            });
            continue;
        }
        let os_label = normalize_os_release(short, version).unwrap_or_else(|| short_norm.clone());
        let decision =
            catalog.evaluate_gcp_vm(short, version, &boot_licenses, run_date, &overrides);
        let provenance = decision.provenance_summary();
        let (catalog_entry_id, catalog_end_of_support_date, catalog_no_published_end_date) = if matches!(
            decision.provenance,
            DecisionProvenance::WorkspaceOverride { .. }
        ) {
            let baseline =
                catalog.evaluate_gcp_vm(short, version, &boot_licenses, run_date, &no_overrides);
            catalog_metadata_from_decision(&baseline)
        } else {
            catalog_metadata_from_decision(&decision)
        };

        judged_items.insert(VmOsJudgedItem {
            short_name: short_norm,
            version: version_norm,
            boot_disk_licenses: boot_licenses,
            catalog_entry_id,
            catalog_end_of_support_date,
            catalog_no_published_end_date,
        });

        match decision.status {
            SupportStatus::Supported => {
                supported_facts.push(Fact {
                    key: format!("supported-os-{vm_index}"),
                    label: "Supported OS release",
                    detail: format!(
                        "Running VM {vm_name} runs {os_label}, supported as of {run_date}; decided by {provenance}."
                    ),
                    source: OS_CONFIG_INVENTORY_SOURCE,
                });
            }
            SupportStatus::Unsupported => {
                resources.vm(&snapshot.project, vm);
                failure_facts.push(Fact {
                    key: format!("unsupported-os-{vm_index}"),
                    label: "Unsupported OS release",
                    detail: format!(
                        "Running VM {vm_name} runs {os_label}, unsupported as of {run_date}; decided by {provenance} (ISM-1501)."
                    ),
                    source: OS_CONFIG_INVENTORY_SOURCE,
                });
            }
            SupportStatus::NoPublishedEndDate => {
                indeterminate_facts.push(Fact {
                    key: format!("no-published-eos-os-{vm_index}"),
                    label: "OS end-of-support date not published",
                    detail: format!(
                        "Running VM {vm_name} runs {os_label}, which has no published end-of-support date; decided by {provenance}."
                    ),
                    source: OS_CONFIG_INVENTORY_SOURCE,
                });
            }
            SupportStatus::Unknown => {
                indeterminate_facts.push(Fact {
                    key: format!("unmapped-os-{vm_index}"),
                    label: "Unmapped OS release",
                    detail: format!(
                        "Running VM {vm_name} runs {os_label}, which is not mapped in the lifecycle catalog; decided by {provenance}."
                    ),
                    source: OS_CONFIG_INVENTORY_SOURCE,
                });
            }
        }
    }

    if !indeterminate_facts.is_empty() {
        resources.unknown();
    }
    let mut facts = Vec::with_capacity(
        failure_facts.len()
            + indeterminate_facts.len()
            + gap_observations.len()
            + supported_facts.len(),
    );
    facts.extend(failure_facts);
    facts.extend(indeterminate_facts);
    facts.extend(gap_observations);
    facts.extend(supported_facts);

    let inputs = VmOsVersionInputs {
        catalog_version: catalog.catalog_version.clone(),
        no_vms: false,
        missing_inventory_count,
        unreadable_os_info_count,
        items: judged_items.into_iter().collect(),
    };
    let outcome = vm_os_version_outcome(&inputs, settings, run_date);
    finalize_judged(outcome, observed_any, &gaps, facts, settings, &inputs)
        .with_resources(resources)
}

#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct VmOsCurrencyJudgedItem {
    short_name: String,
    version: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    boot_disk_licenses: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    catalog_entry_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    catalog_release_currency: Option<ReleaseCurrency>,
    #[serde(default)]
    catalog_no_published_currency_rule: bool,
}

impl VmOsCurrencyJudgedItem {
    fn consistent(&self) -> bool {
        if self.short_name.is_empty()
            || self.version.is_empty()
            || self.short_name.bytes().any(|b| b.is_ascii_uppercase())
            || self.version.bytes().any(|b| b.is_ascii_uppercase())
            || !is_strictly_sorted(&self.boot_disk_licenses)
            || self
                .boot_disk_licenses
                .iter()
                .any(|lic| lic.is_empty() || lic.bytes().any(|b| b.is_ascii_uppercase()))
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
        if self.short_name.is_empty() || self.version.is_empty() {
            return CurrencyStatus::Unknown;
        }
        for license in &self.boot_disk_licenses {
            if lifecycle_catalog::gcp_vm_license_matches_os(
                license,
                &self.short_name,
                &self.version,
            ) && let Some(currency) = find_exact_override(overrides, license)
            {
                return lifecycle_catalog::status_for_currency(currency);
            }
        }
        if let Some(currency) = find_platform_override(overrides, &self.short_name, &self.version) {
            return lifecycle_catalog::status_for_currency(currency);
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
    /// A complete Compute Engine listing found no running VM, so the test does not apply. Left out
    /// when false, so records written before this field replay unchanged.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    no_vms: bool,
    missing_inventory_count: usize,
    unreadable_os_info_count: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    items: Vec<VmOsCurrencyJudgedItem>,
}

impl VmOsCurrencyInputs {
    fn consistent(&self) -> bool {
        !self.catalog_version.is_empty()
            && is_strictly_sorted(&self.items)
            && self.items.iter().all(VmOsCurrencyJudgedItem::consistent)
            && (!self.no_vms
                || (self.items.is_empty()
                    && self.missing_inventory_count == 0
                    && self.unreadable_os_info_count == 0))
    }
}

fn vm_os_currency_outcome(inputs: &VmOsCurrencyInputs, settings: &Settings) -> Outcome {
    if inputs.no_vms {
        return Outcome::NotApplicable;
    }
    let overrides =
        test_settings::parse_currency_override_entries(settings, RELEASE_CURRENCY_OVERRIDES_KEY);
    let mut failed = false;
    let mut undecided = inputs.missing_inventory_count > 0 || inputs.unreadable_os_info_count > 0;
    for item in &inputs.items {
        match item.status(&overrides) {
            CurrencyStatus::Current => {}
            CurrencyStatus::Outdated => failed = true,
            CurrencyStatus::NoPublishedCurrencyRule | CurrencyStatus::Unknown => undecided = true,
        }
    }
    if failed {
        Outcome::Failed
    } else if undecided {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    }
}

fn judge_vm_os_release_currency(judged: &Judged<'_>) -> Option<Outcome> {
    match parse_judged::<VmOsCurrencyInputs>(judged, PARAMETERS[10].parameters)? {
        JudgedPayload::Unreadable(_) => Some(Outcome::InsufficientEvidence),
        JudgedPayload::Evaluated(inputs) => inputs
            .consistent()
            .then(|| vm_os_currency_outcome(&inputs, &judged.settings)),
    }
}

fn vm_os_release_currency(snapshot: &Snapshot, settings: &Settings) -> RuleEvaluation {
    let mut gaps = snapshot.compute_instances.gaps.clone();
    push_unique_gaps(&mut gaps, &snapshot.osconfig_inventories.gaps);
    let gap_observations = gap_facts(OS_CONFIG_INVENTORY_SOURCE, &gaps);
    let mut resources = Resources::default();
    let mut failure_facts = Vec::new();
    let mut indeterminate_facts = Vec::new();
    let mut current_facts = Vec::new();
    let vms = running_vms(snapshot);
    let observed_any = !snapshot.compute_instances.items.is_empty()
        || !snapshot.osconfig_inventories.items.is_empty();

    let catalog = lifecycle_catalog::shipped();
    if no_running_vms(snapshot) {
        let inputs = VmOsCurrencyInputs {
            catalog_version: catalog.catalog_version.clone(),
            no_vms: true,
            missing_inventory_count: 0,
            unreadable_os_info_count: 0,
            items: Vec::new(),
        };
        let eval = not_applicable_no_vms(snapshot, OS_CONFIG_INVENTORY_SOURCE);
        return finalize_judged(
            eval.outcome,
            observed_any,
            &[],
            eval.facts,
            settings,
            &inputs,
        );
    }
    let overrides =
        test_settings::parse_currency_override_entries(settings, RELEASE_CURRENCY_OVERRIDES_KEY);
    let no_overrides = BTreeMap::new();

    let mut missing_inventory_count = 0usize;
    let mut unreadable_os_info_count = 0usize;
    let mut judged_items = BTreeSet::new();

    for (vm_index, vm) in vms.iter().enumerate() {
        let vm_name = vm["name"].as_str().unwrap_or("unnamed-vm");
        let (vm_zone, ids) = vm_keys(vm);
        let Some(inventory) =
            find_instance_record(&snapshot.osconfig_inventories.items, &vm_zone, &ids)
        else {
            missing_inventory_count = missing_inventory_count.saturating_add(1);
            indeterminate_facts.push(Fact {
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
        let boot_licenses = vm_boot_disk_licenses(vm);
        let short_norm = lifecycle_catalog::normalize_identifier(short);
        let version_norm = lifecycle_catalog::normalize_identifier(version);
        if short_norm.is_empty() || version_norm.is_empty() {
            unreadable_os_info_count = unreadable_os_info_count.saturating_add(1);
            indeterminate_facts.push(Fact {
                key: format!("missing-os-info-{vm_index}"),
                label: "OS release unreadable",
                detail: format!("VM {vm_name} inventory omits osInfo.shortName or osInfo.version."),
                source: OS_CONFIG_INVENTORY_SOURCE,
            });
            continue;
        }
        let os_label = normalize_os_release(short, version).unwrap_or_else(|| short_norm.clone());
        let decision = catalog.evaluate_gcp_vm_currency(short, version, &boot_licenses, &overrides);
        let provenance = decision.provenance_summary();
        let (catalog_entry_id, catalog_release_currency, catalog_no_published_currency_rule) = if matches!(
            decision.provenance,
            CurrencyProvenance::WorkspaceOverride { .. }
        ) {
            let baseline =
                catalog.evaluate_gcp_vm_currency(short, version, &boot_licenses, &no_overrides);
            catalog_currency_metadata_from_decision(&baseline)
        } else {
            catalog_currency_metadata_from_decision(&decision)
        };

        judged_items.insert(VmOsCurrencyJudgedItem {
            short_name: short_norm,
            version: version_norm,
            boot_disk_licenses: boot_licenses,
            catalog_entry_id,
            catalog_release_currency,
            catalog_no_published_currency_rule,
        });

        match decision.status {
            CurrencyStatus::Current => {
                current_facts.push(Fact {
                    key: format!("current-os-{vm_index}"),
                    label: "Latest or previous OS release",
                    detail: format!(
                        "Running VM {vm_name} runs {os_label} (latest or previous N / N-1 release); decided by {provenance}."
                    ),
                    source: OS_CONFIG_INVENTORY_SOURCE,
                });
            }
            CurrencyStatus::Outdated => {
                resources.vm(&snapshot.project, vm);
                failure_facts.push(Fact {
                    key: format!("outdated-os-{vm_index}"),
                    label: "Older OS release",
                    detail: format!(
                        "Running VM {vm_name} runs {os_label}, older than the vendor's latest or previous (N / N-1) release; decided by {provenance} (ISM-1407)."
                    ),
                    source: OS_CONFIG_INVENTORY_SOURCE,
                });
            }
            CurrencyStatus::NoPublishedCurrencyRule => {
                indeterminate_facts.push(Fact {
                    key: format!("no-currency-rule-os-{vm_index}"),
                    label: "No discrete OS release currency rule",
                    detail: format!(
                        "Running VM {vm_name} runs {os_label}, which has no discrete N / N-1 release track; decided by {provenance}."
                    ),
                    source: OS_CONFIG_INVENTORY_SOURCE,
                });
            }
            CurrencyStatus::Unknown => {
                indeterminate_facts.push(Fact {
                    key: format!("unmapped-os-{vm_index}"),
                    label: "Unmapped OS release",
                    detail: format!(
                        "Running VM {vm_name} runs {os_label}, which is not mapped in the lifecycle catalog; decided by {provenance}."
                    ),
                    source: OS_CONFIG_INVENTORY_SOURCE,
                });
            }
        }
    }

    if !indeterminate_facts.is_empty() {
        resources.unknown();
    }
    let mut facts = Vec::with_capacity(
        failure_facts.len()
            + indeterminate_facts.len()
            + gap_observations.len()
            + current_facts.len(),
    );
    facts.extend(failure_facts);
    facts.extend(indeterminate_facts);
    facts.extend(gap_observations);
    facts.extend(current_facts);

    let inputs = VmOsCurrencyInputs {
        catalog_version: catalog.catalog_version.clone(),
        no_vms: false,
        missing_inventory_count,
        unreadable_os_info_count,
        items: judged_items.into_iter().collect(),
    };
    let outcome = vm_os_currency_outcome(&inputs, settings);
    finalize_judged(outcome, observed_any, &gaps, facts, settings, &inputs)
        .with_resources(resources)
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct BackupPlanCoverageInputs {
    no_associations: bool,
    unconditional_failure: bool,
    has_empty_plan_rules: bool,
    has_plan_rule_missing_retention: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    min_observed_retention_days: Option<i64>,
    has_missing_plan_or_rules_config: bool,
    has_pending_or_unknown_backup_state: bool,
    has_invalid_succeeded_backup_time: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    oldest_succeeded_backup_time: Option<DateTime<Utc>>,
}

impl BackupPlanCoverageInputs {
    fn consistent(&self, finished_at: DateTime<Utc>) -> bool {
        if self.no_associations {
            return !self.unconditional_failure
                && !self.has_empty_plan_rules
                && !self.has_plan_rule_missing_retention
                && self.min_observed_retention_days.is_none()
                && !self.has_missing_plan_or_rules_config
                && !self.has_pending_or_unknown_backup_state
                && !self.has_invalid_succeeded_backup_time
                && self.oldest_succeeded_backup_time.is_none();
        }
        let retention_accounted = self.min_observed_retention_days.is_some()
            || self.has_missing_plan_or_rules_config
            || self.has_empty_plan_rules
            || self.has_plan_rule_missing_retention;
        let backup_time_accounted = self.oldest_succeeded_backup_time.is_some()
            || self.unconditional_failure
            || self.has_missing_plan_or_rules_config
            || self.has_pending_or_unknown_backup_state
            || self.has_invalid_succeeded_backup_time;
        retention_accounted
            && backup_time_accounted
            && self
                .oldest_succeeded_backup_time
                .is_none_or(|ts| ts.timestamp() <= finished_at.timestamp())
    }
}

fn backupdr_plan_coverage_outcome(
    inputs: &BackupPlanCoverageInputs,
    settings: &Settings,
    now: DateTime<Utc>,
) -> Outcome {
    if inputs.no_associations {
        return Outcome::InsufficientEvidence;
    }
    let min_days = settings.days(PLAN_MIN_BACKUP_RETENTION_DAYS.key);
    let max_age_hours = test_settings::parse_hours_setting(settings, MAX_BACKUP_AGE_HOURS.key);

    let mut failed = inputs.unconditional_failure;
    let mut undecided =
        inputs.has_missing_plan_or_rules_config || inputs.has_pending_or_unknown_backup_state;

    if let Some(min_days) = min_days {
        if inputs.has_empty_plan_rules
            || inputs.has_plan_rule_missing_retention
            || inputs
                .min_observed_retention_days
                .is_some_and(|obs| obs < i64::from(min_days))
        {
            failed = true;
        }
    } else {
        undecided = true;
    }

    if let Some(hours) = max_age_hours {
        match hours_to_seconds(i64::from(hours)) {
            None => undecided = true,
            Some(limit_secs) => {
                if inputs.has_invalid_succeeded_backup_time {
                    undecided = true;
                }
                if let Some(oldest) = inputs.oldest_succeeded_backup_time {
                    match now.timestamp().checked_sub(oldest.timestamp()) {
                        Some(elapsed) if elapsed > limit_secs => failed = true,
                        Some(elapsed) if elapsed >= 0 => {}
                        _ => undecided = true,
                    }
                }
            }
        }
    } else {
        undecided = true;
    }

    if failed {
        Outcome::Failed
    } else if undecided {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    }
}

fn judge_backupdr_plan_coverage(judged: &Judged<'_>) -> Option<Outcome> {
    match parse_judged::<BackupPlanCoverageInputs>(judged, PARAMETERS[3].parameters)? {
        JudgedPayload::Unreadable(_) => Some(Outcome::InsufficientEvidence),
        JudgedPayload::Evaluated(inputs) => inputs
            .consistent(judged.finished_at)
            .then(|| backupdr_plan_coverage_outcome(&inputs, &judged.settings, judged.finished_at)),
    }
}

fn backupdr_plan_coverage_and_jobs(
    snapshot: &Snapshot,
    settings: &Settings,
    now: DateTime<Utc>,
) -> RuleEvaluation {
    let mut gaps = snapshot.backup_plans.gaps.clone();
    push_unique_gaps(&mut gaps, &snapshot.backup_plan_associations.gaps);
    let mut facts = gap_facts(BACKUP_DR_PLAN_SOURCE, &gaps);
    let observed_any = !snapshot.backup_plans.items.is_empty()
        || !snapshot.backup_plan_associations.items.is_empty();

    if snapshot.backup_plan_associations.items.is_empty() {
        if gaps.is_empty() {
            facts.push(Fact {
                key: "no-backup-associations".to_owned(),
                label: "No backup plan associations",
                detail: "No Backup and DR backup plan associations exist in the project."
                    .to_owned(),
                source: BACKUP_DR_PLAN_SOURCE,
            });
        }
        let inputs = BackupPlanCoverageInputs {
            no_associations: true,
            unconditional_failure: false,
            has_empty_plan_rules: false,
            has_plan_rule_missing_retention: false,
            min_observed_retention_days: None,
            has_missing_plan_or_rules_config: false,
            has_pending_or_unknown_backup_state: false,
            has_invalid_succeeded_backup_time: false,
            oldest_succeeded_backup_time: None,
        };
        let outcome = backupdr_plan_coverage_outcome(&inputs, settings, now);
        return finalize_judged(outcome, observed_any, &gaps, facts, settings, &inputs);
    }

    let plans_by_name: BTreeMap<String, &Value> = listed(&snapshot.backup_plans)
        .filter_map(|plan| {
            let key = plan["name"].as_str().and_then(normalize_token_lower)?;
            Some((key, plan))
        })
        .collect();

    let min_days = settings.days(PLAN_MIN_BACKUP_RETENTION_DAYS.key);
    let max_age_hours = test_settings::parse_hours_setting(settings, MAX_BACKUP_AGE_HOURS.key);
    let max_age_secs = max_age_hours.and_then(|hours| hours_to_seconds(i64::from(hours)));

    let mut resources = Resources::default();
    let mut unconditional_failure = false;
    let mut has_empty_plan_rules = false;
    let mut has_plan_rule_missing_retention = false;
    let mut min_observed_retention_days: Option<i64> = None;
    let mut has_missing_plan_or_rules_config = false;
    let mut has_pending_or_unknown_backup_state = false;
    let mut has_invalid_succeeded_backup_time = false;
    let mut oldest_succeeded_backup_time: Option<DateTime<Utc>> = None;

    for (assoc_index, assoc) in listed(&snapshot.backup_plan_associations).enumerate() {
        let assoc_name = assoc["name"].as_str().unwrap_or("unnamed-association");
        if assoc["state"]
            .as_str()
            .and_then(normalize_enum_upper)
            .as_deref()
            != Some("ACTIVE")
        {
            unconditional_failure = true;
            resources.association(&snapshot.project, assoc_name);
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
                    unconditional_failure = true;
                    resources.association(&snapshot.project, assoc_name);
                    facts.push(Fact {
                        key: format!("inactive-plan-{assoc_index}"),
                        label: "Inactive backup plan",
                        detail: format!("BackupPlan referenced by {assoc_name} is not ACTIVE."),
                        source: BACKUP_DR_PLAN_SOURCE,
                    });
                }
                let rules = plan["backupRules"].as_array();
                if let Some(rules) = rules.filter(|list| !list.is_empty()) {
                    for (rule_index, backup_rule) in rules.iter().enumerate() {
                        let days = backup_rule["backupRetentionDays"].as_i64();
                        match days {
                            Some(d) => {
                                min_observed_retention_days =
                                    Some(min_observed_retention_days.map_or(d, |cur| cur.min(d)));
                            }
                            None => has_plan_rule_missing_retention = true,
                        }
                        if let Some(min_days) = min_days
                            && days.is_none_or(|d| d < i64::from(min_days))
                        {
                            resources.association(&snapshot.project, assoc_name);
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
                    has_empty_plan_rules = true;
                    if min_days.is_some() {
                        resources.association(&snapshot.project, assoc_name);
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
                has_missing_plan_or_rules_config = true;
                resources.unknown();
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
            has_missing_plan_or_rules_config = true;
            resources.unknown();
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
                    unconditional_failure = true;
                    resources.association(&snapshot.project, assoc_name);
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
                    let parsed_ts = info["lastSuccessfulBackupConsistencyTime"]
                        .as_str()
                        .and_then(|ts| DateTime::parse_from_rfc3339(ts.trim()).ok())
                        .map(|ts| ts.with_timezone(&Utc));
                    let relation = info["lastSuccessfulBackupConsistencyTime"]
                        .as_str()
                        .and_then(|ts| timestamp_relation(ts, now));
                    match (parsed_ts, relation) {
                        (Some(ts), Some(TimestampRelation::ElapsedSeconds(elapsed))) => {
                            oldest_succeeded_backup_time =
                                Some(oldest_succeeded_backup_time.map_or(ts, |cur| cur.min(ts)));
                            if let Some(limit_secs) = max_age_secs
                                && elapsed > limit_secs
                            {
                                resources.association(&snapshot.project, assoc_name);
                                facts.push(Fact {
                                    key: format!("overdue-backup-{assoc_index}-{rule_index}"),
                                    label: "Backup exceeds freshness target",
                                    detail: format!(
                                        "Association {assoc_name} latest successful backup is {} hours old, exceeding {} hours.",
                                        elapsed / SECONDS_PER_HOUR,
                                        max_age_hours.unwrap_or_default()
                                    ),
                                    source: BACKUP_DR_PLAN_SOURCE,
                                });
                            }
                        }
                        _ => {
                            resources.unknown();
                            has_invalid_succeeded_backup_time = true;
                            if max_age_secs.is_some() {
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
                    has_pending_or_unknown_backup_state = true;
                    resources.unknown();
                    facts.push(Fact {
                        key: format!("first-backup-pending-{assoc_index}-{rule_index}"),
                        label: "First backup pending",
                        detail: format!("Association {assoc_name} is awaiting its first backup."),
                        source: BACKUP_DR_PLAN_SOURCE,
                    });
                }
                _ => {
                    has_pending_or_unknown_backup_state = true;
                    resources.unknown();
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

    if min_days.is_none() {
        facts.push(Fact {
            key: "missing-min-backup-retention-days".to_owned(),
            label: "Minimum backup retention unset",
            detail: test_settings::missing_setting_detail(&PLAN_MIN_BACKUP_RETENTION_DAYS),
            source: BACKUP_DR_PLAN_SOURCE,
        });
    }
    if max_age_hours.is_none() {
        facts.push(Fact {
            key: "missing-max-backup-age-hours".to_owned(),
            label: "Maximum backup age unset",
            detail: test_settings::missing_setting_detail(&MAX_BACKUP_AGE_HOURS),
            source: BACKUP_DR_PLAN_SOURCE,
        });
    }

    let inputs = BackupPlanCoverageInputs {
        no_associations: snapshot.backup_plan_associations.items.is_empty(),
        unconditional_failure,
        has_empty_plan_rules,
        has_plan_rule_missing_retention,
        min_observed_retention_days,
        has_missing_plan_or_rules_config,
        has_pending_or_unknown_backup_state,
        has_invalid_succeeded_backup_time,
        oldest_succeeded_backup_time,
    };
    let outcome = backupdr_plan_coverage_outcome(&inputs, settings, now);
    let mut blocking = Vec::new();
    if min_days.is_none() {
        blocking.push(PLAN_MIN_BACKUP_RETENTION_DAYS.key);
    }
    if max_age_hours.is_none() {
        blocking.push(MAX_BACKUP_AGE_HOURS.key);
    }
    with_setting_not_set(
        finalize_judged(outcome, observed_any, &gaps, facts, settings, &inputs)
            .with_resources(resources),
        blocking,
        observed_any,
    )
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct BackupRestoreOpsInputs {
    has_invalid_restore_time: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    latest_succeeded_restore: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    latest_failed_restore: Option<DateTime<Utc>>,
}

impl BackupRestoreOpsInputs {
    fn consistent(&self, finished_at: DateTime<Utc>) -> bool {
        self.latest_succeeded_restore
            .is_none_or(|ts| ts.timestamp() <= finished_at.timestamp())
            && self
                .latest_failed_restore
                .is_none_or(|ts| ts.timestamp() <= finished_at.timestamp())
    }
}

fn backupdr_restore_ops_outcome(
    inputs: &BackupRestoreOpsInputs,
    settings: &Settings,
    now: DateTime<Utc>,
) -> Outcome {
    let Some(interval_days) = settings.days(RESTORE_TEST_INTERVAL_DAYS.key) else {
        return Outcome::InsufficientEvidence;
    };
    let Some(window_secs) = days_to_seconds(i64::from(interval_days)) else {
        return Outcome::InsufficientEvidence;
    };
    let within_window = |ts: DateTime<Utc>| {
        now.timestamp()
            .checked_sub(ts.timestamp())
            .is_some_and(|elapsed| elapsed >= 0 && elapsed <= window_secs)
    };
    if inputs.latest_succeeded_restore.is_some_and(within_window) {
        if inputs.has_invalid_restore_time {
            Outcome::InsufficientEvidence
        } else {
            Outcome::Passed
        }
    } else if inputs.latest_failed_restore.is_some_and(within_window) {
        Outcome::Failed
    } else {
        Outcome::InsufficientEvidence
    }
}

fn judge_backupdr_restore_operations(judged: &Judged<'_>) -> Option<Outcome> {
    match parse_judged::<BackupRestoreOpsInputs>(judged, PARAMETERS[4].parameters)? {
        JudgedPayload::Unreadable(_) => Some(Outcome::InsufficientEvidence),
        JudgedPayload::Evaluated(inputs) => inputs
            .consistent(judged.finished_at)
            .then(|| backupdr_restore_ops_outcome(&inputs, &judged.settings, judged.finished_at)),
    }
}

fn backupdr_restore_operations(
    snapshot: &Snapshot,
    settings: &Settings,
    now: DateTime<Utc>,
) -> RuleEvaluation {
    let mut gaps = snapshot.backup_locations.gaps.clone();
    push_unique_gaps(&mut gaps, &snapshot.backup_operations.gaps);
    let mut resources = Resources::default();
    let mut facts = gap_facts(BACKUP_DR_OPS_SOURCE, &gaps);
    let observed_any =
        !snapshot.backup_locations.items.is_empty() || !snapshot.backup_operations.items.is_empty();

    let interval_days = settings.days(RESTORE_TEST_INTERVAL_DAYS.key);
    let window_secs = interval_days.and_then(|days| days_to_seconds(i64::from(days)));

    let mut has_invalid_restore_time = false;
    let mut latest_succeeded_restore: Option<DateTime<Utc>> = None;
    let mut latest_failed_restore: Option<DateTime<Utc>> = None;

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
        let ts_raw = op["metadata"]["endTime"]
            .as_str()
            .or_else(|| op["metadata"]["createTime"].as_str());
        let parsed = ts_raw
            .and_then(|raw| DateTime::parse_from_rfc3339(raw.trim()).ok())
            .map(|dt| dt.with_timezone(&Utc));
        let relation = ts_raw.and_then(|raw| timestamp_relation(raw, now));
        let (Some(ts), Some(TimestampRelation::ElapsedSeconds(elapsed))) = (parsed, relation)
        else {
            resources.unknown();
            has_invalid_restore_time = true;
            if interval_days.is_some() {
                facts.push(Fact {
                    key: format!("restore-op-time-invalid-{index}"),
                    label: "Restore timestamp unreadable",
                    detail: format!(
                        "Restore operation {} has a missing or invalid timestamp.",
                        op["name"].as_str().unwrap_or("unnamed")
                    ),
                    source: BACKUP_DR_OPS_SOURCE,
                });
            }
            continue;
        };
        if op["done"] != Value::Bool(true) {
            continue;
        }
        if !op["error"].is_null() {
            latest_failed_restore = Some(latest_failed_restore.map_or(ts, |cur| cur.max(ts)));
            if let (Some(days), Some(limit_secs)) = (interval_days, window_secs)
                && elapsed <= limit_secs
            {
                resources.nested(
                    &snapshot.project,
                    &["locations", "operations"],
                    op["name"].as_str(),
                );
                facts.push(Fact {
                    key: format!("restore-op-failed-{index}"),
                    label: "Restore operation failed",
                    detail: format!(
                        "Backup and DR restore operation {} terminated with an error within the {days}-day interval.",
                        op["name"].as_str().unwrap_or("unnamed")
                    ),
                    source: BACKUP_DR_OPS_SOURCE,
                });
            }
        } else {
            latest_succeeded_restore = Some(latest_succeeded_restore.map_or(ts, |cur| cur.max(ts)));
        }
    }

    let inputs = BackupRestoreOpsInputs {
        has_invalid_restore_time,
        latest_succeeded_restore,
        latest_failed_restore,
    };
    let outcome = backupdr_restore_ops_outcome(&inputs, settings, now);

    if interval_days.is_none() {
        facts.push(Fact {
            key: "missing-restore-test-interval-days".to_owned(),
            label: "Restore test interval unset",
            detail: test_settings::missing_setting_detail(&RESTORE_TEST_INTERVAL_DAYS),
            source: BACKUP_DR_OPS_SOURCE,
        });
    } else if outcome == Outcome::InsufficientEvidence
        && !has_invalid_restore_time
        && let Some(days) = interval_days
    {
        facts.push(Fact {
            key: "no-restore-ops-in-window".to_owned(),
            label: "No restore operations observed",
            detail: format!(
                "No completed Backup and DR restore operations were found within the last {days} days (Operations API history retention is bounded)."
            ),
            source: BACKUP_DR_OPS_SOURCE,
        });
    }

    with_setting_not_set(
        finalize_judged(outcome, observed_any, &gaps, facts, settings, &inputs)
            .with_resources(resources),
        interval_days
            .is_none()
            .then_some(RESTORE_TEST_INTERVAL_DAYS.key),
        observed_any,
    )
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct BackupVaultLockInputs {
    /// The read finished and the project has none of what this test checks, so the test does
    /// not apply. Absent on runs recorded before this field existed.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    none_exist: bool,
    no_active_vaults: bool,
    has_missing_or_zero_retention: bool,
    has_missing_effective_time: bool,
    has_unparseable_fields: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    min_enforced_retention_seconds: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    latest_effective_time: Option<DateTime<Utc>>,
}

impl BackupVaultLockInputs {
    fn consistent(&self) -> bool {
        if self.none_exist && !self.no_active_vaults {
            return false;
        }
        if self.no_active_vaults {
            return !self.has_missing_or_zero_retention
                && !self.has_missing_effective_time
                && !self.has_unparseable_fields
                && self.min_enforced_retention_seconds.is_none()
                && self.latest_effective_time.is_none();
        }
        let retention_accounted = self.min_enforced_retention_seconds.is_some()
            || self.has_missing_or_zero_retention
            || self.has_unparseable_fields;
        let lock_time_accounted = self.latest_effective_time.is_some()
            || self.has_missing_effective_time
            || self.has_unparseable_fields;
        retention_accounted
            && lock_time_accounted
            && self.min_enforced_retention_seconds.is_none_or(|s| s > 0)
    }
}

fn backupdr_vault_lock_outcome(
    inputs: &BackupVaultLockInputs,
    settings: &Settings,
    now: DateTime<Utc>,
) -> Outcome {
    if inputs.none_exist {
        return Outcome::NotApplicable;
    }
    if inputs.no_active_vaults {
        return Outcome::InsufficientEvidence;
    }
    let mut failed = inputs.has_missing_or_zero_retention || inputs.has_missing_effective_time;
    let mut undecided = inputs.has_unparseable_fields;

    if let Some(eff) = inputs.latest_effective_time {
        match now.timestamp().checked_sub(eff.timestamp()) {
            Some(delta) if delta < 0 => failed = true,
            Some(_) => {}
            None => undecided = true,
        }
    }

    match settings.days(VAULT_MIN_BACKUP_RETENTION_DAYS.key) {
        None => undecided = true,
        Some(days) => match days_to_seconds(i64::from(days)) {
            None => undecided = true,
            Some(min_secs) => {
                if inputs
                    .min_enforced_retention_seconds
                    .is_some_and(|obs| obs < min_secs)
                {
                    failed = true;
                }
            }
        },
    }

    if failed {
        Outcome::Failed
    } else if undecided {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    }
}

fn judge_backupdr_vault_immutability_lock(judged: &Judged<'_>) -> Option<Outcome> {
    match parse_judged::<BackupVaultLockInputs>(judged, PARAMETERS[5].parameters)? {
        JudgedPayload::Unreadable(_) => Some(Outcome::InsufficientEvidence),
        JudgedPayload::Evaluated(inputs) => inputs
            .consistent()
            .then(|| backupdr_vault_lock_outcome(&inputs, &judged.settings, judged.finished_at)),
    }
}

fn backupdr_vault_immutability_lock(
    snapshot: &Snapshot,
    settings: &Settings,
    now: DateTime<Utc>,
) -> RuleEvaluation {
    let gaps = snapshot.backup_vaults.gaps.clone();
    let mut facts = gap_facts(BACKUP_DR_VAULT_SOURCE, &gaps);
    let vaults = active_vaults(snapshot);
    let observed_any = !snapshot.backup_vaults.items.is_empty();

    if vaults.is_empty() {
        if gaps.is_empty() {
            facts.push(Fact {
                key: "no-active-vaults".to_owned(),
                label: "No active BackupVaults",
                detail: NO_VAULTS_DETAIL.to_owned(),
                source: BACKUP_DR_VAULT_SOURCE,
            });
        }
        let inputs = BackupVaultLockInputs {
            none_exist: no_backup_vaults(snapshot),
            no_active_vaults: true,
            has_missing_or_zero_retention: false,
            has_missing_effective_time: false,
            has_unparseable_fields: false,
            min_enforced_retention_seconds: None,
            latest_effective_time: None,
        };
        let outcome = backupdr_vault_lock_outcome(&inputs, settings, now);
        return finalize_judged(outcome, observed_any, &gaps, facts, settings, &inputs);
    }

    let min_days = settings.days(VAULT_MIN_BACKUP_RETENTION_DAYS.key);
    let min_retention_secs = min_days.and_then(|days| days_to_seconds(i64::from(days)));

    let mut resources = Resources::default();
    let mut has_missing_or_zero_retention = false;
    let mut has_missing_effective_time = false;
    let mut has_unparseable_fields = false;
    let mut min_enforced_retention_seconds: Option<i64> = None;
    let mut latest_effective_time: Option<DateTime<Utc>> = None;

    for (index, vault) in vaults.iter().enumerate() {
        let name = vault["name"].as_str().unwrap_or("unnamed vault");
        match vault["backupMinimumEnforcedRetentionDuration"].as_str() {
            None => {
                has_missing_or_zero_retention = true;
                resources.vault(&snapshot.project, name);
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
                    has_unparseable_fields = true;
                    resources.unknown();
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
                    has_missing_or_zero_retention = true;
                    resources.vault(&snapshot.project, name);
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
                    min_enforced_retention_seconds =
                        Some(min_enforced_retention_seconds.map_or(secs, |cur| cur.min(secs)));
                    if let Some(min_secs) = min_retention_secs
                        && secs < min_secs
                    {
                        resources.vault(&snapshot.project, name);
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
                has_missing_effective_time = true;
                resources.vault(&snapshot.project, name);
                facts.push(Fact {
                    key: format!("vault-unlocked-{index}"),
                    label: "BackupVault lock not set",
                    detail: format!(
                        "BackupVault {name} has no effectiveTime lock; administrators can shorten or remove retention (ISM-1708)."
                    ),
                    source: BACKUP_DR_VAULT_SOURCE,
                });
            }
            Some(raw) => {
                let parsed = DateTime::parse_from_rfc3339(raw.trim())
                    .ok()
                    .map(|dt| dt.with_timezone(&Utc));
                match (parsed, timestamp_relation(raw, now)) {
                    (Some(eff), Some(TimestampRelation::ElapsedSeconds(_))) => {
                        latest_effective_time =
                            Some(latest_effective_time.map_or(eff, |cur| cur.max(eff)));
                    }
                    (Some(eff), Some(TimestampRelation::FutureSeconds(_))) => {
                        latest_effective_time =
                            Some(latest_effective_time.map_or(eff, |cur| cur.max(eff)));
                        resources.vault(&snapshot.project, name);
                        facts.push(Fact {
                            key: format!("vault-lock-future-{index}"),
                            label: "BackupVault lock not yet effective",
                            detail: format!(
                                "BackupVault {name} effectiveTime ({raw}) is in the future; lock is not yet irreversible (ISM-1708)."
                            ),
                            source: BACKUP_DR_VAULT_SOURCE,
                        });
                    }
                    _ => {
                        has_unparseable_fields = true;
                        resources.unknown();
                        facts.push(Fact {
                            key: format!("vault-lock-invalid-{index}"),
                            label: "Unparseable effectiveTime",
                            detail: format!(
                                "BackupVault {name} has an unparseable effectiveTime ({raw})."
                            ),
                            source: BACKUP_DR_VAULT_SOURCE,
                        });
                    }
                }
            }
        }
    }

    if min_days.is_none() {
        resources.unknown();
        facts.push(Fact {
            key: "missing-min-backup-retention-days".to_owned(),
            label: "Minimum backup retention unset",
            detail: test_settings::missing_setting_detail(&VAULT_MIN_BACKUP_RETENTION_DAYS),
            source: BACKUP_DR_VAULT_SOURCE,
        });
    }

    let inputs = BackupVaultLockInputs {
        none_exist: false,
        no_active_vaults: false,
        has_missing_or_zero_retention,
        has_missing_effective_time,
        has_unparseable_fields,
        min_enforced_retention_seconds,
        latest_effective_time,
    };
    let outcome = backupdr_vault_lock_outcome(&inputs, settings, now);
    with_setting_not_set(
        finalize_judged(outcome, observed_any, &gaps, facts, settings, &inputs)
            .with_resources(resources),
        min_days
            .is_none()
            .then_some(VAULT_MIN_BACKUP_RETENTION_DAYS.key),
        observed_any,
    )
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct BackupVaultResilienceInputs {
    /// The read finished and the project has none of what this test checks, so the test does
    /// not apply. Absent on runs recorded before this field existed.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    none_exist: bool,
    no_active_vaults: bool,
    unconditional_failure: bool,
    has_unparseable_retention: bool,
    any_vault_missing_cmek: bool,
    any_vault_unknown_location: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    vault_locations: Vec<String>,
}

impl BackupVaultResilienceInputs {
    fn consistent(&self) -> bool {
        if self.none_exist && !self.no_active_vaults {
            return false;
        }
        if self.no_active_vaults {
            return !self.unconditional_failure
                && !self.has_unparseable_retention
                && !self.any_vault_missing_cmek
                && !self.any_vault_unknown_location
                && self.vault_locations.is_empty();
        }
        (!self.vault_locations.is_empty() || self.any_vault_unknown_location)
            && is_strictly_sorted(&self.vault_locations)
            && self
                .vault_locations
                .iter()
                .all(|loc| !loc.is_empty() && !loc.bytes().any(|b| b.is_ascii_uppercase()))
    }
}

fn backupdr_vault_resilience_outcome(
    inputs: &BackupVaultResilienceInputs,
    settings: &Settings,
) -> Outcome {
    if inputs.none_exist {
        return Outcome::NotApplicable;
    }
    if inputs.no_active_vaults {
        return Outcome::InsufficientEvidence;
    }
    let require_cmek = test_settings::parse_bool_setting(settings, REQUIRE_BACKUP_VAULT_CMEK.key);
    let allowed_locations = settings
        .names(ALLOWED_BACKUP_VAULT_LOCATIONS.key)
        .filter(|list| !list.is_empty());

    let mut failed = inputs.unconditional_failure;
    let mut undecided = inputs.has_unparseable_retention;

    match require_cmek {
        Some(true) if inputs.any_vault_missing_cmek => failed = true,
        Some(_) => {}
        None => undecided = true,
    }
    match &allowed_locations {
        Some(allowed) => {
            if inputs
                .vault_locations
                .iter()
                .any(|loc| !allowed.contains(loc))
            {
                failed = true;
            }
            if inputs.any_vault_unknown_location {
                undecided = true;
            }
        }
        None => undecided = true,
    }

    if failed {
        Outcome::Failed
    } else if undecided {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    }
}

fn judge_backupdr_vault_security_and_resilience(judged: &Judged<'_>) -> Option<Outcome> {
    match parse_judged::<BackupVaultResilienceInputs>(judged, PARAMETERS[6].parameters)? {
        JudgedPayload::Unreadable(_) => Some(Outcome::InsufficientEvidence),
        JudgedPayload::Evaluated(inputs) => inputs
            .consistent()
            .then(|| backupdr_vault_resilience_outcome(&inputs, &judged.settings)),
    }
}

fn backupdr_vault_security_and_resilience(
    snapshot: &Snapshot,
    settings: &Settings,
) -> RuleEvaluation {
    let gaps = snapshot.backup_vaults.gaps.clone();
    let mut facts = gap_facts(BACKUP_DR_VAULT_SOURCE, &gaps);
    let vaults = active_vaults(snapshot);
    let observed_any = !snapshot.backup_vaults.items.is_empty();

    if vaults.is_empty() {
        if gaps.is_empty() {
            facts.push(Fact {
                key: "no-active-vaults".to_owned(),
                label: "No active BackupVaults",
                detail: NO_VAULTS_DETAIL.to_owned(),
                source: BACKUP_DR_VAULT_SOURCE,
            });
        }
        let inputs = BackupVaultResilienceInputs {
            none_exist: no_backup_vaults(snapshot),
            no_active_vaults: true,
            unconditional_failure: false,
            has_unparseable_retention: false,
            any_vault_missing_cmek: false,
            any_vault_unknown_location: false,
            vault_locations: Vec::new(),
        };
        let outcome = backupdr_vault_resilience_outcome(&inputs, settings);
        return finalize_judged(outcome, observed_any, &gaps, facts, settings, &inputs);
    }

    let require_cmek = test_settings::parse_bool_setting(settings, REQUIRE_BACKUP_VAULT_CMEK.key);
    let allowed_locations = settings
        .names(ALLOWED_BACKUP_VAULT_LOCATIONS.key)
        .filter(|list| !list.is_empty());

    let mut resources = Resources::default();
    let mut unconditional_failure = false;
    let mut has_unparseable_retention = false;
    let mut any_vault_missing_cmek = false;
    let mut any_vault_unknown_location = false;
    let mut vault_locations = BTreeSet::new();

    for (index, vault) in vaults.iter().enumerate() {
        let name = vault["name"].as_str().unwrap_or("unnamed vault");
        if vault["accessRestriction"]
            .as_str()
            .and_then(normalize_enum_upper)
            .as_deref()
            == Some("UNRESTRICTED")
        {
            unconditional_failure = true;
            resources.vault(&snapshot.project, name);
            facts.push(Fact {
                key: format!("vault-unrestricted-{index}"),
                label: "Unrestricted BackupVault",
                detail: format!("BackupVault {name} allows UNRESTRICTED access (ISM-1811)."),
                source: BACKUP_DR_VAULT_SOURCE,
            });
        }
        match vault["backupMinimumEnforcedRetentionDuration"].as_str() {
            None => {
                unconditional_failure = true;
                resources.vault(&snapshot.project, name);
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
                    unconditional_failure = true;
                    resources.vault(&snapshot.project, name);
                    facts.push(Fact {
                        key: format!("vault-zero-retention-{index}"),
                        label: "Zero enforced retention",
                        detail: format!("BackupVault {name} enforces 0 seconds of retention."),
                        source: BACKUP_DR_VAULT_SOURCE,
                    });
                }
                Some(_) => {}
                None => {
                    has_unparseable_retention = true;
                    resources.unknown();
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
        let has_cmek = vault["encryptionConfig"]["kmsKeyName"]
            .as_str()
            .is_some_and(|key| !key.trim().is_empty());
        if !has_cmek {
            any_vault_missing_cmek = true;
            if require_cmek == Some(true) {
                resources.vault(&snapshot.project, name);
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
        match resource_location(name) {
            Some(location) => {
                if let Some(allowed) = &allowed_locations
                    && !allowed.contains(&location)
                {
                    resources.vault(&snapshot.project, name);
                    facts.push(Fact {
                        key: format!("vault-disallowed-location-{index}"),
                        label: "BackupVault outside approved locations",
                        detail: format!(
                            "BackupVault {name} is located in {location}, outside allowed vault locations."
                        ),
                        source: BACKUP_DR_VAULT_SOURCE,
                    });
                }
                vault_locations.insert(location);
            }
            None => {
                resources.unknown();
                any_vault_unknown_location = true;
                if allowed_locations.is_some() {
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

    if require_cmek.is_none() {
        facts.push(Fact {
            key: "missing-require-backup-vault-cmek".to_owned(),
            label: "BackupVault CMEK requirement unset",
            detail: test_settings::missing_setting_detail(&REQUIRE_BACKUP_VAULT_CMEK),
            source: BACKUP_DR_VAULT_SOURCE,
        });
    }
    if allowed_locations.is_none() {
        let is_confirmed_none = matches!(
            settings
                .get(ALLOWED_BACKUP_VAULT_LOCATIONS.key)
                .map(|s| &s.state),
            Some(State::None)
        );
        facts.push(Fact {
            key: "missing-allowed-backup-vault-locations".to_owned(),
            label: "Allowed BackupVault locations unset",
            detail: if is_confirmed_none {
                empty_required_list_detail(&ALLOWED_BACKUP_VAULT_LOCATIONS)
            } else {
                test_settings::missing_setting_detail(&ALLOWED_BACKUP_VAULT_LOCATIONS)
            },
            source: BACKUP_DR_VAULT_SOURCE,
        });
    }

    let inputs = BackupVaultResilienceInputs {
        none_exist: false,
        no_active_vaults: false,
        unconditional_failure,
        has_unparseable_retention,
        any_vault_missing_cmek,
        any_vault_unknown_location,
        vault_locations: vault_locations.into_iter().collect(),
    };
    let outcome = backupdr_vault_resilience_outcome(&inputs, settings);
    let mut blocking = Vec::new();
    if require_cmek.is_none() {
        blocking.push(REQUIRE_BACKUP_VAULT_CMEK.key);
    }
    if allowed_locations.is_none() {
        blocking.push(ALLOWED_BACKUP_VAULT_LOCATIONS.key);
    }
    with_setting_not_set(
        finalize_judged(outcome, observed_any, &gaps, facts, settings, &inputs)
            .with_resources(resources),
        blocking,
        observed_any,
    )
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
                if chars.get(i + 1) == Some(&'-') {
                    // Cloud Logging `--` line comments run until EOL (`\n`, `\r`, or EOF).
                    // Reference: https://cloud.google.com/logging/docs/view/logging-query-language
                    i += 2;
                    while i < chars.len() && chars[i] != '\n' && chars[i] != '\r' {
                        i += 1;
                    }
                } else {
                    tokens.push(FilterToken::Minus);
                    i += 1;
                }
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
                while let Some(&ch) = chars.get(i) {
                    if ch.is_whitespace()
                        || matches!(ch, '(' | ')' | '"' | '=' | '!' | ':' | '>' | '<' | '~')
                        || (ch == '-' && chars.get(i + 1) == Some(&'-'))
                    {
                        break;
                    }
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

    // Parses a dotted Cloud Logging field path that may mix unquoted and double-quoted segments
    // (for example `labels."resource.type"`, `"resource"."type"`, or `labels."a.b".c`).
    // Returns `(path, has_quoted_segment, has_unquoted_wildcard)`.
    // Reference: https://cloud.google.com/logging/docs/view/logging-query-language
    fn parse_field_path(&mut self) -> Option<(String, bool, bool)> {
        let mut path;
        let mut has_quoted = false;
        let mut has_unquoted_star = false;
        let mut last_was_quoted = false;
        let mut ends_with_dot = false;

        match self.tokens.get(self.pos)? {
            FilterToken::Word(word) => {
                path = word.clone();
                has_unquoted_star = path.contains('*');
                ends_with_dot = path.ends_with('.');
                self.pos += 1;
            }
            FilterToken::Quoted(segment) => {
                path = segment.clone();
                has_quoted = true;
                last_was_quoted = true;
                self.pos += 1;
            }
            _ => return None,
        }

        loop {
            if !last_was_quoted
                && ends_with_dot
                && let Some(FilterToken::Quoted(segment)) = self.tokens.get(self.pos)
            {
                path.push_str(segment);
                self.pos += 1;
                has_quoted = true;
                last_was_quoted = true;
                ends_with_dot = false;
            } else if last_was_quoted
                && let Some(FilterToken::Word(word)) = self.tokens.get(self.pos)
                && word.starts_with('.')
            {
                has_unquoted_star |= word.contains('*');
                ends_with_dot = word.ends_with('.');
                path.push_str(word);
                self.pos += 1;
                last_was_quoted = false;
            } else {
                break;
            }
        }

        Some((path, has_quoted, has_unquoted_star))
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
                let (field, has_quoted, has_unquoted_star) = self.parse_field_path()?;
                let next_op = match self.peek() {
                    Some(FilterToken::Op(op)) => Some(*op),
                    _ => None,
                };
                if let Some(op) = next_op {
                    if has_unquoted_star {
                        return None;
                    }
                    self.pos += 1;
                    let expr = if self.peek() == Some(&FilterToken::LParen) {
                        self.pos += 1;
                        let expr = self.parse_value_and(&field, op)?;
                        if self.peek() != Some(&FilterToken::RParen) {
                            return None;
                        }
                        self.pos += 1;
                        expr
                    } else {
                        let (value, is_quoted) = self.take_value()?;
                        Self::build_comparison(field, op, value, is_quoted)?
                    };
                    // Keep field paths containing any quoted segment apart from modeled fields so
                    // keys such as `labels."resource.type"` or `"resource.type"` stay undecided.
                    Some(if has_quoted {
                        FilterExpr::Unknown
                    } else {
                        expr
                    })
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

/// The sink's inclusion filter: an absent or empty filter matches every log entry.
fn parse_sink_inclusion(sink: &Value) -> ParsedSinkFilter {
    match sink.get("filter") {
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
    }
}

fn evaluate_sink_app_control(sink: &Value, project_id: &str) -> SinkAppControlStatus {
    if sink["disabled"] == Value::Bool(true) || is_required_sink(sink) {
        return SinkAppControlStatus::DoesNotRoute;
    }
    let inclusion = parse_sink_inclusion(sink);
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

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CloudLoggingAppControlInputs {
    reference_time: DateTime<Utc>,
    sinks_readable: bool,
    active_routing_sinks: usize,
    undecidable_sinks: usize,
    entries_readable: bool,
    entry_time_invalid: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    latest_allowed_entry_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    latest_blocked_entry_at: Option<DateTime<Utc>>,
}

impl CloudLoggingAppControlInputs {
    fn consistent(&self, finished_at: DateTime<Utc>) -> bool {
        if self.reference_time > finished_at {
            return false;
        }
        if !self.sinks_readable && (self.active_routing_sinks > 0 || self.undecidable_sinks > 0) {
            return false;
        }
        if !self.entries_readable
            && (self.entry_time_invalid
                || self.latest_allowed_entry_at.is_some()
                || self.latest_blocked_entry_at.is_some())
        {
            return false;
        }
        let Some(window_end) = DateTime::from_timestamp(self.reference_time.timestamp(), 0) else {
            return false;
        };
        self.latest_allowed_entry_at
            .is_none_or(|ts| ts <= window_end)
            && self
                .latest_blocked_entry_at
                .is_none_or(|ts| ts <= window_end)
    }
}

fn cloud_logging_app_control_outcome(
    inputs: &CloudLoggingAppControlInputs,
    settings: &Settings,
) -> Outcome {
    let mut failed = false;
    let mut undecided = !inputs.sinks_readable || !inputs.entries_readable;

    if inputs.sinks_readable && inputs.active_routing_sinks == 0 {
        if inputs.undecidable_sinks == 0 {
            failed = true;
        } else {
            undecided = true;
        }
    }

    let Some(window_hours) =
        test_settings::parse_hours_setting(settings, APP_CONTROL_LOG_WINDOW_HOURS.key)
    else {
        return if failed {
            Outcome::Failed
        } else {
            Outcome::InsufficientEvidence
        };
    };

    let Some((cutoff, window_end)) = log_window_bounds(inputs.reference_time, window_hours) else {
        return if failed {
            Outcome::Failed
        } else {
            Outcome::InsufficientEvidence
        };
    };

    if inputs.entry_time_invalid {
        undecided = true;
    }

    if inputs.entries_readable && !inputs.entry_time_invalid {
        let saw_allowed = inputs
            .latest_allowed_entry_at
            .is_some_and(|ts| (cutoff..=window_end).contains(&ts));
        let saw_blocked = inputs
            .latest_blocked_entry_at
            .is_some_and(|ts| (cutoff..=window_end).contains(&ts));
        if !saw_allowed {
            failed = true;
        } else if !saw_blocked {
            undecided = true;
        }
    }

    if failed {
        Outcome::Failed
    } else if undecided {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    }
}

fn judge_cloud_logging_app_control(judged: &Judged<'_>) -> Option<Outcome> {
    match parse_judged::<CloudLoggingAppControlInputs>(judged, PARAMETERS[7].parameters)? {
        JudgedPayload::Unreadable(_) => Some(Outcome::InsufficientEvidence),
        JudgedPayload::Evaluated(inputs) => inputs
            .consistent(judged.finished_at)
            .then(|| cloud_logging_app_control_outcome(&inputs, &judged.settings)),
    }
}

fn cloud_logging_app_control_events(
    snapshot: &Snapshot,
    settings: &Settings,
    now: DateTime<Utc>,
) -> RuleEvaluation {
    let mut gaps = snapshot.logging_sinks.gaps.clone();
    push_unique_gaps(&mut gaps, &snapshot.logging_app_control_entries.gaps);
    let mut facts = gap_facts(LOGGING_SOURCE, &gaps);
    let observed_any = !snapshot.logging_sinks.items.is_empty()
        || !snapshot.logging_app_control_entries.items.is_empty();

    let sinks_readable = snapshot.logging_sinks.gaps.is_empty();
    let mut active_routing_sinks = 0usize;
    let mut undecidable_sinks = 0usize;
    if sinks_readable {
        let mut undecidable_names = Vec::new();
        for sink in listed(&snapshot.logging_sinks) {
            match evaluate_sink_app_control(sink, &snapshot.project.id) {
                SinkAppControlStatus::Routes => active_routing_sinks += 1,
                SinkAppControlStatus::Undecidable => {
                    undecidable_names.push(sink_display_name(sink));
                }
                SinkAppControlStatus::DoesNotRoute => {}
            }
        }
        undecidable_sinks = undecidable_names.len();
        if active_routing_sinks == 0 {
            if undecidable_names.is_empty() {
                facts.push(Fact {
                    key: "no-active-app-control-sink".to_owned(),
                    label: "No active log sink for application control",
                    detail: "No enabled non-_Required Cloud Logging sink includes application control logs without excluding them (ISM-1660).".to_owned(),
                    source: LOGGING_SOURCE,
                });
            } else {
                for (index, sink_name) in undecidable_names.into_iter().enumerate() {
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

    let entries_readable = snapshot.logging_app_control_entries.gaps.is_empty();
    let Some(window_hours) =
        test_settings::parse_hours_setting(settings, APP_CONTROL_LOG_WINDOW_HOURS.key)
    else {
        facts.push(Fact {
            key: "missing-app-control-log-window-hours".to_owned(),
            label: "Application control log window unset",
            detail: test_settings::missing_setting_detail(&APP_CONTROL_LOG_WINDOW_HOURS),
            source: LOGGING_SOURCE,
        });
        let inputs = CloudLoggingAppControlInputs {
            reference_time: now,
            sinks_readable,
            active_routing_sinks,
            undecidable_sinks,
            entries_readable,
            entry_time_invalid: false,
            latest_allowed_entry_at: None,
            latest_blocked_entry_at: None,
        };
        let outcome = cloud_logging_app_control_outcome(&inputs, settings);
        return with_setting_not_set(
            finalize_judged(outcome, observed_any, &gaps, facts, settings, &inputs),
            [APP_CONTROL_LOG_WINDOW_HOURS.key],
            observed_any,
        );
    };

    let Some((cutoff, window_end)) = log_window_bounds(now, window_hours) else {
        facts.push(Fact {
            key: "invalid-app-control-log-window".to_owned(),
            label: "Application control log window unreadable",
            detail: format!(
                "Could not compute valid UTC lookback bounds for app_control_log_window_hours={window_hours}."
            ),
            source: LOGGING_SOURCE,
        });
        let inputs = CloudLoggingAppControlInputs {
            reference_time: now,
            sinks_readable,
            active_routing_sinks,
            undecidable_sinks,
            entries_readable,
            entry_time_invalid: false,
            latest_allowed_entry_at: None,
            latest_blocked_entry_at: None,
        };
        let outcome = cloud_logging_app_control_outcome(&inputs, settings);
        return finalize_judged(outcome, observed_any, &gaps, facts, settings, &inputs);
    };

    let mut entry_time_invalid = false;
    let mut latest_allowed_entry_at: Option<DateTime<Utc>> = None;
    let mut latest_blocked_entry_at: Option<DateTime<Utc>> = None;
    if entries_readable {
        for (index, entry) in listed(&snapshot.logging_app_control_entries).enumerate() {
            let Some(timestamp) = entry["timestamp"]
                .as_str()
                .and_then(|ts| DateTime::parse_from_rfc3339(ts.trim()).ok())
                .map(|ts| ts.with_timezone(&Utc))
            else {
                entry_time_invalid = true;
                facts.push(Fact {
                    key: format!("log-entry-time-invalid-{index}"),
                    label: "Log entry timestamp unreadable",
                    detail: "An application control log entry had a missing or invalid timestamp."
                        .to_owned(),
                    source: LOGGING_SOURCE,
                });
                continue;
            };
            if timestamp > window_end {
                continue;
            }
            let (allowed, blocked) = classify_app_control_event(entry);
            if allowed {
                latest_allowed_entry_at =
                    Some(latest_allowed_entry_at.map_or(timestamp, |cur| cur.max(timestamp)));
            }
            if blocked {
                latest_blocked_entry_at =
                    Some(latest_blocked_entry_at.map_or(timestamp, |cur| cur.max(timestamp)));
            }
        }
    }

    if entries_readable && !entry_time_invalid {
        let saw_allowed =
            latest_allowed_entry_at.is_some_and(|ts| (cutoff..=window_end).contains(&ts));
        let saw_blocked =
            latest_blocked_entry_at.is_some_and(|ts| (cutoff..=window_end).contains(&ts));
        if !saw_allowed && !saw_blocked {
            facts.push(Fact {
                key: "no-app-control-entries".to_owned(),
                label: "No application control events logged",
                detail: format!(
                    "Zero allowed or blocked application control events were received in Cloud Logging within the last {window_hours} hours (ISM-1660)."
                ),
                source: LOGGING_SOURCE,
            });
        } else if !saw_allowed {
            facts.push(Fact {
                key: "missing-allowed-app-control-entries".to_owned(),
                label: "Allowed application control events missing",
                detail: format!(
                    "Only blocked application control events were received in the last {window_hours} hours; ISM-1660 requires both allowed and blocked events."
                ),
                source: LOGGING_SOURCE,
            });
        } else if !saw_blocked {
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

    let inputs = CloudLoggingAppControlInputs {
        reference_time: now,
        sinks_readable,
        active_routing_sinks,
        undecidable_sinks,
        entries_readable,
        entry_time_invalid,
        latest_allowed_entry_at,
        latest_blocked_entry_at,
    };
    let outcome = cloud_logging_app_control_outcome(&inputs, settings);
    finalize_judged(outcome, observed_any, &gaps, facts, settings, &inputs)
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Ord, PartialOrd, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct StorageBucketLockRecord {
    name: String,
    found: bool,
    has_retention_policy: bool,
    is_locked: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    retention_seconds: Option<i64>,
    has_unparseable_retention: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    effective_time: Option<DateTime<Utc>>,
    has_unparseable_effective_time: bool,
}

impl StorageBucketLockRecord {
    fn consistent(&self) -> bool {
        if self.name.is_empty() || self.name.bytes().any(|b| b.is_ascii_uppercase()) {
            return false;
        }
        if !self.found {
            return !self.has_retention_policy
                && !self.is_locked
                && self.retention_seconds.is_none()
                && !self.has_unparseable_retention
                && self.effective_time.is_none()
                && !self.has_unparseable_effective_time;
        }
        self.retention_seconds.is_none_or(|secs| secs >= 0)
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct StorageBucketLockInputs {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    buckets: Vec<StorageBucketLockRecord>,
}

impl StorageBucketLockInputs {
    fn consistent(&self, settings: &Settings) -> bool {
        if !self.buckets.iter().all(StorageBucketLockRecord::consistent) {
            return false;
        }
        let names_in_order = self
            .buckets
            .windows(2)
            .all(|pair| pair[0].name < pair[1].name);
        if !names_in_order {
            return false;
        }
        match settings.get(BACKUP_BUCKETS.key).map(|s| &s.state) {
            Some(State::Operator {
                value: SettingValue::Names { names },
            }) if !names.is_empty() => {
                self.buckets.len() == names.len()
                    && self
                        .buckets
                        .iter()
                        .zip(names.iter())
                        .all(|(record, expected)| record.name == *expected)
            }
            _ => self.buckets.is_empty(),
        }
    }
}

fn storage_bucket_lock_outcome(
    inputs: &StorageBucketLockInputs,
    settings: &Settings,
    now: DateTime<Utc>,
) -> Outcome {
    match settings.get(BACKUP_BUCKETS.key).map(|s| &s.state) {
        Some(State::None) => return Outcome::NotApplicable,
        Some(State::Operator {
            value: SettingValue::Names { names },
        }) if !names.is_empty() => {}
        _ => return Outcome::InsufficientEvidence,
    }

    let min_days = settings.days(BUCKET_MIN_BACKUP_RETENTION_DAYS.key);
    let mut undecided = min_days.is_none();
    let min_retention_secs = match min_days {
        Some(days) => match days_to_seconds(i64::from(days)) {
            Some(secs) => Some(secs),
            None => {
                undecided = true;
                None
            }
        },
        None => None,
    };

    let mut failed = false;
    for record in &inputs.buckets {
        if !record.found {
            undecided = true;
            continue;
        }
        if !record.has_retention_policy {
            failed = true;
            continue;
        }
        if !record.is_locked {
            failed = true;
        }
        if record.has_unparseable_retention {
            undecided = true;
        } else {
            match record.retention_seconds {
                Some(0) => failed = true,
                Some(secs) => {
                    if let Some(min_secs) = min_retention_secs
                        && secs < min_secs
                    {
                        failed = true;
                    }
                }
                None => undecided = true,
            }
        }
        if record.has_unparseable_effective_time {
            undecided = true;
        } else if let Some(eff) = record.effective_time {
            match now.timestamp().checked_sub(eff.timestamp()) {
                Some(delta) if delta < 0 => failed = true,
                Some(_) => {}
                None => undecided = true,
            }
        }
    }

    if failed {
        Outcome::Failed
    } else if undecided {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    }
}

fn judge_storage_bucket_lock(judged: &Judged<'_>) -> Option<Outcome> {
    match parse_judged::<StorageBucketLockInputs>(judged, PARAMETERS[8].parameters)? {
        JudgedPayload::Unreadable(_) => Some(Outcome::InsufficientEvidence),
        JudgedPayload::Evaluated(inputs) => inputs
            .consistent(&judged.settings)
            .then(|| storage_bucket_lock_outcome(&inputs, &judged.settings, judged.finished_at)),
    }
}

fn storage_bucket_lock_immutability(
    snapshot: &Snapshot,
    settings: &Settings,
    now: DateTime<Utc>,
) -> RuleEvaluation {
    let gaps = snapshot.buckets.gaps.clone();
    let mut facts = gap_facts(STORAGE_LOCK_SOURCE, &gaps);
    let observed_any = !snapshot.buckets.items.is_empty();

    let designated = match settings.get(BACKUP_BUCKETS.key).map(|s| &s.state) {
        Some(State::None) => {
            facts.push(Fact {
                key: "no-backup-buckets-confirmed".to_owned(),
                label: "No Cloud Storage backup buckets",
                detail: "The operator confirmed no Cloud Storage buckets are used for backups; Bucket Lock immutability is not applicable.".to_owned(),
                source: STORAGE_LOCK_SOURCE,
            });
            let inputs = StorageBucketLockInputs {
                buckets: Vec::new(),
            };
            let outcome = storage_bucket_lock_outcome(&inputs, settings, now);
            return finalize_judged(outcome, observed_any, &gaps, facts, settings, &inputs);
        }
        Some(State::Operator {
            value: SettingValue::Names { names },
        }) if !names.is_empty() => names.clone(),
        _ => {
            facts.push(Fact {
                key: "missing-backup-buckets".to_owned(),
                label: "Backup buckets unset",
                detail: test_settings::missing_setting_detail(&BACKUP_BUCKETS),
                source: STORAGE_LOCK_SOURCE,
            });
            let inputs = StorageBucketLockInputs {
                buckets: Vec::new(),
            };
            let outcome = storage_bucket_lock_outcome(&inputs, settings, now);
            return with_setting_not_set(
                finalize_judged(outcome, observed_any, &gaps, facts, settings, &inputs),
                [BACKUP_BUCKETS.key],
                observed_any,
            );
        }
    };

    let min_days = settings.days(BUCKET_MIN_BACKUP_RETENTION_DAYS.key);
    let min_retention_secs = min_days.and_then(|days| days_to_seconds(i64::from(days)));

    let buckets_by_name: BTreeMap<String, &Value> = listed(&snapshot.buckets)
        .filter_map(|bucket| {
            let name = bucket["name"].as_str().and_then(normalize_token_lower)?;
            Some((name, bucket))
        })
        .collect();

    let mut resources = Resources::default();
    let mut records = Vec::with_capacity(designated.len());
    for (index, bucket_name) in designated.iter().enumerate() {
        let Some(bucket) = buckets_by_name.get(bucket_name) else {
            resources.unknown();
            facts.push(Fact {
                key: format!("backup-bucket-not-found-{index}"),
                label: "Backup bucket not found",
                detail: format!(
                    "Designated backup bucket {bucket_name} was not found in the project."
                ),
                source: STORAGE_LOCK_SOURCE,
            });
            records.push(StorageBucketLockRecord {
                name: bucket_name.clone(),
                found: false,
                has_retention_policy: false,
                is_locked: false,
                retention_seconds: None,
                has_unparseable_retention: false,
                effective_time: None,
                has_unparseable_effective_time: false,
            });
            continue;
        };
        let policy = &bucket["retentionPolicy"];
        if !policy.is_object() {
            resources.child(&snapshot.project, "buckets", bucket["name"].as_str());
            facts.push(Fact {
                key: format!("bucket-no-retention-{index}"),
                label: "No bucket retention policy",
                detail: format!(
                    "Backup bucket {bucket_name} has no retentionPolicy configured (ISM-1708)."
                ),
                source: STORAGE_LOCK_SOURCE,
            });
            records.push(StorageBucketLockRecord {
                name: bucket_name.clone(),
                found: true,
                has_retention_policy: false,
                is_locked: false,
                retention_seconds: None,
                has_unparseable_retention: false,
                effective_time: None,
                has_unparseable_effective_time: false,
            });
            continue;
        }
        let is_locked = policy["isLocked"] == Value::Bool(true);
        if !is_locked {
            resources.child(&snapshot.project, "buckets", bucket["name"].as_str());
            facts.push(Fact {
                key: format!("bucket-unlocked-{index}"),
                label: "Bucket Lock not enabled",
                detail: format!(
                    "Backup bucket {bucket_name} retentionPolicy is not locked (isLocked != true, ISM-1708)."
                ),
                source: STORAGE_LOCK_SOURCE,
            });
        }
        let (retention_seconds, has_unparseable_retention) = match parse_retention_seconds(
            &policy["retentionPeriod"],
        ) {
            None => {
                resources.unknown();
                facts.push(Fact {
                    key: format!("bucket-bad-retention-{index}"),
                    label: "Unparseable retention period",
                    detail: format!(
                        "Backup bucket {bucket_name} has an unparseable retentionPeriod."
                    ),
                    source: STORAGE_LOCK_SOURCE,
                });
                (None, true)
            }
            Some(0) => {
                resources.child(&snapshot.project, "buckets", bucket["name"].as_str());
                facts.push(Fact {
                    key: format!("bucket-zero-retention-{index}"),
                    label: "Zero retention period",
                    detail: format!(
                        "Backup bucket {bucket_name} has a 0-second retentionPeriod (ISM-1708)."
                    ),
                    source: STORAGE_LOCK_SOURCE,
                });
                (Some(0), false)
            }
            Some(secs) => {
                if let Some(min_secs) = min_retention_secs
                    && secs < min_secs
                {
                    resources.child(&snapshot.project, "buckets", bucket["name"].as_str());
                    facts.push(Fact {
                        key: format!("bucket-short-retention-{index}"),
                        label: "Retention below minimum",
                        detail: format!(
                            "Backup bucket {bucket_name} retentionPeriod is {secs}s; configured minimum is {min_secs}s."
                        ),
                        source: STORAGE_LOCK_SOURCE,
                    });
                }
                (Some(secs), false)
            }
        };
        let mut effective_time = None;
        let mut has_unparseable_effective_time = false;
        if let Some(raw_time) = policy["effectiveTime"]
            .as_str()
            .filter(|ts| !ts.trim().is_empty())
        {
            let parsed = DateTime::parse_from_rfc3339(raw_time.trim())
                .ok()
                .map(|dt| dt.with_timezone(&Utc));
            match (parsed, timestamp_relation(raw_time, now)) {
                (Some(eff), Some(TimestampRelation::ElapsedSeconds(_))) => {
                    effective_time = Some(eff);
                }
                (Some(eff), Some(TimestampRelation::FutureSeconds(_))) => {
                    effective_time = Some(eff);
                    resources.child(&snapshot.project, "buckets", bucket["name"].as_str());
                    facts.push(Fact {
                        key: format!("bucket-future-lock-{index}"),
                        label: "Bucket retention effectiveTime in future",
                        detail: format!(
                            "Backup bucket {bucket_name} effectiveTime ({raw_time}) is in the future."
                        ),
                        source: STORAGE_LOCK_SOURCE,
                    });
                }
                _ => {
                    has_unparseable_effective_time = true;
                    resources.unknown();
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
        records.push(StorageBucketLockRecord {
            name: bucket_name.clone(),
            found: true,
            has_retention_policy: true,
            is_locked,
            retention_seconds,
            has_unparseable_retention,
            effective_time,
            has_unparseable_effective_time,
        });
    }

    if min_days.is_none() {
        resources.unknown();
        facts.push(Fact {
            key: "missing-min-backup-retention-days".to_owned(),
            label: "Minimum backup retention unset",
            detail: test_settings::missing_setting_detail(&BUCKET_MIN_BACKUP_RETENTION_DAYS),
            source: STORAGE_LOCK_SOURCE,
        });
    }

    let inputs = StorageBucketLockInputs { buckets: records };
    let outcome = storage_bucket_lock_outcome(&inputs, settings, now);
    with_setting_not_set(
        finalize_judged(outcome, observed_any, &gaps, facts, settings, &inputs)
            .with_resources(resources),
        min_days
            .is_none()
            .then_some(BUCKET_MIN_BACKUP_RETENTION_DAYS.key),
        observed_any,
    )
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Ord, PartialOrd, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RuntimeJudgedItem {
    service: String,
    runtime_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    catalog_entry_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    catalog_end_of_support_date: Option<NaiveDate>,
    #[serde(default)]
    catalog_no_published_end_date: bool,
}

impl RuntimeJudgedItem {
    fn consistent(&self) -> bool {
        if !matches!(
            self.service.as_str(),
            "cloud-functions" | "app-engine" | "gke"
        ) || self.runtime_id.is_empty()
            || self.runtime_id.bytes().any(|b| b.is_ascii_uppercase())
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
        if self.service == "gke" {
            let ver_part = self
                .runtime_id
                .strip_prefix("gke:")
                .unwrap_or(&self.runtime_id);
            for key in normalize_gke_version_keys(ver_part).into_iter().rev() {
                if let Some(date) = find_exact_override(overrides, &key) {
                    return lifecycle_catalog::status_for_date(date, run_date);
                }
            }
        } else {
            let qualified = format!("{}:{}", self.service, self.runtime_id);
            if let Some(date) = find_exact_override(overrides, &qualified) {
                return lifecycle_catalog::status_for_date(date, run_date);
            }
            if let Some(date) = find_exact_override(overrides, &self.runtime_id) {
                return lifecycle_catalog::status_for_date(date, run_date);
            }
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
struct OnlineRuntimeInputs {
    catalog_version: String,
    missing_runtime_count: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    items: Vec<RuntimeJudgedItem>,
}

impl OnlineRuntimeInputs {
    fn consistent(&self) -> bool {
        !self.catalog_version.is_empty()
            && is_strictly_sorted(&self.items)
            && self.items.iter().all(RuntimeJudgedItem::consistent)
    }
}

fn online_runtimes_outcome(
    inputs: &OnlineRuntimeInputs,
    settings: &Settings,
    run_date: NaiveDate,
) -> Outcome {
    let overrides = test_settings::parse_override_entries(settings, SUPPORT_DATE_OVERRIDES_KEY);
    let mut failed = false;
    let mut undecided = inputs.missing_runtime_count > 0;
    for item in &inputs.items {
        match item.status(run_date, &overrides) {
            SupportStatus::Supported => {}
            SupportStatus::Unsupported => failed = true,
            SupportStatus::NoPublishedEndDate | SupportStatus::Unknown => undecided = true,
        }
    }
    if failed {
        Outcome::Failed
    } else if undecided {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    }
}

fn judge_unsupported_online_service_runtimes(judged: &Judged<'_>) -> Option<Outcome> {
    match parse_judged::<OnlineRuntimeInputs>(judged, PARAMETERS[9].parameters)? {
        JudgedPayload::Unreadable(_) => Some(Outcome::InsufficientEvidence),
        JudgedPayload::Evaluated(inputs) => inputs.consistent().then(|| {
            online_runtimes_outcome(&inputs, &judged.settings, judged.finished_at.date_naive())
        }),
    }
}

fn unsupported_online_service_runtimes(
    snapshot: &Snapshot,
    settings: &Settings,
    now: DateTime<Utc>,
) -> RuleEvaluation {
    let mut gaps = snapshot.cloud_functions.gaps.clone();
    push_unique_gaps(&mut gaps, &snapshot.app_engine_services.gaps);
    push_unique_gaps(&mut gaps, &snapshot.app_engine_versions.gaps);
    push_unique_gaps(&mut gaps, &snapshot.gke_clusters.gaps);
    let gap_observations = gap_facts(RUNTIMES_SOURCE, &gaps);
    let mut resources = Resources::default();
    let mut failure_facts = Vec::new();
    let mut indeterminate_facts = Vec::new();
    let mut supported_facts = Vec::new();
    let observed_any = !snapshot.cloud_functions.items.is_empty()
        || !snapshot.app_engine_services.items.is_empty()
        || !snapshot.app_engine_versions.items.is_empty()
        || !snapshot.gke_clusters.items.is_empty();

    let catalog = lifecycle_catalog::shipped();
    let run_date = now.date_naive();
    let overrides = test_settings::parse_override_entries(settings, SUPPORT_DATE_OVERRIDES_KEY);
    let no_overrides = BTreeMap::new();

    let mut missing_runtime_count = 0usize;
    let mut judged_items = BTreeSet::new();

    let mut judge_runtime = |service_slug: &str,
                             key_prefix: &str,
                             index: usize,
                             resource_label: &str,
                             record_failure: &dyn Fn(&mut Resources),
                             runtime_raw: Option<String>| {
        let Some(runtime_id) = runtime_raw
            .as_deref()
            .map(lifecycle_catalog::normalize_identifier)
            .filter(|id| !id.is_empty())
        else {
            missing_runtime_count = missing_runtime_count.saturating_add(1);
            indeterminate_facts.push(Fact {
                key: format!("{key_prefix}-missing-{index}"),
                label: "Runtime unreadable",
                detail: format!("{resource_label} did not report a runtime or version."),
                source: RUNTIMES_SOURCE,
            });
            return;
        };

        let decision =
            catalog.evaluate_gcp_runtime(service_slug, &runtime_id, run_date, &overrides);
        let provenance = decision.provenance_summary();
        let (catalog_entry_id, catalog_end_of_support_date, catalog_no_published_end_date) = if matches!(
            decision.provenance,
            DecisionProvenance::WorkspaceOverride { .. }
        ) {
            let baseline =
                catalog.evaluate_gcp_runtime(service_slug, &runtime_id, run_date, &no_overrides);
            catalog_metadata_from_decision(&baseline)
        } else {
            catalog_metadata_from_decision(&decision)
        };

        judged_items.insert(RuntimeJudgedItem {
            service: service_slug.to_owned(),
            runtime_id: runtime_id.clone(),
            catalog_entry_id,
            catalog_end_of_support_date,
            catalog_no_published_end_date,
        });

        match decision.status {
            SupportStatus::Supported => {
                supported_facts.push(Fact {
                    key: format!("{key_prefix}-supported-{index}"),
                    label: "Supported online service runtime",
                    detail: format!(
                        "{resource_label} uses runtime {runtime_id}, supported as of {run_date}; decided by {provenance}."
                    ),
                    source: RUNTIMES_SOURCE,
                });
            }
            SupportStatus::Unsupported => {
                record_failure(&mut resources);
                failure_facts.push(Fact {
                    key: format!("{key_prefix}-unsupported-{index}"),
                    label: "Unsupported online service runtime",
                    detail: format!(
                        "{resource_label} uses runtime {runtime_id}, unsupported as of {run_date}; decided by {provenance} (ISM-1905)."
                    ),
                    source: RUNTIMES_SOURCE,
                });
            }
            SupportStatus::NoPublishedEndDate => {
                indeterminate_facts.push(Fact {
                    key: format!("{key_prefix}-no-published-eos-{index}"),
                    label: "Runtime end-of-support date not published",
                    detail: format!(
                        "{resource_label} uses runtime {runtime_id}, which has no published end-of-support date; decided by {provenance}."
                    ),
                    source: RUNTIMES_SOURCE,
                });
            }
            SupportStatus::Unknown => {
                indeterminate_facts.push(Fact {
                    key: format!("{key_prefix}-unmapped-{index}"),
                    label: "Unmapped online service runtime",
                    detail: format!(
                        "{resource_label} uses runtime {runtime_id}, which is not mapped in the lifecycle catalog; decided by {provenance}."
                    ),
                    source: RUNTIMES_SOURCE,
                });
            }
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
            .and_then(normalize_token_lower);
        judge_runtime(
            "cloud-functions",
            "cf",
            index,
            &format!("Cloud Function {name}"),
            &|r| {
                r.nested(
                    &snapshot.project,
                    &["locations", "functions"],
                    func["name"].as_str(),
                )
            },
            runtime,
        );
    }

    for (index, version) in listed(&snapshot.app_engine_versions).enumerate() {
        // A version whose serving status is not stated may be serving, so it is judged.
        if version["servingStatus"]
            .as_str()
            .and_then(normalize_enum_upper)
            .is_some_and(|status| status != "SERVING")
        {
            continue;
        }
        let id = version["id"]
            .as_str()
            .or_else(|| version["name"].as_str())
            .unwrap_or("unnamed-version");
        let runtime = version["runtime"].as_str().and_then(normalize_token_lower);
        judge_runtime(
            "app-engine",
            "gae",
            index,
            &format!("App Engine version {id}"),
            &|r| r.app_version(&snapshot.project, version["name"].as_str()),
            runtime,
        );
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
        let master = cluster["currentMasterVersion"]
            .as_str()
            .and_then(normalize_token_lower);
        judge_runtime(
            "gke",
            "gke",
            index,
            &format!("GKE cluster {name}"),
            &|r| r.cluster(&snapshot.project, cluster, None),
            master,
        );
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
            let pool_version = pool["version"].as_str().and_then(normalize_token_lower);
            judge_runtime(
                "gke",
                &format!("gke-pool-{index}"),
                pool_index,
                &format!("GKE cluster {name} node pool {pool_name}"),
                &|r| r.cluster(&snapshot.project, cluster, Some(pool)),
                pool_version,
            );
        }
    }

    if !indeterminate_facts.is_empty() {
        resources.unknown();
    }
    let mut facts = Vec::with_capacity(
        failure_facts.len()
            + indeterminate_facts.len()
            + gap_observations.len()
            + supported_facts.len(),
    );
    facts.extend(failure_facts);
    facts.extend(indeterminate_facts);
    facts.extend(gap_observations);
    facts.extend(supported_facts);

    let inputs = OnlineRuntimeInputs {
        catalog_version: catalog.catalog_version.clone(),
        missing_runtime_count,
        items: judged_items.into_iter().collect(),
    };
    let outcome = online_runtimes_outcome(&inputs, settings, run_date);
    finalize_judged(outcome, observed_any, &gaps, facts, settings, &inputs)
        .with_resources(resources)
}

pub(crate) fn evaluate(
    rule: &RuleIdentity,
    snapshot: &Snapshot,
    settings: &EssentialEightSettings,
    now: DateTime<Utc>,
) -> Option<RuleEvaluation> {
    Some(match rule.id {
        id if id == BACKUPDR_VAULT_IAM_CONTROLS.id => {
            backupdr_vault_iam_controls(snapshot, &settings.backupdr_vault_iam)
        }
        id if id == VM_OS_VULNERABILITY_REMEDIATION_SLA.id => {
            RuleEvaluation::from(vm_os_vulnerability_remediation_sla(snapshot, now))
        }
        id if id == VULNERABILITY_SCANNING_CADENCE.id => {
            RuleEvaluation::from(vulnerability_scanning_cadence(snapshot, now))
        }
        id if id == SCC_VULNERABILITY_SLA.id => {
            RuleEvaluation::from(scc_vulnerability_sla(snapshot, now))
        }
        id if id == OSCONFIG_APP_CONTROL_POLICIES.id => {
            osconfig_app_control_policies(snapshot, &settings.osconfig_app_control)
        }
        id if id == OSCONFIG_WINDOWS_INVENTORY.id => {
            RuleEvaluation::from(osconfig_windows_inventory(snapshot))
        }
        id if id == VM_OS_VERSION_AND_EOL.id => {
            vm_os_version_and_eol(snapshot, &settings.vm_os_version_and_eol, now)
        }
        id if id == VM_OS_RELEASE_CURRENCY.id => {
            vm_os_release_currency(snapshot, &settings.vm_os_release_currency)
        }
        id if id == BACKUPDR_PLAN_COVERAGE_AND_JOBS.id => {
            backupdr_plan_coverage_and_jobs(snapshot, &settings.backupdr_plan_coverage, now)
        }
        id if id == BACKUPDR_RESTORE_OPERATIONS.id => {
            backupdr_restore_operations(snapshot, &settings.backupdr_restore_operations, now)
        }
        id if id == BACKUPDR_VAULT_IMMUTABILITY_LOCK.id => {
            backupdr_vault_immutability_lock(snapshot, &settings.backupdr_vault_immutability, now)
        }
        id if id == BACKUPDR_VAULT_SECURITY_AND_RESILIENCE.id => {
            backupdr_vault_security_and_resilience(snapshot, &settings.backupdr_vault_security)
        }
        id if id == CLOUD_LOGGING_APP_CONTROL_EVENTS.id => {
            cloud_logging_app_control_events(snapshot, &settings.cloud_logging_app_control, now)
        }
        id if id == STORAGE_BUCKET_LOCK_IMMUTABILITY.id => {
            storage_bucket_lock_immutability(snapshot, &settings.storage_bucket_lock, now)
        }
        id if id == UNSUPPORTED_ONLINE_SERVICE_RUNTIMES.id => unsupported_online_service_runtimes(
            snapshot,
            &settings.unsupported_online_service_runtimes,
            now,
        ),
        id if id == SCC_THREAT_FINDINGS_TRIAGED.id => {
            threat_triage::scc_threat_findings_triaged(snapshot, &settings.scc_threat_triage, now)
        }
        id if id == LOGGING_SINKS_AND_ALERTS.id => log_sinks_and_alerts::logging_sinks_and_alerts(
            snapshot,
            &settings.logging_sinks_and_alerts,
        ),
        id if id == LOGGING_BUCKET_AND_SINK_IMMUTABILITY.id => {
            log_storage_protection::logging_bucket_and_sink_immutability(
                snapshot,
                &settings.log_storage_protection,
            )
        }
        _ => return None,
    })
}

#[cfg(test)]
mod sink_filter_tests;
#[cfg(test)]
mod tests;
