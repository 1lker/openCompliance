//! Essential Eight rules for the Microsoft Entra ID connector (`IAN-387`, `IAN-546`):
//! 1. `microsoft-entra-id-backup-role-assignment-controls` (E8-RB: ISM-1705, ISM-1706, ISM-1707,
//!    ISM-1812, ISM-1813, ISM-1814)
//! 2. `microsoft-entra-id-device-os-version-inventory` (E8-PO: ISM-1501)
//! 3. `microsoft-entra-id-m365-backup-policies` (E8-RB: ISM-1511)
//! 4. `microsoft-entra-id-m365-backup-restore-sessions` (E8-RB: ISM-1515)
//! 5. `microsoft-entra-id-device-os-release-currency` (E8-PO: ISM-1407)
//!
//! Every rule is a pure function over one collected [`Snapshot`] and the workspace's resolved
//! [`test_settings::Settings`]. Each result records its settings and judged inputs so offline
//! replay verifies the exact recorded outcome against the recorded settings.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Duration, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;

use super::{
    Config,
    collect::{
        BackupProtectionPolicy, BackupRestoreSession, BackupServiceStatus, Device, PrincipalKind,
        Read, Snapshot,
    },
    constants::{
        self, BACKUP_CONFIGURATION, BACKUP_CONTROL, BACKUP_RESTORE, DEVICES, M365_BACKUP_LICENCE,
        backup_capable_role, is_canonical_os_release, normalize_observed_device_os,
        os_version_matches_allowed, split_canonical_os_release, valid_backup_workload,
        valid_entra_os_currency_override_entry, valid_entra_os_override_entry,
        valid_supported_os_release,
    },
    rules::{GROUP_MEMBERS, PIM_LICENCE, ROLE_ELIGIBILITY, ROLE_MANAGEMENT},
    source::SourceError,
    valid_guid,
};
use crate::{
    connector_contract::{
        CheckResult, Collection, CollectionRun, Coverage, CoverageReason, Observation, Outcome,
        Provider, RuleIdentity, Target,
        catalog::{CatalogRule, RuleVersion},
        portable::{self, Judge, Judged},
        settle,
    },
    lifecycle_catalog::{
        self, CurrencyDecision, CurrencyProvenance, CurrencyStatus, DecisionProvenance,
        LifecycleDecision, ReleaseCurrency, SupportStatus,
    },
    test_settings::{
        self, Control, Kind, Parameter, ParameterInput, RELEASE_CURRENCY_OVERRIDES_KEY,
        RuleParameterInput, RuleParameters, SUPPORT_DATE_OVERRIDES_KEY, Settings, State,
        Value as SettingValue,
    },
};

const COLLECTOR_VERSION: &str = "microsoft-graph-collector@1";
const SOURCE: &str = "Microsoft Graph";
const SETTINGS_SOURCE: &str = "Open Compliance test settings";

const fn rule(
    id: &'static str,
    version: &'static str,
    permissions: &'static [&'static str],
    title: &'static str,
    statement: &'static str,
) -> RuleIdentity {
    RuleIdentity {
        id,
        version,
        provider: Provider::Entra,
        permissions,
        check_prefix: id,
        record_addressed: true,
        title,
        statement,
    }
}

pub const BACKUP_ROLE_ASSIGNMENT_CONTROLS: RuleIdentity = rule(
    "microsoft-entra-id-backup-role-assignment-controls",
    "microsoft-entra-id-backup-role-assignment-controls@1",
    &[ROLE_MANAGEMENT, ROLE_ELIGIBILITY, GROUP_MEMBERS],
    "Backup role assignments restricted",
    "Only approved backup administrator principals hold active or eligible Microsoft Entra directory roles capable of accessing, modifying, or deleting Microsoft 365 or Entra backups.",
);

pub const DEVICE_OS_VERSION_INVENTORY: RuleIdentity = rule(
    "microsoft-entra-id-device-os-version-inventory",
    "microsoft-entra-id-device-os-version-inventory@2",
    &[DEVICES],
    "Directory device operating systems vendor-supported",
    "Every active Microsoft Entra directory device runs a vendor-supported operating system according to the shipped lifecycle catalog and any per-workspace support-date overrides.",
);

pub const DEVICE_OS_VERSION_INVENTORY_V1: RuleIdentity = rule(
    "microsoft-entra-id-device-os-version-inventory",
    "microsoft-entra-id-device-os-version-inventory@1",
    &[DEVICES],
    "Directory device operating systems current and supported",
    "Every active Microsoft Entra directory device runs an operating system release listed in the workspace's configured supported OS releases.",
);

pub const DEVICE_OS_RELEASE_CURRENCY: RuleIdentity = rule(
    "microsoft-entra-id-device-os-release-currency",
    "microsoft-entra-id-device-os-release-currency@1",
    &[DEVICES],
    "Directory device operating systems on latest or previous release",
    "Every active Microsoft Entra directory device runs the latest or previous (N or N-1) operating system release according to the shipped lifecycle catalog and any per-workspace release-currency overrides.",
);

pub const M365_BACKUP_POLICIES: RuleIdentity = rule(
    "microsoft-entra-id-m365-backup-policies",
    "microsoft-entra-id-m365-backup-policies@1",
    &[BACKUP_CONTROL, BACKUP_CONFIGURATION],
    "Microsoft 365 Backup policies and retention",
    "Microsoft 365 Backup is enabled and every required workload has an active protection policy meeting the minimum retention period.",
);

pub const M365_BACKUP_RESTORE_SESSIONS: RuleIdentity = rule(
    "microsoft-entra-id-m365-backup-restore-sessions",
    "microsoft-entra-id-m365-backup-restore-sessions@1",
    &[BACKUP_CONTROL, BACKUP_RESTORE],
    "Microsoft 365 Backup restore sessions verified",
    "Each required Microsoft 365 Backup workload has a completed restore session within the restore-testing interval with zero failed artifacts.",
);

pub const ESSENTIAL_EIGHT_RULES: [RuleIdentity; 5] = [
    BACKUP_ROLE_ASSIGNMENT_CONTROLS,
    DEVICE_OS_VERSION_INVENTORY,
    DEVICE_OS_RELEASE_CURRENCY,
    M365_BACKUP_POLICIES,
    M365_BACKUP_RESTORE_SESSIONS,
];

/// Historical `@1` versions kept replayable alongside current rules via [`HISTORICAL_JUDGES`].
pub const HISTORICAL_RULES: [RuleIdentity; 1] = [DEVICE_OS_VERSION_INVENTORY_V1];

pub const CATALOG_BACKUP_ROLE_ASSIGNMENT_CONTROLS: CatalogRule = CatalogRule {
    rule: BACKUP_ROLE_ASSIGNMENT_CONTROLS,
    resource_scope: "Active, PIM-eligible, and group-inherited Microsoft Entra directory role assignments for Microsoft 365 Backup, Entra Backup, SharePoint, Exchange, Global Administrator, and Global Reader roles.",
    how_to_fix: "Remove backup-capable directory roles from unapproved accounts, use dedicated backup administrator accounts, and list approved backup administrator object IDs in this test's Settings section.",
    versions: &[RuleVersion {
        version: BACKUP_ROLE_ASSIGNMENT_CONTROLS.version,
        why_it_matters: None,
        checks: "Reads active role assignments, PIM eligible assignments, role definitions, and members of role-holding groups, then compares every holder of a backup-capable directory role against the approved backup admin principals list.",
        passes_when: "Every role and group listing was read in full, the approved backup admin principals setting is set, and every holder of a backup-capable role is in that allowlist.",
        fails_when: "Any principal outside the approved backup admin principals list holds an active, PIM-eligible, or group-inherited backup-capable directory role.",
        insufficient_when: "Approved backup admin principals is not set, PIM eligibility could not be read (missing RoleEligibilitySchedule.Read.Directory or Entra ID P2/Governance licence), or any role or group listing failed or truncated.",
    }],
};

pub const CATALOG_DEVICE_OS_VERSION_INVENTORY: CatalogRule = CatalogRule {
    rule: DEVICE_OS_VERSION_INVENTORY,
    resource_scope: "Enabled Microsoft Entra directory devices reported by Microsoft Graph GET /v1.0/devices.",
    how_to_fix: "Upgrade active devices running operating systems past their vendor end-of-support date, disable retired devices in Entra ID, grant Device.Read.All, set the active device sign-in window in this test's Settings section, and configure OS support-date overrides if Enterprise/Education dates or Apple/Android/Linux dates apply.",
    versions: &[
        RuleVersion {
            version: DEVICE_OS_VERSION_INVENTORY.version,
            why_it_matters: None,
            checks: "Lists Microsoft Entra directory devices and evaluates each enabled active device's normalized operatingSystem and operatingSystemVersion against the shipped vendor lifecycle catalog and optional per-workspace OS support-date overrides (support_date_overrides), recording which source decided each device (ISM-1501).",
            passes_when: "The device listing was read in full, the active device sign-in window is set, at least one enabled active device was evaluated, no enabled device has missing, corrupt, or stale telemetry, and every active device's operating system has an end-of-support date on or after the run's UTC date.",
            fails_when: "Any active enabled Entra device reports an operating system whose end-of-support date (from the shipped lifecycle catalog or a workspace override) is earlier than the run's UTC date.",
            insufficient_when: "Device.Read.All was not granted, the device listing failed or truncated, the active device sign-in window is not set, no enabled active device was observed, an active device runs an OS without a published fixed vendor end-of-support date (such as macOS, iOS, iPadOS, or Android without an override) or an unmapped OS (such as generic Linux kernel versions without an override), or a device has missing accountEnabled, missing/future/stale sign-in time, or missing/unparseable OS version.",
        },
        RuleVersion {
            version: DEVICE_OS_VERSION_INVENTORY_V1.version,
            why_it_matters: None,
            checks: "Lists Microsoft Entra directory devices and compares each enabled active device's normalized operatingSystem and operatingSystemVersion against the workspace's configured supported OS releases.",
            passes_when: "The device listing was read in full, both the active device sign-in window and supported OS releases are set, at least one enabled active device was evaluated, no enabled device has missing, corrupt, or stale telemetry, every observed platform has configured supported releases, and every active device matches a configured release.",
            fails_when: "Any active enabled Entra device reports an operating system version outside the configured supported OS releases for its platform.",
            insufficient_when: "Device.Read.All was not granted, the device listing failed or truncated, the active device sign-in window or supported OS releases is not set, no enabled active device was observed, an observed platform has no configured supported releases, or a device has missing accountEnabled, missing/future/stale sign-in time, or missing/unparseable OS version.",
        },
    ],
};

pub const CATALOG_DEVICE_OS_RELEASE_CURRENCY: CatalogRule = CatalogRule {
    rule: DEVICE_OS_RELEASE_CURRENCY,
    resource_scope: "Enabled Microsoft Entra directory devices reported by Microsoft Graph GET /v1.0/devices.",
    how_to_fix: "Upgrade active devices running operating system releases older than the vendor's latest or previous (N or N-1) release, disable retired devices in Entra ID, grant Device.Read.All, set the active device sign-in window in this test's Settings section, and configure OS release-currency overrides if custom release currency rules apply.",
    versions: &[RuleVersion {
        version: DEVICE_OS_RELEASE_CURRENCY.version,
        why_it_matters: None,
        checks: "Lists Microsoft Entra directory devices and evaluates each enabled active device's normalized operatingSystem and operatingSystemVersion for latest or previous (N or N-1) release currency against the shipped lifecycle catalog and optional per-workspace release-currency overrides (ISM-1407). Judged apart from vendor end-of-support dates (ISM-1501) so vendor-supported releases older than N-1 can pass ISM-1501 while failing ISM-1407, and platforms without fixed EOS dates (macOS, iOS, iPadOS, Android) can still be judged for N / N-1 currency.",
        passes_when: "The device listing was read in full, the active device sign-in window is set, at least one enabled active device was evaluated, no enabled device has missing, corrupt, or stale telemetry, and every active device runs an operating system classified as latest or previous (N or N-1).",
        fails_when: "Any active enabled Entra device reports an operating system classified as older than the vendor's latest or previous (N or N-1) release.",
        insufficient_when: "Device.Read.All was not granted, the device listing failed or truncated, the active device sign-in window is not set, no enabled active device was observed, an active device runs an OS unmapped in the lifecycle catalog (such as generic Linux kernel versions without an override), or a device has missing accountEnabled, missing/future/stale sign-in time, or missing/unparseable OS version.",
    }],
};

pub const CATALOG_M365_BACKUP_POLICIES: CatalogRule = CatalogRule {
    rule: M365_BACKUP_POLICIES,
    resource_scope: "Microsoft 365 Backup Storage service status and protection policies (Exchange, SharePoint, OneDrive) in the connected tenant.",
    how_to_fix: "Enable Microsoft 365 Backup Storage with active protection policies and sufficient retention for each required workload, set required workloads and minimum retention days in this test's Settings section, and use a registered Backup Controller app with BackupRestore-Control.Read.All and BackupRestore-Configuration.Read.All.",
    versions: &[RuleVersion {
        version: M365_BACKUP_POLICIES.version,
        why_it_matters: None,
        checks: "Reads GET /v1.0/solutions/backupRestore and GET /v1.0/solutions/backupRestore/protectionPolicies to check service activation, active policy coverage per required workload, and parsed ISO 8601 retention periods.",
        passes_when: "Required workloads and minimum retention days are set, Microsoft 365 Backup service status is enabled, policies were read in full, no unrecognized or transitional policies leave protection unverified, and every required workload has active policy coverage without activeWithErrors meeting the minimum retention days.",
        fails_when: "Required workloads and minimum retention days are set and Microsoft 365 Backup service is disabled, or a required workload has an activeWithErrors policy, lacks an active protection policy, or has retention shorter than the minimum.",
        insufficient_when: "The Backup Restore API returned 403 (for example the app registration is not a registered Backup Controller or lacks BackupRestore-*.Read.All consent), 404 (not configured), or another error; a policy has updating, unknownFutureValue, missing, or unrecognized status, an unrecognized @odata.type, or an unparseable retention duration; or required workloads or minimum retention days is not set.",
    }],
};

pub const CATALOG_M365_BACKUP_RESTORE_SESSIONS: CatalogRule = CatalogRule {
    rule: M365_BACKUP_RESTORE_SESSIONS,
    resource_scope: "Microsoft 365 Backup Storage restore sessions (Exchange, SharePoint, OneDrive) in the connected tenant.",
    how_to_fix: "Run and verify restore tests for every required Microsoft 365 workload within the restore-testing interval, remediate failed restore artifacts, set required workloads and restore-testing interval in this test's Settings section, and use a registered Backup Controller app with BackupRestore-Control.Read.All and BackupRestore-Restore.Read.All.",
    versions: &[RuleVersion {
        version: M365_BACKUP_RESTORE_SESSIONS.version,
        why_it_matters: None,
        checks: "Reads GET /v1.0/solutions/backupRestore and GET /v1.0/solutions/backupRestore/restoreSessions to verify completed restore sessions within the configured interval with zero failed artifacts for each required workload.",
        passes_when: "Required workloads and restore-testing interval are set, Microsoft 365 Backup service is enabled, restore sessions were read in full, every required workload's newest restore session within the interval is a verified complete restore (total == completed > 0, failed == 0, inProgress absent or 0), and no unparseable or unrecognized-workload session within the interval leaves compliance unverified.",
        fails_when: "Required workloads and restore-testing interval are set while Microsoft 365 Backup is enabled, and a required workload's newest restore session within the interval failed or no verified successful restore session occurred within the interval.",
        insufficient_when: "The Backup Restore API returned 403 (non-Backup-Controller app or missing consent), 404, or another error; Microsoft 365 Backup is not enabled; a session within the interval (or without a valid completion time) has unknownFutureValue/missing/unrecognized status, unrecognized @odata.type, incomplete/mismatched/corrupt artifact counts, or unparseable timestamps; or required workloads or restore-testing interval is not set.",
    }],
};

pub const ESSENTIAL_EIGHT_CATALOG: [CatalogRule; 5] = [
    CATALOG_BACKUP_ROLE_ASSIGNMENT_CONTROLS,
    CATALOG_DEVICE_OS_VERSION_INVENTORY,
    CATALOG_DEVICE_OS_RELEASE_CURRENCY,
    CATALOG_M365_BACKUP_POLICIES,
    CATALOG_M365_BACKUP_RESTORE_SESSIONS,
];

/// Approved backup administrator object IDs (GUIDs). Organisation-specific, so it has no default.
pub const APPROVED_BACKUP_ADMIN_PRINCIPALS: Parameter = Parameter {
    key: "approved_backup_admin_principals",
    label: "Approved backup admin principals",
    description: "Microsoft Entra object IDs (GUIDs) of approved backup administrator or break-glass accounts permitted to hold backup-capable directory roles.",
    kind: Kind::Names,
    default: None,
    valid_name: valid_guid,
    name_hint: "Microsoft Entra object ID (GUID)",
    ignore_case: true,
};

/// Active device sign-in recency window in days. ISM-1407 and ISM-1501 state no universal number
/// (`constants::ISM_1407_1501_DEVICE_ACTIVE_WINDOW_DAYS == None`), so this starts unset.
pub const ACTIVE_DEVICE_WINDOW_DAYS: Parameter = Parameter {
    key: "active_device_window_days",
    label: "Active device sign-in window",
    description: "Maximum age in days of approximateLastSignInDateTime for an enabled Entra device to be treated as active rather than stale.",
    kind: Kind::Days,
    default: None,
    valid_name: test_settings::any_name,
    name_hint: "",
    ignore_case: false,
};

/// Historical `@1` parameter kept so stored `@1` device OS records continue to replay offline.
const SUPPORTED_OS_RELEASES_V1: Parameter = Parameter {
    key: "supported_os_releases",
    label: "Supported OS releases",
    description: "Vendor-supported N and N-1 operating system releases in canonical <platform>:<version> form (e.g. windows:10.0.26300, windows-server:10.0.26100, macos:26, ios:26, ipados:26, android:16, linux:6.8).",
    kind: Kind::Names,
    default: None,
    valid_name: valid_supported_os_release,
    name_hint: "<platform>:<version> (e.g. windows:10.0.26300, windows-server:10.0.26100, macos:26)",
    ignore_case: true,
};

/// Optional per-workspace OS support-date overrides taking precedence over the shipped lifecycle
/// catalog (`<platform>:<version>=<YYYY-MM-DD>`).
pub const OS_SUPPORT_DATE_OVERRIDES: Parameter = Parameter {
    key: SUPPORT_DATE_OVERRIDES_KEY,
    label: "OS support-date overrides",
    description: "Optional per-workspace end-of-support date overrides in canonical <platform>:<version>=<YYYY-MM-DD> form taking precedence over the shipped lifecycle catalog. Unset or confirmed none uses the shipped lifecycle catalog.",
    kind: Kind::Names,
    default: None,
    valid_name: valid_entra_os_override_entry,
    name_hint: "<platform>:<version>=<YYYY-MM-DD> (e.g. windows:10.0.26100=2027-10-12)",
    ignore_case: true,
};

/// Optional per-workspace OS release-currency overrides taking precedence over the shipped
/// lifecycle catalog (`<platform>:<version>=<latest|previous|older>`).
pub const OS_RELEASE_CURRENCY_OVERRIDES: Parameter = Parameter {
    key: RELEASE_CURRENCY_OVERRIDES_KEY,
    label: "OS release-currency overrides",
    description: "Optional per-workspace latest or previous (N / N-1) release currency overrides in canonical <platform>:<version>=<latest|previous|older> form (e.g. linux:6.8=previous). Unset or confirmed none uses the shipped lifecycle catalog.",
    kind: Kind::Names,
    default: None,
    valid_name: valid_entra_os_currency_override_entry,
    name_hint: "<platform>:<version>=<latest|previous|older> (e.g. windows-server:10.0.17763=older)",
    ignore_case: true,
};

/// Required Microsoft 365 Backup workloads for ISM-1511 policy checks. Organisation-specific, unset by default.
pub const POLICY_REQUIRED_WORKLOADS: Parameter = Parameter {
    key: "required_workloads",
    label: "Required M365 Backup workloads",
    description: "Microsoft 365 workloads (exchange, sharepoint, onedrive) that must have active Microsoft 365 Backup protection policies.",
    kind: Kind::Names,
    default: None,
    valid_name: valid_backup_workload,
    name_hint: "exchange, sharepoint, or onedrive",
    ignore_case: true,
};

/// Minimum backup retention period in days. ISM-1511 delegates retention to business criticality
/// (`constants::ISM_1511_MIN_RETENTION_DAYS == None`), so this starts unset.
pub const MINIMUM_RETENTION_DAYS: Parameter = Parameter {
    key: "minimum_retention_days",
    label: "Minimum backup retention",
    description: "Minimum backup retention period in days required for each protected Microsoft 365 workload.",
    kind: Kind::Days,
    default: None,
    valid_name: test_settings::any_name,
    name_hint: "",
    ignore_case: false,
};

/// Required Microsoft 365 Backup workloads for ISM-1515 restore-session checks. Organisation-specific, unset by default.
pub const RESTORE_REQUIRED_WORKLOADS: Parameter = Parameter {
    key: "required_workloads",
    label: "Required M365 Backup workloads",
    description: "Microsoft 365 workloads (exchange, sharepoint, onedrive) that must show successful restore sessions within the restore-testing interval.",
    kind: Kind::Names,
    default: None,
    valid_name: valid_backup_workload,
    name_hint: "exchange, sharepoint, or onedrive",
    ignore_case: true,
};

/// Maximum days between verified restore tests. ISM-1515 states no universal number
/// (`constants::ISM_1515_RESTORE_TEST_INTERVAL_DAYS == None`), so this starts unset.
pub const RESTORE_TEST_INTERVAL_DAYS: Parameter = Parameter {
    key: "restore_test_interval_days",
    label: "Restore-testing interval",
    description: "Maximum number of days allowed since the last completed successful restore session for each required workload.",
    kind: Kind::Days,
    default: None,
    valid_name: test_settings::any_name,
    name_hint: "",
    ignore_case: false,
};

pub const PARAMETERS: [RuleParameters; 5] = [
    RuleParameters {
        rule_id: BACKUP_ROLE_ASSIGNMENT_CONTROLS.id,
        parameters: &[APPROVED_BACKUP_ADMIN_PRINCIPALS],
    },
    RuleParameters {
        rule_id: DEVICE_OS_VERSION_INVENTORY.id,
        parameters: &[ACTIVE_DEVICE_WINDOW_DAYS, OS_SUPPORT_DATE_OVERRIDES],
    },
    RuleParameters {
        rule_id: M365_BACKUP_POLICIES.id,
        parameters: &[POLICY_REQUIRED_WORKLOADS, MINIMUM_RETENTION_DAYS],
    },
    RuleParameters {
        rule_id: M365_BACKUP_RESTORE_SESSIONS.id,
        parameters: &[RESTORE_REQUIRED_WORKLOADS, RESTORE_TEST_INTERVAL_DAYS],
    },
    RuleParameters {
        rule_id: DEVICE_OS_RELEASE_CURRENCY.id,
        parameters: &[ACTIVE_DEVICE_WINDOW_DAYS, OS_RELEASE_CURRENCY_OVERRIDES],
    },
];

/// Input control metadata for Entra ID settings whose controls extend [`ParameterInput::default_for`].
pub const PARAMETER_INPUTS: &[RuleParameterInput] = &[RuleParameterInput {
    rule_id: DEVICE_OS_VERSION_INVENTORY.id,
    key: OS_SUPPORT_DATE_OVERRIDES.key,
    input: ParameterInput {
        control: Control::SupportDateOverrides,
        bounds: None,
        options: &[],
    },
}];

pub const JUDGES: [Judge; 5] = [
    Judge {
        rule_id: BACKUP_ROLE_ASSIGNMENT_CONTROLS.id,
        rule_version: BACKUP_ROLE_ASSIGNMENT_CONTROLS.version,
        judge: judge_backup_roles,
    },
    Judge {
        rule_id: DEVICE_OS_VERSION_INVENTORY.id,
        rule_version: DEVICE_OS_VERSION_INVENTORY.version,
        judge: judge_device_os,
    },
    Judge {
        rule_id: M365_BACKUP_POLICIES.id,
        rule_version: M365_BACKUP_POLICIES.version,
        judge: judge_backup_policies,
    },
    Judge {
        rule_id: M365_BACKUP_RESTORE_SESSIONS.id,
        rule_version: M365_BACKUP_RESTORE_SESSIONS.version,
        judge: judge_restore_sessions,
    },
    Judge {
        rule_id: DEVICE_OS_RELEASE_CURRENCY.id,
        rule_version: DEVICE_OS_RELEASE_CURRENCY.version,
        judge: judge_device_os_currency,
    },
];

/// Offline replay judges for historical `@1` Entra lifecycle rules kept replayable after `@2`.
pub const HISTORICAL_JUDGES: [Judge; 1] = [Judge {
    rule_id: DEVICE_OS_VERSION_INVENTORY_V1.id,
    rule_version: DEVICE_OS_VERSION_INVENTORY_V1.version,
    judge: judge_device_os_v1,
}];

/// Resolved operator settings for the five Entra Essential Eight rules during one run.
#[derive(Clone, Debug)]
pub struct EssentialEightSettings {
    pub backup_roles: Settings,
    pub device_os: Settings,
    pub device_os_currency: Settings,
    pub backup_policies: Settings,
    pub backup_restore_sessions: Settings,
}

fn with_normalized(settings: Settings, parameter: &Parameter, value: SettingValue) -> Settings {
    let normalized = parameter.normalized(value);
    settings.with(parameter.key, normalized)
}

impl EssentialEightSettings {
    /// All parameters unset, as in a workspace that has not configured settings yet.
    pub fn defaults() -> Self {
        Self {
            backup_roles: Settings::defaults(PARAMETERS[0].parameters),
            device_os: Settings::defaults(PARAMETERS[1].parameters),
            device_os_currency: Settings::defaults(PARAMETERS[4].parameters),
            backup_policies: Settings::defaults(PARAMETERS[2].parameters),
            backup_restore_sessions: Settings::defaults(PARAMETERS[3].parameters),
        }
    }

    /// Loads current stored test settings for all five Entra Essential Eight rules.
    pub async fn resolve(
        connection: &mut PgConnection,
        workspace: &str,
    ) -> Result<Self, sqlx::Error> {
        Ok(Self {
            backup_roles: test_settings::resolve(&mut *connection, workspace, &PARAMETERS[0])
                .await?,
            device_os: test_settings::resolve(&mut *connection, workspace, &PARAMETERS[1]).await?,
            device_os_currency: test_settings::resolve(&mut *connection, workspace, &PARAMETERS[4])
                .await?,
            backup_policies: test_settings::resolve(&mut *connection, workspace, &PARAMETERS[2])
                .await?,
            backup_restore_sessions: test_settings::resolve(
                &mut *connection,
                workspace,
                &PARAMETERS[3],
            )
            .await?,
        })
    }

    pub fn with_approved_backup_admins(mut self, principals: &[&str]) -> Self {
        self.backup_roles = with_normalized(
            self.backup_roles,
            &APPROVED_BACKUP_ADMIN_PRINCIPALS,
            SettingValue::Names {
                names: principals.iter().map(|id| (*id).to_owned()).collect(),
            },
        );
        self
    }

    pub fn with_no_approved_backup_admins(mut self) -> Self {
        self.backup_roles = with_normalized(
            self.backup_roles,
            &APPROVED_BACKUP_ADMIN_PRINCIPALS,
            SettingValue::Names { names: Vec::new() },
        );
        self
    }

    pub fn with_active_device_window_days(mut self, days: u16) -> Self {
        self.device_os = with_normalized(
            self.device_os,
            &ACTIVE_DEVICE_WINDOW_DAYS,
            SettingValue::Days { days },
        );
        self.device_os_currency = with_normalized(
            self.device_os_currency,
            &ACTIVE_DEVICE_WINDOW_DAYS,
            SettingValue::Days { days },
        );
        self
    }

    pub fn with_os_support_date_overrides(mut self, overrides: &[&str]) -> Self {
        self.device_os = with_normalized(
            self.device_os,
            &OS_SUPPORT_DATE_OVERRIDES,
            SettingValue::Names {
                names: overrides.iter().map(|entry| (*entry).to_owned()).collect(),
            },
        );
        self
    }

    pub fn with_no_os_support_date_overrides(self) -> Self {
        self.with_os_support_date_overrides(&[])
    }

    pub fn with_os_release_currency_overrides(mut self, overrides: &[&str]) -> Self {
        self.device_os_currency = with_normalized(
            self.device_os_currency,
            &OS_RELEASE_CURRENCY_OVERRIDES,
            SettingValue::Names {
                names: overrides.iter().map(|entry| (*entry).to_owned()).collect(),
            },
        );
        self
    }

    pub fn with_no_os_release_currency_overrides(self) -> Self {
        self.with_os_release_currency_overrides(&[])
    }

    pub fn with_backup_policy_settings(
        mut self,
        workloads: &[&str],
        minimum_retention_days: u16,
    ) -> Self {
        self.backup_policies = with_normalized(
            self.backup_policies,
            &POLICY_REQUIRED_WORKLOADS,
            SettingValue::Names {
                names: workloads.iter().map(|w| (*w).to_owned()).collect(),
            },
        );
        self.backup_policies = with_normalized(
            self.backup_policies,
            &MINIMUM_RETENTION_DAYS,
            SettingValue::Days {
                days: minimum_retention_days,
            },
        );
        self
    }

    pub fn with_restore_session_settings(
        mut self,
        workloads: &[&str],
        restore_test_interval_days: u16,
    ) -> Self {
        self.backup_restore_sessions = with_normalized(
            self.backup_restore_sessions,
            &RESTORE_REQUIRED_WORKLOADS,
            SettingValue::Names {
                names: workloads.iter().map(|w| (*w).to_owned()).collect(),
            },
        );
        self.backup_restore_sessions = with_normalized(
            self.backup_restore_sessions,
            &RESTORE_TEST_INTERVAL_DAYS,
            SettingValue::Days {
                days: restore_test_interval_days,
            },
        );
        self
    }
}

fn listed(settings: &Settings, key: &str) -> Option<Vec<String>> {
    match settings.get(key).map(|setting| &setting.state) {
        Some(State::Unset) | None => None,
        Some(_) => settings.names(key),
    }
}

fn add_gap(coverage: Coverage, observed: bool, error: SourceError, licensed: bool) -> Coverage {
    match error {
        SourceError::Refused => {
            let coverage = coverage.and(observed, CoverageReason::MissingPermission);
            if licensed {
                coverage.and(observed, CoverageReason::OutOfLicence)
            } else {
                coverage
            }
        }
        SourceError::NoToken | SourceError::Unauthorized => {
            coverage.and(observed, CoverageReason::SourceUnavailable)
        }
        other => coverage.and(observed, other.reason()),
    }
}

fn read_error_text(error: SourceError, permission: &str, licence: Option<&str>) -> String {
    match error {
        SourceError::Refused => match licence {
            Some(licence) => format!(
                "Not observed: Microsoft Graph refused it. It needs {permission} and {licence}."
            ),
            None => format!("Not observed: Microsoft Graph refused it. It needs {permission}."),
        },
        SourceError::Unauthorized => {
            "Not observed: Microsoft Graph rejected the access token as expired or invalid."
                .to_owned()
        }
        SourceError::NoToken => {
            "Not observed: the app registration had no token, so Microsoft Graph was not asked."
                .to_owned()
        }
        SourceError::NotFound => {
            "Not observed: Microsoft Graph reported the endpoint or resource is not configured."
                .to_owned()
        }
        SourceError::RateLimited => {
            "Not observed: Microsoft Graph rate-limited the request.".to_owned()
        }
        SourceError::PaginationGap => {
            "Not observed in full: Microsoft Graph pagination stopped before the last page."
                .to_owned()
        }
        SourceError::Unavailable => {
            "Not observed: Microsoft Graph could not be read in full.".to_owned()
        }
        SourceError::ResponseTooLarge => format!(
            "Not observed: {}",
            open_compliance_core::connector_response_limit::RESPONSE_TOO_LARGE_REASON
        ),
    }
}

fn obs(
    key: impl Into<String>,
    label: &str,
    detail: impl Into<String>,
    observed_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
) -> Observation {
    Observation {
        key: key.into(),
        label: label.to_owned(),
        detail: detail.into(),
        source: SOURCE.to_owned(),
        observed_at: observed_at.min(finished_at),
    }
}

fn setting_missing_obs(
    key_suffix: &str,
    label: &str,
    detail: String,
    finished_at: DateTime<Utc>,
) -> Observation {
    Observation {
        key: format!("setting-missing-{key_suffix}"),
        label: "Setting not set".to_owned(),
        detail: format!("{label} is not set: {detail} Set it on this test's page."),
        source: SETTINGS_SOURCE.to_owned(),
        observed_at: finished_at,
    }
}

fn collection(
    rule: RuleIdentity,
    config: &Config,
    coverage: Coverage,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
) -> Collection {
    Collection {
        rule,
        target: Target {
            id: config.tenant_id.clone(),
            name: config.tenant_id.clone(),
        },
        run: CollectionRun {
            requested_scope: vec![config.tenant_id.clone()],
            window_from: None,
            as_of: finished_at,
            collector_version: COLLECTOR_VERSION,
            started_at,
            finished_at,
        },
        coverage,
    }
}

struct OmittedNotice {
    key: &'static str,
    singular: &'static str,
    plural: &'static str,
}

/// Builds a `CheckResult` containing `fixed_facts` plus the longest prefix of `item_facts` whose
/// exported bundle fits within `portable::MAX_BYTES`, appending a summary observation when any
/// per-item observations are omitted.
fn fit_observations(
    workspace: &str,
    build: impl Fn(Vec<Observation>) -> CheckResult,
    fixed_facts: Vec<Observation>,
    item_facts: Vec<Observation>,
    notice: OmittedNotice,
    finished_at: DateTime<Utc>,
) -> CheckResult {
    let keeping = |kept: usize| {
        let mut facts = fixed_facts.clone();
        facts.extend(item_facts.iter().take(kept).cloned());
        let omitted = item_facts.len().saturating_sub(kept);
        if omitted > 0 {
            let noun = if omitted == 1 {
                notice.singular
            } else {
                notice.plural
            };
            facts.push(Observation {
                key: notice.key.to_owned(),
                label: "Not listed".to_owned(),
                detail: format!(
                    "{omitted} additional {noun} omitted so the record fits in one export."
                ),
                source: SOURCE.to_owned(),
                observed_at: finished_at,
            });
        }
        build(facts)
    };
    let whole = keeping(item_facts.len());
    if item_facts.is_empty() || portable::fits(workspace, &whole) {
        return whole;
    }
    let mut low = 0usize;
    let mut high = item_facts.len();
    while high - low > 1 {
        let mid = low + (high - low) / 2;
        if portable::fits(workspace, &keeping(mid)) {
            low = mid;
        } else {
            high = mid;
        }
    }
    keeping(low)
}

// ===========================================================================
// Rule 1: entra_backup_role_assignment_controls (6 controls: E8-RB)
// ===========================================================================

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct BackupRoleInputs {
    total_holdings: usize,
    backup_role_holders: Vec<String>,
    listings_complete: bool,
}

impl BackupRoleInputs {
    fn consistent(&self) -> bool {
        self.backup_role_holders
            .iter()
            .all(|id| valid_guid(id) && !id.bytes().any(|b| b.is_ascii_uppercase()))
            && self
                .backup_role_holders
                .windows(2)
                .all(|pair| pair[0] < pair[1])
            && self.backup_role_holders.len() <= self.total_holdings
    }
}

fn backup_roles_outcome(inputs: &BackupRoleInputs, settings: &Settings) -> Outcome {
    let Some(allowlist) = listed(settings, APPROVED_BACKUP_ADMIN_PRINCIPALS.key) else {
        return Outcome::InsufficientEvidence;
    };
    let unauthorized = inputs
        .backup_role_holders
        .iter()
        .filter(|id| !allowlist.contains(id))
        .count();
    if unauthorized > 0 {
        Outcome::Failed
    } else if !inputs.listings_complete {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    }
}

fn judge_backup_roles(judged: &Judged<'_>) -> Option<Outcome> {
    if !judged.settings.conforms(PARAMETERS[0].parameters) {
        return None;
    }
    let inputs = serde_json::from_value::<BackupRoleInputs>(judged.judged.clone())
        .ok()
        .filter(BackupRoleInputs::consistent)?;
    Some(backup_roles_outcome(&inputs, &judged.settings))
}

fn template_for_role(snapshot: &Snapshot, role_id: &str) -> String {
    snapshot
        .roles
        .value
        .as_ref()
        .ok()
        .and_then(|roles| roles.get(role_id))
        .map_or_else(
            || role_id.to_ascii_lowercase(),
            |role| role.template_id.to_ascii_lowercase(),
        )
}

fn evaluate_backup_roles(
    snapshot: &Snapshot,
    config: &Config,
    settings: &Settings,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
) -> CheckResult {
    let holdings: Vec<_> = [&snapshot.active, &snapshot.eligible, &snapshot.via_groups]
        .into_iter()
        .filter_map(|read| read.value.as_ref().ok())
        .flatten()
        .chain(&snapshot.unfinished)
        .filter(|holding| holding.kind != PrincipalKind::Group)
        .collect();

    let observed = snapshot.roles.value.is_ok()
        || snapshot.active.value.is_ok()
        || snapshot.eligible.value.is_ok()
        || snapshot.via_groups.value.is_ok()
        || !snapshot.unfinished.is_empty();
    let mut coverage = Coverage::complete();
    for (err, licensed) in [
        (snapshot.roles.value.as_ref().err(), false),
        (snapshot.active.value.as_ref().err(), false),
        (snapshot.eligible.value.as_ref().err(), true),
        (snapshot.via_groups.value.as_ref().err(), false),
    ] {
        if let Some(&error) = err {
            coverage = add_gap(coverage, observed, error, licensed);
        }
    }
    let listings_complete = snapshot.roles.value.is_ok()
        && snapshot.active.value.is_ok()
        && snapshot.eligible.value.is_ok()
        && snapshot.via_groups.value.is_ok();

    let mut holders: BTreeMap<String, (BTreeSet<&'static str>, bool)> = BTreeMap::new();
    for holding in &holdings {
        let template_id = template_for_role(snapshot, &holding.role_id);
        if let Some(backup_role) = backup_capable_role(&template_id) {
            let entry = holders
                .entry(holding.principal_id.to_ascii_lowercase())
                .or_default();
            entry.0.insert(backup_role.display_name);
            entry.1 |= backup_role.can_modify_or_delete;
        }
    }

    let backup_role_holders: Vec<String> = holders.keys().cloned().collect();
    let inputs = BackupRoleInputs {
        total_holdings: holdings.len(),
        backup_role_holders,
        listings_complete,
    };
    let evaluated = backup_roles_outcome(&inputs, settings);
    let settled = settle(&coverage, evaluated);

    let roles_at = snapshot
        .active
        .observed_at
        .max(snapshot.eligible.observed_at)
        .max(snapshot.via_groups.observed_at)
        .max(snapshot.roles.observed_at);
    let mut fixed_facts = vec![
        obs(
            "role-definitions",
            "Directory role definitions",
            match &snapshot.roles.value {
                Ok(items) => format!("Read ({} definitions)", items.len()),
                Err(err) => read_error_text(*err, ROLE_MANAGEMENT, None),
            },
            snapshot.roles.observed_at,
            finished_at,
        ),
        obs(
            "active-assignments",
            "Active role assignments",
            match &snapshot.active.value {
                Ok(items) => format!("Read ({} assignments)", items.len()),
                Err(err) => read_error_text(*err, ROLE_MANAGEMENT, None),
            },
            snapshot.active.observed_at,
            finished_at,
        ),
        obs(
            "eligible-assignments",
            "Eligible role assignments",
            match &snapshot.eligible.value {
                Ok(items) => format!("Read ({} assignments)", items.len()),
                Err(err) => read_error_text(*err, ROLE_ELIGIBILITY, Some(PIM_LICENCE)),
            },
            snapshot.eligible.observed_at,
            finished_at,
        ),
        obs(
            "group-role-members",
            "Role-holding group members",
            match &snapshot.via_groups.value {
                Ok(items) => format!("Read ({} expanded holdings)", items.len()),
                Err(err) => read_error_text(*err, GROUP_MEMBERS, None),
            },
            snapshot.via_groups.observed_at,
            finished_at,
        ),
        obs(
            "backup-role-holders-summary",
            "Backup-capable role holders",
            format!(
                "{} unique principals hold backup-capable roles across {} non-group role holdings.",
                holders.len(),
                holdings.len()
            ),
            roles_at,
            finished_at,
        ),
    ];
    let mut failed = Vec::new();
    let mut item_facts = Vec::new();
    let mut blocking_settings: Vec<&'static str> = Vec::new();

    match listed(settings, APPROVED_BACKUP_ADMIN_PRINCIPALS.key) {
        None => {
            if settled == Outcome::InsufficientEvidence {
                let observed =
                    coverage.state() != crate::connector_contract::CoverageState::Unknown;
                coverage = coverage.and(observed, CoverageReason::SettingNotSet);
                blocking_settings.push(APPROVED_BACKUP_ADMIN_PRINCIPALS.key);
            }
            fixed_facts.push(setting_missing_obs(
                APPROVED_BACKUP_ADMIN_PRINCIPALS.key,
                APPROVED_BACKUP_ADMIN_PRINCIPALS.label,
                format!(
                    "{} principals hold backup-capable roles and cannot be verified without an approved allowlist.",
                    holders.len()
                ),
                finished_at,
            ));
        }
        Some(allowlist) => {
            for (principal_id, (role_names, can_modify_or_delete)) in &holders {
                if !allowlist.contains(principal_id) {
                    failed.push(principal_id.as_str());
                    let roles_text: Vec<&str> = role_names.iter().copied().collect();
                    let scope = if *can_modify_or_delete {
                        "access and modify/delete"
                    } else {
                        "read-only backup access"
                    };
                    item_facts.push(obs(
                        format!("unauthorized-holder:{principal_id}"),
                        "Unapproved backup-capable role holder",
                        format!(
                            "Principal {principal_id} is outside the approved allowlist and holds ({scope}): {}.",
                            roles_text.join(", ")
                        ),
                        roles_at,
                        finished_at,
                    ));
                }
            }
        }
    }

    let description = match settled {
        Outcome::Passed => {
            "Only approved backup administrator principals hold backup-capable directory roles."
        }
        Outcome::Failed => {
            "One or more principals outside the approved backup administrator list hold a backup-capable directory role."
        }
        _ => "Backup-capable directory role assignments could not be verified in full.",
    };
    let judged_value = serde_json::to_value(&inputs).unwrap_or_default();

    let check = fit_observations(
        &config.workspace,
        |facts| {
            CheckResult::new(
                collection(
                    BACKUP_ROLE_ASSIGNMENT_CONTROLS,
                    config,
                    coverage.clone(),
                    started_at,
                    finished_at,
                ),
                evaluated,
                facts,
                description.to_owned(),
            )
            .with_judged(judged_value.clone())
            .with_settings(settings.clone())
            .with_blocking_settings(blocking_settings.iter().copied())
        },
        fixed_facts,
        item_facts,
        OmittedNotice {
            key: "holders-not-listed",
            singular: "unapproved backup role holder",
            plural: "unapproved backup role holders",
        },
        finished_at,
    );
    if listings_complete {
        super::rules::name_failures(check, config, "principal", failed)
    } else {
        check
    }
}

// ===========================================================================
// Rule 2: entra_device_os_version_inventory@2 (ISM-1501) + historical @1 replay
// ===========================================================================

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct DeviceOsV1Inputs {
    listed: bool,
    total_devices: usize,
    disabled_devices: usize,
    missing_telemetry: usize,
    unclassified_sign_in: usize,
    stale_devices: usize,
    active_devices: usize,
    observed_active_releases: Vec<String>,
    oldest_active_sign_in: Option<DateTime<Utc>>,
    newest_active_sign_in: Option<DateTime<Utc>>,
    newest_stale_sign_in: Option<DateTime<Utc>>,
}

impl DeviceOsV1Inputs {
    fn consistent(&self, settings: &Settings, finished_at: DateTime<Utc>) -> bool {
        let sum = self
            .disabled_devices
            .checked_add(self.missing_telemetry)
            .and_then(|s| s.checked_add(self.unclassified_sign_in))
            .and_then(|s| s.checked_add(self.stale_devices))
            .and_then(|s| s.checked_add(self.active_devices));
        if sum != Some(self.total_devices) {
            return false;
        }
        if (self.active_devices > 0) != self.oldest_active_sign_in.is_some()
            || (self.active_devices > 0) != self.newest_active_sign_in.is_some()
            || (self.active_devices > 0) == self.observed_active_releases.is_empty()
            || self.observed_active_releases.len() > self.active_devices
            || (self.stale_devices > 0) != self.newest_stale_sign_in.is_some()
        {
            return false;
        }
        if !self
            .observed_active_releases
            .iter()
            .all(|release| is_canonical_os_release(release))
            || !self
                .observed_active_releases
                .windows(2)
                .all(|pair| pair[0] < pair[1])
        {
            return false;
        }
        if self
            .oldest_active_sign_in
            .is_some_and(|at| at > finished_at)
            || self
                .newest_active_sign_in
                .is_some_and(|at| at > finished_at)
            || self.newest_stale_sign_in.is_some_and(|at| at > finished_at)
        {
            return false;
        }
        if let (Some(oldest), Some(newest)) =
            (self.oldest_active_sign_in, self.newest_active_sign_in)
            && oldest > newest
        {
            return false;
        }
        match settings.days(ACTIVE_DEVICE_WINDOW_DAYS.key) {
            None => self.active_devices == 0 && self.stale_devices == 0,
            Some(days) => {
                let limit = Duration::days(i64::from(days));
                self.unclassified_sign_in == 0
                    && self
                        .oldest_active_sign_in
                        .is_none_or(|at| finished_at - at <= limit)
                    && self
                        .newest_stale_sign_in
                        .is_none_or(|at| finished_at - at > limit)
            }
        }
    }
}

fn classify_observed_release_v1(observed: &str, supported: &[String]) -> Option<bool> {
    let (obs_platform, _) = split_canonical_os_release(observed)?;
    let mut platform_configured = false;
    for allowed in supported {
        if let Some((allow_platform, _)) = split_canonical_os_release(allowed)
            && allow_platform == obs_platform
        {
            platform_configured = true;
            if os_version_matches_allowed(observed, allowed) {
                return Some(true);
            }
        }
    }
    platform_configured.then_some(false)
}

fn device_os_v1_outcome(inputs: &DeviceOsV1Inputs, settings: &Settings) -> Outcome {
    if settings.days(ACTIVE_DEVICE_WINDOW_DAYS.key).is_none() {
        return Outcome::InsufficientEvidence;
    }
    let Some(supported) =
        listed(settings, SUPPORTED_OS_RELEASES_V1.key).filter(|list| !list.is_empty())
    else {
        return Outcome::InsufficientEvidence;
    };
    let mut any_unsupported = false;
    let mut any_unconfigured_platform = false;
    for release in &inputs.observed_active_releases {
        match classify_observed_release_v1(release, &supported) {
            Some(true) => {}
            Some(false) => any_unsupported = true,
            None => any_unconfigured_platform = true,
        }
    }
    if any_unsupported {
        Outcome::Failed
    } else if !inputs.listed
        || inputs.missing_telemetry > 0
        || inputs.stale_devices > 0
        || inputs.active_devices == 0
        || any_unconfigured_platform
    {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    }
}

fn judge_device_os_v1(judged: &Judged<'_>) -> Option<Outcome> {
    if !judged
        .settings
        .conforms(&[ACTIVE_DEVICE_WINDOW_DAYS, SUPPORTED_OS_RELEASES_V1])
    {
        return None;
    }
    let inputs = serde_json::from_value::<DeviceOsV1Inputs>(judged.judged.clone())
        .ok()
        .filter(|inputs| inputs.consistent(&judged.settings, judged.finished_at))?;
    Some(device_os_v1_outcome(&inputs, &judged.settings))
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
struct DeviceOsCatalogRelease {
    release: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    catalog_entry_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    catalog_end_of_support_date: Option<NaiveDate>,
    #[serde(default)]
    catalog_no_published_end_date: bool,
}

impl DeviceOsCatalogRelease {
    fn consistent(&self) -> bool {
        if !is_canonical_os_release(&self.release) {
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
        let Some((platform, version)) = self.release.split_once(':') else {
            return SupportStatus::Unknown;
        };
        if let Some(decision) = lifecycle_catalog::LifecycleCatalog::evaluate_platform_override(
            platform, version, run_date, overrides,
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
struct DeviceOsInputs {
    catalog_version: String,
    listed: bool,
    total_devices: usize,
    disabled_devices: usize,
    missing_telemetry: usize,
    unclassified_sign_in: usize,
    stale_devices: usize,
    active_devices: usize,
    observed_active_releases: Vec<DeviceOsCatalogRelease>,
    oldest_active_sign_in: Option<DateTime<Utc>>,
    newest_active_sign_in: Option<DateTime<Utc>>,
    newest_stale_sign_in: Option<DateTime<Utc>>,
}

impl DeviceOsInputs {
    fn consistent(&self, settings: &Settings, finished_at: DateTime<Utc>) -> bool {
        if self.catalog_version.is_empty() {
            return false;
        }
        let sum = self
            .disabled_devices
            .checked_add(self.missing_telemetry)
            .and_then(|s| s.checked_add(self.unclassified_sign_in))
            .and_then(|s| s.checked_add(self.stale_devices))
            .and_then(|s| s.checked_add(self.active_devices));
        if sum != Some(self.total_devices) {
            return false;
        }
        if (self.active_devices > 0) != self.oldest_active_sign_in.is_some()
            || (self.active_devices > 0) != self.newest_active_sign_in.is_some()
            || (self.active_devices > 0) == self.observed_active_releases.is_empty()
            || self.observed_active_releases.len() > self.active_devices
            || (self.stale_devices > 0) != self.newest_stale_sign_in.is_some()
        {
            return false;
        }
        if !self
            .observed_active_releases
            .iter()
            .all(DeviceOsCatalogRelease::consistent)
            || !self
                .observed_active_releases
                .windows(2)
                .all(|pair| pair[0].release < pair[1].release)
        {
            return false;
        }
        if self
            .oldest_active_sign_in
            .is_some_and(|at| at > finished_at)
            || self
                .newest_active_sign_in
                .is_some_and(|at| at > finished_at)
            || self.newest_stale_sign_in.is_some_and(|at| at > finished_at)
        {
            return false;
        }
        if let (Some(oldest), Some(newest)) =
            (self.oldest_active_sign_in, self.newest_active_sign_in)
            && oldest > newest
        {
            return false;
        }
        match settings.days(ACTIVE_DEVICE_WINDOW_DAYS.key) {
            None => self.active_devices == 0 && self.stale_devices == 0,
            Some(days) => {
                let limit = Duration::days(i64::from(days));
                self.unclassified_sign_in == 0
                    && self
                        .oldest_active_sign_in
                        .is_none_or(|at| finished_at - at <= limit)
                    && self
                        .newest_stale_sign_in
                        .is_none_or(|at| finished_at - at > limit)
            }
        }
    }
}

fn device_os_outcome(inputs: &DeviceOsInputs, settings: &Settings, run_date: NaiveDate) -> Outcome {
    if settings.days(ACTIVE_DEVICE_WINDOW_DAYS.key).is_none() {
        return Outcome::InsufficientEvidence;
    }
    let overrides = test_settings::parse_override_entries(settings, SUPPORT_DATE_OVERRIDES_KEY);
    let mut any_unsupported = false;
    let mut any_indeterminate = false;
    for item in &inputs.observed_active_releases {
        match item.status(run_date, &overrides) {
            SupportStatus::Supported => {}
            SupportStatus::Unsupported => any_unsupported = true,
            SupportStatus::NoPublishedEndDate | SupportStatus::Unknown => {
                any_indeterminate = true;
            }
        }
    }
    if any_unsupported {
        Outcome::Failed
    } else if !inputs.listed
        || inputs.missing_telemetry > 0
        || inputs.stale_devices > 0
        || inputs.active_devices == 0
        || any_indeterminate
    {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    }
}

fn judge_device_os(judged: &Judged<'_>) -> Option<Outcome> {
    if !judged.settings.conforms(PARAMETERS[1].parameters) {
        return None;
    }
    let inputs = serde_json::from_value::<DeviceOsInputs>(judged.judged.clone())
        .ok()
        .filter(|inputs| inputs.consistent(&judged.settings, judged.finished_at))?;
    Some(device_os_outcome(
        &inputs,
        &judged.settings,
        judged.finished_at.date_naive(),
    ))
}

fn evaluate_device_os(
    snapshot: &Snapshot,
    config: &Config,
    settings: &Settings,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
) -> CheckResult {
    let devices: &[Device] = match &snapshot.devices.value {
        Ok(items) => items.as_slice(),
        Err(_) => snapshot.devices_unfinished.as_slice(),
    };
    let listed_ok = snapshot.devices.value.is_ok();
    let observed = listed_ok || !snapshot.devices_unfinished.is_empty();
    let mut coverage = Coverage::complete();
    if let Err(err) = &snapshot.devices.value {
        coverage = add_gap(coverage, observed, *err, false);
    }

    let catalog = lifecycle_catalog::shipped();
    let run_date = finished_at.date_naive();
    let window_days = settings.days(ACTIVE_DEVICE_WINDOW_DAYS.key);
    let overrides = test_settings::parse_override_entries(settings, SUPPORT_DATE_OVERRIDES_KEY);
    let no_overrides = BTreeMap::new();

    let mut total_devices: usize = 0;
    let mut disabled_devices: usize = 0;
    let mut missing_telemetry: usize = 0;
    let mut unclassified_sign_in: usize = 0;
    let mut stale_devices: usize = 0;
    let mut active_devices: usize = 0;
    let mut observed_by_release: BTreeMap<String, DeviceOsCatalogRelease> = BTreeMap::new();
    let mut oldest_active_sign_in: Option<DateTime<Utc>> = None;
    let mut newest_active_sign_in: Option<DateTime<Utc>> = None;
    let mut newest_stale_sign_in: Option<DateTime<Utc>> = None;

    let mut fixed_facts = vec![obs(
        "devices-read",
        "Directory devices",
        match &snapshot.devices.value {
            Ok(items) => format!("Read ({} devices)", items.len()),
            Err(err) => read_error_text(*err, DEVICES, None),
        },
        snapshot.devices.observed_at,
        finished_at,
    )];
    let mut failed = Vec::new();
    let mut noncompliant_facts = Vec::new();
    let mut indeterminate_facts = Vec::new();
    let mut missing_telemetry_facts = Vec::new();
    let mut supported_facts = Vec::new();
    let mut seen_device_ids = BTreeSet::new();

    for device in devices {
        let device_id = device.id.trim().to_ascii_lowercase();
        if !seen_device_ids.insert(device_id.clone()) {
            continue;
        }
        total_devices = total_devices.saturating_add(1);
        let label = device.display_name.as_deref().unwrap_or(device_id.as_str());
        match device.account_enabled {
            Some(false) => {
                disabled_devices = disabled_devices.saturating_add(1);
                continue;
            }
            None => {
                missing_telemetry = missing_telemetry.saturating_add(1);
                missing_telemetry_facts.push(obs(
                    format!("device-missing-telemetry:{device_id}"),
                    "Device missing telemetry",
                    format!("{label}: missing accountEnabled state."),
                    snapshot.devices.observed_at,
                    finished_at,
                ));
                continue;
            }
            Some(true) => {}
        }
        let Some(last_sign_in) = device
            .approximate_last_sign_in_at
            .filter(|at| !device.last_sign_in_unparseable && *at <= finished_at)
        else {
            missing_telemetry = missing_telemetry.saturating_add(1);
            missing_telemetry_facts.push(obs(
                format!("device-missing-telemetry:{device_id}"),
                "Device missing telemetry",
                format!("{label}: missing, unparseable, or future approximateLastSignInDateTime."),
                snapshot.devices.observed_at,
                finished_at,
            ));
            continue;
        };
        let Some(days) = window_days else {
            unclassified_sign_in = unclassified_sign_in.saturating_add(1);
            continue;
        };
        let limit = Duration::days(i64::from(days));
        if finished_at - last_sign_in > limit {
            stale_devices = stale_devices.saturating_add(1);
            newest_stale_sign_in =
                Some(newest_stale_sign_in.map_or(last_sign_in, |prev| prev.max(last_sign_in)));
            continue;
        }
        let Some(release) = normalize_observed_device_os(
            device.operating_system.as_deref(),
            device.operating_system_version.as_deref(),
        ) else {
            missing_telemetry = missing_telemetry.saturating_add(1);
            missing_telemetry_facts.push(obs(
                format!("device-missing-telemetry:{device_id}"),
                "Device missing telemetry",
                format!(
                    "{label}: missing or unrecognized OS/version ({}, {}).",
                    device.operating_system.as_deref().unwrap_or("missing OS"),
                    device
                        .operating_system_version
                        .as_deref()
                        .unwrap_or("missing version")
                ),
                snapshot.devices.observed_at,
                finished_at,
            ));
            continue;
        };
        active_devices = active_devices.saturating_add(1);
        oldest_active_sign_in =
            Some(oldest_active_sign_in.map_or(last_sign_in, |prev| prev.min(last_sign_in)));
        newest_active_sign_in =
            Some(newest_active_sign_in.map_or(last_sign_in, |prev| prev.max(last_sign_in)));

        let (platform, version) = release.split_once(':').unwrap_or(("", ""));
        let decision = catalog.evaluate_entra_device(platform, version, run_date, &overrides);
        let provenance = decision.provenance_summary();
        observed_by_release
            .entry(release.clone())
            .or_insert_with(|| {
                let (catalog_entry_id, catalog_end_of_support_date, catalog_no_published_end_date) =
                    if matches!(
                        decision.provenance,
                        DecisionProvenance::WorkspaceOverride { .. }
                    ) {
                        let baseline = catalog.evaluate_entra_device(
                            platform,
                            version,
                            run_date,
                            &no_overrides,
                        );
                        catalog_metadata_from_decision(&baseline)
                    } else {
                        catalog_metadata_from_decision(&decision)
                    };
                DeviceOsCatalogRelease {
                    release: release.clone(),
                    catalog_entry_id,
                    catalog_end_of_support_date,
                    catalog_no_published_end_date,
                }
            });

        match decision.status {
            SupportStatus::Supported => {
                supported_facts.push(obs(
                    format!("device-supported:{device_id}"),
                    "Supported active device OS",
                    format!(
                        "{label} ({release}) is vendor-supported as of {run_date}; decided by {provenance}."
                    ),
                    snapshot.devices.observed_at,
                    finished_at,
                ));
            }
            SupportStatus::Unsupported => {
                failed.push(device_id.clone());
                noncompliant_facts.push(obs(
                    format!("device-noncompliant:{device_id}"),
                    "Unsupported active device OS",
                    format!(
                        "{label} ({} {}, normalized {release}) is unsupported as of {run_date}; decided by {provenance} (ISM-1501).",
                        device.operating_system.as_deref().unwrap_or("unknown OS"),
                        device
                            .operating_system_version
                            .as_deref()
                            .unwrap_or("unknown version")
                    ),
                    snapshot.devices.observed_at,
                    finished_at,
                ));
            }
            SupportStatus::NoPublishedEndDate => {
                indeterminate_facts.push(obs(
                    format!("device-no-published-eos:{device_id}"),
                    "Device OS end-of-support date not published",
                    format!(
                        "{label} ({release}) has no published fixed vendor end-of-support date ({provenance}); add an override under {} on this test's Settings page once vendor support dates are established.",
                        OS_SUPPORT_DATE_OVERRIDES.key
                    ),
                    snapshot.devices.observed_at,
                    finished_at,
                ));
            }
            SupportStatus::Unknown => {
                indeterminate_facts.push(obs(
                    format!("device-unmapped-os:{device_id}"),
                    "Unmapped device OS",
                    format!(
                        "{label} ({release}) is not mapped in the lifecycle catalog ({provenance}); add an override under {} on this test's Settings page.",
                        OS_SUPPORT_DATE_OVERRIDES.key
                    ),
                    snapshot.devices.observed_at,
                    finished_at,
                ));
            }
        }
    }

    let inputs = DeviceOsInputs {
        catalog_version: catalog.catalog_version.clone(),
        listed: listed_ok,
        total_devices,
        disabled_devices,
        missing_telemetry,
        unclassified_sign_in,
        stale_devices,
        active_devices,
        observed_active_releases: observed_by_release.into_values().collect(),
        oldest_active_sign_in,
        newest_active_sign_in,
        newest_stale_sign_in,
    };
    let evaluated = device_os_outcome(&inputs, settings, run_date);
    let settled = settle(&coverage, evaluated);

    fixed_facts.push(obs(
        "device-os-summary",
        "Device OS inventory summary",
        format!(
            "total: {}, active: {} ({} distinct OS releases), stale: {}, missing/corrupt telemetry: {}, disabled: {}.",
            inputs.total_devices,
            inputs.active_devices,
            inputs.observed_active_releases.len(),
            inputs.stale_devices,
            inputs.missing_telemetry,
            inputs.disabled_devices
        ),
        snapshot.devices.observed_at,
        finished_at,
    ));

    let mut blocking_settings: Vec<&'static str> = Vec::new();
    if window_days.is_none() {
        blocking_settings.push(ACTIVE_DEVICE_WINDOW_DAYS.key);
    }
    if !blocking_settings.is_empty() && settled == Outcome::InsufficientEvidence {
        let observed = coverage.state() != crate::connector_contract::CoverageState::Unknown;
        coverage = coverage.and(observed, CoverageReason::SettingNotSet);
    }
    if window_days.is_none() {
        fixed_facts.push(setting_missing_obs(
            ACTIVE_DEVICE_WINDOW_DAYS.key,
            ACTIVE_DEVICE_WINDOW_DAYS.label,
            "ISM-1501 does not define a universal device sign-in recency window in days."
                .to_owned(),
            finished_at,
        ));
    }

    let complete = inputs.listed
        && inputs.missing_telemetry == 0
        && inputs.stale_devices == 0
        && indeterminate_facts.is_empty();
    let mut item_facts = noncompliant_facts;
    item_facts.extend(indeterminate_facts);
    item_facts.extend(missing_telemetry_facts);
    item_facts.extend(supported_facts);

    let description = match settled {
        Outcome::Passed => {
            "Every active Microsoft Entra device runs a vendor-supported operating system."
        }
        Outcome::Failed => {
            "One or more active Microsoft Entra devices run an unsupported or end-of-life operating system."
        }
        _ => "Directory device OS support compliance could not be verified in full.",
    };
    let judged_value = serde_json::to_value(&inputs).unwrap_or_default();

    let check = fit_observations(
        &config.workspace,
        |facts| {
            CheckResult::new(
                collection(
                    DEVICE_OS_VERSION_INVENTORY,
                    config,
                    coverage.clone(),
                    started_at,
                    finished_at,
                ),
                evaluated,
                facts,
                description.to_owned(),
            )
            .with_judged(judged_value.clone())
            .with_settings(settings.clone())
            .with_blocking_settings(blocking_settings.iter().copied())
        },
        fixed_facts,
        item_facts,
        OmittedNotice {
            key: "devices-not-listed",
            singular: "device finding",
            plural: "device findings",
        },
        finished_at,
    );
    if complete {
        super::rules::name_failures(check, config, "device", failed.iter().map(String::as_str))
    } else {
        check
    }
}

// ===========================================================================
// Rule 2b: entra_device_os_release_currency@1 (ISM-1407, ML3 N / N-1)
// ===========================================================================

#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct DeviceOsCurrencyRelease {
    release: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    catalog_entry_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    catalog_release_currency: Option<ReleaseCurrency>,
    #[serde(default)]
    catalog_no_published_currency_rule: bool,
}

impl DeviceOsCurrencyRelease {
    fn consistent(&self) -> bool {
        if !is_canonical_os_release(&self.release) {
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
        let Some((platform, version)) = self.release.split_once(':') else {
            return CurrencyStatus::Unknown;
        };
        if let Some(decision) =
            lifecycle_catalog::LifecycleCatalog::evaluate_platform_currency_override(
                platform, version, overrides,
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
struct DeviceOsCurrencyInputs {
    catalog_version: String,
    listed: bool,
    total_devices: usize,
    disabled_devices: usize,
    missing_telemetry: usize,
    unclassified_sign_in: usize,
    stale_devices: usize,
    active_devices: usize,
    observed_active_releases: Vec<DeviceOsCurrencyRelease>,
    oldest_active_sign_in: Option<DateTime<Utc>>,
    newest_active_sign_in: Option<DateTime<Utc>>,
    newest_stale_sign_in: Option<DateTime<Utc>>,
}

impl DeviceOsCurrencyInputs {
    fn consistent(&self, settings: &Settings, finished_at: DateTime<Utc>) -> bool {
        if self.catalog_version.is_empty() {
            return false;
        }
        let sum = self
            .disabled_devices
            .checked_add(self.missing_telemetry)
            .and_then(|s| s.checked_add(self.unclassified_sign_in))
            .and_then(|s| s.checked_add(self.stale_devices))
            .and_then(|s| s.checked_add(self.active_devices));
        if sum != Some(self.total_devices) {
            return false;
        }
        if (self.active_devices > 0) != self.oldest_active_sign_in.is_some()
            || (self.active_devices > 0) != self.newest_active_sign_in.is_some()
            || (self.active_devices > 0) == self.observed_active_releases.is_empty()
            || self.observed_active_releases.len() > self.active_devices
            || (self.stale_devices > 0) != self.newest_stale_sign_in.is_some()
        {
            return false;
        }
        if !self
            .observed_active_releases
            .iter()
            .all(DeviceOsCurrencyRelease::consistent)
            || !self
                .observed_active_releases
                .windows(2)
                .all(|pair| pair[0].release < pair[1].release)
        {
            return false;
        }
        if self
            .oldest_active_sign_in
            .is_some_and(|at| at > finished_at)
            || self
                .newest_active_sign_in
                .is_some_and(|at| at > finished_at)
            || self.newest_stale_sign_in.is_some_and(|at| at > finished_at)
        {
            return false;
        }
        if let (Some(oldest), Some(newest)) =
            (self.oldest_active_sign_in, self.newest_active_sign_in)
            && oldest > newest
        {
            return false;
        }
        match settings.days(ACTIVE_DEVICE_WINDOW_DAYS.key) {
            None => self.active_devices == 0 && self.stale_devices == 0,
            Some(days) => {
                let limit = Duration::days(i64::from(days));
                self.unclassified_sign_in == 0
                    && self
                        .oldest_active_sign_in
                        .is_none_or(|at| finished_at - at <= limit)
                    && self
                        .newest_stale_sign_in
                        .is_none_or(|at| finished_at - at > limit)
            }
        }
    }
}

fn device_os_currency_outcome(inputs: &DeviceOsCurrencyInputs, settings: &Settings) -> Outcome {
    if settings.days(ACTIVE_DEVICE_WINDOW_DAYS.key).is_none() {
        return Outcome::InsufficientEvidence;
    }
    let overrides =
        test_settings::parse_currency_override_entries(settings, RELEASE_CURRENCY_OVERRIDES_KEY);
    let mut any_outdated = false;
    let mut any_indeterminate = false;
    for item in &inputs.observed_active_releases {
        match item.status(&overrides) {
            CurrencyStatus::Current => {}
            CurrencyStatus::Outdated => any_outdated = true,
            CurrencyStatus::NoPublishedCurrencyRule | CurrencyStatus::Unknown => {
                any_indeterminate = true;
            }
        }
    }
    if any_outdated {
        Outcome::Failed
    } else if !inputs.listed
        || inputs.missing_telemetry > 0
        || inputs.stale_devices > 0
        || inputs.active_devices == 0
        || any_indeterminate
    {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    }
}

fn judge_device_os_currency(judged: &Judged<'_>) -> Option<Outcome> {
    if !judged.settings.conforms(PARAMETERS[4].parameters) {
        return None;
    }
    let inputs = serde_json::from_value::<DeviceOsCurrencyInputs>(judged.judged.clone())
        .ok()
        .filter(|inputs| inputs.consistent(&judged.settings, judged.finished_at))?;
    Some(device_os_currency_outcome(&inputs, &judged.settings))
}

fn evaluate_device_os_currency(
    snapshot: &Snapshot,
    config: &Config,
    settings: &Settings,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
) -> CheckResult {
    let devices: &[Device] = match &snapshot.devices.value {
        Ok(items) => items.as_slice(),
        Err(_) => snapshot.devices_unfinished.as_slice(),
    };
    let listed_ok = snapshot.devices.value.is_ok();
    let observed = listed_ok || !snapshot.devices_unfinished.is_empty();
    let mut coverage = Coverage::complete();
    if let Err(err) = &snapshot.devices.value {
        coverage = add_gap(coverage, observed, *err, false);
    }

    let catalog = lifecycle_catalog::shipped();
    let window_days = settings.days(ACTIVE_DEVICE_WINDOW_DAYS.key);
    let overrides =
        test_settings::parse_currency_override_entries(settings, RELEASE_CURRENCY_OVERRIDES_KEY);
    let no_overrides = BTreeMap::new();

    let mut total_devices: usize = 0;
    let mut disabled_devices: usize = 0;
    let mut missing_telemetry: usize = 0;
    let mut unclassified_sign_in: usize = 0;
    let mut stale_devices: usize = 0;
    let mut active_devices: usize = 0;
    let mut observed_by_release: BTreeMap<String, DeviceOsCurrencyRelease> = BTreeMap::new();
    let mut oldest_active_sign_in: Option<DateTime<Utc>> = None;
    let mut newest_active_sign_in: Option<DateTime<Utc>> = None;
    let mut newest_stale_sign_in: Option<DateTime<Utc>> = None;

    let mut fixed_facts = vec![obs(
        "devices-read",
        "Directory devices",
        match &snapshot.devices.value {
            Ok(items) => format!("Read ({} devices)", items.len()),
            Err(err) => read_error_text(*err, DEVICES, None),
        },
        snapshot.devices.observed_at,
        finished_at,
    )];
    let mut failed = Vec::new();
    let mut noncompliant_facts = Vec::new();
    let mut indeterminate_facts = Vec::new();
    let mut missing_telemetry_facts = Vec::new();
    let mut current_facts = Vec::new();
    let mut seen_device_ids = BTreeSet::new();

    for device in devices {
        let device_id = device.id.trim().to_ascii_lowercase();
        if !seen_device_ids.insert(device_id.clone()) {
            continue;
        }
        total_devices = total_devices.saturating_add(1);
        let label = device.display_name.as_deref().unwrap_or(device_id.as_str());
        match device.account_enabled {
            Some(false) => {
                disabled_devices = disabled_devices.saturating_add(1);
                continue;
            }
            None => {
                missing_telemetry = missing_telemetry.saturating_add(1);
                missing_telemetry_facts.push(obs(
                    format!("device-missing-telemetry:{device_id}"),
                    "Device missing telemetry",
                    format!("{label}: missing accountEnabled state."),
                    snapshot.devices.observed_at,
                    finished_at,
                ));
                continue;
            }
            Some(true) => {}
        }
        let Some(last_sign_in) = device
            .approximate_last_sign_in_at
            .filter(|at| !device.last_sign_in_unparseable && *at <= finished_at)
        else {
            missing_telemetry = missing_telemetry.saturating_add(1);
            missing_telemetry_facts.push(obs(
                format!("device-missing-telemetry:{device_id}"),
                "Device missing telemetry",
                format!("{label}: missing, unparseable, or future approximateLastSignInDateTime."),
                snapshot.devices.observed_at,
                finished_at,
            ));
            continue;
        };
        let Some(days) = window_days else {
            unclassified_sign_in = unclassified_sign_in.saturating_add(1);
            continue;
        };
        let limit = Duration::days(i64::from(days));
        if finished_at - last_sign_in > limit {
            stale_devices = stale_devices.saturating_add(1);
            newest_stale_sign_in =
                Some(newest_stale_sign_in.map_or(last_sign_in, |prev| prev.max(last_sign_in)));
            continue;
        }
        let Some(release) = normalize_observed_device_os(
            device.operating_system.as_deref(),
            device.operating_system_version.as_deref(),
        ) else {
            missing_telemetry = missing_telemetry.saturating_add(1);
            missing_telemetry_facts.push(obs(
                format!("device-missing-telemetry:{device_id}"),
                "Device missing telemetry",
                format!(
                    "{label}: missing or unrecognized OS/version ({}, {}).",
                    device.operating_system.as_deref().unwrap_or("missing OS"),
                    device
                        .operating_system_version
                        .as_deref()
                        .unwrap_or("missing version")
                ),
                snapshot.devices.observed_at,
                finished_at,
            ));
            continue;
        };
        active_devices = active_devices.saturating_add(1);
        oldest_active_sign_in =
            Some(oldest_active_sign_in.map_or(last_sign_in, |prev| prev.min(last_sign_in)));
        newest_active_sign_in =
            Some(newest_active_sign_in.map_or(last_sign_in, |prev| prev.max(last_sign_in)));

        let (platform, version) = release.split_once(':').unwrap_or(("", ""));
        let decision = catalog.evaluate_entra_device_currency(platform, version, &overrides);
        let provenance = decision.provenance_summary();
        observed_by_release
            .entry(release.clone())
            .or_insert_with(|| {
                let (
                    catalog_entry_id,
                    catalog_release_currency,
                    catalog_no_published_currency_rule,
                ) = if matches!(
                    decision.provenance,
                    CurrencyProvenance::WorkspaceOverride { .. }
                ) {
                    let baseline =
                        catalog.evaluate_entra_device_currency(platform, version, &no_overrides);
                    catalog_currency_metadata_from_decision(&baseline)
                } else {
                    catalog_currency_metadata_from_decision(&decision)
                };
                DeviceOsCurrencyRelease {
                    release: release.clone(),
                    catalog_entry_id,
                    catalog_release_currency,
                    catalog_no_published_currency_rule,
                }
            });

        match decision.status {
            CurrencyStatus::Current => {
                current_facts.push(obs(
                    format!("device-current:{device_id}"),
                    "Latest or previous active device OS",
                    format!(
                        "{label} ({release}) is a latest or previous (N / N-1) OS release; decided by {provenance}."
                    ),
                    snapshot.devices.observed_at,
                    finished_at,
                ));
            }
            CurrencyStatus::Outdated => {
                failed.push(device_id.clone());
                noncompliant_facts.push(obs(
                    format!("device-outdated:{device_id}"),
                    "Older active device OS release",
                    format!(
                        "{label} ({} {}, normalized {release}) is older than the vendor's latest or previous (N / N-1) release; decided by {provenance} (ISM-1407).",
                        device.operating_system.as_deref().unwrap_or("unknown OS"),
                        device
                            .operating_system_version
                            .as_deref()
                            .unwrap_or("unknown version")
                    ),
                    snapshot.devices.observed_at,
                    finished_at,
                ));
            }
            CurrencyStatus::NoPublishedCurrencyRule => {
                indeterminate_facts.push(obs(
                    format!("device-no-currency-rule:{device_id}"),
                    "No discrete device OS release currency rule",
                    format!(
                        "{label} ({release}) has no discrete N / N-1 release track ({provenance}); add an override under {} on this test's Settings page if applicable.",
                        OS_RELEASE_CURRENCY_OVERRIDES.key
                    ),
                    snapshot.devices.observed_at,
                    finished_at,
                ));
            }
            CurrencyStatus::Unknown => {
                indeterminate_facts.push(obs(
                    format!("device-unmapped-os:{device_id}"),
                    "Unmapped device OS release",
                    format!(
                        "{label} ({release}) is not mapped in the lifecycle catalog ({provenance}); add an override under {} on this test's Settings page.",
                        OS_RELEASE_CURRENCY_OVERRIDES.key
                    ),
                    snapshot.devices.observed_at,
                    finished_at,
                ));
            }
        }
    }

    let inputs = DeviceOsCurrencyInputs {
        catalog_version: catalog.catalog_version.clone(),
        listed: listed_ok,
        total_devices,
        disabled_devices,
        missing_telemetry,
        unclassified_sign_in,
        stale_devices,
        active_devices,
        observed_active_releases: observed_by_release.into_values().collect(),
        oldest_active_sign_in,
        newest_active_sign_in,
        newest_stale_sign_in,
    };
    let evaluated = device_os_currency_outcome(&inputs, settings);
    let settled = settle(&coverage, evaluated);

    fixed_facts.push(obs(
        "device-os-currency-summary",
        "Device OS release currency summary",
        format!(
            "total: {}, active: {} ({} distinct OS releases), stale: {}, missing/corrupt telemetry: {}, disabled: {}.",
            inputs.total_devices,
            inputs.active_devices,
            inputs.observed_active_releases.len(),
            inputs.stale_devices,
            inputs.missing_telemetry,
            inputs.disabled_devices
        ),
        snapshot.devices.observed_at,
        finished_at,
    ));

    let mut blocking_settings: Vec<&'static str> = Vec::new();
    if window_days.is_none() {
        blocking_settings.push(ACTIVE_DEVICE_WINDOW_DAYS.key);
    }
    if !blocking_settings.is_empty() && settled == Outcome::InsufficientEvidence {
        let observed = coverage.state() != crate::connector_contract::CoverageState::Unknown;
        coverage = coverage.and(observed, CoverageReason::SettingNotSet);
    }
    if window_days.is_none() {
        fixed_facts.push(setting_missing_obs(
            ACTIVE_DEVICE_WINDOW_DAYS.key,
            ACTIVE_DEVICE_WINDOW_DAYS.label,
            "ISM-1407 does not define a universal device sign-in recency window in days."
                .to_owned(),
            finished_at,
        ));
    }

    let complete = inputs.listed
        && inputs.missing_telemetry == 0
        && inputs.stale_devices == 0
        && indeterminate_facts.is_empty();
    let mut item_facts = noncompliant_facts;
    item_facts.extend(indeterminate_facts);
    item_facts.extend(missing_telemetry_facts);
    item_facts.extend(current_facts);

    let description = match settled {
        Outcome::Passed => {
            "Every active Microsoft Entra device runs the latest or previous (N or N-1) operating system release."
        }
        Outcome::Failed => {
            "One or more active Microsoft Entra devices run an operating system release older than N-1."
        }
        _ => "Directory device OS release currency could not be verified in full.",
    };
    let judged_value = serde_json::to_value(&inputs).unwrap_or_default();

    let check = fit_observations(
        &config.workspace,
        |facts| {
            CheckResult::new(
                collection(
                    DEVICE_OS_RELEASE_CURRENCY,
                    config,
                    coverage.clone(),
                    started_at,
                    finished_at,
                ),
                evaluated,
                facts,
                description.to_owned(),
            )
            .with_judged(judged_value.clone())
            .with_settings(settings.clone())
            .with_blocking_settings(blocking_settings.iter().copied())
        },
        fixed_facts,
        item_facts,
        OmittedNotice {
            key: "devices-not-listed",
            singular: "device finding",
            plural: "device findings",
        },
        finished_at,
    );
    if complete {
        super::rules::name_failures(check, config, "device", failed.iter().map(String::as_str))
    } else {
        check
    }
}

// ===========================================================================
// Shared M365 Backup service status helper
// ===========================================================================

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum ServiceState {
    Enabled,
    Disabled,
    Other,
    Unread,
}

fn service_state(read: &Read<Option<BackupServiceStatus>>) -> ServiceState {
    match &read.value {
        Ok(Some(svc)) if svc.status.eq_ignore_ascii_case("enabled") => ServiceState::Enabled,
        Ok(Some(svc)) if svc.status.eq_ignore_ascii_case("disabled") => ServiceState::Disabled,
        Ok(Some(_)) => ServiceState::Other,
        Ok(None) | Err(_) => ServiceState::Unread,
    }
}

fn backup_service_observation(
    read: &Read<Option<BackupServiceStatus>>,
    finished_at: DateTime<Utc>,
) -> Observation {
    let detail = match &read.value {
        Ok(Some(svc)) => format!("Service status: {}", svc.status),
        Ok(None) => {
            "Not observed: Microsoft 365 Backup Storage endpoint returned 404 (not configured or unavailable)."
                .to_owned()
        }
        Err(err) => read_error_text(*err, BACKUP_CONTROL, Some(M365_BACKUP_LICENCE)),
    };
    obs(
        "m365-backup-service",
        "Microsoft 365 Backup service status",
        detail,
        read.observed_at,
        finished_at,
    )
}

// ===========================================================================
// Rule 3: entra_m365_backup_policies (1 control: E8-RB ISM-1511)
// ===========================================================================

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct WorkloadPolicySummary {
    workload: String,
    active_policies: usize,
    active_with_errors_policies: usize,
    unverified_policies: usize,
    min_retention_days: Option<u64>,
    missing_or_unparseable_retention: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct BackupPoliciesInputs {
    service: ServiceState,
    policies_listed: bool,
    unrecognized_workload_policies: usize,
    workloads: Vec<WorkloadPolicySummary>,
}

impl BackupPoliciesInputs {
    fn consistent(&self) -> bool {
        if !self.policies_listed
            && (!self.workloads.is_empty() || self.unrecognized_workload_policies != 0)
        {
            return false;
        }
        self.workloads.iter().all(|summary| {
            constants::M365_BACKUP_WORKLOADS.contains(&summary.workload.as_str())
                && (summary.active_policies > 0
                    || summary.active_with_errors_policies > 0
                    || summary.unverified_policies > 0)
                && if summary.active_policies == 0 {
                    summary.min_retention_days.is_none()
                        && !summary.missing_or_unparseable_retention
                } else {
                    summary.min_retention_days.is_some() || summary.missing_or_unparseable_retention
                }
        }) && self
            .workloads
            .windows(2)
            .all(|pair| pair[0].workload < pair[1].workload)
    }
}

fn backup_policies_outcome(
    inputs: &BackupPoliciesInputs,
    settings: &Settings,
) -> (Outcome, Vec<String>) {
    let Some(required) =
        listed(settings, POLICY_REQUIRED_WORKLOADS.key).filter(|list| !list.is_empty())
    else {
        return (Outcome::InsufficientEvidence, Vec::new());
    };
    let Some(min_days) = settings.days(MINIMUM_RETENTION_DAYS.key) else {
        return (Outcome::InsufficientEvidence, Vec::new());
    };
    match inputs.service {
        ServiceState::Disabled => (Outcome::Failed, Vec::new()),
        ServiceState::Other | ServiceState::Unread => (Outcome::InsufficientEvidence, Vec::new()),
        ServiceState::Enabled => {
            if !inputs.policies_listed {
                return (Outcome::InsufficientEvidence, Vec::new());
            }
            let mut failed = BTreeSet::new();
            let mut any_unverified = inputs.unrecognized_workload_policies > 0;
            for req in &required {
                let summary = inputs.workloads.iter().find(|w| w.workload == *req);
                match summary {
                    None => {
                        if inputs.unrecognized_workload_policies == 0 {
                            failed.insert(req.clone());
                        }
                    }
                    Some(w) => {
                        if w.active_with_errors_policies > 0 {
                            failed.insert(req.clone());
                        }
                        if w.unverified_policies > 0 || w.missing_or_unparseable_retention {
                            any_unverified = true;
                        }
                        if w.active_policies == 0 {
                            if w.active_with_errors_policies == 0
                                && w.unverified_policies == 0
                                && inputs.unrecognized_workload_policies == 0
                            {
                                failed.insert(req.clone());
                            }
                        } else if w
                            .min_retention_days
                            .is_some_and(|days| days < u64::from(min_days))
                        {
                            failed.insert(req.clone());
                        } else if w.missing_or_unparseable_retention
                            || w.min_retention_days.is_none()
                        {
                            any_unverified = true;
                        }
                    }
                }
            }
            if !failed.is_empty() {
                (
                    Outcome::Failed,
                    if any_unverified {
                        Vec::new()
                    } else {
                        failed.into_iter().collect()
                    },
                )
            } else if any_unverified {
                (Outcome::InsufficientEvidence, Vec::new())
            } else {
                (Outcome::Passed, Vec::new())
            }
        }
    }
}

fn judge_backup_policies(judged: &Judged<'_>) -> Option<Outcome> {
    if !judged.settings.conforms(PARAMETERS[2].parameters) {
        return None;
    }
    let inputs = serde_json::from_value::<BackupPoliciesInputs>(judged.judged.clone())
        .ok()
        .filter(BackupPoliciesInputs::consistent)?;
    Some(backup_policies_outcome(&inputs, &judged.settings).0)
}

fn workload_policy_entry<'a>(
    map: &'a mut BTreeMap<&'static str, WorkloadPolicySummary>,
    workload: super::collect::BackupWorkload,
) -> &'a mut WorkloadPolicySummary {
    map.entry(workload.as_str())
        .or_insert_with(|| WorkloadPolicySummary {
            workload: workload.as_str().to_owned(),
            active_policies: 0,
            active_with_errors_policies: 0,
            unverified_policies: 0,
            min_retention_days: None,
            missing_or_unparseable_retention: false,
        })
}

fn summarize_policies(policies: &[BackupProtectionPolicy]) -> (usize, Vec<WorkloadPolicySummary>) {
    let mut map: BTreeMap<&'static str, WorkloadPolicySummary> = BTreeMap::new();
    let mut unrecognized_workload_policies: usize = 0;
    for policy in policies {
        let Some(workload) = policy.workload else {
            unrecognized_workload_policies = unrecognized_workload_policies.saturating_add(1);
            continue;
        };
        match policy.status.as_deref() {
            Some("active") => {
                let entry = workload_policy_entry(&mut map, workload);
                entry.active_policies = entry.active_policies.saturating_add(1);
                if policy.retention_unparseable || policy.retention_days.is_none() {
                    entry.missing_or_unparseable_retention = true;
                }
                if let Some(days) = policy.retention_days {
                    entry.min_retention_days =
                        Some(entry.min_retention_days.map_or(days, |prev| prev.min(days)));
                }
            }
            Some("activewitherrors") => {
                let entry = workload_policy_entry(&mut map, workload);
                entry.active_with_errors_policies =
                    entry.active_with_errors_policies.saturating_add(1);
            }
            // Documented non-active / offboarding policy statuses provide no active protection.
            // Source: https://learn.microsoft.com/en-us/graph/api/resources/protectionpolicybase?view=graph-rest-1.0
            Some("inactive" | "offboardrequested" | "offboarded") => {}
            // Transitional (updating), evolvable sentinel (unknownFutureValue), missing, or
            // unrecognized statuses fail closed as unverified rather than being dropped.
            _ => {
                let entry = workload_policy_entry(&mut map, workload);
                entry.unverified_policies = entry.unverified_policies.saturating_add(1);
            }
        }
    }
    (unrecognized_workload_policies, map.into_values().collect())
}

fn evaluate_backup_policies(
    snapshot: &Snapshot,
    config: &Config,
    settings: &Settings,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
) -> CheckResult {
    let service = service_state(&snapshot.backup_service);
    let policies_listed = snapshot.backup_policies.value.is_ok();
    let observed = matches!(snapshot.backup_service.value, Ok(Some(_))) || policies_listed;

    let mut coverage = Coverage::complete();
    match &snapshot.backup_service.value {
        Ok(Some(_)) => {}
        Ok(None) => {
            coverage = coverage.and(observed, CoverageReason::SourceUnavailable);
        }
        Err(err) => {
            coverage = add_gap(coverage, observed, *err, true);
        }
    }
    if let Err(err) = &snapshot.backup_policies.value {
        coverage = add_gap(coverage, observed, *err, true);
    }

    let (unrecognized_workload_policies, workloads) = match &snapshot.backup_policies.value {
        Ok(items) => summarize_policies(items),
        Err(_) => (0, Vec::new()),
    };
    let inputs = BackupPoliciesInputs {
        service,
        policies_listed,
        unrecognized_workload_policies,
        workloads,
    };
    let (evaluated, failed) = backup_policies_outcome(&inputs, settings);
    let settled = settle(&coverage, evaluated);

    let mut facts = vec![
        backup_service_observation(&snapshot.backup_service, finished_at),
        obs(
            "m365-backup-policies",
            "Microsoft 365 Backup protection policies",
            match &snapshot.backup_policies.value {
                Ok(items) => format!("Read ({} protection policies)", items.len()),
                Err(err) => read_error_text(*err, BACKUP_CONFIGURATION, Some(M365_BACKUP_LICENCE)),
            },
            snapshot.backup_policies.observed_at,
            finished_at,
        ),
    ];

    let required_workloads =
        listed(settings, POLICY_REQUIRED_WORKLOADS.key).filter(|list| !list.is_empty());
    if inputs.policies_listed {
        let workload_keys: Vec<String> = match &required_workloads {
            Some(required) => required.clone(),
            None => inputs
                .workloads
                .iter()
                .map(|w| w.workload.clone())
                .collect(),
        };
        for workload in workload_keys {
            let detail = match inputs.workloads.iter().find(|w| w.workload == workload) {
                None => format!("{workload}: no active protection policy found."),
                Some(summary) => {
                    let retention = if summary.active_policies == 0 {
                        "no active retention verified".to_owned()
                    } else {
                        match (
                            summary.min_retention_days,
                            summary.missing_or_unparseable_retention,
                        ) {
                            (Some(days), false) => format!("shortest retention {days} days"),
                            (Some(days), true) => format!(
                                "shortest parsed retention {days} days; at least one active policy has missing or unparseable retention"
                            ),
                            (None, _) => "missing or unparseable retention".to_owned(),
                        }
                    };
                    let mut parts = vec![
                        format!("{} active policy(ies)", summary.active_policies),
                        retention,
                    ];
                    if summary.active_with_errors_policies > 0 {
                        parts.push(format!(
                            "{} activeWithErrors policy(ies)",
                            summary.active_with_errors_policies
                        ));
                    }
                    if summary.unverified_policies > 0 {
                        parts.push(format!(
                            "{} unverified/transitional policy(ies)",
                            summary.unverified_policies
                        ));
                    }
                    format!("{workload}: {}.", parts.join(", "))
                }
            };
            facts.push(obs(
                format!("workload-policy:{workload}"),
                "Workload backup policy",
                detail,
                snapshot.backup_policies.observed_at,
                finished_at,
            ));
        }
        if inputs.unrecognized_workload_policies > 0 {
            facts.push(obs(
                "unrecognized-workload-policies",
                "Unrecognized backup policy workload",
                format!(
                    "{} protection policy(ies) had an unrecognized @odata.type and could not be mapped to a workload.",
                    inputs.unrecognized_workload_policies
                ),
                snapshot.backup_policies.observed_at,
                finished_at,
            ));
        }
    }

    let mut blocking_settings: Vec<&'static str> = Vec::new();
    if required_workloads.is_none() {
        blocking_settings.push(POLICY_REQUIRED_WORKLOADS.key);
    }
    if settings.days(MINIMUM_RETENTION_DAYS.key).is_none() {
        blocking_settings.push(MINIMUM_RETENTION_DAYS.key);
    }
    if !blocking_settings.is_empty() && settled == Outcome::InsufficientEvidence {
        let observed = coverage.state() != crate::connector_contract::CoverageState::Unknown;
        coverage = coverage.and(observed, CoverageReason::SettingNotSet);
    }
    if required_workloads.is_none() {
        facts.push(setting_missing_obs(
            POLICY_REQUIRED_WORKLOADS.key,
            POLICY_REQUIRED_WORKLOADS.label,
            "No required Microsoft 365 workloads are configured for ISM-1511.".to_owned(),
            finished_at,
        ));
    }
    if settings.days(MINIMUM_RETENTION_DAYS.key).is_none() {
        facts.push(setting_missing_obs(
            MINIMUM_RETENTION_DAYS.key,
            MINIMUM_RETENTION_DAYS.label,
            "ISM-1511 delegates retention duration to business criticality and states no universal minimum days."
                .to_owned(),
            finished_at,
        ));
    }

    let description = match settled {
        Outcome::Passed => {
            "Microsoft 365 Backup is enabled with active protection policies meeting minimum retention for every required workload."
        }
        Outcome::Failed => {
            "Microsoft 365 Backup is disabled or a required workload lacks an active policy meeting minimum retention."
        }
        _ => "Microsoft 365 Backup policies could not be verified in full.",
    };

    let check = CheckResult::new(
        collection(
            M365_BACKUP_POLICIES,
            config,
            coverage,
            started_at,
            finished_at,
        ),
        evaluated,
        facts,
        description.to_owned(),
    )
    .with_judged(serde_json::to_value(&inputs).unwrap_or_default())
    .with_settings(settings.clone())
    .with_blocking_settings(blocking_settings.iter().copied());
    if !failed.is_empty() {
        super::rules::name_failures(
            check,
            config,
            "backup-workload",
            failed.iter().map(String::as_str),
        )
    } else {
        check
    }
}

// ===========================================================================
// Rule 4: entra_m365_backup_restore_sessions (1 control: E8-RB ISM-1515)
// ===========================================================================

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct WorkloadRestoreSummary {
    workload: String,
    latest_successful_at: Option<DateTime<Utc>>,
    latest_failed_at: Option<DateTime<Utc>>,
    latest_unparseable_at: Option<DateTime<Utc>>,
    unparseable_without_timestamp: usize,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RestoreSessionsInputs {
    service: ServiceState,
    sessions_listed: bool,
    total_sessions: usize,
    latest_unknown_workload_at: Option<DateTime<Utc>>,
    unknown_workload_without_timestamp: usize,
    workloads: Vec<WorkloadRestoreSummary>,
}

impl RestoreSessionsInputs {
    fn consistent(&self, finished_at: DateTime<Utc>) -> bool {
        if !self.sessions_listed
            && (self.total_sessions != 0
                || self.latest_unknown_workload_at.is_some()
                || self.unknown_workload_without_timestamp != 0
                || !self.workloads.is_empty())
        {
            return false;
        }
        if self
            .latest_unknown_workload_at
            .is_some_and(|at| at > finished_at)
        {
            return false;
        }
        let ordered = self
            .workloads
            .windows(2)
            .all(|pair| pair[0].workload < pair[1].workload);
        if !ordered {
            return false;
        }
        let Some(mut min_sessions) = self
            .unknown_workload_without_timestamp
            .checked_add(usize::from(self.latest_unknown_workload_at.is_some()))
        else {
            return false;
        };
        for summary in &self.workloads {
            if !constants::M365_BACKUP_WORKLOADS.contains(&summary.workload.as_str()) {
                return false;
            }
            if summary
                .latest_successful_at
                .is_some_and(|at| at > finished_at)
                || summary.latest_failed_at.is_some_and(|at| at > finished_at)
                || summary
                    .latest_unparseable_at
                    .is_some_and(|at| at > finished_at)
            {
                return false;
            }
            let Some(next) = min_sessions.checked_add(summary.unparseable_without_timestamp) else {
                return false;
            };
            let outcome_slots = usize::from(summary.latest_successful_at.is_some())
                + usize::from(summary.latest_failed_at.is_some())
                + usize::from(summary.latest_unparseable_at.is_some());
            let Some(next) = next.checked_add(outcome_slots) else {
                return false;
            };
            min_sessions = next;
        }
        min_sessions <= self.total_sessions
    }
}

fn restore_sessions_outcome(
    inputs: &RestoreSessionsInputs,
    settings: &Settings,
    finished_at: DateTime<Utc>,
) -> (Outcome, Vec<String>) {
    let Some(required) =
        listed(settings, RESTORE_REQUIRED_WORKLOADS.key).filter(|list| !list.is_empty())
    else {
        return (Outcome::InsufficientEvidence, Vec::new());
    };
    let Some(interval_days) = settings.days(RESTORE_TEST_INTERVAL_DAYS.key) else {
        return (Outcome::InsufficientEvidence, Vec::new());
    };
    if inputs.service != ServiceState::Enabled || !inputs.sessions_listed {
        return (Outcome::InsufficientEvidence, Vec::new());
    }
    let limit = Duration::days(i64::from(interval_days));
    let in_window = |at: DateTime<Utc>| finished_at - at <= limit;
    let has_unknown_workload_in_window = inputs.unknown_workload_without_timestamp > 0
        || inputs.latest_unknown_workload_at.is_some_and(in_window);

    let mut failed = BTreeSet::new();
    let mut any_unverified = has_unknown_workload_in_window;
    for req in &required {
        let summary = inputs.workloads.iter().find(|w| w.workload == *req);
        let latest_success = summary
            .and_then(|s| s.latest_successful_at)
            .filter(|at| in_window(*at));
        let latest_failure = summary
            .and_then(|s| s.latest_failed_at)
            .filter(|at| in_window(*at));
        let latest_unparseable = summary
            .and_then(|s| s.latest_unparseable_at)
            .filter(|at| in_window(*at));
        let has_unparseable_in_window = summary
            .is_some_and(|s| s.unparseable_without_timestamp > 0)
            || latest_unparseable.is_some();

        any_unverified |= has_unparseable_in_window;
        // The newest restore test within the interval decides; ties fail closed.
        if let Some(failed_at) = latest_failure
            && latest_success.is_none_or(|passed_at| passed_at <= failed_at)
        {
            failed.insert(req.clone());
            continue;
        }
        if latest_success.is_none() && !has_unparseable_in_window && !has_unknown_workload_in_window
        {
            failed.insert(req.clone());
        }
    }
    if !failed.is_empty() {
        (
            Outcome::Failed,
            if any_unverified {
                Vec::new()
            } else {
                failed.into_iter().collect()
            },
        )
    } else if any_unverified {
        (Outcome::InsufficientEvidence, Vec::new())
    } else {
        (Outcome::Passed, Vec::new())
    }
}

fn judge_restore_sessions(judged: &Judged<'_>) -> Option<Outcome> {
    if !judged.settings.conforms(PARAMETERS[3].parameters) {
        return None;
    }
    let inputs = serde_json::from_value::<RestoreSessionsInputs>(judged.judged.clone())
        .ok()
        .filter(|inputs| inputs.consistent(judged.finished_at))?;
    Some(restore_sessions_outcome(&inputs, &judged.settings, judged.finished_at).0)
}

fn workload_restore_entry<'a>(
    map: &'a mut BTreeMap<&'static str, WorkloadRestoreSummary>,
    workload: super::collect::BackupWorkload,
) -> &'a mut WorkloadRestoreSummary {
    map.entry(workload.as_str())
        .or_insert_with(|| WorkloadRestoreSummary {
            workload: workload.as_str().to_owned(),
            latest_successful_at: None,
            latest_failed_at: None,
            latest_unparseable_at: None,
            unparseable_without_timestamp: 0,
        })
}

fn summarize_restore_sessions(
    sessions: &[BackupRestoreSession],
    finished_at: DateTime<Utc>,
) -> (Option<DateTime<Utc>>, usize, Vec<WorkloadRestoreSummary>) {
    let mut map: BTreeMap<&'static str, WorkloadRestoreSummary> = BTreeMap::new();
    let mut latest_unknown_workload_at: Option<DateTime<Utc>> = None;
    let mut unknown_workload_without_timestamp: usize = 0;

    for session in sessions {
        let valid_completed_at = session
            .completed_at
            .filter(|at| !session.completed_at_unparseable && *at <= finished_at);
        let bad_timestamp = session.completed_at_unparseable
            || session.completed_at.is_some_and(|at| at > finished_at);

        let Some(workload) = session.workload else {
            if let Some(at) = valid_completed_at {
                latest_unknown_workload_at =
                    Some(latest_unknown_workload_at.map_or(at, |prev| prev.max(at)));
            } else {
                unknown_workload_without_timestamp =
                    unknown_workload_without_timestamp.saturating_add(1);
            }
            continue;
        };

        let status = session.status.as_deref();
        let is_in_progress_status = matches!(status, Some("draft" | "activating" | "active"));
        let is_failed_status = matches!(status, Some("failed" | "completedwitherror"));
        let is_completed_status = status == Some("completed");
        let is_known_status = is_in_progress_status || is_failed_status || is_completed_status;
        let has_failed_artifacts = session.failed_artifacts.is_some_and(|failed| failed > 0);
        let has_failure = is_failed_status || has_failed_artifacts;

        // Missing, unknownFutureValue, or unrecognized status fails closed (never skipped).
        if !is_known_status && !has_failed_artifacts {
            let entry = workload_restore_entry(&mut map, workload);
            if let Some(at) = valid_completed_at {
                entry.latest_unparseable_at =
                    Some(entry.latest_unparseable_at.map_or(at, |prev| prev.max(at)));
            } else {
                entry.unparseable_without_timestamp =
                    entry.unparseable_without_timestamp.saturating_add(1);
            }
            continue;
        }

        if is_in_progress_status
            && !has_failure
            && !session.artifact_count_corrupt
            && !bad_timestamp
        {
            continue;
        }

        let entry = workload_restore_entry(&mut map, workload);
        if session.artifact_count_corrupt || bad_timestamp {
            if let Some(at) = valid_completed_at {
                entry.latest_unparseable_at =
                    Some(entry.latest_unparseable_at.map_or(at, |prev| prev.max(at)));
            } else {
                entry.unparseable_without_timestamp =
                    entry.unparseable_without_timestamp.saturating_add(1);
            }
            continue;
        }

        let Some(completed_at) = valid_completed_at else {
            entry.unparseable_without_timestamp =
                entry.unparseable_without_timestamp.saturating_add(1);
            continue;
        };

        if has_failure {
            entry.latest_failed_at = Some(
                entry
                    .latest_failed_at
                    .map_or(completed_at, |prev| prev.max(completed_at)),
            );
        } else if is_completed_status
            && session.failed_artifacts == Some(0)
            && session.in_progress_artifacts.is_none_or(|n| n == 0)
            && matches!(
                (session.total_artifacts, session.completed_artifacts),
                (Some(total), Some(completed)) if total > 0 && completed == total
            )
        {
            entry.latest_successful_at = Some(
                entry
                    .latest_successful_at
                    .map_or(completed_at, |prev| prev.max(completed_at)),
            );
        } else {
            // Completed status without total == completed > 0, failed == 0, and inProgress absent/0
            // cannot prove restoration succeeded.
            entry.latest_unparseable_at = Some(
                entry
                    .latest_unparseable_at
                    .map_or(completed_at, |prev| prev.max(completed_at)),
            );
        }
    }

    (
        latest_unknown_workload_at,
        unknown_workload_without_timestamp,
        map.into_values().collect(),
    )
}

fn evaluate_restore_sessions(
    snapshot: &Snapshot,
    config: &Config,
    settings: &Settings,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
) -> CheckResult {
    let service = service_state(&snapshot.backup_service);
    let sessions_listed = snapshot.backup_restore_sessions.value.is_ok();
    let observed = matches!(snapshot.backup_service.value, Ok(Some(_))) || sessions_listed;

    let mut coverage = Coverage::complete();
    match &snapshot.backup_service.value {
        Ok(Some(_)) => {}
        Ok(None) => {
            coverage = coverage.and(observed, CoverageReason::SourceUnavailable);
        }
        Err(err) => {
            coverage = add_gap(coverage, observed, *err, true);
        }
    }
    if let Err(err) = &snapshot.backup_restore_sessions.value {
        coverage = add_gap(coverage, observed, *err, true);
    }

    let (total_sessions, latest_unknown_workload_at, unknown_workload_without_timestamp, workloads) =
        match &snapshot.backup_restore_sessions.value {
            Ok(items) => {
                let (unknown_at, unknown_unparseable, summaries) =
                    summarize_restore_sessions(items, finished_at);
                (items.len(), unknown_at, unknown_unparseable, summaries)
            }
            Err(_) => (0, None, 0, Vec::new()),
        };

    let inputs = RestoreSessionsInputs {
        service,
        sessions_listed,
        total_sessions,
        latest_unknown_workload_at,
        unknown_workload_without_timestamp,
        workloads,
    };
    let (evaluated, failed) = restore_sessions_outcome(&inputs, settings, finished_at);
    let settled = settle(&coverage, evaluated);

    let mut facts = vec![
        backup_service_observation(&snapshot.backup_service, finished_at),
        obs(
            "m365-backup-restore-sessions",
            "Microsoft 365 Backup restore sessions",
            match &snapshot.backup_restore_sessions.value {
                Ok(items) => format!("Read ({} restore sessions)", items.len()),
                Err(err) => read_error_text(*err, BACKUP_RESTORE, Some(M365_BACKUP_LICENCE)),
            },
            snapshot.backup_restore_sessions.observed_at,
            finished_at,
        ),
    ];

    let required_workloads =
        listed(settings, RESTORE_REQUIRED_WORKLOADS.key).filter(|list| !list.is_empty());
    if inputs.sessions_listed {
        let workload_keys: Vec<String> = match &required_workloads {
            Some(required) => required.clone(),
            None => inputs
                .workloads
                .iter()
                .map(|w| w.workload.clone())
                .collect(),
        };
        for workload in workload_keys {
            let detail = match inputs.workloads.iter().find(|w| w.workload == workload) {
                None => format!("{workload}: no restore sessions recorded."),
                Some(summary) => format!(
                    "{workload}: latest successful {}, latest failed {}, latest unparseable {}, unparseable without timestamp {}.",
                    summary
                        .latest_successful_at
                        .map_or_else(|| "none".to_owned(), |at| at.to_rfc3339()),
                    summary
                        .latest_failed_at
                        .map_or_else(|| "none".to_owned(), |at| at.to_rfc3339()),
                    summary
                        .latest_unparseable_at
                        .map_or_else(|| "none".to_owned(), |at| at.to_rfc3339()),
                    summary.unparseable_without_timestamp
                ),
            };
            facts.push(obs(
                format!("workload-restore:{workload}"),
                "Workload restore sessions",
                detail,
                snapshot.backup_restore_sessions.observed_at,
                finished_at,
            ));
        }
        if inputs.latest_unknown_workload_at.is_some()
            || inputs.unknown_workload_without_timestamp > 0
        {
            facts.push(obs(
                "unrecognized-workload-restore-sessions",
                "Unrecognized restore session workload",
                format!(
                    "Unrecognized @odata.type restore sessions: latest timestamp {}, without valid timestamp {}.",
                    inputs
                        .latest_unknown_workload_at
                        .map_or_else(|| "none".to_owned(), |at| at.to_rfc3339()),
                    inputs.unknown_workload_without_timestamp
                ),
                snapshot.backup_restore_sessions.observed_at,
                finished_at,
            ));
        }
    }

    let mut blocking_settings: Vec<&'static str> = Vec::new();
    if required_workloads.is_none() {
        blocking_settings.push(RESTORE_REQUIRED_WORKLOADS.key);
    }
    if settings.days(RESTORE_TEST_INTERVAL_DAYS.key).is_none() {
        blocking_settings.push(RESTORE_TEST_INTERVAL_DAYS.key);
    }
    if !blocking_settings.is_empty() && settled == Outcome::InsufficientEvidence {
        let observed = coverage.state() != crate::connector_contract::CoverageState::Unknown;
        coverage = coverage.and(observed, CoverageReason::SettingNotSet);
    }
    if required_workloads.is_none() {
        facts.push(setting_missing_obs(
            RESTORE_REQUIRED_WORKLOADS.key,
            RESTORE_REQUIRED_WORKLOADS.label,
            "No required Microsoft 365 workloads are configured for ISM-1515.".to_owned(),
            finished_at,
        ));
    }
    if settings.days(RESTORE_TEST_INTERVAL_DAYS.key).is_none() {
        facts.push(setting_missing_obs(
            RESTORE_TEST_INTERVAL_DAYS.key,
            RESTORE_TEST_INTERVAL_DAYS.label,
            "ISM-1515 does not state a universal restore-testing interval in days.".to_owned(),
            finished_at,
        ));
    }

    let description = match settled {
        Outcome::Passed => {
            "Each required Microsoft 365 Backup workload has a completed restore session within the interval with zero failed artifacts."
        }
        Outcome::Failed => {
            "A required Microsoft 365 Backup workload had a failed restore session or no successful restore session within the interval."
        }
        _ => "Microsoft 365 Backup restore sessions could not be verified in full.",
    };

    let check = CheckResult::new(
        collection(
            M365_BACKUP_RESTORE_SESSIONS,
            config,
            coverage,
            started_at,
            finished_at,
        ),
        evaluated,
        facts,
        description.to_owned(),
    )
    .with_judged(serde_json::to_value(&inputs).unwrap_or_default())
    .with_settings(settings.clone())
    .with_blocking_settings(blocking_settings.iter().copied());
    if !failed.is_empty() {
        super::rules::name_failures(
            check,
            config,
            "backup-workload",
            failed.iter().map(String::as_str),
        )
    } else {
        check
    }
}

/// Evaluates all five Essential Eight Entra ID rules over one collected tenant snapshot.
pub fn results(
    snapshot: &Snapshot,
    config: &Config,
    settings: &EssentialEightSettings,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
) -> [CheckResult; 5] {
    [
        evaluate_backup_roles(
            snapshot,
            config,
            &settings.backup_roles,
            started_at,
            finished_at,
        ),
        evaluate_device_os(
            snapshot,
            config,
            &settings.device_os,
            started_at,
            finished_at,
        ),
        evaluate_backup_policies(
            snapshot,
            config,
            &settings.backup_policies,
            started_at,
            finished_at,
        ),
        evaluate_restore_sessions(
            snapshot,
            config,
            &settings.backup_restore_sessions,
            started_at,
            finished_at,
        ),
        evaluate_device_os_currency(
            snapshot,
            config,
            &settings.device_os_currency,
            started_at,
            finished_at,
        ),
    ]
}
