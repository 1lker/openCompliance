//! Sourced constants, operator parameters, checked arithmetic, and normalization helpers for
//! the AWS Essential Eight tests (pack `au-essential-eight-2023-11-ism-2026.09.4`).
//!
//! Every numeric SLA or cadence constant in this file cites the exact ISM control ID or AWS
//! API reference that states it. Where the ISM gives no numeric value or requires an
//! organisation-specific allowlist or identifier, the corresponding field on
//! [`EssentialEightParameters`] defaults to `None` so the test reads `insufficient_evidence`
//! instead of inventing a number.

use std::collections::BTreeSet;

use chrono::{DateTime, Utc};

/// Standard calendar unit conversions used only with checked arithmetic.
pub(crate) const SECONDS_PER_HOUR: i64 = 3_600;
pub(crate) const SECONDS_PER_DAY: i64 = 86_400;
pub(crate) const DAYS_PER_YEAR: i64 = 365;

/// Critical or exploited vulnerability remediation SLA: 48 hours.
///
/// Sources:
/// - `ISM-1876` (E8-PA, ML1-ML3): patch critical or exploited vulnerabilities in online
///   services within 48 hours of release.
/// - `ISM-1877` (E8-PO, ML1-ML3): patch exploited or critical OS flaws on internet-facing
///   servers and network devices within 48 hours of release.
/// - `ISM-1696` (E8-PO, ML3): patch exploited or critical OS flaws on workstations and
///   internal systems within 48 hours of release.
pub(crate) const CRITICAL_OR_EXPLOITED_REMEDIATION_HOURS: i64 = 48;

/// Non-critical, unexploited vulnerability remediation SLA for online services and
/// internet-facing servers: two weeks (14 days).
///
/// Sources:
/// - `ISM-1690` (E8-PA, ML1-ML3): patch non-critical vulnerabilities in online services
///   without working exploits within two weeks of release.
/// - `ISM-1694` (E8-PO, ML1-ML3): patch non-critical, unexploited OS flaws on
///   internet-facing servers and network devices within two weeks of release.
pub(crate) const INTERNET_FACING_NON_CRITICAL_REMEDIATION_DAYS: i64 = 14;

/// Remediation SLA for other applications and internal server operating systems: one month
/// (30 days, as documented in the IAN-387 research).
///
/// Sources:
/// - `ISM-1693` (E8-PA, ML2-ML3): patch vulnerabilities in other applications within one
///   month of release.
/// - `ISM-1695` (E8-PO, ML1-ML2): patch OS vulnerabilities on workstations, internal
///   servers, and internal network devices within one month of release.
/// - `ISM-1902` (E8-PO, ML3): patch non-critical, unexploited OS flaws on workstations and
///   internal systems within one month of release.
pub(crate) const ONE_MONTH_REMEDIATION_DAYS: i64 = 30;

/// Daily vulnerability scanning cadence: 24 hours.
///
/// Sources:
/// - `ISM-1698` (E8-PA, ML1-ML3): scan online services at least daily.
/// - `ISM-1701` (E8-PO, ML1-ML3): scan operating systems on internet-facing servers and
///   network devices at least daily.
pub(crate) const DAILY_SCAN_INTERVAL_HOURS: i64 = 24;

/// Fortnightly vulnerability scanning cadence: 14 days.
///
/// Sources:
/// - `ISM-1700` (E8-PA, ML2-ML3): scan other applications at least fortnightly.
/// - `ISM-1702` (E8-PO, ML1-ML3): scan operating systems on workstations, internal servers,
///   and internal network devices at least fortnightly (every 14 days).
pub(crate) const FORTNIGHTLY_SCAN_INTERVAL_DAYS: i64 = 14;

/// AWS Backup `ListBackupJobs` API history ceiling: AWS returns backup jobs from the last
/// 30 days only. This is an AWS API ceiling, not an ISM threshold.
///
/// Source: https://docs.aws.amazon.com/aws-backup/latest/APIReference/API_ListBackupJobs.html
pub(crate) const AWS_BACKUP_JOB_HISTORY_WINDOW_DAYS: u32 = 30;

/// AWS Security Hub CSPM controls that evaluate supported online service runtimes against
/// AWS's own vendor support schedules (`ISM-1905`, E8-PA, ML1-ML3).
///
/// Sources:
/// - https://docs.aws.amazon.com/securityhub/latest/userguide/lambda-controls.html (`Lambda.2`)
/// - https://docs.aws.amazon.com/securityhub/latest/userguide/eks-controls.html (`EKS.2`, `EKS.9`)
pub(crate) const SECURITY_HUB_RUNTIME_CONTROLS: &[&str] = &["Lambda.2", "EKS.2", "EKS.9"];

/// AWS Backup read and restore IAM actions restricted to backup administrators by
/// `ISM-1705`, `ISM-1706`, `ISM-1812`, and `ISM-1813` (normalized lowercase).
///
/// Metadata-only listing (`backup:ListRecoveryPointsByBackupVault`) is intentionally excluded
/// because it cannot read or restore backup data and is granted by AWS's managed `SecurityAudit`
/// role.
///
/// Source: https://docs.aws.amazon.com/aws-backup/latest/devguide/create-a-vault-access-policy.html
pub(crate) const BACKUP_READ_RESTORE_ACTIONS: &[&str] = &[
    "backup:copyfrombackupvault",
    "backup:describerecoverypoint",
    "backup:getrecoverypointrestoremetadata",
    "backup:startrestorejob",
];

/// AWS Backup vault access-policy administration IAM actions that Compliance-mode Vault Lock
/// does not block (`ISM-1707`, `ISM-1814`, normalized lowercase).
///
/// Source: https://docs.aws.amazon.com/aws-backup/latest/devguide/create-a-vault-access-policy.html
pub(crate) const BACKUP_VAULT_POLICY_ADMIN_ACTIONS: &[&str] = &[
    "backup:deletebackupvaultaccesspolicy",
    "backup:putbackupvaultaccesspolicy",
];

/// AWS Backup modify, delete, and vault-policy administration IAM actions restricted by
/// `ISM-1707` and `ISM-1814` (normalized lowercase).
///
/// Source: https://docs.aws.amazon.com/aws-backup/latest/devguide/create-a-vault-access-policy.html
pub(crate) const BACKUP_MODIFY_DELETE_ACTIONS: &[&str] = &[
    "backup:deletebackupvault",
    "backup:deletebackupvaultaccesspolicy",
    "backup:deletebackupvaultlockconfiguration",
    "backup:deleterecoverypoint",
    "backup:disassociaterecoverypoint",
    "backup:putbackupvaultaccesspolicy",
    "backup:putbackupvaultlockconfiguration",
    "backup:updaterecoverypointlifecycle",
];

/// Normalized lowercase Windows feature names for PowerShell 2.0 (`ISM-1621`, E8-UH, ML3).
pub(crate) const WINDOWS_POWERSHELL_V2_FEATURES: &[&str] = &[
    "powershell-v2",
    "powershell-v2-engine",
    "microsoftwindowspowershellv2",
    "microsoftwindowspowershellv2root",
];

/// Normalized lowercase Windows feature and application names for Internet Explorer 11
/// (`ISM-1654`, E8-UH, ML1-ML3).
pub(crate) const WINDOWS_IE11_FEATURES: &[&str] = &[
    "internet-explorer-optional-amd64",
    "internet-explorer-optional-x86",
    "browser.internetexplorer",
    "internet explorer 11",
];

/// Normalized lowercase Windows feature names for .NET Framework 3.5 including 2.0 and 3.0
/// (`ISM-1655`, E8-UH, ML3).
pub(crate) const WINDOWS_DOTNET35_FEATURES: &[&str] =
    &["net-framework-core", "net-framework-features", "netfx3"];

/// Normalized lowercase Windows Event Log channel names carrying application control allowed
/// and blocked events (`ISM-1660`, E8-AC, ML2-ML3).
///
/// Source: https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/CloudWatch-Agent-Configuration-File-Details.html
pub(crate) const WINDOWS_APP_CONTROL_CHANNELS: &[&str] = &[
    "microsoft-windows-codeintegrity/operational",
    "microsoft-windows-applocker/exe and dll",
    "microsoft-windows-applocker/msi and script",
    "microsoft-windows-applocker/packaged app-execution",
];

/// Normalized lowercase Linux file path markers for `fapolicyd` / `auditd` application
/// control logs (`ISM-1660`, E8-AC, ML2-ML3).
pub(crate) const LINUX_APP_CONTROL_LOG_MARKERS: &[&str] = &["fapolicyd", "audit.log", "auditd"];

/// Resilience target an operator selects for `ISM-1811`
/// (`aws-backup-vault-security-and-resilience`). ISM-1811 mandates secure and resilient
/// backup retention without fixing cross-Region vs cross-account vs air-gapped vault mode,
/// so this setting stays unset (`None`) until the operator sets it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BackupResilienceMode {
    /// Every backup plan rule copies to a vault in another AWS Region.
    CrossRegion,
    /// Every backup plan rule copies to a vault in another AWS account.
    CrossAccount,
    /// Every backup plan rule copies to another Region or another account, or targets a
    /// logically air-gapped vault.
    CrossRegionOrAccount,
    /// Every backup plan rule targets or copies to a logically air-gapped backup vault.
    AirGapped,
}

impl BackupResilienceMode {
    pub(crate) fn parse(raw: &str) -> Option<Self> {
        match normalize_token(raw).as_str() {
            "cross_region" | "cross-region" => Some(Self::CrossRegion),
            "cross_account" | "cross-account" => Some(Self::CrossAccount),
            "cross_region_or_account" | "cross-region-or-account" => {
                Some(Self::CrossRegionOrAccount)
            }
            "air_gapped" | "air-gapped" => Some(Self::AirGapped),
            _ => None,
        }
    }
}

/// Operator-supplied parameters for the Essential Eight AWS tests. Every field defaults to
/// `None` (unset) so no number, allowlist, or organisation-specific name is ever invented.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct EssentialEightParameters {
    /// Normalized IAM principal ARNs or names approved to administer AWS Backup vaults
    /// (`OPEN_COMPLIANCE_AWS_BACKUP_ADMIN_PRINCIPALS`; `ISM-1705`..`1707`, `ISM-1812`..`1814`).
    pub(crate) backup_admin_principals: Option<Vec<String>>,
    /// Operator-configured SSM custom compliance type auditing application control
    /// (`OPEN_COMPLIANCE_AWS_APP_CONTROL_COMPLIANCE_TYPE`; `ISM-1490`, `ISM-1656`).
    pub(crate) app_control_compliance_type: Option<String>,
    /// Operator-configured SSM State Manager association document name auditing application
    /// control (`OPEN_COMPLIANCE_AWS_APP_CONTROL_ASSOCIATION`; `ISM-1490`, `ISM-1656`).
    pub(crate) app_control_association: Option<String>,
    /// Operator-configured supported (N and N-1) OS entries as lowercase `platform_name:version`
    /// (`OPEN_COMPLIANCE_AWS_SUPPORTED_OS_VERSIONS`; `ISM-1407`, `ISM-1501`).
    pub(crate) supported_os_versions: Option<Vec<String>>,
    /// Operator-configured unsupported / EOL / older-than-N-1 OS entries as lowercase
    /// `platform_name:version` (`OPEN_COMPLIANCE_AWS_UNSUPPORTED_OS_VERSIONS`; `ISM-1407`,
    /// `ISM-1501`).
    pub(crate) unsupported_os_versions: Option<Vec<String>>,
    /// Minimum backup retention in days (`OPEN_COMPLIANCE_AWS_BACKUP_MIN_RETENTION_DAYS`;
    /// required by `ISM-1511`, optional tightening on `ISM-1708`).
    pub(crate) backup_min_retention_days: Option<u32>,
    /// Maximum age of the latest completed backup job in days, up to AWS's 30-day
    /// `ListBackupJobs` API window (`OPEN_COMPLIANCE_AWS_BACKUP_MAX_JOB_AGE_DAYS`; `ISM-1511`).
    pub(crate) backup_max_job_age_days: Option<u32>,
    /// Restore-testing interval in days (`OPEN_COMPLIANCE_AWS_RESTORE_TEST_INTERVAL_DAYS`;
    /// `ISM-1515`).
    pub(crate) restore_test_interval_days: Option<u32>,
    /// Backup resilience requirement (`OPEN_COMPLIANCE_AWS_BACKUP_RESILIENCE_MODE`; `ISM-1811`).
    pub(crate) backup_resilience_mode: Option<BackupResilienceMode>,
    /// Whether customer-managed KMS keys are required on backup vaults
    /// (`OPEN_COMPLIANCE_AWS_BACKUP_REQUIRE_CMK`; `ISM-1811`).
    pub(crate) backup_require_cmk: Option<bool>,
    /// SSM Parameter Store name storing the CloudWatch Agent JSON configuration
    /// (`OPEN_COMPLIANCE_AWS_CW_APP_CONTROL_PARAMETER`; `ISM-1660`).
    pub(crate) cw_app_control_parameter: Option<String>,
    /// Lookback window in hours for verifying ingested CloudWatch Logs application control
    /// events (`OPEN_COMPLIANCE_AWS_CW_APP_CONTROL_EVENT_WINDOW_HOURS`; `ISM-1660`).
    pub(crate) cw_app_control_event_window_hours: Option<u32>,
    /// Operator-designated S3 backup bucket names, normalized lowercase
    /// (`OPEN_COMPLIANCE_AWS_S3_BACKUP_BUCKETS`; `ISM-1708`).
    pub(crate) s3_backup_buckets: Option<Vec<String>>,
    /// Minimum S3 Object Lock Compliance default retention in days
    /// (`OPEN_COMPLIANCE_AWS_S3_OBJECT_LOCK_MIN_RETENTION_DAYS`; `ISM-1708`).
    pub(crate) s3_object_lock_min_retention_days: Option<u32>,
}

/// Trims surrounding whitespace and folds ASCII letters to lowercase.
pub(crate) fn normalize_token(value: &str) -> String {
    value.trim().to_ascii_lowercase()
}

/// Normalizes a comma-separated operator list: trims each item, drops blanks, optionally folds
/// ASCII case, sorts, and deduplicates so stored/compared lists have one canonical form.
pub(crate) fn normalize_list(raw: &str, lowercase: bool) -> Vec<String> {
    raw.split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .map(|item| {
            if lowercase {
                item.to_ascii_lowercase()
            } else {
                item.to_owned()
            }
        })
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

/// Normalizes an OS `(platform_name, platform_version)` pair into the canonical lookup key
/// `"platform_name:platform_version"` (trimmed, ASCII lowercase, collapsed inner whitespace).
pub(crate) fn normalize_os_key(platform_name: &str, platform_version: &str) -> String {
    let name = platform_name
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase();
    let version = platform_version
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase();
    format!("{name}:{version}")
}

/// Normalizes an operator-supplied OS catalog entry (`"Platform Name : Version"`) through the
/// exact same whitespace-collapsing and case-folding logic as [`normalize_os_key`]. Returns
/// `None` if the separator is missing or either half is blank.
pub(crate) fn normalize_os_entry(raw: &str) -> Option<String> {
    let (name, version) = raw.split_once(':')?;
    let key = normalize_os_key(name, version);
    let (norm_name, norm_version) = key.split_once(':')?;
    (!norm_name.is_empty() && !norm_version.is_empty()).then_some(key)
}

/// Computes elapsed seconds `now - then` with checked arithmetic. Returns `None` on overflow
/// or when `then > now` (future timestamp / clock skew), so a future timestamp never silently
/// passes an age or SLA check.
pub(crate) fn elapsed_seconds_checked(now: DateTime<Utc>, then: DateTime<Utc>) -> Option<i64> {
    let diff = now.timestamp().checked_sub(then.timestamp())?;
    (diff >= 0).then_some(diff)
}

/// Returns `Some(true)` if `now - then` strictly exceeds `limit_hours`, `Some(false)` if
/// within the limit (inclusive of the exact boundary), or `None` on overflow / future
/// timestamp / non-positive limit.
pub(crate) fn exceeds_hours_checked(
    now: DateTime<Utc>,
    then: DateTime<Utc>,
    limit_hours: i64,
) -> Option<bool> {
    if limit_hours <= 0 {
        return None;
    }
    let limit_secs = limit_hours.checked_mul(SECONDS_PER_HOUR)?;
    let elapsed = elapsed_seconds_checked(now, then)?;
    Some(elapsed > limit_secs)
}

/// Returns `Some(true)` if `now - then` strictly exceeds `limit_days`, `Some(false)` if
/// within the limit (inclusive of the exact boundary), or `None` on overflow / future
/// timestamp / non-positive limit.
pub(crate) fn exceeds_days_checked(
    now: DateTime<Utc>,
    then: DateTime<Utc>,
    limit_days: i64,
) -> Option<bool> {
    if limit_days <= 0 {
        return None;
    }
    let limit_secs = limit_days.checked_mul(SECONDS_PER_DAY)?;
    let elapsed = elapsed_seconds_checked(now, then)?;
    Some(elapsed > limit_secs)
}

/// Converts S3 `DefaultRetention` (`Days` or `Years`, mutually exclusive) to whole days using
/// checked arithmetic. Returns `None` if neither or both are set, or if the value is non-positive
/// or overflows `i64`.
pub(crate) fn s3_retention_days_checked(days: Option<i32>, years: Option<i32>) -> Option<i64> {
    match (days, years) {
        (Some(d), None) if d > 0 => Some(i64::from(d)),
        (None, Some(y)) if y > 0 => i64::from(y).checked_mul(DAYS_PER_YEAR),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use chrono::{TimeZone, Utc};

    use super::{
        BACKUP_MODIFY_DELETE_ACTIONS, BACKUP_READ_RESTORE_ACTIONS,
        BACKUP_VAULT_POLICY_ADMIN_ACTIONS, BackupResilienceMode,
        CRITICAL_OR_EXPLOITED_REMEDIATION_HOURS, DAILY_SCAN_INTERVAL_HOURS,
        FORTNIGHTLY_SCAN_INTERVAL_DAYS, INTERNET_FACING_NON_CRITICAL_REMEDIATION_DAYS,
        ONE_MONTH_REMEDIATION_DAYS, elapsed_seconds_checked, exceeds_days_checked,
        exceeds_hours_checked, normalize_list, normalize_os_key, normalize_token,
        s3_retention_days_checked,
    };

    #[test]
    fn backup_action_sets_exclude_metadata_listing_and_cover_vault_policy_admin() {
        assert!(!BACKUP_READ_RESTORE_ACTIONS.contains(&"backup:listrecoverypointsbybackupvault"));
        for action in BACKUP_VAULT_POLICY_ADMIN_ACTIONS {
            assert!(BACKUP_MODIFY_DELETE_ACTIONS.contains(action), "{action}");
        }
    }

    #[test]
    fn sourced_ism_constants_match_essential_eight_controls() {
        assert_eq!(CRITICAL_OR_EXPLOITED_REMEDIATION_HOURS, 48);
        assert_eq!(INTERNET_FACING_NON_CRITICAL_REMEDIATION_DAYS, 14);
        assert_eq!(ONE_MONTH_REMEDIATION_DAYS, 30);
        assert_eq!(DAILY_SCAN_INTERVAL_HOURS, 24);
        assert_eq!(FORTNIGHTLY_SCAN_INTERVAL_DAYS, 14);
    }

    #[test]
    fn checked_elapsed_arithmetic_rejects_future_timestamps_and_respects_boundaries() {
        let now = Utc.with_ymd_and_hms(2026, 12, 6, 12, 0, 0).unwrap();
        let exact_48h = Utc.with_ymd_and_hms(2026, 12, 4, 12, 0, 0).unwrap();
        let over_48h = Utc.with_ymd_and_hms(2026, 12, 4, 11, 59, 59).unwrap();
        let future = Utc.with_ymd_and_hms(2026, 12, 6, 12, 0, 1).unwrap();

        assert_eq!(elapsed_seconds_checked(now, future), None);
        assert_eq!(exceeds_hours_checked(now, exact_48h, 48), Some(false));
        assert_eq!(exceeds_hours_checked(now, over_48h, 48), Some(true));
        assert_eq!(exceeds_hours_checked(now, future, 48), None);
        assert_eq!(exceeds_hours_checked(now, exact_48h, 0), None);
        assert_eq!(exceeds_hours_checked(now, exact_48h, i64::MAX), None);

        let exact_14d = Utc.with_ymd_and_hms(2026, 11, 22, 12, 0, 0).unwrap();
        let over_14d = Utc.with_ymd_and_hms(2026, 11, 22, 11, 59, 59).unwrap();
        assert_eq!(exceeds_days_checked(now, exact_14d, 14), Some(false));
        assert_eq!(exceeds_days_checked(now, over_14d, 14), Some(true));
        assert_eq!(exceeds_days_checked(now, exact_14d, i64::MAX), None);
    }

    #[test]
    fn normalization_trims_sorts_deduplicates_and_folds_case() {
        assert_eq!(normalize_token("  COMPLIANT \t "), "compliant");
        assert_eq!(
            normalize_list(" Bucket-B , bucket-a,BUCKET-B, , bucket-c ", true),
            vec!["bucket-a", "bucket-b", "bucket-c"]
        );
        assert_eq!(
            normalize_list("  RoleB , RoleA , RoleB ", false),
            vec!["RoleA", "RoleB"]
        );
        assert_eq!(
            normalize_os_key("  Microsoft  Windows   Server 2022  ", " 10.0.20348 "),
            "microsoft windows server 2022:10.0.20348"
        );
    }

    #[test]
    fn s3_retention_days_checks_exclusivity_positivity_and_overflow() {
        assert_eq!(s3_retention_days_checked(Some(90), None), Some(90));
        assert_eq!(s3_retention_days_checked(None, Some(2)), Some(730));
        assert_eq!(s3_retention_days_checked(Some(30), Some(1)), None);
        assert_eq!(s3_retention_days_checked(None, None), None);
        assert_eq!(s3_retention_days_checked(Some(0), None), None);
        assert_eq!(s3_retention_days_checked(Some(-5), None), None);
        assert_eq!(s3_retention_days_checked(None, Some(0)), None);
    }

    #[test]
    fn resilience_mode_parses_case_insensitively() {
        assert_eq!(
            BackupResilienceMode::parse(" Cross-Region "),
            Some(BackupResilienceMode::CrossRegion)
        );
        assert_eq!(
            BackupResilienceMode::parse("CROSS_ACCOUNT"),
            Some(BackupResilienceMode::CrossAccount)
        );
        assert_eq!(
            BackupResilienceMode::parse("cross_region_or_account"),
            Some(BackupResilienceMode::CrossRegionOrAccount)
        );
        assert_eq!(
            BackupResilienceMode::parse("air-gapped"),
            Some(BackupResilienceMode::AirGapped)
        );
        assert_eq!(BackupResilienceMode::parse("unknown"), None);
    }
}
