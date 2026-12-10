//! Sourced constants, checked arithmetic, and normalization helpers for the AWS Essential Eight
//! tests (pack `au-essential-eight-2023-11-ism-2026.09.4`).
//!
//! Every numeric SLA, cadence, or provider-documented bound in this file cites the exact ISM
//! control ID or AWS API reference that states it. Organisation-specific settings live in
//! [`super::essential_eight_settings`] with `default: None` so unset settings evaluate as
//! `insufficient_evidence` instead of inventing numbers.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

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
pub(crate) const AWS_BACKUP_JOB_HISTORY_WINDOW_DAYS: u16 = 30;

/// AWS Backup `Lifecycle.DeleteAfterDays` and `PutBackupVaultLockConfiguration.MinRetentionDays`
/// maximum retention in days: 36,500 days (100 years).
///
/// Sources:
/// - https://docs.aws.amazon.com/aws-backup/latest/APIReference/API_Lifecycle.html
/// - https://docs.aws.amazon.com/aws-backup/latest/APIReference/API_PutBackupVaultLockConfiguration.html
pub(crate) const AWS_BACKUP_MAX_RETENTION_DAYS: u16 = 36_500;

/// Amazon S3 Object Lock `DefaultRetention` maximum retention in days: 36,500 days (100 years).
///
/// Sources:
/// - https://docs.aws.amazon.com/AmazonS3/latest/API/API_DefaultRetention.html
/// - https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock-overview.html
pub(crate) const AWS_S3_OBJECT_LOCK_MAX_RETENTION_DAYS: u16 = 36_500;

/// Amazon CloudWatch Logs `PutRetentionPolicy` maximum numeric retention in days: 3,653 days
/// (10 years).
///
/// Source: https://docs.aws.amazon.com/AmazonCloudWatchLogs/latest/APIReference/API_PutRetentionPolicy.html
pub(crate) const AWS_CLOUDWATCH_LOGS_MAX_RETENTION_DAYS: u16 = 3_653;

/// Amazon GuardDuty maximum page size (`maxResults`) for `ListDetectors`, `ListCoverage`, and
/// `ListFindings`: 50.
///
/// Sources:
/// - https://docs.aws.amazon.com/guardduty/latest/APIReference/API_ListDetectors.html
/// - https://docs.aws.amazon.com/guardduty/latest/APIReference/API_ListCoverage.html
/// - https://docs.aws.amazon.com/guardduty/latest/APIReference/API_ListFindings.html
pub(crate) const GUARDDUTY_LIST_MAX_RESULTS: i32 = 50;

/// Amazon GuardDuty `GetFindings` maximum `findingIds` per request: 50.
///
/// Source: https://docs.aws.amazon.com/guardduty/latest/APIReference/API_GetFindings.html
pub(crate) const GUARDDUTY_GET_FINDINGS_BATCH_MAX: usize = 50;

/// AWS Security Hub `GetFindings` documented steady-state rate limit (3 requests/second) and
/// burst limit (6 requests/second).
///
/// Source: https://docs.aws.amazon.com/securityhub/1.0/APIReference/Welcome.html
pub(crate) const SECURITYHUB_GET_FINDINGS_RATE_PER_SEC: u32 = 3;
pub(crate) const SECURITYHUB_GET_FINDINGS_BURST: u32 = 6;

/// Threat finding severity band shared across Amazon GuardDuty (numeric ranges) and AWS Security
/// Hub (`Severity.Label`) for `ISM-1228` timely triage.
///
/// Sources:
/// - https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_findings-severity.html
///   (Critical 9.0-10.0, High 7.0-8.9, Medium 4.0-6.9, Low 1.0-3.9)
/// - https://docs.aws.amazon.com/securityhub/1.0/APIReference/API_Severity.html
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ThreatSeverity {
    Low,
    Medium,
    High,
    Critical,
}

impl ThreatSeverity {
    pub(crate) fn parse_label(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        if trimmed.eq_ignore_ascii_case("critical") {
            Some(Self::Critical)
        } else if trimmed.eq_ignore_ascii_case("high") {
            Some(Self::High)
        } else if trimmed.eq_ignore_ascii_case("medium") {
            Some(Self::Medium)
        } else if trimmed.eq_ignore_ascii_case("low") {
            Some(Self::Low)
        } else {
            None
        }
    }

    pub(crate) fn from_guardduty_score(score: f64) -> Option<Self> {
        if !score.is_finite() {
            return None;
        }
        if (9.0..=10.0).contains(&score) {
            Some(Self::Critical)
        } else if (7.0..9.0).contains(&score) {
            Some(Self::High)
        } else if (4.0..7.0).contains(&score) {
            Some(Self::Medium)
        } else if (1.0..4.0).contains(&score) {
            Some(Self::Low)
        } else {
            None
        }
    }

    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }
}

/// Canonical severity choices for `aws-security-findings-timely-triage`.
pub(crate) const THREAT_SEVERITIES: &[&str] = &[
    ThreatSeverity::Critical.as_str(),
    ThreatSeverity::High.as_str(),
    ThreatSeverity::Medium.as_str(),
    ThreatSeverity::Low.as_str(),
];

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
    /// Parses one of the four canonical hyphenated resilience modes (ASCII case-insensitive).
    /// Underscore variants are rejected so each logical mode has one canonical stored form.
    pub(crate) fn parse(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        if trimmed.eq_ignore_ascii_case("cross-region") {
            Some(Self::CrossRegion)
        } else if trimmed.eq_ignore_ascii_case("cross-account") {
            Some(Self::CrossAccount)
        } else if trimmed.eq_ignore_ascii_case("cross-region-or-account") {
            Some(Self::CrossRegionOrAccount)
        } else if trimmed.eq_ignore_ascii_case("air-gapped") {
            Some(Self::AirGapped)
        } else {
            None
        }
    }

    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::CrossRegion => "cross-region",
            Self::CrossAccount => "cross-account",
            Self::CrossRegionOrAccount => "cross-region-or-account",
            Self::AirGapped => "air-gapped",
        }
    }
}

/// Canonical hyphenated resilience modes accepted for `backup_resilience_mode`.
pub(crate) const BACKUP_RESILIENCE_MODES: &[&str] = &[
    BackupResilienceMode::CrossRegion.as_str(),
    BackupResilienceMode::CrossAccount.as_str(),
    BackupResilienceMode::AirGapped.as_str(),
    BackupResilienceMode::CrossRegionOrAccount.as_str(),
];

/// Trims surrounding whitespace and folds ASCII letters to lowercase.
pub(crate) fn normalize_token(value: &str) -> String {
    value.trim().to_ascii_lowercase()
}

/// Computes elapsed seconds `now - then` with checked arithmetic. Returns `None` on overflow
/// or when `then > now` (future timestamp / clock skew, compared at full nanosecond precision),
/// so a future timestamp never silently passes an age or SLA check.
pub(crate) fn elapsed_seconds_checked(now: DateTime<Utc>, then: DateTime<Utc>) -> Option<i64> {
    if then > now {
        return None;
    }
    let delta = now.signed_duration_since(then);
    let secs = delta.num_seconds();
    (secs >= 0).then_some(secs)
}

fn exceeds_seconds_checked(
    now: DateTime<Utc>,
    then: DateTime<Utc>,
    limit_secs: i64,
) -> Option<bool> {
    if limit_secs <= 0 || then > now {
        return None;
    }
    let delta = now.signed_duration_since(then);
    let limit = chrono::Duration::try_seconds(limit_secs)?;
    Some(delta > limit)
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
    exceeds_seconds_checked(now, then, limit_hours.checked_mul(SECONDS_PER_HOUR)?)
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
    exceeds_seconds_checked(now, then, limit_days.checked_mul(SECONDS_PER_DAY)?)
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
        exceeds_hours_checked, normalize_token, s3_retention_days_checked,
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
        let subsecond_over_48h = exact_48h - chrono::Duration::nanoseconds(1);
        let future = Utc.with_ymd_and_hms(2026, 12, 6, 12, 0, 1).unwrap();
        let subsecond_future = now + chrono::Duration::nanoseconds(1);

        assert_eq!(elapsed_seconds_checked(now, now), Some(0));
        assert_eq!(elapsed_seconds_checked(now, future), None);
        assert_eq!(elapsed_seconds_checked(now, subsecond_future), None);
        assert_eq!(exceeds_hours_checked(now, exact_48h, 48), Some(false));
        assert_eq!(exceeds_hours_checked(now, over_48h, 48), Some(true));
        assert_eq!(
            exceeds_hours_checked(now, subsecond_over_48h, 48),
            Some(true)
        );
        assert_eq!(exceeds_hours_checked(now, future, 48), None);
        assert_eq!(exceeds_hours_checked(now, subsecond_future, 48), None);
        assert_eq!(exceeds_hours_checked(now, exact_48h, 0), None);
        assert_eq!(exceeds_hours_checked(now, exact_48h, -1), None);
        assert_eq!(exceeds_hours_checked(now, exact_48h, i64::MAX), None);

        let exact_14d = Utc.with_ymd_and_hms(2026, 11, 22, 12, 0, 0).unwrap();
        let over_14d = Utc.with_ymd_and_hms(2026, 11, 22, 11, 59, 59).unwrap();
        let subsecond_over_14d = exact_14d - chrono::Duration::nanoseconds(1);
        assert_eq!(exceeds_days_checked(now, exact_14d, 14), Some(false));
        assert_eq!(exceeds_days_checked(now, over_14d, 14), Some(true));
        assert_eq!(
            exceeds_days_checked(now, subsecond_over_14d, 14),
            Some(true)
        );
        assert_eq!(exceeds_days_checked(now, future, 14), None);
        assert_eq!(exceeds_days_checked(now, subsecond_future, 14), None);
        assert_eq!(exceeds_days_checked(now, exact_14d, 0), None);
        assert_eq!(exceeds_days_checked(now, exact_14d, -1), None);
        assert_eq!(exceeds_days_checked(now, exact_14d, i64::MAX), None);
    }

    #[test]
    fn normalization_trims_and_folds_case() {
        assert_eq!(normalize_token("  COMPLIANT \t "), "compliant");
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
    fn resilience_mode_accepts_canonical_hyphenated_values_and_rejects_underscores() {
        assert_eq!(
            BackupResilienceMode::parse("Cross-Region"),
            Some(BackupResilienceMode::CrossRegion)
        );
        assert_eq!(
            BackupResilienceMode::parse("CROSS-ACCOUNT"),
            Some(BackupResilienceMode::CrossAccount)
        );
        assert_eq!(
            BackupResilienceMode::parse("cross-region-or-account"),
            Some(BackupResilienceMode::CrossRegionOrAccount)
        );
        assert_eq!(
            BackupResilienceMode::parse("air-gapped"),
            Some(BackupResilienceMode::AirGapped)
        );
        assert_eq!(BackupResilienceMode::parse("cross_region"), None);
        assert_eq!(BackupResilienceMode::parse("cross_account"), None);
        assert_eq!(BackupResilienceMode::parse("air_gapped"), None);
        assert_eq!(BackupResilienceMode::parse("cross_region_or_account"), None);
        assert_eq!(BackupResilienceMode::parse("unknown"), None);
    }
}
