//! Per-workspace test settings, provider-bound validators, and offline replay judges for the
//! nineteen parameterized AWS Essential Eight and security posture rules (ten `@2` rules plus eight
//! `@1` rules).
//!
//! Every parameter has `default: None` so unset settings evaluate as `insufficient_evidence`
//! naming the parameter and this test's Settings page (except `support_date_overrides` on
//! `aws-ssm-os-version-and-eol`, `release_currency_overrides` on `aws-ssm-os-release-currency`,
//! optional allowlists such as `approved_security_contacts`, and optional mode flags documented
//! per rule). The two rules of `posture_settings` have AWS's published limits as defaults.

use std::{
    cmp::Ordering,
    collections::{BTreeMap, BTreeSet},
};

use chrono::{DateTime, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;

use super::{
    essential_eight_constants::{
        AWS_BACKUP_JOB_HISTORY_WINDOW_DAYS, AWS_BACKUP_MAX_RETENTION_DAYS,
        AWS_CLOUDWATCH_LOGS_MAX_RETENTION_DAYS, AWS_S3_OBJECT_LOCK_MAX_RETENTION_DAYS,
        BACKUP_RESILIENCE_MODES, BackupResilienceMode, THREAT_SEVERITIES, ThreatSeverity,
        exceeds_days_checked, exceeds_hours_checked, normalize_token,
    },
    posture_settings::{
        ACCESS_KEYS_PARAMS, CERTIFICATES_PARAMS, POSTURE_JUDGES, POSTURE_PARAMETER_INPUTS,
        RDS_BACKUPS_PARAMS,
    },
    rules::{
        ACCESS_KEYS_ROTATED, ACCOUNT_SECURITY_CONTACT, ACM_CERTIFICATES,
        BACKUP_PLAN_COVERAGE_AND_JOBS, BACKUP_RESTORE_TESTING, BACKUP_VAULT_ACCESS_CONTROLS,
        BACKUP_VAULT_LOCK_IMMUTABILITY, BACKUP_VAULT_SECURITY_AND_RESILIENCE,
        CLOUDTRAIL_LOG_PROTECTION, CLOUDWATCH_APP_CONTROL_EVENT_LOGGING,
        CLOUDWATCH_LOG_GROUP_PROTECTION, CLOUDWATCH_SERVER_LOG_FORWARDING_AND_ALERTS,
        INSPECTOR_SCANNING_COVERAGE, RDS_BACKUPS, S3_OBJECT_LOCK_COMPLIANCE,
        SECURITY_FINDINGS_TIMELY_TRIAGE, SSM_APP_CONTROL_COMPLIANCE, SSM_OS_RELEASE_CURRENCY,
        SSM_OS_VERSION_AND_EOL,
    },
};
use crate::{
    connector_contract::{
        Outcome,
        portable::{Judge, Judged},
    },
    lifecycle_catalog::{self, CurrencyStatus, ReleaseCurrency, SupportStatus},
    test_settings::{
        self, Bounds, Control, Kind, MAX_DAYS, Parameter, ParameterInput, RuleParameterInput,
        RuleParameters, Settings, State, Value as SettingValue,
    },
};

/// Bitmask covering all 4 actions in `BACKUP_READ_RESTORE_ACTIONS`.
pub(crate) const ALL_READ_RESTORE_MASK: u8 = 0x0F;
/// Bitmask covering all 8 actions in `BACKUP_MODIFY_DELETE_ACTIONS`.
pub(crate) const ALL_MODIFY_DELETE_MASK: u8 = 0xFF;
/// Bitmask covering all 2 actions in `BACKUP_VAULT_POLICY_ADMIN_ACTIONS`.
pub(crate) const ALL_POLICY_ADMIN_MASK: u8 = 0x03;

// ---------------------------------------------------------------------------
// Provider-documented parameter validators (no invented bounds)
// ---------------------------------------------------------------------------

/// Validates an AWS IAM principal ARN or name: 1 to 2048 characters, no whitespace or control
/// characters.
///
/// Source: https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_identifiers.html
pub(crate) fn valid_aws_iam_principal(value: &str) -> bool {
    let len = value.chars().count();
    (1..=2048).contains(&len)
        && !value
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_control())
}

/// Validates an AWS SSM `ComplianceTypeName`: 1 to 100 characters matching AWS's documented
/// pattern `^([A-Za-z0-9_\-]\w+|Custom:[a-zA-Z0-9_\-]\w+)$` (ASCII `\w` = `[A-Za-z0-9_]`).
///
/// Source: https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_PutComplianceItems.html
pub(crate) fn valid_ssm_compliance_type(value: &str) -> bool {
    if value.is_empty() || value.len() > 100 {
        return false;
    }
    let rest = value.strip_prefix("Custom:").unwrap_or(value);
    let bytes = rest.as_bytes();
    bytes.len() >= 2
        && (bytes[0].is_ascii_alphanumeric() || matches!(bytes[0], b'_' | b'-'))
        && bytes[1..]
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b == b'_')
}

/// Validates an AWS SSM State Manager association document name: 3 to 128 characters in
/// `[A-Za-z0-9_.-]` (rejects ARNs so they cannot silently fail name matching at runtime).
///
/// Source: https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_CreateDocument.html
pub(crate) fn valid_ssm_document_name(value: &str) -> bool {
    (3..=128).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

/// Validates one AWS SSM OS support-date override entry: `<PlatformName>:<PlatformVersion>=<YYYY-MM-DD>`.
pub(crate) fn valid_aws_ssm_override_entry(value: &str) -> bool {
    let Some((key, _date)) = test_settings::parse_override_entry(value) else {
        return false;
    };
    let Some((platform, version)) = key.split_once(':') else {
        return false;
    };
    !platform.is_empty() && !version.is_empty() && !version.contains(':')
}

/// Validates one AWS SSM OS release-currency override entry: `<PlatformName>:<PlatformVersion>=<latest|previous|older>`.
pub(crate) fn valid_aws_ssm_currency_override_entry(value: &str) -> bool {
    let Some((key, _currency)) = test_settings::parse_currency_override_entry(value) else {
        return false;
    };
    let Some((platform, version)) = key.split_once(':') else {
        return false;
    };
    !platform.is_empty() && !version.is_empty() && !version.contains(':')
}

/// Validates one of the four canonical hyphenated backup resilience modes (ASCII
/// case-insensitive). Underscore variants are rejected so each mode has one canonical stored form.
pub(crate) fn valid_backup_resilience_mode(value: &str) -> bool {
    value.trim() == value && BackupResilienceMode::parse(value).is_some()
}

fn valid_ssm_parameter_name(name: &str) -> bool {
    if name.is_empty() || name.len() > 1011 {
        return false;
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'/' | b'-'))
    {
        return false;
    }
    if name.contains('/')
        && (!name.starts_with('/')
            || name == "/"
            || name.ends_with('/')
            || name.contains("//")
            || name[1..].split('/').count() > 15)
    {
        return false;
    }
    let head = name.strip_prefix('/').unwrap_or(name);
    let reserved = head.len() >= 3
        && (head[..3].eq_ignore_ascii_case("aws") || head[..3].eq_ignore_ascii_case("ssm"));
    !reserved
}

/// Validates an AWS SSM Parameter Store name (1 to 1011 chars `[A-Za-z0-9_./-]`, hierarchy rules,
/// max 15 levels, cannot start with `aws` or `ssm`) or SSM parameter ARN (up to 2048 chars
/// `arn:aws...:ssm:<region>:<account>:parameter/...` whose name tail obeys the same rules).
///
/// Sources:
/// - https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_PutParameter.html
/// - https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_GetParameter.html
pub(crate) fn valid_ssm_parameter_name_or_arn(value: &str) -> bool {
    if let Some(rest) = value.strip_prefix("arn:") {
        if value.len() > 2048 {
            return false;
        }
        let mut parts = rest.splitn(5, ':');
        let (Some(partition), Some("ssm"), Some(region), Some(account), Some(resource)) = (
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
        ) else {
            return false;
        };
        let partition_ok = partition.starts_with("aws")
            && partition
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        let region_ok = !region.is_empty()
            && region
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        let account_ok = account.len() == 12 && account.bytes().all(|b| b.is_ascii_digit());
        if !partition_ok || !region_ok || !account_ok {
            return false;
        }
        let Some(after_parameter) = resource.strip_prefix("parameter") else {
            return false;
        };
        let Some(tail) = after_parameter.strip_prefix('/') else {
            return false;
        };
        if tail.is_empty() {
            return false;
        }
        let effective = if tail.contains('/') {
            after_parameter
        } else {
            tail
        };
        return valid_ssm_parameter_name(effective);
    }
    valid_ssm_parameter_name(value)
}

fn looks_like_ipv4(value: &str) -> bool {
    let mut count = 0usize;
    for part in value.split('.') {
        count += 1;
        if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
    }
    count == 4
}

/// Validates an Amazon S3 bucket name: 3 to 63 lowercase ASCII letters, digits, dots, or hyphens,
/// starting and ending with a letter or digit, with no consecutive dots and not formatted as an
/// IPv4 address.
///
/// Source: https://docs.aws.amazon.com/AmazonS3/latest/userguide/bucketnamingrules.html
pub(crate) fn valid_s3_bucket_name(value: &str) -> bool {
    let bytes = value.as_bytes();
    (3..=63).contains(&bytes.len())
        && bytes
            .first()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && bytes
            .last()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-'))
        && !value.contains("..")
        && !looks_like_ipv4(value)
}

fn valid_dns_domain(domain: &str) -> bool {
    if domain.is_empty() || domain.len() > 253 || !domain.contains('.') {
        return false;
    }
    let labels: Vec<&str> = domain.split('.').collect();
    if labels
        .last()
        .is_none_or(|tld| tld.bytes().all(|b| b.is_ascii_digit()))
    {
        return false;
    }
    labels.into_iter().all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            && !label.starts_with('-')
            && !label.ends_with('-')
    })
}

/// Validates an approved AWS Account Management `SECURITY` contact entry: either an exact email
/// address (`local@domain.tld`) or an exact domain suffix (`@domain.tld`), 1 to 254 characters
/// with no whitespace or control characters.
///
/// Source: https://docs.aws.amazon.com/accounts/latest/APIReference/API_AlternateContact.html
pub(crate) fn valid_aws_security_contact_entry(value: &str) -> bool {
    let len = value.chars().count();
    if !(1..=254).contains(&len)
        || value
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_control())
    {
        return false;
    }
    if let Some(domain) = value.strip_prefix('@') {
        return !domain.contains('@') && valid_dns_domain(domain);
    }
    let Some((local, domain)) = value.split_once('@') else {
        return false;
    };
    !local.is_empty() && !domain.contains('@') && valid_dns_domain(domain)
}

/// Whether `email` is a valid concrete email address (rejecting `@domain.tld` suffix patterns).
pub(crate) fn is_valid_contact_email(email: &str) -> bool {
    !email.starts_with('@') && valid_aws_security_contact_entry(email)
}

/// Whether a security contact email matches any exact address or `@domain.tld` suffix in
/// `allowlist` (ASCII case-insensitive). Requires a single `@` with non-empty local and domain
/// parts.
pub(crate) fn email_matches_security_contact_allowlist(email: &str, allowlist: &[String]) -> bool {
    let email_norm = email.trim().to_ascii_lowercase();
    let Some((local, domain)) = email_norm.split_once('@') else {
        return false;
    };
    if local.is_empty() || domain.is_empty() || domain.contains('@') {
        return false;
    }
    allowlist.iter().any(|entry| {
        let pattern = entry.trim().to_ascii_lowercase();
        if let Some(allowed_domain) = pattern.strip_prefix('@') {
            !allowed_domain.is_empty() && domain == allowed_domain
        } else {
            !pattern.is_empty() && email_norm == pattern
        }
    })
}

/// Validates a CloudWatch Logs group name or prefix: 1 to 512 characters matching AWS's
/// `logGroupNamePattern` `[\.\-_/#A-Za-z0-9]+`.
///
/// Source: https://docs.aws.amazon.com/AmazonCloudWatchLogs/latest/APIReference/API_CreateLogGroup.html
pub(crate) fn valid_cw_log_group_name_or_prefix(value: &str) -> bool {
    (1..=512).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'/' | b'#'))
}

/// Validates a CloudWatch Logs subscription filter destination ARN or ARN prefix ending in `*`:
/// 1 to 2048 chars, no whitespace/control chars, `arn:aws...:<service>:<region>:<account>:<resource>`.
///
/// Source: https://docs.aws.amazon.com/AmazonCloudWatchLogs/latest/APIReference/API_PutSubscriptionFilter.html
pub(crate) fn valid_siem_destination_arn_pattern(value: &str) -> bool {
    if value.is_empty()
        || value.len() > 2048
        || value
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_control() || ch == '?')
    {
        return false;
    }
    let stripped = value.strip_suffix('*').unwrap_or(value);
    if stripped.contains('*') {
        return false;
    }
    let Some(rest) = stripped.strip_prefix("arn:") else {
        return false;
    };
    let mut parts = rest.splitn(5, ':');
    let (Some(partition), Some(service), Some(region), Some(account), Some(resource)) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) else {
        return false;
    };
    let partition_ok = partition.starts_with("aws")
        && partition
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    let service_ok = !service.is_empty()
        && service
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    let region_ok = !region.is_empty()
        && !region.starts_with('-')
        && !region.ends_with('-')
        && region
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    let account_ok = account.len() == 12 && account.bytes().all(|b| b.is_ascii_digit());
    let resource_ok = !resource.is_empty() || value.ends_with('*');
    partition_ok && service_ok && region_ok && account_ok && resource_ok
}

/// Validates a CloudWatch Logs metric filter name or CloudWatch alarm name: 1 to 512 trimmed
/// UTF-8 characters with no control characters (allowing CloudWatch alarm name characters such
/// as `:` and `*`).
///
/// Sources:
/// - https://docs.aws.amazon.com/AmazonCloudWatchLogs/latest/APIReference/API_PutMetricFilter.html
/// - https://docs.aws.amazon.com/AmazonCloudWatch/latest/APIReference/API_PutMetricAlarm.html
pub(crate) fn valid_cw_filter_or_alarm_name(value: &str) -> bool {
    let len = value.chars().count();
    (1..=512).contains(&len) && value.trim() == value && !value.chars().any(char::is_control)
}

/// Validates one canonical threat severity choice (`low`, `medium`, `high`, or `critical`,
/// ASCII case-insensitive).
pub(crate) fn valid_threat_severity(value: &str) -> bool {
    value.trim() == value && ThreatSeverity::parse_label(value).is_some()
}

/// Validates an AWS Security Hub ASFF `ProductName` entry (1 to 256 chars, no control chars).
///
/// Source: https://docs.aws.amazon.com/securityhub/latest/userguide/securityhub-findings-format-syntax.html
pub(crate) fn valid_securityhub_product_name(value: &str) -> bool {
    let len = value.chars().count();
    (1..=256).contains(&len) && value.trim() == value && !value.chars().any(char::is_control)
}

// ---------------------------------------------------------------------------
// Parameter definitions (all default: None)
// ---------------------------------------------------------------------------

pub const BACKUP_ADMIN_PRINCIPALS: Parameter = Parameter {
    key: "backup_admin_principals",
    label: "Approved backup admin principals",
    description: "AWS IAM principal ARNs or names approved to read, restore, modify, or delete AWS Backup recovery points. Confirm none if zero principals are approved.",
    kind: Kind::Names,
    default: None,
    valid_name: valid_aws_iam_principal,
    name_hint: "AWS IAM principal ARN or name (1 to 2048 chars, no whitespace)",
    ignore_case: true,
};

pub const APP_CONTROL_COMPLIANCE_TYPE: Parameter = Parameter {
    key: "app_control_compliance_type",
    label: "SSM application control compliance type",
    description: "AWS Systems Manager compliance type (for example Custom:AppControl or Association) auditing OS application control.",
    kind: Kind::Label,
    default: None,
    valid_name: valid_ssm_compliance_type,
    name_hint: "SSM compliance type (1 to 100 chars, e.g. Custom:AppControl or Association)",
    ignore_case: false,
};

pub const APP_CONTROL_ASSOCIATION: Parameter = Parameter {
    key: "app_control_association",
    label: "SSM application control association",
    description: "AWS Systems Manager State Manager association document name auditing OS application control.",
    kind: Kind::Label,
    default: None,
    valid_name: valid_ssm_document_name,
    name_hint: "SSM document name (3 to 128 chars: letters, digits, _, ., -; no ARNs)",
    ignore_case: false,
};

pub const SUPPORT_DATE_OVERRIDES: Parameter = Parameter {
    key: test_settings::SUPPORT_DATE_OVERRIDES_KEY,
    label: "OS support date overrides",
    description: "Optional per-workspace end-of-support date overrides in <PlatformName>:<PlatformVersion>=<YYYY-MM-DD> form. Unset or confirmed none uses the shipped lifecycle catalog.",
    kind: Kind::Names,
    default: None,
    valid_name: valid_aws_ssm_override_entry,
    name_hint: "<PlatformName>:<PlatformVersion>=<YYYY-MM-DD> (e.g. Ubuntu:20.04=2030-04-30)",
    ignore_case: true,
};

pub const RELEASE_CURRENCY_OVERRIDES: Parameter = Parameter {
    key: test_settings::RELEASE_CURRENCY_OVERRIDES_KEY,
    label: "OS release currency overrides",
    description: "Optional per-workspace latest or previous (N / N-1) release currency overrides in <PlatformName>:<PlatformVersion>=<latest|previous|older> form. Unset or confirmed none uses the shipped lifecycle catalog.",
    kind: Kind::Names,
    default: None,
    valid_name: valid_aws_ssm_currency_override_entry,
    name_hint: "<PlatformName>:<PlatformVersion>=<latest|previous|older> (e.g. Ubuntu:22.04=older)",
    ignore_case: true,
};

pub const PLAN_BACKUP_MIN_RETENTION_DAYS: Parameter = Parameter {
    key: "backup_min_retention_days",
    label: "Minimum backup retention",
    description: "Minimum backup retention period in days required for active AWS Backup plan rules (1 to 36500 days).",
    kind: Kind::Days,
    default: None,
    valid_name: test_settings::valid_days_in_range::<1, AWS_BACKUP_MAX_RETENTION_DAYS>,
    name_hint: "1 to 36500 days (AWS Backup Lifecycle DeleteAfterDays limit)",
    ignore_case: false,
};

pub const BACKUP_MAX_JOB_AGE_DAYS: Parameter = Parameter {
    key: "backup_max_job_age_days",
    label: "Maximum backup job age",
    description: "Maximum age in days of the latest completed AWS Backup job for each protected resource (1 to 30 days).",
    kind: Kind::Days,
    default: None,
    valid_name: test_settings::valid_days_in_range::<1, AWS_BACKUP_JOB_HISTORY_WINDOW_DAYS>,
    name_hint: "1 to 30 days (AWS Backup ListBackupJobs 30-day history window)",
    ignore_case: false,
};

pub const VAULT_LOCK_BACKUP_MIN_RETENTION_DAYS: Parameter = Parameter {
    key: "backup_min_retention_days",
    label: "Minimum backup retention",
    description: "Minimum backup retention period in days enforced by AWS Backup Vault Lock (1 to 36500 days).",
    kind: Kind::Days,
    default: None,
    valid_name: test_settings::valid_days_in_range::<1, AWS_BACKUP_MAX_RETENTION_DAYS>,
    name_hint: "1 to 36500 days (AWS Backup Vault Lock MinRetentionDays limit)",
    ignore_case: false,
};

pub const RESTORE_TEST_INTERVAL_DAYS: Parameter = Parameter {
    key: "restore_test_interval_days",
    label: "Restore-testing interval",
    description: "Maximum number of days allowed since the last completed and validated AWS Backup restore job for each protected resource type.",
    kind: Kind::Days,
    default: None,
    valid_name: test_settings::valid_positive_days,
    name_hint: "positive whole number of days (1 or more)",
    ignore_case: false,
};

pub const BACKUP_RESILIENCE_MODE: Parameter = Parameter {
    key: "backup_resilience_mode",
    label: "Backup resilience mode",
    description: "Required AWS Backup copy or vault isolation mode: cross-region, cross-account, air-gapped, or cross-region-or-account.",
    kind: Kind::Label,
    default: None,
    valid_name: valid_backup_resilience_mode,
    name_hint: "cross-region, cross-account, air-gapped, or cross-region-or-account",
    ignore_case: true,
};

pub const BACKUP_REQUIRE_CMK: Parameter = Parameter {
    key: "backup_require_cmk",
    label: "Require customer-managed KMS key",
    description: "Whether every AWS Backup vault must use a customer-managed KMS key (true or false).",
    kind: Kind::Label,
    default: None,
    valid_name: test_settings::valid_bool_label,
    name_hint: "true or false",
    ignore_case: true,
};

pub const CW_APP_CONTROL_PARAMETER: Parameter = Parameter {
    key: "cw_app_control_parameter",
    label: "CloudWatch Agent SSM parameter",
    description: "AWS Systems Manager Parameter Store name or ARN holding the CloudWatch Agent application control logging configuration. A parameter ARN is read in its own Region only; a multi-Region connector uses a plain parameter name.",
    kind: Kind::Label,
    default: None,
    valid_name: valid_ssm_parameter_name_or_arn,
    name_hint: "SSM parameter name (1 to 1011 chars, e.g. /open-compliance/cw-agent-app-control) or parameter ARN",
    ignore_case: false,
};

pub const CW_APP_CONTROL_EVENT_WINDOW_HOURS: Parameter = Parameter {
    key: "cw_app_control_event_window_hours",
    label: "Application control event window (hours)",
    description: "Lookback window in whole hours used to verify recent application control events in CloudWatch Logs.",
    kind: Kind::Label,
    default: None,
    valid_name: test_settings::valid_positive_hours,
    name_hint: "positive whole number of hours (e.g. 24)",
    ignore_case: false,
};

pub const S3_BACKUP_BUCKETS: Parameter = Parameter {
    key: "s3_backup_buckets",
    label: "S3 backup buckets",
    description: "Amazon S3 bucket names storing backups that must enforce Object Lock in COMPLIANCE mode. Confirm none if no S3 buckets store backups.",
    kind: Kind::Names,
    default: None,
    valid_name: valid_s3_bucket_name,
    name_hint: "Amazon S3 bucket name (3 to 63 lowercase letters, digits, dots, or hyphens)",
    ignore_case: false,
};

pub const S3_OBJECT_LOCK_MIN_RETENTION_DAYS: Parameter = Parameter {
    key: "s3_object_lock_min_retention_days",
    label: "Minimum S3 Object Lock retention",
    description: "Minimum S3 Object Lock COMPLIANCE default retention period in days required on every configured S3 backup bucket (1 to 36500 days).",
    kind: Kind::Days,
    default: None,
    valid_name: test_settings::valid_days_in_range::<1, AWS_S3_OBJECT_LOCK_MAX_RETENTION_DAYS>,
    name_hint: "1 to 36500 days (S3 Object Lock DefaultRetention limit)",
    ignore_case: false,
};

pub(crate) const APPROVED_SECURITY_CONTACTS: Parameter = Parameter {
    key: "approved_security_contacts",
    label: "Approved security contacts",
    description: "Optional allowlist of exact email addresses or @domain.tld patterns that the AWS Account Management SECURITY alternate contact email must match. Leave unset or confirm none to accept any populated SECURITY contact.",
    kind: Kind::Names,
    default: None,
    valid_name: valid_aws_security_contact_entry,
    name_hint: "exact email address (user@domain.tld) or domain suffix (@domain.tld), 1 to 254 chars",
    ignore_case: true,
};

pub(crate) const CLOUDTRAIL_APPROVED_LOG_ADMIN_PRINCIPALS: Parameter = Parameter {
    key: "approved_log_admin_principals",
    label: "Approved log admin principals",
    description: "AWS IAM principal ARNs or names approved to modify or delete CloudTrail trails or CloudTrail S3 log bucket protection. Confirm none if zero principals are approved.",
    kind: Kind::Names,
    default: None,
    valid_name: valid_aws_iam_principal,
    name_hint: "AWS IAM principal ARN or name (1 to 2048 chars, no whitespace)",
    ignore_case: true,
};

pub(crate) const CLOUDTRAIL_MIN_RETENTION_DAYS: Parameter = Parameter {
    key: "min_retention_days",
    label: "Minimum CloudTrail log retention",
    description: "Minimum S3 Object Lock COMPLIANCE default retention period in days required on every active CloudTrail log bucket (1 to 36500 days).",
    kind: Kind::Days,
    default: None,
    valid_name: test_settings::valid_days_in_range::<1, AWS_S3_OBJECT_LOCK_MAX_RETENTION_DAYS>,
    name_hint: "1 to 36500 days (S3 Object Lock DefaultRetention limit)",
    ignore_case: false,
};

pub(crate) const CW_SECURITY_LOG_GROUP_PREFIXES: Parameter = Parameter {
    key: "security_log_group_prefixes",
    label: "Security log group prefixes",
    description: "CloudWatch Logs group names or prefixes to evaluate alongside CloudTrail-linked log groups. Leave unset or confirm none to evaluate CloudTrail-linked log groups only.",
    kind: Kind::Names,
    default: None,
    valid_name: valid_cw_log_group_name_or_prefix,
    name_hint: "CloudWatch log group name or prefix (1 to 512 chars: letters, digits, ., -, _, /, #)",
    ignore_case: false,
};

pub(crate) const CW_LOG_GROUP_MIN_RETENTION_DAYS: Parameter = Parameter {
    key: "min_retention_days",
    label: "Minimum CloudWatch log retention",
    description: "Minimum retention period in days required for in-scope security CloudWatch log groups (1 to 3653 days).",
    kind: Kind::Days,
    default: None,
    valid_name: test_settings::valid_days_in_range::<1, AWS_CLOUDWATCH_LOGS_MAX_RETENTION_DAYS>,
    name_hint: "1 to 3653 days (CloudWatch Logs retentionInDays limit)",
    ignore_case: false,
};

pub(crate) const CW_LOG_GROUP_ALLOW_NEVER_EXPIRE: Parameter = Parameter {
    key: "allow_never_expire",
    label: "Allow never-expire retention",
    description: "Whether CloudWatch log groups with no retention policy set (Never Expire) satisfy the minimum retention requirement (true or false).",
    kind: Kind::Label,
    default: None,
    valid_name: test_settings::valid_bool_label,
    name_hint: "true or false",
    ignore_case: true,
};

pub(crate) const CW_APPROVED_LOG_ADMIN_PRINCIPALS: Parameter = Parameter {
    key: "approved_log_admin_principals",
    label: "Approved log admin principals",
    description: "AWS IAM principal ARNs or names approved to delete CloudWatch log groups or lower their retention or deletion protection. Confirm none if zero principals are approved.",
    kind: Kind::Names,
    default: None,
    valid_name: valid_aws_iam_principal,
    name_hint: "AWS IAM principal ARN or name (1 to 2048 chars, no whitespace)",
    ignore_case: true,
};

pub(crate) const SERVER_LOG_GROUPS: Parameter = Parameter {
    key: "server_log_groups",
    label: "Server log groups",
    description: "CloudWatch log group names or prefixes receiving central server OS and application logs. Confirm none only if zero EC2 servers run in this account.",
    kind: Kind::Names,
    default: None,
    valid_name: valid_cw_log_group_name_or_prefix,
    name_hint: "CloudWatch log group name or prefix (1 to 512 chars: letters, digits, ., -, _, /, #)",
    ignore_case: false,
};

pub(crate) const SIEM_DESTINATION_ARNS: Parameter = Parameter {
    key: "siem_destination_arns",
    label: "SIEM subscription destination ARNs",
    description: "Approved CloudWatch Logs subscription filter destination ARNs (or ARN prefixes ending with *) forwarding server logs to a SIEM or central log pipeline. Confirm none if relying on metric-filter alarms instead.",
    kind: Kind::Names,
    default: None,
    valid_name: valid_siem_destination_arn_pattern,
    name_hint: "AWS ARN or prefix ending with * (1 to 2048 chars, e.g. arn:aws:firehose:us-east-1:111122223333:deliverystream/siem*)",
    ignore_case: false,
};

pub(crate) const REQUIRED_METRIC_FILTER_ALARMS: Parameter = Parameter {
    key: "required_metric_filter_alarms",
    label: "Required metric filter or alarm names",
    description: "CloudWatch Logs metric filter names or CloudWatch alarm names that must be active with actions enabled on each server log group. Confirm none if relying on SIEM subscription forwarding instead.",
    kind: Kind::Names,
    default: None,
    valid_name: valid_cw_filter_or_alarm_name,
    name_hint: "CloudWatch metric filter or alarm name (1 to 512 chars, no control characters)",
    ignore_case: false,
};

pub(crate) const VERIFY_SSM_MANAGE_AGENT: Parameter = Parameter {
    key: "verify_ssm_manage_agent",
    label: "Verify SSM CloudWatch Agent association",
    description: "Whether Regions with running EC2 servers must have an active SSM State Manager association for AmazonCloudWatch-ManageAgent (true or false). Leave unset to verify by default.",
    kind: Kind::Label,
    default: None,
    valid_name: test_settings::valid_bool_label,
    name_hint: "true or false",
    ignore_case: true,
};

pub(crate) const REQUIRE_EC2_HYBRID_DISCOVERY: Parameter = Parameter {
    key: "require_ec2_hybrid_discovery",
    label: "Require EC2 hybrid discovery",
    description: "Whether Amazon Inspector EC2 scanning must use EC2_HYBRID automatic agentless and agent discovery even when all running EC2 instances are covered (true or false). Leave unset or false to fail EC2_SSM_AGENT_BASED only when running EC2 instances are uncovered.",
    kind: Kind::Label,
    default: None,
    valid_name: test_settings::valid_bool_label,
    name_hint: "true or false",
    ignore_case: true,
};

pub(crate) const TRIAGE_MIN_SEVERITY: Parameter = Parameter {
    key: "min_severity",
    label: "Minimum finding severity",
    description: "Lowest threat finding severity band evaluated against triage SLAs: low, medium, high, or critical.",
    kind: Kind::Label,
    default: None,
    valid_name: valid_threat_severity,
    name_hint: "low, medium, high, or critical",
    ignore_case: true,
};

pub(crate) const CRITICAL_TRIAGE_SLA_HOURS: Parameter = Parameter {
    key: "critical_triage_sla_hours",
    label: "Critical finding triage SLA (hours)",
    description: "Maximum age in whole hours an un-triaged Critical threat finding (GuardDuty 9.0-10.0 or Security Hub CRITICAL) may remain open.",
    kind: Kind::Label,
    default: None,
    valid_name: test_settings::valid_positive_hours,
    name_hint: "positive whole number of hours (e.g. 4)",
    ignore_case: false,
};

pub(crate) const HIGH_TRIAGE_SLA_HOURS: Parameter = Parameter {
    key: "high_triage_sla_hours",
    label: "High finding triage SLA (hours)",
    description: "Maximum age in whole hours an un-triaged High threat finding (GuardDuty 7.0-8.9 or Security Hub HIGH) may remain open.",
    kind: Kind::Label,
    default: None,
    valid_name: test_settings::valid_positive_hours,
    name_hint: "positive whole number of hours (e.g. 24)",
    ignore_case: false,
};

pub(crate) const MEDIUM_TRIAGE_SLA_HOURS: Parameter = Parameter {
    key: "medium_triage_sla_hours",
    label: "Medium finding triage SLA (hours)",
    description: "Maximum age in whole hours an un-triaged Medium threat finding (GuardDuty 4.0-6.9 or Security Hub MEDIUM) may remain open.",
    kind: Kind::Label,
    default: None,
    valid_name: test_settings::valid_positive_hours,
    name_hint: "positive whole number of hours (e.g. 72)",
    ignore_case: false,
};

pub(crate) const LOW_TRIAGE_SLA_HOURS: Parameter = Parameter {
    key: "low_triage_sla_hours",
    label: "Low finding triage SLA (hours)",
    description: "Maximum age in whole hours an un-triaged Low threat finding (GuardDuty 1.0-3.9 or Security Hub LOW) may remain open.",
    kind: Kind::Label,
    default: None,
    valid_name: test_settings::valid_positive_hours,
    name_hint: "positive whole number of hours (e.g. 168)",
    ignore_case: false,
};

pub(crate) const SECURITYHUB_THREAT_PRODUCTS: Parameter = Parameter {
    key: "securityhub_threat_products",
    label: "Security Hub threat product names",
    description: "Optional exact, case-sensitive Security Hub ProductName values included as threat detectors, up to 20 entries (for example GuardDuty, Inspector, Macie). Leave unset or confirm none to evaluate all non-posture Security Hub threat findings.",
    kind: Kind::Names,
    default: None,
    valid_name: valid_securityhub_product_name,
    name_hint: "Exact case-sensitive Security Hub ProductName (1 to 256 chars, max 20 entries, e.g. GuardDuty, Inspector, Macie)",
    ignore_case: false,
};

pub const BACKUP_VAULT_ACCESS_PARAMS: RuleParameters = RuleParameters {
    rule_id: BACKUP_VAULT_ACCESS_CONTROLS.id,
    parameters: &[BACKUP_ADMIN_PRINCIPALS],
};

pub const SSM_APP_CONTROL_PARAMS: RuleParameters = RuleParameters {
    rule_id: SSM_APP_CONTROL_COMPLIANCE.id,
    parameters: &[APP_CONTROL_COMPLIANCE_TYPE, APP_CONTROL_ASSOCIATION],
};

pub const SSM_OS_EOL_PARAMS: RuleParameters = RuleParameters {
    rule_id: SSM_OS_VERSION_AND_EOL.id,
    parameters: &[SUPPORT_DATE_OVERRIDES],
};

pub const SSM_OS_CURRENCY_PARAMS: RuleParameters = RuleParameters {
    rule_id: SSM_OS_RELEASE_CURRENCY.id,
    parameters: &[RELEASE_CURRENCY_OVERRIDES],
};

pub const BACKUP_PLAN_COVERAGE_PARAMS: RuleParameters = RuleParameters {
    rule_id: BACKUP_PLAN_COVERAGE_AND_JOBS.id,
    parameters: &[PLAN_BACKUP_MIN_RETENTION_DAYS, BACKUP_MAX_JOB_AGE_DAYS],
};

pub const BACKUP_VAULT_LOCK_PARAMS: RuleParameters = RuleParameters {
    rule_id: BACKUP_VAULT_LOCK_IMMUTABILITY.id,
    parameters: &[VAULT_LOCK_BACKUP_MIN_RETENTION_DAYS],
};

pub const BACKUP_RESTORE_TESTING_PARAMS: RuleParameters = RuleParameters {
    rule_id: BACKUP_RESTORE_TESTING.id,
    parameters: &[RESTORE_TEST_INTERVAL_DAYS],
};

pub const BACKUP_VAULT_RESILIENCE_PARAMS: RuleParameters = RuleParameters {
    rule_id: BACKUP_VAULT_SECURITY_AND_RESILIENCE.id,
    parameters: &[BACKUP_RESILIENCE_MODE, BACKUP_REQUIRE_CMK],
};

pub const CW_APP_CONTROL_PARAMS: RuleParameters = RuleParameters {
    rule_id: CLOUDWATCH_APP_CONTROL_EVENT_LOGGING.id,
    parameters: &[CW_APP_CONTROL_PARAMETER, CW_APP_CONTROL_EVENT_WINDOW_HOURS],
};

pub const S3_OBJECT_LOCK_PARAMS: RuleParameters = RuleParameters {
    rule_id: S3_OBJECT_LOCK_COMPLIANCE.id,
    parameters: &[S3_BACKUP_BUCKETS, S3_OBJECT_LOCK_MIN_RETENTION_DAYS],
};

pub(crate) const ACCOUNT_SECURITY_CONTACT_PARAMS: RuleParameters = RuleParameters {
    rule_id: ACCOUNT_SECURITY_CONTACT.id,
    parameters: &[APPROVED_SECURITY_CONTACTS],
};

pub(crate) const CLOUDTRAIL_LOG_PROTECTION_PARAMS: RuleParameters = RuleParameters {
    rule_id: CLOUDTRAIL_LOG_PROTECTION.id,
    parameters: &[
        CLOUDTRAIL_APPROVED_LOG_ADMIN_PRINCIPALS,
        CLOUDTRAIL_MIN_RETENTION_DAYS,
    ],
};

pub(crate) const CW_LOG_GROUP_PROTECTION_PARAMS: RuleParameters = RuleParameters {
    rule_id: CLOUDWATCH_LOG_GROUP_PROTECTION.id,
    parameters: &[
        CW_SECURITY_LOG_GROUP_PREFIXES,
        CW_LOG_GROUP_MIN_RETENTION_DAYS,
        CW_LOG_GROUP_ALLOW_NEVER_EXPIRE,
        CW_APPROVED_LOG_ADMIN_PRINCIPALS,
    ],
};

pub(crate) const CW_SERVER_LOG_FORWARDING_PARAMS: RuleParameters = RuleParameters {
    rule_id: CLOUDWATCH_SERVER_LOG_FORWARDING_AND_ALERTS.id,
    parameters: &[
        SERVER_LOG_GROUPS,
        SIEM_DESTINATION_ARNS,
        REQUIRED_METRIC_FILTER_ALARMS,
        VERIFY_SSM_MANAGE_AGENT,
    ],
};

pub(crate) const INSPECTOR_SCANNING_COVERAGE_PARAMS: RuleParameters = RuleParameters {
    rule_id: INSPECTOR_SCANNING_COVERAGE.id,
    parameters: &[REQUIRE_EC2_HYBRID_DISCOVERY],
};

pub(crate) const SECURITY_FINDINGS_TRIAGE_PARAMS: RuleParameters = RuleParameters {
    rule_id: SECURITY_FINDINGS_TIMELY_TRIAGE.id,
    parameters: &[
        TRIAGE_MIN_SEVERITY,
        CRITICAL_TRIAGE_SLA_HOURS,
        HIGH_TRIAGE_SLA_HOURS,
        MEDIUM_TRIAGE_SLA_HOURS,
        LOW_TRIAGE_SLA_HOURS,
        SECURITYHUB_THREAT_PRODUCTS,
    ],
};

/// Parameter definitions for all nineteen parameterized AWS rules.
pub const PARAMETERS: [RuleParameters; 19] = [
    BACKUP_VAULT_ACCESS_PARAMS,
    INSPECTOR_SCANNING_COVERAGE_PARAMS,
    SSM_APP_CONTROL_PARAMS,
    SSM_OS_EOL_PARAMS,
    SSM_OS_CURRENCY_PARAMS,
    BACKUP_PLAN_COVERAGE_PARAMS,
    BACKUP_VAULT_LOCK_PARAMS,
    BACKUP_RESTORE_TESTING_PARAMS,
    BACKUP_VAULT_RESILIENCE_PARAMS,
    CW_APP_CONTROL_PARAMS,
    S3_OBJECT_LOCK_PARAMS,
    ACCOUNT_SECURITY_CONTACT_PARAMS,
    CLOUDTRAIL_LOG_PROTECTION_PARAMS,
    CW_LOG_GROUP_PROTECTION_PARAMS,
    CW_SERVER_LOG_FORWARDING_PARAMS,
    SECURITY_FINDINGS_TRIAGE_PARAMS,
    RDS_BACKUPS_PARAMS,
    ACCESS_KEYS_PARAMS,
    CERTIFICATES_PARAMS,
];

/// Input control metadata, provider-documented numeric bounds, and allowed options for
/// parameterized AWS settings whose controls extend [`ParameterInput::default_for`].
pub const PARAMETER_INPUTS: &[RuleParameterInput] = &[
    POSTURE_PARAMETER_INPUTS[0],
    POSTURE_PARAMETER_INPUTS[1],
    POSTURE_PARAMETER_INPUTS[2],
    RuleParameterInput {
        rule_id: INSPECTOR_SCANNING_COVERAGE.id,
        key: REQUIRE_EC2_HYBRID_DISCOVERY.key,
        input: ParameterInput {
            control: Control::Boolean,
            bounds: None,
            options: &[],
        },
    },
    RuleParameterInput {
        rule_id: SSM_OS_VERSION_AND_EOL.id,
        key: SUPPORT_DATE_OVERRIDES.key,
        input: ParameterInput {
            control: Control::SupportDateOverrides,
            bounds: None,
            options: &[],
        },
    },
    RuleParameterInput {
        rule_id: BACKUP_PLAN_COVERAGE_AND_JOBS.id,
        key: PLAN_BACKUP_MIN_RETENTION_DAYS.key,
        input: ParameterInput {
            control: Control::Days,
            bounds: Some(Bounds {
                min: 1,
                max: Some(AWS_BACKUP_MAX_RETENTION_DAYS as u32),
            }),
            options: &[],
        },
    },
    RuleParameterInput {
        rule_id: BACKUP_PLAN_COVERAGE_AND_JOBS.id,
        key: BACKUP_MAX_JOB_AGE_DAYS.key,
        input: ParameterInput {
            control: Control::Days,
            bounds: Some(Bounds {
                min: 1,
                max: Some(AWS_BACKUP_JOB_HISTORY_WINDOW_DAYS as u32),
            }),
            options: &[],
        },
    },
    RuleParameterInput {
        rule_id: BACKUP_VAULT_LOCK_IMMUTABILITY.id,
        key: VAULT_LOCK_BACKUP_MIN_RETENTION_DAYS.key,
        input: ParameterInput {
            control: Control::Days,
            bounds: Some(Bounds {
                min: 1,
                max: Some(AWS_BACKUP_MAX_RETENTION_DAYS as u32),
            }),
            options: &[],
        },
    },
    RuleParameterInput {
        rule_id: BACKUP_RESTORE_TESTING.id,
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
        rule_id: BACKUP_VAULT_SECURITY_AND_RESILIENCE.id,
        key: BACKUP_RESILIENCE_MODE.key,
        input: ParameterInput {
            control: Control::Choice,
            bounds: None,
            options: BACKUP_RESILIENCE_MODES,
        },
    },
    RuleParameterInput {
        rule_id: BACKUP_VAULT_SECURITY_AND_RESILIENCE.id,
        key: BACKUP_REQUIRE_CMK.key,
        input: ParameterInput {
            control: Control::Boolean,
            bounds: None,
            options: &[],
        },
    },
    RuleParameterInput {
        rule_id: CLOUDWATCH_APP_CONTROL_EVENT_LOGGING.id,
        key: CW_APP_CONTROL_EVENT_WINDOW_HOURS.key,
        input: ParameterInput {
            control: Control::Hours,
            bounds: Some(Bounds { min: 1, max: None }),
            options: &[],
        },
    },
    RuleParameterInput {
        rule_id: S3_OBJECT_LOCK_COMPLIANCE.id,
        key: S3_OBJECT_LOCK_MIN_RETENTION_DAYS.key,
        input: ParameterInput {
            control: Control::Days,
            bounds: Some(Bounds {
                min: 1,
                max: Some(AWS_S3_OBJECT_LOCK_MAX_RETENTION_DAYS as u32),
            }),
            options: &[],
        },
    },
    RuleParameterInput {
        rule_id: CLOUDTRAIL_LOG_PROTECTION.id,
        key: CLOUDTRAIL_MIN_RETENTION_DAYS.key,
        input: ParameterInput {
            control: Control::Days,
            bounds: Some(Bounds {
                min: 1,
                max: Some(AWS_S3_OBJECT_LOCK_MAX_RETENTION_DAYS as u32),
            }),
            options: &[],
        },
    },
    RuleParameterInput {
        rule_id: CLOUDWATCH_LOG_GROUP_PROTECTION.id,
        key: CW_LOG_GROUP_MIN_RETENTION_DAYS.key,
        input: ParameterInput {
            control: Control::Days,
            bounds: Some(Bounds {
                min: 1,
                max: Some(AWS_CLOUDWATCH_LOGS_MAX_RETENTION_DAYS as u32),
            }),
            options: &[],
        },
    },
    RuleParameterInput {
        rule_id: CLOUDWATCH_LOG_GROUP_PROTECTION.id,
        key: CW_LOG_GROUP_ALLOW_NEVER_EXPIRE.key,
        input: ParameterInput {
            control: Control::Boolean,
            bounds: None,
            options: &[],
        },
    },
    RuleParameterInput {
        rule_id: CLOUDWATCH_SERVER_LOG_FORWARDING_AND_ALERTS.id,
        key: VERIFY_SSM_MANAGE_AGENT.key,
        input: ParameterInput {
            control: Control::Boolean,
            bounds: None,
            options: &[],
        },
    },
    RuleParameterInput {
        rule_id: SECURITY_FINDINGS_TIMELY_TRIAGE.id,
        key: TRIAGE_MIN_SEVERITY.key,
        input: ParameterInput {
            control: Control::Choice,
            bounds: None,
            options: THREAT_SEVERITIES,
        },
    },
    RuleParameterInput {
        rule_id: SECURITY_FINDINGS_TIMELY_TRIAGE.id,
        key: CRITICAL_TRIAGE_SLA_HOURS.key,
        input: ParameterInput {
            control: Control::Hours,
            bounds: Some(Bounds { min: 1, max: None }),
            options: &[],
        },
    },
    RuleParameterInput {
        rule_id: SECURITY_FINDINGS_TIMELY_TRIAGE.id,
        key: HIGH_TRIAGE_SLA_HOURS.key,
        input: ParameterInput {
            control: Control::Hours,
            bounds: Some(Bounds { min: 1, max: None }),
            options: &[],
        },
    },
    RuleParameterInput {
        rule_id: SECURITY_FINDINGS_TIMELY_TRIAGE.id,
        key: MEDIUM_TRIAGE_SLA_HOURS.key,
        input: ParameterInput {
            control: Control::Hours,
            bounds: Some(Bounds { min: 1, max: None }),
            options: &[],
        },
    },
    RuleParameterInput {
        rule_id: SECURITY_FINDINGS_TIMELY_TRIAGE.id,
        key: LOW_TRIAGE_SLA_HOURS.key,
        input: ParameterInput {
            control: Control::Hours,
            bounds: Some(Bounds { min: 1, max: None }),
            options: &[],
        },
    },
];

/// Offline replay judges for all nineteen judged AWS rules.
pub const JUDGES: [Judge; 19] = [
    Judge {
        rule_id: BACKUP_VAULT_ACCESS_CONTROLS.id,
        rule_version: BACKUP_VAULT_ACCESS_CONTROLS.version,
        judge: judge_backup_vault_access,
    },
    Judge {
        rule_id: INSPECTOR_SCANNING_COVERAGE.id,
        rule_version: INSPECTOR_SCANNING_COVERAGE.version,
        judge: judge_inspector_scanning_coverage,
    },
    Judge {
        rule_id: SSM_APP_CONTROL_COMPLIANCE.id,
        rule_version: SSM_APP_CONTROL_COMPLIANCE.version,
        judge: judge_ssm_app_control,
    },
    Judge {
        rule_id: SSM_OS_VERSION_AND_EOL.id,
        rule_version: SSM_OS_VERSION_AND_EOL.version,
        judge: judge_ssm_os_eol,
    },
    Judge {
        rule_id: SSM_OS_RELEASE_CURRENCY.id,
        rule_version: SSM_OS_RELEASE_CURRENCY.version,
        judge: judge_ssm_os_currency,
    },
    Judge {
        rule_id: BACKUP_PLAN_COVERAGE_AND_JOBS.id,
        rule_version: BACKUP_PLAN_COVERAGE_AND_JOBS.version,
        judge: judge_backup_plan_coverage,
    },
    Judge {
        rule_id: BACKUP_VAULT_LOCK_IMMUTABILITY.id,
        rule_version: BACKUP_VAULT_LOCK_IMMUTABILITY.version,
        judge: judge_backup_vault_lock,
    },
    Judge {
        rule_id: BACKUP_RESTORE_TESTING.id,
        rule_version: BACKUP_RESTORE_TESTING.version,
        judge: judge_backup_restore_testing,
    },
    Judge {
        rule_id: BACKUP_VAULT_SECURITY_AND_RESILIENCE.id,
        rule_version: BACKUP_VAULT_SECURITY_AND_RESILIENCE.version,
        judge: judge_backup_vault_resilience,
    },
    Judge {
        rule_id: CLOUDWATCH_APP_CONTROL_EVENT_LOGGING.id,
        rule_version: CLOUDWATCH_APP_CONTROL_EVENT_LOGGING.version,
        judge: judge_cw_app_control,
    },
    Judge {
        rule_id: S3_OBJECT_LOCK_COMPLIANCE.id,
        rule_version: S3_OBJECT_LOCK_COMPLIANCE.version,
        judge: judge_s3_object_lock,
    },
    Judge {
        rule_id: ACCOUNT_SECURITY_CONTACT.id,
        rule_version: ACCOUNT_SECURITY_CONTACT.version,
        judge: judge_account_security_contact,
    },
    Judge {
        rule_id: CLOUDTRAIL_LOG_PROTECTION.id,
        rule_version: CLOUDTRAIL_LOG_PROTECTION.version,
        judge: judge_cloudtrail_log_protection,
    },
    Judge {
        rule_id: CLOUDWATCH_LOG_GROUP_PROTECTION.id,
        rule_version: CLOUDWATCH_LOG_GROUP_PROTECTION.version,
        judge: judge_cw_log_group_protection,
    },
    Judge {
        rule_id: CLOUDWATCH_SERVER_LOG_FORWARDING_AND_ALERTS.id,
        rule_version: CLOUDWATCH_SERVER_LOG_FORWARDING_AND_ALERTS.version,
        judge: judge_cw_server_logs,
    },
    Judge {
        rule_id: SECURITY_FINDINGS_TIMELY_TRIAGE.id,
        rule_version: SECURITY_FINDINGS_TIMELY_TRIAGE.version,
        judge: judge_security_findings_triage,
    },
    POSTURE_JUDGES[0],
    POSTURE_JUDGES[1],
    POSTURE_JUDGES[2],
];

// ---------------------------------------------------------------------------
// Resolved per-run workspace settings
// ---------------------------------------------------------------------------

/// Resolved per-workspace test settings for all nineteen parameterized AWS rules.
#[derive(Clone, Debug)]
pub(crate) struct EssentialEightSettings {
    pub(crate) backup_vault_access: Settings,
    pub(crate) inspector_scanning_coverage: Settings,
    pub(crate) ssm_app_control: Settings,
    pub(crate) ssm_os_eol: Settings,
    pub(crate) ssm_os_currency: Settings,
    pub(crate) backup_plan_coverage: Settings,
    pub(crate) backup_vault_lock: Settings,
    pub(crate) backup_restore_testing: Settings,
    pub(crate) backup_vault_resilience: Settings,
    pub(crate) cw_app_control_logging: Settings,
    pub(crate) s3_object_lock: Settings,
    pub(crate) account_security_contact: Settings,
    pub(crate) cloudtrail_log_protection: Settings,
    pub(crate) cw_log_group_protection: Settings,
    pub(crate) cw_server_log_forwarding: Settings,
    pub(crate) security_findings_triage: Settings,
    pub(crate) rds_backups: Settings,
    pub(crate) access_key_age: Settings,
    pub(crate) certificate_expiry: Settings,
}

impl EssentialEightSettings {
    /// All parameters unset, as in a workspace that has not configured any settings yet.
    #[cfg(test)]
    pub(crate) fn defaults() -> Self {
        Self {
            backup_vault_access: Settings::defaults(BACKUP_VAULT_ACCESS_PARAMS.parameters),
            inspector_scanning_coverage: Settings::defaults(
                INSPECTOR_SCANNING_COVERAGE_PARAMS.parameters,
            ),
            ssm_app_control: Settings::defaults(SSM_APP_CONTROL_PARAMS.parameters),
            ssm_os_eol: Settings::defaults(SSM_OS_EOL_PARAMS.parameters),
            ssm_os_currency: Settings::defaults(SSM_OS_CURRENCY_PARAMS.parameters),
            backup_plan_coverage: Settings::defaults(BACKUP_PLAN_COVERAGE_PARAMS.parameters),
            backup_vault_lock: Settings::defaults(BACKUP_VAULT_LOCK_PARAMS.parameters),
            backup_restore_testing: Settings::defaults(BACKUP_RESTORE_TESTING_PARAMS.parameters),
            backup_vault_resilience: Settings::defaults(BACKUP_VAULT_RESILIENCE_PARAMS.parameters),
            cw_app_control_logging: Settings::defaults(CW_APP_CONTROL_PARAMS.parameters),
            s3_object_lock: Settings::defaults(S3_OBJECT_LOCK_PARAMS.parameters),
            account_security_contact: Settings::defaults(
                ACCOUNT_SECURITY_CONTACT_PARAMS.parameters,
            ),
            cloudtrail_log_protection: Settings::defaults(
                CLOUDTRAIL_LOG_PROTECTION_PARAMS.parameters,
            ),
            cw_log_group_protection: Settings::defaults(CW_LOG_GROUP_PROTECTION_PARAMS.parameters),
            cw_server_log_forwarding: Settings::defaults(
                CW_SERVER_LOG_FORWARDING_PARAMS.parameters,
            ),
            security_findings_triage: Settings::defaults(
                SECURITY_FINDINGS_TRIAGE_PARAMS.parameters,
            ),
            rds_backups: Settings::defaults(RDS_BACKUPS_PARAMS.parameters),
            access_key_age: Settings::defaults(ACCESS_KEYS_PARAMS.parameters),
            certificate_expiry: Settings::defaults(CERTIFICATES_PARAMS.parameters),
        }
    }

    /// Loads stored test settings for all nineteen parameterized AWS rules from Postgres in one
    /// pass before network collection starts.
    pub(crate) async fn resolve(
        connection: &mut PgConnection,
        workspace: &str,
    ) -> Result<Self, sqlx::Error> {
        Ok(Self {
            backup_vault_access: test_settings::resolve(
                &mut *connection,
                workspace,
                &BACKUP_VAULT_ACCESS_PARAMS,
            )
            .await?,
            inspector_scanning_coverage: test_settings::resolve(
                &mut *connection,
                workspace,
                &INSPECTOR_SCANNING_COVERAGE_PARAMS,
            )
            .await?,
            ssm_app_control: test_settings::resolve(
                &mut *connection,
                workspace,
                &SSM_APP_CONTROL_PARAMS,
            )
            .await?,
            ssm_os_eol: test_settings::resolve(&mut *connection, workspace, &SSM_OS_EOL_PARAMS)
                .await?,
            ssm_os_currency: test_settings::resolve(
                &mut *connection,
                workspace,
                &SSM_OS_CURRENCY_PARAMS,
            )
            .await?,
            backup_plan_coverage: test_settings::resolve(
                &mut *connection,
                workspace,
                &BACKUP_PLAN_COVERAGE_PARAMS,
            )
            .await?,
            backup_vault_lock: test_settings::resolve(
                &mut *connection,
                workspace,
                &BACKUP_VAULT_LOCK_PARAMS,
            )
            .await?,
            backup_restore_testing: test_settings::resolve(
                &mut *connection,
                workspace,
                &BACKUP_RESTORE_TESTING_PARAMS,
            )
            .await?,
            backup_vault_resilience: test_settings::resolve(
                &mut *connection,
                workspace,
                &BACKUP_VAULT_RESILIENCE_PARAMS,
            )
            .await?,
            cw_app_control_logging: test_settings::resolve(
                &mut *connection,
                workspace,
                &CW_APP_CONTROL_PARAMS,
            )
            .await?,
            s3_object_lock: test_settings::resolve(
                &mut *connection,
                workspace,
                &S3_OBJECT_LOCK_PARAMS,
            )
            .await?,
            account_security_contact: test_settings::resolve(
                &mut *connection,
                workspace,
                &ACCOUNT_SECURITY_CONTACT_PARAMS,
            )
            .await?,
            cloudtrail_log_protection: test_settings::resolve(
                &mut *connection,
                workspace,
                &CLOUDTRAIL_LOG_PROTECTION_PARAMS,
            )
            .await?,
            cw_log_group_protection: test_settings::resolve(
                &mut *connection,
                workspace,
                &CW_LOG_GROUP_PROTECTION_PARAMS,
            )
            .await?,
            cw_server_log_forwarding: test_settings::resolve(
                &mut *connection,
                workspace,
                &CW_SERVER_LOG_FORWARDING_PARAMS,
            )
            .await?,
            security_findings_triage: test_settings::resolve(
                &mut *connection,
                workspace,
                &SECURITY_FINDINGS_TRIAGE_PARAMS,
            )
            .await?,
            rds_backups: test_settings::resolve(&mut *connection, workspace, &RDS_BACKUPS_PARAMS)
                .await?,
            access_key_age: test_settings::resolve(
                &mut *connection,
                workspace,
                &ACCESS_KEYS_PARAMS,
            )
            .await?,
            certificate_expiry: test_settings::resolve(
                &mut *connection,
                workspace,
                &CERTIFICATES_PARAMS,
            )
            .await?,
        })
    }

    /// Returns the resolved [`Settings`] for `rule_id` if it is one of the nineteen judged AWS
    /// rules.
    pub(crate) fn for_rule(&self, rule_id: &str) -> Option<&Settings> {
        match rule_id {
            id if id == BACKUP_VAULT_ACCESS_CONTROLS.id => Some(&self.backup_vault_access),
            id if id == INSPECTOR_SCANNING_COVERAGE.id => Some(&self.inspector_scanning_coverage),
            id if id == SSM_APP_CONTROL_COMPLIANCE.id => Some(&self.ssm_app_control),
            id if id == SSM_OS_VERSION_AND_EOL.id => Some(&self.ssm_os_eol),
            id if id == SSM_OS_RELEASE_CURRENCY.id => Some(&self.ssm_os_currency),
            id if id == BACKUP_PLAN_COVERAGE_AND_JOBS.id => Some(&self.backup_plan_coverage),
            id if id == BACKUP_VAULT_LOCK_IMMUTABILITY.id => Some(&self.backup_vault_lock),
            id if id == BACKUP_RESTORE_TESTING.id => Some(&self.backup_restore_testing),
            id if id == BACKUP_VAULT_SECURITY_AND_RESILIENCE.id => {
                Some(&self.backup_vault_resilience)
            }
            id if id == CLOUDWATCH_APP_CONTROL_EVENT_LOGGING.id => {
                Some(&self.cw_app_control_logging)
            }
            id if id == S3_OBJECT_LOCK_COMPLIANCE.id => Some(&self.s3_object_lock),
            id if id == ACCOUNT_SECURITY_CONTACT.id => Some(&self.account_security_contact),
            id if id == CLOUDTRAIL_LOG_PROTECTION.id => Some(&self.cloudtrail_log_protection),
            id if id == CLOUDWATCH_LOG_GROUP_PROTECTION.id => Some(&self.cw_log_group_protection),
            id if id == CLOUDWATCH_SERVER_LOG_FORWARDING_AND_ALERTS.id => {
                Some(&self.cw_server_log_forwarding)
            }
            id if id == SECURITY_FINDINGS_TIMELY_TRIAGE.id => Some(&self.security_findings_triage),
            id if id == RDS_BACKUPS.id => Some(&self.rds_backups),
            id if id == ACCESS_KEYS_ROTATED.id => Some(&self.access_key_age),
            id if id == ACM_CERTIFICATES.id => Some(&self.certificate_expiry),
            _ => None,
        }
    }

    #[cfg(test)]
    pub(crate) fn with_backup_admin_principals(mut self, principals: &[&str]) -> Self {
        self.backup_vault_access = self.backup_vault_access.with_for(
            BACKUP_VAULT_ACCESS_PARAMS.parameters,
            BACKUP_ADMIN_PRINCIPALS.key,
            SettingValue::Names {
                names: principals.iter().map(|s| (*s).to_owned()).collect(),
            },
        );
        self
    }

    #[cfg(test)]
    pub(crate) fn with_app_control_compliance_type(mut self, value: &str) -> Self {
        self.ssm_app_control = self.ssm_app_control.with_for(
            SSM_APP_CONTROL_PARAMS.parameters,
            APP_CONTROL_COMPLIANCE_TYPE.key,
            SettingValue::Label {
                label: value.to_owned(),
            },
        );
        self
    }

    #[cfg(test)]
    pub(crate) fn with_app_control_association(mut self, value: &str) -> Self {
        self.ssm_app_control = self.ssm_app_control.with_for(
            SSM_APP_CONTROL_PARAMS.parameters,
            APP_CONTROL_ASSOCIATION.key,
            SettingValue::Label {
                label: value.to_owned(),
            },
        );
        self
    }

    #[cfg(test)]
    pub(crate) fn with_plan_min_retention_days(mut self, days: u16) -> Self {
        self.backup_plan_coverage = self.backup_plan_coverage.with_for(
            BACKUP_PLAN_COVERAGE_PARAMS.parameters,
            PLAN_BACKUP_MIN_RETENTION_DAYS.key,
            SettingValue::Days { days },
        );
        self
    }

    #[cfg(test)]
    pub(crate) fn with_backup_max_job_age_days(mut self, days: u16) -> Self {
        self.backup_plan_coverage = self.backup_plan_coverage.with_for(
            BACKUP_PLAN_COVERAGE_PARAMS.parameters,
            BACKUP_MAX_JOB_AGE_DAYS.key,
            SettingValue::Days { days },
        );
        self
    }

    #[cfg(test)]
    pub(crate) fn with_vault_lock_min_retention_days(mut self, days: u16) -> Self {
        self.backup_vault_lock = self.backup_vault_lock.with_for(
            BACKUP_VAULT_LOCK_PARAMS.parameters,
            VAULT_LOCK_BACKUP_MIN_RETENTION_DAYS.key,
            SettingValue::Days { days },
        );
        self
    }

    #[cfg(test)]
    pub(crate) fn with_restore_test_interval_days(mut self, days: u16) -> Self {
        self.backup_restore_testing = self.backup_restore_testing.with_for(
            BACKUP_RESTORE_TESTING_PARAMS.parameters,
            RESTORE_TEST_INTERVAL_DAYS.key,
            SettingValue::Days { days },
        );
        self
    }

    #[cfg(test)]
    pub(crate) fn with_backup_resilience_mode(mut self, mode: &str) -> Self {
        self.backup_vault_resilience = self.backup_vault_resilience.with_for(
            BACKUP_VAULT_RESILIENCE_PARAMS.parameters,
            BACKUP_RESILIENCE_MODE.key,
            SettingValue::Label {
                label: mode.to_owned(),
            },
        );
        self
    }

    #[cfg(test)]
    pub(crate) fn with_backup_require_cmk(mut self, require: bool) -> Self {
        self.backup_vault_resilience = self.backup_vault_resilience.with_for(
            BACKUP_VAULT_RESILIENCE_PARAMS.parameters,
            BACKUP_REQUIRE_CMK.key,
            SettingValue::Label {
                label: if require { "true" } else { "false" }.to_owned(),
            },
        );
        self
    }

    #[cfg(test)]
    pub(crate) fn with_cw_app_control_parameter(mut self, parameter: &str) -> Self {
        self.cw_app_control_logging = self.cw_app_control_logging.with_for(
            CW_APP_CONTROL_PARAMS.parameters,
            CW_APP_CONTROL_PARAMETER.key,
            SettingValue::Label {
                label: parameter.to_owned(),
            },
        );
        self
    }

    #[cfg(test)]
    pub(crate) fn with_cw_app_control_event_window_hours(mut self, hours: u32) -> Self {
        self.cw_app_control_logging = self.cw_app_control_logging.with_for(
            CW_APP_CONTROL_PARAMS.parameters,
            CW_APP_CONTROL_EVENT_WINDOW_HOURS.key,
            SettingValue::Label {
                label: hours.to_string(),
            },
        );
        self
    }

    #[cfg(test)]
    pub(crate) fn with_s3_backup_buckets(mut self, buckets: &[&str]) -> Self {
        self.s3_object_lock = self.s3_object_lock.with_for(
            S3_OBJECT_LOCK_PARAMS.parameters,
            S3_BACKUP_BUCKETS.key,
            SettingValue::Names {
                names: buckets.iter().map(|s| (*s).to_owned()).collect(),
            },
        );
        self
    }

    #[cfg(test)]
    pub(crate) fn with_s3_object_lock_min_retention_days(mut self, days: u16) -> Self {
        self.s3_object_lock = self.s3_object_lock.with_for(
            S3_OBJECT_LOCK_PARAMS.parameters,
            S3_OBJECT_LOCK_MIN_RETENTION_DAYS.key,
            SettingValue::Days { days },
        );
        self
    }

    #[cfg(test)]
    pub(crate) fn with_cloudtrail_log_admin_principals(mut self, principals: &[&str]) -> Self {
        self.cloudtrail_log_protection = self.cloudtrail_log_protection.with_for(
            CLOUDTRAIL_LOG_PROTECTION_PARAMS.parameters,
            CLOUDTRAIL_APPROVED_LOG_ADMIN_PRINCIPALS.key,
            SettingValue::Names {
                names: principals.iter().map(|s| (*s).to_owned()).collect(),
            },
        );
        self
    }

    #[cfg(test)]
    pub(crate) fn with_cloudtrail_min_retention_days(mut self, days: u16) -> Self {
        self.cloudtrail_log_protection = self.cloudtrail_log_protection.with_for(
            CLOUDTRAIL_LOG_PROTECTION_PARAMS.parameters,
            CLOUDTRAIL_MIN_RETENTION_DAYS.key,
            SettingValue::Days { days },
        );
        self
    }

    #[cfg(test)]
    pub(crate) fn with_cw_security_log_group_prefixes(mut self, prefixes: &[&str]) -> Self {
        self.cw_log_group_protection = self.cw_log_group_protection.with_for(
            CW_LOG_GROUP_PROTECTION_PARAMS.parameters,
            CW_SECURITY_LOG_GROUP_PREFIXES.key,
            SettingValue::Names {
                names: prefixes.iter().map(|s| (*s).to_owned()).collect(),
            },
        );
        self
    }

    #[cfg(test)]
    pub(crate) fn with_cw_log_group_min_retention_days(mut self, days: u16) -> Self {
        self.cw_log_group_protection = self.cw_log_group_protection.with_for(
            CW_LOG_GROUP_PROTECTION_PARAMS.parameters,
            CW_LOG_GROUP_MIN_RETENTION_DAYS.key,
            SettingValue::Days { days },
        );
        self
    }

    #[cfg(test)]
    pub(crate) fn with_cw_log_group_allow_never_expire(mut self, allow: bool) -> Self {
        self.cw_log_group_protection = self.cw_log_group_protection.with_for(
            CW_LOG_GROUP_PROTECTION_PARAMS.parameters,
            CW_LOG_GROUP_ALLOW_NEVER_EXPIRE.key,
            SettingValue::Label {
                label: if allow { "true" } else { "false" }.to_owned(),
            },
        );
        self
    }

    #[cfg(test)]
    pub(crate) fn with_cw_log_admin_principals(mut self, principals: &[&str]) -> Self {
        self.cw_log_group_protection = self.cw_log_group_protection.with_for(
            CW_LOG_GROUP_PROTECTION_PARAMS.parameters,
            CW_APPROVED_LOG_ADMIN_PRINCIPALS.key,
            SettingValue::Names {
                names: principals.iter().map(|s| (*s).to_owned()).collect(),
            },
        );
        self
    }

    #[cfg(test)]
    pub(crate) fn with_server_log_groups(mut self, groups: &[&str]) -> Self {
        self.cw_server_log_forwarding = self.cw_server_log_forwarding.with_for(
            CW_SERVER_LOG_FORWARDING_PARAMS.parameters,
            SERVER_LOG_GROUPS.key,
            SettingValue::Names {
                names: groups.iter().map(|s| (*s).to_owned()).collect(),
            },
        );
        self
    }

    #[cfg(test)]
    pub(crate) fn with_no_server_log_groups(mut self) -> Self {
        self.cw_server_log_forwarding = self.cw_server_log_forwarding.with_for(
            CW_SERVER_LOG_FORWARDING_PARAMS.parameters,
            SERVER_LOG_GROUPS.key,
            SettingValue::Names { names: Vec::new() },
        );
        self
    }

    #[cfg(test)]
    pub(crate) fn with_siem_destination_arns(mut self, arns: &[&str]) -> Self {
        self.cw_server_log_forwarding = self.cw_server_log_forwarding.with_for(
            CW_SERVER_LOG_FORWARDING_PARAMS.parameters,
            SIEM_DESTINATION_ARNS.key,
            SettingValue::Names {
                names: arns.iter().map(|s| (*s).to_owned()).collect(),
            },
        );
        self
    }

    #[cfg(test)]
    pub(crate) fn with_required_metric_filter_alarms(mut self, names: &[&str]) -> Self {
        self.cw_server_log_forwarding = self.cw_server_log_forwarding.with_for(
            CW_SERVER_LOG_FORWARDING_PARAMS.parameters,
            REQUIRED_METRIC_FILTER_ALARMS.key,
            SettingValue::Names {
                names: names.iter().map(|s| (*s).to_owned()).collect(),
            },
        );
        self
    }

    #[cfg(test)]
    pub(crate) fn with_require_ec2_hybrid_discovery(mut self, require: bool) -> Self {
        self.inspector_scanning_coverage = self.inspector_scanning_coverage.with_for(
            INSPECTOR_SCANNING_COVERAGE_PARAMS.parameters,
            REQUIRE_EC2_HYBRID_DISCOVERY.key,
            SettingValue::Label {
                label: if require { "true" } else { "false" }.to_owned(),
            },
        );
        self
    }

    #[cfg(test)]
    pub(crate) fn with_triage_min_severity(mut self, severity: &str) -> Self {
        self.security_findings_triage = self.security_findings_triage.with_for(
            SECURITY_FINDINGS_TRIAGE_PARAMS.parameters,
            TRIAGE_MIN_SEVERITY.key,
            SettingValue::Label {
                label: severity.to_owned(),
            },
        );
        self
    }

    #[cfg(test)]
    pub(crate) fn with_critical_triage_sla_hours(mut self, hours: u32) -> Self {
        self.security_findings_triage = self.security_findings_triage.with_for(
            SECURITY_FINDINGS_TRIAGE_PARAMS.parameters,
            CRITICAL_TRIAGE_SLA_HOURS.key,
            SettingValue::Label {
                label: hours.to_string(),
            },
        );
        self
    }

    #[cfg(test)]
    pub(crate) fn with_high_triage_sla_hours(mut self, hours: u32) -> Self {
        self.security_findings_triage = self.security_findings_triage.with_for(
            SECURITY_FINDINGS_TRIAGE_PARAMS.parameters,
            HIGH_TRIAGE_SLA_HOURS.key,
            SettingValue::Label {
                label: hours.to_string(),
            },
        );
        self
    }

    #[cfg(test)]
    pub(crate) fn with_medium_triage_sla_hours(mut self, hours: u32) -> Self {
        self.security_findings_triage = self.security_findings_triage.with_for(
            SECURITY_FINDINGS_TRIAGE_PARAMS.parameters,
            MEDIUM_TRIAGE_SLA_HOURS.key,
            SettingValue::Label {
                label: hours.to_string(),
            },
        );
        self
    }

    #[cfg(test)]
    pub(crate) fn with_low_triage_sla_hours(mut self, hours: u32) -> Self {
        self.security_findings_triage = self.security_findings_triage.with_for(
            SECURITY_FINDINGS_TRIAGE_PARAMS.parameters,
            LOW_TRIAGE_SLA_HOURS.key,
            SettingValue::Label {
                label: hours.to_string(),
            },
        );
        self
    }

    #[cfg(test)]
    pub(crate) fn with_securityhub_threat_products(mut self, names: &[&str]) -> Self {
        self.security_findings_triage = self.security_findings_triage.with_for(
            SECURITY_FINDINGS_TRIAGE_PARAMS.parameters,
            SECURITYHUB_THREAT_PRODUCTS.key,
            SettingValue::Names {
                names: names.iter().map(|name| (*name).to_owned()).collect(),
            },
        );
        self
    }
}

/// Builds the serialized `Unreadable` judged payload for any of the nineteen judged AWS rules
/// (ten `@2` rules and nine `@1` rules) when the account or a required top-level listing could not
/// be read.
pub(crate) fn unreadable_judged(rule_id: &str, call: &str) -> Option<serde_json::Value> {
    let is_judged = PARAMETERS.iter().any(|p| p.rule_id == rule_id);
    if !is_judged {
        return None;
    }
    let call_name = if call.is_empty() { "AWS API" } else { call };
    Some(serde_json::json!({
        "kind": "unreadable",
        "call": call_name,
    }))
}

/// Shared envelope for every judged AWS rule (ten `@2` rules and nine `@1` rules) so unreadable /
/// timeout records replay cleanly to `Outcome::InsufficientEvidence` while evaluated records
/// verify all judged invariants.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum JudgedPayload<T> {
    Unreadable { call: String },
    Evaluated(T),
}

pub(crate) fn to_judged_value<T: Serialize>(inputs: T) -> serde_json::Value {
    serde_json::to_value(JudgedPayload::Evaluated(inputs))
        .expect("judged payload serializes to JSON")
}

fn is_zero(n: &usize) -> bool {
    *n == 0
}

// ---------------------------------------------------------------------------
// Shared principal & override matching helpers (used by both live eval & Judge)
// ---------------------------------------------------------------------------

/// Whether `entry` (an approved IAM ARN) identifies `arn_kind` (`"user"` or `"role"`) named
/// `name_norm` in `account_id`.
pub(crate) fn iam_arn_matches_principal(
    entry: &str,
    account_id: &str,
    arn_kind: &str,
    name_norm: &str,
) -> bool {
    let Some(rest) = entry.strip_prefix("arn:") else {
        return false;
    };
    let mut parts = rest.splitn(5, ':');
    let (Some(partition), Some("iam"), Some(""), Some(arn_account), Some(resource)) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) else {
        return false;
    };
    if !partition.starts_with("aws") || arn_account != account_id {
        return false;
    }
    let Some(path_and_name) = resource.strip_prefix(&format!("{arn_kind}/")) else {
        return false;
    };
    path_and_name == name_norm || path_and_name.ends_with(&format!("/{name_norm}"))
}

/// Whether an IAM user or role (`kind` in `{"user", "role"}`, lowercased `name_norm`) in
/// `account_id` belongs to `approved`.
pub(crate) fn iam_principal_is_approved(
    kind: &str,
    name_norm: &str,
    account_id: &str,
    approved: &BTreeSet<String>,
) -> bool {
    let kind_and_name = format!("{kind}/{name_norm}");
    approved.contains(name_norm)
        || approved.contains(&kind_and_name)
        || approved
            .iter()
            .any(|entry| iam_arn_matches_principal(entry, account_id, kind, name_norm))
}

/// Whether a principal ARN or identifier appearing in a vault resource policy belongs to
/// `approved`. Shorthand entries (`name`, `user/name`, `role/name`) approve only matching
/// same-account IAM user/role ARNs and never approve cross-account ARNs, account `:root`
/// principals, wildcards, or policy variables.
pub(crate) fn vault_principal_is_approved(
    raw: &str,
    account_id: &str,
    approved: &BTreeSet<String>,
) -> bool {
    let norm = normalize_token(raw);
    if norm.is_empty() || norm == "*" || norm.contains(['*', '?']) || norm.contains("${") {
        return false;
    }
    if approved.contains(&norm) {
        return true;
    }
    let Some(rest) = norm.strip_prefix("arn:") else {
        return false;
    };
    let mut parts = rest.splitn(5, ':');
    let (Some(partition), Some("iam"), Some(""), Some(arn_account), Some(resource)) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) else {
        return false;
    };
    if !partition.starts_with("aws") || arn_account != account_id {
        return false;
    }
    let (kind, path_and_name) = if let Some(rest) = resource.strip_prefix("user/") {
        ("user", rest)
    } else if let Some(rest) = resource.strip_prefix("role/") {
        ("role", rest)
    } else {
        return false;
    };
    let name_norm = path_and_name.rsplit('/').next().unwrap_or(path_and_name);
    if name_norm.is_empty() {
        return false;
    }
    approved.contains(name_norm) || approved.contains(&format!("{kind}/{name_norm}"))
}

fn non_aws_principal_is_approved(raw: &str, approved: &BTreeSet<String>) -> bool {
    let norm = normalize_token(raw);
    !norm.is_empty()
        && norm != "*"
        && !norm.contains(['*', '?'])
        && !norm.contains("${")
        && approved.contains(&norm)
}

fn version_prefix_matches(observed: &str, prefix: &str) -> bool {
    observed == prefix
        || (observed.len() > prefix.len()
            && observed.starts_with(prefix)
            && matches!(observed.as_bytes()[prefix.len()], b'.' | b'-'))
}

fn find_ssm_platform_override<T: Copy>(
    overrides: &BTreeMap<String, T>,
    normalized_platform: &str,
    normalized_version: &str,
) -> Option<T> {
    let exact_key = format!("{normalized_platform}:{normalized_version}");
    if let Some(&value) = overrides.get(&exact_key) {
        return Some(value);
    }
    let mut best: Option<(usize, T)> = None;
    for (raw_key, &value) in overrides {
        let Some((plat, prefix)) = raw_key.split_once(':') else {
            continue;
        };
        let norm_plat = lifecycle_catalog::normalize_identifier(plat);
        let norm_prefix = lifecycle_catalog::normalize_identifier(prefix);
        if norm_plat == normalized_platform
            && !norm_prefix.is_empty()
            && version_prefix_matches(normalized_version, &norm_prefix)
            && best
                .as_ref()
                .is_none_or(|(len, _)| norm_prefix.len() > *len)
        {
            best = Some((norm_prefix.len(), value));
        }
    }
    best.map(|(_, value)| value)
}

// ---------------------------------------------------------------------------
// 1. aws-backup-vault-access-controls@2
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct RecordedIamBackupHolder {
    pub(crate) kind: String,
    pub(crate) name: String,
    pub(crate) read_restore: bool,
    pub(crate) modify_delete: bool,
    pub(crate) vault_policy_admin: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum RecordedAllowPrincipal {
    Any,
    Aws { value: String },
    Other { value: String },
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct RecordedVaultAllow {
    pub(crate) principals: Vec<RecordedAllowPrincipal>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) narrowing_arn_sets: Vec<Vec<String>>,
    #[serde(default)]
    pub(crate) has_unjudged_condition: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct RecordedVaultDeny {
    pub(crate) read_vault_mask: u8,
    pub(crate) read_rp_mask: u8,
    pub(crate) modify_vault_mask: u8,
    pub(crate) modify_rp_mask: u8,
    pub(crate) policy_admin_vault_mask: u8,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) exempt_arns: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct RecordedBackupVaultAccess {
    pub(crate) policy_read: bool,
    pub(crate) public_exposure: bool,
    pub(crate) unjudged: bool,
    pub(crate) air_gapped_available: bool,
    pub(crate) locked_compliance: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) lock_date: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) allow_statements: Vec<RecordedVaultAllow>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) deny_statements: Vec<RecordedVaultDeny>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct BackupVaultAccessInputs {
    /// Every listing finished and none of what this test checks exists, so it does not apply.
    /// Absent on runs recorded before this field existed.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) none_exist: bool,
    pub(crate) account_id: String,
    pub(crate) region_count: usize,
    pub(crate) any_region_list_error: bool,
    pub(crate) iam_read: bool,
    pub(crate) any_iam_policy_unread: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) iam_holders: Vec<RecordedIamBackupHolder>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) vaults: Vec<RecordedBackupVaultAccess>,
}

impl BackupVaultAccessInputs {
    fn consistent(&self) -> bool {
        if self.none_exist
            && (self.region_count == 0
                || self.any_region_list_error
                || !self.iam_read
                || self.any_iam_policy_unread
                || !self.vaults.is_empty())
        {
            return false;
        }
        if self.account_id.len() != 12 || !self.account_id.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        if !self.iam_read && (!self.iam_holders.is_empty() || self.any_iam_policy_unread) {
            return false;
        }
        for holder in &self.iam_holders {
            if !matches!(holder.kind.as_str(), "user" | "role")
                || holder.name.is_empty()
                || !(holder.read_restore || holder.modify_delete || holder.vault_policy_admin)
            {
                return false;
            }
        }
        for vault in &self.vaults {
            if !vault.policy_read
                && (!vault.allow_statements.is_empty() || !vault.deny_statements.is_empty())
            {
                return false;
            }
            if vault.lock_date.is_some() && !vault.locked_compliance {
                return false;
            }
            for deny in &vault.deny_statements {
                if deny.read_vault_mask > ALL_READ_RESTORE_MASK
                    || deny.read_rp_mask > ALL_READ_RESTORE_MASK
                    || deny.policy_admin_vault_mask > ALL_POLICY_ADMIN_MASK
                {
                    return false;
                }
            }
        }
        true
    }
}

fn backup_vault_access_outcome(
    inputs: &BackupVaultAccessInputs,
    settings: &Settings,
    finished_at: DateTime<Utc>,
) -> Outcome {
    if inputs.none_exist {
        return Outcome::NotApplicable;
    }
    let any_public = inputs.vaults.iter().any(|v| v.public_exposure);
    let Some(approved_list) = settings.names(BACKUP_ADMIN_PRINCIPALS.key) else {
        return if any_public {
            Outcome::Failed
        } else {
            Outcome::InsufficientEvidence
        };
    };

    let approved: BTreeSet<String> = approved_list
        .into_iter()
        .map(|p| normalize_token(&p))
        .filter(|p| !p.is_empty())
        .collect();

    let mut non_approved_read = false;
    let mut non_approved_modify = false;
    let mut non_approved_policy_admin = false;
    if inputs.iam_read {
        for holder in &inputs.iam_holders {
            if iam_principal_is_approved(&holder.kind, &holder.name, &inputs.account_id, &approved)
            {
                continue;
            }
            non_approved_read |= holder.read_restore;
            non_approved_modify |= holder.modify_delete;
            non_approved_policy_admin |= holder.vault_policy_admin;
        }
    }

    let mut any_fail = any_public;
    let mut any_unproven =
        inputs.region_count == 0 || inputs.any_region_list_error || inputs.vaults.is_empty();
    if !inputs.iam_read || inputs.any_iam_policy_unread {
        any_unproven = true;
    }

    for vault in &inputs.vaults {
        if vault.unjudged || !vault.policy_read {
            any_unproven = true;
        }
        if !vault.policy_read {
            continue;
        }
        for allow in &vault.allow_statements {
            let has_unapproved = allow.principals.iter().any(|p| match p {
                RecordedAllowPrincipal::Any => true,
                RecordedAllowPrincipal::Aws { value } => {
                    !vault_principal_is_approved(value, &inputs.account_id, &approved)
                }
                RecordedAllowPrincipal::Other { value } => {
                    !non_aws_principal_is_approved(value, &approved)
                }
            });
            if !has_unapproved {
                continue;
            }
            let narrowed_to_approved = allow.narrowing_arn_sets.iter().any(|set| {
                !set.is_empty()
                    && set
                        .iter()
                        .all(|arn| vault_principal_is_approved(arn, &inputs.account_id, &approved))
            });
            if narrowed_to_approved {
                continue;
            }
            if allow.has_unjudged_condition {
                any_unproven = true;
            } else {
                any_fail = true;
            }
        }
        if !inputs.iam_read {
            continue;
        }
        let mut denied_read_vault = 0u8;
        let mut denied_read_rp = 0u8;
        let mut denied_modify_vault = 0u8;
        let mut denied_modify_rp = 0u8;
        let mut denied_policy_admin_vault = 0u8;
        for deny in &vault.deny_statements {
            let safe = deny
                .exempt_arns
                .iter()
                .all(|arn| vault_principal_is_approved(arn, &inputs.account_id, &approved));
            if !safe {
                continue;
            }
            denied_read_vault |= deny.read_vault_mask;
            denied_read_rp |= deny.read_rp_mask;
            denied_modify_vault |= deny.modify_vault_mask;
            denied_modify_rp |= deny.modify_rp_mask;
            denied_policy_admin_vault |= deny.policy_admin_vault_mask;
        }
        let denies_read =
            denied_read_vault == ALL_READ_RESTORE_MASK && denied_read_rp == ALL_READ_RESTORE_MASK;
        let denies_modify = denied_modify_vault == ALL_MODIFY_DELETE_MASK
            && denied_modify_rp == ALL_MODIFY_DELETE_MASK;
        let denies_policy_admin = denied_policy_admin_vault == ALL_POLICY_ADMIN_MASK;

        let immutable = vault.air_gapped_available
            || (vault.locked_compliance && vault.lock_date.is_some_and(|d| d <= finished_at));
        if non_approved_read && !denies_read {
            any_fail = true;
        }
        if non_approved_modify
            && ((!immutable && !denies_modify)
                || (immutable && non_approved_policy_admin && !denies_policy_admin))
        {
            any_fail = true;
        }
    }

    if any_fail {
        Outcome::Failed
    } else if any_unproven {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    }
}

fn judge_backup_vault_access(judged: &Judged<'_>) -> Option<Outcome> {
    if !judged
        .settings
        .conforms(BACKUP_VAULT_ACCESS_PARAMS.parameters)
    {
        return None;
    }
    match serde_json::from_value::<JudgedPayload<BackupVaultAccessInputs>>(judged.judged.clone())
        .ok()?
    {
        JudgedPayload::Unreadable { call } => {
            (!call.is_empty()).then_some(Outcome::InsufficientEvidence)
        }
        JudgedPayload::Evaluated(inputs) => inputs
            .consistent()
            .then(|| backup_vault_access_outcome(&inputs, &judged.settings, judged.finished_at)),
    }
}

// ---------------------------------------------------------------------------
// 2. aws-ssm-app-control-compliance@2
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct SsmAppControlInputs {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) queried_compliance_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) queried_association: Option<String>,
    pub(crate) region_count: usize,
    pub(crate) regions_with_gaps: usize,
    pub(crate) unenrolled_or_offline_servers: usize,
    pub(crate) association_failures: usize,
    pub(crate) association_unproven: usize,
    pub(crate) server_failures: usize,
    pub(crate) server_unproven: usize,
    /// Every selected Region was read in full and runs no EC2 or SSM-managed server, so the test
    /// does not apply. Left out when false, so records written before this field replay unchanged.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) no_servers: bool,
}

impl SsmAppControlInputs {
    fn consistent(&self, settings: &Settings) -> bool {
        let ct = settings.label(APP_CONTROL_COMPLIANCE_TYPE.key);
        let assoc = settings.label(APP_CONTROL_ASSOCIATION.key);
        let missing_config = (ct.is_none() && assoc.is_none())
            || (ct
                .as_deref()
                .is_some_and(|v| v.eq_ignore_ascii_case("association"))
                && assoc.is_none());
        if missing_config {
            return self.queried_compliance_type.is_none()
                && self.queried_association.is_none()
                && self.region_count == 0
                && self.regions_with_gaps == 0
                && self.unenrolled_or_offline_servers == 0
                && self.association_failures == 0
                && self.association_unproven == 0
                && self.server_failures == 0
                && self.server_unproven == 0
                && !self.no_servers;
        }
        if self.no_servers
            && (self.region_count == 0
                || self.regions_with_gaps > 0
                || self.unenrolled_or_offline_servers > 0
                || self.association_failures > 0
                || self.association_unproven > 0
                || self.server_failures > 0
                || self.server_unproven > 0)
        {
            return false;
        }
        let expected_ct = ct.unwrap_or_else(|| "Association".to_owned());
        self.queried_compliance_type.as_deref() == Some(expected_ct.as_str())
            && self.queried_association == assoc
            && self.regions_with_gaps <= self.region_count
    }
}

fn judge_ssm_app_control(judged: &Judged<'_>) -> Option<Outcome> {
    if !judged.settings.conforms(SSM_APP_CONTROL_PARAMS.parameters) {
        return None;
    }
    match serde_json::from_value::<JudgedPayload<SsmAppControlInputs>>(judged.judged.clone())
        .ok()?
    {
        JudgedPayload::Unreadable { call } => {
            (!call.is_empty()).then_some(Outcome::InsufficientEvidence)
        }
        JudgedPayload::Evaluated(inputs) => {
            if !inputs.consistent(&judged.settings) {
                return None;
            }
            if inputs.queried_compliance_type.is_none() {
                return Some(Outcome::InsufficientEvidence);
            }
            if inputs.no_servers {
                return Some(Outcome::NotApplicable);
            }
            Some(
                if inputs.association_failures > 0 || inputs.server_failures > 0 {
                    Outcome::Failed
                } else if inputs.region_count == 0
                    || inputs.regions_with_gaps > 0
                    || inputs.unenrolled_or_offline_servers > 0
                    || inputs.association_unproven > 0
                    || inputs.server_unproven > 0
                {
                    Outcome::InsufficientEvidence
                } else {
                    Outcome::Passed
                },
            )
        }
    }
}

// ---------------------------------------------------------------------------
// 3. aws-ssm-os-version-and-eol@2 (IAN-442 lifecycle catalog + overrides)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct RecordedSsmOs {
    pub(crate) platform: String,
    pub(crate) version: String,
    pub(crate) server_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) entry_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) catalog_end_of_support_date: Option<NaiveDate>,
    #[serde(default)]
    pub(crate) no_published_end_date: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct SsmOsEolInputs {
    pub(crate) catalog_version: String,
    /// Every selected Region was read in full and runs no EC2 or SSM-managed server, so the test
    /// does not apply. Left out when false, so records written before this field replay unchanged.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) no_servers: bool,
    pub(crate) region_count: usize,
    pub(crate) regions_with_gaps: usize,
    pub(crate) unenrolled_or_offline_servers: usize,
    pub(crate) missing_os_fields: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) observed_os: Vec<RecordedSsmOs>,
}

impl SsmOsEolInputs {
    fn consistent(&self) -> bool {
        if self.catalog_version.is_empty() || self.regions_with_gaps > self.region_count {
            return false;
        }
        if self.no_servers
            && (self.region_count == 0
                || self.regions_with_gaps > 0
                || self.unenrolled_or_offline_servers > 0
                || self.missing_os_fields > 0
                || !self.observed_os.is_empty())
        {
            return false;
        }
        for obs in &self.observed_os {
            if obs.platform.is_empty()
                || obs.version.is_empty()
                || obs.platform != lifecycle_catalog::normalize_identifier(&obs.platform)
                || obs.version != lifecycle_catalog::normalize_identifier(&obs.version)
                || obs.server_count == 0
            {
                return false;
            }
            match &obs.entry_id {
                Some(id) => {
                    if id.is_empty()
                        || obs.catalog_end_of_support_date.is_some() == obs.no_published_end_date
                    {
                        return false;
                    }
                }
                None => {
                    if obs.catalog_end_of_support_date.is_some() || obs.no_published_end_date {
                        return false;
                    }
                }
            }
        }
        self.observed_os.windows(2).all(|pair| {
            (&pair[0].platform, &pair[0].version) < (&pair[1].platform, &pair[1].version)
        })
    }
}

fn ssm_os_eol_outcome(
    inputs: &SsmOsEolInputs,
    settings: &Settings,
    finished_at: DateTime<Utc>,
) -> Outcome {
    if inputs.no_servers {
        return Outcome::NotApplicable;
    }
    let run_date = finished_at.date_naive();
    let overrides = test_settings::parse_override_entries(settings, SUPPORT_DATE_OVERRIDES.key);
    let mut any_unsupported = false;
    let mut any_indeterminate = false;

    for obs in &inputs.observed_os {
        let status = if let Some(override_date) =
            find_ssm_platform_override(&overrides, &obs.platform, &obs.version)
        {
            lifecycle_catalog::status_for_date(override_date, run_date)
        } else if let Some(catalog_date) = obs.catalog_end_of_support_date {
            lifecycle_catalog::status_for_date(catalog_date, run_date)
        } else if obs.no_published_end_date {
            SupportStatus::NoPublishedEndDate
        } else {
            SupportStatus::Unknown
        };
        match status {
            SupportStatus::Supported => {}
            SupportStatus::Unsupported => any_unsupported = true,
            SupportStatus::NoPublishedEndDate | SupportStatus::Unknown => {
                any_indeterminate = true;
            }
        }
    }

    if any_unsupported {
        Outcome::Failed
    } else if inputs.region_count == 0
        || inputs.regions_with_gaps > 0
        || inputs.unenrolled_or_offline_servers > 0
        || inputs.missing_os_fields > 0
        || any_indeterminate
    {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    }
}

fn judge_ssm_os_eol(judged: &Judged<'_>) -> Option<Outcome> {
    if !judged.settings.conforms(SSM_OS_EOL_PARAMS.parameters) {
        return None;
    }
    match serde_json::from_value::<JudgedPayload<SsmOsEolInputs>>(judged.judged.clone()).ok()? {
        JudgedPayload::Unreadable { call } => {
            (!call.is_empty()).then_some(Outcome::InsufficientEvidence)
        }
        JudgedPayload::Evaluated(inputs) => inputs
            .consistent()
            .then(|| ssm_os_eol_outcome(&inputs, &judged.settings, judged.finished_at)),
    }
}

// ---------------------------------------------------------------------------
// 3b. aws-ssm-os-release-currency@1 (ISM-1407 N / N-1 OS release currency)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct RecordedSsmOsCurrency {
    pub(crate) platform: String,
    pub(crate) version: String,
    pub(crate) server_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) entry_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) catalog_release_currency: Option<ReleaseCurrency>,
    #[serde(default)]
    pub(crate) no_published_currency_rule: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct SsmOsCurrencyInputs {
    pub(crate) catalog_version: String,
    /// Every selected Region was read in full and runs no EC2 or SSM-managed server, so the test
    /// does not apply. Left out when false, so records written before this field replay unchanged.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) no_servers: bool,
    pub(crate) region_count: usize,
    pub(crate) regions_with_gaps: usize,
    pub(crate) unenrolled_or_offline_servers: usize,
    pub(crate) missing_os_fields: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) observed_os: Vec<RecordedSsmOsCurrency>,
}

impl SsmOsCurrencyInputs {
    fn consistent(&self) -> bool {
        if self.catalog_version.is_empty() || self.regions_with_gaps > self.region_count {
            return false;
        }
        if self.no_servers
            && (self.region_count == 0
                || self.regions_with_gaps > 0
                || self.unenrolled_or_offline_servers > 0
                || self.missing_os_fields > 0
                || !self.observed_os.is_empty())
        {
            return false;
        }
        for obs in &self.observed_os {
            if obs.platform.is_empty()
                || obs.version.is_empty()
                || obs.platform != lifecycle_catalog::normalize_identifier(&obs.platform)
                || obs.version != lifecycle_catalog::normalize_identifier(&obs.version)
                || obs.server_count == 0
            {
                return false;
            }
            match &obs.entry_id {
                Some(id) => {
                    if id.is_empty()
                        || obs.catalog_release_currency.is_some() == obs.no_published_currency_rule
                    {
                        return false;
                    }
                }
                None => {
                    if obs.catalog_release_currency.is_some() || obs.no_published_currency_rule {
                        return false;
                    }
                }
            }
        }
        self.observed_os.windows(2).all(|pair| {
            (&pair[0].platform, &pair[0].version) < (&pair[1].platform, &pair[1].version)
        })
    }
}

fn ssm_os_currency_outcome(inputs: &SsmOsCurrencyInputs, settings: &Settings) -> Outcome {
    if inputs.no_servers {
        return Outcome::NotApplicable;
    }
    let overrides =
        test_settings::parse_currency_override_entries(settings, RELEASE_CURRENCY_OVERRIDES.key);
    let mut any_outdated = false;
    let mut any_indeterminate = false;

    for obs in &inputs.observed_os {
        let status = if let Some(override_currency) =
            find_ssm_platform_override(&overrides, &obs.platform, &obs.version)
        {
            lifecycle_catalog::status_for_currency(override_currency)
        } else if let Some(catalog_currency) = obs.catalog_release_currency {
            lifecycle_catalog::status_for_currency(catalog_currency)
        } else if obs.no_published_currency_rule {
            CurrencyStatus::NoPublishedCurrencyRule
        } else {
            CurrencyStatus::Unknown
        };
        match status {
            CurrencyStatus::Current => {}
            CurrencyStatus::Outdated => any_outdated = true,
            CurrencyStatus::NoPublishedCurrencyRule | CurrencyStatus::Unknown => {
                any_indeterminate = true;
            }
        }
    }

    if any_outdated {
        Outcome::Failed
    } else if inputs.region_count == 0
        || inputs.regions_with_gaps > 0
        || inputs.unenrolled_or_offline_servers > 0
        || inputs.missing_os_fields > 0
        || any_indeterminate
    {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    }
}

fn judge_ssm_os_currency(judged: &Judged<'_>) -> Option<Outcome> {
    if !judged.settings.conforms(SSM_OS_CURRENCY_PARAMS.parameters) {
        return None;
    }
    match serde_json::from_value::<JudgedPayload<SsmOsCurrencyInputs>>(judged.judged.clone())
        .ok()?
    {
        JudgedPayload::Unreadable { call } => {
            (!call.is_empty()).then_some(Outcome::InsufficientEvidence)
        }
        JudgedPayload::Evaluated(inputs) => inputs
            .consistent()
            .then(|| ssm_os_currency_outcome(&inputs, &judged.settings)),
    }
}

// ---------------------------------------------------------------------------
// 4. aws-backup-plan-coverage-and-jobs@2
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct BackupPlanCoverageInputs {
    pub(crate) region_count: usize,
    pub(crate) total_plans: usize,
    pub(crate) total_protected: usize,
    pub(crate) any_list_error: bool,
    pub(crate) any_gap_or_unproven: bool,
    pub(crate) unconditional_failures: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) min_finite_retention_days: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) oldest_completed_job: Option<DateTime<Utc>>,
}

impl BackupPlanCoverageInputs {
    fn consistent(&self, finished_at: DateTime<Utc>) -> bool {
        if self.total_plans == 0 && self.min_finite_retention_days.is_some() {
            return false;
        }
        if self.total_protected == 0 && self.oldest_completed_job.is_some() {
            return false;
        }
        if self.total_protected > 0
            && !self.any_list_error
            && !self.any_gap_or_unproven
            && self.unconditional_failures == 0
            && self.oldest_completed_job.is_none()
        {
            return false;
        }
        self.oldest_completed_job.is_none_or(|ts| ts <= finished_at)
    }
}

fn backup_plan_coverage_outcome(
    inputs: &BackupPlanCoverageInputs,
    settings: &Settings,
    finished_at: DateTime<Utc>,
) -> Outcome {
    let min_retention = settings.days(PLAN_BACKUP_MIN_RETENTION_DAYS.key);
    let max_job_age = settings.days(BACKUP_MAX_JOB_AGE_DAYS.key);
    let retention_failed = match (min_retention, inputs.min_finite_retention_days) {
        (Some(min_d), Some(actual)) => actual < i64::from(min_d),
        _ => false,
    };
    let (job_age_failed, job_age_overflow) = match (max_job_age, inputs.oldest_completed_job) {
        (Some(max_d), Some(oldest)) => {
            match exceeds_days_checked(finished_at, oldest, i64::from(max_d)) {
                Some(true) => (true, false),
                Some(false) => (false, false),
                None => (false, true),
            }
        }
        _ => (false, false),
    };
    if inputs.unconditional_failures > 0 || retention_failed || job_age_failed {
        Outcome::Failed
    } else if inputs.region_count == 0
        || inputs.any_list_error
        || inputs.any_gap_or_unproven
        || job_age_overflow
        || min_retention.is_none()
        || max_job_age.is_none()
        || inputs.total_plans == 0
        || inputs.total_protected == 0
    {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    }
}

fn judge_backup_plan_coverage(judged: &Judged<'_>) -> Option<Outcome> {
    if !judged
        .settings
        .conforms(BACKUP_PLAN_COVERAGE_PARAMS.parameters)
    {
        return None;
    }
    match serde_json::from_value::<JudgedPayload<BackupPlanCoverageInputs>>(judged.judged.clone())
        .ok()?
    {
        JudgedPayload::Unreadable { call } => {
            (!call.is_empty()).then_some(Outcome::InsufficientEvidence)
        }
        JudgedPayload::Evaluated(inputs) => inputs
            .consistent(judged.finished_at)
            .then(|| backup_plan_coverage_outcome(&inputs, &judged.settings, judged.finished_at)),
    }
}

// ---------------------------------------------------------------------------
// 5. aws-backup-vault-lock-immutability@2
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct BackupVaultLockInputs {
    /// Every listing finished and none of what this test checks exists, so it does not apply.
    /// Absent on runs recorded before this field existed.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) none_exist: bool,
    pub(crate) region_count: usize,
    pub(crate) total_vaults: usize,
    pub(crate) any_list_error: bool,
    pub(crate) any_gap_or_unproven: bool,
    pub(crate) unconditional_failures: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) latest_lock_date: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) min_vault_retention_days: Option<i64>,
    pub(crate) any_missing_min_retention: bool,
}

impl BackupVaultLockInputs {
    fn consistent(&self, finished_at: DateTime<Utc>) -> bool {
        if self.none_exist
            && (self.region_count == 0
                || self.total_vaults > 0
                || self.any_list_error
                || self.any_gap_or_unproven)
        {
            return false;
        }
        if self.total_vaults == 0 {
            return self.latest_lock_date.is_none()
                && self.min_vault_retention_days.is_none()
                && !self.any_missing_min_retention
                && self.unconditional_failures == 0;
        }
        self.any_list_error
            || self.any_gap_or_unproven
            || self.unconditional_failures > 0
            || self.any_missing_min_retention
            || self.latest_lock_date.is_some_and(|d| d > finished_at)
            || self.min_vault_retention_days.is_some()
    }
}

fn backup_vault_lock_outcome(
    inputs: &BackupVaultLockInputs,
    settings: &Settings,
    finished_at: DateTime<Utc>,
) -> Outcome {
    if inputs.none_exist {
        return Outcome::NotApplicable;
    }
    let min_days = settings.days(VAULT_LOCK_BACKUP_MIN_RETENTION_DAYS.key);
    let in_grace = inputs.latest_lock_date.is_some_and(|d| d > finished_at);
    let short_retention = match (min_days, inputs.min_vault_retention_days) {
        (Some(min_d), Some(actual)) => actual < i64::from(min_d),
        _ => false,
    };
    let missing_retention = min_days.is_some() && inputs.any_missing_min_retention;
    if inputs.unconditional_failures > 0 || in_grace || short_retention || missing_retention {
        Outcome::Failed
    } else if inputs.region_count == 0
        || inputs.any_list_error
        || inputs.any_gap_or_unproven
        || min_days.is_none()
        || inputs.total_vaults == 0
    {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    }
}

fn judge_backup_vault_lock(judged: &Judged<'_>) -> Option<Outcome> {
    if !judged
        .settings
        .conforms(BACKUP_VAULT_LOCK_PARAMS.parameters)
    {
        return None;
    }
    match serde_json::from_value::<JudgedPayload<BackupVaultLockInputs>>(judged.judged.clone())
        .ok()?
    {
        JudgedPayload::Unreadable { call } => {
            (!call.is_empty()).then_some(Outcome::InsufficientEvidence)
        }
        JudgedPayload::Evaluated(inputs) => inputs
            .consistent(judged.finished_at)
            .then(|| backup_vault_lock_outcome(&inputs, &judged.settings, judged.finished_at)),
    }
}

// ---------------------------------------------------------------------------
// 6. aws-backup-restore-testing@2
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum RecordedRestoreKind {
    Passed,
    Failed,
    InProgress,
    Unknown,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct RecordedRestoreJob {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) resource_type: Option<String>,
    pub(crate) created_at: DateTime<Utc>,
    pub(crate) finish_at: DateTime<Utc>,
    #[serde(default)]
    pub(crate) future_completion: bool,
    pub(crate) kind: RecordedRestoreKind,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct RecordedRestoreRegion {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) protected_types: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) jobs: Vec<RecordedRestoreJob>,
    pub(crate) jobs_read: bool,
    pub(crate) unproven: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct BackupRestoreTestingInputs {
    pub(crate) total_protected: usize,
    pub(crate) any_list_error: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) regions: Vec<RecordedRestoreRegion>,
}

impl BackupRestoreTestingInputs {
    fn consistent(&self, finished_at: DateTime<Utc>) -> bool {
        let mut any_protected_type = false;
        let mut any_unproven = false;
        for region in &self.regions {
            if !region.protected_types.is_empty() {
                any_protected_type = true;
            }
            if region.unproven {
                any_unproven = true;
            }
            if !region.protected_types.windows(2).all(|p| p[0] < p[1])
                || region.protected_types.iter().any(String::is_empty)
            {
                return false;
            }
            if !region.jobs_read && !region.jobs.is_empty() {
                return false;
            }
            for job in &region.jobs {
                if job.created_at > finished_at {
                    return false;
                }
                if job.future_completion != (job.finish_at > finished_at) {
                    return false;
                }
            }
        }
        if self.total_protected > 0 && !any_protected_type && !any_unproven {
            return false;
        }
        if self.total_protected == 0 && any_protected_type {
            return false;
        }
        !self.any_list_error || any_unproven
    }
}

fn backup_restore_testing_outcome(
    inputs: &BackupRestoreTestingInputs,
    settings: &Settings,
    finished_at: DateTime<Utc>,
) -> Outcome {
    let Some(interval_days) = settings.days(RESTORE_TEST_INTERVAL_DAYS.key) else {
        return Outcome::InsufficientEvidence;
    };
    let mut any_fail = false;
    let mut any_unproven = inputs.regions.is_empty() || inputs.any_list_error;

    for region in &inputs.regions {
        if region.unproven || !region.jobs_read {
            any_unproven = true;
        }
        if !region.jobs_read {
            continue;
        }
        let mut latest_finished: BTreeMap<
            &str,
            (DateTime<Utc>, DateTime<Utc>, RecordedRestoreKind),
        > = BTreeMap::new();
        let mut in_progress: BTreeSet<&str> = BTreeSet::new();
        for job in &region.jobs {
            match exceeds_days_checked(finished_at, job.created_at, i64::from(interval_days)) {
                Some(true) => continue,
                Some(false) => {}
                None => {
                    any_unproven = true;
                    continue;
                }
            }
            if job.future_completion {
                any_unproven = true;
                continue;
            }
            let Some(rt) = job.resource_type.as_deref() else {
                any_unproven = true;
                continue;
            };
            if job.kind == RecordedRestoreKind::InProgress {
                in_progress.insert(rt);
                continue;
            }
            let replace = match latest_finished.get(rt) {
                None => true,
                Some(&(prev_finish, prev_created, prev_kind)) => {
                    match (job.finish_at, job.created_at).cmp(&(prev_finish, prev_created)) {
                        Ordering::Greater => true,
                        Ordering::Equal => {
                            prev_kind == RecordedRestoreKind::Passed
                                && job.kind != RecordedRestoreKind::Passed
                        }
                        Ordering::Less => false,
                    }
                }
            };
            if replace {
                latest_finished.insert(rt, (job.finish_at, job.created_at, job.kind));
            }
        }
        for rt in &region.protected_types {
            match latest_finished.get(rt.as_str()) {
                Some((_, _, RecordedRestoreKind::Passed)) => {}
                Some((_, _, RecordedRestoreKind::Failed)) => any_fail = true,
                Some(_) => any_unproven = true,
                None if in_progress.contains(rt.as_str()) => any_unproven = true,
                None => any_fail = true,
            }
        }
    }

    if any_fail {
        Outcome::Failed
    } else if any_unproven || inputs.total_protected == 0 {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    }
}

fn judge_backup_restore_testing(judged: &Judged<'_>) -> Option<Outcome> {
    if !judged
        .settings
        .conforms(BACKUP_RESTORE_TESTING_PARAMS.parameters)
    {
        return None;
    }
    match serde_json::from_value::<JudgedPayload<BackupRestoreTestingInputs>>(judged.judged.clone())
        .ok()?
    {
        JudgedPayload::Unreadable { call } => {
            (!call.is_empty()).then_some(Outcome::InsufficientEvidence)
        }
        JudgedPayload::Evaluated(inputs) => inputs
            .consistent(judged.finished_at)
            .then(|| backup_restore_testing_outcome(&inputs, &judged.settings, judged.finished_at)),
    }
}

// ---------------------------------------------------------------------------
// 7. aws-backup-vault-security-and-resilience@2
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct RecordedPlanRuleResilience {
    pub(crate) target_air_gapped: bool,
    pub(crate) has_cross_region: bool,
    pub(crate) has_cross_account: bool,
    pub(crate) has_air_gapped_copy: bool,
    pub(crate) has_unverified_air_gapped_copy: bool,
    pub(crate) has_bad_arn: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct BackupVaultResilienceInputs {
    pub(crate) region_count: usize,
    pub(crate) total_vaults: usize,
    pub(crate) total_plans: usize,
    pub(crate) any_list_error: bool,
    pub(crate) any_gap: bool,
    pub(crate) unencrypted_vaults: usize,
    pub(crate) unencrypted_recovery_points: usize,
    pub(crate) non_cmk_vaults: usize,
    pub(crate) missing_key_type_vaults: usize,
    pub(crate) empty_plans: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) rule_profiles: Vec<RecordedPlanRuleResilience>,
}

impl BackupVaultResilienceInputs {
    fn consistent(&self) -> bool {
        if self.total_vaults == 0
            && (self.unencrypted_vaults > 0
                || self.non_cmk_vaults > 0
                || self.missing_key_type_vaults > 0)
        {
            return false;
        }
        if self.total_plans == 0 && (self.empty_plans > 0 || !self.rule_profiles.is_empty()) {
            return false;
        }
        if self.total_plans > 0
            && !self.any_list_error
            && !self.any_gap
            && self.empty_plans == 0
            && self.rule_profiles.is_empty()
        {
            return false;
        }
        self.rule_profiles.windows(2).all(|p| p[0] < p[1])
    }
}

fn backup_vault_resilience_outcome(
    inputs: &BackupVaultResilienceInputs,
    settings: &Settings,
) -> Outcome {
    let mode = settings
        .label(BACKUP_RESILIENCE_MODE.key)
        .and_then(|raw| BackupResilienceMode::parse(&raw));
    let require_cmk = test_settings::parse_bool_setting(settings, BACKUP_REQUIRE_CMK.key);

    let mut any_fail = inputs.unencrypted_vaults > 0 || inputs.unencrypted_recovery_points > 0;
    let mut any_unproven = inputs.region_count == 0 || inputs.any_list_error || inputs.any_gap;

    match require_cmk {
        Some(true) => {
            if inputs.non_cmk_vaults > 0 {
                any_fail = true;
            }
            if inputs.missing_key_type_vaults > 0 {
                any_unproven = true;
            }
        }
        Some(false) => {}
        None => any_unproven = true,
    }

    match mode {
        None => any_unproven = true,
        Some(mode) => {
            if inputs.empty_plans > 0 {
                any_fail = true;
            }
            for profile in &inputs.rule_profiles {
                if profile.has_bad_arn {
                    any_unproven = true;
                    continue;
                }
                let satisfies = match mode {
                    BackupResilienceMode::CrossRegion => profile.has_cross_region,
                    BackupResilienceMode::CrossAccount => profile.has_cross_account,
                    BackupResilienceMode::CrossRegionOrAccount => {
                        profile.has_cross_region
                            || profile.has_cross_account
                            || profile.target_air_gapped
                            || profile.has_air_gapped_copy
                    }
                    BackupResilienceMode::AirGapped => {
                        profile.target_air_gapped || profile.has_air_gapped_copy
                    }
                };
                if !satisfies {
                    if mode == BackupResilienceMode::AirGapped
                        && (profile.has_cross_account || profile.has_unverified_air_gapped_copy)
                    {
                        any_unproven = true;
                    } else {
                        any_fail = true;
                    }
                }
            }
        }
    }

    if any_fail {
        Outcome::Failed
    } else if any_unproven || inputs.total_vaults == 0 || inputs.total_plans == 0 {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    }
}

fn judge_backup_vault_resilience(judged: &Judged<'_>) -> Option<Outcome> {
    if !judged
        .settings
        .conforms(BACKUP_VAULT_RESILIENCE_PARAMS.parameters)
    {
        return None;
    }
    match serde_json::from_value::<JudgedPayload<BackupVaultResilienceInputs>>(
        judged.judged.clone(),
    )
    .ok()?
    {
        JudgedPayload::Unreadable { call } => {
            (!call.is_empty()).then_some(Outcome::InsufficientEvidence)
        }
        JudgedPayload::Evaluated(inputs) => inputs
            .consistent()
            .then(|| backup_vault_resilience_outcome(&inputs, &judged.settings)),
    }
}

// ---------------------------------------------------------------------------
// 8. aws-cloudwatch-app-control-event-logging@2
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct CloudWatchAppControlInputs {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) queried_parameter: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) queried_window_hours: Option<u32>,
    pub(crate) region_count: usize,
    pub(crate) regions_with_gaps: usize,
    pub(crate) failures: usize,
    pub(crate) unproven: usize,
}

impl CloudWatchAppControlInputs {
    fn consistent(&self, settings: &Settings) -> bool {
        let param = settings.label(CW_APP_CONTROL_PARAMETER.key);
        let hours =
            test_settings::parse_hours_setting(settings, CW_APP_CONTROL_EVENT_WINDOW_HOURS.key);
        if param.is_none() {
            return self.queried_parameter.is_none()
                && self.queried_window_hours.is_none()
                && self.region_count == 0
                && self.regions_with_gaps == 0
                && self.failures == 0
                && self.unproven == 0;
        }
        self.queried_parameter == param
            && self.queried_window_hours == hours
            && self.regions_with_gaps <= self.region_count
    }
}

fn judge_cw_app_control(judged: &Judged<'_>) -> Option<Outcome> {
    if !judged.settings.conforms(CW_APP_CONTROL_PARAMS.parameters) {
        return None;
    }
    match serde_json::from_value::<JudgedPayload<CloudWatchAppControlInputs>>(judged.judged.clone())
        .ok()?
    {
        JudgedPayload::Unreadable { call } => {
            (!call.is_empty()).then_some(Outcome::InsufficientEvidence)
        }
        JudgedPayload::Evaluated(inputs) => {
            if !inputs.consistent(&judged.settings) {
                return None;
            }
            if inputs.queried_parameter.is_none() {
                return Some(Outcome::InsufficientEvidence);
            }
            Some(if inputs.failures > 0 {
                Outcome::Failed
            } else if inputs.region_count == 0
                || inputs.regions_with_gaps > 0
                || inputs.unproven > 0
                || inputs.queried_window_hours.is_none()
            {
                Outcome::InsufficientEvidence
            } else {
                Outcome::Passed
            })
        }
    }
}

// ---------------------------------------------------------------------------
// 9. aws-s3-object-lock-compliance@2
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum RecordedBucketLock {
    Compliant { retention_days: i64 },
    Failed,
    Unproven,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct RecordedS3Bucket {
    pub(crate) name: String,
    pub(crate) lock: RecordedBucketLock,
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct S3ObjectLockInputs {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) buckets: Vec<RecordedS3Bucket>,
}

fn judge_s3_object_lock(judged: &Judged<'_>) -> Option<Outcome> {
    if !judged.settings.conforms(S3_OBJECT_LOCK_PARAMS.parameters) {
        return None;
    }
    match serde_json::from_value::<JudgedPayload<S3ObjectLockInputs>>(judged.judged.clone()).ok()? {
        JudgedPayload::Unreadable { call } => {
            (!call.is_empty()).then_some(Outcome::InsufficientEvidence)
        }
        JudgedPayload::Evaluated(inputs) => {
            match judged.settings.get(S3_BACKUP_BUCKETS.key).map(|s| &s.state) {
                Some(State::Unset) | None => inputs
                    .buckets
                    .is_empty()
                    .then_some(Outcome::InsufficientEvidence),
                Some(State::None) => inputs.buckets.is_empty().then_some(Outcome::NotApplicable),
                Some(State::Operator {
                    value: SettingValue::Names { names },
                }) => {
                    let recorded_names: Vec<&str> =
                        inputs.buckets.iter().map(|b| b.name.as_str()).collect();
                    let expected_names: Vec<&str> = names.iter().map(String::as_str).collect();
                    if recorded_names != expected_names {
                        return None;
                    }
                    let min_days = judged.settings.days(S3_OBJECT_LOCK_MIN_RETENTION_DAYS.key);
                    let mut any_fail = false;
                    let mut any_unproven = min_days.is_none();
                    for bucket in &inputs.buckets {
                        match bucket.lock {
                            RecordedBucketLock::Compliant { retention_days } => {
                                if retention_days <= 0 {
                                    return None;
                                }
                                if min_days.is_some_and(|min| retention_days < i64::from(min)) {
                                    any_fail = true;
                                }
                            }
                            RecordedBucketLock::Failed => any_fail = true,
                            RecordedBucketLock::Unproven => any_unproven = true,
                        }
                    }
                    Some(if any_fail {
                        Outcome::Failed
                    } else if any_unproven {
                        Outcome::InsufficientEvidence
                    } else {
                        Outcome::Passed
                    })
                }
                _ => None,
            }
        }
    }
}

// ---------------------------------------------------------------------------
// 10. aws-account-security-contact@1
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct AccountSecurityContactInputs {
    pub(crate) present: bool,
    pub(crate) populated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) email_address: Option<String>,
}

impl AccountSecurityContactInputs {
    fn consistent(&self) -> bool {
        if !self.present {
            return !self.populated && self.email_address.is_none();
        }
        if let Some(email) = &self.email_address
            && (email.is_empty() || email != email.trim() || email != &email.to_ascii_lowercase())
        {
            return false;
        }
        if self.populated
            && !self
                .email_address
                .as_deref()
                .is_some_and(is_valid_contact_email)
        {
            return false;
        }
        true
    }
}

pub(crate) fn account_security_contact_outcome(
    inputs: &AccountSecurityContactInputs,
    settings: &Settings,
) -> Outcome {
    if !inputs.present || !inputs.populated {
        return Outcome::Failed;
    }
    match settings
        .get(APPROVED_SECURITY_CONTACTS.key)
        .map(|s| &s.state)
    {
        Some(State::Operator {
            value: SettingValue::Names { names },
        }) if !names.is_empty() => {
            if inputs
                .email_address
                .as_deref()
                .is_some_and(|email| email_matches_security_contact_allowlist(email, names))
            {
                Outcome::Passed
            } else {
                Outcome::Failed
            }
        }
        _ => Outcome::Passed,
    }
}

fn judge_account_security_contact(judged: &Judged<'_>) -> Option<Outcome> {
    if !judged
        .settings
        .conforms(ACCOUNT_SECURITY_CONTACT_PARAMS.parameters)
    {
        return None;
    }
    match serde_json::from_value::<JudgedPayload<AccountSecurityContactInputs>>(
        judged.judged.clone(),
    )
    .ok()?
    {
        JudgedPayload::Unreadable { call } => {
            (!call.is_empty()).then_some(Outcome::InsufficientEvidence)
        }
        JudgedPayload::Evaluated(inputs) => inputs
            .consistent()
            .then(|| account_security_contact_outcome(&inputs, &judged.settings)),
    }
}

// ---------------------------------------------------------------------------
// 11. aws-cloudtrail-log-protection@1
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct RecordedIamLogHolder {
    pub(crate) kind: String,
    pub(crate) name: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct CloudTrailLogProtectionInputs {
    pub(crate) account_id: String,
    pub(crate) region_count: usize,
    pub(crate) active_trail_count: usize,
    pub(crate) any_list_error: bool,
    pub(crate) any_unproven: bool,
    pub(crate) unconditional_failures: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) min_compliance_retention_days: Option<i64>,
    pub(crate) iam_read: bool,
    pub(crate) any_iam_policy_unread: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) iam_holders: Vec<RecordedIamLogHolder>,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub(crate) omitted_iam_holders: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) bucket_policy_allows: Vec<RecordedVaultAllow>,
}

impl CloudTrailLogProtectionInputs {
    fn consistent(&self) -> bool {
        if self.account_id.len() != 12 || !self.account_id.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        if !self.iam_read
            && (!self.iam_holders.is_empty()
                || self.any_iam_policy_unread
                || self.omitted_iam_holders > 0)
        {
            return false;
        }
        if self.omitted_iam_holders > 0 && self.iam_holders.is_empty() {
            return false;
        }
        for holder in &self.iam_holders {
            if !matches!(holder.kind.as_str(), "user" | "role")
                || holder.name.is_empty()
                || holder.name != normalize_token(&holder.name)
            {
                return false;
            }
        }
        if self.region_count == 0
            && (self.active_trail_count > 0
                || self.any_list_error
                || self.any_unproven
                || self.unconditional_failures > 0
                || self.min_compliance_retention_days.is_some()
                || !self.bucket_policy_allows.is_empty()
                || !self.iam_holders.is_empty()
                || self.omitted_iam_holders > 0)
        {
            return false;
        }
        if let Some(days) = self.min_compliance_retention_days
            && days <= 0
        {
            return false;
        }
        if self.active_trail_count == 0 && self.min_compliance_retention_days.is_some() {
            return false;
        }
        if self.active_trail_count > 0
            && !self.any_list_error
            && !self.any_unproven
            && self.unconditional_failures == 0
            && self.min_compliance_retention_days.is_none()
        {
            return false;
        }
        true
    }
}

pub(crate) fn cloudtrail_log_protection_outcome(
    inputs: &CloudTrailLogProtectionInputs,
    settings: &Settings,
) -> Outcome {
    let mut any_fail = inputs.unconditional_failures > 0;
    let mut any_unproven = inputs.region_count == 0
        || inputs.any_list_error
        || inputs.any_unproven
        || inputs.active_trail_count == 0
        || inputs.omitted_iam_holders > 0;

    let min_days = settings.days(CLOUDTRAIL_MIN_RETENTION_DAYS.key);
    match (min_days, inputs.min_compliance_retention_days) {
        (Some(min_d), Some(actual)) if actual < i64::from(min_d) => any_fail = true,
        (None, _) => any_unproven = true,
        _ => {}
    }

    match settings.names(CLOUDTRAIL_APPROVED_LOG_ADMIN_PRINCIPALS.key) {
        None => any_unproven = true,
        Some(approved_list) => {
            let approved: BTreeSet<String> = approved_list
                .into_iter()
                .map(|p| normalize_token(&p))
                .filter(|p| !p.is_empty())
                .collect();
            if !inputs.iam_read || inputs.any_iam_policy_unread {
                any_unproven = true;
            }
            if inputs.iam_read {
                for holder in &inputs.iam_holders {
                    if !iam_principal_is_approved(
                        &holder.kind,
                        &holder.name,
                        &inputs.account_id,
                        &approved,
                    ) {
                        any_fail = true;
                    }
                }
            }
            for allow in &inputs.bucket_policy_allows {
                let has_unapproved = allow.principals.iter().any(|p| match p {
                    RecordedAllowPrincipal::Any => true,
                    RecordedAllowPrincipal::Aws { value } => {
                        !vault_principal_is_approved(value, &inputs.account_id, &approved)
                    }
                    RecordedAllowPrincipal::Other { value } => {
                        !non_aws_principal_is_approved(value, &approved)
                    }
                });
                if !has_unapproved {
                    continue;
                }
                let narrowed_to_approved = allow.narrowing_arn_sets.iter().any(|set| {
                    !set.is_empty()
                        && set.iter().all(|arn| {
                            vault_principal_is_approved(arn, &inputs.account_id, &approved)
                        })
                });
                if narrowed_to_approved {
                    continue;
                }
                if allow.has_unjudged_condition {
                    any_unproven = true;
                } else {
                    any_fail = true;
                }
            }
        }
    }

    if any_fail {
        Outcome::Failed
    } else if any_unproven || inputs.active_trail_count == 0 {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    }
}

fn judge_cloudtrail_log_protection(judged: &Judged<'_>) -> Option<Outcome> {
    if !judged
        .settings
        .conforms(CLOUDTRAIL_LOG_PROTECTION_PARAMS.parameters)
    {
        return None;
    }
    match serde_json::from_value::<JudgedPayload<CloudTrailLogProtectionInputs>>(
        judged.judged.clone(),
    )
    .ok()?
    {
        JudgedPayload::Unreadable { call } => {
            (!call.is_empty()).then_some(Outcome::InsufficientEvidence)
        }
        JudgedPayload::Evaluated(inputs) => inputs
            .consistent()
            .then(|| cloudtrail_log_protection_outcome(&inputs, &judged.settings)),
    }
}

// ---------------------------------------------------------------------------
// 12. aws-cloudwatch-log-group-protection@1
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct CloudWatchLogGroupProtectionInputs {
    pub(crate) account_id: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) queried_prefixes: Vec<String>,
    pub(crate) has_cloudtrail_linked_groups: bool,
    pub(crate) region_count: usize,
    pub(crate) in_scope_group_count: usize,
    pub(crate) any_list_error: bool,
    pub(crate) any_unproven: bool,
    pub(crate) unprotected_groups: usize,
    pub(crate) never_expire_groups: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) min_finite_retention_days: Option<i64>,
    pub(crate) iam_read: bool,
    pub(crate) any_iam_policy_unread: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) iam_holders: Vec<RecordedIamLogHolder>,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub(crate) omitted_iam_holders: usize,
}

impl CloudWatchLogGroupProtectionInputs {
    fn consistent(&self, settings: &Settings) -> bool {
        let expected_prefixes = settings
            .names(CW_SECURITY_LOG_GROUP_PREFIXES.key)
            .unwrap_or_default();
        if self.queried_prefixes != expected_prefixes {
            return false;
        }
        if self.account_id.len() != 12 || !self.account_id.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        if !self.iam_read
            && (!self.iam_holders.is_empty()
                || self.any_iam_policy_unread
                || self.omitted_iam_holders > 0)
        {
            return false;
        }
        if self.omitted_iam_holders > 0 && self.iam_holders.is_empty() {
            return false;
        }
        for holder in &self.iam_holders {
            if !matches!(holder.kind.as_str(), "user" | "role")
                || holder.name.is_empty()
                || holder.name != normalize_token(&holder.name)
            {
                return false;
            }
        }
        if self.region_count == 0
            && (self.has_cloudtrail_linked_groups
                || self.in_scope_group_count > 0
                || self.any_list_error
                || self.any_unproven
                || self.unprotected_groups > 0
                || self.never_expire_groups > 0
                || self.min_finite_retention_days.is_some()
                || !self.iam_holders.is_empty()
                || self.omitted_iam_holders > 0)
        {
            return false;
        }
        if self.queried_prefixes.is_empty()
            && !self.has_cloudtrail_linked_groups
            && self.in_scope_group_count > 0
        {
            return false;
        }
        if self.unprotected_groups > self.in_scope_group_count
            || self.never_expire_groups > self.in_scope_group_count
        {
            return false;
        }
        if let Some(days) = self.min_finite_retention_days
            && days <= 0
        {
            return false;
        }
        if self.in_scope_group_count == self.never_expire_groups
            && self.min_finite_retention_days.is_some()
        {
            return false;
        }
        if self.in_scope_group_count > self.never_expire_groups
            && !self.any_unproven
            && self.min_finite_retention_days.is_none()
        {
            return false;
        }
        true
    }
}

pub(crate) fn cw_log_group_protection_outcome(
    inputs: &CloudWatchLogGroupProtectionInputs,
    settings: &Settings,
) -> Outcome {
    let mut any_fail = inputs.unprotected_groups > 0;
    let mut any_unproven = inputs.region_count == 0
        || inputs.any_list_error
        || inputs.any_unproven
        || inputs.in_scope_group_count == 0
        || inputs.omitted_iam_holders > 0;

    let min_days = settings.days(CW_LOG_GROUP_MIN_RETENTION_DAYS.key);
    match (min_days, inputs.min_finite_retention_days) {
        (Some(min_d), Some(actual)) if actual < i64::from(min_d) => any_fail = true,
        (None, _) => any_unproven = true,
        _ => {}
    }

    if inputs.never_expire_groups > 0 {
        match test_settings::parse_bool_setting(settings, CW_LOG_GROUP_ALLOW_NEVER_EXPIRE.key) {
            Some(true) => {}
            Some(false) => any_fail = true,
            None => any_unproven = true,
        }
    }

    match settings.names(CW_APPROVED_LOG_ADMIN_PRINCIPALS.key) {
        None => any_unproven = true,
        Some(approved_list) => {
            let approved: BTreeSet<String> = approved_list
                .into_iter()
                .map(|p| normalize_token(&p))
                .filter(|p| !p.is_empty())
                .collect();
            if !inputs.iam_read || inputs.any_iam_policy_unread {
                any_unproven = true;
            }
            if inputs.iam_read {
                for holder in &inputs.iam_holders {
                    if !iam_principal_is_approved(
                        &holder.kind,
                        &holder.name,
                        &inputs.account_id,
                        &approved,
                    ) {
                        any_fail = true;
                    }
                }
            }
        }
    }

    if any_fail {
        Outcome::Failed
    } else if any_unproven {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    }
}

fn judge_cw_log_group_protection(judged: &Judged<'_>) -> Option<Outcome> {
    if !judged
        .settings
        .conforms(CW_LOG_GROUP_PROTECTION_PARAMS.parameters)
    {
        return None;
    }
    match serde_json::from_value::<JudgedPayload<CloudWatchLogGroupProtectionInputs>>(
        judged.judged.clone(),
    )
    .ok()?
    {
        JudgedPayload::Unreadable { call } => {
            (!call.is_empty()).then_some(Outcome::InsufficientEvidence)
        }
        JudgedPayload::Evaluated(inputs) => inputs
            .consistent(&judged.settings)
            .then(|| cw_log_group_protection_outcome(&inputs, &judged.settings)),
    }
}

// ---------------------------------------------------------------------------
// 13. aws-cloudwatch-server-log-forwarding-and-alerts@1
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct CloudWatchServerLogsInputs {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) queried_server_log_groups: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) queried_siem_destinations: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) queried_required_alarms: Vec<String>,
    pub(crate) queried_verify_ssm_manage_agent: bool,
    pub(crate) region_count: usize,
    pub(crate) regions_with_gaps: usize,
    pub(crate) running_internet_facing_ec2: usize,
    pub(crate) running_non_internet_facing_ec2: usize,
    pub(crate) failures: usize,
    pub(crate) unproven: usize,
    /// Members left out what the test met and nothing else was judged, so it does not pass. Left out
    /// when false, so records written before this field replay unchanged.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) nothing_left: bool,
}

impl CloudWatchServerLogsInputs {
    fn consistent(&self, settings: &Settings) -> bool {
        let expected_groups = settings.names(SERVER_LOG_GROUPS.key).unwrap_or_default();
        let expected_siem = settings
            .names(SIEM_DESTINATION_ARNS.key)
            .unwrap_or_default();
        let expected_alarms = settings
            .names(REQUIRED_METRIC_FILTER_ALARMS.key)
            .unwrap_or_default();
        let expected_verify_ssm =
            test_settings::parse_bool_setting(settings, VERIFY_SSM_MANAGE_AGENT.key)
                .unwrap_or(true);
        if self.queried_server_log_groups != expected_groups
            || self.queried_siem_destinations != expected_siem
            || self.queried_required_alarms != expected_alarms
            || self.queried_verify_ssm_manage_agent != expected_verify_ssm
            || self.regions_with_gaps > self.region_count
        {
            return false;
        }
        let zero_counters = self.regions_with_gaps == 0
            && self.running_internet_facing_ec2 == 0
            && self.running_non_internet_facing_ec2 == 0
            && self.failures == 0
            && self.unproven == 0
            && !self.nothing_left;
        if self.region_count == 0 && !zero_counters {
            return false;
        }
        if self.nothing_left
            && (self.running_internet_facing_ec2 > 0 || self.running_non_internet_facing_ec2 > 0)
        {
            return false;
        }
        match settings.get(SERVER_LOG_GROUPS.key).map(|s| &s.state) {
            None | Some(State::Unset) | Some(State::Default { .. }) => {
                self.region_count == 0 && zero_counters
            }
            Some(State::None) => {
                let any_running = self.running_internet_facing_ec2 > 0
                    || self.running_non_internet_facing_ec2 > 0;
                (any_running || self.nothing_left) == (self.failures > 0)
                    && self.failures <= self.region_count.saturating_sub(self.regions_with_gaps)
            }
            Some(State::Operator { .. }) => true,
        }
    }
}

pub(crate) fn cw_server_logs_outcome(
    inputs: &CloudWatchServerLogsInputs,
    settings: &Settings,
) -> Outcome {
    match settings.get(SERVER_LOG_GROUPS.key).map(|s| &s.state) {
        None | Some(State::Unset) | Some(State::Default { .. }) => Outcome::InsufficientEvidence,
        Some(State::None) => {
            if inputs.failures > 0 {
                Outcome::Failed
            } else if inputs.region_count == 0
                || inputs.regions_with_gaps > 0
                || inputs.unproven > 0
            {
                Outcome::InsufficientEvidence
            } else if inputs.running_internet_facing_ec2 == 0
                && inputs.running_non_internet_facing_ec2 == 0
            {
                Outcome::NotApplicable
            } else {
                Outcome::Failed
            }
        }
        Some(State::Operator { .. }) => {
            let missing_routing_target = inputs.queried_siem_destinations.is_empty()
                && inputs.queried_required_alarms.is_empty();
            if inputs.failures > 0 {
                Outcome::Failed
            } else if inputs.region_count == 0
                || inputs.regions_with_gaps > 0
                || inputs.unproven > 0
                || missing_routing_target
            {
                Outcome::InsufficientEvidence
            } else if inputs.nothing_left {
                Outcome::NotApplicable
            } else {
                Outcome::Passed
            }
        }
    }
}

fn judge_cw_server_logs(judged: &Judged<'_>) -> Option<Outcome> {
    if !judged
        .settings
        .conforms(CW_SERVER_LOG_FORWARDING_PARAMS.parameters)
    {
        return None;
    }
    match serde_json::from_value::<JudgedPayload<CloudWatchServerLogsInputs>>(judged.judged.clone())
        .ok()?
    {
        JudgedPayload::Unreadable { call } => {
            (!call.is_empty()).then_some(Outcome::InsufficientEvidence)
        }
        JudgedPayload::Evaluated(inputs) => inputs
            .consistent(&judged.settings)
            .then(|| cw_server_logs_outcome(&inputs, &judged.settings)),
    }
}

// ---------------------------------------------------------------------------
// 14. aws-inspector-scanning-coverage@2
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct InspectorScanningCoverageInputs {
    pub(crate) region_count: usize,
    pub(crate) regions_with_gaps: usize,
    pub(crate) unconditional_failures: usize,
    pub(crate) unproven: usize,
    pub(crate) ec2_ssm_agent_based_regions: usize,
    /// Members left out what the test met and nothing else was judged, so it does not pass. Left out
    /// when false, so records written before this field replay unchanged.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) nothing_left: bool,
}

impl InspectorScanningCoverageInputs {
    fn consistent(&self) -> bool {
        if self.regions_with_gaps > self.region_count
            || self.ec2_ssm_agent_based_regions > self.region_count
        {
            return false;
        }
        if self.region_count == 0
            && (self.regions_with_gaps > 0
                || self.unconditional_failures > 0
                || self.unproven > 0
                || self.ec2_ssm_agent_based_regions > 0
                || self.nothing_left)
        {
            return false;
        }
        true
    }
}

pub(crate) fn inspector_scanning_coverage_outcome(
    inputs: &InspectorScanningCoverageInputs,
    settings: &Settings,
) -> Outcome {
    let require_hybrid =
        test_settings::parse_bool_setting(settings, REQUIRE_EC2_HYBRID_DISCOVERY.key)
            .unwrap_or(false);
    if inputs.unconditional_failures > 0
        || (require_hybrid && inputs.ec2_ssm_agent_based_regions > 0)
    {
        Outcome::Failed
    } else if inputs.region_count == 0 || inputs.regions_with_gaps > 0 || inputs.unproven > 0 {
        Outcome::InsufficientEvidence
    } else if inputs.nothing_left {
        Outcome::NotApplicable
    } else {
        Outcome::Passed
    }
}

fn judge_inspector_scanning_coverage(judged: &Judged<'_>) -> Option<Outcome> {
    if !judged
        .settings
        .conforms(INSPECTOR_SCANNING_COVERAGE_PARAMS.parameters)
    {
        return None;
    }
    match serde_json::from_value::<JudgedPayload<InspectorScanningCoverageInputs>>(
        judged.judged.clone(),
    )
    .ok()?
    {
        JudgedPayload::Unreadable { call } => {
            (!call.is_empty()).then_some(Outcome::InsufficientEvidence)
        }
        JudgedPayload::Evaluated(inputs) => inputs
            .consistent()
            .then(|| inspector_scanning_coverage_outcome(&inputs, &judged.settings)),
    }
}

// ---------------------------------------------------------------------------
// 15. aws-security-findings-timely-triage@1
// ---------------------------------------------------------------------------

/// Reads the operator's triage SLA in hours for `severity` from `settings`, or `None` while unset.
pub(crate) fn triage_sla_hours_for(settings: &Settings, severity: ThreatSeverity) -> Option<u32> {
    let key = match severity {
        ThreatSeverity::Critical => CRITICAL_TRIAGE_SLA_HOURS.key,
        ThreatSeverity::High => HIGH_TRIAGE_SLA_HOURS.key,
        ThreatSeverity::Medium => MEDIUM_TRIAGE_SLA_HOURS.key,
        ThreatSeverity::Low => LOW_TRIAGE_SLA_HOURS.key,
    };
    test_settings::parse_hours_setting(settings, key)
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct RecordedSeverityTriageSummary {
    pub(crate) severity: ThreatSeverity,
    pub(crate) untriaged_count: usize,
    pub(crate) oldest_created_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct SecurityFindingsTriageInputs {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) queried_min_severity: Option<ThreatSeverity>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) queried_securityhub_products: Vec<String>,
    /// Queried names that no product of a selected Region has and no finding carries. A misspelled
    /// name matches no finding, which would otherwise read as nothing to triage.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) unknown_securityhub_products: Vec<String>,
    pub(crate) region_count: usize,
    pub(crate) regions_with_gaps: usize,
    pub(crate) regions_without_detector_or_hub: usize,
    pub(crate) unparseable_or_missing_timestamps: usize,
    pub(crate) unknown_severity_findings: usize,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub(crate) unrecognized_state_findings: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) bands: Vec<RecordedSeverityTriageSummary>,
}

impl SecurityFindingsTriageInputs {
    fn consistent(&self, settings: &Settings, finished_at: DateTime<Utc>) -> bool {
        let expected_min_sev = settings
            .label(TRIAGE_MIN_SEVERITY.key)
            .and_then(|s| ThreatSeverity::parse_label(&s));
        if self.queried_min_severity != expected_min_sev {
            return false;
        }
        if self.queried_min_severity.is_none() && self.region_count > 0 {
            return false;
        }
        let expected_products = settings
            .names(SECURITYHUB_THREAT_PRODUCTS.key)
            .unwrap_or_default();
        if self.queried_securityhub_products != expected_products
            || self
                .unknown_securityhub_products
                .iter()
                .any(|unknown| expected_products.iter().all(|name| name.trim() != unknown))
            || self.regions_with_gaps > self.region_count
            || self.regions_without_detector_or_hub > self.region_count
        {
            return false;
        }
        if self.region_count == 0
            && (self.regions_with_gaps > 0
                || self.regions_without_detector_or_hub > 0
                || self.unparseable_or_missing_timestamps > 0
                || self.unknown_severity_findings > 0
                || self.unrecognized_state_findings > 0
                || !self.unknown_securityhub_products.is_empty()
                || !self.bands.is_empty())
        {
            return false;
        }
        self.bands.windows(2).all(|p| p[0].severity < p[1].severity)
            && self
                .bands
                .iter()
                .all(|b| b.untriaged_count > 0 && b.oldest_created_at <= finished_at)
    }
}

pub(crate) fn security_findings_triage_outcome(
    inputs: &SecurityFindingsTriageInputs,
    settings: &Settings,
    finished_at: DateTime<Utc>,
) -> Outcome {
    let min_sev = settings
        .label(TRIAGE_MIN_SEVERITY.key)
        .and_then(|raw| ThreatSeverity::parse_label(&raw));
    let mut any_fail = false;
    let mut any_unproven = inputs.region_count == 0
        || inputs.regions_with_gaps > 0
        || inputs.regions_without_detector_or_hub > 0
        || inputs.unparseable_or_missing_timestamps > 0
        || inputs.unknown_severity_findings > 0
        || inputs.unrecognized_state_findings > 0
        || !inputs.unknown_securityhub_products.is_empty()
        || min_sev.is_none();

    if let Some(min) = min_sev {
        for severity in [
            ThreatSeverity::Low,
            ThreatSeverity::Medium,
            ThreatSeverity::High,
            ThreatSeverity::Critical,
        ] {
            if severity < min {
                continue;
            }
            let sla = triage_sla_hours_for(settings, severity);
            if sla.is_none() {
                any_unproven = true;
                continue;
            }
            if let Some(hours) = sla
                && let Some(band) = inputs.bands.iter().find(|b| b.severity == severity)
            {
                match exceeds_hours_checked(finished_at, band.oldest_created_at, i64::from(hours)) {
                    Some(true) => any_fail = true,
                    Some(false) => {}
                    None => any_unproven = true,
                }
            }
        }
    }

    if any_fail {
        Outcome::Failed
    } else if any_unproven {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    }
}

fn judge_security_findings_triage(judged: &Judged<'_>) -> Option<Outcome> {
    if !judged
        .settings
        .conforms(SECURITY_FINDINGS_TRIAGE_PARAMS.parameters)
    {
        return None;
    }
    match serde_json::from_value::<JudgedPayload<SecurityFindingsTriageInputs>>(
        judged.judged.clone(),
    )
    .ok()?
    {
        JudgedPayload::Unreadable { call } => {
            (!call.is_empty()).then_some(Outcome::InsufficientEvidence)
        }
        JudgedPayload::Evaluated(inputs) => inputs
            .consistent(&judged.settings, judged.finished_at)
            .then(|| {
                security_findings_triage_outcome(&inputs, &judged.settings, judged.finished_at)
            }),
    }
}
