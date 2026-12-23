//! Datadog log retention, archive, and detection-rule evaluation as pure functions of what one
//! run read.
//!
//! A stored receipt carries every input observed during the run and the operator parameters used,
//! and each recorded check carries its operator settings and compact `O(1)` judged inputs
//! (`JudgedInputs`), so both [`Receipt::replay`] and connector-check replay (`JUDGE`) reproduce
//! the verdict deterministically offline with zero network or database access.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::Failure;
use crate::{
    connector_contract::{
        CheckResult, Collection, CollectionRun, Coverage, CoverageReason, CoverageState,
        FailingResource, Observation, Outcome as ContractOutcome, Provider, RuleIdentity, Target,
        catalog::{CatalogRule, RuleVersion},
        health::{HealthChange, HealthState},
        portable::{self, Judge, Judged},
        rebuilt_coverage, settle,
    },
    test_settings::{
        self, Bounds, Control, Kind, Parameter, ParameterInput, RuleParameterInput, RuleParameters,
        Settings,
    },
};

/// Narrowest read-only Datadog RBAC permissions required by this connector (explicitly omitting
/// `logs_read_data` and `logs_read_index_data` so raw log contents are never readable).
pub(crate) const PERM_LOGS_READ_CONFIG: &str = "logs_read_config";
pub(crate) const PERM_LOGS_READ_ARCHIVES: &str = "logs_read_archives";
pub(crate) const PERM_SECURITY_RULES_READ: &str = "security_monitoring_rules_read";
pub(crate) const PERM_MONITORS_READ: &str = "monitors_read";

/// Every Datadog RBAC permission the connector reads with; strictly read-only.
pub const PERMISSIONS: [&str; 4] = [
    PERM_LOGS_READ_CONFIG,
    PERM_LOGS_READ_ARCHIVES,
    PERM_SECURITY_RULES_READ,
    PERM_MONITORS_READ,
];

pub const RULE_ID: &str = "datadog-log-retention-archives-and-detection-rules";
pub const RULE_VERSION: &str = "datadog-log-retention-archives-and-detection-rules@1";
pub const SOURCE: &str = "Datadog API";
pub const COLLECTOR_VERSION: &str = "datadog-collector@1";

/// Parameter name reported in `missing_parameters` and observations.
pub(crate) const MIN_LOG_RETENTION_DAYS_PARAMETER: &str = "minLogRetentionDays";

/// Maximum source names interpolated into one summary observation detail so `facts` always stays
/// well within `portable::MAX_BYTES` even for large organizations.
const MAX_SUMMARY_NAMES: usize = 20;

/// Maximum UTF-8 bytes kept from a single source name or archive query interpolated into a summary
/// observation so bounded lists stay concise and never bloat portable bundles.
const MAX_SUMMARY_ITEM_BYTES: usize = 160;

pub const RULE: RuleIdentity = RuleIdentity {
    id: RULE_ID,
    version: RULE_VERSION,
    provider: Provider::Datadog,
    permissions: &PERMISSIONS,
    check_prefix: "datadog-log-retention-archives-and-detection-rules",
    record_addressed: true,
    title: "Datadog log retention, archives and detection rules",
    statement: "Every Datadog log index must retain logs for at least the operator's required retention period, at least one working log archive must exist, and at least one enabled Cloud SIEM detection rule or active log, audit, or event alert monitor must be active.",
};

pub const CATALOG: CatalogRule = CatalogRule {
    rule: RULE,
    resource_scope: "All log indexes, log archives, Cloud SIEM security monitoring rules, and alerting monitors in one connected Datadog site.",
    how_to_fix: "Update any Datadog log index whose effective retention (Standard or Flex Logs tier) is below the required period, configure at least one working log archive (S3, Azure Blob, or GCS), and enable at least one Cloud SIEM security detection rule or active log, audit, or event alert monitor. When evidence is insufficient, grant the read-only permissions (logs_read_config, logs_read_archives, security_monitoring_rules_read, monitors_read), set Required log retention period on this test's Settings page, and run the check again.",
    versions: &[RuleVersion {
        version: RULE_VERSION,
        checks: "Checks Datadog log index retention, working log archives, and active detection rules or alert monitors. Reads log indexes (GET /api/v1/logs/config/indexes), log archives (GET /api/v2/logs/config/archives), Cloud SIEM security monitoring rules (GET /api/v2/security_monitoring/rules), and monitors (GET /api/v1/monitor), comparing each index's effective retention (the greater of Standard and Flex Logs retention days) against the operator's required retention period.",
        passes_when: "Log indexes, log archives, and monitors were read in full (and Cloud SIEM security monitoring rules were either read in full or reported as not enabled on the plan), Required log retention period is set, at least one log index exists and every index meets the required retention period, at least one log archive is WORKING or WORKING_AUTH_LEGACY, and at least one Cloud SIEM detection rule is enabled or at least one log, audit, or event alert monitor is active.",
        fails_when: "Readable Datadog configuration shows no log indexes or an index with no retention or effective retention below the operator's required period, no log archives or every configured archive FAILING, or zero enabled Cloud SIEM detection rules and zero active log, audit, or event alert monitors.",
        insufficient_when: "The API or Application key is unreadable or refused, any required permission is missing, Log Management indexes or archives are unlicensed (HTTP 404 or entitlement refusal), pagination is truncated or hits HTTP 429 limits, no archive is WORKING and at least one is in UNKNOWN state, or Required log retention period is unset while no definitive failure was observed.",
        ..RuleVersion::BASE
    }],
};

/// Minimum whole number of days Datadog log indexes must retain logs. No default is invented; it
/// starts unset until an operator sets their organization's policy on the test's Settings page.
pub const MIN_LOG_RETENTION_DAYS: Parameter = Parameter {
    key: "min_log_retention_days",
    label: "Required log retention period",
    description: "Minimum whole number of days Datadog log indexes must retain logs (Standard or Flex Logs tier).",
    kind: Kind::Days,
    default: None,
    valid_name: test_settings::valid_positive_days,
    name_hint: "",
    ignore_case: false,
};

/// All operator parameters of the Datadog rule.
pub const PARAMETERS: RuleParameters = RuleParameters {
    rule_id: RULE.id,
    parameters: &[MIN_LOG_RETENTION_DAYS],
};

/// UI control metadata and numeric bounds (`1..=u16::MAX` days) for `min_log_retention_days`.
pub const PARAMETER_INPUTS: &[RuleParameterInput] = &[RuleParameterInput {
    rule_id: RULE.id,
    key: MIN_LOG_RETENTION_DAYS.key,
    input: ParameterInput {
        control: Control::Days,
        bounds: Some(Bounds {
            min: 1,
            max: Some(test_settings::MAX_DAYS as u32),
        }),
        options: &[],
    },
}];

/// Offline replay judge for [`RULE`].
pub const JUDGE: Judge = Judge {
    rule_id: RULE.id,
    rule_version: RULE.version,
    judge: judge_datadog,
};

/// Why one Datadog read endpoint did not finish cleanly.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = DatadogSourceError)]
pub enum SourceError {
    /// Datadog refused the API key or Application key (`401` or auth `403`).
    Authentication,
    /// The Application key lacks the RBAC permission for this endpoint (`403`).
    PermissionDenied,
    /// Bare `403 Forbidden` with no specific message; resolved in `observe()` after all endpoints
    /// complete so revoked App keys are never misclassified as missing RBAC permissions.
    ForbiddenAmbiguous,
    /// Datadog returned `404` or an entitlement `403` because the product is not enabled on the
    /// organization's plan.
    PlanNotIncluded,
    /// HTTP 429 persisted beyond the retry budget or run deadline.
    RateLimited,
    /// A subsequent page failed, repeated an ID, stopped short of `total_count`, or exceeded
    /// `MAX_PAGES`.
    PaginationGap,
    /// Network failure, timeout, redirect, or 5xx from Datadog.
    Unavailable,
    /// Malformed JSON, missing expected array, blank identifier, or negative count.
    InvalidResponse,
    /// Response body was larger than the deployment's connector response size limit.
    ResponseTooLarge,
}

/// Maps a Datadog API error to a contract [`CoverageReason`]. Expired or invalid credentials
/// (`Authentication`) are never classified as `MissingPermission`.
pub(crate) fn coverage_reason(error: SourceError) -> CoverageReason {
    match error {
        SourceError::PermissionDenied => CoverageReason::MissingPermission,
        SourceError::PlanNotIncluded => CoverageReason::OutOfLicence,
        SourceError::RateLimited => CoverageReason::RateLimit,
        SourceError::PaginationGap => CoverageReason::PaginationGap,
        SourceError::Authentication => CoverageReason::CredentialRefused,
        SourceError::ForbiddenAmbiguous
        | SourceError::Unavailable
        | SourceError::InvalidResponse
        | SourceError::ResponseTooLarge => CoverageReason::SourceUnavailable,
    }
}

/// Derives connection health from the Datadog API outcomes of one run.
///
/// An unset `min_log_retention_days` parameter leaves connection health `Verified` when all four
/// Datadog endpoints answered in full. Invalid or revoked credentials record `Revoked` with
/// `reason: None`.
pub fn run_health(inputs: &Inputs, failure: Option<Failure>) -> HealthChange {
    if let Some(failure) = failure {
        return match failure {
            Failure::SecretUnreadable | Failure::CredentialsRefused => HealthChange {
                state: HealthState::Revoked,
                reason: None,
            },
            Failure::RateLimited => HealthChange {
                state: HealthState::Degraded,
                reason: Some(CoverageReason::RateLimit),
            },
            Failure::SourceUnavailable => HealthChange {
                state: HealthState::Degraded,
                reason: Some(CoverageReason::SourceUnavailable),
            },
        };
    }
    let effective_security_rules_error = if inputs.cloud_siem_unlicensed() {
        None
    } else {
        inputs.security_rules_error
    };
    let errors = [
        inputs.indexes_error,
        inputs.archives_error,
        effective_security_rules_error,
        inputs.monitors_error,
    ];
    if errors.contains(&Some(SourceError::Authentication)) {
        return HealthChange {
            state: HealthState::Revoked,
            reason: None,
        };
    }
    if errors.contains(&Some(SourceError::PermissionDenied)) {
        return HealthChange {
            state: HealthState::Degraded,
            reason: Some(CoverageReason::MissingPermission),
        };
    }
    if errors.contains(&Some(SourceError::RateLimited)) {
        return HealthChange {
            state: HealthState::Degraded,
            reason: Some(CoverageReason::RateLimit),
        };
    }
    if errors.contains(&Some(SourceError::PaginationGap)) {
        return HealthChange {
            state: HealthState::Degraded,
            reason: Some(CoverageReason::PaginationGap),
        };
    }
    if errors.iter().any(|error| {
        matches!(
            error,
            Some(
                SourceError::Unavailable
                    | SourceError::InvalidResponse
                    | SourceError::ResponseTooLarge
                    | SourceError::ForbiddenAmbiguous
            )
        )
    }) {
        return HealthChange {
            state: HealthState::Degraded,
            reason: Some(CoverageReason::SourceUnavailable),
        };
    }
    if errors.contains(&Some(SourceError::PlanNotIncluded)) {
        return HealthChange {
            state: HealthState::Degraded,
            reason: Some(CoverageReason::OutOfLicence),
        };
    }
    HealthChange {
        state: HealthState::Verified,
        reason: None,
    }
}

/// Operator settings resolved for [`PARAMETERS`]. `min_log_retention_days` starts unset (`None`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = DatadogParameters)]
pub struct Parameters {
    /// Minimum whole number of days Datadog log indexes must retain logs; null while unset.
    #[schema(required = true)]
    pub min_log_retention_days: Option<u32>,
}

impl Parameters {
    pub fn from_settings(settings: &Settings) -> Self {
        Self {
            min_log_retention_days: settings.days(MIN_LOG_RETENTION_DAYS.key).map(u32::from),
        }
    }
}

/// One Datadog log index observed from `GET /api/v1/logs/config/indexes`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LogIndex {
    pub name: String,
    pub filter_query: Option<String>,
    pub standard_retention_days: Option<u64>,
    pub flex_retention_days: Option<u64>,
    pub is_rate_limited: bool,
}

impl LogIndex {
    /// Effective retention across Standard and Flex Logs tiers. Per Datadog's documented schema,
    /// `num_flex_logs_retention_days` is the **total** retention across Standard and Flex tiers
    /// (not additive with `num_retention_days`), so effective retention is the maximum of the two.
    pub fn effective_retention_days(&self) -> Option<u64> {
        match (self.standard_retention_days, self.flex_retention_days) {
            (Some(standard), Some(flex)) => Some(standard.max(flex)),
            (Some(standard), None) => Some(standard),
            (None, Some(flex)) => Some(flex),
            (None, None) => None,
        }
    }
}

/// Delivery state of a Datadog log archive (`GET /api/v2/logs/config/archives`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = DatadogArchiveState)]
pub enum ArchiveState {
    Working,
    WorkingAuthLegacy,
    Failing,
    Unknown,
}

impl ArchiveState {
    pub fn is_working(self) -> bool {
        matches!(self, Self::Working | Self::WorkingAuthLegacy)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Working => "working",
            Self::WorkingAuthLegacy => "working_auth_legacy",
            Self::Failing => "failing",
            Self::Unknown => "unknown",
        }
    }
}

/// One Datadog log archive observed from `GET /api/v2/logs/config/archives` (credentials stripped).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LogArchive {
    pub id: String,
    pub name: String,
    pub destination_type: String,
    pub destination_target: String,
    pub query: String,
    pub state: ArchiveState,
}

/// One security monitoring rule observed from `GET /api/v2/security_monitoring/rules`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SecurityRule {
    pub id: String,
    pub name: String,
    pub is_enabled: bool,
    pub is_deleted: bool,
    pub is_default: bool,
    pub rule_type: String,
    pub severities: Vec<String>,
}

impl SecurityRule {
    /// Whether this rule is a Cloud SIEM detection rule (`log_detection` or `signal_correlation`)
    /// rather than a CSPM, Workload Protection, or App & API Protection rule.
    pub fn is_cloud_siem_rule(&self) -> bool {
        matches!(
            self.rule_type.trim().to_ascii_lowercase().as_str(),
            "log_detection" | "signal_correlation"
        )
    }
}

/// One Datadog monitor observed from `GET /api/v1/monitor`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Monitor {
    pub id: i64,
    pub name: String,
    pub monitor_type: String,
    pub overall_state: Option<String>,
    pub priority: Option<i64>,
    pub is_deleted: bool,
    pub is_draft: bool,
    pub muted_all_indefinitely: bool,
    pub muted_all_until: Option<i64>,
}

impl Monitor {
    /// Whether this monitor is globally muted (`options.silenced["*"]`) as of `observed_at`.
    pub fn is_muted_all_at(&self, observed_at: DateTime<Utc>) -> bool {
        self.muted_all_indefinitely
            || self
                .muted_all_until
                .is_some_and(|until| until > observed_at.timestamp())
    }

    /// Whether this monitor is active (non-deleted, non-draft, not globally muted) at
    /// `observed_at`.
    pub fn is_active_at(&self, observed_at: DateTime<Utc>) -> bool {
        !self.is_deleted && !self.is_draft && !self.is_muted_all_at(observed_at)
    }

    /// Whether this monitor is a log, audit, or event alerting monitor.
    pub fn is_log_or_security_alert(&self) -> bool {
        matches!(
            self.monitor_type.trim().to_ascii_lowercase().as_str(),
            "log alert" | "audit alert" | "event alert" | "event-v2 alert"
        )
    }

    fn priority_severity(&self) -> Option<&'static str> {
        match self.priority {
            Some(1) => Some("critical"),
            Some(2) => Some("high"),
            Some(3) => Some("medium"),
            Some(4) => Some("low"),
            Some(5) => Some("info"),
            _ => None,
        }
    }
}

/// Everything one run read from Datadog. Stored in full in `datadog_runs.receipt` for offline
/// replay; contains zero API keys, Application keys, or archive integration credentials.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Inputs {
    pub observed_at: DateTime<Utc>,
    pub indexes: Vec<LogIndex>,
    pub indexes_error: Option<SourceError>,
    pub archives: Vec<LogArchive>,
    pub archives_error: Option<SourceError>,
    pub security_rules: Vec<SecurityRule>,
    pub security_rules_error: Option<SourceError>,
    pub monitors: Vec<Monitor>,
    pub monitors_error: Option<SourceError>,
    pub missing_permissions: Vec<String>,
}

impl Inputs {
    /// Whether page 0 of `GET /api/v2/security_monitoring/rules` reported that Cloud SIEM is not
    /// enabled on this Datadog plan (`PlanNotIncluded` with zero partial pages read).
    pub fn cloud_siem_unlicensed(&self) -> bool {
        self.security_rules_error == Some(SourceError::PlanNotIncluded)
            && self.security_rules.is_empty()
    }
}

/// Rule outcome mirrored onto the Datadog connection API.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = DatadogOutcome)]
pub enum Outcome {
    Passed,
    Failed,
    InsufficientEvidence,
}

impl Outcome {
    pub fn contract(self) -> ContractOutcome {
        match self {
            Self::Passed => ContractOutcome::Passed,
            Self::Failed => ContractOutcome::Failed,
            Self::InsufficientEvidence => ContractOutcome::InsufficientEvidence,
        }
    }

    pub fn from_contract(outcome: ContractOutcome) -> Self {
        match outcome {
            ContractOutcome::Passed => Self::Passed,
            ContractOutcome::Failed => Self::Failed,
            ContractOutcome::InsufficientEvidence | ContractOutcome::NotApplicable => {
                Self::InsufficientEvidence
            }
        }
    }

    pub fn as_str(self) -> &'static str {
        self.contract().as_str()
    }
}

/// Retention standing of one Datadog log index.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = DatadogIndexStanding)]
pub enum IndexStanding {
    MeetsRetention,
    ShortRetention,
    NoRetention,
    UnsetThreshold,
}

/// Whether a summarized detection rule came from Cloud SIEM or Datadog Monitors.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = DatadogDetectionRuleSource)]
pub enum DetectionRuleSource {
    SecurityMonitoring,
    Monitor,
}

/// Severity counts across enabled detection rules and active log/security alert monitors.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = DatadogSeverityCounts)]
pub struct SeverityCounts {
    pub critical: u32,
    pub high: u32,
    pub medium: u32,
    pub low: u32,
    pub info: u32,
    pub other: u32,
}

impl SeverityCounts {
    fn record(&mut self, highest_severity: Option<&str>) {
        match highest_severity {
            Some("critical") => self.critical = self.critical.saturating_add(1),
            Some("high") => self.high = self.high.saturating_add(1),
            Some("medium") => self.medium = self.medium.saturating_add(1),
            Some("low") => self.low = self.low.saturating_add(1),
            Some("info") => self.info = self.info.saturating_add(1),
            _ => self.other = self.other.saturating_add(1),
        }
    }
}

/// Per-index retention finding exposed on the connection view and stored in the receipt.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = DatadogIndexFinding)]
pub struct IndexFinding {
    pub name: String,
    #[schema(required = true)]
    pub standard_retention_days: Option<u64>,
    #[schema(required = true)]
    pub flex_retention_days: Option<u64>,
    #[schema(required = true)]
    pub effective_retention_days: Option<u64>,
    #[schema(required = true)]
    pub filter_query: Option<String>,
    pub is_rate_limited: bool,
    pub standing: IndexStanding,
}

/// Per-archive finding exposed on the connection view and stored in the receipt.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = DatadogArchiveFinding)]
pub struct ArchiveFinding {
    pub id: String,
    pub name: String,
    pub destination_type: String,
    pub destination_target: String,
    pub query: String,
    pub state: ArchiveState,
}

/// Enabled detection rule or active log/security monitor summary.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = DatadogDetectionRuleSummary)]
pub struct DetectionRuleSummary {
    pub id: String,
    pub name: String,
    pub rule_type: String,
    pub source: DetectionRuleSource,
    #[schema(required = true)]
    pub highest_severity: Option<String>,
    pub severities: Vec<String>,
}

/// Full Datadog assessment stored in the receipt and returned on the connection view.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = DatadogAssessment)]
pub struct Assessment {
    pub outcome: Outcome,
    pub coverage: CoverageState,
    pub coverage_reasons: Vec<CoverageReason>,
    pub missing_parameters: Vec<String>,
    #[schema(required = true)]
    pub required_retention_days: Option<u32>,
    pub indexes_total: u32,
    pub indexes_meeting_retention: u32,
    pub indexes_short_retention: u32,
    pub indexes_without_retention: u32,
    pub working_archives: u32,
    pub failing_archives: u32,
    pub unknown_archives: u32,
    pub enabled_security_rules: u32,
    pub active_log_monitors: u32,
    pub active_monitors_total: u32,
    pub enabled_detection_rules_total: u32,
    pub severity_counts: SeverityCounts,
    pub indexes: Vec<IndexFinding>,
    pub archives: Vec<ArchiveFinding>,
    pub detection_rules: Vec<DetectionRuleSummary>,
    pub sources_without_retention: Vec<String>,
    pub sources_without_archive: Vec<String>,
    pub missing_permissions: Vec<String>,
}

/// Compact `O(1)` canonical summary attached to [`CheckResult`] via `.with_judged(...)` so
/// portable exports always fit within `portable::MAX_BYTES` (64 KiB) for any organization size
/// while replaying deterministically offline against `judged.settings` and `judged.finished_at`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct JudgedInputs {
    pub indexes_readable: bool,
    pub indexes_total: u32,
    pub indexes_without_retention: u32,
    pub min_positive_effective_retention_days: Option<u64>,
    pub archives_readable: bool,
    pub working_archives: u32,
    pub failing_archives: u32,
    pub unknown_archives: u32,
    pub security_rules_readable: bool,
    pub monitors_readable: bool,
    pub enabled_security_rules: u32,
    pub unmuted_log_monitors: u32,
    pub timed_muted_log_monitors: u32,
    pub earliest_log_monitor_unmute_at: Option<i64>,
    pub count_overflow: bool,
}

impl JudgedInputs {
    /// Checks structural consistency and checked-arithmetic invariants so tampered records are
    /// rejected during offline replay.
    pub fn consistent(&self) -> bool {
        if !self.indexes_readable {
            if self.indexes_total != 0
                || self.indexes_without_retention != 0
                || self.min_positive_effective_retention_days.is_some()
            {
                return false;
            }
        } else {
            if self.indexes_without_retention > self.indexes_total {
                return false;
            }
            let with_retention = self.indexes_total - self.indexes_without_retention;
            match (
                with_retention > 0,
                self.min_positive_effective_retention_days,
            ) {
                (true, Some(days)) if days > 0 => {}
                (false, None) => {}
                _ => return false,
            }
        }
        if !self.archives_readable {
            if self.working_archives != 0
                || self.failing_archives != 0
                || self.unknown_archives != 0
            {
                return false;
            }
        } else if self
            .working_archives
            .checked_add(self.failing_archives)
            .and_then(|total| total.checked_add(self.unknown_archives))
            .is_none()
        {
            return false;
        }
        if !self.security_rules_readable && self.enabled_security_rules != 0 {
            return false;
        }
        if !self.monitors_readable {
            if self.unmuted_log_monitors != 0
                || self.timed_muted_log_monitors != 0
                || self.earliest_log_monitor_unmute_at.is_some()
            {
                return false;
            }
        } else if (self.timed_muted_log_monitors > 0)
            != self.earliest_log_monitor_unmute_at.is_some()
        {
            return false;
        }
        let sum_overflows = self
            .enabled_security_rules
            .checked_add(self.unmuted_log_monitors)
            .and_then(|total| total.checked_add(self.timed_muted_log_monitors))
            .is_none();
        if self.count_overflow {
            if !sum_overflows
                && self.enabled_security_rules != u32::MAX
                && self.unmuted_log_monitors != u32::MAX
                && self.timed_muted_log_monitors != u32::MAX
            {
                return false;
            }
        } else if sum_overflows {
            return false;
        }
        true
    }

    /// Recomputes the contract outcome offline from compact judged inputs, recorded settings, and
    /// `observed_at` (`finished_at`), never calling `Utc::now()`.
    pub fn outcome(
        &self,
        parameters: &Parameters,
        observed_at: DateTime<Utc>,
    ) -> Option<ContractOutcome> {
        if !self.consistent() {
            return None;
        }
        let mut retention_failed = false;
        let mut setting_needed = false;
        if self.indexes_readable {
            if self.indexes_total == 0 || self.indexes_without_retention > 0 {
                retention_failed = true;
            } else if let Some(required) = parameters.min_log_retention_days {
                if let Some(min_days) = self.min_positive_effective_retention_days
                    && min_days < u64::from(required)
                {
                    retention_failed = true;
                }
            } else {
                setting_needed = true;
            }
        }

        let mut archive_failed = false;
        let mut archive_undecided = false;
        if self.archives_readable {
            let archives_total = self
                .working_archives
                .checked_add(self.failing_archives)?
                .checked_add(self.unknown_archives)?;
            if archives_total == 0
                || (self.working_archives == 0
                    && self.failing_archives > 0
                    && self.unknown_archives == 0)
            {
                archive_failed = true;
            } else if self.working_archives == 0 && self.unknown_archives > 0 {
                archive_undecided = true;
            }
        }

        let mut detection_failed = false;
        if self.security_rules_readable && self.monitors_readable && !self.count_overflow {
            let has_active_detection = self.enabled_security_rules > 0
                || self.unmuted_log_monitors > 0
                || self
                    .earliest_log_monitor_unmute_at
                    .is_some_and(|until| until <= observed_at.timestamp());
            if !has_active_detection {
                detection_failed = true;
            }
        }

        Some(if retention_failed || archive_failed || detection_failed {
            ContractOutcome::Failed
        } else if !self.indexes_readable
            || !self.archives_readable
            || !self.security_rules_readable
            || !self.monitors_readable
            || self.count_overflow
            || archive_undecided
            || setting_needed
        {
            ContractOutcome::InsufficientEvidence
        } else {
            ContractOutcome::Passed
        })
    }
}

fn severity_sort_rank(severity: Option<&str>) -> u8 {
    match severity {
        Some("critical") => 0,
        Some("high") => 1,
        Some("medium") => 2,
        Some("low") => 3,
        Some("info") => 4,
        Some(_) => 5,
        None => 6,
    }
}

fn evaluate(inputs: &Inputs, parameters: &Parameters) -> (Assessment, JudgedInputs) {
    let observed_any = inputs.indexes_error.is_none()
        || inputs.archives_error.is_none()
        || inputs.security_rules_error.is_none()
        || inputs.monitors_error.is_none()
        || !inputs.indexes.is_empty()
        || !inputs.archives.is_empty()
        || !inputs.security_rules.is_empty()
        || !inputs.monitors.is_empty();

    let effective_security_rules_error = if inputs.cloud_siem_unlicensed() {
        None
    } else {
        inputs.security_rules_error
    };
    let mut coverage = Coverage::complete();
    for error in [
        inputs.indexes_error,
        inputs.archives_error,
        effective_security_rules_error,
        inputs.monitors_error,
    ]
    .into_iter()
    .flatten()
    {
        coverage = coverage.and(observed_any, coverage_reason(error));
    }

    let mut missing_parameters = Vec::new();
    let mut sources_without_retention = Vec::new();
    let mut index_findings = Vec::new();
    let mut indexes_total = 0u32;
    let mut indexes_meeting_retention = 0u32;
    let mut indexes_short_retention = 0u32;
    let mut indexes_without_retention = 0u32;
    let mut min_positive_effective: Option<u64> = None;
    let mut retention_failed = false;

    if inputs.indexes_error.is_none() {
        let mut by_name: BTreeMap<&str, &LogIndex> = BTreeMap::new();
        for index in &inputs.indexes {
            by_name.insert(index.name.as_str(), index);
        }
        if by_name.is_empty() {
            retention_failed = true;
            sources_without_retention.push("No Datadog log indexes configured".to_owned());
        } else {
            indexes_total = u32::try_from(by_name.len()).unwrap_or(u32::MAX);
            for index in by_name.into_values() {
                let effective = index.effective_retention_days();
                let standing = match effective {
                    None | Some(0) => {
                        retention_failed = true;
                        indexes_without_retention = indexes_without_retention.saturating_add(1);
                        sources_without_retention.push(index.name.clone());
                        IndexStanding::NoRetention
                    }
                    Some(days) => {
                        min_positive_effective =
                            Some(min_positive_effective.map_or(days, |current| current.min(days)));
                        match parameters.min_log_retention_days {
                            Some(required) if days >= u64::from(required) => {
                                indexes_meeting_retention =
                                    indexes_meeting_retention.saturating_add(1);
                                IndexStanding::MeetsRetention
                            }
                            Some(_) => {
                                retention_failed = true;
                                indexes_short_retention = indexes_short_retention.saturating_add(1);
                                IndexStanding::ShortRetention
                            }
                            None => IndexStanding::UnsetThreshold,
                        }
                    }
                };
                index_findings.push(IndexFinding {
                    name: index.name.clone(),
                    standard_retention_days: index.standard_retention_days,
                    flex_retention_days: index.flex_retention_days,
                    effective_retention_days: effective,
                    filter_query: index.filter_query.clone(),
                    is_rate_limited: index.is_rate_limited,
                    standing,
                });
            }
            if parameters.min_log_retention_days.is_none()
                && indexes_total > indexes_without_retention
            {
                missing_parameters.push(MIN_LOG_RETENTION_DAYS_PARAMETER.to_owned());
                coverage = coverage.and(true, CoverageReason::SettingNotSet);
            }
        }
    }

    let mut archive_findings = Vec::new();
    let mut working_archives = 0u32;
    let mut failing_archives = 0u32;
    let mut unknown_archives = 0u32;
    let mut archive_failed = false;
    let mut archive_undecided = false;
    let mut sources_without_archive = Vec::new();

    if inputs.archives_error.is_none() {
        let mut by_id: BTreeMap<&str, &LogArchive> = BTreeMap::new();
        for archive in &inputs.archives {
            by_id.insert(archive.id.as_str(), archive);
        }
        for archive in by_id.into_values() {
            match archive.state {
                ArchiveState::Working | ArchiveState::WorkingAuthLegacy => {
                    working_archives = working_archives.saturating_add(1);
                }
                ArchiveState::Failing => {
                    failing_archives = failing_archives.saturating_add(1);
                }
                ArchiveState::Unknown => {
                    unknown_archives = unknown_archives.saturating_add(1);
                }
            }
            archive_findings.push(ArchiveFinding {
                id: archive.id.clone(),
                name: archive.name.clone(),
                destination_type: archive.destination_type.clone(),
                destination_target: archive.destination_target.clone(),
                query: archive.query.clone(),
                state: archive.state,
            });
        }
        archive_findings.sort_by(|a, b| (&a.name, &a.id).cmp(&(&b.name, &b.id)));
        if archive_findings.is_empty()
            || (working_archives == 0 && failing_archives > 0 && unknown_archives == 0)
        {
            archive_failed = true;
        } else if working_archives == 0 && unknown_archives > 0 {
            archive_undecided = true;
            coverage = coverage.and(true, CoverageReason::NotStated);
        }
        if working_archives == 0 {
            if inputs.indexes_error.is_none() && !index_findings.is_empty() {
                sources_without_archive = index_findings
                    .iter()
                    .map(|index| index.name.clone())
                    .collect();
            } else {
                sources_without_archive.push("All Datadog log sources".to_owned());
            }
        }
    }

    let mut detection_rules = Vec::new();
    let mut severity_counts = SeverityCounts::default();
    let mut enabled_security_count: usize = 0;
    let mut active_log_monitors_count: usize = 0;
    let mut active_monitors_total_count: usize = 0;
    let mut unmuted_log_monitors: usize = 0;
    let mut timed_muted_log_monitors: usize = 0;
    let mut earliest_log_monitor_unmute_at: Option<i64> = None;

    if inputs.security_rules_error.is_none() {
        let mut by_id: BTreeMap<&str, &SecurityRule> = BTreeMap::new();
        for rule in &inputs.security_rules {
            by_id.insert(rule.id.as_str(), rule);
        }
        for rule in by_id.into_values() {
            if rule.is_enabled && !rule.is_deleted && rule.is_cloud_siem_rule() {
                enabled_security_count = enabled_security_count.saturating_add(1);
                let highest_severity = rule.severities.first().cloned();
                severity_counts.record(highest_severity.as_deref());
                detection_rules.push(DetectionRuleSummary {
                    id: rule.id.clone(),
                    name: rule.name.clone(),
                    rule_type: rule.rule_type.clone(),
                    source: DetectionRuleSource::SecurityMonitoring,
                    highest_severity,
                    severities: rule.severities.clone(),
                });
            }
        }
    }

    if inputs.monitors_error.is_none() {
        let mut by_id: BTreeMap<i64, &Monitor> = BTreeMap::new();
        for monitor in &inputs.monitors {
            by_id.insert(monitor.id, monitor);
        }
        for monitor in by_id.into_values() {
            if monitor.is_active_at(inputs.observed_at) {
                active_monitors_total_count = active_monitors_total_count.saturating_add(1);
            }
            if !monitor.is_deleted && !monitor.is_draft && monitor.is_log_or_security_alert() {
                if !monitor.muted_all_indefinitely {
                    if let Some(until) = monitor.muted_all_until {
                        timed_muted_log_monitors = timed_muted_log_monitors.saturating_add(1);
                        earliest_log_monitor_unmute_at = Some(
                            earliest_log_monitor_unmute_at
                                .map_or(until, |earliest| earliest.min(until)),
                        );
                    } else {
                        unmuted_log_monitors = unmuted_log_monitors.saturating_add(1);
                    }
                }
                if !monitor.is_muted_all_at(inputs.observed_at) {
                    active_log_monitors_count = active_log_monitors_count.saturating_add(1);
                    let highest_severity = monitor.priority_severity().map(str::to_owned);
                    let severities = highest_severity.iter().cloned().collect();
                    severity_counts.record(highest_severity.as_deref());
                    detection_rules.push(DetectionRuleSummary {
                        id: monitor.id.to_string(),
                        name: monitor.name.clone(),
                        rule_type: monitor.monitor_type.clone(),
                        source: DetectionRuleSource::Monitor,
                        highest_severity,
                        severities,
                    });
                }
            }
        }
    }

    detection_rules.sort_by(|a, b| {
        severity_sort_rank(a.highest_severity.as_deref())
            .cmp(&severity_sort_rank(b.highest_severity.as_deref()))
            .then_with(|| a.name.cmp(&b.name))
            .then_with(|| a.id.cmp(&b.id))
    });

    let enabled_security_u32 = u32::try_from(enabled_security_count).ok();
    let active_log_monitors_u32 = u32::try_from(active_log_monitors_count).ok();
    let unmuted_log_monitors_u32 = u32::try_from(unmuted_log_monitors).ok();
    let timed_muted_log_monitors_u32 = u32::try_from(timed_muted_log_monitors).ok();
    let detection_total_checked = enabled_security_u32
        .zip(active_log_monitors_u32)
        .and_then(|(rules, monitors)| rules.checked_add(monitors));
    let count_overflow = detection_total_checked.is_none()
        || unmuted_log_monitors_u32.is_none()
        || timed_muted_log_monitors_u32.is_none()
        || enabled_security_u32
            .zip(unmuted_log_monitors_u32)
            .and_then(|(rules, unmuted)| rules.checked_add(unmuted))
            .zip(timed_muted_log_monitors_u32)
            .and_then(|(sum, timed)| sum.checked_add(timed))
            .is_none();

    let security_rules_decided =
        inputs.security_rules_error.is_none() || inputs.cloud_siem_unlicensed();
    let mut detection_failed = false;
    if security_rules_decided && inputs.monitors_error.is_none() {
        if let Some(total) = detection_total_checked {
            if total == 0 {
                detection_failed = true;
            }
        } else {
            coverage = coverage.and(true, CoverageReason::SourceUnavailable);
        }
    }

    let evaluated = if retention_failed || archive_failed || detection_failed {
        ContractOutcome::Failed
    } else if count_overflow || archive_undecided || !missing_parameters.is_empty() {
        ContractOutcome::InsufficientEvidence
    } else {
        ContractOutcome::Passed
    };
    let settled = settle(&coverage, evaluated);
    if settled == ContractOutcome::Failed {
        coverage = coverage.without_setting_not_set();
        missing_parameters.clear();
    }

    let missing_permissions: Vec<String> = inputs
        .missing_permissions
        .iter()
        .cloned()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    let judged = JudgedInputs {
        indexes_readable: inputs.indexes_error.is_none(),
        indexes_total,
        indexes_without_retention,
        min_positive_effective_retention_days: min_positive_effective,
        archives_readable: inputs.archives_error.is_none(),
        working_archives,
        failing_archives,
        unknown_archives,
        security_rules_readable: security_rules_decided,
        monitors_readable: inputs.monitors_error.is_none(),
        enabled_security_rules: enabled_security_u32.unwrap_or(u32::MAX),
        unmuted_log_monitors: unmuted_log_monitors_u32.unwrap_or(u32::MAX),
        timed_muted_log_monitors: timed_muted_log_monitors_u32.unwrap_or(u32::MAX),
        earliest_log_monitor_unmute_at,
        count_overflow,
    };

    (
        Assessment {
            outcome: Outcome::from_contract(settled),
            coverage: coverage.state(),
            coverage_reasons: coverage.reasons().to_vec(),
            missing_parameters,
            required_retention_days: parameters.min_log_retention_days,
            indexes_total,
            indexes_meeting_retention,
            indexes_short_retention,
            indexes_without_retention,
            working_archives,
            failing_archives,
            unknown_archives,
            enabled_security_rules: enabled_security_u32.unwrap_or(u32::MAX),
            active_log_monitors: active_log_monitors_u32.unwrap_or(u32::MAX),
            active_monitors_total: u32::try_from(active_monitors_total_count).unwrap_or(u32::MAX),
            enabled_detection_rules_total: detection_total_checked.unwrap_or(u32::MAX),
            severity_counts,
            indexes: index_findings,
            archives: archive_findings,
            detection_rules,
            sources_without_retention,
            sources_without_archive,
            missing_permissions,
        },
        judged,
    )
}

/// Evaluates `inputs` under `settings`.
pub fn assess(inputs: &Inputs, settings: &Settings) -> Assessment {
    let parameters = Parameters::from_settings(settings);
    evaluate(inputs, &parameters).0
}

pub(crate) fn assess_parameters(inputs: &Inputs, parameters: &Parameters) -> Assessment {
    evaluate(inputs, parameters).0
}

fn judge_datadog(judged: &Judged<'_>) -> Option<ContractOutcome> {
    if !judged.settings.conforms(PARAMETERS.parameters) {
        return None;
    }
    let inputs = serde_json::from_value::<JudgedInputs>(judged.judged.clone())
        .ok()
        .filter(JudgedInputs::consistent)?;
    inputs.outcome(
        &Parameters::from_settings(&judged.settings),
        judged.finished_at,
    )
}

fn blocking_setting_keys(missing_parameters: &[String]) -> Vec<&'static str> {
    missing_parameters
        .iter()
        .filter_map(|name| match name.as_str() {
            MIN_LOG_RETENTION_DAYS_PARAMETER => Some(MIN_LOG_RETENTION_DAYS.key),
            _ => None,
        })
        .collect()
}

fn source_error_detail(endpoint: &str, permission: &str, error: SourceError) -> String {
    match error {
        SourceError::Authentication => {
            format!("Datadog refused the API key or Application key while reading {endpoint}.")
        }
        SourceError::PermissionDenied => format!(
            "Datadog refused {endpoint}: grant the service account's role and Application key the {permission} permission."
        ),
        SourceError::ForbiddenAmbiguous => {
            format!("Datadog returned HTTP 403 Forbidden while reading {endpoint}.")
        }
        SourceError::PlanNotIncluded => format!(
            "Datadog returned not found or an entitlement refusal for {endpoint}; this product may not be enabled on the organization's plan."
        ),
        SourceError::RateLimited => {
            format!("Datadog returned HTTP 429 beyond the retry budget while reading {endpoint}.")
        }
        SourceError::PaginationGap => format!(
            "The Datadog listing for {endpoint} stopped before its final page or returned an inconsistent count."
        ),
        SourceError::Unavailable => {
            format!("Datadog could not be reached while reading {endpoint}.")
        }
        SourceError::InvalidResponse => {
            format!("Datadog returned an unreadable or malformed response for {endpoint}.")
        }
        SourceError::ResponseTooLarge => format!(
            "Datadog returned a response for {endpoint}, but {}.",
            open_compliance_core::connector_response_limit::RESPONSE_TOO_LARGE_PHRASE
        ),
    }
}

fn truncate_summary_item(value: &str) -> String {
    if value.len() <= MAX_SUMMARY_ITEM_BYTES {
        return value.to_owned();
    }
    let end = value.floor_char_boundary(MAX_SUMMARY_ITEM_BYTES);
    format!("{}...", &value[..end])
}

fn bounded_list<I, S>(items: I, total: usize, backticked: bool) -> String
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let head = items
        .into_iter()
        .take(MAX_SUMMARY_NAMES)
        .map(|item| {
            let clipped = truncate_summary_item(item.as_ref());
            if backticked {
                format!("`{clipped}`")
            } else {
                clipped
            }
        })
        .collect::<Vec<_>>()
        .join(", ");
    if total <= MAX_SUMMARY_NAMES {
        return head;
    }
    let extra = total - MAX_SUMMARY_NAMES;
    format!("{head}, and {extra} more")
}

fn bounded_name_list(names: &[String]) -> String {
    bounded_list(names, names.len(), false)
}

fn has_catch_all_working_archive(archives: &[ArchiveFinding]) -> bool {
    archives
        .iter()
        .any(|archive| archive.state.is_working() && matches!(archive.query.trim(), "" | "*"))
}

enum DetailItem<'a> {
    Index(&'a IndexFinding),
    Archive(&'a ArchiveFinding),
    Rule(&'a DetectionRuleSummary),
}

fn detail_observation(item: &DetailItem<'_>, observed_at: DateTime<Utc>) -> Observation {
    match item {
        DetailItem::Index(index) => {
            let standard = index
                .standard_retention_days
                .map_or_else(|| "unset".to_owned(), |days| format!("{days} days"));
            let flex = index
                .flex_retention_days
                .map_or_else(|| "unset".to_owned(), |days| format!("{days} days"));
            let effective = index
                .effective_retention_days
                .map_or_else(|| "none".to_owned(), |days| format!("{days} days"));
            let filter = index.filter_query.as_deref().unwrap_or("*");
            let standing = match index.standing {
                IndexStanding::MeetsRetention => "meets required retention",
                IndexStanding::ShortRetention => "below required retention",
                IndexStanding::NoRetention => "no retention configured",
                IndexStanding::UnsetThreshold => "required retention period not set",
            };
            let rate_limit = if index.is_rate_limited {
                "daily rate limit active"
            } else {
                "not rate limited"
            };
            Observation {
                key: format!("index-{}", index.name),
                label: format!("Log index {}", index.name),
                detail: format!(
                    "Effective retention {effective} (Standard: {standard}, Flex Logs: {flex}); filter `{filter}`; {rate_limit}; {standing}."
                ),
                source: format!("{SOURCE}, GET /api/v1/logs/config/indexes"),
                observed_at,
            }
        }
        DetailItem::Archive(archive) => {
            let target = if archive.destination_target.is_empty() {
                "target unspecified"
            } else {
                archive.destination_target.as_str()
            };
            let query = if archive.query.is_empty() {
                "*"
            } else {
                archive.query.as_str()
            };
            Observation {
                key: format!("archive-{}", archive.id),
                label: format!("Log archive {}", archive.name),
                detail: format!(
                    "Destination {} ({target}); query `{query}`; state {}.",
                    archive.destination_type,
                    archive.state.as_str()
                ),
                source: format!("{SOURCE}, GET /api/v2/logs/config/archives"),
                observed_at,
            }
        }
        DetailItem::Rule(rule) => {
            let (source_tag, source_desc) = match rule.source {
                DetectionRuleSource::SecurityMonitoring => (
                    "siem",
                    format!("{SOURCE}, GET /api/v2/security_monitoring/rules"),
                ),
                DetectionRuleSource::Monitor => {
                    ("monitor", format!("{SOURCE}, GET /api/v1/monitor"))
                }
            };
            let severity = rule.highest_severity.as_deref().unwrap_or("unspecified");
            Observation {
                key: format!("rule-{source_tag}-{}", rule.id),
                label: format!("Detection rule {}", rule.name),
                detail: format!(
                    "Type {}; highest severity {severity}; severities [{}].",
                    rule.rule_type,
                    if rule.severities.is_empty() {
                        "none".to_owned()
                    } else {
                        rule.severities.join(", ")
                    }
                ),
                source: source_desc,
                observed_at,
            }
        }
    }
}

fn summary_facts(
    inputs: &Inputs,
    assessment: &Assessment,
    observed_at: DateTime<Utc>,
    compact: bool,
) -> Vec<Observation> {
    let indexes_detail = if let Some(error) = inputs.indexes_error {
        source_error_detail(
            "GET /api/v1/logs/config/indexes",
            PERM_LOGS_READ_CONFIG,
            error,
        )
    } else if assessment.indexes_total == 0 {
        "No Datadog log indexes were returned for this organization.".to_owned()
    } else if let Some(required) = assessment.required_retention_days {
        format!(
            "{} of {} log indexes meet the required {required}-day retention period; {} short, {} without retention.",
            assessment.indexes_meeting_retention,
            assessment.indexes_total,
            assessment.indexes_short_retention,
            assessment.indexes_without_retention,
        )
    } else {
        format!(
            "{} log indexes observed ({} without retention); Required log retention period (minLogRetentionDays) is not set.",
            assessment.indexes_total, assessment.indexes_without_retention
        )
    };

    let archives_detail = if let Some(error) = inputs.archives_error {
        source_error_detail(
            "GET /api/v2/logs/config/archives",
            PERM_LOGS_READ_ARCHIVES,
            error,
        )
    } else if assessment.archives.is_empty() {
        "No Datadog log archives are configured.".to_owned()
    } else if compact {
        format!(
            "{} working, {} failing, {} unknown log archive(s) configured; the run's receipt holds each archive and query.",
            assessment.working_archives, assessment.failing_archives, assessment.unknown_archives
        )
    } else {
        let mut detail = format!(
            "{} working, {} failing, {} unknown log archive(s) configured.",
            assessment.working_archives, assessment.failing_archives, assessment.unknown_archives
        );
        if assessment.working_archives > 0 && !has_catch_all_working_archive(&assessment.archives) {
            let queries: Vec<&str> = assessment
                .archives
                .iter()
                .filter(|archive| archive.state.is_working())
                .map(|archive| archive.query.as_str())
                .collect();
            detail.push_str(&format!(
                " No working catch-all (`*`) archive was found; working archives use scoped queries: {}.",
                bounded_list(queries.iter().copied(), queries.len(), true)
            ));
        }
        detail
    };

    let detection_detail = if inputs.cloud_siem_unlicensed() {
        match inputs.monitors_error {
            Some(mon_err) => format!(
                "Cloud SIEM is not enabled on this Datadog plan (0 Cloud SIEM rules). {}",
                source_error_detail("GET /api/v1/monitor", PERM_MONITORS_READ, mon_err)
            ),
            None => format!(
                "Cloud SIEM is not enabled on this Datadog plan (0 Cloud SIEM rules); {} active log, audit, or event alert monitor(s) ({} total active monitors) were observed. Severity breakdown: critical {}, high {}, medium {}, low {}, info {}, other {}.",
                assessment.active_log_monitors,
                assessment.active_monitors_total,
                assessment.severity_counts.critical,
                assessment.severity_counts.high,
                assessment.severity_counts.medium,
                assessment.severity_counts.low,
                assessment.severity_counts.info,
                assessment.severity_counts.other,
            ),
        }
    } else {
        match (inputs.security_rules_error, inputs.monitors_error) {
            (Some(sec_err), Some(mon_err)) => format!(
                "{} {}",
                source_error_detail(
                    "GET /api/v2/security_monitoring/rules",
                    PERM_SECURITY_RULES_READ,
                    sec_err
                ),
                source_error_detail("GET /api/v1/monitor", PERM_MONITORS_READ, mon_err)
            ),
            (Some(sec_err), None) => format!(
                "{} {} active log, audit, or event alert monitor(s) ({} total active monitors) were observed.",
                source_error_detail(
                    "GET /api/v2/security_monitoring/rules",
                    PERM_SECURITY_RULES_READ,
                    sec_err
                ),
                assessment.active_log_monitors,
                assessment.active_monitors_total,
            ),
            (None, Some(mon_err)) => format!(
                "{} enabled Cloud SIEM security monitoring rule(s) were observed. {}",
                assessment.enabled_security_rules,
                source_error_detail("GET /api/v1/monitor", PERM_MONITORS_READ, mon_err)
            ),
            (None, None) => format!(
                "{} enabled detection rule(s) active ({} Cloud SIEM security monitoring rule(s), {} active log, audit, or event alert monitor(s); {} total active monitors). Severity breakdown: critical {}, high {}, medium {}, low {}, info {}, other {}.",
                assessment.enabled_detection_rules_total,
                assessment.enabled_security_rules,
                assessment.active_log_monitors,
                assessment.active_monitors_total,
                assessment.severity_counts.critical,
                assessment.severity_counts.high,
                assessment.severity_counts.medium,
                assessment.severity_counts.low,
                assessment.severity_counts.info,
                assessment.severity_counts.other,
            ),
        }
    };

    let mut facts = vec![
        Observation {
            key: "log-indexes".to_owned(),
            label: "Log indexes and retention".to_owned(),
            detail: indexes_detail,
            source: SOURCE.to_owned(),
            observed_at,
        },
        Observation {
            key: "log-archives".to_owned(),
            label: "Log archives".to_owned(),
            detail: archives_detail,
            source: SOURCE.to_owned(),
            observed_at,
        },
        Observation {
            key: "detection-rules".to_owned(),
            label: "Detection and alerting rules".to_owned(),
            detail: detection_detail,
            source: SOURCE.to_owned(),
            observed_at,
        },
    ];

    if !assessment.sources_without_retention.is_empty() {
        let detail = if compact {
            format!(
                "{} log source(s) have no retention configured; the run's receipt holds the full list.",
                assessment.sources_without_retention.len()
            )
        } else {
            format!(
                "Log sources with no retention configured: {}.",
                bounded_name_list(&assessment.sources_without_retention)
            )
        };
        facts.push(Observation {
            key: "sources-without-retention".to_owned(),
            label: "Sources without retention".to_owned(),
            detail,
            source: SOURCE.to_owned(),
            observed_at,
        });
    }

    if !assessment.sources_without_archive.is_empty() {
        let detail = if compact {
            format!(
                "{} log source(s) have no working archive; the run's receipt holds the full list.",
                assessment.sources_without_archive.len()
            )
        } else {
            format!(
                "Log sources without a working archive: {}.",
                bounded_name_list(&assessment.sources_without_archive)
            )
        };
        facts.push(Observation {
            key: "sources-without-archive".to_owned(),
            label: "Sources without archive".to_owned(),
            detail,
            source: SOURCE.to_owned(),
            observed_at,
        });
    }

    for permission in &assessment.missing_permissions {
        facts.push(Observation {
            key: format!("permission-{permission}"),
            label: "Permission not granted".to_owned(),
            detail: format!(
                "Datadog refused an endpoint that requires the {permission} RBAC permission."
            ),
            source: SOURCE.to_owned(),
            observed_at,
        });
    }

    for name in &assessment.missing_parameters {
        facts.push(Observation {
            key: format!("parameter-{name}"),
            label: "Parameter not set".to_owned(),
            detail: format!(
                "The operator parameter {name} is not set on this test's Settings page, so the check cannot evaluate log retention."
            ),
            source: "Open Compliance test settings".to_owned(),
            observed_at,
        });
    }

    facts
}

fn failing_resources(inputs: &Inputs, assessment: &Assessment) -> Option<Vec<FailingResource>> {
    if assessment.outcome != Outcome::Failed
        || assessment.coverage != CoverageState::Complete
        || assessment.indexes.is_empty()
        || assessment.archives.is_empty()
        || assessment.unknown_archives > 0
    {
        return None;
    }

    let mut resources = Vec::new();
    for index in &assessment.indexes {
        match index.standing {
            IndexStanding::UnsetThreshold => return None,
            IndexStanding::MeetsRetention => continue,
            IndexStanding::NoRetention | IndexStanding::ShortRetention => {
                resources.push(FailingResource::new(
                    format!("log-index/{}", index.name),
                    &index.name,
                ));
            }
        }
    }
    // One working archive or one active detection satisfies its entire requirement.
    if assessment.working_archives == 0 {
        for archive in &assessment.archives {
            resources.push(FailingResource::new(
                format!("archive/{}", archive.id),
                format!("Archive {}", archive.id),
            ));
        }
    }
    if assessment.enabled_detection_rules_total == 0 {
        let before = resources.len();
        for rule in &inputs.security_rules {
            if !rule.is_deleted && rule.is_cloud_siem_rule() && !rule.is_enabled {
                resources.push(FailingResource::new(
                    format!("security-rule/{}", rule.id),
                    format!("Security rule {}", rule.id),
                ));
            }
        }
        for monitor in &inputs.monitors {
            if !monitor.is_deleted
                && !monitor.is_draft
                && monitor.is_log_or_security_alert()
                && monitor.is_muted_all_at(inputs.observed_at)
            {
                if monitor.id <= 0 {
                    return None;
                }
                resources.push(FailingResource::new(
                    format!("monitor/{}", monitor.id),
                    format!("Monitor {}", monitor.id),
                ));
            }
        }
        if resources.len() == before {
            return None;
        }
    }
    if resources.iter().any(|resource| {
        resource.id.chars().any(char::is_control) || resource.name.chars().any(char::is_control)
    }) {
        return None;
    }
    Some(resources)
}

/// Builds the portable [`CheckResult`] for one run, attaching `.with_judged(...)`,
/// `.with_settings(...)`, and `.with_blocking_settings(...)`, and binary-searching listed detail
/// observations so the export always fits within `portable::MAX_BYTES` (64 KiB).
#[allow(clippy::too_many_arguments)]
pub fn result(
    workspace: &str,
    target_id: &str,
    target_name: &str,
    inputs: &Inputs,
    assessment: &Assessment,
    settings: &Settings,
    started_at: DateTime<Utc>,
) -> CheckResult {
    let finished_at = inputs.observed_at;
    let parameters = Parameters::from_settings(settings);
    let (_, judged_inputs) = evaluate(inputs, &parameters);
    let judged = serde_json::to_value(&judged_inputs).unwrap_or_default();
    let blocking_settings = blocking_setting_keys(&assessment.missing_parameters);
    let resources = failing_resources(inputs, assessment);
    let facts = summary_facts(inputs, assessment, finished_at, false);

    // Prioritize non-passing items first so binary-search trimming preserves failing findings.
    let mut indexes_ordered: Vec<&IndexFinding> = assessment.indexes.iter().collect();
    indexes_ordered.sort_by_key(|index| match index.standing {
        IndexStanding::NoRetention | IndexStanding::ShortRetention => 0,
        IndexStanding::UnsetThreshold => 1,
        IndexStanding::MeetsRetention => 2,
    });
    let mut archives_ordered: Vec<&ArchiveFinding> = assessment.archives.iter().collect();
    archives_ordered.sort_by_key(|archive| match archive.state {
        ArchiveState::Failing => 0,
        ArchiveState::Unknown => 1,
        ArchiveState::WorkingAuthLegacy => 2,
        ArchiveState::Working => 3,
    });

    let mut listed: Vec<DetailItem<'_>> = Vec::with_capacity(
        indexes_ordered.len() + archives_ordered.len() + assessment.detection_rules.len(),
    );
    listed.extend(indexes_ordered.into_iter().map(DetailItem::Index));
    listed.extend(archives_ordered.into_iter().map(DetailItem::Archive));
    listed.extend(assessment.detection_rules.iter().map(DetailItem::Rule));

    let description = if inputs.indexes_error.is_some()
        || inputs.archives_error.is_some()
        || (inputs.security_rules_error.is_some() && !inputs.cloud_siem_unlicensed())
        || inputs.monitors_error.is_some()
    {
        format!(
            "Datadog log retention, archives, and detection rules on {target_name} (partial or incomplete API read)."
        )
    } else {
        format!(
            "Datadog log retention, archives, and detection rules on {target_name}: {} log index(es), {} working archive(s), {} enabled detection rule(s).",
            assessment.indexes_total,
            assessment.working_archives,
            assessment.enabled_detection_rules_total,
        )
    };

    let build_check = |observations: Vec<Observation>| {
        CheckResult::new(
            Collection {
                rule: RULE,
                target: Target {
                    id: target_id.to_owned(),
                    name: target_name.to_owned(),
                },
                run: CollectionRun {
                    requested_scope: vec![
                        "log_indexes".to_owned(),
                        "log_archives".to_owned(),
                        "security_monitoring_rules".to_owned(),
                        "monitors".to_owned(),
                    ],
                    window_from: None,
                    as_of: finished_at,
                    collector_version: COLLECTOR_VERSION,
                    started_at,
                    finished_at,
                },
                coverage: rebuilt_coverage(assessment.coverage, &assessment.coverage_reasons),
            },
            assessment.outcome.contract(),
            observations,
            description.clone(),
        )
        .with_failing_resources(resources.clone())
        .with_judged(judged.clone())
        .with_settings(settings.clone())
        .with_blocking_settings(blocking_settings.iter().copied())
    };

    let keeping = |kept: usize| {
        let mut observations = facts.clone();
        observations.extend(
            listed[..kept]
                .iter()
                .map(|item| detail_observation(item, finished_at)),
        );
        if kept < listed.len() {
            observations.push(Observation {
                key: "records-not-listed".to_owned(),
                label: "Not listed".to_owned(),
                detail: format!(
                    "{} more Datadog log indexes, archives, or detection rules are counted above and not listed here; the run's receipt holds each of them.",
                    listed.len() - kept
                ),
                source: SOURCE.to_owned(),
                observed_at: finished_at,
            });
        }
        build_check(observations)
    };

    let whole = keeping(listed.len());
    if portable::fits(workspace, &whole) {
        return whole;
    }
    let base = keeping(0);
    if !portable::fits(workspace, &base) {
        let mut compact = summary_facts(inputs, assessment, finished_at, true);
        if !listed.is_empty() {
            compact.push(Observation {
                key: "records-not-listed".to_owned(),
                label: "Not listed".to_owned(),
                detail: format!(
                    "{} Datadog log indexes, archives, or detection rules are counted above and not listed here; the run's receipt holds each of them.",
                    listed.len()
                ),
                source: SOURCE.to_owned(),
                observed_at: finished_at,
            });
        }
        return portable::without_unfit_resources(workspace, build_check(compact));
    }
    if listed.is_empty() {
        return base;
    }
    let (mut fitting, mut over) = (0, listed.len());
    while over - fitting > 1 {
        let middle = fitting + (over - fitting) / 2;
        if portable::fits(workspace, &keeping(middle)) {
            fitting = middle;
        } else {
            over = middle;
        }
    }
    keeping(fitting)
}

/// Stored record of one run: rule version, full inputs, parameters used, and full assessment.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Receipt {
    pub rule_version: String,
    pub inputs: Inputs,
    pub parameters: Parameters,
    pub assessment: Assessment,
}

impl Receipt {
    pub fn new(inputs: Inputs, settings: &Settings) -> Self {
        let parameters = Parameters::from_settings(settings);
        let assessment = assess_parameters(&inputs, &parameters);
        Self {
            rule_version: RULE_VERSION.to_owned(),
            inputs,
            parameters,
            assessment,
        }
    }

    /// Recomputes the assessment offline from the stored inputs under `settings` without network
    /// or database calls.
    pub fn replay(&self, settings: &Settings) -> Assessment {
        assess(&self.inputs, settings)
    }

    /// Replays using the parameters recorded on the receipt, returning `None` if `rule_version` is
    /// not recognized by this release.
    pub fn replay_recorded(&self) -> Option<Outcome> {
        (self.rule_version == RULE_VERSION)
            .then(|| assess_parameters(&self.inputs, &self.parameters).outcome)
    }
}
