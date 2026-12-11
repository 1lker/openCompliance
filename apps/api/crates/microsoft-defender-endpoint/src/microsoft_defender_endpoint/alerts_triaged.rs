//! Pure evaluation rule, catalog metadata, test settings, portable replay judge, and offline
//! receipt for Microsoft Defender for Endpoint alert triage SLA
//! (`microsoft-defender-endpoint-alerts-triaged@1`, `IAN-518`).
//!
//! Reads unresolved Microsoft Defender for Endpoint security alerts from Microsoft Graph
//! `GET https://graph.microsoft.com/v1.0/security/alerts_v2?$filter=serviceSource eq 'microsoftDefenderForEndpoint' and status ne 'resolved'`
//! using strictly read-only `SecurityAlert.Read.All` (and optional `SecurityIncident.Read.All` for
//! incident correlation), proving alerts do not sit un-triaged (`new`, or `inProgress` beyond an
//! optional investigation limit) past the operator's per-severity SLA. Provides partial automated
//! evidence for `ISM-1228` (ML2, ML3).
//!
//! Sources (read 2026-12-07):
//! - <https://learn.microsoft.com/en-us/graph/api/security-list-alerts_v2?view=graph-rest-1.0>
//! - <https://learn.microsoft.com/en-us/graph/api/resources/security-alert?view=graph-rest-1.0>
//! - <https://learn.microsoft.com/en-us/graph/api/resources/enums-security?view=graph-rest-1.0>
//! - <https://learn.microsoft.com/en-us/graph/api/security-list-incidents?view=graph-rest-1.0>
//! - <https://learn.microsoft.com/en-us/graph/throttling-limits>

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use super::rules::{
    COLLECTOR_VERSION, GRAPH_SOURCE, Outcome, PROVIDER, SECURITY_ALERT_READ_ALL_PERMISSION,
    SECURITY_INCIDENT_READ_ALL_PERMISSION, SecurityAlert, SecurityIncident, ServiceSourceClass,
    SourceError, classify_service_source, coverage_reason, fit_check_result, is_future_timestamp,
    rebuilt_coverage_parts, sanitize_text, when,
};
use crate::{
    connector_contract::{
        CheckResult, Collection, CollectionRun, Coverage, CoverageReason, CoverageState,
        Observation, Outcome as ContractOutcome, RuleIdentity, Target,
        catalog::{CatalogRule, RuleVersion},
        portable::{Judge, Judged},
    },
    test_settings::{
        self, Bounds, Control, Kind, Parameter, ParameterInput, RuleParameterInput, RuleParameters,
        Settings as TestSettings,
    },
};

/// Current rule version recorded on checks and receipts.
pub const RULE_VERSION: &str = "microsoft-defender-endpoint-alerts-triaged@1";
/// Required Microsoft Graph read-only application permission for this rule.
pub const PERMISSIONS: [&str; 1] = [SECURITY_ALERT_READ_ALL_PERMISSION];
/// Canonical Microsoft Graph `security.serviceSource` value for Microsoft Defender for Endpoint.
pub const MDE_SERVICE_SOURCE: &str = "microsoftDefenderForEndpoint";
/// Allowed choices for the minimum alert severity threshold setting.
pub const MIN_SEVERITY_OPTIONS: &[&str] = &["high", "medium", "low"];

const SECONDS_PER_HOUR: u128 = 3_600;
const SETTINGS_SOURCE: &str = "Open Compliance test settings";

pub const RULE: RuleIdentity = RuleIdentity {
    id: "microsoft-defender-endpoint-alerts-triaged",
    version: RULE_VERSION,
    provider: PROVIDER,
    permissions: &PERMISSIONS,
    check_prefix: "microsoft-defender-endpoint-alerts-triaged",
    record_addressed: true,
    title: "Microsoft Defender for Endpoint alerts are triaged within SLA",
    statement: "Unresolved Microsoft Defender for Endpoint security alerts at or above the configured minimum severity must not remain un-triaged (new) beyond the configured per-severity SLA or in progress beyond the optional investigation limit.",
};

pub const CATALOG: CatalogRule = CatalogRule {
    rule: RULE,
    resource_scope: "Unresolved Microsoft Defender for Endpoint security alerts of one tenant read via Microsoft Graph GET /v1.0/security/alerts_v2?$filter=serviceSource eq 'microsoftDefenderForEndpoint' and status ne 'resolved' (with optional incident correlation from GET /v1.0/security/incidents when SecurityIncident.Read.All is granted). Provides partial automated evidence for ISM-1228 (ML2, ML3) covering MDE alerts only; non-MDE security logs and events require separate verification.",
    how_to_fix: "Triage overdue new Defender for Endpoint alerts (and progress or resolve overdue inProgress alerts if an investigation limit is configured) in the Microsoft Defender portal. When evidence is insufficient, grant the Entra app registration the strictly read-only Microsoft Graph application permission SecurityAlert.Read.All (and optional SecurityIncident.Read.All for incident correlation) with admin consent — never legacy /api/alerts or Alert.ReadWrite.All — authenticate Graph reads with scope https://graph.microsoft.com/.default, and configure minimum severity and per-severity triage SLA hours in this test's Settings section.",
    versions: &[RuleVersion {
        version: RULE_VERSION,
        checks: "Lists unresolved Microsoft Defender for Endpoint security alerts from Microsoft Graph GET /v1.0/security/alerts_v2?$filter=serviceSource eq 'microsoftDefenderForEndpoint' and status ne 'resolved' (following @odata.nextLink until absent, with Prefer: include-unknown-enum-members and optional incident correlation when SecurityIncident.Read.All is granted), defensively filters out non-MDE serviceSource alerts, and compares each in-scope alert's createdDateTime against the operator's per-severity triage SLA (for status new) and optional investigation age limit (for status inProgress). Never requests legacy /api/alerts or Alert.ReadWrite.All.",
        passes_when: "Alerts were read to the last page without error, minimum severity and all required per-severity triage SLAs are configured, no MDE alert has an unclassified status/severity/serviceSource and no active in-scope MDE alert has a missing/unparseable/future createdDateTime, and every in-scope MDE alert is resolved or within its configured triage SLA (and within the optional inProgress investigation limit when set).",
        fails_when: "Alerts were read to the last page without error, required SLA settings are configured, and at least one in-scope MDE alert has status new older than its severity's triage SLA or status inProgress older than the configured optional maximum investigation hours.",
        insufficient_when: "The app lacks SecurityAlert.Read.All or admin consent (403), the Graph token audience is wrong or unauthorized (401), the tenant lacks Defender XDR licensing, HTTP 429 persists beyond the retry budget, @odata.nextLink pagination is incomplete/cross-origin/repeating, any active in-scope MDE alert carries an unparseable/missing/future createdDateTime or any MDE alert has an unknown status/severity/serviceSource, or minimum severity / required per-severity triage SLA settings are unset.",
    }],
};

/// Validates a `min_severity` operator choice (`high`, `medium`, or `low`, ASCII case-insensitive).
pub fn valid_min_severity(value: &str) -> bool {
    MinSeverity::parse(value).is_some()
}

/// Lowest Defender for Endpoint alert severity included in triage SLA evaluation.
pub const MIN_SEVERITY: Parameter = Parameter {
    key: "min_severity",
    label: "Minimum alert severity",
    description: "Lowest Defender for Endpoint alert severity included in triage SLA evaluation (high, medium, or low).",
    kind: Kind::Label,
    default: None,
    valid_name: valid_min_severity,
    name_hint: "high, medium, or low",
    ignore_case: true,
};

/// Maximum whole hours a high-severity alert may stay in status `new`.
pub const HIGH_TRIAGE_SLA_HOURS: Parameter = Parameter {
    key: "high_triage_sla_hours",
    label: "High alert triage SLA",
    description: "Maximum whole hours a high-severity Defender for Endpoint alert may remain un-triaged (status new) after creation.",
    kind: Kind::Label,
    default: None,
    valid_name: test_settings::valid_positive_hours,
    name_hint: "positive whole hours (for example 4)",
    ignore_case: false,
};

/// Maximum whole hours a medium-severity alert may stay in status `new`.
pub const MEDIUM_TRIAGE_SLA_HOURS: Parameter = Parameter {
    key: "medium_triage_sla_hours",
    label: "Medium alert triage SLA",
    description: "Maximum whole hours a medium-severity Defender for Endpoint alert may remain un-triaged (status new) after creation (required when minimum severity is medium or low).",
    kind: Kind::Label,
    default: None,
    valid_name: test_settings::valid_positive_hours,
    name_hint: "positive whole hours (for example 24)",
    ignore_case: false,
};

/// Maximum whole hours a low-severity alert may stay in status `new`.
pub const LOW_TRIAGE_SLA_HOURS: Parameter = Parameter {
    key: "low_triage_sla_hours",
    label: "Low alert triage SLA",
    description: "Maximum whole hours a low-severity Defender for Endpoint alert may remain un-triaged (status new) after creation (required when minimum severity is low).",
    kind: Kind::Label,
    default: None,
    valid_name: test_settings::valid_positive_hours,
    name_hint: "positive whole hours (for example 72)",
    ignore_case: false,
};

/// Optional maximum whole hours an in-scope alert may stay in status `inProgress`.
pub const MAX_IN_PROGRESS_HOURS: Parameter = Parameter {
    key: "max_in_progress_hours",
    label: "Maximum in-progress investigation age",
    description: "Optional maximum whole hours an in-scope Defender for Endpoint alert may remain in inProgress status; leave unset to enforce triage SLA on new alerts only.",
    kind: Kind::Label,
    default: None,
    valid_name: test_settings::valid_positive_hours,
    name_hint: "optional positive whole hours (for example 168)",
    ignore_case: false,
};

pub const PARAMETERS: RuleParameters = RuleParameters {
    rule_id: RULE.id,
    parameters: &[
        MIN_SEVERITY,
        HIGH_TRIAGE_SLA_HOURS,
        MEDIUM_TRIAGE_SLA_HOURS,
        LOW_TRIAGE_SLA_HOURS,
        MAX_IN_PROGRESS_HOURS,
    ],
};

const HOURS_INPUT: ParameterInput = ParameterInput {
    control: Control::Hours,
    bounds: Some(Bounds { min: 1, max: None }),
    options: &[],
};

pub const PARAMETER_INPUTS: &[RuleParameterInput] = &[
    RuleParameterInput {
        rule_id: RULE.id,
        key: MIN_SEVERITY.key,
        input: ParameterInput {
            control: Control::Choice,
            bounds: None,
            options: MIN_SEVERITY_OPTIONS,
        },
    },
    RuleParameterInput {
        rule_id: RULE.id,
        key: HIGH_TRIAGE_SLA_HOURS.key,
        input: HOURS_INPUT,
    },
    RuleParameterInput {
        rule_id: RULE.id,
        key: MEDIUM_TRIAGE_SLA_HOURS.key,
        input: HOURS_INPUT,
    },
    RuleParameterInput {
        rule_id: RULE.id,
        key: LOW_TRIAGE_SLA_HOURS.key,
        input: HOURS_INPUT,
    },
    RuleParameterInput {
        rule_id: RULE.id,
        key: MAX_IN_PROGRESS_HOURS.key,
        input: HOURS_INPUT,
    },
];

pub const JUDGE: Judge = Judge {
    rule_id: RULE.id,
    rule_version: RULE.version,
    judge: judge_alerts,
};

/// Operator-configured minimum severity threshold for triage SLA enforcement.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MinSeverity {
    Low,
    Medium,
    High,
}

impl MinSeverity {
    pub fn parse(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        if trimmed.eq_ignore_ascii_case("high") {
            Some(Self::High)
        } else if trimmed.eq_ignore_ascii_case("medium") {
            Some(Self::Medium)
        } else if trimmed.eq_ignore_ascii_case("low") {
            Some(Self::Low)
        } else {
            None
        }
    }

    pub fn as_alert_severity(self) -> AlertSeverity {
        match self {
            Self::Low => AlertSeverity::Low,
            Self::Medium => AlertSeverity::Medium,
            Self::High => AlertSeverity::High,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        }
    }
}

/// Canonical classifiable Microsoft Graph `security.alertSeverity` values.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertSeverity {
    Informational,
    Low,
    Medium,
    High,
}

impl AlertSeverity {
    pub fn parse(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        if trimmed.eq_ignore_ascii_case("high") {
            Some(Self::High)
        } else if trimmed.eq_ignore_ascii_case("medium") {
            Some(Self::Medium)
        } else if trimmed.eq_ignore_ascii_case("low") {
            Some(Self::Low)
        } else if trimmed.eq_ignore_ascii_case("informational") {
            Some(Self::Informational)
        } else {
            None
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Informational => "informational",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        }
    }

    fn ordinal(self) -> u8 {
        match self {
            Self::Informational => 0,
            Self::Low => 1,
            Self::Medium => 2,
            Self::High => 3,
        }
    }

    fn rank_desc(self) -> u8 {
        3 - self.ordinal()
    }
}

/// Canonical classifiable Microsoft Graph `security.alertStatus` values.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertStatus {
    New,
    InProgress,
    Resolved,
}

impl AlertStatus {
    pub fn parse(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        if trimmed.eq_ignore_ascii_case("new") {
            Some(Self::New)
        } else if trimmed.eq_ignore_ascii_case("inProgress") {
            Some(Self::InProgress)
        } else if trimmed.eq_ignore_ascii_case("resolved") {
            Some(Self::Resolved)
        } else {
            None
        }
    }

    pub fn as_graph_str(self) -> &'static str {
        match self {
            Self::New => "new",
            Self::InProgress => "inProgress",
            Self::Resolved => "resolved",
        }
    }

    fn ordinal(self) -> u8 {
        match self {
            Self::New => 0,
            Self::InProgress => 1,
            Self::Resolved => 2,
        }
    }
}

/// Effective operator settings for one evaluation of `microsoft-defender-endpoint-alerts-triaged`.
/// All thresholds default to unset (`None`), yielding `insufficient_evidence` until configured.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Settings {
    #[serde(default)]
    pub min_severity: Option<MinSeverity>,
    #[serde(default)]
    pub high_triage_sla_hours: Option<u32>,
    #[serde(default)]
    pub medium_triage_sla_hours: Option<u32>,
    #[serde(default)]
    pub low_triage_sla_hours: Option<u32>,
    #[serde(default)]
    pub max_in_progress_hours: Option<u32>,
}

fn parse_optional_hours(settings: &TestSettings, key: &str) -> Option<Option<u32>> {
    match settings.label(key) {
        None => Some(None),
        Some(_) => Some(Some(test_settings::parse_hours_setting(settings, key)?)),
    }
}

impl Settings {
    /// Extracts typed rule settings from resolved [`TestSettings`]. Returns `None` when settings
    /// do not conform to [`PARAMETERS`] (including unnormalized values or invalid labels).
    pub fn from_test_settings(settings: &TestSettings) -> Option<Self> {
        if !settings.conforms(PARAMETERS.parameters) {
            return None;
        }
        let min_severity = match settings.label(MIN_SEVERITY.key) {
            None => None,
            Some(raw) => Some(MinSeverity::parse(&raw)?),
        };
        let high_triage_sla_hours = parse_optional_hours(settings, HIGH_TRIAGE_SLA_HOURS.key)?;
        let medium_triage_sla_hours = parse_optional_hours(settings, MEDIUM_TRIAGE_SLA_HOURS.key)?;
        let low_triage_sla_hours = parse_optional_hours(settings, LOW_TRIAGE_SLA_HOURS.key)?;
        let max_in_progress_hours = parse_optional_hours(settings, MAX_IN_PROGRESS_HOURS.key)?;
        Some(Self {
            min_severity,
            high_triage_sla_hours,
            medium_triage_sla_hours,
            low_triage_sla_hours,
            max_in_progress_hours,
        })
    }

    fn has_invalid_zero_sla(&self) -> bool {
        [
            self.high_triage_sla_hours,
            self.medium_triage_sla_hours,
            self.low_triage_sla_hours,
            self.max_in_progress_hours,
        ]
        .into_iter()
        .any(|hours| hours == Some(0))
    }

    fn valid_hours(value: Option<u32>) -> Option<u32> {
        value.filter(|hours| *hours >= 1)
    }

    /// Required parameter keys that are currently unset (or invalidly zero) for the configured
    /// `min_severity`. `max_in_progress_hours` is optional and never appears here.
    fn missing_required_keys(&self) -> Vec<&'static str> {
        let mut missing = Vec::new();
        match self.min_severity {
            None => {
                missing.push(MIN_SEVERITY.key);
                if Self::valid_hours(self.high_triage_sla_hours).is_none() {
                    missing.push(HIGH_TRIAGE_SLA_HOURS.key);
                }
            }
            Some(MinSeverity::High) => {
                if Self::valid_hours(self.high_triage_sla_hours).is_none() {
                    missing.push(HIGH_TRIAGE_SLA_HOURS.key);
                }
            }
            Some(MinSeverity::Medium) => {
                if Self::valid_hours(self.high_triage_sla_hours).is_none() {
                    missing.push(HIGH_TRIAGE_SLA_HOURS.key);
                }
                if Self::valid_hours(self.medium_triage_sla_hours).is_none() {
                    missing.push(MEDIUM_TRIAGE_SLA_HOURS.key);
                }
            }
            Some(MinSeverity::Low) => {
                if Self::valid_hours(self.high_triage_sla_hours).is_none() {
                    missing.push(HIGH_TRIAGE_SLA_HOURS.key);
                }
                if Self::valid_hours(self.medium_triage_sla_hours).is_none() {
                    missing.push(MEDIUM_TRIAGE_SLA_HOURS.key);
                }
                if Self::valid_hours(self.low_triage_sla_hours).is_none() {
                    missing.push(LOW_TRIAGE_SLA_HOURS.key);
                }
            }
        }
        missing
    }

    fn triage_sla_for(&self, severity: AlertSeverity) -> Option<u32> {
        match severity {
            AlertSeverity::High => Self::valid_hours(self.high_triage_sla_hours),
            AlertSeverity::Medium => Self::valid_hours(self.medium_triage_sla_hours),
            AlertSeverity::Low => Self::valid_hours(self.low_triage_sla_hours),
            AlertSeverity::Informational => None,
        }
    }
}

/// Full offline inputs captured for one Defender alert-triage run.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Inputs {
    pub observed_at: DateTime<Utc>,
    pub alerts: Vec<SecurityAlert>,
    #[serde(default)]
    pub alerts_error: Option<SourceError>,
    #[serde(default)]
    pub incidents: Option<Vec<SecurityIncident>>,
    #[serde(default)]
    pub missing_permissions: Vec<String>,
}

/// Per-alert evaluation standing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertStanding {
    Resolved,
    WithinSla,
    BelowThreshold,
    OverdueTriage,
    OverdueInvestigation,
    AwaitingSettings,
    Unclassified,
    CorruptTimestamp,
}

impl AlertStanding {
    fn display_priority(self) -> u8 {
        match self {
            Self::OverdueTriage | Self::OverdueInvestigation => 0,
            Self::CorruptTimestamp | Self::Unclassified => 1,
            Self::AwaitingSettings => 2,
            Self::WithinSla => 3,
            Self::BelowThreshold | Self::Resolved => 4,
        }
    }
}

/// Structured, sanitized evidence recorded for one MDE (or unclassified) security alert.
/// Free-text descriptions, comments, recommended actions, and raw payloads are never included.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AlertEvidence {
    pub id: String,
    #[serde(default)]
    pub incident_id: Option<String>,
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub service_source: Option<String>,
    #[serde(default)]
    pub severity: Option<String>,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub classification: Option<String>,
    #[serde(default)]
    pub determination: Option<String>,
    #[serde(default)]
    pub assigned_to: Option<String>,
    #[serde(default)]
    pub created_date_time: Option<DateTime<Utc>>,
    #[serde(default)]
    pub last_update_date_time: Option<DateTime<Utc>>,
    #[serde(default)]
    pub age_hours: Option<u64>,
    pub observed_at: DateTime<Utc>,
    #[serde(default)]
    pub correlated_incident_status: Option<String>,
    #[serde(default)]
    pub correlated_incident_assigned_to: Option<String>,
    pub standing: AlertStanding,
    pub reason: String,
}

/// Full assessment produced by [`assess`] and persisted inside the run's [`Receipt`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Assessment {
    pub outcome: Outcome,
    pub coverage: CoverageState,
    pub coverage_reasons: Vec<CoverageReason>,
    pub missing_parameters: Vec<String>,
    pub incident_correlation_available: bool,
    pub total_mde_alerts: u32,
    pub non_mde_alerts_ignored: u32,
    pub resolved_alerts: u32,
    pub within_sla_alerts: u32,
    pub below_threshold_alerts: u32,
    pub overdue_triage_alerts: u32,
    pub overdue_investigation_alerts: u32,
    pub awaiting_settings_alerts: u32,
    pub unclassified_alerts: u32,
    pub corrupt_timestamp_alerts: u32,
    pub alerts: Vec<AlertEvidence>,
}

/// One constant-size active alert bucket keyed by `(severity, status)`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AlertBucketSummary {
    pub severity: AlertSeverity,
    pub status: AlertStatus,
    pub count: u32,
    pub oldest_created_at: DateTime<Utc>,
    pub newest_created_at: DateTime<Utc>,
}

impl AlertBucketSummary {
    fn key(&self) -> (u8, u8) {
        (self.severity.ordinal(), self.status.ordinal())
    }
}

/// Constant-size summary recorded in `CheckResult.judged` so portable check exports always fit
/// within `portable::MAX_BYTES` (64 KiB) and replay deterministically with recorded settings.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct JudgedInputs {
    /// False whenever `inputs.alerts_error.is_some()` (auth, 403, 429, pagination gap, etc.).
    pub judged: bool,
    pub total_mde_alerts: u32,
    pub non_mde_alerts_ignored: u32,
    pub resolved_alerts: u32,
    pub unclassified_alerts: u32,
    pub corrupt_timestamp_informational: u32,
    pub corrupt_timestamp_low: u32,
    pub corrupt_timestamp_medium: u32,
    pub corrupt_timestamp_high: u32,
    /// Strictly sorted unique `(severity, status)` buckets for active (`new`/`inProgress`) MDE
    /// alerts; at most 8 entries (4 severities x 2 active statuses).
    pub active_buckets: Vec<AlertBucketSummary>,
}

/// Returns `(whole_hours, exact_seconds, subsec_nanos)` when `created <= observed_at`, or `None`
/// when `created` is in the future or duration conversion overflows.
fn alert_age(created: DateTime<Utc>, observed_at: DateTime<Utc>) -> Option<(u64, u128, u32)> {
    if created > observed_at {
        return None;
    }
    let delta = observed_at.signed_duration_since(created);
    let secs = u128::try_from(delta.num_seconds()).ok()?;
    let subsec_nanos = u32::try_from(delta.subsec_nanos()).ok()?;
    let whole_hours = u64::try_from(secs / SECONDS_PER_HOUR).ok()?;
    Some((whole_hours, secs, subsec_nanos))
}

/// Whether `observed_at - created` strictly exceeds `sla_hours` using checked `u128` arithmetic
/// and nanosecond precision (exact boundary `== sla_hours` with 0 subsec nanos is within SLA).
fn age_exceeds_hours(
    created: DateTime<Utc>,
    observed_at: DateTime<Utc>,
    sla_hours: u32,
) -> Option<bool> {
    let (_, secs, subsec_nanos) = alert_age(created, observed_at)?;
    let limit_secs = u128::from(sla_hours).checked_mul(SECONDS_PER_HOUR)?;
    Some(secs > limit_secs || (secs == limit_secs && subsec_nanos > 0))
}

fn format_age_detail(created: DateTime<Utc>, observed_at: DateTime<Utc>) -> String {
    let Some((hours, secs, subsec_nanos)) = alert_age(created, observed_at) else {
        return "invalid".to_owned();
    };
    let rem_secs = secs % SECONDS_PER_HOUR;
    let mins = rem_secs / 60;
    let tail_secs = rem_secs % 60;
    if tail_secs > 0 || subsec_nanos > 0 {
        format!("{hours}h {mins}m {tail_secs}s")
    } else if mins > 0 {
        format!("{hours}h {mins}m")
    } else {
        format!("{hours}h")
    }
}

fn sanitize_opt(value: Option<&str>) -> Option<String> {
    value
        .map(sanitize_text)
        .filter(|cleaned| !cleaned.is_empty())
}

/// Deduplicates alerts by sanitized lowercase ID (keeping the latest occurrence across pagination
/// updates), while preserving any alert with a blank ID so it fails closed as unclassified.
fn deduplicate_alerts(alerts: &[SecurityAlert]) -> Vec<&SecurityAlert> {
    let mut latest_by_id: BTreeMap<String, usize> = BTreeMap::new();
    let mut unnamed_indices = Vec::new();
    for (index, alert) in alerts.iter().enumerate() {
        let key = sanitize_text(&alert.id).to_ascii_lowercase();
        if key.is_empty() {
            unnamed_indices.push(index);
        } else {
            latest_by_id.insert(key, index);
        }
    }
    let mut kept_indices: Vec<usize> = latest_by_id.into_values().chain(unnamed_indices).collect();
    kept_indices.sort_unstable();
    kept_indices.into_iter().map(|idx| &alerts[idx]).collect()
}

fn incident_lookup(incidents: Option<&[SecurityIncident]>) -> BTreeMap<String, &SecurityIncident> {
    let mut by_id = BTreeMap::new();
    if let Some(items) = incidents {
        for incident in items {
            let key = incident.id.trim().to_ascii_lowercase();
            if !key.is_empty() {
                by_id.insert(key, incident);
            }
        }
    }
    by_id
}

enum ClassifiedAlert {
    NonMde,
    Resolved,
    Unclassified(String),
    CorruptTimestamp {
        severity: AlertSeverity,
        reason: String,
    },
    Active {
        severity: AlertSeverity,
        status: AlertStatus,
        created_at: DateTime<Utc>,
    },
}

fn classify_alert(alert: &SecurityAlert, observed_at: DateTime<Utc>) -> ClassifiedAlert {
    match classify_service_source(alert.service_source.as_deref()) {
        ServiceSourceClass::NonMde => return ClassifiedAlert::NonMde,
        ServiceSourceClass::Unknown => {
            return ClassifiedAlert::Unclassified(
                "Alert omits serviceSource or reports an unknown serviceSource, so MDE scope cannot be confirmed."
                    .to_owned(),
            );
        }
        ServiceSourceClass::Mde => {}
    }

    if sanitize_text(&alert.id).is_empty() {
        return ClassifiedAlert::Unclassified(
            "Defender for Endpoint alert omits its id and cannot be uniquely tracked.".to_owned(),
        );
    }

    let Some(status) = alert.status.as_deref().and_then(AlertStatus::parse) else {
        return ClassifiedAlert::Unclassified(
            "Defender for Endpoint alert has a missing or unrecognized status.".to_owned(),
        );
    };

    if status == AlertStatus::Resolved {
        return ClassifiedAlert::Resolved;
    }

    let Some(severity) = alert.severity.as_deref().and_then(AlertSeverity::parse) else {
        return ClassifiedAlert::Unclassified(
            "Active Defender for Endpoint alert has a missing or unrecognized severity.".to_owned(),
        );
    };

    if alert.created_date_time_unparseable {
        return ClassifiedAlert::CorruptTimestamp {
            severity,
            reason:
                "Active Defender for Endpoint alert has an unparseable createdDateTime timestamp."
                    .to_owned(),
        };
    }

    match alert.created_date_time {
        None => ClassifiedAlert::CorruptTimestamp {
            severity,
            reason: "Active Defender for Endpoint alert omits createdDateTime.".to_owned(),
        },
        Some(created_at) if is_future_timestamp(created_at, observed_at) => {
            ClassifiedAlert::CorruptTimestamp {
                severity,
                reason: "Active Defender for Endpoint alert has a future createdDateTime after read time."
                    .to_owned(),
            }
        }
        Some(created_at) => ClassifiedAlert::Active {
            severity,
            status,
            created_at,
        },
    }
}

impl JudgedInputs {
    /// Summarizes one run's raw [`Inputs`] into constant-size judged inputs.
    pub fn of(inputs: &Inputs) -> Self {
        if inputs.alerts_error.is_some() {
            return Self::default();
        }
        let mut judged = Self {
            judged: true,
            ..Self::default()
        };
        let mut buckets: BTreeMap<(u8, u8), AlertBucketSummary> = BTreeMap::new();
        for alert in deduplicate_alerts(&inputs.alerts) {
            match classify_alert(alert, inputs.observed_at) {
                ClassifiedAlert::NonMde => {
                    judged.non_mde_alerts_ignored = judged.non_mde_alerts_ignored.saturating_add(1);
                }
                ClassifiedAlert::Resolved => {
                    judged.total_mde_alerts = judged.total_mde_alerts.saturating_add(1);
                    judged.resolved_alerts = judged.resolved_alerts.saturating_add(1);
                }
                ClassifiedAlert::Unclassified(_) => {
                    judged.total_mde_alerts = judged.total_mde_alerts.saturating_add(1);
                    judged.unclassified_alerts = judged.unclassified_alerts.saturating_add(1);
                }
                ClassifiedAlert::CorruptTimestamp { severity, .. } => {
                    judged.total_mde_alerts = judged.total_mde_alerts.saturating_add(1);
                    match severity {
                        AlertSeverity::Informational => {
                            judged.corrupt_timestamp_informational =
                                judged.corrupt_timestamp_informational.saturating_add(1);
                        }
                        AlertSeverity::Low => {
                            judged.corrupt_timestamp_low =
                                judged.corrupt_timestamp_low.saturating_add(1);
                        }
                        AlertSeverity::Medium => {
                            judged.corrupt_timestamp_medium =
                                judged.corrupt_timestamp_medium.saturating_add(1);
                        }
                        AlertSeverity::High => {
                            judged.corrupt_timestamp_high =
                                judged.corrupt_timestamp_high.saturating_add(1);
                        }
                    }
                }
                ClassifiedAlert::Active {
                    severity,
                    status,
                    created_at,
                } => {
                    judged.total_mde_alerts = judged.total_mde_alerts.saturating_add(1);
                    let key = (severity.ordinal(), status.ordinal());
                    buckets
                        .entry(key)
                        .and_modify(|bucket| {
                            bucket.count = bucket.count.saturating_add(1);
                            if created_at < bucket.oldest_created_at {
                                bucket.oldest_created_at = created_at;
                            }
                            if created_at > bucket.newest_created_at {
                                bucket.newest_created_at = created_at;
                            }
                        })
                        .or_insert(AlertBucketSummary {
                            severity,
                            status,
                            count: 1,
                            oldest_created_at: created_at,
                            newest_created_at: created_at,
                        });
                }
            }
        }
        judged.active_buckets = buckets.into_values().collect();
        judged
    }

    /// Verifies internal consistency using checked arithmetic (no `u32` overflow, valid bucket
    /// ordering/uniqueness/timestamps, no `Resolved` active buckets, and zeroed unjudged records).
    pub fn consistent(&self, finished_at: DateTime<Utc>) -> bool {
        if !self.judged {
            return self.total_mde_alerts == 0
                && self.non_mde_alerts_ignored == 0
                && self.resolved_alerts == 0
                && self.unclassified_alerts == 0
                && self.corrupt_timestamp_informational == 0
                && self.corrupt_timestamp_low == 0
                && self.corrupt_timestamp_medium == 0
                && self.corrupt_timestamp_high == 0
                && self.active_buckets.is_empty();
        }
        if self
            .total_mde_alerts
            .checked_add(self.non_mde_alerts_ignored)
            .is_none()
        {
            return false;
        }
        let buckets_valid = self.active_buckets.iter().all(|bucket| {
            matches!(bucket.status, AlertStatus::New | AlertStatus::InProgress)
                && bucket.count >= 1
                && bucket.oldest_created_at <= bucket.newest_created_at
                && (bucket.count > 1 || bucket.oldest_created_at == bucket.newest_created_at)
                && bucket.newest_created_at <= finished_at
        });
        let strictly_sorted = self
            .active_buckets
            .windows(2)
            .all(|pair| pair[0].key() < pair[1].key());
        if !buckets_valid || !strictly_sorted {
            return false;
        }
        let mut sum = Some(0u32);
        for count in [
            self.resolved_alerts,
            self.unclassified_alerts,
            self.corrupt_timestamp_informational,
            self.corrupt_timestamp_low,
            self.corrupt_timestamp_medium,
            self.corrupt_timestamp_high,
        ] {
            sum = sum.and_then(|acc| acc.checked_add(count));
        }
        for bucket in &self.active_buckets {
            sum = sum.and_then(|acc| acc.checked_add(bucket.count));
        }
        sum == Some(self.total_mde_alerts)
    }

    fn has_in_scope_corrupt_timestamp(&self, min_severity: AlertSeverity) -> bool {
        match min_severity {
            AlertSeverity::High => self.corrupt_timestamp_high > 0,
            AlertSeverity::Medium => {
                self.corrupt_timestamp_high > 0 || self.corrupt_timestamp_medium > 0
            }
            AlertSeverity::Low => {
                self.corrupt_timestamp_high > 0
                    || self.corrupt_timestamp_medium > 0
                    || self.corrupt_timestamp_low > 0
            }
            AlertSeverity::Informational => {
                self.corrupt_timestamp_high > 0
                    || self.corrupt_timestamp_medium > 0
                    || self.corrupt_timestamp_low > 0
                    || self.corrupt_timestamp_informational > 0
            }
        }
    }

    /// Recomputes the contract outcome from compact judged inputs and recorded settings.
    pub fn outcome(
        &self,
        settings: &Settings,
        observed_at: DateTime<Utc>,
    ) -> Option<ContractOutcome> {
        if !self.judged {
            return Some(ContractOutcome::InsufficientEvidence);
        }
        if settings.has_invalid_zero_sla() || !settings.missing_required_keys().is_empty() {
            return Some(ContractOutcome::InsufficientEvidence);
        }
        let min_severity = settings.min_severity?.as_alert_severity();
        for bucket in &self.active_buckets {
            if bucket.severity < min_severity {
                continue;
            }
            match bucket.status {
                AlertStatus::New => {
                    let sla_hours = settings.triage_sla_for(bucket.severity)?;
                    if age_exceeds_hours(bucket.oldest_created_at, observed_at, sla_hours)? {
                        return Some(ContractOutcome::Failed);
                    }
                }
                AlertStatus::InProgress => {
                    if let Some(max_ip_hours) =
                        Settings::valid_hours(settings.max_in_progress_hours)
                        && age_exceeds_hours(bucket.oldest_created_at, observed_at, max_ip_hours)?
                    {
                        return Some(ContractOutcome::Failed);
                    }
                }
                AlertStatus::Resolved => return None,
            }
        }
        if self.has_in_scope_corrupt_timestamp(min_severity) || self.unclassified_alerts > 0 {
            return Some(ContractOutcome::InsufficientEvidence);
        }
        Some(ContractOutcome::Passed)
    }
}

fn judge_alerts(judged: &Judged<'_>) -> Option<ContractOutcome> {
    if !judged.settings.conforms(PARAMETERS.parameters) {
        return None;
    }
    let inputs = serde_json::from_value::<JudgedInputs>(judged.judged.clone())
        .ok()
        .filter(|inputs| inputs.consistent(judged.finished_at))?;
    let settings = Settings::from_test_settings(&judged.settings)?;
    inputs.outcome(&settings, judged.finished_at)
}

fn evaluate_active_alert(
    severity: AlertSeverity,
    status: AlertStatus,
    created_at: DateTime<Utc>,
    observed_at: DateTime<Utc>,
    settings: &Settings,
    settings_ready: bool,
) -> (AlertStanding, String) {
    let age_label = format_age_detail(created_at, observed_at);
    if !settings_ready {
        return (
            AlertStanding::AwaitingSettings,
            format!(
                "Open {severity_str} alert in status {status_str} (age {age_label}) awaits operator SLA settings.",
                severity_str = severity.as_str(),
                status_str = status.as_graph_str(),
            ),
        );
    }
    let Some(min_severity) = settings.min_severity.map(MinSeverity::as_alert_severity) else {
        return (
            AlertStanding::AwaitingSettings,
            "Minimum severity threshold is not configured.".to_owned(),
        );
    };
    if severity < min_severity {
        return (
            AlertStanding::BelowThreshold,
            format!(
                "Alert severity {} is below the configured minimum severity threshold {}.",
                severity.as_str(),
                min_severity.as_str(),
            ),
        );
    }
    match status {
        AlertStatus::New => {
            let Some(sla_hours) = settings.triage_sla_for(severity) else {
                return (
                    AlertStanding::AwaitingSettings,
                    format!(
                        "Triage SLA for {} alerts is not configured.",
                        severity.as_str()
                    ),
                );
            };
            if age_exceeds_hours(created_at, observed_at, sla_hours) == Some(true) {
                (
                    AlertStanding::OverdueTriage,
                    format!(
                        "Un-triaged (status new) {} alert age {age_label} exceeds the {sla_hours}h triage SLA.",
                        severity.as_str(),
                    ),
                )
            } else {
                (
                    AlertStanding::WithinSla,
                    format!(
                        "Un-triaged (status new) {} alert age {age_label} is within the {sla_hours}h triage SLA.",
                        severity.as_str(),
                    ),
                )
            }
        }
        AlertStatus::InProgress => {
            if let Some(max_ip_hours) = Settings::valid_hours(settings.max_in_progress_hours) {
                if age_exceeds_hours(created_at, observed_at, max_ip_hours) == Some(true) {
                    (
                        AlertStanding::OverdueInvestigation,
                        format!(
                            "In-progress {} alert age {age_label} exceeds the {max_ip_hours}h investigation limit.",
                            severity.as_str(),
                        ),
                    )
                } else {
                    (
                        AlertStanding::WithinSla,
                        format!(
                            "In-progress {} alert age {age_label} is within the {max_ip_hours}h investigation limit.",
                            severity.as_str(),
                        ),
                    )
                }
            } else {
                (
                    AlertStanding::WithinSla,
                    format!(
                        "Alert is triaged (status inProgress, age {age_label}) and no optional investigation limit is configured."
                    ),
                )
            }
        }
        AlertStatus::Resolved => (
            AlertStanding::Resolved,
            "Alert is already resolved.".to_owned(),
        ),
    }
}

fn build_alert_evidence(
    alert: &SecurityAlert,
    observed_at: DateTime<Utc>,
    incidents: &BTreeMap<String, &SecurityIncident>,
    standing: AlertStanding,
    reason: String,
) -> AlertEvidence {
    let incident_id = sanitize_opt(alert.incident_id.as_deref());
    let correlated = incident_id
        .as_deref()
        .and_then(|id| incidents.get(&id.to_ascii_lowercase()).copied());
    let age_hours = if alert.created_date_time_unparseable {
        None
    } else {
        alert
            .created_date_time
            .and_then(|created| alert_age(created, observed_at))
            .map(|(hours, _, _)| hours)
    };
    let canonical_severity = alert
        .severity
        .as_deref()
        .and_then(AlertSeverity::parse)
        .map(|sev| sev.as_str().to_owned())
        .or_else(|| sanitize_opt(alert.severity.as_deref()));
    let canonical_status = alert
        .status
        .as_deref()
        .and_then(AlertStatus::parse)
        .map(|st| st.as_graph_str().to_owned())
        .or_else(|| sanitize_opt(alert.status.as_deref()));

    AlertEvidence {
        id: sanitize_text(&alert.id),
        incident_id,
        title: sanitize_opt(alert.title.as_deref()),
        service_source: sanitize_opt(alert.service_source.as_deref()),
        severity: canonical_severity,
        status: canonical_status,
        classification: sanitize_opt(alert.classification.as_deref()),
        determination: sanitize_opt(alert.determination.as_deref()),
        assigned_to: sanitize_opt(alert.assigned_to.as_deref()),
        created_date_time: if alert.created_date_time_unparseable {
            None
        } else {
            alert.created_date_time
        },
        last_update_date_time: alert.last_update_date_time,
        age_hours,
        observed_at,
        correlated_incident_status: correlated.and_then(|inc| sanitize_opt(inc.status.as_deref())),
        correlated_incident_assigned_to: correlated
            .and_then(|inc| sanitize_opt(inc.assigned_to.as_deref())),
        standing,
        reason,
    }
}

/// Evaluates Microsoft Defender for Endpoint alert triage SLA compliance over `inputs` and
/// `settings`.
pub fn assess(inputs: &Inputs, settings: &Settings) -> Assessment {
    let incident_correlation_available = inputs.incidents.is_some();

    if let Some(error) = inputs.alerts_error {
        let coverage = Coverage::interrupted(!inputs.alerts.is_empty(), coverage_reason(error));
        return Assessment {
            outcome: Outcome::InsufficientEvidence,
            coverage: coverage.state(),
            coverage_reasons: coverage.reasons().to_vec(),
            missing_parameters: Vec::new(),
            incident_correlation_available,
            total_mde_alerts: 0,
            non_mde_alerts_ignored: 0,
            resolved_alerts: 0,
            within_sla_alerts: 0,
            below_threshold_alerts: 0,
            overdue_triage_alerts: 0,
            overdue_investigation_alerts: 0,
            awaiting_settings_alerts: 0,
            unclassified_alerts: 0,
            corrupt_timestamp_alerts: 0,
            alerts: Vec::new(),
        };
    }

    let missing_keys = settings.missing_required_keys();
    let settings_ready = !settings.has_invalid_zero_sla() && missing_keys.is_empty();
    let incidents = incident_lookup(inputs.incidents.as_deref());

    let mut non_mde_alerts_ignored = 0u32;
    let mut alerts = Vec::new();
    for alert in deduplicate_alerts(&inputs.alerts) {
        let (standing, reason) = match classify_alert(alert, inputs.observed_at) {
            ClassifiedAlert::NonMde => {
                non_mde_alerts_ignored = non_mde_alerts_ignored.saturating_add(1);
                continue;
            }
            ClassifiedAlert::Resolved => (
                AlertStanding::Resolved,
                "Alert status is resolved.".to_owned(),
            ),
            ClassifiedAlert::Unclassified(reason) => (AlertStanding::Unclassified, reason),
            ClassifiedAlert::CorruptTimestamp { severity, reason } => {
                if let Some(min_severity) =
                    settings.min_severity.map(MinSeverity::as_alert_severity)
                    && severity < min_severity
                {
                    (
                        AlertStanding::BelowThreshold,
                        format!(
                            "Alert severity {} is below the configured minimum severity threshold {}.",
                            severity.as_str(),
                            min_severity.as_str(),
                        ),
                    )
                } else if severity == AlertSeverity::Informational {
                    (
                        AlertStanding::BelowThreshold,
                        "Alert severity informational is always below the minimum triage severity threshold."
                            .to_owned(),
                    )
                } else {
                    (AlertStanding::CorruptTimestamp, reason)
                }
            }
            ClassifiedAlert::Active {
                severity,
                status,
                created_at,
            } => evaluate_active_alert(
                severity,
                status,
                created_at,
                inputs.observed_at,
                settings,
                settings_ready,
            ),
        };
        alerts.push(build_alert_evidence(
            alert,
            inputs.observed_at,
            &incidents,
            standing,
            reason,
        ));
    }

    alerts.sort_by(|a, b| {
        let sev_a = a
            .severity
            .as_deref()
            .and_then(AlertSeverity::parse)
            .map_or(4, AlertSeverity::rank_desc);
        let sev_b = b
            .severity
            .as_deref()
            .and_then(AlertSeverity::parse)
            .map_or(4, AlertSeverity::rank_desc);
        (
            a.standing.display_priority(),
            sev_a,
            a.created_date_time,
            &a.id,
        )
            .cmp(&(
                b.standing.display_priority(),
                sev_b,
                b.created_date_time,
                &b.id,
            ))
    });

    let count = |pred: fn(AlertStanding) -> bool| -> u32 {
        alerts
            .iter()
            .filter(|item| pred(item.standing))
            .count()
            .try_into()
            .unwrap_or(u32::MAX)
    };
    let resolved_alerts = count(|s| s == AlertStanding::Resolved);
    let within_sla_alerts = count(|s| s == AlertStanding::WithinSla);
    let below_threshold_alerts = count(|s| s == AlertStanding::BelowThreshold);
    let overdue_triage_alerts = count(|s| s == AlertStanding::OverdueTriage);
    let overdue_investigation_alerts = count(|s| s == AlertStanding::OverdueInvestigation);
    let awaiting_settings_alerts = count(|s| s == AlertStanding::AwaitingSettings);
    let unclassified_alerts = count(|s| s == AlertStanding::Unclassified);
    let corrupt_timestamp_alerts = count(|s| s == AlertStanding::CorruptTimestamp);
    let total_mde_alerts = resolved_alerts
        .saturating_add(within_sla_alerts)
        .saturating_add(below_threshold_alerts)
        .saturating_add(overdue_triage_alerts)
        .saturating_add(overdue_investigation_alerts)
        .saturating_add(awaiting_settings_alerts)
        .saturating_add(unclassified_alerts)
        .saturating_add(corrupt_timestamp_alerts);

    let outcome = if !settings_ready {
        Outcome::InsufficientEvidence
    } else if overdue_triage_alerts > 0 || overdue_investigation_alerts > 0 {
        Outcome::Failed
    } else if corrupt_timestamp_alerts > 0 || unclassified_alerts > 0 {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    };

    let missing_parameters: Vec<String> = missing_keys.into_iter().map(str::to_owned).collect();
    let mut coverage = Coverage::complete();
    if outcome == Outcome::InsufficientEvidence && !missing_parameters.is_empty() {
        coverage = coverage.and(true, CoverageReason::SettingNotSet);
    }

    Assessment {
        outcome,
        coverage: coverage.state(),
        coverage_reasons: coverage.reasons().to_vec(),
        missing_parameters,
        incident_correlation_available,
        total_mde_alerts,
        non_mde_alerts_ignored,
        resolved_alerts,
        within_sla_alerts,
        below_threshold_alerts,
        overdue_triage_alerts,
        overdue_investigation_alerts,
        awaiting_settings_alerts,
        unclassified_alerts,
        corrupt_timestamp_alerts,
        alerts,
    }
}

/// Stored receipt of one Defender alert-triage run for deterministic offline replay.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Receipt {
    pub rule_version: String,
    pub settings: Settings,
    pub inputs: Inputs,
    pub assessment: Assessment,
}

impl Receipt {
    pub fn new(inputs: Inputs, settings: Settings) -> Self {
        let assessment = assess(&inputs, &settings);
        Self {
            rule_version: RULE_VERSION.to_owned(),
            settings,
            inputs,
            assessment,
        }
    }

    /// Replays the receipt offline under `settings` without network or database access.
    pub fn replay(&self, settings: &Settings) -> Assessment {
        assess(&self.inputs, settings)
    }

    /// Replays the receipt offline only when `rule_version` matches a version known to this release.
    pub fn replay_versioned(&self, settings: &Settings) -> Option<Assessment> {
        (self.rule_version == RULE_VERSION).then(|| self.replay(settings))
    }
}

fn parameter_for_key(key: &str) -> Option<&'static Parameter> {
    PARAMETERS.parameters.iter().find(|param| param.key == key)
}

fn blocking_setting_keys(missing_parameters: &[String]) -> Vec<&'static str> {
    missing_parameters
        .iter()
        .filter_map(|key| parameter_for_key(key).map(|param| param.key))
        .collect()
}

fn summary_detail(inputs: &Inputs, assessment: &Assessment) -> String {
    if let Some(error) = inputs.alerts_error {
        let message = match error {
            SourceError::Authentication => {
                "Microsoft Graph token acquisition failed because the app registration credentials were unreadable, not an RSA key, or refused by Entra ID."
            }
            SourceError::ConsentMissing => {
                "Microsoft Entra ID refused token issuance because admin consent is missing for Microsoft Graph application permission SecurityAlert.Read.All."
            }
            SourceError::Unauthorized => {
                "Microsoft Graph rejected the bearer token on GET /v1.0/security/alerts_v2 (HTTP 401 Unauthorized)."
            }
            SourceError::PermissionDenied => {
                "Microsoft Graph refused GET /v1.0/security/alerts_v2 (HTTP 403): grant Microsoft Graph application permission SecurityAlert.Read.All with admin consent (never legacy /api/alerts or Alert.ReadWrite.All)."
            }
            SourceError::WrongAudience => {
                "Microsoft Graph rejected the token audience: request client-credentials tokens with scope https://graph.microsoft.com/.default and application permission SecurityAlert.Read.All."
            }
            SourceError::OutOfLicence => {
                "Microsoft Graph reported that the tenant lacks Microsoft Defender XDR licensing or provisioning for GET /v1.0/security/alerts_v2."
            }
            SourceError::EndpointNotFound | SourceError::NoMachinesInRetention => {
                "Microsoft Graph GET /v1.0/security/alerts_v2 returned HTTP 404; treated as insufficient evidence, never a pass."
            }
            SourceError::RateLimited => {
                "Microsoft Graph throttled GET /v1.0/security/alerts_v2 (HTTP 429) beyond the retry budget."
            }
            SourceError::PaginationGap => {
                "Microsoft Graph GET /v1.0/security/alerts_v2 stopped mid-pagination or returned an invalid, cross-origin, or repeating @odata.nextLink."
            }
            SourceError::Unavailable => {
                "Microsoft Graph Security API or the Entra token endpoint was unavailable."
            }
            SourceError::InvalidResponse => {
                "Microsoft Graph returned an unreadable security alerts_v2 response."
            }
            SourceError::ResponseTooLarge => {
                open_compliance_core::connector_response_limit::RESPONSE_TOO_LARGE_REASON
            }
        };
        return message.to_owned();
    }

    let correlation_note = if assessment.incident_correlation_available {
        format!("Optional incident correlation ({SECURITY_INCIDENT_READ_ALL_PERMISSION}) active.")
    } else {
        format!(
            "Optional incident correlation ({SECURITY_INCIDENT_READ_ALL_PERMISSION}) not enabled."
        )
    };
    format!(
        "Evaluated {} MDE alert(s) ({} non-MDE ignored): {} overdue triage, {} overdue investigation, {} within SLA, {} below severity threshold, {} resolved, {} awaiting settings, {} unclassified, {} corrupt/missing createdDateTime. {correlation_note}",
        assessment.total_mde_alerts,
        assessment.non_mde_alerts_ignored,
        assessment.overdue_triage_alerts,
        assessment.overdue_investigation_alerts,
        assessment.within_sla_alerts,
        assessment.below_threshold_alerts,
        assessment.resolved_alerts,
        assessment.awaiting_settings_alerts,
        assessment.unclassified_alerts,
        assessment.corrupt_timestamp_alerts,
    )
}

fn unique_alert_key(
    alert: &AlertEvidence,
    index: usize,
    used_keys: &mut BTreeSet<String>,
) -> String {
    let key_suffix = sanitize_text(&alert.id).to_ascii_lowercase();
    let base = if key_suffix.is_empty() {
        format!("alert-unnamed-{index}")
    } else {
        format!("alert-{key_suffix}")
    };
    if used_keys.insert(base.clone()) {
        return base;
    }
    let mut attempt = index;
    loop {
        let candidate = format!("{base}-{attempt}");
        if used_keys.insert(candidate.clone()) {
            return candidate;
        }
        attempt = attempt.saturating_add(1);
    }
}

fn alert_observation(alert: &AlertEvidence, key: String) -> Observation {
    let label = match &alert.title {
        Some(title) if !title.is_empty() => format!("Alert: {title}"),
        _ if !alert.id.is_empty() => format!("Alert {}", alert.id),
        _ => "Unnamed security alert".to_owned(),
    };
    let age_text = match (alert.created_date_time, alert.age_hours) {
        (Some(created), Some(_)) => format_age_detail(created, alert.observed_at),
        (None, Some(hours)) => format!("{hours}h"),
        _ => "unknown".to_owned(),
    };
    let correlation_text = match (
        &alert.correlated_incident_status,
        &alert.correlated_incident_assigned_to,
    ) {
        (Some(status), Some(assignee)) => {
            format!("; correlatedIncident: status={status}, assignedTo={assignee}")
        }
        (Some(status), None) => format!("; correlatedIncident: status={status}"),
        (None, Some(assignee)) => format!("; correlatedIncident: assignedTo={assignee}"),
        (None, None) => String::new(),
    };
    Observation {
        key,
        label,
        detail: format!(
            "id={}; incidentId={}; title={}; serviceSource={}; severity={}; status={}; classification={}; determination={}; assignedTo={}; createdDateTime={}; lastUpdateDateTime={}; age={}; readAt={}{correlation_text}. {}",
            if alert.id.is_empty() {
                "missing"
            } else {
                alert.id.as_str()
            },
            alert.incident_id.as_deref().unwrap_or("none"),
            alert.title.as_deref().unwrap_or("none"),
            alert.service_source.as_deref().unwrap_or("missing"),
            alert.severity.as_deref().unwrap_or("missing"),
            alert.status.as_deref().unwrap_or("missing"),
            alert.classification.as_deref().unwrap_or("none"),
            alert.determination.as_deref().unwrap_or("none"),
            alert.assigned_to.as_deref().unwrap_or("unassigned"),
            when(alert.created_date_time),
            when(alert.last_update_date_time),
            age_text,
            when(Some(alert.observed_at)),
            alert.reason,
        ),
        source: GRAPH_SOURCE.to_owned(),
        observed_at: alert.observed_at,
    }
}

/// Builds the connector-contract [`CheckResult`] for one Defender alert-triage run, attaching
/// `.with_judged(...)`, `.with_settings(...)`, and `.with_blocking_settings(...)` on every run and
/// trimming per-alert observations via [`fit_check_result`] so portable exports stay within
/// `portable::MAX_BYTES` (64 KiB).
pub fn result(
    workspace: &str,
    tenant_id: &str,
    inputs: &Inputs,
    assessment: &Assessment,
    test_settings: &TestSettings,
    started_at: DateTime<Utc>,
) -> CheckResult {
    let finished_at = inputs.observed_at;
    let started_at = started_at.min(finished_at);
    let mut facts = vec![Observation {
        key: "summary".to_owned(),
        label: "Defender alerts triage".to_owned(),
        detail: summary_detail(inputs, assessment),
        source: GRAPH_SOURCE.to_owned(),
        observed_at: finished_at,
    }];

    let unique_permissions: BTreeSet<&str> = inputs
        .missing_permissions
        .iter()
        .map(String::as_str)
        .filter(|permission| !permission.is_empty())
        .collect();
    for permission in unique_permissions {
        let detail = if inputs.alerts_error == Some(SourceError::WrongAudience) {
            format!(
                "Token audience mismatch: request tokens for scope https://graph.microsoft.com/.default with Microsoft Graph application permission {permission} and admin consent."
            )
        } else {
            format!(
                "Grant the Entra app registration strictly read-only Microsoft Graph application permission {permission} with admin consent (never Alert.ReadWrite.All)."
            )
        };
        facts.push(Observation {
            key: format!("permission-{permission}"),
            label: "Permission missing".to_owned(),
            detail,
            source: GRAPH_SOURCE.to_owned(),
            observed_at: finished_at,
        });
    }

    for key in &assessment.missing_parameters {
        if let Some(parameter) = parameter_for_key(key) {
            facts.push(Observation {
                key: format!("parameter-{key}"),
                label: "Parameter not set".to_owned(),
                detail: test_settings::missing_setting_detail(parameter),
                source: SETTINGS_SOURCE.to_owned(),
                observed_at: finished_at,
            });
        }
    }

    facts.push(Observation {
        key: "scope-note".to_owned(),
        label: "Evidence scope".to_owned(),
        detail: "Partial automated evidence for ISM-1228 (ML2, ML3): covers Microsoft Defender for Endpoint alerts read via Microsoft Graph GET /v1.0/security/alerts_v2. Non-MDE security event sources require separate verification.".to_owned(),
        source: GRAPH_SOURCE.to_owned(),
        observed_at: finished_at,
    });

    let judged = serde_json::to_value(JudgedInputs::of(inputs)).unwrap_or_default();
    let target = Target {
        id: tenant_id.to_owned(),
        name: format!("Microsoft Defender for Endpoint ({tenant_id})"),
    };
    let description = match assessment.outcome {
        Outcome::Passed => format!(
            "All {} Microsoft Defender for Endpoint alert(s) are resolved or within configured triage SLA.",
            assessment.total_mde_alerts
        ),
        Outcome::Failed => format!(
            "{} overdue triage and {} overdue investigation Microsoft Defender for Endpoint alert(s) exceed configured SLA.",
            assessment.overdue_triage_alerts, assessment.overdue_investigation_alerts
        ),
        Outcome::InsufficientEvidence => {
            "Microsoft Defender for Endpoint alert triage SLA compliance could not be verified in full."
                .to_owned()
        }
    };
    let mut requested_scope = vec!["security_alerts_v2".to_owned()];
    if inputs.incidents.is_some() {
        requested_scope.push("security_incidents".to_owned());
    }
    let blocking_settings = blocking_setting_keys(&assessment.missing_parameters);
    let mut used_keys: BTreeSet<String> = facts.iter().map(|fact| fact.key.clone()).collect();
    used_keys.insert("alerts-not-listed".to_owned());
    let item_observations: Vec<Observation> = assessment
        .alerts
        .iter()
        .enumerate()
        .map(|(index, alert)| {
            let key = unique_alert_key(alert, index, &mut used_keys);
            alert_observation(alert, key)
        })
        .collect();

    fit_check_result(workspace, item_observations.len(), |kept| {
        let mut observations = facts.clone();
        observations.extend(item_observations[..kept].iter().cloned());
        if kept < item_observations.len() {
            observations.push(Observation {
                key: "alerts-not-listed".to_owned(),
                label: "Not listed".to_owned(),
                detail: format!(
                    "{} more alerts are counted above and not listed here; the run's receipt holds each of them.",
                    item_observations.len() - kept
                ),
                source: GRAPH_SOURCE.to_owned(),
                observed_at: finished_at,
            });
        }
        CheckResult::new(
            Collection {
                rule: RULE,
                target: target.clone(),
                run: CollectionRun {
                    requested_scope: requested_scope.clone(),
                    window_from: None,
                    as_of: finished_at,
                    collector_version: COLLECTOR_VERSION,
                    started_at,
                    finished_at,
                },
                coverage: rebuilt_coverage_parts(assessment.coverage, &assessment.coverage_reasons),
            },
            assessment.outcome.contract(),
            observations,
            description.clone(),
        )
        .with_judged(judged.clone())
        .with_settings(test_settings.clone())
        .with_blocking_settings(blocking_settings.iter().copied())
    })
}

#[cfg(test)]
mod tests {
    use chrono::{Duration as ChronoDuration, TimeZone};
    use open_compliance_google_workspace::portable::{MAX_BYTES, digest};
    use serde_json::json;

    use super::*;
    use crate::{
        connector_contract::portable,
        test_settings::{Setting, State as SettingState, Value as SettingValue},
    };

    const WORKSPACE: &str = "northwind";
    const TENANT_ID: &str = "11111111-2222-3333-4444-555555555555";

    fn now() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 12, 9, 12, 0, 0).unwrap()
    }

    fn alert(
        id: &str,
        service_source: Option<&str>,
        severity: Option<&str>,
        status: Option<&str>,
        created_date_time: Option<DateTime<Utc>>,
    ) -> SecurityAlert {
        SecurityAlert {
            id: id.to_owned(),
            incident_id: Some("inc-101".to_owned()),
            title: Some("Suspicious PowerShell execution".to_owned()),
            service_source: service_source.map(str::to_owned),
            severity: severity.map(str::to_owned),
            status: status.map(str::to_owned),
            classification: Some("truePositive".to_owned()),
            determination: Some("malware".to_owned()),
            assigned_to: Some("soc-analyst@northwind.example".to_owned()),
            created_date_time,
            created_date_time_unparseable: false,
            last_update_date_time: created_date_time,
        }
    }

    fn mde_alert(
        id: &str,
        severity: &str,
        status: &str,
        age_secs: i64,
        observed_at: DateTime<Utc>,
    ) -> SecurityAlert {
        alert(
            id,
            Some(MDE_SERVICE_SOURCE),
            Some(severity),
            Some(status),
            Some(observed_at - ChronoDuration::seconds(age_secs)),
        )
    }

    fn configured_test_settings(
        min_severity: Option<&str>,
        high_h: Option<u32>,
        medium_h: Option<u32>,
        low_h: Option<u32>,
        max_ip_h: Option<u32>,
    ) -> TestSettings {
        let mut settings = TestSettings::defaults(PARAMETERS.parameters);
        if let Some(sev) = min_severity {
            settings = settings.with_for(
                PARAMETERS.parameters,
                MIN_SEVERITY.key,
                SettingValue::Label {
                    label: sev.to_owned(),
                },
            );
        }
        if let Some(hours) = high_h {
            settings = settings.with_for(
                PARAMETERS.parameters,
                HIGH_TRIAGE_SLA_HOURS.key,
                SettingValue::Label {
                    label: hours.to_string(),
                },
            );
        }
        if let Some(hours) = medium_h {
            settings = settings.with_for(
                PARAMETERS.parameters,
                MEDIUM_TRIAGE_SLA_HOURS.key,
                SettingValue::Label {
                    label: hours.to_string(),
                },
            );
        }
        if let Some(hours) = low_h {
            settings = settings.with_for(
                PARAMETERS.parameters,
                LOW_TRIAGE_SLA_HOURS.key,
                SettingValue::Label {
                    label: hours.to_string(),
                },
            );
        }
        if let Some(hours) = max_ip_h {
            settings = settings.with_for(
                PARAMETERS.parameters,
                MAX_IN_PROGRESS_HOURS.key,
                SettingValue::Label {
                    label: hours.to_string(),
                },
            );
        }
        settings
    }

    fn run_and_verify(inputs: &Inputs, test_settings: &TestSettings) -> (Assessment, CheckResult) {
        let typed = Settings::from_test_settings(test_settings).expect("settings must conform");
        let receipt = Receipt::new(inputs.clone(), typed.clone());
        assert_eq!(receipt.replay(&typed), receipt.assessment);
        assert_eq!(
            receipt.replay_versioned(&typed),
            Some(receipt.assessment.clone())
        );

        let check = result(
            WORKSPACE,
            TENANT_ID,
            inputs,
            &receipt.assessment,
            test_settings,
            inputs.observed_at - ChronoDuration::seconds(5),
        );
        assert_eq!(check.outcome(), receipt.assessment.outcome.contract());

        let bundle = portable::export(WORKSPACE, &check).unwrap();
        let bytes = serde_json::to_vec(&bundle).unwrap();
        assert!(bytes.len() <= MAX_BYTES, "export exceeded 64 KiB");
        let expected = digest(&bytes);
        let verified =
            portable::verify_judged(bytes.as_slice(), &expected, [RULE], &[JUDGE]).unwrap();
        assert_eq!(verified.outcome, check.outcome());

        (receipt.assessment, check)
    }

    // Acceptance Criterion 1(a): all MDE alerts resolved or within SLA -> pass.
    #[test]
    fn passes_when_all_mde_alerts_resolved_or_within_sla() {
        let observed = now();
        let settings = configured_test_settings(Some("low"), Some(4), Some(24), Some(72), Some(48));
        let inputs = Inputs {
            observed_at: observed,
            alerts: vec![
                // Resolved even if very old -> passes.
                mde_alert("alert-resolved", "high", "resolved", 900 * 3600, observed),
                // Exact boundary (4h 0s) for high new -> within SLA.
                mde_alert("alert-high-exact", "high", "new", 4 * 3600, observed),
                // Medium new within 24h -> within SLA.
                mde_alert("alert-med-ok", "medium", "new", 23 * 3600, observed),
                // Low new within 72h -> within SLA.
                mde_alert("alert-low-ok", "low", "new", 71 * 3600, observed),
                // Informational new (always below low min_severity) -> below threshold.
                mde_alert("alert-info", "informational", "new", 500 * 3600, observed),
                // InProgress within 48h investigation SLA -> within SLA.
                mde_alert("alert-ip-ok", "high", "inProgress", 48 * 3600, observed),
            ],
            alerts_error: None,
            incidents: None,
            missing_permissions: Vec::new(),
        };

        let (assessment, check) = run_and_verify(&inputs, &settings);
        assert_eq!(assessment.outcome, Outcome::Passed);
        assert_eq!(assessment.coverage, CoverageState::Complete);
        assert_eq!(assessment.total_mde_alerts, 6);
        assert_eq!(assessment.resolved_alerts, 1);
        assert_eq!(assessment.within_sla_alerts, 4);
        assert_eq!(assessment.below_threshold_alerts, 1);
        assert_eq!(assessment.overdue_triage_alerts, 0);
        assert_eq!(assessment.overdue_investigation_alerts, 0);
        assert!(check.blocking_settings().is_empty());

        // Zero alerts also passes cleanly when SLAs are configured.
        let empty = Inputs {
            alerts: Vec::new(),
            ..inputs
        };
        let (empty_assessment, _) = run_and_verify(&empty, &settings);
        assert_eq!(empty_assessment.outcome, Outcome::Passed);
        assert_eq!(empty_assessment.total_mde_alerts, 0);
    }

    // Acceptance Criterion 1(b): high MDE alert in status = "new" older than SLA -> fail.
    #[test]
    fn fails_when_high_mde_alert_new_exceeds_triage_sla() {
        let observed = now();
        let settings = configured_test_settings(Some("high"), Some(4), None, None, None);
        let inputs = Inputs {
            observed_at: observed,
            alerts: vec![
                // Exceeds 4h by 1 second -> fail.
                mde_alert("alert-high-overdue", "high", "new", 4 * 3600 + 1, observed),
                // Low alert older than 100h is below min_severity=high -> below threshold.
                mde_alert("alert-low-old", "low", "new", 100 * 3600, observed),
            ],
            alerts_error: None,
            incidents: None,
            missing_permissions: Vec::new(),
        };

        let (assessment, check) = run_and_verify(&inputs, &settings);
        assert_eq!(assessment.outcome, Outcome::Failed);
        assert_eq!(assessment.overdue_triage_alerts, 1);
        assert_eq!(assessment.below_threshold_alerts, 1);
        assert_eq!(assessment.alerts[0].id, "alert-high-overdue");
        assert_eq!(assessment.alerts[0].standing, AlertStanding::OverdueTriage);
        assert_eq!(assessment.alerts[0].incident_id.as_deref(), Some("inc-101"));
        assert_eq!(
            assessment.alerts[0].title.as_deref(),
            Some("Suspicious PowerShell execution")
        );
        assert_eq!(
            assessment.alerts[0].service_source.as_deref(),
            Some(MDE_SERVICE_SOURCE)
        );
        assert_eq!(assessment.alerts[0].severity.as_deref(), Some("high"));
        assert_eq!(assessment.alerts[0].status.as_deref(), Some("new"));
        assert_eq!(
            assessment.alerts[0].classification.as_deref(),
            Some("truePositive")
        );
        assert_eq!(
            assessment.alerts[0].determination.as_deref(),
            Some("malware")
        );
        assert_eq!(
            assessment.alerts[0].assigned_to.as_deref(),
            Some("soc-analyst@northwind.example")
        );
        assert_eq!(assessment.alerts[0].age_hours, Some(4));
        assert_eq!(assessment.alerts[0].observed_at, observed);

        let alert_obs = check
            .observations()
            .iter()
            .find(|obs| obs.key == "alert-alert-high-overdue")
            .expect("overdue alert observation present");
        for expected_fragment in [
            "id=alert-high-overdue",
            "incidentId=inc-101",
            "title=Suspicious PowerShell execution",
            "serviceSource=microsoftDefenderForEndpoint",
            "severity=high",
            "status=new",
            "classification=truePositive",
            "determination=malware",
            "assignedTo=soc-analyst@northwind.example",
            "age=4h 0m 1s",
            "readAt=",
        ] {
            assert!(
                alert_obs.detail.contains(expected_fragment),
                "missing `{expected_fragment}` in `{}`",
                alert_obs.detail
            );
        }
    }

    // Acceptance Criterion 1(c): inProgress alert exceeding optional investigation SLA -> fail.
    #[test]
    fn fails_when_in_progress_alert_exceeds_optional_investigation_sla() {
        let observed = now();
        let inputs = Inputs {
            observed_at: observed,
            alerts: vec![mde_alert(
                "alert-ip-stale",
                "high",
                "inProgress",
                49 * 3600,
                observed,
            )],
            alerts_error: None,
            incidents: None,
            missing_permissions: Vec::new(),
        };

        // Without optional max_in_progress_hours, triaged inProgress alert passes.
        let no_ip_limit = configured_test_settings(Some("high"), Some(4), None, None, None);
        let (pass_assessment, _) = run_and_verify(&inputs, &no_ip_limit);
        assert_eq!(pass_assessment.outcome, Outcome::Passed);
        assert_eq!(pass_assessment.within_sla_alerts, 1);

        // With optional max_in_progress_hours = 48, 49h inProgress alert fails.
        let with_ip_limit = configured_test_settings(Some("high"), Some(4), None, None, Some(48));
        let (fail_assessment, _) = run_and_verify(&inputs, &with_ip_limit);
        assert_eq!(fail_assessment.outcome, Outcome::Failed);
        assert_eq!(fail_assessment.overdue_investigation_alerts, 1);
        assert_eq!(
            fail_assessment.alerts[0].standing,
            AlertStanding::OverdueInvestigation
        );
    }

    // Acceptance Criterion 1(d): non-MDE serviceSource alerts ignored when filtered -> pass.
    #[test]
    fn ignores_non_mde_service_source_alerts_and_passes() {
        let observed = now();
        let settings = configured_test_settings(Some("low"), Some(4), Some(24), Some(72), Some(24));
        let mut corrupt_non_mde = alert(
            "alert-sentinel-corrupt",
            Some("microsoftSentinel"),
            Some("high"),
            Some("new"),
            None,
        );
        corrupt_non_mde.created_date_time_unparseable = true;

        let inputs = Inputs {
            observed_at: observed,
            alerts: vec![
                alert(
                    "alert-mdo",
                    Some("microsoftDefenderForOffice365"),
                    Some("high"),
                    Some("new"),
                    Some(observed - ChronoDuration::hours(200)),
                ),
                alert(
                    "alert-mdi",
                    Some("microsoftDefenderForIdentity"),
                    Some("high"),
                    Some("inProgress"),
                    Some(observed - ChronoDuration::hours(200)),
                ),
                corrupt_non_mde,
                mde_alert("alert-mde-ok", "high", "new", 2 * 3600, observed),
            ],
            alerts_error: None,
            incidents: None,
            missing_permissions: Vec::new(),
        };

        let (assessment, _) = run_and_verify(&inputs, &settings);
        assert_eq!(assessment.outcome, Outcome::Passed);
        assert_eq!(assessment.non_mde_alerts_ignored, 3);
        assert_eq!(assessment.total_mde_alerts, 1);

        // Missing or unknown serviceSource fails closed as unclassified -> insufficient_evidence.
        for bad_source in [
            None,
            Some(""),
            Some("\x00"),
            Some("unknown"),
            Some("unknownFutureValue"),
        ] {
            let unknown_inputs = Inputs {
                observed_at: observed,
                alerts: vec![alert(
                    "alert-unknown-src",
                    bad_source,
                    Some("high"),
                    Some("new"),
                    Some(observed - ChronoDuration::hours(1)),
                )],
                alerts_error: None,
                incidents: None,
                missing_permissions: Vec::new(),
            };
            let (unknown_assessment, _) = run_and_verify(&unknown_inputs, &settings);
            assert_eq!(
                unknown_assessment.outcome,
                Outcome::InsufficientEvidence,
                "bad serviceSource {bad_source:?} must fail closed"
            );
            assert_eq!(unknown_assessment.unclassified_alerts, 1);
        }
    }

    // Acceptance Criterion 1(e): unset SLA thresholds -> insufficient_evidence.
    #[test]
    fn unset_sla_thresholds_record_insufficient_evidence() {
        let observed = now();
        let inputs = Inputs {
            observed_at: observed,
            alerts: vec![mde_alert("alert-1", "high", "new", 3600, observed)],
            alerts_error: None,
            incidents: None,
            missing_permissions: Vec::new(),
        };

        for (settings, expected_blocking) in [
            (
                TestSettings::defaults(PARAMETERS.parameters),
                vec!["min_severity", "high_triage_sla_hours"],
            ),
            (
                configured_test_settings(Some("high"), None, None, None, None),
                vec!["high_triage_sla_hours"],
            ),
            (
                configured_test_settings(Some("medium"), Some(4), None, None, None),
                vec!["medium_triage_sla_hours"],
            ),
            (
                configured_test_settings(Some("low"), Some(4), Some(24), None, None),
                vec!["low_triage_sla_hours"],
            ),
        ] {
            let (assessment, check) = run_and_verify(&inputs, &settings);
            assert_eq!(assessment.outcome, Outcome::InsufficientEvidence);
            assert_eq!(assessment.coverage, CoverageState::Partial);
            assert_eq!(
                assessment.coverage_reasons,
                vec![CoverageReason::SettingNotSet]
            );
            assert_eq!(assessment.missing_parameters, expected_blocking);
            assert_eq!(check.blocking_settings(), expected_blocking.as_slice());
        }
    }

    // Acceptance Criterion 2: 403, HTTP 429 beyond retry budget, unparseable createdDateTime, or
    // incomplete @odata.nextLink pagination -> insufficient_evidence, never pass.
    #[test]
    fn api_errors_unparseable_timestamps_and_pagination_gaps_never_pass() {
        let observed = now();
        let settings = configured_test_settings(Some("low"), Some(4), Some(24), Some(72), Some(48));

        for (error, expected_reason) in [
            (
                SourceError::PermissionDenied,
                CoverageReason::MissingPermission,
            ),
            (
                SourceError::ConsentMissing,
                CoverageReason::MissingPermission,
            ),
            (
                SourceError::WrongAudience,
                CoverageReason::MissingPermission,
            ),
            (SourceError::RateLimited, CoverageReason::RateLimit),
            (SourceError::PaginationGap, CoverageReason::PaginationGap),
            (SourceError::OutOfLicence, CoverageReason::OutOfLicence),
            (
                SourceError::EndpointNotFound,
                CoverageReason::SourceUnavailable,
            ),
            (SourceError::Unauthorized, CoverageReason::SourceUnavailable),
            (
                SourceError::Authentication,
                CoverageReason::SourceUnavailable,
            ),
            (SourceError::Unavailable, CoverageReason::SourceUnavailable),
            (
                SourceError::InvalidResponse,
                CoverageReason::SourceUnavailable,
            ),
        ] {
            let inputs = Inputs {
                observed_at: observed,
                alerts: if error == SourceError::PaginationGap {
                    vec![mde_alert(
                        "page1-overdue",
                        "high",
                        "new",
                        50 * 3600,
                        observed,
                    )]
                } else {
                    Vec::new()
                },
                alerts_error: Some(error),
                incidents: None,
                missing_permissions: if expected_reason == CoverageReason::MissingPermission {
                    vec![SECURITY_ALERT_READ_ALL_PERMISSION.to_owned()]
                } else {
                    Vec::new()
                },
            };
            let (assessment, _) = run_and_verify(&inputs, &settings);
            assert_eq!(
                assessment.outcome,
                Outcome::InsufficientEvidence,
                "{error:?} must yield insufficient_evidence"
            );
            assert_eq!(assessment.coverage_reasons, vec![expected_reason]);
            if error == SourceError::PaginationGap {
                assert_eq!(assessment.coverage, CoverageState::Partial);
            } else {
                assert_eq!(assessment.coverage, CoverageState::Unknown);
            }
        }

        // Unparseable, missing, or future createdDateTime on an active in-scope alert (with no
        // confirmed SLA breach) yields insufficient_evidence.
        let mut unparseable = mde_alert("alert-bad-ts", "high", "new", 3600, observed);
        unparseable.created_date_time = None;
        unparseable.created_date_time_unparseable = true;

        let mut resolved_unparseable =
            mde_alert("alert-resolved-bad-ts", "low", "resolved", 3600, observed);
        resolved_unparseable.created_date_time = None;
        resolved_unparseable.created_date_time_unparseable = true;

        let missing_ts = alert(
            "alert-missing-ts",
            Some(MDE_SERVICE_SOURCE),
            Some("high"),
            Some("new"),
            None,
        );
        let future_ts = alert(
            "alert-future-ts",
            Some(MDE_SERVICE_SOURCE),
            Some("high"),
            Some("new"),
            Some(observed + ChronoDuration::minutes(5)),
        );

        for (name, bad_alerts) in [
            ("unparseable_active", vec![unparseable.clone()]),
            ("missing_created_date_time", vec![missing_ts]),
            ("future_created_date_time", vec![future_ts]),
        ] {
            let inputs = Inputs {
                observed_at: observed,
                alerts: bad_alerts,
                alerts_error: None,
                incidents: None,
                missing_permissions: Vec::new(),
            };
            let (assessment, _) = run_and_verify(&inputs, &settings);
            assert_eq!(
                assessment.outcome,
                Outcome::InsufficientEvidence,
                "case {name} must yield insufficient_evidence"
            );
            assert_eq!(assessment.corrupt_timestamp_alerts, 1);
        }

        // Confirmed SLA breach beats a corrupt timestamp on another alert -> Failed.
        let breach_and_corrupt = Inputs {
            observed_at: observed,
            alerts: vec![
                unparseable,
                mde_alert("alert-overdue", "high", "new", 20 * 3600, observed),
            ],
            alerts_error: None,
            incidents: None,
            missing_permissions: Vec::new(),
        };
        let (breach_assessment, _) = run_and_verify(&breach_and_corrupt, &settings);
        assert_eq!(breach_assessment.outcome, Outcome::Failed);
        assert_eq!(breach_assessment.overdue_triage_alerts, 1);
        assert_eq!(breach_assessment.corrupt_timestamp_alerts, 1);

        // Resolved alerts bypass createdDateTime corruption -> Passed.
        let resolved_inputs = Inputs {
            observed_at: observed,
            alerts: vec![resolved_unparseable],
            alerts_error: None,
            incidents: None,
            missing_permissions: Vec::new(),
        };
        let (resolved_assessment, _) = run_and_verify(&resolved_inputs, &settings);
        assert_eq!(resolved_assessment.outcome, Outcome::Passed);
        assert_eq!(resolved_assessment.resolved_alerts, 1);
        assert_eq!(resolved_assessment.corrupt_timestamp_alerts, 0);

        // Unknown / future-enum status or severity fails closed (never pass).
        for (status, severity) in [
            ("unknownFutureValue", "high"),
            ("new", "unknownFutureValue"),
            ("unknown", "medium"),
        ] {
            let inputs = Inputs {
                observed_at: observed,
                alerts: vec![mde_alert("alert-enum", severity, status, 3600, observed)],
                alerts_error: None,
                incidents: None,
                missing_permissions: Vec::new(),
            };
            let (assessment, _) = run_and_verify(&inputs, &settings);
            assert_eq!(assessment.outcome, Outcome::InsufficientEvidence);
            assert_eq!(assessment.unclassified_alerts, 1);
        }
    }

    // Acceptance Criterion 3: strictly read-only SecurityAlert.Read.All, never Alert.ReadWrite.All.
    #[test]
    fn rule_requests_only_read_only_graph_alert_permission() {
        assert_eq!(RULE.permissions, &[SECURITY_ALERT_READ_ALL_PERMISSION]);
        assert!(!RULE.permissions.iter().any(|p| p.contains("ReadWrite")));
        assert!(
            CATALOG
                .how_to_fix
                .contains(SECURITY_ALERT_READ_ALL_PERMISSION)
        );
        assert!(
            CATALOG
                .how_to_fix
                .contains(SECURITY_INCIDENT_READ_ALL_PERMISSION)
        );
        assert!(
            CATALOG
                .how_to_fix
                .contains("never legacy /api/alerts or Alert.ReadWrite.All")
        );
    }

    // Acceptance Criterion 4: offline receipt replay reflects setting changes deterministically.
    #[test]
    fn offline_receipt_and_portable_replay_match_and_reflect_setting_changes() {
        let observed = now();
        let inputs = Inputs {
            observed_at: observed,
            alerts: vec![
                mde_alert("alert-med-10h", "medium", "new", 10 * 3600, observed),
                mde_alert("alert-ip-30h", "high", "inProgress", 30 * 3600, observed),
            ],
            alerts_error: None,
            incidents: None,
            missing_permissions: Vec::new(),
        };

        let lenient = Settings {
            min_severity: Some(MinSeverity::High),
            high_triage_sla_hours: Some(4),
            medium_triage_sla_hours: None,
            low_triage_sla_hours: None,
            max_in_progress_hours: None,
        };
        let receipt = Receipt::new(inputs, lenient.clone());
        assert_eq!(receipt.assessment.outcome, Outcome::Passed);

        // Round-trip through JSON to verify deterministic offline serialization.
        let encoded = serde_json::to_string(&receipt).unwrap();
        let decoded: Receipt = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded, receipt);
        assert_eq!(decoded.replay(&lenient), receipt.assessment);

        // Lowering min_severity to medium with 8h SLA flips medium 10h alert to Failed.
        let medium_strict = Settings {
            min_severity: Some(MinSeverity::Medium),
            high_triage_sla_hours: Some(4),
            medium_triage_sla_hours: Some(8),
            low_triage_sla_hours: None,
            max_in_progress_hours: None,
        };
        assert_eq!(decoded.replay(&medium_strict).outcome, Outcome::Failed);

        // Enabling 24h investigation limit flips 30h inProgress alert to Failed.
        let ip_strict = Settings {
            max_in_progress_hours: Some(24),
            ..lenient.clone()
        };
        assert_eq!(decoded.replay(&ip_strict).outcome, Outcome::Failed);

        // Hand-constructed zero SLA fails closed.
        let zero_sla = Settings {
            high_triage_sla_hours: Some(0),
            ..lenient.clone()
        };
        assert_eq!(
            decoded.replay(&zero_sla).outcome,
            Outcome::InsufficientEvidence
        );

        // Unknown rule version refused by replay_versioned.
        let mut wrong_version = decoded;
        wrong_version.rule_version = "microsoft-defender-endpoint-alerts-triaged@999".to_owned();
        assert_eq!(wrong_version.replay_versioned(&lenient), None);
    }

    #[test]
    fn judge_rejects_unnormalized_settings_and_tampered_judged_inputs() {
        let observed = now();
        let valid_settings = configured_test_settings(Some("high"), Some(4), None, None, None);
        let valid_judged = serde_json::to_value(JudgedInputs {
            judged: true,
            total_mde_alerts: 1,
            non_mde_alerts_ignored: 0,
            resolved_alerts: 0,
            unclassified_alerts: 0,
            corrupt_timestamp_informational: 0,
            corrupt_timestamp_low: 0,
            corrupt_timestamp_medium: 0,
            corrupt_timestamp_high: 0,
            active_buckets: vec![AlertBucketSummary {
                severity: AlertSeverity::High,
                status: AlertStatus::New,
                count: 1,
                oldest_created_at: observed - ChronoDuration::hours(2),
                newest_created_at: observed - ChronoDuration::hours(2),
            }],
        })
        .unwrap();

        assert_eq!(
            (JUDGE.judge)(&Judged {
                settings: valid_settings.clone(),
                judged: &valid_judged,
                finished_at: observed,
            }),
            Some(ContractOutcome::Passed)
        );

        // Unnormalized uppercase min_severity label ("HIGH") rejected.
        let unnormalized = TestSettings::new(
            valid_settings
                .all()
                .iter()
                .map(|setting| {
                    if setting.key == MIN_SEVERITY.key {
                        Setting {
                            key: setting.key.clone(),
                            label: setting.label.clone(),
                            state: SettingState::Operator {
                                value: SettingValue::Label {
                                    label: "HIGH".to_owned(),
                                },
                            },
                        }
                    } else {
                        setting.clone()
                    }
                })
                .collect(),
        );
        assert_eq!(
            (JUDGE.judge)(&Judged {
                settings: unnormalized,
                judged: &valid_judged,
                finished_at: observed,
            }),
            None
        );

        // Tampered judged payloads: overflow sum, count mismatch, single-alert oldest!=newest,
        // Resolved active bucket, future timestamp, unsorted buckets, non-zero unjudged record.
        let tampered_cases = [
            json!({
                "judged": true,
                "totalMdeAlerts": u32::MAX,
                "nonMdeAlertsIgnored": 1,
                "resolvedAlerts": u32::MAX,
                "unclassifiedAlerts": 0,
                "corruptTimestampInformational": 0,
                "corruptTimestampLow": 0,
                "corruptTimestampMedium": 0,
                "corruptTimestampHigh": 0,
                "activeBuckets": []
            }),
            json!({
                "judged": true,
                "totalMdeAlerts": 2,
                "nonMdeAlertsIgnored": 0,
                "resolvedAlerts": 0,
                "unclassifiedAlerts": 0,
                "corruptTimestampInformational": 0,
                "corruptTimestampLow": 0,
                "corruptTimestampMedium": 0,
                "corruptTimestampHigh": 0,
                "activeBuckets": [{
                    "severity": "high",
                    "status": "new",
                    "count": 1,
                    "oldestCreatedAt": observed - ChronoDuration::hours(2),
                    "newestCreatedAt": observed - ChronoDuration::hours(2)
                }]
            }),
            json!({
                "judged": true,
                "totalMdeAlerts": 1,
                "nonMdeAlertsIgnored": 0,
                "resolvedAlerts": 0,
                "unclassifiedAlerts": 0,
                "corruptTimestampInformational": 0,
                "corruptTimestampLow": 0,
                "corruptTimestampMedium": 0,
                "corruptTimestampHigh": 0,
                "activeBuckets": [{
                    "severity": "high",
                    "status": "new",
                    "count": 1,
                    "oldestCreatedAt": observed - ChronoDuration::hours(3),
                    "newestCreatedAt": observed - ChronoDuration::hours(2)
                }]
            }),
            json!({
                "judged": true,
                "totalMdeAlerts": 1,
                "nonMdeAlertsIgnored": 0,
                "resolvedAlerts": 0,
                "unclassifiedAlerts": 0,
                "corruptTimestampInformational": 0,
                "corruptTimestampLow": 0,
                "corruptTimestampMedium": 0,
                "corruptTimestampHigh": 0,
                "activeBuckets": [{
                    "severity": "high",
                    "status": "resolved",
                    "count": 1,
                    "oldestCreatedAt": observed - ChronoDuration::hours(2),
                    "newestCreatedAt": observed - ChronoDuration::hours(2)
                }]
            }),
            json!({
                "judged": true,
                "totalMdeAlerts": 1,
                "nonMdeAlertsIgnored": 0,
                "resolvedAlerts": 0,
                "unclassifiedAlerts": 0,
                "corruptTimestampInformational": 0,
                "corruptTimestampLow": 0,
                "corruptTimestampMedium": 0,
                "corruptTimestampHigh": 0,
                "activeBuckets": [{
                    "severity": "high",
                    "status": "new",
                    "count": 1,
                    "oldestCreatedAt": observed + ChronoDuration::hours(1),
                    "newestCreatedAt": observed + ChronoDuration::hours(1)
                }]
            }),
            json!({
                "judged": true,
                "totalMdeAlerts": 2,
                "nonMdeAlertsIgnored": 0,
                "resolvedAlerts": 0,
                "unclassifiedAlerts": 0,
                "corruptTimestampInformational": 0,
                "corruptTimestampLow": 0,
                "corruptTimestampMedium": 0,
                "corruptTimestampHigh": 0,
                "activeBuckets": [
                    {
                        "severity": "high",
                        "status": "new",
                        "count": 1,
                        "oldestCreatedAt": observed - ChronoDuration::hours(2),
                        "newestCreatedAt": observed - ChronoDuration::hours(2)
                    },
                    {
                        "severity": "low",
                        "status": "new",
                        "count": 1,
                        "oldestCreatedAt": observed - ChronoDuration::hours(2),
                        "newestCreatedAt": observed - ChronoDuration::hours(2)
                    }
                ]
            }),
            json!({
                "judged": false,
                "totalMdeAlerts": 1,
                "nonMdeAlertsIgnored": 0,
                "resolvedAlerts": 1,
                "unclassifiedAlerts": 0,
                "corruptTimestampInformational": 0,
                "corruptTimestampLow": 0,
                "corruptTimestampMedium": 0,
                "corruptTimestampHigh": 0,
                "activeBuckets": []
            }),
            json!({
                "judged": false,
                "totalMdeAlerts": 0,
                "nonMdeAlertsIgnored": 0,
                "resolvedAlerts": 0,
                "unclassifiedAlerts": 0,
                "corruptTimestampInformational": 1,
                "corruptTimestampLow": 0,
                "corruptTimestampMedium": 0,
                "corruptTimestampHigh": 0,
                "activeBuckets": []
            }),
            json!({
                "judged": true,
                "totalMdeAlerts": 1,
                "nonMdeAlertsIgnored": 0,
                "resolvedAlerts": 1,
                "unclassifiedAlerts": 0,
                "corruptTimestampInformational": 1,
                "corruptTimestampLow": 0,
                "corruptTimestampMedium": 0,
                "corruptTimestampHigh": 0,
                "activeBuckets": []
            }),
        ];

        for tampered in tampered_cases {
            assert_eq!(
                (JUDGE.judge)(&Judged {
                    settings: valid_settings.clone(),
                    judged: &tampered,
                    finished_at: observed,
                }),
                None,
                "tampered payload must be rejected: {tampered}"
            );
        }
    }

    #[test]
    fn sanitizes_text_rejects_free_text_fields_and_fits_64kib_bundle() {
        let observed = now();
        // Verify free-text / secret fields are rejected at deserialization by SecurityAlert.
        for forbidden in ["description", "evidence", "comments", "accessToken"] {
            let payload = json!({
                "id": "alert-1",
                forbidden: "sensitive free-text payload"
            });
            assert!(
                serde_json::from_value::<SecurityAlert>(payload).is_err(),
                "SecurityAlert must reject `{forbidden}`"
            );
        }

        // Control characters in title/assignedTo are stripped cleanly.
        let mut dirty = mde_alert("alert-dirty", "high", "new", 10 * 3600, observed);
        dirty.title = Some("Suspicious\r\n\tPowerShell\x00command".to_owned());
        dirty.assigned_to = Some("  analyst@northwind.example\n".to_owned());

        let settings = configured_test_settings(Some("high"), Some(4), None, None, None);
        let inputs = Inputs {
            observed_at: observed,
            alerts: vec![dirty],
            alerts_error: None,
            incidents: Some(vec![SecurityIncident {
                id: "INC-101".to_owned(),
                display_name: Some("Correlated incident".to_owned()),
                severity: Some("high".to_owned()),
                status: Some("inProgress\r\n".to_owned()),
                assigned_to: Some("lead@northwind.example\t".to_owned()),
                classification: None,
                determination: None,
                created_date_time: Some(observed - ChronoDuration::hours(10)),
                created_date_time_unparseable: false,
                last_update_date_time: Some(observed - ChronoDuration::hours(1)),
                incident_web_url: None,
                alert_service_sources: None,
                alerts_truncated: false,
            }]),
            missing_permissions: Vec::new(),
        };

        let (assessment, check) = run_and_verify(&inputs, &settings);
        assert_eq!(
            assessment.alerts[0].title.as_deref(),
            Some("Suspicious PowerShell command")
        );
        assert_eq!(
            assessment.alerts[0].assigned_to.as_deref(),
            Some("analyst@northwind.example")
        );
        assert!(assessment.incident_correlation_available);
        assert_eq!(
            assessment.alerts[0].correlated_incident_status.as_deref(),
            Some("inProgress")
        );
        assert_eq!(
            assessment.alerts[0]
                .correlated_incident_assigned_to
                .as_deref(),
            Some("lead@northwind.example")
        );
        assert!(
            check
                .collection()
                .run
                .requested_scope
                .iter()
                .any(|scope| scope == "security_incidents")
        );

        // 400 overdue alerts trim to <= 64 KiB and keep portable replay valid.
        let many_alerts: Vec<SecurityAlert> = (0..400)
            .map(|idx| {
                mde_alert(
                    &format!("alert-{idx:04}"),
                    "high",
                    "new",
                    (10 + i64::from(idx)) * 3600,
                    observed,
                )
            })
            .collect();
        let big_inputs = Inputs {
            observed_at: observed,
            alerts: many_alerts,
            alerts_error: None,
            incidents: None,
            missing_permissions: Vec::new(),
        };
        let (big_assessment, big_check) = run_and_verify(&big_inputs, &settings);
        assert_eq!(big_assessment.outcome, Outcome::Failed);
        assert_eq!(big_assessment.overdue_triage_alerts, 400);
        assert!(
            big_check
                .observations()
                .iter()
                .any(|obs| obs.key == "alerts-not-listed")
        );
    }

    #[test]
    fn parameter_inputs_satisfy_catalog_control_rules() {
        assert_eq!(PARAMETER_INPUTS.len(), PARAMETERS.parameters.len());
        for entry in PARAMETER_INPUTS {
            let param = parameter_for_key(entry.key).expect("parameter exists");
            assert_eq!(entry.rule_id, RULE.id);
            assert_eq!(param.kind, Kind::Label);
            assert!(param.default.is_none());
            match entry.input.control {
                Control::Choice => {
                    assert!(entry.input.bounds.is_none());
                    assert_eq!(entry.input.options, MIN_SEVERITY_OPTIONS);
                    for option in entry.input.options {
                        assert!(param.accepts(&SettingValue::Label {
                            label: (*option).to_owned(),
                        }));
                    }
                    assert!(!param.accepts(&SettingValue::Label {
                        label: "invalid".to_owned(),
                    }));
                }
                Control::Hours => {
                    assert!(entry.input.options.is_empty());
                    assert_eq!(entry.input.bounds, Some(Bounds { min: 1, max: None }));
                    assert!(param.accepts(&SettingValue::Label {
                        label: "1".to_owned(),
                    }));
                    assert!(param.accepts(&SettingValue::Label {
                        label: u32::MAX.to_string(),
                    }));
                    assert!(!param.accepts(&SettingValue::Label {
                        label: "0".to_owned(),
                    }));
                    assert!(!param.accepts(&SettingValue::Label {
                        label: "1.5".to_owned(),
                    }));
                }
                other => panic!("unexpected control {other:?}"),
            }
        }
    }

    #[test]
    fn unknown_future_service_source_fails_closed() {
        let observed = now();
        let settings = configured_test_settings(Some("high"), Some(4), None, None, None);

        // Newly added or unrecognized serviceSource under Prefer: include-unknown-enum-members
        // must fail closed as InsufficientEvidence rather than being skipped as NonMde.
        for unrecognized in [
            "microsoftDefenderForEndpointV2",
            "microsoftDefenderFutureService",
            "customVendorXdr",
        ] {
            let inputs = Inputs {
                observed_at: observed,
                alerts: vec![alert(
                    "alert-future-source",
                    Some(unrecognized),
                    Some("high"),
                    Some("new"),
                    Some(observed - ChronoDuration::hours(24)),
                )],
                alerts_error: None,
                incidents: None,
                missing_permissions: Vec::new(),
            };
            let (assessment, _) = run_and_verify(&inputs, &settings);
            assert_eq!(
                assessment.outcome,
                Outcome::InsufficientEvidence,
                "unrecognized serviceSource `{unrecognized}` must fail closed"
            );
            assert_eq!(assessment.unclassified_alerts, 1);
            assert_eq!(assessment.non_mde_alerts_ignored, 0);
        }

        // All 11 verified Microsoft Learn non-MDE serviceSource members are ignored cleanly.
        let non_mde_alerts: Vec<SecurityAlert> = super::super::rules::KNOWN_NON_MDE_SERVICE_SOURCES
            .iter()
            .enumerate()
            .map(|(index, source)| {
                alert(
                    &format!("alert-non-mde-{index}"),
                    Some(source),
                    Some("high"),
                    Some("new"),
                    Some(observed - ChronoDuration::hours(100)),
                )
            })
            .collect();
        let non_mde_inputs = Inputs {
            observed_at: observed,
            alerts: non_mde_alerts,
            alerts_error: None,
            incidents: None,
            missing_permissions: Vec::new(),
        };
        let (non_mde_assessment, _) = run_and_verify(&non_mde_inputs, &settings);
        assert_eq!(non_mde_assessment.outcome, Outcome::Passed);
        assert_eq!(non_mde_assessment.non_mde_alerts_ignored, 11);
        assert_eq!(non_mde_assessment.total_mde_alerts, 0);
    }

    #[test]
    fn out_of_scope_corrupt_timestamp_does_not_taint_and_sla_breach_beats_corrupt_timestamp() {
        let observed = now();
        let high_only = configured_test_settings(Some("high"), Some(4), None, None, None);
        let all_severities =
            configured_test_settings(Some("low"), Some(4), Some(24), Some(72), None);

        let future_info = alert(
            "alert-info-future",
            Some(MDE_SERVICE_SOURCE),
            Some("informational"),
            Some("new"),
            Some(observed + ChronoDuration::milliseconds(100)),
        );
        let mut unparseable_low = mde_alert("alert-low-bad-ts", "low", "new", 3600, observed);
        unparseable_low.created_date_time = None;
        unparseable_low.created_date_time_unparseable = true;
        let missing_medium = alert(
            "alert-med-missing-ts",
            Some(MDE_SERVICE_SOURCE),
            Some("medium"),
            Some("inProgress"),
            None,
        );
        let mut resolved_bad = mde_alert("alert-resolved-bad", "high", "resolved", 3600, observed);
        resolved_bad.created_date_time = None;
        resolved_bad.created_date_time_unparseable = true;

        // 1. Out-of-scope (< min_severity), informational, and resolved corrupt alerts do NOT taint
        //    a passing high-severity evaluation.
        let clean_high_inputs = Inputs {
            observed_at: observed,
            alerts: vec![
                mde_alert("alert-high-ok", "high", "new", 2 * 3600, observed),
                future_info.clone(),
                unparseable_low,
                missing_medium,
                resolved_bad,
            ],
            alerts_error: None,
            incidents: None,
            missing_permissions: Vec::new(),
        };
        let (high_assessment, _) = run_and_verify(&clean_high_inputs, &high_only);
        assert_eq!(high_assessment.outcome, Outcome::Passed);
        assert_eq!(high_assessment.corrupt_timestamp_alerts, 0);
        assert_eq!(high_assessment.below_threshold_alerts, 3);
        assert_eq!(high_assessment.resolved_alerts, 1);

        // 2. Replaying the exact same capture with min_severity = low brings the medium & low
        //    corrupt alerts into scope -> InsufficientEvidence.
        let (low_assessment, _) = run_and_verify(&clean_high_inputs, &all_severities);
        assert_eq!(low_assessment.outcome, Outcome::InsufficientEvidence);
        assert_eq!(low_assessment.corrupt_timestamp_alerts, 2);

        // 3. Confirmed SLA breach beats both an out-of-scope corrupt alert AND an in-scope corrupt
        //    alert -> Failed.
        let mut unparseable_high = mde_alert("alert-high-bad-ts", "high", "new", 3600, observed);
        unparseable_high.created_date_time = None;
        unparseable_high.created_date_time_unparseable = true;
        let breach_inputs = Inputs {
            observed_at: observed,
            alerts: vec![
                mde_alert("alert-high-overdue", "high", "new", 48 * 3600, observed),
                future_info,
                unparseable_high,
            ],
            alerts_error: None,
            incidents: None,
            missing_permissions: Vec::new(),
        };
        let (breach_assessment, _) = run_and_verify(&breach_inputs, &high_only);
        assert_eq!(breach_assessment.outcome, Outcome::Failed);
        assert_eq!(breach_assessment.overdue_triage_alerts, 1);
        assert_eq!(breach_assessment.corrupt_timestamp_alerts, 1);
    }

    #[test]
    fn blank_and_colliding_alert_ids_produce_unique_observation_keys() {
        let observed = now();
        let settings = configured_test_settings(Some("high"), Some(4), None, None, None);

        // Control-char-only ID ("\u{0007}") sanitizes to "" (priority 1, index 0 -> alert-unnamed-0),
        // colliding with literal ID "unnamed-0" (priority 3 -> alert-unnamed-0); plus a second
        // blank ID and case-insensitive duplicate IDs.
        let inputs = Inputs {
            observed_at: observed,
            alerts: vec![
                mde_alert("\u{0007}", "high", "new", 3600, observed),
                mde_alert("   ", "high", "new", 3600, observed),
                mde_alert("unnamed-0", "high", "new", 3600, observed),
                mde_alert("unnamed-1", "high", "new", 3600, observed),
                mde_alert("DUP-ALERT", "high", "new", 20 * 3600, observed),
                mde_alert("dup-alert", "high", "resolved", 20 * 3600, observed),
            ],
            alerts_error: None,
            incidents: None,
            missing_permissions: Vec::new(),
        };

        // deduplicate_alerts keeps both blank IDs and keeps the latest case-insensitive duplicate.
        let deduped = deduplicate_alerts(&inputs.alerts);
        assert_eq!(deduped.len(), 5);

        // run_and_verify exercises portable::verify_judged (which enforces unique observation keys).
        let (assessment, check) = run_and_verify(&inputs, &settings);
        assert_eq!(assessment.outcome, Outcome::InsufficientEvidence);
        assert_eq!(assessment.unclassified_alerts, 2);
        assert_eq!(assessment.resolved_alerts, 1);
        let keys: BTreeSet<&str> = check
            .observations()
            .iter()
            .map(|obs| obs.key.as_str())
            .collect();
        assert_eq!(keys.len(), check.observations().len());
    }
}
