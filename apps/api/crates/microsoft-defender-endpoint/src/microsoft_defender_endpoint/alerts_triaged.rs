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
        why_it_matters: None,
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

    let result = fit_check_result(workspace, item_observations.len(), |kept| {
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
    });
    super::rules::name_failures(
        workspace,
        result,
        assessment.missing_parameters.is_empty()
            && assessment.unclassified_alerts == 0
            && assessment.corrupt_timestamp_alerts == 0
            && assessment.awaiting_settings_alerts == 0
            && inputs.alerts.iter().all(|a| a.id == sanitize_text(&a.id)),
        assessment
            .alerts
            .iter()
            .filter(|a| {
                matches!(
                    a.standing,
                    AlertStanding::OverdueTriage | AlertStanding::OverdueInvestigation
                )
            })
            .map(|a| ("alert", a.id.as_str())),
    )
}
