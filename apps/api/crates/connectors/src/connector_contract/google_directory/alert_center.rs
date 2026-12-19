//! Google Workspace Alert Center timely triage rule (`google-workspace.alert-center-alerts-triaged@1`).
//!
//! Pure function of one [`AlertCenterReading`] and the workspace's [`Settings`]. Records compact,
//! constant-size judged inputs (`AlertCenterInputs`) alongside the recorded settings so every run
//! replays offline through [`JUDGE`] to the exact same outcome.
//!
//! All org-specific thresholds (`min_severity`, per-severity triage SLA hours, optional
//! `max_in_progress_hours`, and `empty_severity_policy`) default to `None` (unset ->
//! `insufficient_evidence` where required).

use std::collections::BTreeSet;

use chrono::{DateTime, TimeDelta, Utc};
use open_compliance_google_workspace::alert_center::{
    ALERT_CENTER_SCOPE, Alert, AlertCenterError, AlertCenterReading,
};
use serde::{Deserialize, Serialize};

use super::Run;
use crate::{
    connector_contract::{
        CheckResult, Collection, CollectionRun, Coverage, CoverageReason, Observation, Outcome,
        Provider, RuleIdentity, Target,
        catalog::{CatalogRule, RuleVersion},
        portable::{self, Judge, Judged},
    },
    test_settings::{
        self, Bounds, Control, Kind, Parameter, ParameterInput, RuleParameterInput, RuleParameters,
        Settings,
    },
};

const COLLECTOR_VERSION: &str = "google-alert-center-collector@1";
const ALERT_CENTER_SOURCE: &str = "Google Workspace Alert Center API alerts.list";
const CONNECTION_SOURCE: &str = "Open Compliance Google Workspace connection";

pub const ALERT_CENTER_ALERTS_TRIAGED: RuleIdentity = RuleIdentity {
    id: "google-workspace.alert-center-alerts-triaged",
    version: "google-workspace.alert-center-alerts-triaged@1",
    provider: Provider::GoogleWorkspace,
    permissions: &[ALERT_CENTER_SCOPE],
    check_prefix: "google-alert-center-triage",
    record_addressed: true,
    title: "Google Workspace Alert Center alerts triaged within SLA",
    statement: "Every non-deleted Google Workspace Alert Center alert at or above the configured minimum severity must be triaged within the workspace's configured SLA from its creation time.",
};

pub const ALERT_CENTER_ALERTS_TRIAGED_CATALOG: CatalogRule = CatalogRule {
    rule: ALERT_CENTER_ALERTS_TRIAGED,
    resource_scope: "Non-deleted security alerts in Google Workspace Alert Center (GET https://alertcenter.googleapis.com/v1beta1/alerts) at or above the operator-configured minimum severity. Provides partial automated evidence for timely cyber security event analysis (ISM-1228 ML2/ML3) covering Google Workspace alerts only; SIEM, endpoint, and network event analysis is evidenced separately.",
    how_to_fix: "Investigate and triage overdue Google Workspace Alert Center alerts (move from NOT_STARTED to IN_PROGRESS or CLOSED within SLA, and close alerts exceeding any configured IN_PROGRESS limit). Configure the minimum severity threshold, per-severity triage SLA hours, optional maximum IN_PROGRESS hours, and empty-severity handling policy in this test's Settings section. When evidence is insufficient because Alert Center could not be read, enable the Google Workspace Alert Center API, grant a Google Cloud service account domain-wide delegation strictly for https://www.googleapis.com/auth/apps.alerts, configure OPEN_COMPLIANCE_GOOGLE_ALERT_CENTER_CREDENTIALS_FILE and OPEN_COMPLIANCE_GOOGLE_ALERT_CENTER_DELEGATED_ADMIN (an admin with Alert Center view privilege), and run the check again.",
    versions: &[RuleVersion {
        version: ALERT_CENTER_ALERTS_TRIAGED.version,
        why_it_matters: None,
        checks: "Reads every page of Google Workspace Alert Center alerts through GET https://alertcenter.googleapis.com/v1beta1/alerts using opt-in service-account domain-wide delegation strictly scoped to https://www.googleapis.com/auth/apps.alerts. Ignores deleted alerts (deleted == true), classifies each non-deleted alert's status (NOT_STARTED, IN_PROGRESS, CLOSED) and severity (HIGH, MEDIUM, LOW, or empty), and checks that no alert at or above the minimum severity threshold remains NOT_STARTED beyond its severity's triage SLA hours (or IN_PROGRESS beyond the optional max_in_progress_hours limit) measured from createTime. Provides partial automated evidence for ISM-1228 covering Google Workspace Alert Center alerts only.",
        passes_when: "Alert Center alerts were read to the last page, the minimum severity and required per-severity triage SLA hours are configured, no alert has corrupt/future createTime or unrecognized status/severity, any open alert with empty metadata.severity is governed by an explicit operator policy, and zero non-deleted alerts at or above threshold exceed their triage SLA (or optional IN_PROGRESS limit).",
        fails_when: "At least one non-deleted alert at or above the configured minimum severity remains NOT_STARTED older than its configured severity SLA hours (or IN_PROGRESS older than max_in_progress_hours when configured) measured from createTime.",
        insufficient_when: "Alert Center service-account domain-wide delegation is not configured on the server, the service account lacks https://www.googleapis.com/auth/apps.alerts delegation or the delegated admin lacks Alert Center view privilege (HTTP 403 / unauthorized_client), the Alert Center API is disabled, HTTP 503 quota errors persist past the exponential backoff retry budget, pagination truncates before the last page, required minimum severity or triage SLA settings are unset, an open non-deleted alert has empty metadata.severity with no operator default policy (or the operator chose insufficient-evidence), or an alert carries an unreadable status, severity, or createTime.",
    }],
};

pub const MIN_SEVERITY_OPTIONS: &[&str] = &["high", "medium", "low"];
pub const EMPTY_SEVERITY_POLICY_OPTIONS: &[&str] = &[
    "treat-as-high",
    "treat-as-medium",
    "treat-as-low",
    "exclude",
    "insufficient-evidence",
];

/// Validates a `min_severity` choice (`high`, `medium`, or `low`, ASCII case-insensitive).
pub fn valid_min_severity(value: &str) -> bool {
    let trimmed = value.trim();
    MIN_SEVERITY_OPTIONS
        .iter()
        .any(|option| option.eq_ignore_ascii_case(trimmed))
}

/// Validates an `empty_severity_policy` choice (ASCII case-insensitive).
pub fn valid_empty_severity_policy(value: &str) -> bool {
    let trimmed = value.trim();
    EMPTY_SEVERITY_POLICY_OPTIONS
        .iter()
        .any(|option| option.eq_ignore_ascii_case(trimmed))
}

pub const MIN_SEVERITY: Parameter = Parameter {
    key: "min_severity",
    label: "Minimum alert severity",
    description: "Lowest Google Workspace Alert Center severity included in triage SLA evaluation (high, medium, or low).",
    kind: Kind::Label,
    default: None,
    valid_name: valid_min_severity,
    name_hint: "high, medium, or low",
    ignore_case: true,
};

pub const HIGH_SEVERITY_TRIAGE_SLA_HOURS: Parameter = Parameter {
    key: "high_severity_triage_sla_hours",
    label: "High severity triage SLA (hours)",
    description: "Maximum whole hours a non-deleted HIGH severity alert may remain NOT_STARTED from createTime.",
    kind: Kind::Label,
    default: None,
    valid_name: test_settings::valid_positive_hours,
    name_hint: "positive whole hours (for example 4)",
    ignore_case: false,
};

pub const MEDIUM_SEVERITY_TRIAGE_SLA_HOURS: Parameter = Parameter {
    key: "medium_severity_triage_sla_hours",
    label: "Medium severity triage SLA (hours)",
    description: "Maximum whole hours a non-deleted MEDIUM severity alert may remain NOT_STARTED from createTime (required when minimum severity is medium or low).",
    kind: Kind::Label,
    default: None,
    valid_name: test_settings::valid_positive_hours,
    name_hint: "positive whole hours (for example 24)",
    ignore_case: false,
};

pub const LOW_SEVERITY_TRIAGE_SLA_HOURS: Parameter = Parameter {
    key: "low_severity_triage_sla_hours",
    label: "Low severity triage SLA (hours)",
    description: "Maximum whole hours a non-deleted LOW severity alert may remain NOT_STARTED from createTime (required when minimum severity is low).",
    kind: Kind::Label,
    default: None,
    valid_name: test_settings::valid_positive_hours,
    name_hint: "positive whole hours (for example 72)",
    ignore_case: false,
};

pub const MAX_IN_PROGRESS_HOURS: Parameter = Parameter {
    key: "max_in_progress_hours",
    label: "Maximum hours in progress (optional)",
    description: "Optional maximum whole hours a non-deleted in-scope alert may remain IN_PROGRESS from createTime before failing. Leave unset to allow IN_PROGRESS alerts without a time cap.",
    kind: Kind::Label,
    default: None,
    valid_name: test_settings::valid_positive_hours,
    name_hint: "positive whole hours (optional)",
    ignore_case: false,
};

pub const EMPTY_SEVERITY_POLICY: Parameter = Parameter {
    key: "empty_severity_policy",
    label: "Empty severity handling policy",
    description: "How open non-deleted alerts whose metadata.severity is empty (\"\") are handled: treat-as-high, treat-as-medium, treat-as-low, exclude, or insufficient-evidence.",
    kind: Kind::Label,
    default: None,
    valid_name: valid_empty_severity_policy,
    name_hint: "treat-as-high, treat-as-medium, treat-as-low, exclude, or insufficient-evidence",
    ignore_case: true,
};

pub const PARAMETERS: RuleParameters = RuleParameters {
    rule_id: ALERT_CENTER_ALERTS_TRIAGED.id,
    parameters: &[
        MIN_SEVERITY,
        HIGH_SEVERITY_TRIAGE_SLA_HOURS,
        MEDIUM_SEVERITY_TRIAGE_SLA_HOURS,
        LOW_SEVERITY_TRIAGE_SLA_HOURS,
        MAX_IN_PROGRESS_HOURS,
        EMPTY_SEVERITY_POLICY,
    ],
};

const HOURS_BOUNDS: Option<Bounds> = Some(Bounds {
    min: 1,
    max: Some(u32::MAX),
});

pub const PARAMETER_INPUTS: &[RuleParameterInput] = &[
    RuleParameterInput {
        rule_id: ALERT_CENTER_ALERTS_TRIAGED.id,
        key: MIN_SEVERITY.key,
        input: ParameterInput {
            control: Control::Choice,
            bounds: None,
            options: MIN_SEVERITY_OPTIONS,
        },
    },
    RuleParameterInput {
        rule_id: ALERT_CENTER_ALERTS_TRIAGED.id,
        key: HIGH_SEVERITY_TRIAGE_SLA_HOURS.key,
        input: ParameterInput {
            control: Control::Hours,
            bounds: HOURS_BOUNDS,
            options: &[],
        },
    },
    RuleParameterInput {
        rule_id: ALERT_CENTER_ALERTS_TRIAGED.id,
        key: MEDIUM_SEVERITY_TRIAGE_SLA_HOURS.key,
        input: ParameterInput {
            control: Control::Hours,
            bounds: HOURS_BOUNDS,
            options: &[],
        },
    },
    RuleParameterInput {
        rule_id: ALERT_CENTER_ALERTS_TRIAGED.id,
        key: LOW_SEVERITY_TRIAGE_SLA_HOURS.key,
        input: ParameterInput {
            control: Control::Hours,
            bounds: HOURS_BOUNDS,
            options: &[],
        },
    },
    RuleParameterInput {
        rule_id: ALERT_CENTER_ALERTS_TRIAGED.id,
        key: MAX_IN_PROGRESS_HOURS.key,
        input: ParameterInput {
            control: Control::Hours,
            bounds: HOURS_BOUNDS,
            options: &[],
        },
    },
    RuleParameterInput {
        rule_id: ALERT_CENTER_ALERTS_TRIAGED.id,
        key: EMPTY_SEVERITY_POLICY.key,
        input: ParameterInput {
            control: Control::Choice,
            bounds: None,
            options: EMPTY_SEVERITY_POLICY_OPTIONS,
        },
    },
];

pub const JUDGE: Judge = Judge {
    rule_id: ALERT_CENTER_ALERTS_TRIAGED.id,
    rule_version: ALERT_CENTER_ALERTS_TRIAGED.version,
    judge: judge_alert_center,
};

/// Operator settings for a single Alert Center evaluation (all unset by default).
pub fn default_settings() -> Settings {
    Settings::defaults(PARAMETERS.parameters)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Severity {
    Low,
    Medium,
    High,
}

impl Severity {
    fn meets_threshold(self, min: Self) -> bool {
        self >= min
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::High => "HIGH",
            Self::Medium => "MEDIUM",
            Self::Low => "LOW",
        }
    }

    fn parse_setting(raw: &str) -> Option<Self> {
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
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AlertSeverity {
    Known(Severity),
    Empty,
}

impl AlertSeverity {
    fn parse_api(raw: Option<&str>) -> Option<Self> {
        match raw.map(str::trim) {
            None | Some("") => Some(Self::Empty),
            Some("HIGH") => Some(Self::Known(Severity::High)),
            Some("MEDIUM") => Some(Self::Known(Severity::Medium)),
            Some("LOW") => Some(Self::Known(Severity::Low)),
            Some(_) => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AlertStatus {
    NotStarted,
    InProgress,
    Closed,
}

impl AlertStatus {
    fn parse_api(raw: Option<&str>) -> Option<Self> {
        match raw.map(str::trim) {
            Some("NOT_STARTED") => Some(Self::NotStarted),
            Some("IN_PROGRESS") => Some(Self::InProgress),
            Some("CLOSED") => Some(Self::Closed),
            _ => None,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::NotStarted => "NOT_STARTED",
            Self::InProgress => "IN_PROGRESS",
            Self::Closed => "CLOSED",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EmptySeverityPolicy {
    TreatAs(Severity),
    Exclude,
    InsufficientEvidence,
}

impl EmptySeverityPolicy {
    fn parse_setting(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        if trimmed.eq_ignore_ascii_case("treat-as-high") {
            Some(Self::TreatAs(Severity::High))
        } else if trimmed.eq_ignore_ascii_case("treat-as-medium") {
            Some(Self::TreatAs(Severity::Medium))
        } else if trimmed.eq_ignore_ascii_case("treat-as-low") {
            Some(Self::TreatAs(Severity::Low))
        } else if trimmed.eq_ignore_ascii_case("exclude") {
            Some(Self::Exclude)
        } else if trimmed.eq_ignore_ascii_case("insufficient-evidence") {
            Some(Self::InsufficientEvidence)
        } else {
            None
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SeverityBucketInputs {
    not_started: usize,
    in_progress: usize,
    closed: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    oldest_not_started_create_time: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    oldest_in_progress_create_time: Option<DateTime<Utc>>,
}

impl SeverityBucketInputs {
    fn total(&self) -> Option<usize> {
        self.not_started
            .checked_add(self.in_progress)?
            .checked_add(self.closed)
    }

    fn has_open(&self) -> bool {
        self.not_started > 0 || self.in_progress > 0
    }

    fn record(&mut self, status: AlertStatus, create_time: DateTime<Utc>) -> Option<()> {
        match status {
            AlertStatus::NotStarted => {
                self.not_started = self.not_started.checked_add(1)?;
                self.oldest_not_started_create_time =
                    Some(match self.oldest_not_started_create_time {
                        Some(existing) if existing <= create_time => existing,
                        _ => create_time,
                    });
            }
            AlertStatus::InProgress => {
                self.in_progress = self.in_progress.checked_add(1)?;
                self.oldest_in_progress_create_time =
                    Some(match self.oldest_in_progress_create_time {
                        Some(existing) if existing <= create_time => existing,
                        _ => create_time,
                    });
            }
            AlertStatus::Closed => {
                self.closed = self.closed.checked_add(1)?;
            }
        }
        Some(())
    }

    fn is_zero(&self) -> bool {
        self.not_started == 0
            && self.in_progress == 0
            && self.closed == 0
            && self.oldest_not_started_create_time.is_none()
            && self.oldest_in_progress_create_time.is_none()
    }

    fn consistent(&self, finished_at: DateTime<Utc>) -> bool {
        self.total().is_some()
            && (self.not_started > 0) == self.oldest_not_started_create_time.is_some()
            && (self.in_progress > 0) == self.oldest_in_progress_create_time.is_some()
            && self
                .oldest_not_started_create_time
                .is_none_or(|ts| ts <= finished_at)
            && self
                .oldest_in_progress_create_time
                .is_none_or(|ts| ts <= finished_at)
    }
}

/// Constant-size judged inputs persisted in the connector check record so offline replay
/// recomputes the exact same outcome under any combination of recorded settings.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct AlertCenterInputs {
    read_complete: bool,
    total_alerts: usize,
    deleted_alerts: usize,
    unreadable_alerts: usize,
    high: SeverityBucketInputs,
    medium: SeverityBucketInputs,
    low: SeverityBucketInputs,
    empty_severity: SeverityBucketInputs,
}

impl AlertCenterInputs {
    fn unread() -> Self {
        Self::default()
    }

    fn consistent(&self, finished_at: DateTime<Utc>) -> bool {
        if !self.read_complete {
            return self.total_alerts == 0
                && self.deleted_alerts == 0
                && self.unreadable_alerts == 0
                && self.high.is_zero()
                && self.medium.is_zero()
                && self.low.is_zero()
                && self.empty_severity.is_zero();
        }
        if !self.high.consistent(finished_at)
            || !self.medium.consistent(finished_at)
            || !self.low.consistent(finished_at)
            || !self.empty_severity.consistent(finished_at)
        {
            return false;
        }
        let Some(sum) = self
            .deleted_alerts
            .checked_add(self.unreadable_alerts)
            .and_then(|acc| acc.checked_add(self.high.total()?))
            .and_then(|acc| acc.checked_add(self.medium.total()?))
            .and_then(|acc| acc.checked_add(self.low.total()?))
            .and_then(|acc| acc.checked_add(self.empty_severity.total()?))
        else {
            return false;
        };
        sum == self.total_alerts
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct EvaluationDecision {
    outcome: Outcome,
    blocking_settings: Vec<&'static str>,
    explicit_empty_insufficient: bool,
    unreadable_gap: bool,
}

fn exceeds_sla_hours(
    create_time: DateTime<Utc>,
    finished_at: DateTime<Utc>,
    sla_hours: u32,
) -> Option<bool> {
    let age = finished_at.signed_duration_since(create_time);
    if age < TimeDelta::zero() {
        return None;
    }
    let limit = TimeDelta::try_hours(i64::from(sla_hours))?;
    Some(age > limit)
}

fn bucket_violates(
    bucket: &SeverityBucketInputs,
    not_started_sla_hours: Option<u32>,
    max_in_progress_hours: Option<u32>,
    finished_at: DateTime<Utc>,
) -> Option<bool> {
    let not_started_overdue = match (bucket.oldest_not_started_create_time, not_started_sla_hours) {
        (Some(ts), Some(sla)) => exceeds_sla_hours(ts, finished_at, sla)?,
        _ => false,
    };
    let in_progress_overdue = match (bucket.oldest_in_progress_create_time, max_in_progress_hours) {
        (Some(ts), Some(limit)) => exceeds_sla_hours(ts, finished_at, limit)?,
        _ => false,
    };
    Some(not_started_overdue || in_progress_overdue)
}

struct ResolvedConfig {
    min_severity: Option<Severity>,
    high_sla: Option<u32>,
    medium_sla: Option<u32>,
    low_sla: Option<u32>,
    max_in_progress: Option<u32>,
    empty_policy: Option<EmptySeverityPolicy>,
}

impl ResolvedConfig {
    fn from_settings(settings: &Settings) -> Self {
        Self {
            min_severity: settings
                .label(MIN_SEVERITY.key)
                .as_deref()
                .and_then(Severity::parse_setting),
            high_sla: test_settings::parse_hours_setting(
                settings,
                HIGH_SEVERITY_TRIAGE_SLA_HOURS.key,
            ),
            medium_sla: test_settings::parse_hours_setting(
                settings,
                MEDIUM_SEVERITY_TRIAGE_SLA_HOURS.key,
            ),
            low_sla: test_settings::parse_hours_setting(
                settings,
                LOW_SEVERITY_TRIAGE_SLA_HOURS.key,
            ),
            max_in_progress: test_settings::parse_hours_setting(
                settings,
                MAX_IN_PROGRESS_HOURS.key,
            ),
            empty_policy: settings
                .label(EMPTY_SEVERITY_POLICY.key)
                .as_deref()
                .and_then(EmptySeverityPolicy::parse_setting),
        }
    }

    fn sla_for(&self, severity: Severity) -> Option<u32> {
        match severity {
            Severity::High => self.high_sla,
            Severity::Medium => self.medium_sla,
            Severity::Low => self.low_sla,
        }
    }
}

fn evaluate_inputs(
    inputs: &AlertCenterInputs,
    settings: &Settings,
    finished_at: DateTime<Utc>,
) -> Option<EvaluationDecision> {
    if !inputs.read_complete {
        return Some(EvaluationDecision {
            outcome: Outcome::InsufficientEvidence,
            blocking_settings: Vec::new(),
            explicit_empty_insufficient: false,
            unreadable_gap: false,
        });
    }

    let cfg = ResolvedConfig::from_settings(settings);
    let unreadable_gap = inputs.unreadable_alerts > 0;
    let mut blocking = Vec::new();
    let mut empty_blocks_setting = false;
    let mut explicit_empty_insufficient = false;
    if inputs.empty_severity.has_open() {
        match cfg.empty_policy {
            None => empty_blocks_setting = true,
            Some(EmptySeverityPolicy::InsufficientEvidence) => {
                explicit_empty_insufficient = true;
            }
            Some(EmptySeverityPolicy::Exclude) | Some(EmptySeverityPolicy::TreatAs(_)) => {}
        }
    }

    let Some(min_sev) = cfg.min_severity else {
        blocking.push(MIN_SEVERITY.key);
        if cfg.high_sla.is_none() {
            blocking.push(HIGH_SEVERITY_TRIAGE_SLA_HOURS.key);
        }
        if empty_blocks_setting {
            blocking.push(EMPTY_SEVERITY_POLICY.key);
        }
        return Some(EvaluationDecision {
            outcome: Outcome::InsufficientEvidence,
            blocking_settings: blocking,
            explicit_empty_insufficient,
            unreadable_gap,
        });
    };

    if cfg.high_sla.is_none() {
        blocking.push(HIGH_SEVERITY_TRIAGE_SLA_HOURS.key);
    }
    if Severity::Medium.meets_threshold(min_sev) && cfg.medium_sla.is_none() {
        blocking.push(MEDIUM_SEVERITY_TRIAGE_SLA_HOURS.key);
    }
    if Severity::Low.meets_threshold(min_sev) && cfg.low_sla.is_none() {
        blocking.push(LOW_SEVERITY_TRIAGE_SLA_HOURS.key);
    }

    let mut any_violation = false;
    for (severity, bucket) in [
        (Severity::High, &inputs.high),
        (Severity::Medium, &inputs.medium),
        (Severity::Low, &inputs.low),
    ] {
        if severity.meets_threshold(min_sev)
            && bucket_violates(
                bucket,
                cfg.sla_for(severity),
                cfg.max_in_progress,
                finished_at,
            )?
        {
            any_violation = true;
        }
    }

    if inputs.empty_severity.has_open()
        && let Some(EmptySeverityPolicy::TreatAs(effective)) = cfg.empty_policy
        && effective.meets_threshold(min_sev)
        && bucket_violates(
            &inputs.empty_severity,
            cfg.sla_for(effective),
            cfg.max_in_progress,
            finished_at,
        )?
    {
        any_violation = true;
    }

    if any_violation {
        return Some(EvaluationDecision {
            outcome: Outcome::Failed,
            blocking_settings: Vec::new(),
            explicit_empty_insufficient,
            unreadable_gap,
        });
    }
    if empty_blocks_setting {
        blocking.push(EMPTY_SEVERITY_POLICY.key);
    }
    if !blocking.is_empty() {
        return Some(EvaluationDecision {
            outcome: Outcome::InsufficientEvidence,
            blocking_settings: blocking,
            explicit_empty_insufficient,
            unreadable_gap,
        });
    }
    if explicit_empty_insufficient || unreadable_gap {
        return Some(EvaluationDecision {
            outcome: Outcome::InsufficientEvidence,
            blocking_settings: Vec::new(),
            explicit_empty_insufficient,
            unreadable_gap,
        });
    }
    Some(EvaluationDecision {
        outcome: Outcome::Passed,
        blocking_settings: Vec::new(),
        explicit_empty_insufficient: false,
        unreadable_gap: false,
    })
}

fn judge_alert_center(judged: &Judged<'_>) -> Option<Outcome> {
    if !judged.settings.conforms(PARAMETERS.parameters) {
        return None;
    }
    let inputs = serde_json::from_value::<AlertCenterInputs>(judged.judged.clone())
        .ok()
        .filter(|parsed| parsed.consistent(judged.finished_at))?;
    evaluate_inputs(&inputs, &judged.settings, judged.finished_at).map(|decision| decision.outcome)
}

fn collection_for(run: &Run<'_>, coverage: Coverage) -> Collection {
    Collection {
        rule: ALERT_CENTER_ALERTS_TRIAGED,
        target: Target {
            id: run.customer.to_owned(),
            name: format!("Google Workspace {}", run.customer),
        },
        run: CollectionRun {
            requested_scope: vec![run.customer.to_owned()],
            window_from: None,
            as_of: run.finished_at,
            collector_version: COLLECTOR_VERSION,
            started_at: run.started_at,
            finished_at: run.finished_at,
        },
        coverage,
    }
}

fn obs(run: &Run<'_>, key: String, label: &str, detail: String, source: String) -> Observation {
    Observation {
        key,
        label: label.to_owned(),
        detail,
        source,
        observed_at: run.finished_at,
    }
}

fn clean_text(raw: Option<&str>, fallback: &str) -> String {
    match raw.map(str::trim).filter(|text| !text.is_empty()) {
        Some(text) => text
            .chars()
            .map(|ch| if ch.is_control() { ' ' } else { ch })
            .collect(),
        None => fallback.to_owned(),
    }
}

fn format_age_hours(create_time: DateTime<Utc>, finished_at: DateTime<Utc>) -> String {
    let age = finished_at.signed_duration_since(create_time);
    let total_minutes = age.num_minutes().max(0);
    let hours = total_minutes / 60;
    let minutes = total_minutes % 60;
    if minutes == 0 {
        format!("{hours}h")
    } else {
        format!("{hours}h {minutes}m")
    }
}

fn parameter_by_key(key: &str) -> Option<&'static Parameter> {
    PARAMETERS.parameters.iter().find(|param| param.key == key)
}

fn error_coverage_and_detail(reading: &AlertCenterReading) -> Option<(Coverage, String)> {
    match reading {
        // Nothing was refused: the source was never set up, which is not a missing permission.
        AlertCenterReading::NotConfigured => Some((
            Coverage::interrupted(false, CoverageReason::SourceUnavailable),
            format!(
                "Google Workspace Alert Center service-account domain-wide delegation is not configured (set OPEN_COMPLIANCE_GOOGLE_ALERT_CENTER_CREDENTIALS_FILE and OPEN_COMPLIANCE_GOOGLE_ALERT_CENTER_DELEGATED_ADMIN with {ALERT_CENTER_SCOPE}). Existing Google Workspace checks are unaffected."
            ),
        )),
        AlertCenterReading::Attempted(Ok(_)) => None,
        AlertCenterReading::Attempted(Err(error)) => {
            let (observed_any, reason, detail) = match error {
                AlertCenterError::NotConfigured => (
                    false,
                    CoverageReason::SourceUnavailable,
                    format!(
                        "Google Workspace Alert Center service-account domain-wide delegation is not configured (requires {ALERT_CENTER_SCOPE})."
                    ),
                ),
                AlertCenterError::Authentication => (
                    false,
                    CoverageReason::MissingPermission,
                    "Google rejected the Alert Center service-account JWT assertion or bearer token (invalid_grant or 401). Confirm the service account key is active and the delegated Workspace administrator email is valid.".to_owned(),
                ),
                AlertCenterError::ScopeDenied => (
                    false,
                    CoverageReason::MissingPermission,
                    format!(
                        "Google refused Alert Center access (HTTP 403 or unauthorized_client). Enable the Alert Center API, grant domain-wide delegation strictly for {ALERT_CENTER_SCOPE}, and confirm the delegated administrator holds Alert Center view privileges."
                    ),
                ),
                AlertCenterError::RateLimited => (
                    false,
                    CoverageReason::RateLimit,
                    "Google Workspace Alert Center returned HTTP 503/429 quota errors past the exponential backoff retry budget before listing finished.".to_owned(),
                ),
                AlertCenterError::PaginationGap => (
                    true,
                    CoverageReason::PaginationGap,
                    "Google Workspace Alert Center pagination stopped before the last page (truncated or invalid nextPageToken), so alert triage coverage is incomplete.".to_owned(),
                ),
                AlertCenterError::Configuration
                | AlertCenterError::Unavailable
                | AlertCenterError::InvalidResponse
                | AlertCenterError::ResponseTooLarge => (
                    false,
                    CoverageReason::SourceUnavailable,
                    format!("Google Workspace Alert Center could not be read in full: {error}."),
                ),
            };
            Some((Coverage::interrupted(observed_any, reason), detail))
        }
    }
}

struct ParsedAlert<'a> {
    alert: &'a Alert,
    severity: AlertSeverity,
    status: AlertStatus,
    create_time: DateTime<Utc>,
}

const TRIM_PREFIXES: [&str; 3] = [
    "alert-overdue-",
    "alert-empty-severity-",
    "alert-unreadable-",
];

fn within_export(run: &Run<'_>, result: CheckResult, settings: &Settings) -> CheckResult {
    if portable::fits(run.workspace, &result) {
        return result;
    }
    let mut trimmable: Vec<usize> = Vec::new();
    for prefix in TRIM_PREFIXES {
        for (index, fact) in result.observations().iter().enumerate() {
            if fact.key.starts_with(prefix) {
                trimmable.push(index);
            }
        }
    }
    let keeping = |kept: usize| {
        let omitted: BTreeSet<usize> = trimmable[kept..].iter().copied().collect();
        let mut trimmed = result.clone();
        trimmed.observations = result
            .observations
            .iter()
            .enumerate()
            .filter(|(index, _)| !omitted.contains(index))
            .map(|(_, fact)| fact.clone())
            .collect();
        if !omitted.is_empty() {
            let count = omitted.len();
            let noun = if count == 1 { "alert" } else { "alerts" };
            trimmed.observations.push(obs(
                run,
                "alerts-not-listed".to_owned(),
                "Alerts not listed",
                format!("{count} additional {noun} omitted so the record fits in one export."),
                CONNECTION_SOURCE.to_owned(),
            ));
            trimmed
                .observations
                .sort_by(|a, b| (a.observed_at, &a.key).cmp(&(b.observed_at, &b.key)));
        }
        trimmed
    };
    let (mut low, mut high) = (0, trimmable.len());
    while high - low > 1 {
        let mid = low + (high - low) / 2;
        if portable::fits(run.workspace, &keeping(mid)) {
            low = mid;
        } else {
            high = mid;
        }
    }
    let candidate = keeping(low);
    if portable::fits(run.workspace, &candidate) {
        return candidate;
    }
    CheckResult::new(
        collection_for(
            run,
            Coverage::interrupted(true, CoverageReason::SourceUnavailable),
        ),
        Outcome::InsufficientEvidence,
        vec![obs(
            run,
            "evidence-gap-export-size".to_owned(),
            "Evidence gap",
            "The Alert Center check record could not fit in one portable export even after omitting optional alert details.".to_owned(),
            CONNECTION_SOURCE.to_owned(),
        )],
        format!(
            "Google Workspace Alert Center alerts in {} could not fit in one portable export.",
            run.customer
        ),
    )
    .with_settings(settings.clone())
    .with_judged(serde_json::to_value(AlertCenterInputs::unread()).expect("serialize empty inputs"))
}

/// Evaluates `google-workspace.alert-center-alerts-triaged@1` from one [`AlertCenterReading`] and
/// the workspace's resolved [`Settings`].
pub fn alert_center_result(
    run: &Run<'_>,
    reading: &AlertCenterReading,
    settings: &Settings,
) -> CheckResult {
    if let Some((coverage, detail)) = error_coverage_and_detail(reading) {
        let inputs = AlertCenterInputs::unread();
        let result = CheckResult::new(
            collection_for(run, coverage),
            Outcome::InsufficientEvidence,
            vec![obs(
                run,
                "evidence-gap-alert-center".to_owned(),
                "Evidence gap",
                detail,
                CONNECTION_SOURCE.to_owned(),
            )],
            format!(
                "Google Workspace Alert Center triage in {} could not be judged.",
                run.customer
            ),
        )
        .with_settings(settings.clone())
        .with_judged(serde_json::to_value(&inputs).expect("serialize alert center inputs"));
        return within_export(run, result, settings);
    }

    let alerts = match reading {
        AlertCenterReading::Attempted(Ok(alerts)) => alerts.as_slice(),
        _ => unreachable!("error cases handled above"),
    };

    let mut inputs = AlertCenterInputs {
        read_complete: true,
        total_alerts: alerts.len(),
        ..AlertCenterInputs::default()
    };
    let mut parsed_alerts: Vec<ParsedAlert<'_>> = Vec::new();
    let mut unreadable_alerts: Vec<(&Alert, &'static str)> = Vec::new();

    for alert in alerts {
        if alert.deleted {
            inputs.deleted_alerts = inputs
                .deleted_alerts
                .checked_add(1)
                .expect("deleted alert count bounded by Vec::len");
            continue;
        }
        let Some(metadata) = alert.metadata.as_ref() else {
            inputs.unreadable_alerts = inputs
                .unreadable_alerts
                .checked_add(1)
                .expect("unreadable count bounded by Vec::len");
            unreadable_alerts.push((alert, "missing alert metadata"));
            continue;
        };
        let Some(status) = AlertStatus::parse_api(metadata.status.as_deref()) else {
            inputs.unreadable_alerts = inputs
                .unreadable_alerts
                .checked_add(1)
                .expect("unreadable count bounded by Vec::len");
            unreadable_alerts.push((alert, "missing or unrecognized metadata.status"));
            continue;
        };
        let Some(severity) = AlertSeverity::parse_api(metadata.severity.as_deref()) else {
            inputs.unreadable_alerts = inputs
                .unreadable_alerts
                .checked_add(1)
                .expect("unreadable count bounded by Vec::len");
            unreadable_alerts.push((alert, "unrecognized metadata.severity"));
            continue;
        };
        let create_time = alert
            .create_time
            .as_deref()
            .and_then(|raw| DateTime::parse_from_rfc3339(raw.trim()).ok())
            .map(|dt| dt.with_timezone(&Utc))
            .filter(|ts| *ts <= run.finished_at);
        let Some(create_time) = create_time else {
            inputs.unreadable_alerts = inputs
                .unreadable_alerts
                .checked_add(1)
                .expect("unreadable count bounded by Vec::len");
            unreadable_alerts.push((alert, "missing, unparseable, or future createTime"));
            continue;
        };

        let bucket = match severity {
            AlertSeverity::Known(Severity::High) => &mut inputs.high,
            AlertSeverity::Known(Severity::Medium) => &mut inputs.medium,
            AlertSeverity::Known(Severity::Low) => &mut inputs.low,
            AlertSeverity::Empty => &mut inputs.empty_severity,
        };
        bucket
            .record(status, create_time)
            .expect("bucket count bounded by Vec::len");
        parsed_alerts.push(ParsedAlert {
            alert,
            severity,
            status,
            create_time,
        });
    }

    let decision =
        evaluate_inputs(&inputs, settings, run.finished_at).unwrap_or(EvaluationDecision {
            outcome: Outcome::InsufficientEvidence,
            blocking_settings: Vec::new(),
            explicit_empty_insufficient: false,
            unreadable_gap: true,
        });

    let cfg = ResolvedConfig::from_settings(settings);
    let mut coverage = Coverage::complete();
    if !decision.blocking_settings.is_empty() {
        coverage = coverage.and(true, CoverageReason::SettingNotSet);
    }
    if decision.explicit_empty_insufficient || decision.unreadable_gap {
        coverage = coverage.and(true, CoverageReason::SourceUnavailable);
    }

    let active_total = inputs.total_alerts.saturating_sub(inputs.deleted_alerts);
    let mut observations = vec![obs(
        run,
        "alert-center-summary".to_owned(),
        "Alert Center summary",
        format!(
            "Read {} alerts ({} deleted ignored, {} non-deleted): HIGH {} not started / {} in progress / {} closed; MEDIUM {} not started / {} in progress / {} closed; LOW {} not started / {} in progress / {} closed; empty severity {} not started / {} in progress / {} closed; {} unreadable.",
            inputs.total_alerts,
            inputs.deleted_alerts,
            active_total,
            inputs.high.not_started,
            inputs.high.in_progress,
            inputs.high.closed,
            inputs.medium.not_started,
            inputs.medium.in_progress,
            inputs.medium.closed,
            inputs.low.not_started,
            inputs.low.in_progress,
            inputs.low.closed,
            inputs.empty_severity.not_started,
            inputs.empty_severity.in_progress,
            inputs.empty_severity.closed,
            inputs.unreadable_alerts,
        ),
        ALERT_CENTER_SOURCE.to_owned(),
    )];

    // Deterministic ordering: oldest createTime first, then alertId.
    parsed_alerts.sort_by(|a, b| {
        a.create_time
            .cmp(&b.create_time)
            .then_with(|| a.alert.alert_id.cmp(&b.alert.alert_id))
    });

    let mut resources = super::Failures::new(
        !decision.unreadable_gap
            && cfg.min_severity.is_some_and(|min| {
                [Severity::High, Severity::Medium, Severity::Low]
                    .into_iter()
                    .filter(|severity| severity.meets_threshold(min))
                    .all(|severity| cfg.sla_for(severity).is_some())
            }),
    );
    let mut overdue_count: usize = 0;
    let mut empty_open_count: usize = 0;

    for parsed in &parsed_alerts {
        let effective_severity = match parsed.severity {
            AlertSeverity::Known(sev) => Some(sev),
            AlertSeverity::Empty => {
                if parsed.status != AlertStatus::Closed {
                    match cfg.empty_policy {
                        Some(EmptySeverityPolicy::TreatAs(sev)) => Some(sev),
                        Some(EmptySeverityPolicy::Exclude) => None,
                        None | Some(EmptySeverityPolicy::InsufficientEvidence) => {
                            let idx = empty_open_count;
                            empty_open_count = empty_open_count.saturating_add(1);
                            observations.push(obs(
                                run,
                                format!("alert-empty-severity-{idx:04}"),
                                "Open alert with empty severity",
                                format!(
                                    "Alert {} (type: {}, source: {}, status: {}, assignee: {}, createTime: {}, age: {}) has empty metadata.severity.",
                                    clean_text(Some(&parsed.alert.alert_id), "unknown"),
                                    clean_text(parsed.alert.alert_type.as_deref(), "unknown"),
                                    clean_text(parsed.alert.source.as_deref(), "unknown"),
                                    parsed.status.as_str(),
                                    clean_text(
                                        parsed
                                            .alert
                                            .metadata
                                            .as_ref()
                                            .and_then(|m| m.assignee.as_deref()),
                                        "unassigned",
                                    ),
                                    parsed.create_time.to_rfc3339(),
                                    format_age_hours(parsed.create_time, run.finished_at),
                                ),
                                ALERT_CENTER_SOURCE.to_owned(),
                            ));
                            None
                        }
                    }
                } else {
                    None
                }
            }
        };

        let (Some(min_sev), Some(sev)) = (cfg.min_severity, effective_severity) else {
            continue;
        };
        if !sev.meets_threshold(min_sev) {
            continue;
        }
        let violated_limit = match parsed.status {
            AlertStatus::NotStarted => cfg.sla_for(sev).filter(|&sla| {
                exceeds_sla_hours(parsed.create_time, run.finished_at, sla) == Some(true)
            }),
            AlertStatus::InProgress => cfg.max_in_progress.filter(|&limit| {
                exceeds_sla_hours(parsed.create_time, run.finished_at, limit) == Some(true)
            }),
            AlertStatus::Closed => None,
        };
        if let Some(limit_hours) = violated_limit {
            resources.add("alert", &parsed.alert.alert_id);
            let idx = overdue_count;
            overdue_count = overdue_count.saturating_add(1);
            let severity_note = match parsed.severity {
                AlertSeverity::Known(s) => s.as_str().to_owned(),
                AlertSeverity::Empty => format!("empty (evaluated as {})", sev.as_str()),
            };
            let update_time = clean_text(
                parsed
                    .alert
                    .metadata
                    .as_ref()
                    .and_then(|m| m.update_time.as_deref())
                    .or(parsed.alert.update_time.as_deref()),
                "none",
            );
            observations.push(obs(
                run,
                format!("alert-overdue-{idx:04}"),
                "Overdue Alert Center alert",
                format!(
                    "Alert {} (type: {}, source: {}, severity: {}, status: {}, assignee: {}, createTime: {}, updateTime: {}) has been {} for {}, exceeding the {}h limit.",
                    clean_text(Some(&parsed.alert.alert_id), "unknown"),
                    clean_text(parsed.alert.alert_type.as_deref(), "unknown"),
                    clean_text(parsed.alert.source.as_deref(), "unknown"),
                    severity_note,
                    parsed.status.as_str(),
                    clean_text(
                        parsed
                            .alert
                            .metadata
                            .as_ref()
                            .and_then(|m| m.assignee.as_deref()),
                        "unassigned",
                    ),
                    parsed.create_time.to_rfc3339(),
                    update_time,
                    parsed.status.as_str(),
                    format_age_hours(parsed.create_time, run.finished_at),
                    limit_hours,
                ),
                ALERT_CENTER_SOURCE.to_owned(),
            ));
        }
    }

    unreadable_alerts.sort_by(|a, b| a.0.alert_id.cmp(&b.0.alert_id));
    for (idx, (alert, problem)) in unreadable_alerts.iter().enumerate() {
        observations.push(obs(
            run,
            format!("alert-unreadable-{idx:04}"),
            "Unreadable Alert Center alert",
            format!(
                "Alert {} (type: {}, source: {}) could not be evaluated: {problem}.",
                clean_text(Some(&alert.alert_id), "unknown"),
                clean_text(alert.alert_type.as_deref(), "unknown"),
                clean_text(alert.source.as_deref(), "unknown"),
            ),
            ALERT_CENTER_SOURCE.to_owned(),
        ));
    }

    if !decision.blocking_settings.is_empty() {
        let details: Vec<String> = decision
            .blocking_settings
            .iter()
            .filter_map(|key| parameter_by_key(key))
            .map(test_settings::missing_setting_detail)
            .collect();
        observations.push(obs(
            run,
            "setting-missing".to_owned(),
            "Setting not set",
            details.join(" "),
            "Open Compliance test settings".to_owned(),
        ));
    }
    if decision.explicit_empty_insufficient {
        observations.push(obs(
            run,
            "evidence-gap-empty-severity".to_owned(),
            "Evidence gap",
            "One or more open non-deleted Alert Center alerts have empty metadata.severity and empty_severity_policy is set to insufficient-evidence.".to_owned(),
            ALERT_CENTER_SOURCE.to_owned(),
        ));
    }

    let description = match decision.outcome {
        Outcome::Passed => format!(
            "Every non-deleted Google Workspace Alert Center alert at or above threshold in {} is within triage SLA.",
            run.customer
        ),
        Outcome::Failed => format!(
            "{overdue_count} Google Workspace Alert Center alert(s) in {} exceed the configured triage SLA.",
            run.customer
        ),
        _ => format!(
            "Google Workspace Alert Center triage in {} could not be judged.",
            run.customer
        ),
    };

    let mut result = CheckResult::new(
        collection_for(run, coverage),
        decision.outcome,
        observations,
        description,
    )
    .with_settings(settings.clone())
    .with_judged(serde_json::to_value(&inputs).expect("serialize alert center inputs"));

    if !decision.blocking_settings.is_empty() {
        result = result.with_blocking_settings(decision.blocking_settings);
    }

    if empty_open_count > 0 {
        resources.invalidate();
    }
    resources.attach(run.workspace, within_export(run, result, settings))
}

#[cfg(test)]
mod tests;
