//! Pure evaluation rules, catalog metadata, test settings, portable replay judge, and offline
//! receipt for Microsoft Defender XDR incident handling
//! (`microsoft-defender-endpoint-incidents-handled@1`, IAN-520).
//!
//! Evaluates correlated Microsoft Defender XDR security incidents returned by
//! `GET https://graph.microsoft.com/v1.0/security/incidents?$filter=status ne 'redirected'`
//! (with `Prefer: include-unknown-enum-members` so `awaitingAction` is returned instead of
//! `unknownFutureValue`, and optionally `&$expand=alerts` when MDE-only filtering is enabled)
//! using strictly read-only Microsoft Graph application permission `SecurityIncident.Read.All`.
//!
//! Narrow supporting operational check for Australian ISM `ISM-1819` and AICPA SOC 2 `CC7.4`:
//! evidences incident handling inside Microsoft Defender XDR only and does not prove a full
//! written incident response plan across non-Microsoft systems, offline containment, ASD
//! reporting (`ISM-0140`), or incident response exercises.
//!
//! References (read 2026-12-07):
//! - List security incidents:
//!   <https://learn.microsoft.com/en-us/graph/api/security-list-incidents?view=graph-rest-1.0>
//! - `security.incident` resource type:
//!   <https://learn.microsoft.com/en-us/graph/api/resources/security-incident?view=graph-rest-1.0>
//! - Microsoft Graph throttling limits (no `incidents`-specific row; 150 req/min published for
//!   `alert`, `securityActions`, and `secureScore`):
//!   <https://learn.microsoft.com/en-us/graph/throttling-limits>
//! - Microsoft Defender XDR prerequisites:
//!   <https://learn.microsoft.com/en-us/defender-xdr/prerequisites>
//! - Australian Signals Directorate ISM OSCAL catalog (`ISM-1819`):
//!   <https://raw.githubusercontent.com/AustralianCyberSecurityCentre/ism-oscal/v2026.09.4/ISM_catalog.json>

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use super::rules::{
    COLLECTOR_VERSION, GRAPH_SOURCE, Outcome, PROVIDER, SECURITY_INCIDENT_READ_ALL_PERMISSION,
    SecurityIncident, ServiceSourceClass, SourceError, classify_service_source, coverage_reason,
    fit_check_result, rebuilt_coverage_parts, sanitize_text, when,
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
        Settings as TestSettings, State as SettingState,
    },
};

/// Current rule version recorded on checks and receipts.
pub const RULE_VERSION: &str = "microsoft-defender-endpoint-incidents-handled@1";
/// Strictly read-only Microsoft Graph application permission required by this rule.
pub const PERMISSIONS: [&str; 1] = [SECURITY_INCIDENT_READ_ALL_PERMISSION];
/// Service source value identifying alerts raised by Microsoft Defender for Endpoint.
pub const MDE_SERVICE_SOURCE: &str = "microsoftDefenderForEndpoint";
/// Required observation when zero in-scope incidents exist in a clean complete listing.
pub const ZERO_INCIDENTS_OBSERVATION: &str = "0 in-scope incidents found in the retention window; does not prove incident response plan readiness without exercises";

/// Allowed canonical values for [`MIN_INCIDENT_SEVERITY`].
pub const INCIDENT_SEVERITY_OPTIONS: &[&str] = &["informational", "low", "medium", "high"];

pub const RULE: RuleIdentity = RuleIdentity {
    id: "microsoft-defender-endpoint-incidents-handled",
    version: RULE_VERSION,
    provider: PROVIDER,
    permissions: &PERMISSIONS,
    check_prefix: "microsoft-defender-endpoint-incidents-handled",
    record_addressed: true,
    title: "Defender XDR security incidents are worked and resolved within SLA",
    statement: "Correlated Microsoft Defender XDR security incidents at or above the configured minimum severity must not remain unworked (active and unassigned) past the initial response window and must not remain unresolved (active, inProgress, or awaitingAction) past the resolution SLA.",
};

pub const CATALOG: CatalogRule = CatalogRule {
    rule: RULE,
    resource_scope: "Correlated Microsoft Defender XDR security incidents of one tenant from GET https://graph.microsoft.com/v1.0/security/incidents?$filter=status ne 'redirected' (with Prefer: include-unknown-enum-members and optional $expand=alerts when filtered to Defender for Endpoint incidents). Narrow supporting operational check for ISM-1819: evidences incident handling inside Microsoft Defender XDR only and does not prove a full written incident response plan across non-Microsoft systems, offline containment, ASD reporting (ISM-0140), or response exercises.",
    how_to_fix: "Assign and begin working open Microsoft Defender XDR security incidents within the configured initial response window and resolve them within the configured resolution SLA. When evidence is insufficient, grant the Entra app registration the strictly read-only Microsoft Graph application permission SecurityIncident.Read.All with admin consent (scope https://graph.microsoft.com/.default; write permissions are never requested), verify Microsoft Defender XDR licensing, and configure Minimum incident severity, Maximum initial response window, and Maximum resolution window on this test's Settings page.",
    versions: &[RuleVersion {
        version: RULE_VERSION,
        checks: "Reads correlated Defender XDR security incidents from GET https://graph.microsoft.com/v1.0/security/incidents?$filter=status ne 'redirected' following every @odata.nextLink with Prefer: include-unknown-enum-members (and $expand=alerts reading only each alert's serviceSource enum when MDE-only filtering is enabled). Checks that in-scope incidents at or above the operator's minimum severity do not remain active and unassigned past the initial response window and do not remain active, inProgress, or awaitingAction past the resolution SLA. Evidences incident handling inside Defender XDR only.",
        passes_when: "The full incident listing completed cleanly, minimum severity plus initial response and resolution windows are set, zero incidents have unclassified severity/status or missing/corrupt/future createdDateTime, and every in-scope incident is either resolved or within both SLA windows. Zero in-scope incidents in a clean listing also passes with an explicit observation that zero incidents do not prove incident response plan readiness without exercises.",
        fails_when: "The incident listing completed cleanly, required settings are configured, and at least one in-scope incident remains status active with assignedTo unset beyond the initial response window, or remains unresolved (active, inProgress, or awaitingAction) beyond the resolution SLA.",
        insufficient_when: "The app lacks SecurityIncident.Read.All or admin consent (HTTP 403), the tenant lacks a Defender XDR licence (HTTP 403/404), the bearer token or audience is rejected (HTTP 401), HTTP 429 persists past the retry budget, @odata.nextLink pagination is incomplete or invalid, any required operator parameter (minimum severity, initial response window, or resolution window) is unset, MDE-only filtering is enabled without expanded alert sources, or an incident has unknown severity/status or missing/unparseable/future createdDateTime with no observed breach.",
    }],
};

/// Validates one canonical `min_incident_severity` choice (`informational`, `low`, `medium`,
/// `high`, ASCII case-insensitive).
pub fn valid_incident_severity(value: &str) -> bool {
    IncidentSeverity::parse(value).is_some()
}

/// Minimum Microsoft Defender XDR incident severity included in SLA evaluation.
/// Default is intentionally unset (`None`) so operators explicitly choose their policy threshold.
pub const MIN_INCIDENT_SEVERITY: Parameter = Parameter {
    key: "min_incident_severity",
    label: "Minimum incident severity",
    description: "Lowest Defender XDR security incident severity evaluated against response and resolution SLAs (recommended: high, optionally medium).",
    kind: Kind::Label,
    default: None,
    valid_name: valid_incident_severity,
    name_hint: "informational, low, medium, or high",
    ignore_case: true,
};

/// Maximum whole hours an in-scope incident may remain `status == "active"` with `assignedTo == null`.
/// Default is intentionally unset (`None`).
pub const MAX_INITIAL_RESPONSE_HOURS: Parameter = Parameter {
    key: "max_initial_response_hours",
    label: "Maximum initial response window",
    description: "Maximum whole hours an in-scope incident may remain status active without an assignee after createdDateTime.",
    kind: Kind::Label,
    default: None,
    valid_name: test_settings::valid_positive_hours,
    name_hint: "positive whole hours (for example 4)",
    ignore_case: false,
};

/// Maximum whole hours an in-scope incident may remain unresolved (`active`, `inProgress`, or `awaitingAction`).
/// Default is intentionally unset (`None`).
pub const MAX_RESOLUTION_HOURS: Parameter = Parameter {
    key: "max_resolution_hours",
    label: "Maximum resolution window",
    description: "Maximum whole hours an in-scope incident may remain unresolved (active, inProgress, or awaitingAction) after createdDateTime.",
    kind: Kind::Label,
    default: None,
    valid_name: test_settings::valid_positive_hours,
    name_hint: "positive whole hours (for example 24 or 72)",
    ignore_case: false,
};

/// Optional boolean filter restricting scope strictly to incidents containing at least one
/// `microsoftDefenderForEndpoint` alert (uses `$expand=alerts`, reading only `serviceSource`).
/// Unset evaluates all Defender XDR security incidents without blocking.
pub const MDE_ONLY_INCIDENTS: Parameter = Parameter {
    key: "mde_only_incidents",
    label: "Filter to Defender for Endpoint incidents only",
    description: "When true, restricts evaluation to Defender XDR incidents containing at least one microsoftDefenderForEndpoint alert via $expand=alerts. Leave unset or false to evaluate all Defender XDR incidents.",
    kind: Kind::Label,
    default: None,
    valid_name: test_settings::valid_bool_label,
    name_hint: "true or false",
    ignore_case: true,
};

pub const PARAMETERS: RuleParameters = RuleParameters {
    rule_id: RULE.id,
    parameters: &[
        MIN_INCIDENT_SEVERITY,
        MAX_INITIAL_RESPONSE_HOURS,
        MAX_RESOLUTION_HOURS,
        MDE_ONLY_INCIDENTS,
    ],
};

pub const PARAMETER_INPUTS: &[RuleParameterInput] = &[
    RuleParameterInput {
        rule_id: RULE.id,
        key: MIN_INCIDENT_SEVERITY.key,
        input: ParameterInput {
            control: Control::Choice,
            bounds: None,
            options: INCIDENT_SEVERITY_OPTIONS,
        },
    },
    RuleParameterInput {
        rule_id: RULE.id,
        key: MAX_INITIAL_RESPONSE_HOURS.key,
        input: ParameterInput {
            control: Control::Hours,
            bounds: Some(Bounds { min: 1, max: None }),
            options: &[],
        },
    },
    RuleParameterInput {
        rule_id: RULE.id,
        key: MAX_RESOLUTION_HOURS.key,
        input: ParameterInput {
            control: Control::Hours,
            bounds: Some(Bounds { min: 1, max: None }),
            options: &[],
        },
    },
    RuleParameterInput {
        rule_id: RULE.id,
        key: MDE_ONLY_INCIDENTS.key,
        input: ParameterInput {
            control: Control::Boolean,
            bounds: None,
            options: &[],
        },
    },
];

pub const JUDGE: Judge = Judge {
    rule_id: RULE.id,
    rule_version: RULE.version,
    judge: judge_incidents,
};

/// Ordered canonical severity levels for Microsoft Graph `security.incident`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IncidentSeverity {
    Informational,
    Low,
    Medium,
    High,
}

impl IncidentSeverity {
    /// Normalizes and parses a Microsoft Graph `alertSeverity` string (`informational`, `low`,
    /// `medium`, `high`). Unknown or `unknownFutureValue` severities return `None`.
    pub fn parse(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        if trimmed.eq_ignore_ascii_case("informational") {
            Some(Self::Informational)
        } else if trimmed.eq_ignore_ascii_case("low") {
            Some(Self::Low)
        } else if trimmed.eq_ignore_ascii_case("medium") {
            Some(Self::Medium)
        } else if trimmed.eq_ignore_ascii_case("high") {
            Some(Self::High)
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
}

/// Non-redirected Microsoft Graph `incidentStatus` values evaluated by this rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum IncidentStatus {
    Active,
    InProgress,
    AwaitingAction,
    Resolved,
}

impl IncidentStatus {
    /// Normalizes and parses a non-redirected Microsoft Graph `incidentStatus` string.
    /// `redirected` is filtered before status classification; `unknownFutureValue` and unrecognized
    /// values return `None` so evaluation fails closed.
    pub fn parse(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        if trimmed.eq_ignore_ascii_case("active") {
            Some(Self::Active)
        } else if trimmed.eq_ignore_ascii_case("inProgress") {
            Some(Self::InProgress)
        } else if trimmed.eq_ignore_ascii_case("awaitingAction") {
            Some(Self::AwaitingAction)
        } else if trimmed.eq_ignore_ascii_case("resolved") {
            Some(Self::Resolved)
        } else {
            None
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::InProgress => "inProgress",
            Self::AwaitingAction => "awaitingAction",
            Self::Resolved => "resolved",
        }
    }
}

/// Effective normalized settings for one evaluation of `microsoft-defender-endpoint-incidents-handled`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Settings {
    #[serde(default)]
    pub min_incident_severity: Option<IncidentSeverity>,
    #[serde(default)]
    pub max_initial_response_hours: Option<u32>,
    #[serde(default)]
    pub max_resolution_hours: Option<u32>,
    #[serde(default)]
    pub mde_only_incidents: bool,
}

impl Settings {
    /// Extracts typed rule settings from conforming resolved [`TestSettings`].
    /// Returns `None` if `settings` does not conform to [`PARAMETERS`] or contains invalid values.
    pub fn from_test_settings(settings: &TestSettings) -> Option<Self> {
        if !settings.conforms(PARAMETERS.parameters) {
            return None;
        }
        let min_incident_severity = match &settings.get(MIN_INCIDENT_SEVERITY.key)?.state {
            SettingState::Unset => None,
            SettingState::Operator { .. } => {
                let raw = settings.label(MIN_INCIDENT_SEVERITY.key)?;
                Some(IncidentSeverity::parse(&raw)?)
            }
            SettingState::None | SettingState::Default { .. } => return None,
        };
        let max_initial_response_hours = match &settings.get(MAX_INITIAL_RESPONSE_HOURS.key)?.state
        {
            SettingState::Unset => None,
            SettingState::Operator { .. } => Some(test_settings::parse_hours_setting(
                settings,
                MAX_INITIAL_RESPONSE_HOURS.key,
            )?),
            SettingState::None | SettingState::Default { .. } => return None,
        };
        let max_resolution_hours = match &settings.get(MAX_RESOLUTION_HOURS.key)?.state {
            SettingState::Unset => None,
            SettingState::Operator { .. } => Some(test_settings::parse_hours_setting(
                settings,
                MAX_RESOLUTION_HOURS.key,
            )?),
            SettingState::None | SettingState::Default { .. } => return None,
        };
        let mde_only_incidents = match &settings.get(MDE_ONLY_INCIDENTS.key)?.state {
            SettingState::Unset => false,
            SettingState::Operator { .. } => {
                test_settings::parse_bool_setting(settings, MDE_ONLY_INCIDENTS.key)?
            }
            SettingState::None | SettingState::Default { .. } => return None,
        };
        Some(Self {
            min_incident_severity,
            max_initial_response_hours,
            max_resolution_hours,
            mde_only_incidents,
        })
    }

    fn missing_required_keys(&self) -> Vec<String> {
        let mut missing = Vec::new();
        if self.min_incident_severity.is_none() {
            missing.push(MIN_INCIDENT_SEVERITY.key.to_owned());
        }
        if matches!(self.max_initial_response_hours, None | Some(0)) {
            missing.push(MAX_INITIAL_RESPONSE_HOURS.key.to_owned());
        }
        if matches!(self.max_resolution_hours, None | Some(0)) {
            missing.push(MAX_RESOLUTION_HOURS.key.to_owned());
        }
        missing
    }
}

/// Full offline inputs captured for one Defender XDR incident-handling run.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Inputs {
    pub observed_at: DateTime<Utc>,
    pub incidents: Vec<SecurityIncident>,
    #[serde(default)]
    pub incidents_error: Option<SourceError>,
    #[serde(default)]
    pub alerts_expanded: bool,
    #[serde(default)]
    pub missing_permissions: Vec<String>,
}

/// Per-incident evaluation standing for breaching, undecided, and open in-scope incidents.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IncidentStanding {
    /// Active and unassigned past the initial response window AND unresolved past resolution SLA.
    BreachingBoth,
    /// Active and unassigned past the initial response window (still within resolution SLA).
    BreachingInitialResponse,
    /// Unresolved (`active`, `inProgress`, or `awaitingAction`) past the resolution SLA.
    BreachingResolution,
    /// Open (`active`, `inProgress`, or `awaitingAction`) and within applicable SLA windows.
    OpenWithinSla,
    /// Missing/unknown severity or status, missing/unparseable/future timestamp, blank ID, or
    /// missing/unknown alert sources when MDE-only filtering is enabled.
    Undecided,
}

impl IncidentStanding {
    fn sort_rank(self) -> u8 {
        match self {
            Self::BreachingBoth => 0,
            Self::BreachingInitialResponse | Self::BreachingResolution => 1,
            Self::Undecided => 2,
            Self::OpenWithinSla => 3,
        }
    }
}

/// Counts of decided in-scope incidents grouped by `status`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct IncidentCountsByStatus {
    pub active: u32,
    pub in_progress: u32,
    pub awaiting_action: u32,
    pub resolved: u32,
}

impl IncidentCountsByStatus {
    fn record(&mut self, status: IncidentStatus) {
        match status {
            IncidentStatus::Active => self.active = self.active.saturating_add(1),
            IncidentStatus::InProgress => self.in_progress = self.in_progress.saturating_add(1),
            IncidentStatus::AwaitingAction => {
                self.awaiting_action = self.awaiting_action.saturating_add(1);
            }
            IncidentStatus::Resolved => self.resolved = self.resolved.saturating_add(1),
        }
    }
}

/// Counts of decided in-scope incidents grouped by `severity`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct IncidentCountsBySeverity {
    pub informational: u32,
    pub low: u32,
    pub medium: u32,
    pub high: u32,
}

impl IncidentCountsBySeverity {
    fn record(&mut self, severity: IncidentSeverity) {
        match severity {
            IncidentSeverity::Informational => {
                self.informational = self.informational.saturating_add(1);
            }
            IncidentSeverity::Low => self.low = self.low.saturating_add(1),
            IncidentSeverity::Medium => self.medium = self.medium.saturating_add(1),
            IncidentSeverity::High => self.high = self.high.saturating_add(1),
        }
    }
}

/// Structured evidence recorded per breaching, undecided, or open in-scope incident.
/// Never carries raw free-text alert payloads, secrets, or bearer tokens.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct IncidentEvidence {
    pub id: String,
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub severity: Option<String>,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub assigned_to: Option<String>,
    #[serde(default)]
    pub classification: Option<String>,
    #[serde(default)]
    pub determination: Option<String>,
    #[serde(default)]
    pub created_date_time: Option<DateTime<Utc>>,
    #[serde(default)]
    pub last_update_date_time: Option<DateTime<Utc>>,
    #[serde(default)]
    pub incident_web_url: Option<String>,
    pub standing: IncidentStanding,
    pub reason: String,
}

/// Full assessment produced by [`assess`] and persisted inside the run's receipt.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Assessment {
    pub outcome: Outcome,
    pub coverage: CoverageState,
    pub coverage_reasons: Vec<CoverageReason>,
    pub missing_parameters: Vec<String>,
    pub in_scope: u32,
    pub breaching_incidents: u32,
    pub breaching_initial_response: u32,
    pub breaching_resolution: u32,
    pub open_within_sla: u32,
    pub resolved: u32,
    pub undecided: u32,
    pub redirected_ignored: u32,
    pub out_of_scope_below_severity: u32,
    pub out_of_scope_non_mde: u32,
    pub by_status: IncidentCountsByStatus,
    pub by_severity: IncidentCountsBySeverity,
    #[serde(default)]
    pub zero_in_scope_observation: Option<String>,
    /// Breaching, undecided, and open in-scope incidents with structured metadata only.
    pub incidents: Vec<IncidentEvidence>,
}

/// Alert-source membership bucket for constant-size portable replay.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MdeScopeBucket {
    /// `$expand=alerts` was not collected (`alerts_expanded == false`).
    All,
    /// Expanded alerts include `microsoftDefenderForEndpoint`.
    Mde,
    /// Expanded alerts contain only known non-MDE sources (non-empty and not truncated).
    NonMde,
    /// `$expand=alerts` was enabled, but alert sources were missing, empty, truncated, or
    /// contained an unrecognized value.
    UnknownSource,
}

/// Constant-size per-`(severity, mde_scope)` summary stored inside [`JudgedInputs`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SeverityScopeSummary {
    pub severity: IncidentSeverity,
    pub mde_scope: MdeScopeBucket,
    pub active_unassigned_count: u32,
    #[serde(default)]
    pub oldest_active_unassigned_created_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub newest_active_unassigned_created_at: Option<DateTime<Utc>>,
    pub unresolved_count: u32,
    #[serde(default)]
    pub oldest_unresolved_created_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub newest_unresolved_created_at: Option<DateTime<Utc>>,
    pub resolved_count: u32,
    pub unknown_status_count: u32,
    pub corrupt_timestamp_count: u32,
}

impl SeverityScopeSummary {
    fn new(severity: IncidentSeverity, mde_scope: MdeScopeBucket) -> Self {
        Self {
            severity,
            mde_scope,
            active_unassigned_count: 0,
            oldest_active_unassigned_created_at: None,
            newest_active_unassigned_created_at: None,
            unresolved_count: 0,
            oldest_unresolved_created_at: None,
            newest_unresolved_created_at: None,
            resolved_count: 0,
            unknown_status_count: 0,
            corrupt_timestamp_count: 0,
        }
    }

    fn total(&self) -> Option<u32> {
        self.unresolved_count
            .checked_add(self.resolved_count)?
            .checked_add(self.unknown_status_count)?
            .checked_add(self.corrupt_timestamp_count)
    }

    fn consistent(&self, finished_at: DateTime<Utc>) -> bool {
        let Some(total) = self.total() else {
            return false;
        };
        if total == 0 || self.active_unassigned_count > self.unresolved_count {
            return false;
        }
        let active_timestamps_ok = match (
            self.active_unassigned_count,
            self.oldest_active_unassigned_created_at,
            self.newest_active_unassigned_created_at,
        ) {
            (0, None, None) => true,
            (1, Some(oldest), Some(newest)) => oldest == newest && newest <= finished_at,
            (count, Some(oldest), Some(newest)) if count > 1 => {
                oldest <= newest && newest <= finished_at
            }
            _ => false,
        };
        let unresolved_timestamps_ok = match (
            self.unresolved_count,
            self.oldest_unresolved_created_at,
            self.newest_unresolved_created_at,
        ) {
            (0, None, None) => true,
            (1, Some(oldest), Some(newest)) => oldest == newest && newest <= finished_at,
            (count, Some(oldest), Some(newest)) if count > 1 => {
                oldest <= newest && newest <= finished_at
            }
            _ => false,
        };
        let subset_bounds_ok = match (
            self.oldest_unresolved_created_at,
            self.newest_unresolved_created_at,
            self.oldest_active_unassigned_created_at,
            self.newest_active_unassigned_created_at,
        ) {
            (Some(oldest_u), Some(newest_u), Some(oldest_a), Some(newest_a)) => {
                if self.active_unassigned_count == self.unresolved_count
                    && self.unresolved_count > 0
                {
                    oldest_u == oldest_a && newest_a == newest_u
                } else {
                    oldest_u <= oldest_a && newest_a <= newest_u
                }
            }
            (_, _, None, None) => true,
            _ => false,
        };
        active_timestamps_ok && unresolved_timestamps_ok && subset_bounds_ok
    }
}

/// Constant-size judged summary recorded in `CheckResult.judged` so portable exports stay within
/// 64 KiB and replay deterministically under any valid operator settings.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct JudgedInputs {
    /// False when the Graph incident listing failed (403, 404/licence, 429, pagination gap, etc.).
    pub listed: bool,
    pub alerts_expanded: bool,
    pub total_non_redirected: u32,
    pub redirected_ignored: u32,
    pub blank_id_incidents: u32,
    pub unknown_severity_all: u32,
    pub unknown_severity_mde: u32,
    pub unknown_severity_non_mde: u32,
    pub unknown_severity_unknown_source: u32,
    /// Strictly sorted by `(severity, mde_scope)`; at most 4 severities x 3 scopes = 12 entries.
    pub buckets: Vec<SeverityScopeSummary>,
}

impl JudgedInputs {
    /// Summarizes one run's inputs into constant-size judged inputs.
    pub fn of(inputs: &Inputs) -> Self {
        if inputs.incidents_error.is_some() {
            return Self::default();
        }
        let (deduped, blank_ids) = deduplicate_incidents(&inputs.incidents);
        let mut judged = Self {
            listed: true,
            alerts_expanded: inputs.alerts_expanded,
            blank_id_incidents: u32::try_from(blank_ids.len()).unwrap_or(u32::MAX),
            ..Self::default()
        };
        let mut buckets: BTreeMap<(IncidentSeverity, MdeScopeBucket), SeverityScopeSummary> =
            BTreeMap::new();

        for incident in deduped.into_values() {
            match classify_raw_incident(incident, inputs.observed_at, inputs.alerts_expanded) {
                ClassifiedIncident::Redirected => {
                    judged.redirected_ignored = judged.redirected_ignored.saturating_add(1);
                }
                ClassifiedIncident::UnknownSeverity { mde_scope } => {
                    match mde_scope {
                        MdeScopeBucket::All => {
                            judged.unknown_severity_all =
                                judged.unknown_severity_all.saturating_add(1);
                        }
                        MdeScopeBucket::Mde => {
                            judged.unknown_severity_mde =
                                judged.unknown_severity_mde.saturating_add(1);
                        }
                        MdeScopeBucket::NonMde => {
                            judged.unknown_severity_non_mde =
                                judged.unknown_severity_non_mde.saturating_add(1);
                        }
                        MdeScopeBucket::UnknownSource => {
                            judged.unknown_severity_unknown_source =
                                judged.unknown_severity_unknown_source.saturating_add(1);
                        }
                    }
                    judged.total_non_redirected = judged.total_non_redirected.saturating_add(1);
                }
                ClassifiedIncident::KnownSeverity {
                    severity,
                    mde_scope,
                    state,
                } => {
                    let entry = buckets
                        .entry((severity, mde_scope))
                        .or_insert_with(|| SeverityScopeSummary::new(severity, mde_scope));
                    match state {
                        IncidentTimingState::Resolved => {
                            entry.resolved_count = entry.resolved_count.saturating_add(1);
                        }
                        IncidentTimingState::Open {
                            unassigned_active,
                            created_at,
                            ..
                        } => {
                            entry.unresolved_count = entry.unresolved_count.saturating_add(1);
                            entry.oldest_unresolved_created_at = Some(
                                entry
                                    .oldest_unresolved_created_at
                                    .map_or(created_at, |oldest| oldest.min(created_at)),
                            );
                            entry.newest_unresolved_created_at = Some(
                                entry
                                    .newest_unresolved_created_at
                                    .map_or(created_at, |newest| newest.max(created_at)),
                            );
                            if unassigned_active {
                                entry.active_unassigned_count =
                                    entry.active_unassigned_count.saturating_add(1);
                                entry.oldest_active_unassigned_created_at = Some(
                                    entry
                                        .oldest_active_unassigned_created_at
                                        .map_or(created_at, |oldest| oldest.min(created_at)),
                                );
                                entry.newest_active_unassigned_created_at = Some(
                                    entry
                                        .newest_active_unassigned_created_at
                                        .map_or(created_at, |newest| newest.max(created_at)),
                                );
                            }
                        }
                        IncidentTimingState::UnknownStatus => {
                            entry.unknown_status_count =
                                entry.unknown_status_count.saturating_add(1);
                        }
                        IncidentTimingState::CorruptTimestamp { .. } => {
                            entry.corrupt_timestamp_count =
                                entry.corrupt_timestamp_count.saturating_add(1);
                        }
                    }
                    judged.total_non_redirected = judged.total_non_redirected.saturating_add(1);
                }
            }
        }
        judged.total_non_redirected = judged
            .total_non_redirected
            .saturating_add(judged.blank_id_incidents);
        judged.buckets = buckets.into_values().collect();
        judged
    }

    /// Validates internal invariants using checked arithmetic (no `u32` overflow, strict ordering,
    /// exact count sums, and timestamp bounds <= `finished_at`).
    pub fn consistent(&self, finished_at: DateTime<Utc>) -> bool {
        if !self.listed {
            return !self.alerts_expanded
                && self.total_non_redirected == 0
                && self.redirected_ignored == 0
                && self.blank_id_incidents == 0
                && self.unknown_severity_all == 0
                && self.unknown_severity_mde == 0
                && self.unknown_severity_non_mde == 0
                && self.unknown_severity_unknown_source == 0
                && self.buckets.is_empty();
        }
        if !self.alerts_expanded {
            if self.unknown_severity_mde > 0
                || self.unknown_severity_non_mde > 0
                || self.unknown_severity_unknown_source > 0
                || self
                    .buckets
                    .iter()
                    .any(|bucket| bucket.mde_scope != MdeScopeBucket::All)
            {
                return false;
            }
        } else if self.unknown_severity_all > 0
            || self
                .buckets
                .iter()
                .any(|bucket| bucket.mde_scope == MdeScopeBucket::All)
        {
            return false;
        }
        let strictly_sorted = self.buckets.windows(2).all(|pair| {
            (pair[0].severity, pair[0].mde_scope) < (pair[1].severity, pair[1].mde_scope)
        });
        if !strictly_sorted {
            return false;
        }
        if !self
            .buckets
            .iter()
            .all(|bucket| bucket.consistent(finished_at))
        {
            return false;
        }
        let mut sum = Some(0u32);
        for count in [
            self.blank_id_incidents,
            self.unknown_severity_all,
            self.unknown_severity_mde,
            self.unknown_severity_non_mde,
            self.unknown_severity_unknown_source,
        ] {
            sum = sum.and_then(|acc| acc.checked_add(count));
        }
        for bucket in &self.buckets {
            let Some(bucket_total) = bucket.total() else {
                return false;
            };
            sum = sum.and_then(|acc| acc.checked_add(bucket_total));
        }
        sum == Some(self.total_non_redirected)
            && self
                .total_non_redirected
                .checked_add(self.redirected_ignored)
                .is_some()
    }

    /// Recomputes the contract outcome deterministically from the constant-size summary and
    /// recorded settings using checked arithmetic.
    pub fn outcome(
        &self,
        settings: &Settings,
        finished_at: DateTime<Utc>,
    ) -> Option<ContractOutcome> {
        if !self.listed {
            return Some(ContractOutcome::InsufficientEvidence);
        }
        let Some(min_severity) = settings.min_incident_severity else {
            return Some(ContractOutcome::InsufficientEvidence);
        };
        let Some(initial_hours) = settings
            .max_initial_response_hours
            .filter(|&hours| hours >= 1)
        else {
            return Some(ContractOutcome::InsufficientEvidence);
        };
        let Some(resolution_hours) = settings.max_resolution_hours.filter(|&hours| hours >= 1)
        else {
            return Some(ContractOutcome::InsufficientEvidence);
        };
        if settings.mde_only_incidents && !self.alerts_expanded {
            return Some(ContractOutcome::InsufficientEvidence);
        }
        let initial_limit_secs = u128::from(initial_hours).checked_mul(3_600)?;
        let resolution_limit_secs = u128::from(resolution_hours).checked_mul(3_600)?;

        let mut any_breach = false;
        let has_unknown_severity = if settings.mde_only_incidents {
            self.unknown_severity_all > 0
                || self.unknown_severity_mde > 0
                || self.unknown_severity_unknown_source > 0
        } else {
            self.unknown_severity_all > 0
                || self.unknown_severity_mde > 0
                || self.unknown_severity_non_mde > 0
                || self.unknown_severity_unknown_source > 0
        };
        let mut any_undecided = self.blank_id_incidents > 0 || has_unknown_severity;

        for bucket in &self.buckets {
            if bucket.severity < min_severity {
                continue;
            }
            if settings.mde_only_incidents {
                match bucket.mde_scope {
                    MdeScopeBucket::NonMde => continue,
                    MdeScopeBucket::UnknownSource | MdeScopeBucket::All => {
                        any_undecided = true;
                        continue;
                    }
                    MdeScopeBucket::Mde => {}
                }
            }
            if bucket
                .oldest_active_unassigned_created_at
                .is_some_and(|oldest| age_exceeds_seconds(oldest, finished_at, initial_limit_secs))
            {
                any_breach = true;
            }
            if bucket.oldest_unresolved_created_at.is_some_and(|oldest| {
                age_exceeds_seconds(oldest, finished_at, resolution_limit_secs)
            }) {
                any_breach = true;
            }
            if bucket.unknown_status_count > 0 || bucket.corrupt_timestamp_count > 0 {
                any_undecided = true;
            }
        }

        Some(if any_breach {
            ContractOutcome::Failed
        } else if any_undecided {
            ContractOutcome::InsufficientEvidence
        } else {
            ContractOutcome::Passed
        })
    }
}

fn judge_incidents(judged: &Judged<'_>) -> Option<ContractOutcome> {
    if !judged.settings.conforms(PARAMETERS.parameters) {
        return None;
    }
    let inputs = serde_json::from_value::<JudgedInputs>(judged.judged.clone())
        .ok()
        .filter(|parsed| parsed.consistent(judged.finished_at))?;
    let settings = Settings::from_test_settings(&judged.settings)?;
    inputs.outcome(&settings, judged.finished_at)
}

/// Checked age comparison: returns `true` iff `observed_at - created_at > limit_secs` (preserving
/// sub-second nanoseconds and never overflowing).
fn age_exceeds_seconds(
    created_at: DateTime<Utc>,
    observed_at: DateTime<Utc>,
    limit_secs: u128,
) -> bool {
    let elapsed = observed_at.signed_duration_since(created_at);
    if elapsed <= chrono::Duration::zero() {
        return false;
    }
    let Ok(std_elapsed) = elapsed.to_std() else {
        return false;
    };
    let secs = u128::from(std_elapsed.as_secs());
    secs > limit_secs || (secs == limit_secs && std_elapsed.subsec_nanos() > 0)
}

fn sanitize_optional(raw: Option<&str>) -> Option<String> {
    raw.map(sanitize_text).filter(|value| !value.is_empty())
}

fn deduplicate_incidents(
    incidents: &[SecurityIncident],
) -> (BTreeMap<String, &SecurityIncident>, Vec<&SecurityIncident>) {
    let mut by_id = BTreeMap::new();
    let mut blank_ids = Vec::new();
    for incident in incidents {
        let clean_id = sanitize_text(&incident.id);
        if clean_id.is_empty() {
            blank_ids.push(incident);
        } else {
            by_id.insert(clean_id.to_ascii_lowercase(), incident);
        }
    }
    (by_id, blank_ids)
}

fn classify_mde_scope(incident: &SecurityIncident, alerts_expanded: bool) -> MdeScopeBucket {
    if !alerts_expanded {
        return MdeScopeBucket::All;
    }
    let Some(sources) = incident.alert_service_sources.as_ref() else {
        return MdeScopeBucket::UnknownSource;
    };
    if sources.is_empty() {
        return MdeScopeBucket::UnknownSource;
    }
    let mut saw_unknown = false;
    for raw in sources {
        match classify_service_source(Some(raw.as_str())) {
            ServiceSourceClass::Mde => return MdeScopeBucket::Mde,
            ServiceSourceClass::NonMde => {}
            ServiceSourceClass::Unknown => saw_unknown = true,
        }
    }
    if saw_unknown || incident.alerts_truncated {
        MdeScopeBucket::UnknownSource
    } else {
        MdeScopeBucket::NonMde
    }
}

enum IncidentTimingState {
    Resolved,
    Open {
        status: IncidentStatus,
        unassigned_active: bool,
        created_at: DateTime<Utc>,
    },
    UnknownStatus,
    CorruptTimestamp {
        reason: &'static str,
    },
}

enum ClassifiedIncident {
    Redirected,
    UnknownSeverity {
        mde_scope: MdeScopeBucket,
    },
    KnownSeverity {
        severity: IncidentSeverity,
        mde_scope: MdeScopeBucket,
        state: IncidentTimingState,
    },
}

fn classify_raw_incident(
    incident: &SecurityIncident,
    observed_at: DateTime<Utc>,
    alerts_expanded: bool,
) -> ClassifiedIncident {
    let status_clean = sanitize_optional(incident.status.as_deref());
    if status_clean
        .as_deref()
        .is_some_and(|status| status.eq_ignore_ascii_case("redirected"))
    {
        return ClassifiedIncident::Redirected;
    }

    let mde_scope = classify_mde_scope(incident, alerts_expanded);
    let Some(severity) = incident
        .severity
        .as_deref()
        .and_then(IncidentSeverity::parse)
    else {
        return ClassifiedIncident::UnknownSeverity { mde_scope };
    };

    let Some(status) = status_clean.as_deref().and_then(IncidentStatus::parse) else {
        return ClassifiedIncident::KnownSeverity {
            severity,
            mde_scope,
            state: IncidentTimingState::UnknownStatus,
        };
    };

    let state = match status {
        IncidentStatus::Resolved => IncidentTimingState::Resolved,
        IncidentStatus::Active | IncidentStatus::InProgress | IncidentStatus::AwaitingAction => {
            if incident.created_date_time_unparseable {
                IncidentTimingState::CorruptTimestamp {
                    reason: "Incident createdDateTime is unparseable, so SLA compliance is undecided.",
                }
            } else {
                match incident.created_date_time {
                    None => IncidentTimingState::CorruptTimestamp {
                        reason: "Incident createdDateTime is missing, so SLA compliance is undecided.",
                    },
                    Some(created_at) if created_at > observed_at => {
                        IncidentTimingState::CorruptTimestamp {
                            reason: "Incident createdDateTime is after the observation time, so SLA compliance is undecided.",
                        }
                    }
                    Some(created_at) => {
                        let assigned = sanitize_optional(incident.assigned_to.as_deref()).is_some();
                        IncidentTimingState::Open {
                            status,
                            unassigned_active: status == IncidentStatus::Active && !assigned,
                            created_at,
                        }
                    }
                }
            }
        }
    };

    ClassifiedIncident::KnownSeverity {
        severity,
        mde_scope,
        state,
    }
}

fn evidence_from_incident(
    incident: &SecurityIncident,
    fallback_id: &str,
    standing: IncidentStanding,
    reason: String,
) -> IncidentEvidence {
    let clean_id = sanitize_text(&incident.id);
    IncidentEvidence {
        id: if clean_id.is_empty() {
            fallback_id.to_owned()
        } else {
            clean_id
        },
        display_name: sanitize_optional(incident.display_name.as_deref()),
        severity: sanitize_optional(incident.severity.as_deref()),
        status: sanitize_optional(incident.status.as_deref()),
        assigned_to: sanitize_optional(incident.assigned_to.as_deref()),
        classification: sanitize_optional(incident.classification.as_deref()),
        determination: sanitize_optional(incident.determination.as_deref()),
        created_date_time: incident.created_date_time,
        last_update_date_time: incident.last_update_date_time,
        incident_web_url: sanitize_optional(incident.incident_web_url.as_deref()),
        standing,
        reason,
    }
}

fn empty_assessment(
    outcome: Outcome,
    coverage: Coverage,
    missing_parameters: Vec<String>,
) -> Assessment {
    Assessment {
        outcome,
        coverage: coverage.state(),
        coverage_reasons: coverage.reasons().to_vec(),
        missing_parameters,
        in_scope: 0,
        breaching_incidents: 0,
        breaching_initial_response: 0,
        breaching_resolution: 0,
        open_within_sla: 0,
        resolved: 0,
        undecided: 0,
        redirected_ignored: 0,
        out_of_scope_below_severity: 0,
        out_of_scope_non_mde: 0,
        by_status: IncidentCountsByStatus::default(),
        by_severity: IncidentCountsBySeverity::default(),
        zero_in_scope_observation: None,
        incidents: Vec::new(),
    }
}

/// Evaluates Microsoft Defender XDR incident handling over `inputs` and `settings`.
pub fn assess(inputs: &Inputs, settings: &Settings) -> Assessment {
    if let Some(error) = inputs.incidents_error {
        let coverage = Coverage::interrupted(!inputs.incidents.is_empty(), coverage_reason(error));
        return empty_assessment(Outcome::InsufficientEvidence, coverage, Vec::new());
    }

    let missing_parameters = settings.missing_required_keys();
    let (Some(min_severity), Some(initial_hours), Some(resolution_hours)) = (
        settings.min_incident_severity,
        settings
            .max_initial_response_hours
            .filter(|&hours| hours >= 1),
        settings.max_resolution_hours.filter(|&hours| hours >= 1),
    ) else {
        let coverage = Coverage::complete().and(true, CoverageReason::SettingNotSet);
        return empty_assessment(Outcome::InsufficientEvidence, coverage, missing_parameters);
    };

    if settings.mde_only_incidents && !inputs.alerts_expanded {
        return empty_assessment(
            Outcome::InsufficientEvidence,
            Coverage::complete(),
            Vec::new(),
        );
    }

    let Some(initial_limit_secs) = u128::from(initial_hours).checked_mul(3_600) else {
        return empty_assessment(
            Outcome::InsufficientEvidence,
            Coverage::complete(),
            Vec::new(),
        );
    };
    let Some(resolution_limit_secs) = u128::from(resolution_hours).checked_mul(3_600) else {
        return empty_assessment(
            Outcome::InsufficientEvidence,
            Coverage::complete(),
            Vec::new(),
        );
    };

    let (deduped, blank_ids) = deduplicate_incidents(&inputs.incidents);
    let mut breaching_incidents = 0u32;
    let mut breaching_initial_response = 0u32;
    let mut breaching_resolution = 0u32;
    let mut open_within_sla = 0u32;
    let mut resolved = 0u32;
    let mut undecided = 0u32;
    let mut redirected_ignored = 0u32;
    let mut out_of_scope_below_severity = 0u32;
    let mut out_of_scope_non_mde = 0u32;
    let mut by_status = IncidentCountsByStatus::default();
    let mut by_severity = IncidentCountsBySeverity::default();
    let mut listed = Vec::new();

    for (index, incident) in blank_ids.into_iter().enumerate() {
        undecided = undecided.saturating_add(1);
        listed.push(evidence_from_incident(
            incident,
            &format!("blank-{index}"),
            IncidentStanding::Undecided,
            "Incident omitted a non-empty id, so evaluation is undecided.".to_owned(),
        ));
    }

    for incident in deduped.into_values() {
        match classify_raw_incident(incident, inputs.observed_at, inputs.alerts_expanded) {
            ClassifiedIncident::Redirected => {
                redirected_ignored = redirected_ignored.saturating_add(1);
            }
            ClassifiedIncident::UnknownSeverity { mde_scope } => {
                if settings.mde_only_incidents && mde_scope == MdeScopeBucket::NonMde {
                    out_of_scope_non_mde = out_of_scope_non_mde.saturating_add(1);
                    continue;
                }
                undecided = undecided.saturating_add(1);
                let reason = if settings.mde_only_incidents
                    && matches!(
                        mde_scope,
                        MdeScopeBucket::UnknownSource | MdeScopeBucket::All
                    ) {
                    "Incident alert service sources and severity are missing or unrecognized while MDE-only filtering is enabled.".to_owned()
                } else {
                    "Incident severity is missing or unrecognized, so scope cannot be determined."
                        .to_owned()
                };
                listed.push(evidence_from_incident(
                    incident,
                    "",
                    IncidentStanding::Undecided,
                    reason,
                ));
            }
            ClassifiedIncident::KnownSeverity {
                severity,
                mde_scope,
                state,
            } => {
                if severity < min_severity {
                    out_of_scope_below_severity = out_of_scope_below_severity.saturating_add(1);
                    continue;
                }
                if settings.mde_only_incidents {
                    match mde_scope {
                        MdeScopeBucket::NonMde => {
                            out_of_scope_non_mde = out_of_scope_non_mde.saturating_add(1);
                            continue;
                        }
                        MdeScopeBucket::UnknownSource | MdeScopeBucket::All => {
                            undecided = undecided.saturating_add(1);
                            listed.push(evidence_from_incident(
                                incident,
                                "",
                                IncidentStanding::Undecided,
                                "MDE-only filtering is enabled, but expanded alert service sources were missing, empty, truncated, or unknown for this incident.".to_owned(),
                            ));
                            continue;
                        }
                        MdeScopeBucket::Mde => {}
                    }
                }

                match state {
                    IncidentTimingState::Resolved => {
                        resolved = resolved.saturating_add(1);
                        by_status.record(IncidentStatus::Resolved);
                        by_severity.record(severity);
                    }
                    IncidentTimingState::UnknownStatus => {
                        undecided = undecided.saturating_add(1);
                        listed.push(evidence_from_incident(
                            incident,
                            "",
                            IncidentStanding::Undecided,
                            "Incident status is missing or unrecognized, so SLA compliance is undecided.".to_owned(),
                        ));
                    }
                    IncidentTimingState::CorruptTimestamp { reason } => {
                        undecided = undecided.saturating_add(1);
                        listed.push(evidence_from_incident(
                            incident,
                            "",
                            IncidentStanding::Undecided,
                            reason.to_owned(),
                        ));
                    }
                    IncidentTimingState::Open {
                        status,
                        unassigned_active,
                        created_at,
                    } => {
                        by_status.record(status);
                        by_severity.record(severity);
                        let breaches_initial = unassigned_active
                            && age_exceeds_seconds(
                                created_at,
                                inputs.observed_at,
                                initial_limit_secs,
                            );
                        let breaches_resolution = age_exceeds_seconds(
                            created_at,
                            inputs.observed_at,
                            resolution_limit_secs,
                        );
                        let (standing, reason) = match (breaches_initial, breaches_resolution) {
                            (true, true) => {
                                breaching_incidents = breaching_incidents.saturating_add(1);
                                breaching_initial_response =
                                    breaching_initial_response.saturating_add(1);
                                breaching_resolution = breaching_resolution.saturating_add(1);
                                (
                                    IncidentStanding::BreachingBoth,
                                    format!(
                                        "Active unassigned incident exceeds both the {initial_hours}h initial response window and the {resolution_hours}h resolution SLA."
                                    ),
                                )
                            }
                            (true, false) => {
                                breaching_incidents = breaching_incidents.saturating_add(1);
                                breaching_initial_response =
                                    breaching_initial_response.saturating_add(1);
                                (
                                    IncidentStanding::BreachingInitialResponse,
                                    format!(
                                        "Active unassigned incident exceeds the {initial_hours}h initial response window."
                                    ),
                                )
                            }
                            (false, true) => {
                                breaching_incidents = breaching_incidents.saturating_add(1);
                                breaching_resolution = breaching_resolution.saturating_add(1);
                                (
                                    IncidentStanding::BreachingResolution,
                                    format!(
                                        "Unresolved incident (status {}) exceeds the {resolution_hours}h resolution SLA.",
                                        status.as_str()
                                    ),
                                )
                            }
                            (false, false) => {
                                open_within_sla = open_within_sla.saturating_add(1);
                                (
                                    IncidentStanding::OpenWithinSla,
                                    format!(
                                        "Open incident (status {}) is within the {initial_hours}h initial response and {resolution_hours}h resolution SLAs.",
                                        status.as_str()
                                    ),
                                )
                            }
                        };
                        listed.push(evidence_from_incident(incident, "", standing, reason));
                    }
                }
            }
        }
    }

    listed.sort_by(|a, b| {
        a.standing
            .sort_rank()
            .cmp(&b.standing.sort_rank())
            .then_with(|| a.created_date_time.cmp(&b.created_date_time))
            .then_with(|| a.id.cmp(&b.id))
    });

    let in_scope = breaching_incidents
        .saturating_add(open_within_sla)
        .saturating_add(resolved)
        .saturating_add(undecided);

    let outcome = if breaching_incidents > 0 {
        Outcome::Failed
    } else if undecided > 0 {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    };

    let zero_in_scope_observation = (outcome == Outcome::Passed && in_scope == 0)
        .then(|| ZERO_INCIDENTS_OBSERVATION.to_owned());

    let coverage = Coverage::complete();
    Assessment {
        outcome,
        coverage: coverage.state(),
        coverage_reasons: coverage.reasons().to_vec(),
        missing_parameters: Vec::new(),
        in_scope,
        breaching_incidents,
        breaching_initial_response,
        breaching_resolution,
        open_within_sla,
        resolved,
        undecided,
        redirected_ignored,
        out_of_scope_below_severity,
        out_of_scope_non_mde,
        by_status,
        by_severity,
        zero_in_scope_observation,
        incidents: listed,
    }
}

/// Stored receipt for one Defender XDR incident-handling run, supporting offline replay without
/// network or database access.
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

    /// Replays the stored inputs offline under `settings`.
    pub fn replay(&self, settings: &Settings) -> Assessment {
        assess(&self.inputs, settings)
    }

    /// Replays offline only when `rule_version` matches a version known to this release.
    pub fn replay_versioned(&self, settings: &Settings) -> Option<Assessment> {
        (self.rule_version == RULE_VERSION).then(|| self.replay(settings))
    }
}

fn parameter_for_key(key: &str) -> Option<&'static Parameter> {
    PARAMETERS
        .parameters
        .iter()
        .find(|parameter| parameter.key == key)
}

fn summary_detail(
    tenant_id: &str,
    inputs: &Inputs,
    assessment: &Assessment,
    settings: Option<&Settings>,
) -> String {
    if let Some(error) = inputs.incidents_error {
        let message = match error {
            SourceError::Authentication => {
                "Microsoft Graph token acquisition failed because the app registration credentials were unreadable, not an RSA key, or refused by Entra ID."
            }
            SourceError::ConsentMissing => {
                "Microsoft Entra ID refused token issuance because admin consent is missing for Microsoft Graph application permission SecurityIncident.Read.All."
            }
            SourceError::Unauthorized => {
                "Microsoft Graph rejected the bearer token for GET /v1.0/security/incidents (HTTP 401 Unauthorized)."
            }
            SourceError::PermissionDenied => {
                "Microsoft Graph refused GET /v1.0/security/incidents (HTTP 403): grant strictly read-only Microsoft Graph application permission SecurityIncident.Read.All with admin consent."
            }
            SourceError::WrongAudience => {
                "Microsoft Graph rejected the token audience: request client-credentials tokens with scope https://graph.microsoft.com/.default and application permission SecurityIncident.Read.All."
            }
            SourceError::OutOfLicence => {
                "Microsoft Graph reported that the tenant lacks the required Microsoft Defender XDR licence or provisioning for /v1.0/security/incidents (HTTP 403/404); recorded as insufficient evidence, never a pass."
            }
            SourceError::EndpointNotFound | SourceError::NoMachinesInRetention => {
                "GET /v1.0/security/incidents returned HTTP 404; treated as insufficient evidence, never a pass."
            }
            SourceError::RateLimited => {
                "Microsoft Graph throttled GET /v1.0/security/incidents (HTTP 429) beyond the retry budget."
            }
            SourceError::PaginationGap => {
                "Microsoft Graph incident listing stopped with an unconsumed, cross-origin, malformed, or repeated @odata.nextLink."
            }
            SourceError::Unavailable => {
                "Microsoft Graph or the Entra token endpoint was unavailable while reading security incidents."
            }
            SourceError::InvalidResponse => {
                "Microsoft Graph returned an unreadable /v1.0/security/incidents response."
            }
            SourceError::ResponseTooLarge => {
                open_compliance_core::connector_response_limit::RESPONSE_TOO_LARGE_REASON
            }
        };
        return format!(
            "Tenant {tenant_id} at {}: {message}",
            when(Some(inputs.observed_at))
        );
    }

    if !assessment.missing_parameters.is_empty() {
        return format!(
            "Tenant {tenant_id} at {}: required operator settings ({}) are not set on this test's Settings page.",
            when(Some(inputs.observed_at)),
            assessment.missing_parameters.join(", "),
        );
    }

    if settings.is_some_and(|configured| configured.mde_only_incidents) && !inputs.alerts_expanded {
        return format!(
            "Tenant {tenant_id} at {}: MDE-only incident filtering is enabled, but this capture did not expand alert service sources ($expand=alerts), so evaluation is undecided.",
            when(Some(inputs.observed_at)),
        );
    }

    format!(
        "Tenant {tenant_id} at {}: {} in-scope incident(s) ({} breaching: {} initial response, {} resolution; {} open within SLA; {} resolved; {} undecided); {} redirected ignored, {} below severity threshold, {} non-MDE filtered.",
        when(Some(inputs.observed_at)),
        assessment.in_scope,
        assessment.breaching_incidents,
        assessment.breaching_initial_response,
        assessment.breaching_resolution,
        assessment.open_within_sla,
        assessment.resolved,
        assessment.undecided,
        assessment.redirected_ignored,
        assessment.out_of_scope_below_severity,
        assessment.out_of_scope_non_mde,
    )
}

fn unique_incident_key(
    incident: &IncidentEvidence,
    index: usize,
    used_keys: &mut BTreeSet<String>,
) -> String {
    let key_suffix = sanitize_text(&incident.id).to_ascii_lowercase();
    let base = if key_suffix.is_empty() {
        format!("incident-blank-{index}")
    } else {
        format!("incident-{key_suffix}")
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

fn incident_observation(
    incident: &IncidentEvidence,
    key: String,
    observed_at: DateTime<Utc>,
) -> Observation {
    let title = incident
        .display_name
        .as_deref()
        .filter(|value| !value.is_empty())
        .unwrap_or(incident.id.as_str());
    Observation {
        key,
        label: format!("Incident {title}"),
        detail: format!(
            "id: {}; displayName: {}; severity: {}; status: {}; assignedTo: {}; classification: {}; determination: {}; createdDateTime: {}; lastUpdateDateTime: {}; incidentWebUrl: {}. {}",
            incident.id,
            incident.display_name.as_deref().unwrap_or("none"),
            incident.severity.as_deref().unwrap_or("unknown"),
            incident.status.as_deref().unwrap_or("unknown"),
            incident.assigned_to.as_deref().unwrap_or("unassigned"),
            incident.classification.as_deref().unwrap_or("unknown"),
            incident.determination.as_deref().unwrap_or("unknown"),
            when(incident.created_date_time),
            when(incident.last_update_date_time),
            incident.incident_web_url.as_deref().unwrap_or("none"),
            incident.reason,
        ),
        source: GRAPH_SOURCE.to_owned(),
        observed_at,
    }
}

/// Builds the connector-contract [`CheckResult`] for one Defender XDR incident-handling run,
/// always attaching `.with_judged(...)`, `.with_settings(...)`, and `.with_blocking_settings(...)`
/// and trimming per-incident observations via [`fit_check_result`] so portable exports fit within
/// 64 KiB.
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
    let parsed_settings = Settings::from_test_settings(test_settings);

    let mut facts = vec![Observation {
        key: "summary".to_owned(),
        label: "Defender XDR incident handling".to_owned(),
        detail: summary_detail(tenant_id, inputs, assessment, parsed_settings.as_ref()),
        source: GRAPH_SOURCE.to_owned(),
        observed_at: finished_at,
    }];

    let unique_permissions: BTreeSet<String> = inputs
        .missing_permissions
        .iter()
        .map(|permission| sanitize_text(permission))
        .filter(|permission| !permission.is_empty())
        .collect();
    for permission in unique_permissions {
        let detail = if inputs.incidents_error == Some(SourceError::WrongAudience) {
            format!(
                "Token audience mismatch: request tokens for scope https://graph.microsoft.com/.default with strictly read-only Microsoft Graph application permission {permission} and admin consent (write permissions are never requested)."
            )
        } else {
            format!(
                "Grant the Entra app registration strictly read-only Microsoft Graph application permission {permission} with admin consent (scope https://graph.microsoft.com/.default; write permissions are never requested)."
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

    let mut blocking_settings: Vec<&'static str> = Vec::new();
    let allow_blocking = assessment.outcome == Outcome::InsufficientEvidence
        && assessment
            .coverage_reasons
            .contains(&CoverageReason::SettingNotSet);
    for missing_key in &assessment.missing_parameters {
        if let Some(parameter) = parameter_for_key(missing_key) {
            if allow_blocking && !blocking_settings.contains(&parameter.key) {
                blocking_settings.push(parameter.key);
            }
            facts.push(Observation {
                key: format!("parameter-{}", parameter.key),
                label: "Parameter not set".to_owned(),
                detail: test_settings::missing_setting_detail(parameter),
                source: "Open Compliance test settings".to_owned(),
                observed_at: finished_at,
            });
        }
    }

    let evaluated_cleanly = inputs.incidents_error.is_none()
        && assessment.missing_parameters.is_empty()
        && (inputs.alerts_expanded
            || !parsed_settings
                .as_ref()
                .is_some_and(|configured| configured.mde_only_incidents));

    if evaluated_cleanly {
        facts.push(Observation {
            key: "counts-by-status".to_owned(),
            label: "In-scope incidents by status".to_owned(),
            detail: format!(
                "Tenant {tenant_id} at {}: active={}, inProgress={}, awaitingAction={}, resolved={}, undecided={}, redirected_ignored={}.",
                when(Some(finished_at)),
                assessment.by_status.active,
                assessment.by_status.in_progress,
                assessment.by_status.awaiting_action,
                assessment.by_status.resolved,
                assessment.undecided,
                assessment.redirected_ignored,
            ),
            source: GRAPH_SOURCE.to_owned(),
            observed_at: finished_at,
        });
        facts.push(Observation {
            key: "counts-by-severity".to_owned(),
            label: "In-scope incidents by severity".to_owned(),
            detail: format!(
                "high={}, medium={}, low={}, informational={}, below_severity_threshold={}, non_mde_filtered={}.",
                assessment.by_severity.high,
                assessment.by_severity.medium,
                assessment.by_severity.low,
                assessment.by_severity.informational,
                assessment.out_of_scope_below_severity,
                assessment.out_of_scope_non_mde,
            ),
            source: GRAPH_SOURCE.to_owned(),
            observed_at: finished_at,
        });
        if let Some(zero_note) = &assessment.zero_in_scope_observation {
            facts.push(Observation {
                key: "zero-in-scope-incidents".to_owned(),
                label: "Zero in-scope incidents".to_owned(),
                detail: zero_note.clone(),
                source: GRAPH_SOURCE.to_owned(),
                observed_at: finished_at,
            });
        }
        facts.push(Observation {
            key: "scope-note".to_owned(),
            label: "ISM-1819 supporting scope".to_owned(),
            detail: "Evidences operational incident handling inside Microsoft Defender XDR only; does not prove a full written incident response plan across non-Microsoft systems, offline containment, ASD reporting (ISM-0140), or response exercises.".to_owned(),
            source: GRAPH_SOURCE.to_owned(),
            observed_at: finished_at,
        });
    }

    let judged = serde_json::to_value(JudgedInputs::of(inputs)).unwrap_or_default();
    let target = Target {
        id: tenant_id.to_owned(),
        name: format!("Microsoft Defender for Endpoint ({tenant_id})"),
    };
    let description = match assessment.outcome {
        Outcome::Passed if assessment.in_scope == 0 => {
            "0 in-scope Microsoft Defender XDR security incidents found in the retention window."
                .to_owned()
        }
        Outcome::Passed => format!(
            "All {} in-scope Microsoft Defender XDR security incident(s) satisfy initial response and resolution SLAs.",
            assessment.in_scope
        ),
        Outcome::Failed => format!(
            "{} of {} in-scope Microsoft Defender XDR security incident(s) breach the configured initial response or resolution SLA.",
            assessment.breaching_incidents, assessment.in_scope
        ),
        Outcome::InsufficientEvidence => {
            "Microsoft Defender XDR security incident handling could not be verified in full."
                .to_owned()
        }
    };

    let requested_scope = if inputs.alerts_expanded {
        vec![
            "security_incidents".to_owned(),
            "security_incidents_alerts_service_source".to_owned(),
        ]
    } else {
        vec!["security_incidents".to_owned()]
    };
    let coverage = rebuilt_coverage_parts(assessment.coverage, &assessment.coverage_reasons);
    let mut used_keys: BTreeSet<String> = facts.iter().map(|fact| fact.key.clone()).collect();
    used_keys.insert("incidents-not-listed".to_owned());
    let item_observations: Vec<Observation> = assessment
        .incidents
        .iter()
        .enumerate()
        .map(|(index, incident)| {
            let key = unique_incident_key(incident, index, &mut used_keys);
            incident_observation(incident, key, finished_at)
        })
        .collect();

    fit_check_result(workspace, item_observations.len(), |kept| {
        let mut observations = facts.clone();
        observations.extend(item_observations[..kept].iter().cloned());
        if kept < item_observations.len() {
            observations.push(Observation {
                key: "incidents-not-listed".to_owned(),
                label: "Not listed".to_owned(),
                detail: format!(
                    "{} more incident(s) are counted above and not listed here; the run's receipt holds each of them.",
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
                coverage: coverage.clone(),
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
    use chrono::Duration as ChronoDuration;

    use super::*;
    use crate::{
        connector_contract::portable,
        test_settings::{Setting, Value as SettingValue},
    };

    const WORKSPACE: &str = "ws-acme";
    const TENANT_ID: &str = "11111111-2222-3333-4444-555555555555";

    fn now() -> DateTime<Utc> {
        DateTime::parse_from_rfc3339("2026-12-07T12:00:00Z")
            .unwrap()
            .with_timezone(&Utc)
    }

    fn configured_test_settings(
        min_severity: &str,
        initial_hours: &str,
        resolution_hours: &str,
        mde_only: Option<&str>,
    ) -> TestSettings {
        let mut settings = TestSettings::defaults(PARAMETERS.parameters)
            .with_for(
                PARAMETERS.parameters,
                MIN_INCIDENT_SEVERITY.key,
                SettingValue::Label {
                    label: min_severity.to_owned(),
                },
            )
            .with_for(
                PARAMETERS.parameters,
                MAX_INITIAL_RESPONSE_HOURS.key,
                SettingValue::Label {
                    label: initial_hours.to_owned(),
                },
            )
            .with_for(
                PARAMETERS.parameters,
                MAX_RESOLUTION_HOURS.key,
                SettingValue::Label {
                    label: resolution_hours.to_owned(),
                },
            );
        if let Some(flag) = mde_only {
            settings = settings.with_for(
                PARAMETERS.parameters,
                MDE_ONLY_INCIDENTS.key,
                SettingValue::Label {
                    label: flag.to_owned(),
                },
            );
        }
        settings
    }

    fn incident(
        id: &str,
        severity: Option<&str>,
        status: Option<&str>,
        assigned_to: Option<&str>,
        created_hours_ago: Option<i64>,
    ) -> SecurityIncident {
        let observed = now();
        let created = created_hours_ago.map(|hours| observed - ChronoDuration::hours(hours));
        SecurityIncident {
            id: id.to_owned(),
            display_name: Some(format!("Suspicious activity {id}")),
            severity: severity.map(str::to_owned),
            status: status.map(str::to_owned),
            assigned_to: assigned_to.map(str::to_owned),
            classification: Some("truePositive".to_owned()),
            determination: Some("malware".to_owned()),
            created_date_time: created,
            created_date_time_unparseable: false,
            last_update_date_time: Some(observed - ChronoDuration::minutes(15)),
            incident_web_url: Some(format!("https://security.microsoft.com/incidents/{id}")),
            alert_service_sources: None,
            alerts_truncated: false,
        }
    }

    fn verify_replay(
        inputs: &Inputs,
        test_settings: &TestSettings,
        expected: Outcome,
    ) -> (Assessment, CheckResult, Receipt) {
        let typed = Settings::from_test_settings(test_settings).expect("settings must conform");
        let receipt = Receipt::new(inputs.clone(), typed.clone());
        assert_eq!(receipt.assessment.outcome, expected);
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
        assert_eq!(check.outcome(), expected.contract());
        assert!(portable::fits(WORKSPACE, &check));
        let bundle = portable::export(WORKSPACE, &check).expect("portable export");
        let verified = bundle
            .replay_judged([RULE], &[JUDGE])
            .expect("portable judged replay must succeed");
        assert_eq!(verified.outcome, expected.contract());
        (receipt.assessment.clone(), check, receipt)
    }

    #[test]
    fn ac_1a_assigned_in_progress_high_incident_within_sla_passes() {
        let settings = configured_test_settings("high", "4", "24", None);
        let inputs = Inputs {
            observed_at: now(),
            incidents: vec![incident(
                "inc-101",
                Some("high"),
                Some("inProgress"),
                Some("analyst@contoso.com"),
                Some(6),
            )],
            incidents_error: None,
            alerts_expanded: false,
            missing_permissions: Vec::new(),
        };
        let (assessment, _, _) = verify_replay(&inputs, &settings, Outcome::Passed);
        assert_eq!(assessment.in_scope, 1);
        assert_eq!(assessment.open_within_sla, 1);
        assert_eq!(assessment.breaching_incidents, 0);
        assert_eq!(assessment.by_status.in_progress, 1);
        assert_eq!(assessment.by_severity.high, 1);
        assert!(assessment.zero_in_scope_observation.is_none());
        assert_eq!(assessment.incidents.len(), 1);
        assert_eq!(
            assessment.incidents[0].standing,
            IncidentStanding::OpenWithinSla
        );
    }

    #[test]
    fn ac_1b_resolved_high_incident_within_sla_passes() {
        let settings = configured_test_settings("high", "4", "24", None);
        let inputs = Inputs {
            observed_at: now(),
            incidents: vec![incident(
                "inc-102",
                Some("high"),
                Some("resolved"),
                Some("analyst@contoso.com"),
                Some(12),
            )],
            incidents_error: None,
            alerts_expanded: false,
            missing_permissions: Vec::new(),
        };
        let (assessment, _, _) = verify_replay(&inputs, &settings, Outcome::Passed);
        assert_eq!(assessment.in_scope, 1);
        assert_eq!(assessment.resolved, 1);
        assert_eq!(assessment.by_status.resolved, 1);
        assert_eq!(assessment.by_severity.high, 1);
        assert!(assessment.zero_in_scope_observation.is_none());
    }

    #[test]
    fn ac_1c_redirected_merged_incident_ignored_passes() {
        let settings = configured_test_settings("high", "4", "24", None);
        let inputs = Inputs {
            observed_at: now(),
            incidents: vec![incident(
                "inc-103",
                Some("high"),
                Some("redirected"),
                None,
                Some(500),
            )],
            incidents_error: None,
            alerts_expanded: false,
            missing_permissions: Vec::new(),
        };
        let (assessment, check, _) = verify_replay(&inputs, &settings, Outcome::Passed);
        assert_eq!(assessment.in_scope, 0);
        assert_eq!(assessment.redirected_ignored, 1);
        assert_eq!(assessment.breaching_incidents, 0);
        assert_eq!(
            assessment.zero_in_scope_observation.as_deref(),
            Some(ZERO_INCIDENTS_OBSERVATION)
        );
        assert!(
            check
                .observations()
                .iter()
                .any(|fact| fact.detail == ZERO_INCIDENTS_OBSERVATION)
        );
    }

    #[test]
    fn ac_1d_unassigned_active_high_incident_exceeding_initial_response_fails() {
        let settings = configured_test_settings("high", "4", "24", None);

        // Exact boundary (4h 0m 0s) passes.
        let at_boundary = Inputs {
            observed_at: now(),
            incidents: vec![incident(
                "inc-104a",
                Some("high"),
                Some("active"),
                None,
                Some(4),
            )],
            incidents_error: None,
            alerts_expanded: false,
            missing_permissions: Vec::new(),
        };
        verify_replay(&at_boundary, &settings, Outcome::Passed);

        // 1 nanosecond past 4h fails initial response SLA.
        let mut just_past = incident("inc-104b", Some("high"), Some("active"), None, Some(4));
        just_past.created_date_time =
            Some(now() - ChronoDuration::hours(4) - ChronoDuration::nanoseconds(1));
        let past_inputs = Inputs {
            observed_at: now(),
            incidents: vec![just_past],
            incidents_error: None,
            alerts_expanded: false,
            missing_permissions: Vec::new(),
        };
        let (assessment, _, _) = verify_replay(&past_inputs, &settings, Outcome::Failed);
        assert_eq!(assessment.breaching_incidents, 1);
        assert_eq!(assessment.breaching_initial_response, 1);
        assert_eq!(assessment.breaching_resolution, 0);
        assert_eq!(
            assessment.incidents[0].standing,
            IncidentStanding::BreachingInitialResponse
        );

        // Whitespace-only assignedTo counts as unassigned and fails past 4h.
        let blank_assignee = Inputs {
            observed_at: now(),
            incidents: vec![incident(
                "inc-104c",
                Some("high"),
                Some("active"),
                Some("   \t  "),
                Some(5),
            )],
            incidents_error: None,
            alerts_expanded: false,
            missing_permissions: Vec::new(),
        };
        verify_replay(&blank_assignee, &settings, Outcome::Failed);

        // Assigned active incident at 5h (< 24h resolution SLA) passes.
        let assigned_active = Inputs {
            observed_at: now(),
            incidents: vec![incident(
                "inc-104d",
                Some("high"),
                Some("active"),
                Some("responder@contoso.com"),
                Some(5),
            )],
            incidents_error: None,
            alerts_expanded: false,
            missing_permissions: Vec::new(),
        };
        verify_replay(&assigned_active, &settings, Outcome::Passed);

        // Unassigned active incident past BOTH 4h initial response and 24h resolution SLA.
        let both_breached = Inputs {
            observed_at: now(),
            incidents: vec![incident(
                "inc-104e",
                Some("high"),
                Some("active"),
                None,
                Some(30),
            )],
            incidents_error: None,
            alerts_expanded: false,
            missing_permissions: Vec::new(),
        };
        let (both_assessment, _, _) = verify_replay(&both_breached, &settings, Outcome::Failed);
        assert_eq!(both_assessment.breaching_incidents, 1);
        assert_eq!(both_assessment.breaching_initial_response, 1);
        assert_eq!(both_assessment.breaching_resolution, 1);
        assert_eq!(
            both_assessment.incidents[0].standing,
            IncidentStanding::BreachingBoth
        );
    }

    #[test]
    fn ac_1e_in_progress_and_awaiting_action_high_incidents_exceeding_resolution_sla_fail() {
        let settings = configured_test_settings("high", "4", "24", None);

        // inProgress > 24h fails resolution SLA.
        let in_progress_old = Inputs {
            observed_at: now(),
            incidents: vec![incident(
                "inc-105a",
                Some("high"),
                Some("inProgress"),
                Some("analyst@contoso.com"),
                Some(25),
            )],
            incidents_error: None,
            alerts_expanded: false,
            missing_permissions: Vec::new(),
        };
        let (assessment_ip, _, _) = verify_replay(&in_progress_old, &settings, Outcome::Failed);
        assert_eq!(assessment_ip.breaching_resolution, 1);
        assert_eq!(assessment_ip.breaching_initial_response, 0);
        assert_eq!(
            assessment_ip.incidents[0].standing,
            IncidentStanding::BreachingResolution
        );

        // awaitingAction (from Prefer: include-unknown-enum-members) > 24h fails resolution SLA.
        let awaiting_old = Inputs {
            observed_at: now(),
            incidents: vec![incident(
                "inc-105b",
                Some("high"),
                Some("awaitingAction"),
                Some("analyst@contoso.com"),
                Some(25),
            )],
            incidents_error: None,
            alerts_expanded: false,
            missing_permissions: Vec::new(),
        };
        let (assessment_aa, _, _) = verify_replay(&awaiting_old, &settings, Outcome::Failed);
        assert_eq!(assessment_aa.by_status.awaiting_action, 1);
        assert_eq!(assessment_aa.breaching_resolution, 1);
        assert_eq!(
            assessment_aa.incidents[0].standing,
            IncidentStanding::BreachingResolution
        );

        // awaitingAction within 24h passes (even if unassigned, since initial window targets active).
        let awaiting_within = Inputs {
            observed_at: now(),
            incidents: vec![incident(
                "inc-105c",
                Some("high"),
                Some("awaitingAction"),
                None,
                Some(10),
            )],
            incidents_error: None,
            alerts_expanded: false,
            missing_permissions: Vec::new(),
        };
        verify_replay(&awaiting_within, &settings, Outcome::Passed);
    }

    #[test]
    fn ac_1f_zero_in_scope_incidents_passes_with_explicit_observation() {
        let settings = configured_test_settings("high", "4", "24", None);
        let inputs = Inputs {
            observed_at: now(),
            incidents: Vec::new(),
            incidents_error: None,
            alerts_expanded: false,
            missing_permissions: Vec::new(),
        };
        let (assessment, check, _) = verify_replay(&inputs, &settings, Outcome::Passed);
        assert_eq!(assessment.in_scope, 0);
        assert_eq!(
            assessment.zero_in_scope_observation.as_deref(),
            Some(ZERO_INCIDENTS_OBSERVATION)
        );
        let zero_fact = check
            .observations()
            .iter()
            .find(|fact| fact.key == "zero-in-scope-incidents")
            .expect("zero-in-scope observation must be present");
        assert_eq!(zero_fact.detail, ZERO_INCIDENTS_OBSERVATION);
    }

    #[test]
    fn ac_2_api_errors_and_unset_settings_yield_insufficient_evidence_never_pass() {
        let configured = configured_test_settings("high", "4", "24", None);
        let cases = [
            (
                SourceError::PermissionDenied,
                CoverageReason::MissingPermission,
                vec![SECURITY_INCIDENT_READ_ALL_PERMISSION.to_owned()],
            ),
            (
                SourceError::ConsentMissing,
                CoverageReason::MissingPermission,
                vec![SECURITY_INCIDENT_READ_ALL_PERMISSION.to_owned()],
            ),
            (
                SourceError::OutOfLicence,
                CoverageReason::OutOfLicence,
                Vec::new(),
            ),
            (
                SourceError::RateLimited,
                CoverageReason::RateLimit,
                Vec::new(),
            ),
            (
                SourceError::PaginationGap,
                CoverageReason::PaginationGap,
                Vec::new(),
            ),
            (
                SourceError::EndpointNotFound,
                CoverageReason::SourceUnavailable,
                Vec::new(),
            ),
            (
                SourceError::Unauthorized,
                CoverageReason::SourceUnavailable,
                Vec::new(),
            ),
        ];

        for (error, expected_reason, missing_permissions) in cases {
            let partial_incidents = if error == SourceError::PaginationGap {
                vec![incident(
                    "inc-partial",
                    Some("high"),
                    Some("resolved"),
                    Some("analyst@contoso.com"),
                    Some(1),
                )]
            } else {
                Vec::new()
            };
            let inputs = Inputs {
                observed_at: now(),
                incidents: partial_incidents,
                incidents_error: Some(error),
                alerts_expanded: false,
                missing_permissions,
            };
            let (assessment, _, _) =
                verify_replay(&inputs, &configured, Outcome::InsufficientEvidence);
            assert_eq!(assessment.coverage_reasons, vec![expected_reason]);
            if error == SourceError::PaginationGap {
                assert_eq!(assessment.coverage, CoverageState::Partial);
            } else {
                assert_eq!(assessment.coverage, CoverageState::Unknown);
            }
        }

        // Unset operator parameters -> insufficient_evidence, never pass (even with 0 incidents).
        let clean_empty = Inputs {
            observed_at: now(),
            incidents: Vec::new(),
            incidents_error: None,
            alerts_expanded: false,
            missing_permissions: Vec::new(),
        };
        let all_unset = TestSettings::defaults(PARAMETERS.parameters);
        let (unset_assessment, _, _) =
            verify_replay(&clean_empty, &all_unset, Outcome::InsufficientEvidence);
        assert_eq!(
            unset_assessment.coverage_reasons,
            vec![CoverageReason::SettingNotSet]
        );
        assert_eq!(
            unset_assessment.missing_parameters,
            vec![
                MIN_INCIDENT_SEVERITY.key.to_owned(),
                MAX_INITIAL_RESPONSE_HOURS.key.to_owned(),
                MAX_RESOLUTION_HOURS.key.to_owned(),
            ]
        );

        // Missing only one required setting still yields insufficient_evidence.
        let missing_resolution = TestSettings::defaults(PARAMETERS.parameters)
            .with_for(
                PARAMETERS.parameters,
                MIN_INCIDENT_SEVERITY.key,
                SettingValue::Label {
                    label: "high".to_owned(),
                },
            )
            .with_for(
                PARAMETERS.parameters,
                MAX_INITIAL_RESPONSE_HOURS.key,
                SettingValue::Label {
                    label: "4".to_owned(),
                },
            );
        let (partial_unset, _, _) = verify_replay(
            &clean_empty,
            &missing_resolution,
            Outcome::InsufficientEvidence,
        );
        assert_eq!(
            partial_unset.missing_parameters,
            vec![MAX_RESOLUTION_HOURS.key.to_owned()]
        );
    }

    #[test]
    fn ac_3_offline_receipt_and_judge_replay_match_across_setting_changes() {
        let mut non_mde_high = incident("inc-201", Some("high"), Some("active"), None, Some(10));
        non_mde_high.alert_service_sources = Some(vec!["microsoftDefenderForOffice365".to_owned()]);

        let mut mde_medium = incident("inc-202", Some("medium"), Some("active"), None, Some(6));
        mde_medium.alert_service_sources = Some(vec!["microsoftDefenderForEndpoint".to_owned()]);

        let inputs = Inputs {
            observed_at: now(),
            incidents: vec![non_mde_high, mde_medium],
            incidents_error: None,
            alerts_expanded: true,
            missing_permissions: Vec::new(),
        };

        // 1. All Defender XDR, min high, initial 4h -> non_mde_high breaches -> Failed.
        let s_all_high = configured_test_settings("high", "4", "24", Some("false"));
        let (_, _, receipt) = verify_replay(&inputs, &s_all_high, Outcome::Failed);

        // 2. MDE-only, min high, initial 4h -> non_mde_high filtered out, mde_medium below high -> Passed!
        let s_mde_high = configured_test_settings("high", "4", "24", Some("true"));
        let typed_mde_high = Settings::from_test_settings(&s_mde_high).unwrap();
        let replayed_mde_high = receipt.replay(&typed_mde_high);
        assert_eq!(replayed_mde_high.outcome, Outcome::Passed);
        assert_eq!(replayed_mde_high.out_of_scope_non_mde, 1);
        assert_eq!(replayed_mde_high.out_of_scope_below_severity, 1);
        verify_replay(&inputs, &s_mde_high, Outcome::Passed);

        // 3. MDE-only, min medium, initial 4h -> mde_medium (6h) breaches -> Failed!
        let s_mde_medium_4h = configured_test_settings("medium", "4", "24", Some("true"));
        let typed_mde_medium_4h = Settings::from_test_settings(&s_mde_medium_4h).unwrap();
        assert_eq!(
            receipt.replay(&typed_mde_medium_4h).outcome,
            Outcome::Failed
        );
        verify_replay(&inputs, &s_mde_medium_4h, Outcome::Failed);

        // 4. MDE-only, min medium, initial 8h -> mde_medium (6h) within 8h -> Passed!
        let s_mde_medium_8h = configured_test_settings("medium", "8", "24", Some("true"));
        let typed_mde_medium_8h = Settings::from_test_settings(&s_mde_medium_8h).unwrap();
        assert_eq!(
            receipt.replay(&typed_mde_medium_8h).outcome,
            Outcome::Passed
        );
        verify_replay(&inputs, &s_mde_medium_8h, Outcome::Passed);

        // 5. Unknown rule_version refuses versioned replay.
        let mut foreign = receipt;
        foreign.rule_version = "microsoft-defender-endpoint-incidents-handled@999".to_owned();
        assert!(foreign.replay_versioned(&typed_mde_high).is_none());

        // 6. Receipt JSON round-trips deterministically.
        let json = serde_json::to_string(&Receipt::new(inputs, typed_mde_medium_4h.clone()))
            .expect("serialize receipt");
        let parsed: Receipt = serde_json::from_str(&json).expect("deserialize receipt");
        assert_eq!(parsed.replay(&typed_mde_medium_4h), parsed.assessment);
    }

    #[test]
    fn mde_only_filter_fails_closed_when_alerts_not_expanded_or_unknown_source() {
        let s_mde = configured_test_settings("high", "4", "24", Some("true"));

        // Unexpanded capture -> insufficient_evidence even with 0 incidents.
        let unexpanded = Inputs {
            observed_at: now(),
            incidents: Vec::new(),
            incidents_error: None,
            alerts_expanded: false,
            missing_permissions: Vec::new(),
        };
        verify_replay(&unexpanded, &s_mde, Outcome::InsufficientEvidence);

        // Expanded capture, but one high incident omitted alert_service_sources -> insufficient_evidence.
        let missing_sources = Inputs {
            observed_at: now(),
            incidents: vec![incident(
                "inc-301",
                Some("high"),
                Some("resolved"),
                Some("analyst@contoso.com"),
                Some(2),
            )],
            incidents_error: None,
            alerts_expanded: true,
            missing_permissions: Vec::new(),
        };
        verify_replay(&missing_sources, &s_mde, Outcome::InsufficientEvidence);

        // Expanded capture with unknownFutureValue source -> insufficient_evidence.
        let mut unknown_source = incident(
            "inc-302",
            Some("high"),
            Some("resolved"),
            Some("analyst@contoso.com"),
            Some(2),
        );
        unknown_source.alert_service_sources = Some(vec!["unknownFutureValue".to_owned()]);
        let unknown_inputs = Inputs {
            observed_at: now(),
            incidents: vec![unknown_source],
            incidents_error: None,
            alerts_expanded: true,
            missing_permissions: Vec::new(),
        };
        verify_replay(&unknown_inputs, &s_mde, Outcome::InsufficientEvidence);
    }

    #[test]
    fn unclassified_and_corrupt_or_future_timestamps_fail_closed() {
        let settings = configured_test_settings("high", "4", "24", None);

        // Unknown severity -> insufficient_evidence.
        let unknown_sev = Inputs {
            observed_at: now(),
            incidents: vec![incident(
                "inc-401",
                Some("unknownFutureValue"),
                Some("active"),
                None,
                Some(1),
            )],
            incidents_error: None,
            alerts_expanded: false,
            missing_permissions: Vec::new(),
        };
        verify_replay(&unknown_sev, &settings, Outcome::InsufficientEvidence);

        // Unknown status -> insufficient_evidence.
        let unknown_status = Inputs {
            observed_at: now(),
            incidents: vec![incident(
                "inc-402",
                Some("high"),
                Some("unknownFutureValue"),
                None,
                Some(1),
            )],
            incidents_error: None,
            alerts_expanded: false,
            missing_permissions: Vec::new(),
        };
        verify_replay(&unknown_status, &settings, Outcome::InsufficientEvidence);

        // Unparseable createdDateTime -> insufficient_evidence.
        let mut unparseable = incident("inc-403", Some("high"), Some("active"), None, None);
        unparseable.created_date_time_unparseable = true;
        verify_replay(
            &Inputs {
                observed_at: now(),
                incidents: vec![unparseable],
                incidents_error: None,
                alerts_expanded: false,
                missing_permissions: Vec::new(),
            },
            &settings,
            Outcome::InsufficientEvidence,
        );

        // Future createdDateTime -> insufficient_evidence.
        let future = incident("inc-404", Some("high"), Some("active"), None, Some(-2));
        verify_replay(
            &Inputs {
                observed_at: now(),
                incidents: vec![future],
                incidents_error: None,
                alerts_expanded: false,
                missing_permissions: Vec::new(),
            },
            &settings,
            Outcome::InsufficientEvidence,
        );

        // Blank id -> insufficient_evidence.
        let blank_id = incident("   ", Some("high"), Some("resolved"), None, Some(1));
        verify_replay(
            &Inputs {
                observed_at: now(),
                incidents: vec![blank_id],
                incidents_error: None,
                alerts_expanded: false,
                missing_permissions: Vec::new(),
            },
            &settings,
            Outcome::InsufficientEvidence,
        );

        // If an observed breach ALSO exists alongside an undecided incident, Failed still surfaces.
        let breach_plus_undecided = Inputs {
            observed_at: now(),
            incidents: vec![
                incident("inc-405a", Some("high"), Some("active"), None, Some(10)),
                incident(
                    "inc-405b",
                    Some("high"),
                    Some("unknownFutureValue"),
                    None,
                    Some(1),
                ),
            ],
            incidents_error: None,
            alerts_expanded: false,
            missing_permissions: Vec::new(),
        };
        verify_replay(&breach_plus_undecided, &settings, Outcome::Failed);
    }

    #[test]
    fn judged_inputs_rejects_inconsistent_or_overflowed_payloads() {
        let finished_at = now();

        // Unlisted with non-zero counts is rejected.
        let bad_unlisted = JudgedInputs {
            listed: false,
            redirected_ignored: 1,
            ..JudgedInputs::default()
        };
        assert!(!bad_unlisted.consistent(finished_at));

        // Checked arithmetic u32 overflow in sum is rejected.
        let overflowed = JudgedInputs {
            listed: true,
            alerts_expanded: false,
            total_non_redirected: u32::MAX,
            redirected_ignored: 1,
            blank_id_incidents: u32::MAX,
            ..JudgedInputs::default()
        };
        assert!(!overflowed.consistent(finished_at));

        // Future timestamp in bucket is rejected.
        let future_bucket = JudgedInputs {
            listed: true,
            alerts_expanded: false,
            total_non_redirected: 1,
            buckets: vec![SeverityScopeSummary {
                severity: IncidentSeverity::High,
                mde_scope: MdeScopeBucket::All,
                active_unassigned_count: 1,
                oldest_active_unassigned_created_at: Some(finished_at + ChronoDuration::seconds(1)),
                newest_active_unassigned_created_at: Some(finished_at + ChronoDuration::seconds(1)),
                unresolved_count: 1,
                oldest_unresolved_created_at: Some(finished_at + ChronoDuration::seconds(1)),
                newest_unresolved_created_at: Some(finished_at + ChronoDuration::seconds(1)),
                resolved_count: 0,
                unknown_status_count: 0,
                corrupt_timestamp_count: 0,
            }],
            ..JudgedInputs::default()
        };
        assert!(!future_bucket.consistent(finished_at));

        // Equal-count active-unassigned and unresolved subsets must share exact min/max bounds.
        let equal_subset_narrower_oldest = JudgedInputs {
            listed: true,
            alerts_expanded: false,
            total_non_redirected: 2,
            buckets: vec![SeverityScopeSummary {
                severity: IncidentSeverity::High,
                mde_scope: MdeScopeBucket::All,
                active_unassigned_count: 2,
                oldest_active_unassigned_created_at: Some(finished_at - ChronoDuration::hours(2)),
                newest_active_unassigned_created_at: Some(finished_at - ChronoDuration::hours(1)),
                unresolved_count: 2,
                oldest_unresolved_created_at: Some(finished_at - ChronoDuration::hours(10)),
                newest_unresolved_created_at: Some(finished_at - ChronoDuration::hours(1)),
                resolved_count: 0,
                unknown_status_count: 0,
                corrupt_timestamp_count: 0,
            }],
            ..JudgedInputs::default()
        };
        assert!(!equal_subset_narrower_oldest.consistent(finished_at));

        let equal_subset_narrower_newest = JudgedInputs {
            listed: true,
            alerts_expanded: false,
            total_non_redirected: 2,
            buckets: vec![SeverityScopeSummary {
                severity: IncidentSeverity::High,
                mde_scope: MdeScopeBucket::All,
                active_unassigned_count: 2,
                oldest_active_unassigned_created_at: Some(finished_at - ChronoDuration::hours(10)),
                newest_active_unassigned_created_at: Some(finished_at - ChronoDuration::hours(2)),
                unresolved_count: 2,
                oldest_unresolved_created_at: Some(finished_at - ChronoDuration::hours(10)),
                newest_unresolved_created_at: Some(finished_at - ChronoDuration::hours(1)),
                resolved_count: 0,
                unknown_status_count: 0,
                corrupt_timestamp_count: 0,
            }],
            ..JudgedInputs::default()
        };
        assert!(!equal_subset_narrower_newest.consistent(finished_at));

        let proper_subset_narrower = JudgedInputs {
            listed: true,
            alerts_expanded: false,
            total_non_redirected: 2,
            buckets: vec![SeverityScopeSummary {
                severity: IncidentSeverity::High,
                mde_scope: MdeScopeBucket::All,
                active_unassigned_count: 1,
                oldest_active_unassigned_created_at: Some(finished_at - ChronoDuration::hours(2)),
                newest_active_unassigned_created_at: Some(finished_at - ChronoDuration::hours(2)),
                unresolved_count: 2,
                oldest_unresolved_created_at: Some(finished_at - ChronoDuration::hours(10)),
                newest_unresolved_created_at: Some(finished_at - ChronoDuration::hours(1)),
                resolved_count: 0,
                unknown_status_count: 0,
                corrupt_timestamp_count: 0,
            }],
            ..JudgedInputs::default()
        };
        assert!(proper_subset_narrower.consistent(finished_at));

        // JUDGE rejects tampered judged JSON and non-conforming settings.
        let valid_settings = configured_test_settings("high", "4", "24", None);
        for tampered in [
            &overflowed,
            &equal_subset_narrower_oldest,
            &equal_subset_narrower_newest,
        ] {
            let tampered_json = serde_json::to_value(tampered).unwrap();
            assert!(
                (JUDGE.judge)(&Judged {
                    settings: valid_settings.clone(),
                    judged: &tampered_json,
                    finished_at,
                })
                .is_none()
            );
        }
    }

    #[test]
    fn parameter_normalization_and_validation_enforced() {
        // Mixed-case severity normalizes to lowercase and conforms.
        let normalized = configured_test_settings(" HIGH ", "4", "24", Some(" TRUE "));
        assert!(normalized.conforms(PARAMETERS.parameters));
        let typed = Settings::from_test_settings(&normalized).unwrap();
        assert_eq!(typed.min_incident_severity, Some(IncidentSeverity::High));
        assert_eq!(typed.max_initial_response_hours, Some(4));
        assert_eq!(typed.max_resolution_hours, Some(24));
        assert!(typed.mde_only_incidents);

        // Unnormalized uppercase value fails conforms & from_test_settings.
        let unnormalized = TestSettings::new(vec![
            Setting {
                key: MIN_INCIDENT_SEVERITY.key.to_owned(),
                label: MIN_INCIDENT_SEVERITY.label.to_owned(),
                state: SettingState::Operator {
                    value: SettingValue::Label {
                        label: "HIGH".to_owned(),
                    },
                },
            },
            Setting {
                key: MAX_INITIAL_RESPONSE_HOURS.key.to_owned(),
                label: MAX_INITIAL_RESPONSE_HOURS.label.to_owned(),
                state: SettingState::Unset,
            },
            Setting {
                key: MAX_RESOLUTION_HOURS.key.to_owned(),
                label: MAX_RESOLUTION_HOURS.label.to_owned(),
                state: SettingState::Unset,
            },
            Setting {
                key: MDE_ONLY_INCIDENTS.key.to_owned(),
                label: MDE_ONLY_INCIDENTS.label.to_owned(),
                state: SettingState::Unset,
            },
        ]);
        assert!(!unnormalized.conforms(PARAMETERS.parameters));
        assert!(Settings::from_test_settings(&unnormalized).is_none());

        // Invalid values rejected by Parameter::accepts.
        assert!(!MIN_INCIDENT_SEVERITY.accepts(&SettingValue::Label {
            label: "critical".to_owned(),
        }));
        assert!(!MAX_INITIAL_RESPONSE_HOURS.accepts(&SettingValue::Label {
            label: "0".to_owned(),
        }));
        assert!(!MAX_RESOLUTION_HOURS.accepts(&SettingValue::Label {
            label: "1.5".to_owned(),
        }));
        assert!(!MDE_ONLY_INCIDENTS.accepts(&SettingValue::Label {
            label: "maybe".to_owned(),
        }));

        // Strictly read-only permission check and unbounded Control::Hours max.
        assert_eq!(RULE.permissions, &["SecurityIncident.Read.All"]);
        assert!(
            RULE.permissions
                .iter()
                .all(|perm| !perm.contains("ReadWrite"))
        );
        for entry in PARAMETER_INPUTS {
            if entry.input.control == Control::Hours {
                assert_eq!(entry.input.bounds, Some(Bounds { min: 1, max: None }));
            }
        }
    }

    #[test]
    fn deduplicates_case_insensitive_ids_and_prevents_observation_key_collisions() {
        let settings = configured_test_settings("high", "4", "24", None);

        // Later pagination update resolves an earlier breaching incident with different casing.
        let dedup_inputs = Inputs {
            observed_at: now(),
            incidents: vec![
                incident("INC-900", Some("high"), Some("active"), None, Some(30)),
                incident(
                    "inc-900",
                    Some("high"),
                    Some("resolved"),
                    Some("analyst@contoso.com"),
                    Some(30),
                ),
            ],
            incidents_error: None,
            alerts_expanded: false,
            missing_permissions: Vec::new(),
        };
        let (dedup_assessment, _, _) = verify_replay(&dedup_inputs, &settings, Outcome::Passed);
        assert_eq!(dedup_assessment.in_scope, 1);
        assert_eq!(dedup_assessment.resolved, 1);

        // Blank id colliding with literal "blank-0" still produces unique observation keys.
        let collision_inputs = Inputs {
            observed_at: now(),
            incidents: vec![
                incident("   ", Some("high"), Some("active"), None, Some(1)),
                incident("blank-0", Some("high"), Some("active"), None, Some(10)),
            ],
            incidents_error: None,
            alerts_expanded: false,
            missing_permissions: Vec::new(),
        };
        verify_replay(&collision_inputs, &settings, Outcome::Failed);
    }

    #[test]
    fn ac_5_sanitized_evidence_no_raw_payload_and_portable_trimming_under_64k() {
        let settings = configured_test_settings("high", "4", "24", None);
        let mut incidents = Vec::new();
        for index in 0..250 {
            let mut item = incident(
                &format!("inc-{index:04}"),
                Some("high"),
                Some(if index == 0 { "active" } else { "inProgress" }),
                if index == 0 {
                    None
                } else {
                    Some("soc@contoso.com")
                },
                Some(if index == 0 { 10 } else { 2 }),
            );
            item.display_name = Some(format!("Incident\t{index}\nwith\rcontrol"));
            incidents.push(item);
        }

        let inputs = Inputs {
            observed_at: now(),
            incidents,
            incidents_error: None,
            alerts_expanded: false,
            missing_permissions: Vec::new(),
        };
        let (assessment, check, receipt) = verify_replay(&inputs, &settings, Outcome::Failed);

        // Breaching incident is prioritized first and sanitized.
        assert_eq!(assessment.incidents[0].id, "inc-0000");
        assert_eq!(
            assessment.incidents[0].display_name.as_deref(),
            Some("Incident 0 with control")
        );
        assert!(
            !assessment.incidents[0]
                .display_name
                .as_deref()
                .unwrap()
                .chars()
                .any(char::is_control)
        );

        // Portable export stays within 64 KiB and includes incidents-not-listed notice.
        let bundle = portable::export(WORKSPACE, &check).unwrap();
        let bytes = serde_json::to_vec(&bundle).unwrap();
        assert!(bytes.len() <= portable::MAX_BYTES);
        assert!(
            check
                .observations()
                .iter()
                .any(|fact| fact.key == "incidents-not-listed")
        );

        // Serialized receipt contains required evidence fields and no raw alert payload fields.
        let receipt_json = serde_json::to_string(&receipt).unwrap();
        for expected_field in [
            "displayName",
            "severity",
            "status",
            "assignedTo",
            "classification",
            "determination",
            "createdDateTime",
            "lastUpdateDateTime",
            "incidentWebUrl",
        ] {
            assert!(
                receipt_json.contains(expected_field),
                "missing evidence field {expected_field}"
            );
        }
        for forbidden_field in [
            "\"recommendedActions\":",
            "\"comments\":",
            "\"evidence\":",
            "\"description\":",
            "\"clientSecret\":",
            "\"bearer\"",
        ] {
            assert!(
                !receipt_json.contains(forbidden_field),
                "forbidden field {forbidden_field} found in receipt"
            );
        }
    }

    #[test]
    fn unknown_future_expanded_service_source_fails_closed() {
        let s_mde = configured_test_settings("high", "4", "24", Some("true"));

        // Unrecognized future serviceSource under Prefer: include-unknown-enum-members must fail
        // closed as InsufficientEvidence instead of being ignored as NonMde.
        for unrecognized in [
            "microsoftDefenderForEndpointV2",
            "futureDefenderWorkload",
            "customSecurityProduct",
        ] {
            let mut inc = incident(
                "inc-future-src",
                Some("high"),
                Some("active"),
                None,
                Some(20),
            );
            inc.alert_service_sources = Some(vec![unrecognized.to_owned()]);
            let inputs = Inputs {
                observed_at: now(),
                incidents: vec![inc],
                incidents_error: None,
                alerts_expanded: true,
                missing_permissions: Vec::new(),
            };
            let (assessment, _, _) = verify_replay(&inputs, &s_mde, Outcome::InsufficientEvidence);
            assert_eq!(assessment.undecided, 1);
            assert_eq!(assessment.out_of_scope_non_mde, 0);
        }

        // Verified Microsoft Learn non-MDE serviceSource members are filtered out cleanly.
        let mut non_mde_incidents = Vec::new();
        for (index, source) in super::super::rules::KNOWN_NON_MDE_SERVICE_SOURCES
            .iter()
            .enumerate()
        {
            let mut inc = incident(
                &format!("inc-non-mde-{index}"),
                Some("high"),
                Some("active"),
                None,
                Some(30),
            );
            inc.alert_service_sources = Some(vec![(*source).to_owned()]);
            non_mde_incidents.push(inc);
        }
        let non_mde_inputs = Inputs {
            observed_at: now(),
            incidents: non_mde_incidents,
            incidents_error: None,
            alerts_expanded: true,
            missing_permissions: Vec::new(),
        };
        let (assessment, _, _) = verify_replay(&non_mde_inputs, &s_mde, Outcome::Passed);
        assert_eq!(assessment.out_of_scope_non_mde, 11);
        assert_eq!(assessment.in_scope, 0);
    }

    #[test]
    fn empty_expanded_alerts_and_next_link_fail_closed_under_mde_only() {
        let s_mde = configured_test_settings("high", "4", "24", Some("true"));

        // Empty expanded alerts (`alerts: []`) must fail closed as UnknownSource, never NonMde.
        let mut empty_alerts = incident(
            "inc-empty-alerts",
            Some("high"),
            Some("active"),
            None,
            Some(20),
        );
        empty_alerts.alert_service_sources = Some(Vec::new());
        let empty_inputs = Inputs {
            observed_at: now(),
            incidents: vec![empty_alerts],
            incidents_error: None,
            alerts_expanded: true,
            missing_permissions: Vec::new(),
        };
        let (empty_assessment, _, _) =
            verify_replay(&empty_inputs, &s_mde, Outcome::InsufficientEvidence);
        assert_eq!(empty_assessment.undecided, 1);
        assert_eq!(empty_assessment.out_of_scope_non_mde, 0);

        // Truncated expanded alerts (`alerts@odata.nextLink` present -> `alerts_truncated: true`)
        // with only non-MDE alerts on page 1 must fail closed as UnknownSource, never NonMde.
        let mut truncated = incident(
            "inc-truncated-alerts",
            Some("high"),
            Some("active"),
            None,
            Some(20),
        );
        truncated.alert_service_sources = Some(vec!["microsoftDefenderForOffice365".to_owned()]);
        truncated.alerts_truncated = true;
        let truncated_inputs = Inputs {
            observed_at: now(),
            incidents: vec![truncated],
            incidents_error: None,
            alerts_expanded: true,
            missing_permissions: Vec::new(),
        };
        let (truncated_assessment, _, _) =
            verify_replay(&truncated_inputs, &s_mde, Outcome::InsufficientEvidence);
        assert_eq!(truncated_assessment.undecided, 1);
        assert_eq!(truncated_assessment.out_of_scope_non_mde, 0);
    }

    #[test]
    fn truncated_expanded_alerts_with_confirmed_mde_alert_still_fails() {
        let s_mde = configured_test_settings("high", "4", "24", Some("true"));

        // Paginated `$expand=alerts` (`alerts_truncated: true`) that already includes a confirmed
        // MDE alert on page 1 must classify as Mde and fail on SLA breach rather than being masked
        // as InsufficientEvidence.
        let mut mixed_mde = incident(
            "inc-truncated-mde-mixed",
            Some("high"),
            Some("active"),
            None,
            Some(20),
        );
        mixed_mde.alert_service_sources = Some(vec![
            "microsoftDefenderForOffice365".to_owned(),
            "microsoftDefenderForEndpoint".to_owned(),
        ]);
        mixed_mde.alerts_truncated = true;
        let mixed_inputs = Inputs {
            observed_at: now(),
            incidents: vec![mixed_mde],
            incidents_error: None,
            alerts_expanded: true,
            missing_permissions: Vec::new(),
        };
        let (mixed_assessment, _, _) = verify_replay(&mixed_inputs, &s_mde, Outcome::Failed);
        assert_eq!(mixed_assessment.breaching_incidents, 1);
        assert_eq!(mixed_assessment.undecided, 0);
        assert_eq!(mixed_assessment.out_of_scope_non_mde, 0);

        // Single confirmed MDE alert on page 1 with `alerts_truncated: true` must also fail and
        // pass portable judged replay.
        let mut single_mde = incident(
            "inc-truncated-mde-only",
            Some("high"),
            Some("active"),
            None,
            Some(20),
        );
        single_mde.alert_service_sources = Some(vec!["microsoftDefenderForEndpoint".to_owned()]);
        single_mde.alerts_truncated = true;
        let single_inputs = Inputs {
            observed_at: now(),
            incidents: vec![single_mde],
            incidents_error: None,
            alerts_expanded: true,
            missing_permissions: Vec::new(),
        };
        let (single_assessment, _, _) = verify_replay(&single_inputs, &s_mde, Outcome::Failed);
        assert_eq!(single_assessment.breaching_incidents, 1);
        assert_eq!(single_assessment.undecided, 0);
        assert_eq!(single_assessment.out_of_scope_non_mde, 0);
    }

    #[test]
    fn security_incident_rejects_unknown_free_text_fields() {
        for forbidden in [
            "description",
            "comments",
            "evidence",
            "recommendedActions",
            "alerts",
            "accessToken",
            "clientSecret",
        ] {
            let payload = serde_json::json!({
                "id": "inc-deny-unknown",
                forbidden: "sensitive free-text payload"
            });
            assert!(
                serde_json::from_value::<SecurityIncident>(payload).is_err(),
                "SecurityIncident must reject unknown field `{forbidden}`"
            );
        }

        // Legacy JSON omitting `alertsTruncated` still deserializes cleanly with false default.
        let legacy = serde_json::json!({
            "id": "inc-legacy",
            "severity": "high",
            "status": "active"
        });
        let parsed: SecurityIncident =
            serde_json::from_value(legacy).expect("legacy SecurityIncident must deserialize");
        assert!(!parsed.alerts_truncated);
    }
}
