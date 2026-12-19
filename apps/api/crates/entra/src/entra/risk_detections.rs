//! Microsoft Entra ID Protection risk detections timely triage rule (`IAN-523`):
//! `microsoft-entra-id-risk-detections-triaged` (`IdentityRiskEvent.Read.All`, Microsoft Entra ID P2).
//!
//! Pure evaluation over one collected [`Snapshot`] and the workspace's resolved
//! [`IdentityProtectionSettings`]. Each result records its settings and judged inputs (including
//! collection read time) so offline replay verifies the exact recorded outcome without calling
//! Microsoft Graph.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;

use super::{
    Config,
    collect::{RiskDetection, RiskLevel, RiskState, Snapshot},
    constants::{ENTRA_ID_P2_LICENCE, IDENTITY_RISK_EVENT_READ},
    m365::{
        OmittedNotice, age_exceeds_seconds, fit_observations, obs, setting_missing_obs,
        with_normalized,
    },
    source::SourceError,
};
use crate::{
    connector_contract::{
        CheckResult, Collection, CollectionRun, Coverage, CoverageReason, CoverageState,
        Observation, Outcome, Provider, RuleIdentity, Target,
        catalog::{CatalogRule, RuleVersion},
        portable::{Judge, Judged},
        settle,
    },
    test_settings::{
        self, Bounds, Control, Kind, Parameter, ParameterInput, RuleParameterInput, RuleParameters,
        Settings, Value as SettingValue,
    },
};

const COLLECTOR_VERSION: &str = "microsoft-graph-collector@1";

pub const RISK_DETECTIONS_TRIAGED: RuleIdentity = RuleIdentity {
    id: "microsoft-entra-id-risk-detections-triaged",
    version: "microsoft-entra-id-risk-detections-triaged@1",
    provider: Provider::Entra,
    permissions: &[IDENTITY_RISK_EVENT_READ],
    check_prefix: "microsoft-entra-id-risk-detections-triaged",
    record_addressed: true,
    title: "Entra ID Protection risk detections triaged within SLA",
    statement: "Active Microsoft Entra ID Protection risk detections at or above the configured risk level are triaged within the workspace's configured SLA hours.",
};

pub const IDENTITY_PROTECTION_RULES: [RuleIdentity; 1] = [RISK_DETECTIONS_TRIAGED];

pub const CATALOG_RISK_DETECTIONS_TRIAGED: CatalogRule = CatalogRule {
    rule: RISK_DETECTIONS_TRIAGED,
    resource_scope: "Microsoft Entra ID Protection risk detections reported by Microsoft Graph GET /v1.0/identityProtection/riskDetections?$top=500 across the connected tenant.",
    how_to_fix: "Investigate and triage overdue atRisk detections in Microsoft Entra ID Protection (confirm compromised, confirm safe, dismiss, or remediate), grant IdentityRiskEvent.Read.All on a tenant licensed for Microsoft Entra ID P2, and configure minimum risk level and triage SLA hours in this test's Settings section.",
    versions: &[RuleVersion {
        version: RISK_DETECTIONS_TRIAGED.version,
        why_it_matters: None,
        checks: "Checks that Microsoft Entra ID Protection risk detections at or above the configured minimum risk level are triaged within SLA. Reads GET /v1.0/identityProtection/riskDetections?$top=500 (following @odata.nextLink to the last page with Prefer: include-unknown-enum-members and honoring HTTP 429 Retry-After) and compares each atRisk detection's detectedDateTime against the collection read time and the configured SLA hours for its riskLevel.",
        passes_when: "Risk detections were read to the last page, minimum risk level and SLA hours for every in-scope risk level are set, no detection has a hidden, unknownFutureValue, or missing riskLevel, every detection has a parseable non-future detectedDateTime, no detection has an unclassified riskState or an atRisk detection with riskLevel=none, and either Microsoft returned no risk detections or zero atRisk detections at or above min_risk_level exceed their level's triage SLA.",
        fails_when: "No observed detection has a hidden, unknownFutureValue, or missing riskLevel, minimum risk level and SLA hours for every in-scope risk level are set, and at least one observed atRisk detection at or above min_risk_level is older than its riskLevel's configured triage SLA in hours (including on partial pagination).",
        insufficient_when: "IdentityRiskEvent.Read.All was not granted or the tenant lacks Microsoft Entra ID P2 (403/404), any returned detection has a hidden, unknownFutureValue, or missing riskLevel (Microsoft Entra ID P2 is needed), the access token was rejected or expired (401), HTTP 429 exceeded the retry budget or deadline, @odata.nextLink pagination stopped before the last page without observing an overdue detection, any detection had a missing, unparseable, or future detectedDateTime, any detection had an unknown or missing riskState or an atRisk detection had riskLevel=none, or required operator SLA settings are unset.",
    }],
};

pub const IDENTITY_PROTECTION_CATALOG: [CatalogRule; 1] = [CATALOG_RISK_DETECTIONS_TRIAGED];

pub const MIN_RISK_LEVEL_OPTIONS: &[&str] = &["high", "medium", "low"];

/// Validates one `min_risk_level` operator choice (ASCII case-insensitive).
pub fn valid_min_risk_level(value: &str) -> bool {
    let trimmed = value.trim();
    MIN_RISK_LEVEL_OPTIONS
        .iter()
        .any(|option| option.eq_ignore_ascii_case(trimmed))
}

/// Minimum risk level included in the triage SLA check. Starts unset because ISM-1228 states no
/// universal threshold.
pub const MIN_RISK_LEVEL: Parameter = Parameter {
    key: "min_risk_level",
    label: "Minimum risk level",
    description: "Lowest Microsoft Entra ID Protection riskLevel (high, medium, or low) included in the triage SLA check.",
    kind: Kind::Label,
    default: None,
    valid_name: valid_min_risk_level,
    name_hint: "high, medium, or low",
    ignore_case: true,
};

/// Triage SLA in whole hours for `high` risk detections. Starts unset (`ISM_1228_TRIAGE_SLA_HOURS == None`).
pub const HIGH_RISK_SLA_HOURS: Parameter = Parameter {
    key: "high_risk_sla_hours",
    label: "High-risk triage SLA",
    description: "Maximum age in whole hours an unresolved high-risk detection may remain in atRisk state before failing the triage SLA.",
    kind: Kind::Label,
    default: None,
    valid_name: test_settings::valid_positive_hours,
    name_hint: "positive whole hours (for example 24)",
    ignore_case: false,
};

/// Triage SLA in whole hours for `medium` risk detections. Starts unset (`ISM_1228_TRIAGE_SLA_HOURS == None`).
pub const MEDIUM_RISK_SLA_HOURS: Parameter = Parameter {
    key: "medium_risk_sla_hours",
    label: "Medium-risk triage SLA",
    description: "Maximum age in whole hours an unresolved medium-risk detection may remain in atRisk state before failing the triage SLA (required when minimum risk level is medium or low).",
    kind: Kind::Label,
    default: None,
    valid_name: test_settings::valid_positive_hours,
    name_hint: "positive whole hours (for example 72)",
    ignore_case: false,
};

/// Triage SLA in whole hours for `low` risk detections. Starts unset (`ISM_1228_TRIAGE_SLA_HOURS == None`).
pub const LOW_RISK_SLA_HOURS: Parameter = Parameter {
    key: "low_risk_sla_hours",
    label: "Low-risk triage SLA",
    description: "Maximum age in whole hours an unresolved low-risk detection may remain in atRisk state before failing the triage SLA (required when minimum risk level is low).",
    kind: Kind::Label,
    default: None,
    valid_name: test_settings::valid_positive_hours,
    name_hint: "positive whole hours (for example 168)",
    ignore_case: false,
};

pub const IDENTITY_PROTECTION_PARAMETERS: [RuleParameters; 1] = [RuleParameters {
    rule_id: RISK_DETECTIONS_TRIAGED.id,
    parameters: &[
        MIN_RISK_LEVEL,
        HIGH_RISK_SLA_HOURS,
        MEDIUM_RISK_SLA_HOURS,
        LOW_RISK_SLA_HOURS,
    ],
}];

pub const IDENTITY_PROTECTION_PARAMETER_INPUTS: &[RuleParameterInput] = &[
    RuleParameterInput {
        rule_id: RISK_DETECTIONS_TRIAGED.id,
        key: MIN_RISK_LEVEL.key,
        input: ParameterInput {
            control: Control::Choice,
            bounds: None,
            options: MIN_RISK_LEVEL_OPTIONS,
        },
    },
    RuleParameterInput {
        rule_id: RISK_DETECTIONS_TRIAGED.id,
        key: HIGH_RISK_SLA_HOURS.key,
        input: ParameterInput {
            control: Control::Hours,
            bounds: Some(Bounds {
                min: 1,
                max: Some(u32::MAX),
            }),
            options: &[],
        },
    },
    RuleParameterInput {
        rule_id: RISK_DETECTIONS_TRIAGED.id,
        key: MEDIUM_RISK_SLA_HOURS.key,
        input: ParameterInput {
            control: Control::Hours,
            bounds: Some(Bounds {
                min: 1,
                max: Some(u32::MAX),
            }),
            options: &[],
        },
    },
    RuleParameterInput {
        rule_id: RISK_DETECTIONS_TRIAGED.id,
        key: LOW_RISK_SLA_HOURS.key,
        input: ParameterInput {
            control: Control::Hours,
            bounds: Some(Bounds {
                min: 1,
                max: Some(u32::MAX),
            }),
            options: &[],
        },
    },
];

pub const IDENTITY_PROTECTION_JUDGES: [Judge; 1] = [Judge {
    rule_id: RISK_DETECTIONS_TRIAGED.id,
    rule_version: RISK_DETECTIONS_TRIAGED.version,
    judge: judge_risk_detections,
}];

/// Resolved operator settings for Microsoft Entra ID Protection rules during one Entra ID run.
#[derive(Clone, Debug)]
pub struct IdentityProtectionSettings {
    pub risk_detections_triaged: Settings,
}

impl IdentityProtectionSettings {
    /// All parameters unset, as in a workspace that has not configured Identity Protection settings yet.
    pub fn defaults() -> Self {
        Self {
            risk_detections_triaged: Settings::defaults(
                IDENTITY_PROTECTION_PARAMETERS[0].parameters,
            ),
        }
    }

    /// Loads current stored test settings for Microsoft Entra ID Protection rules.
    pub async fn resolve(
        connection: &mut PgConnection,
        workspace: &str,
    ) -> Result<Self, sqlx::Error> {
        Ok(Self {
            risk_detections_triaged: test_settings::resolve(
                &mut *connection,
                workspace,
                &IDENTITY_PROTECTION_PARAMETERS[0],
            )
            .await?,
        })
    }

    pub fn with_min_risk_level(mut self, level: &str) -> Self {
        self.risk_detections_triaged = with_normalized(
            self.risk_detections_triaged,
            &MIN_RISK_LEVEL,
            SettingValue::Label {
                label: level.to_owned(),
            },
        );
        self
    }

    pub fn with_high_risk_sla_hours(mut self, hours: u32) -> Self {
        self.risk_detections_triaged = with_normalized(
            self.risk_detections_triaged,
            &HIGH_RISK_SLA_HOURS,
            SettingValue::Label {
                label: hours.to_string(),
            },
        );
        self
    }

    pub fn with_medium_risk_sla_hours(mut self, hours: u32) -> Self {
        self.risk_detections_triaged = with_normalized(
            self.risk_detections_triaged,
            &MEDIUM_RISK_SLA_HOURS,
            SettingValue::Label {
                label: hours.to_string(),
            },
        );
        self
    }

    pub fn with_low_risk_sla_hours(mut self, hours: u32) -> Self {
        self.risk_detections_triaged = with_normalized(
            self.risk_detections_triaged,
            &LOW_RISK_SLA_HOURS,
            SettingValue::Label {
                label: hours.to_string(),
            },
        );
        self
    }

    pub fn with_risk_detection_slas(
        mut self,
        min_risk_level: &str,
        high_hours: u32,
        medium_hours: Option<u32>,
        low_hours: Option<u32>,
    ) -> Self {
        self = self
            .with_min_risk_level(min_risk_level)
            .with_high_risk_sla_hours(high_hours);
        if let Some(hours) = medium_hours {
            self = self.with_medium_risk_sla_hours(hours);
        }
        if let Some(hours) = low_hours {
            self = self.with_low_risk_sla_hours(hours);
        }
        self
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MinRiskLevel {
    High,
    Medium,
    Low,
}

impl MinRiskLevel {
    fn as_str(self) -> &'static str {
        match self {
            Self::High => "high",
            Self::Medium => "medium",
            Self::Low => "low",
        }
    }
}

fn is_canonical_risk_level(value: &str) -> bool {
    matches!(value, "high" | "medium" | "low")
}

fn parse_min_risk_level(settings: &Settings) -> Option<MinRiskLevel> {
    let label = settings.label(MIN_RISK_LEVEL.key)?;
    let trimmed = label.trim();
    if trimmed.eq_ignore_ascii_case("high") {
        Some(MinRiskLevel::High)
    } else if trimmed.eq_ignore_ascii_case("medium") {
        Some(MinRiskLevel::Medium)
    } else if trimmed.eq_ignore_ascii_case("low") {
        Some(MinRiskLevel::Low)
    } else {
        None
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ResolvedSlaPolicy {
    min_level: MinRiskLevel,
    high_hours: u32,
    medium_hours: Option<u32>,
    low_hours: Option<u32>,
}

impl ResolvedSlaPolicy {
    fn sla_for_level(self, level: &str) -> Option<u32> {
        match level {
            "high" => Some(self.high_hours),
            "medium" => match self.min_level {
                MinRiskLevel::High => None,
                MinRiskLevel::Medium | MinRiskLevel::Low => self.medium_hours,
            },
            "low" => match self.min_level {
                MinRiskLevel::High | MinRiskLevel::Medium => None,
                MinRiskLevel::Low => self.low_hours,
            },
            _ => None,
        }
    }

    fn describe(self) -> String {
        match self.min_level {
            MinRiskLevel::High => format!("min_risk_level=high (high={}h)", self.high_hours),
            MinRiskLevel::Medium => format!(
                "min_risk_level=medium (high={}h, medium={}h)",
                self.high_hours,
                self.medium_hours.unwrap_or_default()
            ),
            MinRiskLevel::Low => format!(
                "min_risk_level=low (high={}h, medium={}h, low={}h)",
                self.high_hours,
                self.medium_hours.unwrap_or_default(),
                self.low_hours.unwrap_or_default()
            ),
        }
    }
}

fn resolve_sla_policy(settings: &Settings) -> Result<ResolvedSlaPolicy, Vec<&'static Parameter>> {
    let min_level = parse_min_risk_level(settings);
    let high_hours = test_settings::parse_hours_setting(settings, HIGH_RISK_SLA_HOURS.key);
    let medium_hours = test_settings::parse_hours_setting(settings, MEDIUM_RISK_SLA_HOURS.key);
    let low_hours = test_settings::parse_hours_setting(settings, LOW_RISK_SLA_HOURS.key);

    let mut missing = Vec::new();
    match min_level {
        None => {
            missing.push(&MIN_RISK_LEVEL);
            if high_hours.is_none() {
                missing.push(&HIGH_RISK_SLA_HOURS);
            }
            Err(missing)
        }
        Some(MinRiskLevel::High) => match high_hours {
            Some(high) => Ok(ResolvedSlaPolicy {
                min_level: MinRiskLevel::High,
                high_hours: high,
                medium_hours,
                low_hours,
            }),
            None => Err(vec![&HIGH_RISK_SLA_HOURS]),
        },
        Some(MinRiskLevel::Medium) => {
            if high_hours.is_none() {
                missing.push(&HIGH_RISK_SLA_HOURS);
            }
            if medium_hours.is_none() {
                missing.push(&MEDIUM_RISK_SLA_HOURS);
            }
            if let (Some(high), Some(medium)) = (high_hours, medium_hours) {
                Ok(ResolvedSlaPolicy {
                    min_level: MinRiskLevel::Medium,
                    high_hours: high,
                    medium_hours: Some(medium),
                    low_hours,
                })
            } else {
                Err(missing)
            }
        }
        Some(MinRiskLevel::Low) => {
            if high_hours.is_none() {
                missing.push(&HIGH_RISK_SLA_HOURS);
            }
            if medium_hours.is_none() {
                missing.push(&MEDIUM_RISK_SLA_HOURS);
            }
            if low_hours.is_none() {
                missing.push(&LOW_RISK_SLA_HOURS);
            }
            if let (Some(high), Some(medium), Some(low)) = (high_hours, medium_hours, low_hours) {
                Ok(ResolvedSlaPolicy {
                    min_level: MinRiskLevel::Low,
                    high_hours: high,
                    medium_hours: Some(medium),
                    low_hours: Some(low),
                })
            } else {
                Err(missing)
            }
        }
    }
}

/// Formats `(read_at - detected_at)` in whole hours (or hundredths when fractional) using checked
/// integer arithmetic.
fn format_age_hours(detected_at: DateTime<Utc>, read_at: DateTime<Utc>) -> String {
    let delta = read_at.signed_duration_since(detected_at);
    let Ok(secs) = u128::try_from(delta.num_seconds()) else {
        return "0".to_owned();
    };
    let whole = secs / 3_600;
    let rem = secs % 3_600;
    if rem == 0 && delta.subsec_nanos() == 0 {
        return whole.to_string();
    }
    let hundredths = ((rem * 100) / 3_600).clamp(1, 99);
    format!("{whole}.{hundredths:02}")
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RiskLevelSummary {
    risk_level: String,
    at_risk_count: usize,
    oldest_at_risk_detected_at: DateTime<Utc>,
    newest_at_risk_detected_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RiskDetectionsInputs {
    listed: bool,
    read_at: DateTime<Utc>,
    total_detections: usize,
    triaged_or_closed_detections: usize,
    #[serde(default)]
    p2_required_risk_level_detections: usize,
    unclassified_detections: usize,
    corrupt_timestamp_detections: usize,
    at_risk_by_level: Vec<RiskLevelSummary>,
}

impl RiskDetectionsInputs {
    fn consistent(&self, finished_at: DateTime<Utc>) -> bool {
        if self.read_at > finished_at {
            return false;
        }
        let entries_valid = self.at_risk_by_level.iter().all(|entry| {
            is_canonical_risk_level(&entry.risk_level)
                && entry.at_risk_count > 0
                && entry.oldest_at_risk_detected_at <= entry.newest_at_risk_detected_at
                && (entry.at_risk_count > 1
                    || entry.oldest_at_risk_detected_at == entry.newest_at_risk_detected_at)
                && entry.newest_at_risk_detected_at <= self.read_at
        });
        let strictly_sorted = self
            .at_risk_by_level
            .windows(2)
            .all(|pair| pair[0].risk_level < pair[1].risk_level);
        if !entries_valid || !strictly_sorted {
            return false;
        }
        let mut sum = Some(0usize);
        sum = sum.and_then(|acc| acc.checked_add(self.triaged_or_closed_detections));
        sum = sum.and_then(|acc| acc.checked_add(self.p2_required_risk_level_detections));
        sum = sum.and_then(|acc| acc.checked_add(self.unclassified_detections));
        sum = sum.and_then(|acc| acc.checked_add(self.corrupt_timestamp_detections));
        for entry in &self.at_risk_by_level {
            sum = sum.and_then(|acc| acc.checked_add(entry.at_risk_count));
        }
        sum == Some(self.total_detections)
    }
}

fn risk_detections_outcome(inputs: &RiskDetectionsInputs, settings: &Settings) -> Outcome {
    if inputs.p2_required_risk_level_detections > 0 {
        return Outcome::InsufficientEvidence;
    }
    let Ok(policy) = resolve_sla_policy(settings) else {
        return Outcome::InsufficientEvidence;
    };
    let any_overdue = inputs.at_risk_by_level.iter().any(|summary| {
        let Some(sla_hours) = policy.sla_for_level(&summary.risk_level) else {
            return false;
        };
        let Some(limit_secs) = u128::from(sla_hours).checked_mul(3_600) else {
            return false;
        };
        age_exceeds_seconds(
            summary.oldest_at_risk_detected_at,
            inputs.read_at,
            limit_secs,
        )
    });
    if any_overdue {
        Outcome::Failed
    } else if !inputs.listed
        || inputs.unclassified_detections > 0
        || inputs.corrupt_timestamp_detections > 0
    {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    }
}

fn judge_risk_detections(judged: &Judged<'_>) -> Option<Outcome> {
    if !judged
        .settings
        .conforms(IDENTITY_PROTECTION_PARAMETERS[0].parameters)
    {
        return None;
    }
    let inputs = serde_json::from_value::<RiskDetectionsInputs>(judged.judged.clone())
        .ok()
        .filter(|inputs| inputs.consistent(judged.finished_at))?;
    Some(risk_detections_outcome(&inputs, &judged.settings))
}

enum DetectionBucket {
    TriagedOrClosed,
    P2RequiredRiskLevel,
    Unclassified,
    CorruptTimestamp,
    AtRisk(&'static str, DateTime<Utc>),
}

fn classify_risk_detection(detection: &RiskDetection, read_at: DateTime<Utc>) -> DetectionBucket {
    // Validate riskLevel first across EVERY detection (regardless of riskState or detectedDateTime)
    // so hidden, unknownFutureValue, or missing riskLevel marks the check not assessed because
    // Microsoft Entra ID P2 is needed.
    if matches!(
        detection.risk_level,
        None | Some(RiskLevel::Hidden | RiskLevel::UnknownFutureValue)
    ) {
        return DetectionBucket::P2RequiredRiskLevel;
    }
    // Validate detectedDateTime for EVERY remaining detection so a missing, unparseable, or future
    // detectedDateTime never produces a pass.
    let valid_detected_at = if detection.detected_at_unparseable {
        None
    } else {
        detection.detected_at.filter(|ts| *ts <= read_at)
    };
    let Some(detected_at) = valid_detected_at else {
        return DetectionBucket::CorruptTimestamp;
    };
    match detection.risk_state {
        Some(
            RiskState::ConfirmedCompromised
            | RiskState::Dismissed
            | RiskState::Remediated
            | RiskState::ConfirmedSafe
            | RiskState::None,
        ) => DetectionBucket::TriagedOrClosed,
        Some(RiskState::AtRisk) => match detection
            .risk_level
            .and_then(RiskLevel::canonical_triage_str)
        {
            Some(level) => DetectionBucket::AtRisk(level, detected_at),
            None => DetectionBucket::Unclassified,
        },
        Some(RiskState::UnknownFutureValue) | None => DetectionBucket::Unclassified,
    }
}

fn add_gap(coverage: Coverage, observed: bool, error: SourceError) -> Coverage {
    match error {
        SourceError::Refused => coverage
            .and(observed, CoverageReason::MissingPermission)
            .and(observed, CoverageReason::OutOfLicence),
        SourceError::NotFound => coverage.and(observed, CoverageReason::OutOfLicence),
        SourceError::Unauthorized
        | SourceError::NoToken
        | SourceError::Unavailable
        | SourceError::ResponseTooLarge => {
            coverage.and(observed, CoverageReason::SourceUnavailable)
        }
        SourceError::RateLimited => coverage.and(observed, CoverageReason::RateLimit),
        SourceError::PaginationGap => coverage.and(observed, CoverageReason::PaginationGap),
    }
}

fn read_error_text(error: SourceError) -> String {
    match error {
        SourceError::Refused => format!(
            "Not observed: Microsoft Graph refused the request (403 or licence refusal). Requires {IDENTITY_RISK_EVENT_READ} and {ENTRA_ID_P2_LICENCE}."
        ),
        SourceError::NotFound => format!(
            "Not observed: Microsoft Graph returned 404 Not Found. Microsoft Entra ID Protection ({ENTRA_ID_P2_LICENCE}) is not provisioned or not licensed for this tenant."
        ),
        SourceError::Unauthorized => {
            "Not observed: Microsoft Graph rejected the access token as expired or invalid (401)."
                .to_owned()
        }
        SourceError::NoToken => {
            "Not observed: the app registration had no token, so Microsoft Graph was not asked."
                .to_owned()
        }
        SourceError::RateLimited => {
            "Not observed: Microsoft Graph rate-limited the request (429) beyond the retry budget."
                .to_owned()
        }
        SourceError::PaginationGap => {
            "Not observed in full: Microsoft Graph @odata.nextLink pagination stopped before the last page."
                .to_owned()
        }
        SourceError::Unavailable => {
            "Not observed: Microsoft Graph could not be read in full or returned an unexpected payload."
                .to_owned()
        }
        SourceError::ResponseTooLarge => format!(
            "Not observed: {}",
            open_compliance_core::connector_response_limit::RESPONSE_TOO_LARGE_REASON
        ),
    }
}

/// Evaluates `microsoft-entra-id-risk-detections-triaged` over one tenant snapshot and resolved
/// workspace settings.
pub fn evaluate_risk_detections(
    snapshot: &Snapshot,
    config: &Config,
    settings: &Settings,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
) -> CheckResult {
    let read_at = snapshot.risk_detections.observed_at.min(finished_at);
    let (mut coverage, listed, raw_detections) = match &snapshot.risk_detections.value {
        Ok(detections) => (Coverage::complete(), true, detections.as_slice()),
        Err(error) => {
            let observed = !snapshot.risk_detections_unfinished.is_empty();
            (
                add_gap(Coverage::complete(), observed, *error),
                false,
                snapshot.risk_detections_unfinished.as_slice(),
            )
        }
    };

    // Deduplicate defensively by lowercase ID so buckets and observation keys are unique even on
    // hand-constructed snapshots.
    let mut seen_ids = BTreeSet::new();
    let mut detections: Vec<&RiskDetection> = Vec::with_capacity(raw_detections.len());
    for detection in raw_detections {
        if seen_ids.insert(detection.id.to_ascii_lowercase()) {
            detections.push(detection);
        }
    }

    let mut triaged_or_closed_detections = 0usize;
    let mut p2_required_risk_level_detections = 0usize;
    let mut unclassified_detections = 0usize;
    let mut corrupt_timestamp_detections = 0usize;
    let mut at_risk_map: BTreeMap<&'static str, RiskLevelSummary> = BTreeMap::new();

    for detection in &detections {
        match classify_risk_detection(detection, read_at) {
            DetectionBucket::TriagedOrClosed => {
                triaged_or_closed_detections = triaged_or_closed_detections.saturating_add(1);
            }
            DetectionBucket::P2RequiredRiskLevel => {
                p2_required_risk_level_detections =
                    p2_required_risk_level_detections.saturating_add(1);
            }
            DetectionBucket::Unclassified => {
                unclassified_detections = unclassified_detections.saturating_add(1);
            }
            DetectionBucket::CorruptTimestamp => {
                corrupt_timestamp_detections = corrupt_timestamp_detections.saturating_add(1);
            }
            DetectionBucket::AtRisk(level, detected_at) => {
                at_risk_map
                    .entry(level)
                    .and_modify(|summary| {
                        summary.at_risk_count = summary.at_risk_count.saturating_add(1);
                        if detected_at < summary.oldest_at_risk_detected_at {
                            summary.oldest_at_risk_detected_at = detected_at;
                        }
                        if detected_at > summary.newest_at_risk_detected_at {
                            summary.newest_at_risk_detected_at = detected_at;
                        }
                    })
                    .or_insert(RiskLevelSummary {
                        risk_level: level.to_owned(),
                        at_risk_count: 1,
                        oldest_at_risk_detected_at: detected_at,
                        newest_at_risk_detected_at: detected_at,
                    });
            }
        }
    }

    let inputs = RiskDetectionsInputs {
        listed,
        read_at,
        total_detections: detections.len(),
        triaged_or_closed_detections,
        p2_required_risk_level_detections,
        unclassified_detections,
        corrupt_timestamp_detections,
        at_risk_by_level: at_risk_map.into_values().collect(),
    };

    if inputs.p2_required_risk_level_detections > 0 {
        coverage = coverage.and(false, CoverageReason::OutOfLicence);
    }

    let evaluated = risk_detections_outcome(&inputs, settings);
    let settled = settle(&coverage, evaluated);

    let mut fixed_facts = vec![obs(
        "endpoint:identity-protection-risk-detections",
        "Entra ID Protection risk detections endpoint",
        match &snapshot.risk_detections.value {
            Ok(_) if detections.is_empty() => format!(
                "Read GET /v1.0/identityProtection/riskDetections?$top=500 for tenant {} using {IDENTITY_RISK_EVENT_READ} (0 detections returned; Microsoft Graph returned no risk detections, read at {}).",
                config.tenant_id,
                read_at.to_rfc3339()
            ),
            Ok(_) => format!(
                "Read GET /v1.0/identityProtection/riskDetections?$top=500 for tenant {} using {IDENTITY_RISK_EVENT_READ} ({} detection(s) returned, read at {}).",
                config.tenant_id,
                detections.len(),
                read_at.to_rfc3339()
            ),
            Err(error) => {
                let partial_note = if detections.is_empty() {
                    String::new()
                } else {
                    format!(
                        " Evaluated {} detection(s) read before the gap.",
                        detections.len()
                    )
                };
                format!(
                    "Tenant {}: {}{partial_note}",
                    config.tenant_id,
                    read_error_text(*error)
                )
            }
        },
        read_at,
        finished_at,
    )];

    let mut blocking_settings: Vec<&'static str> = Vec::new();
    let policy_result = resolve_sla_policy(settings);
    if let Err(missing_params) = &policy_result
        && inputs.p2_required_risk_level_detections == 0
        && coverage.state() != CoverageState::Unknown
        && settled == Outcome::InsufficientEvidence
        && !missing_params.is_empty()
    {
        coverage = coverage.and(true, CoverageReason::SettingNotSet);
        for parameter in missing_params {
            blocking_settings.push(parameter.key);
            fixed_facts.push(setting_missing_obs(parameter, finished_at));
        }
    }

    let mut overdue_entries: Vec<(DateTime<Utc>, &RiskDetection, &'static str, u32)> = Vec::new();
    let mut unverified_entries: Vec<(u8, &RiskDetection, &'static str)> = Vec::new();

    if listed || !detections.is_empty() {
        let count_for = |level: &str| {
            inputs
                .at_risk_by_level
                .iter()
                .find(|entry| entry.risk_level == level)
                .map_or(0, |entry| entry.at_risk_count)
        };
        let p2_note = if inputs.p2_required_risk_level_detections > 0 {
            format!(
                "; hidden/unknown/missing riskLevel ({ENTRA_ID_P2_LICENCE} needed): {}",
                inputs.p2_required_risk_level_detections
            )
        } else {
            "; hidden/unknown/missing riskLevel: 0".to_owned()
        };
        fixed_facts.push(obs(
            "summary:risk-detections",
            "Risk detection counts",
            format!(
                "Total detections: {}; atRisk: high={}, medium={}, low={}; triaged/closed: {}{p2_note}; unclassified: {}; corrupt or missing detectedDateTime: {}; listing complete: {}; readTime={}.",
                inputs.total_detections,
                count_for("high"),
                count_for("medium"),
                count_for("low"),
                inputs.triaged_or_closed_detections,
                inputs.unclassified_detections,
                inputs.corrupt_timestamp_detections,
                inputs.listed,
                read_at.to_rfc3339()
            ),
            read_at,
            finished_at,
        ));

        for &detection in &detections {
            match classify_risk_detection(detection, read_at) {
                DetectionBucket::AtRisk(level, detected_at) => {
                    if inputs.p2_required_risk_level_detections == 0
                        && let Ok(policy) = &policy_result
                        && let Some(sla_hours) = policy.sla_for_level(level)
                        && let Some(limit_secs) = u128::from(sla_hours).checked_mul(3_600)
                        && age_exceeds_seconds(detected_at, read_at, limit_secs)
                    {
                        overdue_entries.push((detected_at, detection, level, sla_hours));
                    }
                }
                DetectionBucket::P2RequiredRiskLevel => {
                    unverified_entries.push((
                        0,
                        detection,
                        "hidden, unknownFutureValue, or missing riskLevel; Microsoft Entra ID P2 is needed",
                    ));
                }
                DetectionBucket::CorruptTimestamp => {
                    unverified_entries.push((
                        1,
                        detection,
                        "missing, unparseable, or future detectedDateTime",
                    ));
                }
                DetectionBucket::Unclassified => {
                    unverified_entries.push((
                        1,
                        detection,
                        "unrecognized or missing riskState, or atRisk detection with riskLevel=none",
                    ));
                }
                DetectionBucket::TriagedOrClosed => {}
            }
        }

        let eval_detail = if inputs.p2_required_risk_level_detections > 0 {
            format!(
                "Not assessed: {} risk detection(s) returned hidden, unknownFutureValue, or missing riskLevel; {ENTRA_ID_P2_LICENCE} is needed to evaluate risk detections.",
                inputs.p2_required_risk_level_detections
            )
        } else {
            match &policy_result {
                Ok(policy) => {
                    if !overdue_entries.is_empty() {
                        format!(
                            "Failed: {} atRisk detection(s) at or above {} exceed the configured triage SLA ({}).",
                            overdue_entries.len(),
                            policy.min_level.as_str(),
                            policy.describe()
                        )
                    } else if !inputs.listed {
                        "Insufficient evidence: risk detection pagination stopped before the last page and no observed in-scope detection exceeded the triage SLA.".to_owned()
                    } else if inputs.unclassified_detections > 0
                        || inputs.corrupt_timestamp_detections > 0
                    {
                        format!(
                            "Insufficient evidence: {} unclassified detection(s) and {} detection(s) with missing, unparseable, or future detectedDateTime prevent verifying full risk detection triage compliance.",
                            inputs.unclassified_detections, inputs.corrupt_timestamp_detections
                        )
                    } else if inputs.total_detections == 0 {
                        format!(
                            "Passed: Microsoft Graph returned no risk detections (0 detections returned) under the configured triage SLA ({}).",
                            policy.describe()
                        )
                    } else {
                        format!(
                            "Passed: zero atRisk detections at or above {} exceed the configured triage SLA ({}).",
                            policy.min_level.as_str(),
                            policy.describe()
                        )
                    }
                }
                Err(_) => "Waiting on required operator triage SLA settings before evaluating Entra ID Protection risk detections.".to_owned(),
            }
        };
        fixed_facts.push(obs(
            "summary:evaluation",
            "Evaluation summary",
            eval_detail,
            read_at,
            finished_at,
        ));
    }

    // Oldest overdue detections first so export trimming preserves the highest-age SLA breaches;
    // P2-required detections precede other unverified detections so P2 licence evidence is kept.
    overdue_entries.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.id.cmp(&b.1.id)));
    unverified_entries.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.id.cmp(&b.1.id)));

    let mut item_facts: Vec<Observation> = Vec::with_capacity(
        overdue_entries
            .len()
            .saturating_add(unverified_entries.len()),
    );

    let complete = unverified_entries.is_empty();
    let mut failed = Vec::new();
    for (detected_at, detection, level, sla_hours) in overdue_entries {
        failed.push(detection.id.as_str());
        let id_key = detection.id.to_ascii_lowercase();
        let state = detection.risk_state.map_or("missing", RiskState::as_str);
        item_facts.push(obs(
            format!("overdue-risk-detection:{id_key}"),
            "Overdue risk detection",
            format!(
                "id={}; riskEventType={}; riskLevel={}; riskState={}; userId={}; userPrincipalName={}; detectedDateTime={}; lastUpdatedDateTime={}; source={}; ageHours={} (SLA {}h); readTime={}",
                detection.id,
                detection.risk_event_type.as_deref().unwrap_or("unknown"),
                level,
                state,
                detection.user_id.as_deref().unwrap_or("unknown"),
                detection
                    .user_principal_name
                    .as_deref()
                    .unwrap_or("unknown"),
                detected_at.to_rfc3339(),
                detection
                    .last_updated_at
                    .map_or_else(|| "none".to_owned(), |ts| ts.to_rfc3339()),
                detection.source.as_deref().unwrap_or("unknown"),
                format_age_hours(detected_at, read_at),
                sla_hours,
                read_at.to_rfc3339()
            ),
            read_at,
            finished_at,
        ));
    }

    for (_, detection, reason) in unverified_entries {
        let id_key = detection.id.to_ascii_lowercase();
        let level = detection.risk_level.map_or("missing", RiskLevel::as_str);
        let state = detection.risk_state.map_or("missing", RiskState::as_str);
        let detected_text = if detection.detected_at_unparseable {
            "unparseable".to_owned()
        } else {
            detection
                .detected_at
                .map_or_else(|| "missing".to_owned(), |ts| ts.to_rfc3339())
        };
        item_facts.push(obs(
            format!("unverified-risk-detection:{id_key}"),
            "Unverified risk detection",
            format!(
                "id={}; riskEventType={}; riskLevel={}; riskState={}; userId={}; userPrincipalName={}; detectedDateTime={}; lastUpdatedDateTime={}; source={}; readTime={}; reason={}",
                detection.id,
                detection.risk_event_type.as_deref().unwrap_or("unknown"),
                level,
                state,
                detection.user_id.as_deref().unwrap_or("unknown"),
                detection
                    .user_principal_name
                    .as_deref()
                    .unwrap_or("unknown"),
                detected_text,
                detection
                    .last_updated_at
                    .map_or_else(|| "none".to_owned(), |ts| ts.to_rfc3339()),
                detection.source.as_deref().unwrap_or("unknown"),
                read_at.to_rfc3339(),
                reason
            ),
            read_at,
            finished_at,
        ));
    }

    let description = if inputs.p2_required_risk_level_detections > 0 {
        "Microsoft Entra ID P2 is needed to assess Entra ID Protection risk detections because Microsoft Graph returned detections with hidden, unknownFutureValue, or missing riskLevel."
    } else {
        match settled {
            Outcome::Passed if inputs.total_detections == 0 => {
                "Microsoft Graph returned no Entra ID Protection risk detections (0 detections returned)."
            }
            Outcome::Passed => {
                "All in-scope Microsoft Entra ID Protection risk detections are triaged within the workspace's configured SLA."
            }
            Outcome::Failed => {
                "One or more in-scope Microsoft Entra ID Protection risk detections remain in atRisk state beyond the configured triage SLA."
            }
            _ => {
                "Microsoft Entra ID Protection risk detections triage compliance could not be verified in full."
            }
        }
    };
    let judged_value = serde_json::to_value(&inputs).unwrap_or_default();

    let check = fit_observations(
        &config.workspace,
        |facts| {
            CheckResult::new(
                Collection {
                    rule: RISK_DETECTIONS_TRIAGED,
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
                    coverage: coverage.clone(),
                },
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
            key: "risk-detections-not-listed",
            singular: "risk detection",
            plural: "risk detections",
        },
        finished_at,
    );
    if complete {
        super::rules::name_failures(check, config, "risk-detection", failed)
    } else {
        check
    }
}

/// Evaluates all Microsoft Entra ID Protection rules over one tenant snapshot.
pub fn results(
    snapshot: &Snapshot,
    config: &Config,
    settings: &IdentityProtectionSettings,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
) -> [CheckResult; 1] {
    [evaluate_risk_detections(
        snapshot,
        config,
        &settings.risk_detections_triaged,
        started_at,
        finished_at,
    )]
}
