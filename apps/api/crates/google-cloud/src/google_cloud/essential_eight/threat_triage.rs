//! `google-cloud.scc-threat-findings-triaged`: active, unmuted Security Command Center v2
//! `THREAT` findings are not left open beyond the operator's per-severity triage SLA (ISM-1228).
//!
//! The ISM names no numeric triage SLA, so the minimum severity and every SLA start unset and the
//! rule returns `insufficient_evidence` until the operator sets them. A project with no threat
//! detector effectively enabled can never pass, because zero findings would then prove nothing.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::super::{
    collect::Snapshot,
    essential_eight_constants::{
        SECONDS_PER_HOUR, TimestampRelation, hours_to_seconds, normalize_enum_upper,
        timestamp_relation,
    },
    rules::{Fact, RuleEvaluation, gap_facts, listed, rule},
    security_operations::enabled_threat_detectors,
    source::SourceError,
};
use super::{
    JudgedPayload, PARAMETERS, SCC_THREAT_TRIAGE_PARAMETERS_INDEX, finalize_judged, parse_judged,
    push_unique_gaps, with_setting_not_set,
};
use crate::{
    connector_contract::{
        Outcome, RuleIdentity,
        catalog::{CatalogRule, RuleVersion},
        portable::Judged,
    },
    test_settings::{self, Kind, Parameter, Settings},
};

pub(super) const SCC_THREAT_SOURCE: &str = "Security Command Center v2 findings.list (THREAT)";

pub const SCC_THREAT_FINDINGS_TRIAGED: RuleIdentity = rule(
    "google-cloud.scc-threat-findings-triaged",
    "google-cloud.scc-threat-findings-triaged@1",
    &[
        "securitycenter.findings.list",
        "securitycentermanagement.securityCenterServices.list",
    ],
    "gcp-scc-threat-findings-triaged",
    "Security Command Center threat findings are triaged within the operator's SLA",
    "A Security Command Center threat detector is on, and no active, unmuted threat finding at or above the operator's minimum severity stays open longer than the operator's triage SLA for its severity.",
);

pub const CATALOG_SCC_THREAT_FINDINGS_TRIAGED: CatalogRule = CatalogRule {
    rule: SCC_THREAT_FINDINGS_TRIAGED,
    resource_scope: "Active, unmuted THREAT findings in Security Command Center v2 and the threat detection services of each Google Cloud project.",
    how_to_fix: "Triage each active threat finding within your SLA: investigate it, then mark it INACTIVE or mute it with a reason. Keep Event Threat Detection or VM Threat Detection on (Security Command Center Premium or Enterprise).",
    versions: &[RuleVersion {
        version: SCC_THREAT_FINDINGS_TRIAGED.version,
        why_it_matters: None,
        checks: "Lists active, unmuted THREAT findings (Event, VM, and Container Threat Detection) in Security Command Center v2 and compares the age of each finding at or above the minimum severity, from createTime (or eventTime), with the operator's triage SLA for its severity (ISM-1228). Reads the Security Command Center services to confirm a threat detector is on.",
        passes_when: "A threat detector is effectively ENABLED, every finding source was read in full, and no active, unmuted threat finding at or above the minimum severity is older than its severity's triage SLA.",
        fails_when: "Any active, unmuted threat finding at or above the minimum severity is older than its severity's triage SLA.",
        insufficient_when: "The minimum severity or an SLA it covers is unset, no threat detector is effectively ENABLED (Standard tier), Security Command Center is unreadable or the listing is incomplete, or a finding lacks a readable severity or timestamp.",
    }],
};

pub const TRIAGE_MIN_SEVERITY: Parameter = Parameter {
    key: "min_severity",
    label: "Minimum finding severity",
    description: "Lowest Security Command Center threat finding severity checked against triage SLAs: low, medium, high, or critical.",
    kind: Kind::Label,
    default: None,
    valid_name: valid_threat_severity,
    name_hint: "low, medium, high, or critical",
    ignore_case: true,
};

pub const CRITICAL_TRIAGE_SLA_HOURS: Parameter = Parameter {
    key: "critical_triage_sla_hours",
    label: "Critical finding triage SLA (hours)",
    description: "Maximum age in whole hours an active, unmuted CRITICAL threat finding may stay open.",
    kind: Kind::Label,
    default: None,
    valid_name: test_settings::valid_positive_hours,
    name_hint: "positive whole number of hours (e.g. 4)",
    ignore_case: false,
};

pub const HIGH_TRIAGE_SLA_HOURS: Parameter = Parameter {
    key: "high_triage_sla_hours",
    label: "High finding triage SLA (hours)",
    description: "Maximum age in whole hours an active, unmuted HIGH threat finding may stay open.",
    kind: Kind::Label,
    default: None,
    valid_name: test_settings::valid_positive_hours,
    name_hint: "positive whole number of hours (e.g. 24)",
    ignore_case: false,
};

pub const MEDIUM_TRIAGE_SLA_HOURS: Parameter = Parameter {
    key: "medium_triage_sla_hours",
    label: "Medium finding triage SLA (hours)",
    description: "Maximum age in whole hours an active, unmuted MEDIUM threat finding may stay open.",
    kind: Kind::Label,
    default: None,
    valid_name: test_settings::valid_positive_hours,
    name_hint: "positive whole number of hours (e.g. 72)",
    ignore_case: false,
};

pub const LOW_TRIAGE_SLA_HOURS: Parameter = Parameter {
    key: "low_triage_sla_hours",
    label: "Low finding triage SLA (hours)",
    description: "Maximum age in whole hours an active, unmuted LOW threat finding may stay open.",
    kind: Kind::Label,
    default: None,
    valid_name: test_settings::valid_positive_hours,
    name_hint: "positive whole number of hours (e.g. 168)",
    ignore_case: false,
};

/// The severity choices offered for [`TRIAGE_MIN_SEVERITY`].
pub const THREAT_SEVERITIES: &[&str] = &[
    ThreatSeverity::Critical.as_str(),
    ThreatSeverity::High.as_str(),
    ThreatSeverity::Medium.as_str(),
    ThreatSeverity::Low.as_str(),
];

/// A Security Command Center finding severity that a triage SLA can apply to.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ThreatSeverity {
    Low,
    Medium,
    High,
    Critical,
}

impl ThreatSeverity {
    const ALL: [Self; 4] = [Self::Low, Self::Medium, Self::High, Self::Critical];

    fn parse_label(raw: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|severity| raw.trim().eq_ignore_ascii_case(severity.as_str()))
    }

    const fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    const fn sla_parameter(self) -> &'static Parameter {
        match self {
            Self::Low => &LOW_TRIAGE_SLA_HOURS,
            Self::Medium => &MEDIUM_TRIAGE_SLA_HOURS,
            Self::High => &HIGH_TRIAGE_SLA_HOURS,
            Self::Critical => &CRITICAL_TRIAGE_SLA_HOURS,
        }
    }
}

/// Validates one severity choice (`low`, `medium`, `high`, or `critical`, any ASCII case).
fn valid_threat_severity(value: &str) -> bool {
    value.trim() == value && ThreatSeverity::parse_label(value).is_some()
}

fn min_severity(settings: &Settings) -> Option<ThreatSeverity> {
    settings
        .label(TRIAGE_MIN_SEVERITY.key)
        .and_then(|raw| ThreatSeverity::parse_label(&raw))
}

fn sla_hours(settings: &Settings, severity: ThreatSeverity) -> Option<u32> {
    test_settings::parse_hours_setting(settings, severity.sla_parameter().key)
}

/// Open threat findings of one severity: how many, and when the oldest was created.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SeverityBand {
    severity: ThreatSeverity,
    open_count: usize,
    oldest_created_at: DateTime<Utc>,
}

/// What offline replay needs to reach the same outcome under the recorded settings.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ThreatTriageInputs {
    enabled_detectors: usize,
    unreadable_timestamps: usize,
    unknown_severities: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    bands: Vec<SeverityBand>,
}

impl ThreatTriageInputs {
    fn consistent(&self, finished_at: DateTime<Utc>) -> bool {
        self.bands
            .windows(2)
            .all(|pair| pair[0].severity < pair[1].severity)
            && self
                .bands
                .iter()
                .all(|band| band.open_count > 0 && band.oldest_created_at <= finished_at)
    }
}

/// Whether `oldest` is more than `hours` older than `now`, or `None` on arithmetic overflow.
fn older_than(now: DateTime<Utc>, oldest: DateTime<Utc>, hours: u32) -> Option<bool> {
    let limit = hours_to_seconds(i64::from(hours))?;
    let elapsed = now.timestamp().checked_sub(oldest.timestamp())?;
    Some(elapsed > limit)
}

fn threat_triage_outcome(
    inputs: &ThreatTriageInputs,
    settings: &Settings,
    now: DateTime<Utc>,
) -> Outcome {
    let Some(min) = min_severity(settings) else {
        return Outcome::InsufficientEvidence;
    };
    let mut failed = false;
    let mut unproven = inputs.enabled_detectors == 0
        || inputs.unreadable_timestamps > 0
        || inputs.unknown_severities > 0;
    for severity in ThreatSeverity::ALL.into_iter().filter(|s| *s >= min) {
        let Some(hours) = sla_hours(settings, severity) else {
            unproven = true;
            continue;
        };
        if let Some(band) = inputs.bands.iter().find(|band| band.severity == severity) {
            match older_than(now, band.oldest_created_at, hours) {
                Some(true) => failed = true,
                Some(false) => {}
                None => unproven = true,
            }
        }
    }
    if failed {
        Outcome::Failed
    } else if unproven {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    }
}

pub(super) fn judge_scc_threat_findings_triaged(judged: &Judged<'_>) -> Option<Outcome> {
    match parse_judged::<ThreatTriageInputs>(
        judged,
        PARAMETERS[SCC_THREAT_TRIAGE_PARAMETERS_INDEX].parameters,
    )? {
        JudgedPayload::Unreadable(_) => Some(Outcome::InsufficientEvidence),
        JudgedPayload::Evaluated(inputs) => inputs
            .consistent(judged.finished_at)
            .then(|| threat_triage_outcome(&inputs, &judged.settings, judged.finished_at)),
    }
}

/// The finding object of a `listFindingsResults` entry (which wraps it with its resource).
fn finding_of(item: &Value) -> &Value {
    if item["finding"].is_object() {
        &item["finding"]
    } else {
        item
    }
}

fn is_open_threat(finding: &Value) -> bool {
    let field = |name: &str| finding[name].as_str().and_then(normalize_enum_upper);
    field("state").is_none_or(|state| state == "ACTIVE")
        && field("mute").as_deref() != Some("MUTED")
        && field("findingClass").is_none_or(|class| class == "THREAT")
}

fn finding_name(finding: &Value) -> &str {
    finding["name"]
        .as_str()
        .filter(|name| !name.trim().is_empty())
        .unwrap_or("unnamed")
}

fn text<'a>(finding: &'a Value, field: &str) -> &'a str {
    finding[field]
        .as_str()
        .filter(|value| !value.trim().is_empty())
        .unwrap_or("not stated")
}

/// One open threat finding with a known severity and a readable creation time.
struct OpenFinding<'a> {
    index: usize,
    finding: &'a Value,
    severity: ThreatSeverity,
    created_at: DateTime<Utc>,
    elapsed: i64,
}

pub(super) fn scc_threat_findings_triaged(
    snapshot: &Snapshot,
    settings: &Settings,
    now: DateTime<Utc>,
) -> RuleEvaluation {
    let mut resources = super::Resources::default();
    let findings = &snapshot.scc_threat_findings;
    let mut gaps: Vec<SourceError> = findings.gaps.clone();
    let mut facts = gap_facts(SCC_THREAT_SOURCE, &findings.gaps);
    let observed_any = !findings.items.is_empty() || !snapshot.scc_services.items.is_empty();

    let detectors = enabled_threat_detectors(snapshot);
    if detectors.is_empty() {
        push_unique_gaps(&mut gaps, &snapshot.scc_services.gaps);
        facts.push(Fact {
            key: "no-threat-detector".to_owned(),
            label: "No threat detector on",
            detail: "No Security Command Center threat detector (Event, VM, or Container Threat Detection) is effectively ENABLED for the project, so the absence of threat findings proves nothing. Threat detection needs Security Command Center Premium or Enterprise.".to_owned(),
            source: SCC_THREAT_SOURCE,
        });
    } else {
        facts.push(Fact {
            key: "threat-detectors".to_owned(),
            label: "Threat detectors on",
            detail: format!("Effectively ENABLED: {}.", detectors.join(", ")),
            source: SCC_THREAT_SOURCE,
        });
    }

    let mut unreadable_timestamps = 0;
    let mut unknown_severities = 0;
    let mut open = Vec::new();
    for (index, item) in listed(findings).enumerate() {
        let finding = finding_of(item);
        if !is_open_threat(finding) {
            continue;
        }
        let severity = finding["severity"]
            .as_str()
            .and_then(ThreatSeverity::parse_label);
        let Some(severity) = severity else {
            unknown_severities += 1;
            facts.push(Fact {
                key: format!("threat-severity-unknown-{index}"),
                label: "Unmapped threat severity",
                detail: format!(
                    "Threat finding {} ({}) reports the severity {}.",
                    finding_name(finding),
                    text(finding, "category"),
                    text(finding, "severity")
                ),
                source: SCC_THREAT_SOURCE,
            });
            continue;
        };
        let raw_time = finding["createTime"]
            .as_str()
            .or_else(|| finding["eventTime"].as_str());
        let parsed = raw_time
            .and_then(|raw| DateTime::parse_from_rfc3339(raw.trim()).ok())
            .map(|time| time.with_timezone(&Utc));
        let relation = raw_time.and_then(|raw| timestamp_relation(raw, now));
        let (Some(created_at), Some(TimestampRelation::ElapsedSeconds(elapsed))) =
            (parsed, relation)
        else {
            unreadable_timestamps += 1;
            facts.push(Fact {
                key: format!("threat-time-unreadable-{index}"),
                label: "Threat finding time unreadable",
                detail: format!(
                    "Threat finding {} has a missing, future, or invalid createTime and eventTime.",
                    finding_name(finding)
                ),
                source: SCC_THREAT_SOURCE,
            });
            continue;
        };
        open.push(OpenFinding {
            index,
            finding,
            severity,
            created_at,
            elapsed,
        });
    }

    let mut bands: Vec<SeverityBand> = Vec::new();
    for severity in ThreatSeverity::ALL {
        let in_band = open.iter().filter(|f| f.severity == severity);
        if let Some(oldest) = in_band.clone().map(|f| f.created_at).min() {
            bands.push(SeverityBand {
                severity,
                open_count: in_band.count(),
                oldest_created_at: oldest,
            });
        }
    }
    if bands.is_empty() && unreadable_timestamps == 0 && unknown_severities == 0 {
        if findings.gaps.is_empty() && !detectors.is_empty() {
            facts.push(Fact {
                key: "no-open-threat-findings".to_owned(),
                label: "No open threat findings",
                detail: "Security Command Center lists no active, unmuted threat finding."
                    .to_owned(),
                source: SCC_THREAT_SOURCE,
            });
        }
    } else if !bands.is_empty() {
        let summary = bands
            .iter()
            .rev()
            .map(|band| format!("{} {}", band.open_count, band.severity.as_str()))
            .collect::<Vec<_>>()
            .join(", ");
        facts.push(Fact {
            key: "open-threat-findings".to_owned(),
            label: "Open threat findings",
            detail: format!("Active, unmuted threat findings by severity: {summary}."),
            source: SCC_THREAT_SOURCE,
        });
    }

    let min = min_severity(settings);
    let mut blocking = Vec::new();
    match min {
        None => {
            blocking.push(TRIAGE_MIN_SEVERITY.key);
            facts.push(Fact {
                key: "missing-min_severity".to_owned(),
                label: "Triage setting unset",
                detail: test_settings::missing_setting_detail(&TRIAGE_MIN_SEVERITY),
                source: SCC_THREAT_SOURCE,
            });
        }
        Some(min) => {
            for severity in ThreatSeverity::ALL.into_iter().filter(|s| *s >= min) {
                let parameter = severity.sla_parameter();
                let Some(hours) = sla_hours(settings, severity) else {
                    blocking.push(parameter.key);
                    facts.push(Fact {
                        key: format!("missing-{}", parameter.key),
                        label: "Triage setting unset",
                        detail: test_settings::missing_setting_detail(parameter),
                        source: SCC_THREAT_SOURCE,
                    });
                    continue;
                };
                let Some(limit) = hours_to_seconds(i64::from(hours)) else {
                    continue;
                };
                for overdue in open
                    .iter()
                    .filter(|f| f.severity == severity && f.elapsed > limit)
                {
                    let finding = overdue.finding;
                    resources.finding(&snapshot.project, finding["name"].as_str());
                    facts.push(Fact {
                        key: format!("threat-overdue-{}", overdue.index),
                        label: "Overdue threat finding",
                        detail: format!(
                            "{} {} finding {} on {} is open {} hours, over the {hours}-hour triage SLA (state {}, mute {}, created {}, event {}).",
                            severity.as_str(),
                            text(finding, "category"),
                            finding_name(finding),
                            text(finding, "resourceName"),
                            overdue.elapsed / SECONDS_PER_HOUR,
                            text(finding, "state"),
                            text(finding, "mute"),
                            text(finding, "createTime"),
                            text(finding, "eventTime"),
                        ),
                        source: SCC_THREAT_SOURCE,
                    });
                }
            }
        }
    }

    let inputs = ThreatTriageInputs {
        enabled_detectors: detectors.len(),
        unreadable_timestamps,
        unknown_severities,
        bands,
    };
    if detectors.is_empty() || unknown_severities > 0 || unreadable_timestamps > 0 {
        resources.unknown();
    }
    let outcome = threat_triage_outcome(&inputs, settings, now);
    with_setting_not_set(
        finalize_judged(outcome, observed_any, &gaps, facts, settings, &inputs)
            .with_resources(resources),
        blocking,
        observed_any,
    )
}

#[cfg(test)]
mod tests;
