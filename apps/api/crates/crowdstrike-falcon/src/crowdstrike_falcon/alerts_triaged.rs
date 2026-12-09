//! CrowdStrike Falcon alerts timely triage rule (`IAN-506`, `ISM-1228`).
//! Owned exclusively by `@ian-506`.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use super::rules::{
    ALERTS_SCOPE, COLLECTOR_VERSION, Inputs, Outcome, SOURCE, coverage_reason, rebuilt_coverage,
};
use crate::{
    connector_contract::{
        CheckResult, Collection, CollectionRun, Coverage, CoverageReason, CoverageState,
        Observation, Outcome as ContractOutcome, Provider, RuleIdentity, Target,
        catalog::{CatalogRule, RuleVersion},
        portable::{Judge, Judged},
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

pub fn valid_severity(value: &str) -> bool {
    let trimmed = value.trim();
    SEVERITY_OPTIONS
        .iter()
        .any(|option| option.eq_ignore_ascii_case(trimmed))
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
    resource_scope: "Open CrowdStrike Falcon alerts from GET /alerts/queries/alerts/v2 hydrated via POST /alerts/entities/alerts/v2.",
    how_to_fix: "Triage and close overdue CrowdStrike Falcon alerts within SLA, grant the API client the Alerts: READ scope, configure minimum severity and per-severity triage SLA hours on this test's Settings page, and run the check again.",
    versions: &[RuleVersion {
        version: RULE_VERSION,
        checks: "Lists non-closed Falcon alerts via Alerts v2 and verifies none at or above minimum severity exceed the operator's configured triage SLA.",
        passes_when: "Alerts were read in full, operator thresholds are set, and zero non-closed in-scope alerts exceed SLA.",
        fails_when: "Alerts were read in full, operator thresholds are set, and at least one non-closed in-scope alert exceeds SLA.",
        insufficient_when: "Alerts: READ is missing, token authentication failed, HTTP 429 exceeded retries, pagination truncated, alert metadata was unreadable, or required SLA settings are unset.",
    }],
};

pub const JUDGE: Judge = Judge {
    rule_id: RULE.id,
    rule_version: RULE.version,
    judge: judge_alerts,
};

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
    pub fn from_settings(settings: &Settings) -> Self {
        Self {
            minimum_severity: settings.label(MINIMUM_SEVERITY.key),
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
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Assessment {
    pub outcome: Outcome,
    pub coverage: CoverageState,
    pub coverage_reasons: Vec<CoverageReason>,
}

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

    pub fn replay_recorded(&self, inputs: &Inputs) -> Option<Outcome> {
        (self.rule_version == RULE_VERSION)
            .then(|| assess_parameters(inputs, &self.parameters).outcome)
    }
}

pub fn assess(inputs: &Inputs, settings: &Settings) -> Assessment {
    assess_parameters(inputs, &Parameters::from_settings(settings))
}

pub fn assess_parameters(inputs: &Inputs, _parameters: &Parameters) -> Assessment {
    let coverage = match inputs.alerts_error {
        Some(err) => Coverage::interrupted(!inputs.alerts.is_empty(), coverage_reason(err)),
        None => Coverage::complete(),
    };
    Assessment {
        outcome: Outcome::InsufficientEvidence,
        coverage: coverage.state(),
        coverage_reasons: coverage.reasons().to_vec(),
    }
}

fn judge_alerts(_judged: &Judged<'_>) -> Option<ContractOutcome> {
    Some(ContractOutcome::InsufficientEvidence)
}

pub fn result(
    _workspace: &str,
    target_id: &str,
    target_name: &str,
    inputs: &Inputs,
    assessment: &Assessment,
    settings: &Settings,
    started_at: DateTime<Utc>,
) -> CheckResult {
    let finished_at = inputs.observed_at;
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
        vec![Observation {
            key: "alerts".to_owned(),
            label: "Open Falcon alerts".to_owned(),
            detail: "Pending implementation.".to_owned(),
            source: SOURCE.to_owned(),
            observed_at: finished_at,
        }],
        "CrowdStrike Falcon alerts timely triage evaluation.".to_owned(),
    )
    .with_settings(settings.clone())
}
