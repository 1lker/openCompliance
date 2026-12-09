//! CrowdStrike Falcon Spotlight active vulnerability scanner rule (`IAN-510`, `ISM-1808`).
//! Owned exclusively by `@ian-510`.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use super::rules::{
    COLLECTOR_VERSION, HOSTS_SCOPE, Inputs, Outcome, SOURCE, VULNERABILITIES_SCOPE,
    coverage_reason, rebuilt_coverage,
};
use crate::{
    connector_contract::{
        CheckResult, Collection, CollectionRun, Coverage, CoverageReason, CoverageState,
        Observation, Outcome as ContractOutcome, Provider, RuleIdentity, Target,
        catalog::{CatalogRule, RuleVersion},
        portable::{Judge, Judged},
    },
    test_settings::{
        self, Bounds, Control, Fixed, Kind, MAX_DAYS, Parameter, ParameterInput,
        RuleParameterInput, RuleParameters, Settings, Sourced,
    },
};

pub const RULE_ID: &str = "crowdstrike-falcon-spotlight-scanner-active";
pub const RULE_VERSION: &str = "crowdstrike-falcon-spotlight-scanner-active@1";
pub const SCOPES: [&str; 2] = [HOSTS_SCOPE, VULNERABILITIES_SCOPE];

pub const DEFAULT_INTERNET_FACING_MAX_SEEN_HOURS: u32 = 24;
pub const DEFAULT_INTERNAL_MAX_SEEN_DAYS: u16 = 14;

pub const MAX_EVALUATION_AGE_DAYS: Parameter = Parameter {
    key: "max_evaluation_age_days",
    label: "Maximum Spotlight evaluation age",
    description: "Maximum age in whole days allowed for the newest CrowdStrike Falcon Spotlight vulnerability evaluation timestamp.",
    kind: Kind::Days,
    default: None,
    valid_name: test_settings::valid_positive_days,
    name_hint: "positive whole days",
    ignore_case: false,
};

pub const INTERNET_FACING_MAX_SEEN_HOURS: Parameter = Parameter {
    key: "internet_facing_max_seen_hours",
    label: "Internet-facing host max seen (hours)",
    description: "Maximum age in whole hours since last_seen for internet-facing Falcon hosts.",
    kind: Kind::Label,
    default: Some(Sourced {
        value: Fixed::Hours(DEFAULT_INTERNET_FACING_MAX_SEEN_HOURS),
        source: "ACSC Information Security Manual (Essential Eight)",
        version: "ISM-1701 (v2026.09.4)",
    }),
    valid_name: test_settings::valid_positive_hours,
    name_hint: "positive whole hours",
    ignore_case: false,
};

pub const INTERNAL_MAX_SEEN_DAYS: Parameter = Parameter {
    key: "internal_max_seen_days",
    label: "Internal host max seen (days)",
    description: "Maximum age in whole days since last_seen for internal Falcon hosts.",
    kind: Kind::Days,
    default: Some(Sourced {
        value: Fixed::Days(DEFAULT_INTERNAL_MAX_SEEN_DAYS),
        source: "ACSC Information Security Manual (Essential Eight)",
        version: "ISM-1702 (v2026.09.4)",
    }),
    valid_name: test_settings::valid_positive_days,
    name_hint: "positive whole days",
    ignore_case: false,
};

pub const INTERNET_FACING_HOST_GROUPS: Parameter = Parameter {
    key: "internet_facing_host_groups",
    label: "Internet-facing host groups",
    description: "Optional Falcon host group IDs identifying internet-facing hosts evaluated under internet_facing_max_seen_hours.",
    kind: Kind::Names,
    default: None,
    valid_name: test_settings::any_name,
    name_hint: "Falcon host group ID",
    ignore_case: true,
};

pub const INTERNET_FACING_HOST_TAGS: Parameter = Parameter {
    key: "internet_facing_host_tags",
    label: "Internet-facing host tags",
    description: "Optional Falcon host tags identifying internet-facing hosts evaluated under internet_facing_max_seen_hours.",
    kind: Kind::Names,
    default: None,
    valid_name: test_settings::any_name,
    name_hint: "Falcon host tag",
    ignore_case: true,
};

pub const PARAMETERS: RuleParameters = RuleParameters {
    rule_id: RULE.id,
    parameters: &[
        MAX_EVALUATION_AGE_DAYS,
        INTERNET_FACING_MAX_SEEN_HOURS,
        INTERNAL_MAX_SEEN_DAYS,
        INTERNET_FACING_HOST_GROUPS,
        INTERNET_FACING_HOST_TAGS,
    ],
};

pub const PARAMETER_INPUTS: &[RuleParameterInput] = &[
    RuleParameterInput {
        rule_id: RULE.id,
        key: MAX_EVALUATION_AGE_DAYS.key,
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
        rule_id: RULE.id,
        key: INTERNET_FACING_MAX_SEEN_HOURS.key,
        input: ParameterInput {
            control: Control::Hours,
            bounds: Some(Bounds { min: 1, max: None }),
            options: &[],
        },
    },
    RuleParameterInput {
        rule_id: RULE.id,
        key: INTERNAL_MAX_SEEN_DAYS.key,
        input: ParameterInput {
            control: Control::Days,
            bounds: Some(Bounds {
                min: 1,
                max: Some(MAX_DAYS as u32),
            }),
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
    title: "CrowdStrike Falcon Spotlight actively evaluates host vulnerabilities against its cloud vulnerability database",
    statement: "Active CrowdStrike Falcon hosts must report healthy telemetry within cadence and Falcon Spotlight must return recent vulnerability evaluations.",
};

pub const CATALOG: CatalogRule = CatalogRule {
    rule: RULE,
    resource_scope: "Active CrowdStrike Falcon hosts (GET /devices/combined/devices/v1) and Falcon Spotlight vulnerability evaluations (GET /spotlight/combined/vulnerabilities/v1).",
    how_to_fix: "Repair stale or reduced-functionality Falcon sensors, confirm Falcon Spotlight is licensed and actively evaluating hosts, grant Hosts: READ and Vulnerabilities: READ, configure max_evaluation_age_days on this test's Settings page, and run again.",
    versions: &[RuleVersion {
        version: RULE_VERSION,
        checks: "Checks active Falcon host health and cadence alongside Falcon Spotlight vulnerability evaluation freshness.",
        passes_when: "Hosts and Spotlight evaluations were read in full, settings are set, all hosts are healthy within cadence, and Spotlight shows recent evaluations.",
        fails_when: "Listings completed in full, settings are set, and any host is in reduced functionality mode or stale, or Spotlight evaluations are stale while open vulnerabilities exist.",
        insufficient_when: "Hosts: READ or Vulnerabilities: READ is missing, Spotlight is unlicensed, zero Spotlight records exist, HTTP 429 exceeded retries, pagination truncated, or required settings are unset.",
    }],
};

pub const JUDGE: Judge = Judge {
    rule_id: RULE.id,
    rule_version: RULE.version,
    judge: judge_spotlight,
};

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Parameters {
    pub max_evaluation_age_days: Option<u16>,
    pub internet_facing_max_seen_hours: Option<u32>,
    pub internal_max_seen_days: Option<u16>,
    pub internet_facing_host_groups: Option<Vec<String>>,
    pub internet_facing_host_tags: Option<Vec<String>>,
}

impl Parameters {
    pub fn from_settings(settings: &Settings) -> Self {
        Self {
            max_evaluation_age_days: settings.days(MAX_EVALUATION_AGE_DAYS.key),
            internet_facing_max_seen_hours: test_settings::parse_hours_setting(
                settings,
                INTERNET_FACING_MAX_SEEN_HOURS.key,
            ),
            internal_max_seen_days: settings.days(INTERNAL_MAX_SEEN_DAYS.key),
            internet_facing_host_groups: settings.names(INTERNET_FACING_HOST_GROUPS.key),
            internet_facing_host_tags: settings.names(INTERNET_FACING_HOST_TAGS.key),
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
    let coverage = match inputs
        .hosts_error
        .or(inputs.spotlight_vulnerabilities_error)
    {
        Some(err) => Coverage::interrupted(
            !inputs.hosts.is_empty() || !inputs.spotlight_vulnerabilities.is_empty(),
            coverage_reason(err),
        ),
        None => Coverage::complete(),
    };
    Assessment {
        outcome: Outcome::InsufficientEvidence,
        coverage: coverage.state(),
        coverage_reasons: coverage.reasons().to_vec(),
    }
}

fn judge_spotlight(_judged: &Judged<'_>) -> Option<ContractOutcome> {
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
                requested_scope: vec!["hosts".to_owned(), "spotlight_vulnerabilities".to_owned()],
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
            key: "spotlight".to_owned(),
            label: "Falcon Spotlight vulnerability scanner".to_owned(),
            detail: "Pending implementation.".to_owned(),
            source: SOURCE.to_owned(),
            observed_at: finished_at,
        }],
        "CrowdStrike Falcon Spotlight active vulnerability scanner.".to_owned(),
    )
    .with_settings(settings.clone())
}
