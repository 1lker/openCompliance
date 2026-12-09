//! CrowdStrike Falcon Discover and Network Scan automated asset discovery rule (`IAN-507`, `ISM-1807`).
//! Owned exclusively by `@ian-507`.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use super::rules::{
    ASSETS_SCOPE, COLLECTOR_VERSION, Inputs, NETWORK_SCANNING_SCOPE, Outcome, SOURCE,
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

pub const RULE_ID: &str = "crowdstrike-falcon-discover-asset-discovery";
pub const RULE_VERSION: &str = "crowdstrike-falcon-discover-asset-discovery@1";
pub const SCOPES: [&str; 2] = [ASSETS_SCOPE, NETWORK_SCANNING_SCOPE];

pub const DEFAULT_MAX_DISCOVERY_AGE_DAYS: u16 = 14;

pub const MAX_DISCOVERY_AGE_DAYS: Parameter = Parameter {
    key: "max_discovery_age_days",
    label: "Maximum asset discovery age",
    description: "Maximum age in whole days for Falcon Discover host discovery and required Network Scan runs.",
    kind: Kind::Days,
    default: Some(Sourced {
        value: Fixed::Days(DEFAULT_MAX_DISCOVERY_AGE_DAYS),
        source: "ACSC Information Security Manual (Essential Eight)",
        version: "ISM-1807 (v2026.09.4)",
    }),
    valid_name: test_settings::valid_positive_days,
    name_hint: "positive whole days",
    ignore_case: false,
};

pub const REQUIRE_NETWORK_SCANS: Parameter = Parameter {
    key: "require_network_scans",
    label: "Require Falcon Network Scans",
    description: "Whether enabled CrowdStrike Falcon Network Scans must also have a completed scan run within the discovery window.",
    kind: Kind::Label,
    default: None,
    valid_name: test_settings::valid_bool_label,
    name_hint: "true or false",
    ignore_case: true,
};

pub const PARAMETERS: RuleParameters = RuleParameters {
    rule_id: RULE.id,
    parameters: &[MAX_DISCOVERY_AGE_DAYS, REQUIRE_NETWORK_SCANS],
};

pub const PARAMETER_INPUTS: &[RuleParameterInput] = &[
    RuleParameterInput {
        rule_id: RULE.id,
        key: MAX_DISCOVERY_AGE_DAYS.key,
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
        key: REQUIRE_NETWORK_SCANS.key,
        input: ParameterInput {
            control: Control::Boolean,
            bounds: None,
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
    title: "CrowdStrike Falcon Discover and Network Scan perform automated asset discovery at least fortnightly",
    statement: "CrowdStrike Falcon Discover (and enabled Falcon Network Scans when required) must record automated asset discovery within the operator's discovery age window.",
};

pub const CATALOG: CatalogRule = CatalogRule {
    rule: RULE,
    resource_scope: "Falcon Discover hosts (GET /discover/combined/hosts/v1) and optional Falcon Network Scans and scan runs.",
    how_to_fix: "Ensure Falcon Discover sensors and configured Network Scans complete automated discovery within the configured window, grant Assets: READ (and Network scanning: READ when network scans are required), configure settings on this test's Settings page, and run again.",
    versions: &[RuleVersion {
        version: RULE_VERSION,
        checks: "Reads Falcon Discover host discovery entities and optional Falcon Network Scans and scan runs to confirm recent automated asset discovery.",
        passes_when: "Discover hosts (and required Network Scans) were read in full, settings are configured, and fresh automated discovery occurred within the window.",
        fails_when: "Listings completed in full, settings are configured, and no fresh discovery occurred or a required enabled Network Scan has no recent completed run.",
        insufficient_when: "Assets: READ is missing or Discover is unlicensed, required Network scanning: READ is missing, HTTP 429 exceeded retries, pagination truncated, or required settings are unset.",
    }],
};

pub const JUDGE: Judge = Judge {
    rule_id: RULE.id,
    rule_version: RULE.version,
    judge: judge_discover,
};

pub fn require_network_scans(settings: &Settings) -> Option<bool> {
    test_settings::parse_bool_setting(settings, REQUIRE_NETWORK_SCANS.key)
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Parameters {
    pub max_discovery_age_days: Option<u16>,
    pub require_network_scans: Option<bool>,
}

impl Parameters {
    pub fn from_settings(settings: &Settings) -> Self {
        Self {
            max_discovery_age_days: settings.days(MAX_DISCOVERY_AGE_DAYS.key),
            require_network_scans: require_network_scans(settings),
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
    let coverage = match inputs.discover_hosts_error {
        Some(err) => Coverage::interrupted(!inputs.discover_hosts.is_empty(), coverage_reason(err)),
        None => Coverage::complete(),
    };
    Assessment {
        outcome: Outcome::InsufficientEvidence,
        coverage: coverage.state(),
        coverage_reasons: coverage.reasons().to_vec(),
    }
}

fn judge_discover(_judged: &Judged<'_>) -> Option<ContractOutcome> {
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
                requested_scope: vec!["discover_hosts".to_owned(), "netscan".to_owned()],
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
            key: "discover".to_owned(),
            label: "Falcon Discover asset discovery".to_owned(),
            detail: "Pending implementation.".to_owned(),
            source: SOURCE.to_owned(),
            observed_at: finished_at,
        }],
        "CrowdStrike Falcon Discover and Network Scan automated asset discovery.".to_owned(),
    )
    .with_settings(settings.clone())
}
