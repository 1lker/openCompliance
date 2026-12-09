//! CrowdStrike Falcon EDR telemetry coverage rule for workstations and servers
//! (`IAN-508`, `ISM-0109`, `ISM-1906`, `ISM-1907`).
//! Owned exclusively by `@ian-508`.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use super::rules::{
    COLLECTOR_VERSION, HOSTS_SCOPE, Inputs, Outcome, SOURCE, coverage_reason, rebuilt_coverage,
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

pub const RULE_ID: &str = "crowdstrike-falcon-edr-telemetry-coverage";
pub const RULE_VERSION: &str = "crowdstrike-falcon-edr-telemetry-coverage@1";
pub const SCOPES: [&str; 1] = [HOSTS_SCOPE];

pub const MAX_LAST_SEEN_STALENESS_HOURS: Parameter = Parameter {
    key: "max_last_seen_staleness_hours",
    label: "Maximum last-seen staleness (hours)",
    description: "Maximum age in whole hours since a Falcon host's last_seen timestamp for EDR telemetry to count as current.",
    kind: Kind::Label,
    default: None,
    valid_name: test_settings::valid_positive_hours,
    name_hint: "positive whole hours",
    ignore_case: false,
};

pub const FALCON_INSIGHT_XDR_CONFIRMED: Parameter = Parameter {
    key: "falcon_insight_xdr_confirmed",
    label: "Falcon Insight XDR entitlement confirmed",
    description: "Operator confirmation that the CrowdStrike Falcon tenant holds an active Falcon Insight XDR telemetry entitlement.",
    kind: Kind::Label,
    default: None,
    valid_name: test_settings::valid_bool_label,
    name_hint: "true or false",
    ignore_case: true,
};

pub const INTERNET_FACING_HOST_GROUPS: Parameter = Parameter {
    key: "internet_facing_host_groups",
    label: "Internet-facing host groups",
    description: "CrowdStrike Falcon host group IDs identifying internet-facing servers (ISM-1906); confirm none if no servers are internet-facing.",
    kind: Kind::Names,
    default: None,
    valid_name: test_settings::any_name,
    name_hint: "Falcon host group ID",
    ignore_case: true,
};

pub const INTERNET_FACING_HOST_TAGS: Parameter = Parameter {
    key: "internet_facing_host_tags",
    label: "Internet-facing host tags",
    description: "CrowdStrike Falcon host tags identifying internet-facing servers (ISM-1906); confirm none if no servers are internet-facing.",
    kind: Kind::Names,
    default: None,
    valid_name: test_settings::any_name,
    name_hint: "Falcon host tag (for example FalconGroupingTags/internet-facing)",
    ignore_case: true,
};

pub const PARAMETERS: RuleParameters = RuleParameters {
    rule_id: RULE.id,
    parameters: &[
        MAX_LAST_SEEN_STALENESS_HOURS,
        FALCON_INSIGHT_XDR_CONFIRMED,
        INTERNET_FACING_HOST_GROUPS,
        INTERNET_FACING_HOST_TAGS,
    ],
};

pub const PARAMETER_INPUTS: &[RuleParameterInput] = &[
    RuleParameterInput {
        rule_id: RULE.id,
        key: MAX_LAST_SEEN_STALENESS_HOURS.key,
        input: ParameterInput {
            control: Control::Hours,
            bounds: Some(Bounds { min: 1, max: None }),
            options: &[],
        },
    },
    RuleParameterInput {
        rule_id: RULE.id,
        key: FALCON_INSIGHT_XDR_CONFIRMED.key,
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
    title: "Managed workstations and servers stream healthy EDR telemetry to CrowdStrike Falcon",
    statement: "Every in-scope workstation and server must run a healthy CrowdStrike Falcon sensor not in reduced functionality mode with last_seen within the operator's staleness limit.",
};

pub const CATALOG: CatalogRule = CatalogRule {
    rule: RULE,
    resource_scope: "CrowdStrike Falcon hosts (GET /devices/combined/devices/v1) segmented by product_type_desc and operator exposure groups/tags, optionally joined with the workspace's recorded device roster.",
    how_to_fix: "Install or repair the CrowdStrike Falcon sensor on missing, stale, or reduced-functionality workstations and servers, grant Hosts: READ, confirm Falcon Insight XDR entitlement and settings on this test's Settings page, and run again.",
    versions: &[RuleVersion {
        version: RULE_VERSION,
        checks: "Evaluates Falcon hosts segmented into workstations (ISM-0109), internet-facing servers (ISM-1906), and non-internet-facing servers (ISM-1907), joined with any active device roster, for sensor presence, reduced_functionality_mode, and last_seen recency.",
        passes_when: "Hosts (and any active device roster) were read in full, settings and Falcon Insight XDR entitlement are confirmed, and every in-scope workstation and server reports healthy telemetry within the staleness limit.",
        fails_when: "Hosts were read in full, settings and entitlement are confirmed, and any in-scope workstation or server is missing a sensor, in reduced functionality mode, or stale.",
        insufficient_when: "Hosts: READ is missing, HTTP 429 exceeded retries, pagination truncated, an active device roster is incomplete, Falcon Insight XDR entitlement is unconfirmed, or required settings are unset.",
    }],
};

pub const JUDGE: Judge = Judge {
    rule_id: RULE.id,
    rule_version: RULE.version,
    judge: judge_edr,
};

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Parameters {
    pub max_last_seen_staleness_hours: Option<u32>,
    pub falcon_insight_xdr_confirmed: Option<bool>,
    pub internet_facing_host_groups: Option<Vec<String>>,
    pub internet_facing_host_tags: Option<Vec<String>>,
}

impl Parameters {
    pub fn from_settings(settings: &Settings) -> Self {
        Self {
            max_last_seen_staleness_hours: test_settings::parse_hours_setting(
                settings,
                MAX_LAST_SEEN_STALENESS_HOURS.key,
            ),
            falcon_insight_xdr_confirmed: test_settings::parse_bool_setting(
                settings,
                FALCON_INSIGHT_XDR_CONFIRMED.key,
            ),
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
    let coverage = match inputs.hosts_error {
        Some(err) => Coverage::interrupted(!inputs.hosts.is_empty(), coverage_reason(err)),
        None => Coverage::complete(),
    };
    Assessment {
        outcome: Outcome::InsufficientEvidence,
        coverage: coverage.state(),
        coverage_reasons: coverage.reasons().to_vec(),
    }
}

fn judge_edr(_judged: &Judged<'_>) -> Option<ContractOutcome> {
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
                requested_scope: vec!["hosts".to_owned(), "device_roster".to_owned()],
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
            key: "edr-telemetry".to_owned(),
            label: "EDR telemetry coverage".to_owned(),
            detail: "Pending implementation.".to_owned(),
            source: SOURCE.to_owned(),
            observed_at: finished_at,
        }],
        "CrowdStrike Falcon EDR telemetry coverage across workstations and servers.".to_owned(),
    )
    .with_settings(settings.clone())
}
