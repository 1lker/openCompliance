//! CrowdStrike Falcon sensor uninstall and maintenance protection rule (`IAN-509`, `ISM-1815`).
//! Owned exclusively by `@ian-509`.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use super::rules::{
    COLLECTOR_VERSION, HOSTS_SCOPE, Inputs, Outcome, SENSOR_UPDATE_POLICIES_SCOPE, SOURCE,
    coverage_reason, rebuilt_coverage,
};
use crate::connector_contract::{
    CheckResult, Collection, CollectionRun, Coverage, CoverageReason, CoverageState, Observation,
    Outcome as ContractOutcome, Provider, RuleIdentity, Target,
    catalog::{CatalogRule, RuleVersion},
    portable::{Judge, Judged},
};

pub const RULE_ID: &str = "crowdstrike-falcon-sensor-uninstall-protection";
pub const RULE_VERSION: &str = "crowdstrike-falcon-sensor-uninstall-protection@1";
pub const SCOPES: [&str; 2] = [SENSOR_UPDATE_POLICIES_SCOPE, HOSTS_SCOPE];

pub const RULE: RuleIdentity = RuleIdentity {
    id: RULE_ID,
    version: RULE_VERSION,
    provider: Provider::CrowdstrikeFalcon,
    permissions: &SCOPES,
    check_prefix: RULE_ID,
    record_addressed: true,
    title: "Every Falcon host has sensor uninstall and maintenance protection enabled",
    statement: "Every active CrowdStrike Falcon host must be assigned an enabled sensor update policy with uninstall_protection set to ENABLED.",
};

pub const CATALOG: CatalogRule = CatalogRule {
    rule: RULE,
    resource_scope: "CrowdStrike Falcon sensor update policies (GET /policy/combined/sensor-update/v2) joined with active Falcon hosts (GET /devices/combined/devices/v1).",
    how_to_fix: "Enable sensor uninstall and maintenance protection on every assigned CrowdStrike Falcon sensor update policy, ensure every active host has an enabled policy applied, grant Sensor update policies: READ and Hosts: READ, and run again.",
    versions: &[RuleVersion {
        version: RULE_VERSION,
        checks: "Joins active Falcon hosts with Falcon sensor update policies via device_policies.sensor_update to verify every host runs an enabled policy with uninstall_protection = ENABLED.",
        passes_when: "Both listings completed in full, at least one active host exists, and every host has an enabled applied sensor update policy with uninstall_protection = ENABLED.",
        fails_when: "Both listings completed in full and any host lacks an applied enabled sensor update policy with uninstall_protection = ENABLED.",
        insufficient_when: "Sensor update policies: READ or Hosts: READ is missing, token authentication failed, HTTP 429 exceeded retries, pagination truncated, or zero hosts were returned.",
    }],
};

pub const JUDGE: Judge = Judge {
    rule_id: RULE.id,
    rule_version: RULE.version,
    judge: judge_uninstall_protection,
};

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
    pub assessment: Assessment,
}

impl RuleReceipt {
    pub fn new(inputs: &Inputs) -> Self {
        let assessment = assess(inputs);
        Self {
            rule_version: RULE_VERSION.to_owned(),
            assessment,
        }
    }

    pub fn replay_recorded(&self, inputs: &Inputs) -> Option<Outcome> {
        (self.rule_version == RULE_VERSION).then(|| assess(inputs).outcome)
    }
}

pub fn assess(inputs: &Inputs) -> Assessment {
    let coverage = match inputs
        .hosts_error
        .or(inputs.sensor_update_policies_error)
    {
        Some(err) => Coverage::interrupted(
            !inputs.hosts.is_empty() || !inputs.sensor_update_policies.is_empty(),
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

fn judge_uninstall_protection(_judged: &Judged<'_>) -> Option<ContractOutcome> {
    Some(ContractOutcome::InsufficientEvidence)
}

pub fn result(
    _workspace: &str,
    target_id: &str,
    target_name: &str,
    inputs: &Inputs,
    assessment: &Assessment,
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
                requested_scope: vec!["hosts".to_owned(), "sensor_update_policies".to_owned()],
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
            key: "sensor-uninstall-protection".to_owned(),
            label: "Sensor uninstall protection".to_owned(),
            detail: "Pending implementation.".to_owned(),
            source: SOURCE.to_owned(),
            observed_at: finished_at,
        }],
        "CrowdStrike Falcon sensor uninstall and maintenance protection.".to_owned(),
    )
}
