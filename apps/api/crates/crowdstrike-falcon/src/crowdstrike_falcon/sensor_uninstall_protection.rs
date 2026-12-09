//! CrowdStrike Falcon sensor uninstall and maintenance protection rule (`IAN-509`, `ISM-1815`).
//!
//! Joins active Falcon hosts (`GET /devices/combined/devices/v1`) with Falcon sensor update
//! policies (`GET /policy/combined/sensor-update/v2`) via `device_policies.sensor_update` and
//! verifies that every active host enforces an enabled policy with
//! `settings.uninstall_protection = ENABLED`.
//!
//! Partial coverage caveat: verifies Falcon endpoint telemetry sensor persistence against local
//! removal or tampering only; it does not inspect operating system local event log ACLs or
//! centralised SIEM archive immutability.

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use super::rules::{
    COLLECTOR_VERSION, HOSTS_SCOPE, Host, Inputs, Outcome, SENSOR_UPDATE_POLICIES_SCOPE, SOURCE,
    SensorUpdatePolicy, SourceError, coverage_reason, latest_by_id, rebuilt_coverage,
    source_error_detail,
};
use crate::connector_contract::{
    CheckResult, Collection, CollectionRun, Coverage, CoverageReason, CoverageState, Observation,
    Outcome as ContractOutcome, Provider, RuleIdentity, Target,
    catalog::{CatalogRule, RuleVersion},
    portable::{self, Judge, Judged},
};

pub const RULE_ID: &str = "crowdstrike-falcon-sensor-uninstall-protection";
pub const RULE_VERSION: &str = "crowdstrike-falcon-sensor-uninstall-protection@1";
pub const SCOPES: [&str; 2] = [SENSOR_UPDATE_POLICIES_SCOPE, HOSTS_SCOPE];

const HOSTS_ENDPOINT: &str = "GET /devices/combined/devices/v1";
const POLICIES_ENDPOINT: &str = "GET /policy/combined/sensor-update/v2";

/// Documented partial-coverage boundary for `ISM-1815`.
const PARTIAL_COVERAGE_CAVEAT: &str = "Partial coverage: verifies CrowdStrike Falcon endpoint telemetry sensor persistence against local removal or tampering only; it does not inspect OS local event log ACLs or centralised SIEM archive immutability.";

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
    resource_scope: "CrowdStrike Falcon sensor update policies (GET /policy/combined/sensor-update/v2) joined with active Falcon hosts (GET /devices/combined/devices/v1). Partial coverage: protects Falcon endpoint telemetry sensor persistence against local removal/tampering only; does not inspect OS local event log ACLs or centralised SIEM archive immutability.",
    how_to_fix: "Enable sensor uninstall and maintenance protection (uninstall_protection = ENABLED) on every assigned CrowdStrike Falcon sensor update policy, ensure every active host has an enabled policy applied, grant Sensor update policies: READ and Hosts: READ, and run again.",
    versions: &[RuleVersion {
        version: RULE_VERSION,
        checks: "Lists CrowdStrike Falcon sensor update policies (GET /policy/combined/sensor-update/v2) and active Falcon hosts (GET /devices/combined/devices/v1), joining each host via device_policies.sensor_update.policy_id to verify every active host runs an applied, enabled sensor update policy with settings.uninstall_protection = ENABLED. Partial coverage: protects Falcon endpoint telemetry sensor persistence against local removal/tampering only; does not inspect OS local event log ACLs or centralised SIEM archive immutability.",
        passes_when: "Both listings completed in full, at least one active host exists, and every active host has an applied, enabled sensor update policy with uninstall_protection = ENABLED.",
        fails_when: "Both listings completed in full and any active host lacks an applied, enabled sensor update policy with uninstall_protection = ENABLED (including DISABLED, MAINTENANCE_MODE, NOT_SUPPORTED, UNKNOWN, disabled policy, unapplied policy, or missing policy assignment).",
        insufficient_when: "Sensor update policies: READ or Hosts: READ is missing (HTTP 403), client credentials or bearer token failed authentication (HTTP 401), HTTP 429 exceeded the retry budget, pagination truncated before meta.pagination.total, or zero active Falcon hosts were returned.",
    }],
};

pub const JUDGE: Judge = Judge {
    rule_id: RULE.id,
    rule_version: RULE.version,
    judge: judge_uninstall_protection,
};

/// Recorded metadata for one CrowdStrike Falcon sensor update policy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PolicyEvidence {
    pub id: String,
    pub name: Option<String>,
    pub platform_name: Option<String>,
    pub enabled: Option<bool>,
    pub build: Option<String>,
    pub uninstall_protection: Option<String>,
    pub compliant: bool,
}

/// Evaluation standing of one active Falcon host's sensor uninstall protection.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostStanding {
    /// Host runs an applied, enabled sensor update policy with `uninstall_protection = ENABLED`.
    Protected,
    /// Host has no `device_policies.sensor_update` or a blank/missing `policy_id`.
    PolicyMissing,
    /// Host's `device_policies.sensor_update.policy_id` was not present in the policy listing.
    PolicyNotFound,
    /// Assigned sensor update policy is disabled (`enabled != true`).
    PolicyDisabled,
    /// Assigned sensor update policy is not applied on the host (`applied == false`).
    PolicyNotApplied,
    /// Assigned policy or host-reported state does not have `uninstall_protection = ENABLED`.
    ProtectionDisabled,
}

/// Per-host evaluation evidence recorded in the receipt.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HostResult {
    pub device_id: String,
    pub hostname: Option<String>,
    pub policy_id: Option<String>,
    pub policy_name: Option<String>,
    pub policy_applied: Option<bool>,
    pub policy_enabled: Option<bool>,
    pub policy_build: Option<String>,
    pub uninstall_protection: Option<String>,
    pub host_uninstall_protection: Option<String>,
    pub standing: HostStanding,
    pub reason: String,
}

/// Full sensor uninstall protection assessment stored in the receipt.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Assessment {
    pub outcome: Outcome,
    pub coverage: CoverageState,
    pub coverage_reasons: Vec<CoverageReason>,
    pub total_hosts: u32,
    pub protected_hosts: u32,
    pub unprotected_hosts: u32,
    pub total_policies: u32,
    pub policies: Vec<PolicyEvidence>,
    pub hosts: Vec<HostResult>,
}

/// Compact `O(1)` judged summary attached to [`CheckResult`] so portable exports always fit within
/// `portable::MAX_BYTES` (64 KiB) for any fleet size while replaying deterministically offline.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct JudgedInputs {
    pub judged: bool,
    pub total_hosts: u32,
    pub protected_hosts: u32,
    pub unprotected_hosts: u32,
    pub total_policies: u32,
}

impl JudgedInputs {
    /// Checks structural consistency and overflow safety using checked arithmetic.
    pub fn consistent(&self) -> bool {
        if !self.judged {
            return self.total_hosts == 0
                && self.protected_hosts == 0
                && self.unprotected_hosts == 0
                && self.total_policies == 0;
        }
        self.protected_hosts.checked_add(self.unprotected_hosts) == Some(self.total_hosts)
    }

    /// Recomputes the contract outcome from compact judged counts.
    pub fn outcome(&self) -> Option<ContractOutcome> {
        if !self.consistent() {
            return None;
        }
        if !self.judged || self.total_hosts == 0 {
            return Some(ContractOutcome::InsufficientEvidence);
        }
        if self.unprotected_hosts > 0 {
            Some(ContractOutcome::Failed)
        } else {
            Some(ContractOutcome::Passed)
        }
    }
}

/// Stored rule receipt for [`RULE`] inside `crowdstrike_falcon_runs.receipt`.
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

fn non_blank(value: Option<&str>) -> Option<&str> {
    value.map(str::trim).filter(|text| !text.is_empty())
}

fn is_uninstall_protection_enabled(value: Option<&str>) -> bool {
    non_blank(value).is_some_and(|raw| raw.eq_ignore_ascii_case("ENABLED"))
}

fn policy_display(policy: &SensorUpdatePolicy) -> String {
    non_blank(policy.name.as_deref())
        .unwrap_or_else(|| policy.id.trim())
        .to_owned()
}

fn opt_bool(value: Option<bool>) -> &'static str {
    match value {
        Some(true) => "true",
        Some(false) => "false",
        None => "missing",
    }
}

fn evaluate_host(host: &Host, policies_by_id: &BTreeMap<&str, &SensorUpdatePolicy>) -> HostResult {
    let device_id = host.device_id.trim().to_owned();
    let hostname = non_blank(host.hostname.as_deref()).map(str::to_owned);
    let assigned = host.sensor_update_policy.as_ref();
    let policy_id = assigned.and_then(|p| non_blank(p.policy_id.as_deref()));
    let policy_applied = assigned.and_then(|p| p.applied);
    let host_uninstall_protection = assigned
        .and_then(|p| non_blank(p.uninstall_protection.as_deref()))
        .map(str::to_owned);

    let Some(pid) = policy_id else {
        return HostResult {
            device_id,
            hostname,
            policy_id: None,
            policy_name: None,
            policy_applied,
            policy_enabled: None,
            policy_build: None,
            uninstall_protection: None,
            host_uninstall_protection,
            standing: HostStanding::PolicyMissing,
            reason:
                "Host has no assigned sensor_update policy_id in device_policies.sensor_update."
                    .to_owned(),
        };
    };

    let Some(policy) = policies_by_id.get(pid).copied() else {
        return HostResult {
            device_id,
            hostname,
            policy_id: Some(pid.to_owned()),
            policy_name: None,
            policy_applied,
            policy_enabled: None,
            policy_build: None,
            uninstall_protection: None,
            host_uninstall_protection,
            standing: HostStanding::PolicyNotFound,
            reason: format!(
                "Assigned sensor update policy {pid} was not found in the tenant's sensor update policies."
            ),
        };
    };

    let policy_name = non_blank(policy.name.as_deref()).map(str::to_owned);
    let policy_build = non_blank(policy.build.as_deref()).map(str::to_owned);
    let uninstall_protection = non_blank(policy.uninstall_protection.as_deref()).map(str::to_owned);
    let display = policy_display(policy);

    let (standing, reason) = if policy.enabled != Some(true) {
        (
            HostStanding::PolicyDisabled,
            format!(
                "Assigned sensor update policy {display} ({pid}) is not enabled (enabled = {}).",
                opt_bool(policy.enabled)
            ),
        )
    } else if !is_uninstall_protection_enabled(policy.uninstall_protection.as_deref()) {
        (
            HostStanding::ProtectionDisabled,
            format!(
                "Assigned sensor update policy {display} ({pid}) has uninstall_protection = {} (expected ENABLED).",
                uninstall_protection.as_deref().unwrap_or("missing")
            ),
        )
    } else if policy_applied == Some(false) {
        (
            HostStanding::PolicyNotApplied,
            format!(
                "Assigned sensor update policy {display} ({pid}) is not applied on the host (applied = false)."
            ),
        )
    } else if let Some(host_state) = host_uninstall_protection.as_deref()
        && !is_uninstall_protection_enabled(Some(host_state))
    {
        (
            HostStanding::ProtectionDisabled,
            format!(
                "Host reports device_policies.sensor_update.uninstall_protection = {host_state} (expected ENABLED)."
            ),
        )
    } else {
        (
            HostStanding::Protected,
            format!(
                "Host enforces applied, enabled sensor update policy {display} ({pid}) with uninstall_protection = ENABLED."
            ),
        )
    };

    HostResult {
        device_id,
        hostname,
        policy_id: Some(pid.to_owned()),
        policy_name,
        policy_applied,
        policy_enabled: policy.enabled,
        policy_build,
        uninstall_protection,
        host_uninstall_protection,
        standing,
        reason,
    }
}

fn evaluate(inputs: &Inputs) -> (Assessment, JudgedInputs) {
    if inputs.hosts_error.is_some() || inputs.sensor_update_policies_error.is_some() {
        let observed_any = !inputs.hosts.is_empty() || !inputs.sensor_update_policies.is_empty();
        let mut coverage = Coverage::complete();
        if let Some(error) = inputs.hosts_error {
            coverage = coverage.and(observed_any, coverage_reason(error));
        }
        if let Some(error) = inputs.sensor_update_policies_error {
            coverage = coverage.and(observed_any, coverage_reason(error));
        }
        return (
            Assessment {
                outcome: Outcome::InsufficientEvidence,
                coverage: coverage.state(),
                coverage_reasons: coverage.reasons().to_vec(),
                total_hosts: 0,
                protected_hosts: 0,
                unprotected_hosts: 0,
                total_policies: 0,
                policies: Vec::new(),
                hosts: Vec::new(),
            },
            JudgedInputs::default(),
        );
    }

    let deduped_policies = latest_by_id(&inputs.sensor_update_policies, |policy| policy.id.trim());
    let mut policies_by_id: BTreeMap<&str, &SensorUpdatePolicy> = BTreeMap::new();
    let mut policies = Vec::with_capacity(deduped_policies.len());
    for policy in deduped_policies {
        let id = policy.id.trim();
        if id.is_empty() {
            continue;
        }
        policies_by_id.insert(id, policy);
        let compliant = policy.enabled == Some(true)
            && is_uninstall_protection_enabled(policy.uninstall_protection.as_deref());
        policies.push(PolicyEvidence {
            id: id.to_owned(),
            name: non_blank(policy.name.as_deref()).map(str::to_owned),
            platform_name: non_blank(policy.platform_name.as_deref()).map(str::to_owned),
            enabled: policy.enabled,
            build: non_blank(policy.build.as_deref()).map(str::to_owned),
            uninstall_protection: non_blank(policy.uninstall_protection.as_deref())
                .map(str::to_owned),
            compliant,
        });
    }

    let deduped_hosts = latest_by_id(&inputs.hosts, |host| host.device_id.trim());
    let mut host_results = Vec::with_capacity(deduped_hosts.len());
    let mut protected_hosts: u32 = 0;
    let mut unprotected_hosts: u32 = 0;
    let mut overflowed = false;

    for host in deduped_hosts {
        let evaluated = evaluate_host(host, &policies_by_id);
        let target = if evaluated.standing == HostStanding::Protected {
            &mut protected_hosts
        } else {
            &mut unprotected_hosts
        };
        match target.checked_add(1) {
            Some(next) => *target = next,
            None => overflowed = true,
        }
        host_results.push(evaluated);
    }

    let total_hosts = (!overflowed)
        .then(|| protected_hosts.checked_add(unprotected_hosts))
        .flatten();
    let total_policies = u32::try_from(policies.len()).ok();
    let (Some(total_hosts), Some(total_policies)) = (total_hosts, total_policies) else {
        return (
            Assessment {
                outcome: Outcome::InsufficientEvidence,
                coverage: CoverageState::Unknown,
                coverage_reasons: vec![CoverageReason::SourceUnavailable],
                total_hosts: 0,
                protected_hosts: 0,
                unprotected_hosts: 0,
                total_policies: 0,
                policies: Vec::new(),
                hosts: Vec::new(),
            },
            JudgedInputs::default(),
        );
    };

    let judged = JudgedInputs {
        judged: true,
        total_hosts,
        protected_hosts,
        unprotected_hosts,
        total_policies,
    };
    let outcome = Outcome::from_contract(
        judged
            .outcome()
            .unwrap_or(ContractOutcome::InsufficientEvidence),
    );
    let coverage = Coverage::complete();

    (
        Assessment {
            outcome,
            coverage: coverage.state(),
            coverage_reasons: coverage.reasons().to_vec(),
            total_hosts,
            protected_hosts,
            unprotected_hosts,
            total_policies,
            policies,
            hosts: host_results,
        },
        judged,
    )
}

/// Evaluates `inputs` for sensor uninstall and maintenance protection.
pub fn assess(inputs: &Inputs) -> Assessment {
    evaluate(inputs).0
}

fn judge_uninstall_protection(judged: &Judged<'_>) -> Option<ContractOutcome> {
    if !judged.settings.all().is_empty() {
        return None;
    }
    let inputs = serde_json::from_value::<JudgedInputs>(judged.judged.clone())
        .ok()
        .filter(JudgedInputs::consistent)?;
    inputs.outcome()
}

fn policy_observation(policy: &PolicyEvidence, observed_at: DateTime<Utc>) -> Observation {
    let label_name = policy.name.as_deref().unwrap_or(&policy.id);
    Observation {
        key: format!("policy-{}", policy.id),
        label: format!("Sensor update policy {label_name}"),
        detail: format!(
            "Policy id {}; name {}; platform {}; enabled {}; build {}; uninstall_protection {}.",
            policy.id,
            policy.name.as_deref().unwrap_or("unnamed"),
            policy.platform_name.as_deref().unwrap_or("unknown"),
            opt_bool(policy.enabled),
            policy.build.as_deref().unwrap_or("unknown"),
            policy.uninstall_protection.as_deref().unwrap_or("missing"),
        ),
        source: format!("{SOURCE}, sensor update policy {}", policy.id),
        observed_at,
    }
}

fn host_observation(host: &HostResult, observed_at: DateTime<Utc>) -> Observation {
    let label_name = host.hostname.as_deref().unwrap_or(&host.device_id);
    Observation {
        key: format!("host-{}", host.device_id),
        label: format!("Host {label_name}"),
        detail: format!(
            "Device {}; hostname {}; sensor_update.policy_id {}; applied {}; policy enabled {}; build {}; uninstall_protection {}. {}",
            host.device_id,
            host.hostname.as_deref().unwrap_or("none"),
            host.policy_id.as_deref().unwrap_or("none"),
            opt_bool(host.policy_applied),
            opt_bool(host.policy_enabled),
            host.policy_build.as_deref().unwrap_or("unknown"),
            host.uninstall_protection.as_deref().unwrap_or("missing"),
            host.reason,
        ),
        source: format!("{SOURCE}, host {}", host.device_id),
        observed_at,
    }
}

enum ListedItem<'a> {
    Host(&'a HostResult),
    Policy(&'a PolicyEvidence),
}

impl ListedItem<'_> {
    fn observation(&self, observed_at: DateTime<Utc>) -> Observation {
        match self {
            Self::Host(host) => host_observation(host, observed_at),
            Self::Policy(policy) => policy_observation(policy, observed_at),
        }
    }
}

/// Builds the portable [`CheckResult`] for [`RULE`], attaching compact `O(1)` `JudgedInputs` on
/// every run and binary-searching listed host/policy observations to guarantee the export stays
/// within `portable::MAX_BYTES` (64 KiB).
pub fn result(
    workspace: &str,
    target_id: &str,
    target_name: &str,
    inputs: &Inputs,
    assessment: &Assessment,
    started_at: DateTime<Utc>,
) -> CheckResult {
    let finished_at = inputs.observed_at;
    let (_, judged_inputs) = evaluate(inputs);
    let judged = serde_json::to_value(&judged_inputs).unwrap_or_default();

    let summary_detail = if inputs.hosts_error.is_some()
        || inputs.sensor_update_policies_error.is_some()
    {
        let mut parts = Vec::with_capacity(2);
        if let Some(error) = inputs.hosts_error {
            parts.push(source_error_detail(
                error,
                HOSTS_ENDPOINT,
                HOSTS_SCOPE,
                "hosts",
            ));
        }
        if let Some(error) = inputs.sensor_update_policies_error {
            parts.push(source_error_detail(
                error,
                POLICIES_ENDPOINT,
                SENSOR_UPDATE_POLICIES_SCOPE,
                "sensor update policies",
            ));
        }
        parts.join(" ")
    } else if assessment.total_hosts == 0 {
        format!(
            "CrowdStrike Falcon returned 0 active hosts ({} sensor update policies read), so sensor uninstall and maintenance protection cannot be judged.",
            assessment.total_policies
        )
    } else {
        format!(
            "{} of {} active Falcon hosts enforce an applied, enabled sensor update policy with uninstall_protection = ENABLED; {} unprotected across {} sensor update policies.",
            assessment.protected_hosts,
            assessment.total_hosts,
            assessment.unprotected_hosts,
            assessment.total_policies,
        )
    };

    let mut facts = vec![
        Observation {
            key: "sensor-uninstall-protection".to_owned(),
            label: "Sensor uninstall protection".to_owned(),
            detail: summary_detail,
            source: SOURCE.to_owned(),
            observed_at: finished_at,
        },
        Observation {
            key: "coverage-scope".to_owned(),
            label: "Coverage scope".to_owned(),
            detail: PARTIAL_COVERAGE_CAVEAT.to_owned(),
            source: SOURCE.to_owned(),
            observed_at: finished_at,
        },
    ];

    if inputs.hosts_error == Some(SourceError::ScopeDenied) {
        facts.push(Observation {
            key: format!("scope-{HOSTS_SCOPE}"),
            label: "Scope not granted".to_owned(),
            detail: format!(
                "CrowdStrike Falcon refused {HOSTS_ENDPOINT}, which requires {HOSTS_SCOPE}."
            ),
            source: SOURCE.to_owned(),
            observed_at: finished_at,
        });
    }
    if inputs.sensor_update_policies_error == Some(SourceError::ScopeDenied) {
        facts.push(Observation {
            key: format!("scope-{SENSOR_UPDATE_POLICIES_SCOPE}"),
            label: "Scope not granted".to_owned(),
            detail: format!(
                "CrowdStrike Falcon refused {POLICIES_ENDPOINT}, which requires {SENSOR_UPDATE_POLICIES_SCOPE}."
            ),
            source: SOURCE.to_owned(),
            observed_at: finished_at,
        });
    }

    // Prioritize unprotected hosts first, then sensor update policies (non-compliant first), then
    // protected hosts so failures and policy metadata always survive `portable::MAX_BYTES` trimming.
    let mut listed: Vec<ListedItem<'_>> =
        Vec::with_capacity(assessment.hosts.len() + assessment.policies.len());
    for host in &assessment.hosts {
        if host.standing != HostStanding::Protected {
            listed.push(ListedItem::Host(host));
        }
    }
    for policy in &assessment.policies {
        if !policy.compliant {
            listed.push(ListedItem::Policy(policy));
        }
    }
    for policy in &assessment.policies {
        if policy.compliant {
            listed.push(ListedItem::Policy(policy));
        }
    }
    for host in &assessment.hosts {
        if host.standing == HostStanding::Protected {
            listed.push(ListedItem::Host(host));
        }
    }

    let description = if inputs.hosts_error.is_some()
        || inputs.sensor_update_policies_error.is_some()
    {
        "CrowdStrike Falcon sensor uninstall and maintenance protection could not be judged because the host or sensor update policy listing was incomplete."
                .to_owned()
    } else if assessment.total_hosts == 0 {
        "CrowdStrike Falcon sensor uninstall and maintenance protection could not be judged because no active Falcon hosts were returned."
                .to_owned()
    } else {
        format!(
            "CrowdStrike Falcon sensor uninstall and maintenance protection across {} active hosts and {} sensor update policies (partial ISM-1815 coverage: protects Falcon sensor persistence only).",
            assessment.total_hosts, assessment.total_policies
        )
    };

    let keeping = |kept: usize| {
        let mut observations = facts.clone();
        observations.extend(
            listed[..kept]
                .iter()
                .map(|item| item.observation(finished_at)),
        );
        if kept < listed.len() {
            observations.push(Observation {
                key: "items-not-listed".to_owned(),
                label: "Not listed".to_owned(),
                detail: format!(
                    "{} more host or sensor update policy records are counted above and not listed here; the run's receipt holds each of them.",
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
            observations,
            description.clone(),
        )
        .with_judged(judged.clone())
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
        time::Duration as StdDuration,
    };

    use axum::http::StatusCode;
    use serde_json::{Value, json};

    use super::*;
    use crate::{
        connector_contract::health::HealthState,
        crowdstrike_falcon::{
            Config, Failure,
            client::{ClientSecret, Falcon, SENSOR_UPDATE_POLICIES_PAGE_LIMIT},
            deadline, observe_all,
            rules::{self, HostSensorUpdatePolicy, Receipt, RuleSettings},
            test_support::{
                ACCESS_TOKEN, CLIENT_ID, CLIENT_SECRET, FakeFalcon, HOSTS_FIRST_PAGE, Page,
                alerts_query_path, hosts_page, offset_page, secret_file,
                sensor_update_policies_path,
            },
        },
        test_settings::Settings,
    };

    const WORKSPACE: &str = "northwind";
    const FAST_BACKOFF: StdDuration = StdDuration::from_millis(1);

    fn policy_json(
        id: &str,
        name: &str,
        platform_name: &str,
        enabled: bool,
        build: &str,
        uninstall_protection: Option<&str>,
    ) -> Value {
        json!({
            "id": id,
            "name": name,
            "platform_name": platform_name,
            "enabled": enabled,
            "settings": {
                "build": build,
                "uninstall_protection": uninstall_protection,
            }
        })
    }

    fn host_json(
        device_id: &str,
        hostname: &str,
        policy_id: Option<&str>,
        applied: Option<bool>,
        host_uninstall_protection: Option<&str>,
    ) -> Value {
        let mut sensor_update = serde_json::Map::new();
        if let Some(pid) = policy_id {
            sensor_update.insert("policy_id".to_owned(), json!(pid));
        }
        if let Some(applied) = applied {
            sensor_update.insert("applied".to_owned(), json!(applied));
        }
        if let Some(protection) = host_uninstall_protection {
            sensor_update.insert("uninstall_protection".to_owned(), json!(protection));
        }
        json!({
            "device_id": device_id,
            "serial_number": format!("SN-{device_id}"),
            "hostname": hostname,
            "platform_name": "Windows",
            "os_version": "Windows 11",
            "agent_version": "7.20.19001.0",
            "last_seen": Utc::now().to_rfc3339(),
            "status": "normal",
            "reduced_functionality_mode": "no",
            "device_policies": {
                "sensor_update": Value::Object(sensor_update),
            }
        })
    }

    fn sample_host(
        device_id: &str,
        hostname: Option<&str>,
        policy: Option<HostSensorUpdatePolicy>,
    ) -> Host {
        Host {
            device_id: device_id.to_owned(),
            serial_number: Some(format!("SN-{device_id}")),
            hostname: hostname.map(str::to_owned),
            platform_name: Some("Windows".to_owned()),
            os_version: Some("Windows 11".to_owned()),
            agent_version: Some("7.20.19001.0".to_owned()),
            last_seen: Some(Utc::now()),
            status: Some("normal".to_owned()),
            reduced_functionality_mode: Some("no".to_owned()),
            product_type_desc: Some("Workstation".to_owned()),
            groups: Vec::new(),
            tags: Vec::new(),
            sensor_update_policy: policy,
        }
    }

    fn sample_policy(
        id: &str,
        name: &str,
        platform_name: &str,
        enabled: Option<bool>,
        build: Option<&str>,
        uninstall_protection: Option<&str>,
    ) -> SensorUpdatePolicy {
        SensorUpdatePolicy {
            id: id.to_owned(),
            name: Some(name.to_owned()),
            platform_name: Some(platform_name.to_owned()),
            enabled,
            build: build.map(str::to_owned),
            uninstall_protection: uninstall_protection.map(str::to_owned),
        }
    }

    fn verify_offline_replay(
        inputs: &Inputs,
        assessment: &Assessment,
        started_at: DateTime<Utc>,
    ) -> (CheckResult, portable::Bundle) {
        let check = result(
            WORKSPACE,
            "https://api.crowdstrike.com",
            "CrowdStrike Falcon (us-1)",
            inputs,
            assessment,
            started_at,
        );
        let bundle = portable::export(WORKSPACE, &check).unwrap();
        let verified = bundle.replay_judged([RULE], &[JUDGE]).unwrap();
        assert_eq!(verified.outcome, assessment.outcome.contract());
        assert_eq!(verified.outcome, check.outcome());
        assert!(!verified.check_id.is_empty());
        assert!(verified.settings.is_empty());

        let rule_receipt = RuleReceipt::new(inputs);
        assert_eq!(rule_receipt.assessment, *assessment);
        assert_eq!(
            rule_receipt.replay_recorded(inputs),
            Some(assessment.outcome)
        );

        let full_receipt = Receipt::new_all(inputs.clone(), &RuleSettings::defaults());
        assert_eq!(
            full_receipt.stored_outcome_for(RULE_ID),
            Some(assessment.outcome)
        );
        assert_eq!(
            full_receipt.replay_rule(RULE_ID, None),
            Some(assessment.outcome)
        );
        (check, bundle)
    }

    #[tokio::test]
    async fn all_hosts_protected_passes_with_paginated_policies_and_replays_offline() {
        let fake = FakeFalcon::start().await;
        fake.serve_extra_endpoints_empty();

        // Page 1 uses echoed-offset style (offset: 0, total: 2, 1 item); page 2 uses offset=1.
        fake.set(
            &sensor_update_policies_path(None),
            vec![Page::ok(offset_page(
                vec![policy_json(
                    "pol-win-prod",
                    "Windows Prod Update",
                    "Windows",
                    true,
                    "18804",
                    Some("ENABLED"),
                )],
                Some(0),
                Some(1),
                Some(2),
                Vec::new(),
            ))],
        );
        fake.set(
            &sensor_update_policies_path(Some("1")),
            vec![Page::ok(offset_page(
                vec![policy_json(
                    "pol-mac-prod",
                    "macOS Prod Update",
                    "Mac",
                    true,
                    "18805",
                    Some(" enabled "),
                )],
                Some(2),
                Some(1),
                Some(2),
                Vec::new(),
            ))],
        );
        fake.set(
            HOSTS_FIRST_PAGE,
            vec![Page::ok(hosts_page(
                vec![
                    host_json(
                        "aid-win-1",
                        "ws-01.northwind.example",
                        Some("pol-win-prod"),
                        Some(true),
                        Some("ENABLED"),
                    ),
                    host_json(
                        "aid-mac-2",
                        "mac-02.northwind.example",
                        Some("pol-mac-prod"),
                        None,
                        None,
                    ),
                ],
                None,
                None,
                Some(2),
                Vec::new(),
            ))],
        );

        let (_dir, file) = secret_file();
        let config = Config::fixture_with_backoff(
            WORKSPACE,
            fake.origin.clone(),
            CLIENT_ID,
            file,
            FAST_BACKOFF,
        );
        let collected = observe_all(&config, None, &RuleSettings::defaults(), deadline()).await;

        assert_eq!(collected.failure, None);
        assert_eq!(collected.health.state, HealthState::Verified);
        assert_eq!(fake.hits(&sensor_update_policies_path(None)), 1);
        assert_eq!(fake.hits(&sensor_update_policies_path(Some("1"))), 1);

        let stored = collected
            .receipt
            .sensor_uninstall_protection
            .as_ref()
            .unwrap();
        let assessment = &stored.assessment;
        assert_eq!(assessment.outcome, Outcome::Passed);
        assert_eq!(assessment.coverage, CoverageState::Complete);
        assert!(assessment.coverage_reasons.is_empty());
        assert_eq!(assessment.total_hosts, 2);
        assert_eq!(assessment.protected_hosts, 2);
        assert_eq!(assessment.unprotected_hosts, 0);
        assert_eq!(assessment.total_policies, 2);
        assert!(assessment.policies.iter().all(|policy| policy.compliant));
        assert!(
            assessment
                .hosts
                .iter()
                .all(|host| host.standing == HostStanding::Protected)
        );

        // Verify per-policy and per-host evidence fields and partial-coverage caveat.
        let win_policy = assessment
            .policies
            .iter()
            .find(|p| p.id == "pol-win-prod")
            .unwrap();
        assert_eq!(win_policy.name.as_deref(), Some("Windows Prod Update"));
        assert_eq!(win_policy.platform_name.as_deref(), Some("Windows"));
        assert_eq!(win_policy.enabled, Some(true));
        assert_eq!(win_policy.build.as_deref(), Some("18804"));
        assert_eq!(win_policy.uninstall_protection.as_deref(), Some("ENABLED"));

        let win_host = assessment
            .hosts
            .iter()
            .find(|h| h.device_id == "aid-win-1")
            .unwrap();
        assert_eq!(
            win_host.hostname.as_deref(),
            Some("ws-01.northwind.example")
        );
        assert_eq!(win_host.policy_id.as_deref(), Some("pol-win-prod"));

        let (check, _) =
            verify_offline_replay(&collected.receipt.inputs, assessment, collected.started_at);
        let caveat = check
            .observations()
            .iter()
            .find(|obs| obs.key == "coverage-scope")
            .unwrap();
        assert!(caveat.detail.contains("OS local event log ACLs"));
        assert!(caveat.detail.contains("SIEM archive immutability"));
        assert!(
            check
                .observations()
                .iter()
                .any(|obs| obs.key == "policy-pol-win-prod" && obs.detail.contains("18804"))
        );
        assert!(
            check
                .observations()
                .iter()
                .any(|obs| obs.key == "host-aid-win-1" && obs.detail.contains("pol-win-prod"))
        );
    }

    #[test]
    fn host_with_disabled_or_maintenance_uninstall_protection_fails_and_replays() {
        let now = Utc::now();
        for bad_state in [
            Some("DISABLED"),
            Some("MAINTENANCE_MODE"),
            Some("NOT_SUPPORTED"),
            Some("UNKNOWN"),
            None,
        ] {
            let mut inputs = Inputs::empty(now);
            inputs.sensor_update_policies = vec![
                sample_policy(
                    "pol-good",
                    "Good Policy",
                    "Windows",
                    Some(true),
                    Some("18804"),
                    Some("ENABLED"),
                ),
                sample_policy(
                    "pol-bad",
                    "Bad Policy",
                    "Windows",
                    Some(true),
                    Some("18804"),
                    bad_state,
                ),
            ];
            inputs.hosts = vec![
                sample_host(
                    "aid-1",
                    Some("ok.northwind.example"),
                    Some(HostSensorUpdatePolicy {
                        policy_id: Some("pol-good".to_owned()),
                        applied: Some(true),
                        uninstall_protection: Some("ENABLED".to_owned()),
                    }),
                ),
                sample_host(
                    "aid-2",
                    Some("bad.northwind.example"),
                    Some(HostSensorUpdatePolicy {
                        policy_id: Some("pol-bad".to_owned()),
                        applied: Some(true),
                        uninstall_protection: bad_state.map(str::to_owned),
                    }),
                ),
            ];

            let assessment = assess(&inputs);
            assert_eq!(assessment.outcome, Outcome::Failed, "state={bad_state:?}");
            assert_eq!(assessment.protected_hosts, 1);
            assert_eq!(assessment.unprotected_hosts, 1);
            let bad_host = assessment
                .hosts
                .iter()
                .find(|h| h.device_id == "aid-2")
                .unwrap();
            assert_eq!(bad_host.standing, HostStanding::ProtectionDisabled);
            verify_offline_replay(&inputs, &assessment, now);
        }

        // Host-level contradiction (policy says ENABLED, host reports DISABLED) also fails.
        let mut contradiction = Inputs::empty(now);
        contradiction.sensor_update_policies = vec![sample_policy(
            "pol-good",
            "Good Policy",
            "Windows",
            Some(true),
            Some("18804"),
            Some("ENABLED"),
        )];
        contradiction.hosts = vec![sample_host(
            "aid-contra",
            Some("contra.northwind.example"),
            Some(HostSensorUpdatePolicy {
                policy_id: Some("pol-good".to_owned()),
                applied: Some(true),
                uninstall_protection: Some("DISABLED".to_owned()),
            }),
        )];
        let assessment = assess(&contradiction);
        assert_eq!(assessment.outcome, Outcome::Failed);
        assert_eq!(
            assessment.hosts[0].standing,
            HostStanding::ProtectionDisabled
        );
        verify_offline_replay(&contradiction, &assessment, now);
    }

    #[test]
    fn disabled_missing_orphan_or_unapplied_policy_fails_and_replays() {
        let now = Utc::now();
        let mut inputs = Inputs::empty(now);
        inputs.sensor_update_policies = vec![
            sample_policy(
                "pol-enabled",
                "Enabled Protected",
                "Mac",
                Some(true),
                Some("18805"),
                Some("ENABLED"),
            ),
            sample_policy(
                "pol-disabled",
                "Disabled Protected",
                "Windows",
                Some(false),
                Some("18804"),
                Some("ENABLED"),
            ),
        ];
        inputs.hosts = vec![
            sample_host(
                "aid-disabled",
                Some("disabled.northwind.example"),
                Some(HostSensorUpdatePolicy {
                    policy_id: Some("pol-disabled".to_owned()),
                    applied: Some(true),
                    uninstall_protection: None,
                }),
            ),
            sample_host("aid-missing", Some("missing.northwind.example"), None),
            sample_host(
                "aid-blank",
                Some("blank.northwind.example"),
                Some(HostSensorUpdatePolicy {
                    policy_id: Some("   ".to_owned()),
                    applied: Some(true),
                    uninstall_protection: None,
                }),
            ),
            sample_host(
                "aid-orphan",
                Some("orphan.northwind.example"),
                Some(HostSensorUpdatePolicy {
                    policy_id: Some("pol-nonexistent".to_owned()),
                    applied: Some(true),
                    uninstall_protection: None,
                }),
            ),
            sample_host(
                "aid-unapplied",
                Some("unapplied.northwind.example"),
                Some(HostSensorUpdatePolicy {
                    policy_id: Some("pol-enabled".to_owned()),
                    applied: Some(false),
                    uninstall_protection: None,
                }),
            ),
        ];

        let assessment = assess(&inputs);
        assert_eq!(assessment.outcome, Outcome::Failed);
        assert_eq!(assessment.total_hosts, 5);
        assert_eq!(assessment.protected_hosts, 0);
        assert_eq!(assessment.unprotected_hosts, 5);

        let standing = |id: &str| {
            assessment
                .hosts
                .iter()
                .find(|h| h.device_id == id)
                .unwrap()
                .standing
        };
        assert_eq!(standing("aid-disabled"), HostStanding::PolicyDisabled);
        assert_eq!(standing("aid-missing"), HostStanding::PolicyMissing);
        assert_eq!(standing("aid-blank"), HostStanding::PolicyMissing);
        assert_eq!(standing("aid-orphan"), HostStanding::PolicyNotFound);
        assert_eq!(standing("aid-unapplied"), HostStanding::PolicyNotApplied);

        verify_offline_replay(&inputs, &assessment, now);
    }

    #[test]
    fn zero_hosts_yields_insufficient_evidence_and_replays_offline() {
        let now = Utc::now();
        let mut inputs = Inputs::empty(now);
        inputs.sensor_update_policies = vec![sample_policy(
            "pol-win",
            "Windows Prod",
            "Windows",
            Some(true),
            Some("18804"),
            Some("ENABLED"),
        )];

        let assessment = assess(&inputs);
        assert_eq!(assessment.outcome, Outcome::InsufficientEvidence);
        assert_eq!(assessment.coverage, CoverageState::Complete);
        assert!(assessment.coverage_reasons.is_empty());
        assert_eq!(assessment.total_hosts, 0);
        assert_eq!(assessment.total_policies, 1);

        verify_offline_replay(&inputs, &assessment, now);
    }

    #[tokio::test]
    async fn missing_scope_403_and_expired_credential_401_classified_separately() {
        // 1. Missing Sensor update policies: READ (403) -> MissingPermission, never a pass.
        {
            let fake = FakeFalcon::start().await;
            fake.serve_extra_endpoints_empty();
            fake.set(
                HOSTS_FIRST_PAGE,
                vec![Page::ok(hosts_page(
                    vec![host_json(
                        "aid-1",
                        "ws-01.northwind.example",
                        Some("pol-1"),
                        Some(true),
                        Some("ENABLED"),
                    )],
                    None,
                    None,
                    Some(1),
                    Vec::new(),
                ))],
            );
            fake.set(
                &sensor_update_policies_path(None),
                vec![Page::status(StatusCode::FORBIDDEN)],
            );

            let (_dir, file) = secret_file();
            let config = Config::fixture_with_backoff(
                WORKSPACE,
                fake.origin.clone(),
                CLIENT_ID,
                file,
                FAST_BACKOFF,
            );
            let collected = observe_all(&config, None, &RuleSettings::defaults(), deadline()).await;
            let assessment = &collected
                .receipt
                .sensor_uninstall_protection
                .as_ref()
                .unwrap()
                .assessment;

            assert_eq!(assessment.outcome, Outcome::InsufficientEvidence);
            assert_eq!(assessment.coverage, CoverageState::Partial);
            assert_eq!(
                assessment.coverage_reasons,
                vec![CoverageReason::MissingPermission]
            );
            assert_eq!(collected.health.state, HealthState::Degraded);
            assert_eq!(
                collected.health.reason,
                Some(CoverageReason::MissingPermission)
            );
            let (check, _) =
                verify_offline_replay(&collected.receipt.inputs, assessment, collected.started_at);
            assert!(check.observations().iter().any(|obs| {
                obs.key == format!("scope-{SENSOR_UPDATE_POLICIES_SCOPE}")
                    && obs.detail.contains(SENSOR_UPDATE_POLICIES_SCOPE)
            }));
        }

        // 2. Missing Hosts: READ (403) -> MissingPermission naming Hosts: READ.
        {
            let fake = FakeFalcon::start().await;
            fake.serve_extra_endpoints_empty();
            fake.deny_hosts_scope();

            let (_dir, file) = secret_file();
            let config = Config::fixture_with_backoff(
                WORKSPACE,
                fake.origin.clone(),
                CLIENT_ID,
                file,
                FAST_BACKOFF,
            );
            let collected = observe_all(&config, None, &RuleSettings::defaults(), deadline()).await;
            let assessment = &collected
                .receipt
                .sensor_uninstall_protection
                .as_ref()
                .unwrap()
                .assessment;

            assert_eq!(assessment.outcome, Outcome::InsufficientEvidence);
            assert_eq!(
                assessment.coverage_reasons,
                vec![CoverageReason::MissingPermission]
            );
            let (check, _) =
                verify_offline_replay(&collected.receipt.inputs, assessment, collected.started_at);
            assert!(check.observations().iter().any(|obs| {
                obs.key == format!("scope-{HOSTS_SCOPE}") && obs.detail.contains(HOSTS_SCOPE)
            }));
        }

        // 3. HTTP 401 on sensor-update policies -> Authentication -> SourceUnavailable + Revoked,
        // NEVER classified as MissingPermission.
        {
            let fake = FakeFalcon::start().await;
            fake.serve_extra_endpoints_empty();
            fake.set(
                HOSTS_FIRST_PAGE,
                vec![Page::ok(hosts_page(
                    vec![host_json(
                        "aid-1",
                        "ws-01.northwind.example",
                        Some("pol-1"),
                        Some(true),
                        Some("ENABLED"),
                    )],
                    None,
                    None,
                    Some(1),
                    Vec::new(),
                ))],
            );
            fake.set(
                &sensor_update_policies_path(None),
                vec![Page::status(StatusCode::UNAUTHORIZED)],
            );

            let (_dir, file) = secret_file();
            let config = Config::fixture_with_backoff(
                WORKSPACE,
                fake.origin.clone(),
                CLIENT_ID,
                file,
                FAST_BACKOFF,
            );
            let collected = observe_all(&config, None, &RuleSettings::defaults(), deadline()).await;
            let assessment = &collected
                .receipt
                .sensor_uninstall_protection
                .as_ref()
                .unwrap()
                .assessment;

            assert_eq!(assessment.outcome, Outcome::InsufficientEvidence);
            assert_eq!(
                assessment.coverage_reasons,
                vec![CoverageReason::SourceUnavailable]
            );
            assert!(
                !assessment
                    .coverage_reasons
                    .contains(&CoverageReason::MissingPermission)
            );
            assert_eq!(collected.health.state, HealthState::Revoked);
            assert_eq!(collected.health.reason, None);
            let (check, _) =
                verify_offline_replay(&collected.receipt.inputs, assessment, collected.started_at);
            assert!(
                !check
                    .observations()
                    .iter()
                    .any(|obs| obs.key.starts_with("scope-"))
            );
        }

        // 4. Unrelated Alerts: READ 403 must not block IAN-509 or leak into IAN-509 observations.
        {
            let fake = FakeFalcon::start().await;
            fake.serve_extra_endpoints_empty();
            fake.set(
                &alerts_query_path(None),
                vec![Page::status(StatusCode::FORBIDDEN)],
            );
            fake.set(
                &sensor_update_policies_path(None),
                vec![Page::ok(offset_page(
                    vec![policy_json(
                        "pol-1",
                        "Prod",
                        "Windows",
                        true,
                        "18804",
                        Some("ENABLED"),
                    )],
                    Some(0),
                    Some(SENSOR_UPDATE_POLICIES_PAGE_LIMIT),
                    Some(1),
                    Vec::new(),
                ))],
            );
            fake.set(
                HOSTS_FIRST_PAGE,
                vec![Page::ok(hosts_page(
                    vec![host_json(
                        "aid-1",
                        "ws-01.northwind.example",
                        Some("pol-1"),
                        Some(true),
                        Some("ENABLED"),
                    )],
                    None,
                    None,
                    Some(1),
                    Vec::new(),
                ))],
            );

            let (_dir, file) = secret_file();
            let config = Config::fixture_with_backoff(
                WORKSPACE,
                fake.origin.clone(),
                CLIENT_ID,
                file,
                FAST_BACKOFF,
            );
            let collected = observe_all(&config, None, &RuleSettings::defaults(), deadline()).await;
            let assessment = &collected
                .receipt
                .sensor_uninstall_protection
                .as_ref()
                .unwrap()
                .assessment;

            assert_eq!(assessment.outcome, Outcome::Passed);
            let (check, _) =
                verify_offline_replay(&collected.receipt.inputs, assessment, collected.started_at);
            assert!(
                !check
                    .observations()
                    .iter()
                    .any(|obs| obs.key.starts_with("scope-"))
            );
        }
    }

    #[tokio::test]
    async fn rate_limit_429_and_incomplete_pagination_yield_insufficient_evidence() {
        // 1. HTTP 429 beyond retries on sensor update policies -> RateLimit.
        {
            let fake = FakeFalcon::start().await;
            fake.serve_extra_endpoints_empty();
            fake.set(
                HOSTS_FIRST_PAGE,
                vec![Page::ok(hosts_page(
                    vec![host_json(
                        "aid-1",
                        "ws-01.northwind.example",
                        Some("pol-1"),
                        Some(true),
                        Some("ENABLED"),
                    )],
                    None,
                    None,
                    Some(1),
                    Vec::new(),
                ))],
            );
            fake.set(
                &sensor_update_policies_path(None),
                vec![Page::status(StatusCode::TOO_MANY_REQUESTS)],
            );

            let (_dir, file) = secret_file();
            let config = Config::fixture_with_backoff(
                WORKSPACE,
                fake.origin.clone(),
                CLIENT_ID,
                file,
                FAST_BACKOFF,
            );
            let collected = observe_all(&config, None, &RuleSettings::defaults(), deadline()).await;
            let assessment = &collected
                .receipt
                .sensor_uninstall_protection
                .as_ref()
                .unwrap()
                .assessment;

            assert_eq!(assessment.outcome, Outcome::InsufficientEvidence);
            assert_eq!(assessment.coverage_reasons, vec![CoverageReason::RateLimit]);
            verify_offline_replay(&collected.receipt.inputs, assessment, collected.started_at);
        }

        // 2. Sensor update policies listing ends before meta.pagination.total -> PaginationGap.
        {
            let fake = FakeFalcon::start().await;
            fake.serve_extra_endpoints_empty();
            fake.set(
                HOSTS_FIRST_PAGE,
                vec![Page::ok(hosts_page(
                    vec![host_json(
                        "aid-1",
                        "ws-01.northwind.example",
                        Some("pol-1"),
                        Some(true),
                        Some("ENABLED"),
                    )],
                    None,
                    None,
                    Some(1),
                    Vec::new(),
                ))],
            );
            fake.set(
                &sensor_update_policies_path(None),
                vec![Page::ok(offset_page(
                    vec![policy_json(
                        "pol-1",
                        "Prod",
                        "Windows",
                        true,
                        "18804",
                        Some("ENABLED"),
                    )],
                    None,
                    Some(SENSOR_UPDATE_POLICIES_PAGE_LIMIT),
                    Some(3),
                    Vec::new(),
                ))],
            );

            let (_dir, file) = secret_file();
            let config = Config::fixture_with_backoff(
                WORKSPACE,
                fake.origin.clone(),
                CLIENT_ID,
                file,
                FAST_BACKOFF,
            );
            let collected = observe_all(&config, None, &RuleSettings::defaults(), deadline()).await;
            let assessment = &collected
                .receipt
                .sensor_uninstall_protection
                .as_ref()
                .unwrap()
                .assessment;

            assert_eq!(assessment.outcome, Outcome::InsufficientEvidence);
            assert_eq!(
                assessment.coverage_reasons,
                vec![CoverageReason::PaginationGap]
            );
            verify_offline_replay(&collected.receipt.inputs, assessment, collected.started_at);
        }

        // 3. Hosts listing ends before meta.pagination.total -> PaginationGap, never a pass.
        {
            let fake = FakeFalcon::start().await;
            fake.serve_extra_endpoints_empty();
            fake.set(
                &sensor_update_policies_path(None),
                vec![Page::ok(offset_page(
                    vec![policy_json(
                        "pol-1",
                        "Prod",
                        "Windows",
                        true,
                        "18804",
                        Some("ENABLED"),
                    )],
                    Some(0),
                    Some(SENSOR_UPDATE_POLICIES_PAGE_LIMIT),
                    Some(1),
                    Vec::new(),
                ))],
            );
            fake.set(
                HOSTS_FIRST_PAGE,
                vec![Page::ok(hosts_page(
                    vec![host_json(
                        "aid-1",
                        "ws-01.northwind.example",
                        Some("pol-1"),
                        Some(true),
                        Some("ENABLED"),
                    )],
                    None,
                    None,
                    Some(5),
                    Vec::new(),
                ))],
            );

            let (_dir, file) = secret_file();
            let config = Config::fixture_with_backoff(
                WORKSPACE,
                fake.origin.clone(),
                CLIENT_ID,
                file,
                FAST_BACKOFF,
            );
            let collected = observe_all(&config, None, &RuleSettings::defaults(), deadline()).await;
            let assessment = &collected
                .receipt
                .sensor_uninstall_protection
                .as_ref()
                .unwrap()
                .assessment;

            assert_eq!(assessment.outcome, Outcome::InsufficientEvidence);
            assert_eq!(
                assessment.coverage_reasons,
                vec![CoverageReason::PaginationGap]
            );
            verify_offline_replay(&collected.receipt.inputs, assessment, collected.started_at);
        }

        // 4. Missing meta.pagination on sensor update policies -> PaginationGap.
        {
            let fake = FakeFalcon::start().await;
            fake.serve_extra_endpoints_empty();
            fake.set(
                HOSTS_FIRST_PAGE,
                vec![Page::ok(hosts_page(
                    vec![host_json(
                        "aid-1",
                        "ws-01.northwind.example",
                        Some("pol-1"),
                        Some(true),
                        Some("ENABLED"),
                    )],
                    None,
                    None,
                    Some(1),
                    Vec::new(),
                ))],
            );
            fake.set(
                &sensor_update_policies_path(None),
                vec![Page::ok(json!({
                    "meta": {},
                    "resources": [policy_json(
                        "pol-1",
                        "Prod",
                        "Windows",
                        true,
                        "18804",
                        Some("ENABLED"),
                    )],
                    "errors": [],
                }))],
            );

            let (_dir, file) = secret_file();
            let config = Config::fixture_with_backoff(
                WORKSPACE,
                fake.origin.clone(),
                CLIENT_ID,
                file,
                FAST_BACKOFF,
            );
            let collected = observe_all(&config, None, &RuleSettings::defaults(), deadline()).await;
            let assessment = &collected
                .receipt
                .sensor_uninstall_protection
                .as_ref()
                .unwrap()
                .assessment;

            assert_eq!(assessment.outcome, Outcome::InsufficientEvidence);
            assert_eq!(
                assessment.coverage_reasons,
                vec![CoverageReason::PaginationGap]
            );
            verify_offline_replay(&collected.receipt.inputs, assessment, collected.started_at);
        }
    }

    #[test]
    fn judge_rejects_overflow_inconsistent_counts_unexpected_settings_and_tampered_bundles() {
        let now = Utc::now();

        // Checked arithmetic overflow: u32::MAX + 1 must be rejected.
        let overflow = JudgedInputs {
            judged: true,
            total_hosts: 0,
            protected_hosts: u32::MAX,
            unprotected_hosts: 1,
            total_policies: 1,
        };
        assert!(!overflow.consistent());
        assert_eq!(overflow.outcome(), None);

        // Sum mismatch rejected.
        let mismatch = JudgedInputs {
            judged: true,
            total_hosts: 3,
            protected_hosts: 1,
            unprotected_hosts: 1,
            total_policies: 1,
        };
        assert!(!mismatch.consistent());
        assert_eq!(mismatch.outcome(), None);

        // Non-zero counts while judged=false rejected.
        let unjudged_nonzero = JudgedInputs {
            judged: false,
            total_hosts: 1,
            protected_hosts: 1,
            unprotected_hosts: 0,
            total_policies: 0,
        };
        assert!(!unjudged_nonzero.consistent());

        // Unexpected settings rejected by parameterless judge.
        let valid_json = serde_json::to_value(&JudgedInputs {
            judged: true,
            total_hosts: 1,
            protected_hosts: 1,
            unprotected_hosts: 0,
            total_policies: 1,
        })
        .unwrap();
        let with_settings = Judged {
            settings: Settings::defaults(rules::PARAMETERS.parameters),
            judged: &valid_json,
            finished_at: now,
        };
        assert_eq!((JUDGE.judge)(&with_settings), None);

        // Unrecognized rule_version fails closed on replay_recorded.
        let mut inputs = Inputs::empty(now);
        inputs.sensor_update_policies = vec![sample_policy(
            "pol-1",
            "Prod",
            "Windows",
            Some(true),
            Some("18804"),
            Some("ENABLED"),
        )];
        inputs.hosts = vec![sample_host(
            "aid-1",
            Some("ws-01.northwind.example"),
            Some(HostSensorUpdatePolicy {
                policy_id: Some("pol-1".to_owned()),
                applied: Some(true),
                uninstall_protection: Some("ENABLED".to_owned()),
            }),
        )];
        let mut receipt = RuleReceipt::new(&inputs);
        receipt.rule_version = "crowdstrike-falcon-sensor-uninstall-protection@99".to_owned();
        assert_eq!(receipt.replay_recorded(&inputs), None);

        // Tampering with exported outcome fails portable replay.
        let assessment = assess(&inputs);
        let (_, mut bundle) = verify_offline_replay(&inputs, &assessment, now);
        bundle.record["outcome"] = json!("failed");
        assert!(bundle.replay_judged([RULE], &[JUDGE]).is_err());
    }

    #[test]
    fn large_fleet_export_stays_within_max_bytes_and_prioritizes_failing_hosts() {
        let now = Utc::now();
        let mut inputs = Inputs::empty(now);
        inputs.sensor_update_policies = vec![
            sample_policy(
                "pol-good",
                "Prod Protected",
                "Windows",
                Some(true),
                Some("18804"),
                Some("ENABLED"),
            ),
            sample_policy(
                "pol-bad",
                "Staging Unprotected",
                "Windows",
                Some(true),
                Some("18804"),
                Some("DISABLED"),
            ),
        ];

        for i in 0..600 {
            let failing = i < 3;
            inputs.hosts.push(sample_host(
                &format!("aid-{i:04}"),
                Some(&format!("host-{i:04}.northwind.example")),
                Some(HostSensorUpdatePolicy {
                    policy_id: Some(if failing { "pol-bad" } else { "pol-good" }.to_owned()),
                    applied: Some(true),
                    uninstall_protection: Some(
                        if failing { "DISABLED" } else { "ENABLED" }.to_owned(),
                    ),
                }),
            ));
        }

        let assessment = assess(&inputs);
        assert_eq!(assessment.outcome, Outcome::Failed);
        assert_eq!(assessment.total_hosts, 600);
        assert_eq!(assessment.protected_hosts, 597);
        assert_eq!(assessment.unprotected_hosts, 3);

        let (check, bundle) = verify_offline_replay(&inputs, &assessment, now);
        assert!(portable::fits(WORKSPACE, &check));
        let bytes = serde_json::to_vec(&bundle).unwrap();
        assert!(bytes.len() <= portable::MAX_BYTES);

        // All 3 failing hosts and both policies appear ahead of protected hosts, with truncation
        // noted explicitly.
        assert!(
            check
                .observations()
                .iter()
                .any(|o| o.key == "host-aid-0000")
        );
        assert!(
            check
                .observations()
                .iter()
                .any(|o| o.key == "host-aid-0001")
        );
        assert!(
            check
                .observations()
                .iter()
                .any(|o| o.key == "host-aid-0002")
        );
        assert!(
            check
                .observations()
                .iter()
                .any(|o| o.key == "policy-pol-bad")
        );
        assert!(
            check
                .observations()
                .iter()
                .any(|o| o.key == "items-not-listed")
        );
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

    #[tokio::test]
    async fn no_api_secrets_bearer_tokens_or_maintenance_tokens_leak_to_logs_receipts_or_checks() {
        const MAINT_TOKEN: &str = "falcon-maint-token-9d4e7f12";
        const UNINSTALL_TOKEN: &str = "falcon-uninstall-token-6a1b8c34";

        let captured = Captured::default();
        let writer = captured.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_writer(move || writer.clone())
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);

        let fake = FakeFalcon::start().await;
        fake.serve_extra_endpoints_empty();
        fake.set(
            &sensor_update_policies_path(None),
            vec![Page::ok(offset_page(
                vec![json!({
                    "id": "pol-1",
                    "name": "Prod Update",
                    "platform_name": "Windows",
                    "enabled": true,
                    "maintenance_token": MAINT_TOKEN,
                    "settings": {
                        "build": "18804",
                        "uninstall_protection": "ENABLED",
                        "maintenance_token": MAINT_TOKEN,
                        "uninstall_token": UNINSTALL_TOKEN,
                    }
                })],
                Some(0),
                Some(SENSOR_UPDATE_POLICIES_PAGE_LIMIT),
                Some(1),
                Vec::new(),
            ))],
        );
        fake.set(
            HOSTS_FIRST_PAGE,
            vec![Page::ok(hosts_page(
                vec![json!({
                    "device_id": "aid-1",
                    "serial_number": "SN-01",
                    "hostname": "ws-01.northwind.example",
                    "platform_name": "Windows",
                    "os_version": "Windows 11",
                    "agent_version": "7.20.19001.0",
                    "last_seen": Utc::now().to_rfc3339(),
                    "status": "normal",
                    "reduced_functionality_mode": "no",
                    "maintenance_token": MAINT_TOKEN,
                    "device_policies": {
                        "sensor_update": {
                            "policy_id": "pol-1",
                            "applied": true,
                            "uninstall_protection": "ENABLED",
                            "uninstall_token": UNINSTALL_TOKEN,
                        }
                    }
                })],
                None,
                None,
                Some(1),
                Vec::new(),
            ))],
        );

        let (_dir, file) = secret_file();
        let config = Config::fixture_with_backoff(
            WORKSPACE,
            fake.origin.clone(),
            CLIENT_ID,
            file,
            FAST_BACKOFF,
        );
        let collected = observe_all(&config, None, &RuleSettings::defaults(), deadline()).await;
        assert_eq!(collected.failure, None::<Failure>);

        let secret = ClientSecret::new(CLIENT_SECRET).unwrap();
        let token = Falcon::new(fake.origin.clone())
            .unwrap()
            .token(CLIENT_ID, &secret, deadline())
            .await
            .unwrap();
        tracing::info!(?config, ?secret, ?token, "sensor uninstall check run");

        let assessment = &collected
            .receipt
            .sensor_uninstall_protection
            .as_ref()
            .unwrap()
            .assessment;
        assert_eq!(assessment.outcome, Outcome::Passed);

        let (check, bundle) =
            verify_offline_replay(&collected.receipt.inputs, assessment, collected.started_at);
        let receipt_json = serde_json::to_string(&collected.receipt).unwrap();
        let bundle_json = serde_json::to_string(&bundle).unwrap();
        let check_debug = format!("{check:?}");
        let assessment_debug = format!("{assessment:?}");
        let logs = String::from_utf8(captured.0.lock().unwrap().clone()).unwrap();

        for forbidden in [CLIENT_SECRET, ACCESS_TOKEN, MAINT_TOKEN, UNINSTALL_TOKEN] {
            assert!(!receipt_json.contains(forbidden), "receipt leaked secret");
            assert!(!bundle_json.contains(forbidden), "bundle leaked secret");
            assert!(
                !check_debug.contains(forbidden),
                "check debug leaked secret"
            );
            assert!(
                !assessment_debug.contains(forbidden),
                "assessment debug leaked secret"
            );
            assert!(!logs.contains(forbidden), "logs leaked secret");
        }
    }
}
