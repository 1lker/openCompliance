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

use super::rule_support;
use super::rules::{
    COLLECTOR_VERSION, HOSTS_SCOPE, Host, Inputs, Outcome, SENSOR_UPDATE_POLICIES_SCOPE, SOURCE,
    SensorUpdatePolicy, SourceError, coverage_reason, latest_by_id, rebuilt_coverage,
    source_error_detail,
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
    resource_scope: "CrowdStrike Falcon sensor update policies (GET /policy/combined/sensor-update/v2) joined with active computer Falcon hosts (GET /devices/combined/devices/v1; non-computer Mobile and Pod sensors excluded). Partial coverage: protects Falcon endpoint telemetry sensor persistence against local removal/tampering only; does not inspect OS local event log ACLs or centralised SIEM archive immutability.",
    how_to_fix: "Enable sensor uninstall and maintenance protection (uninstall_protection = ENABLED) on every assigned CrowdStrike Falcon sensor update policy, ensure every active host has an enabled policy applied, grant Sensor update policies: READ and Hosts: READ, and run again.",
    versions: &[RuleVersion {
        version: RULE_VERSION,
        checks: "Lists CrowdStrike Falcon sensor update policies (GET /policy/combined/sensor-update/v2) and active computer Falcon hosts (GET /devices/combined/devices/v1, excluding Mobile and Pod sensors), joining each host via device_policies.sensor_update.policy_id to verify every active host runs an applied, non-exempt, enabled sensor update policy with settings.uninstall_protection = ENABLED. Partial coverage: protects Falcon endpoint telemetry sensor persistence against local removal/tampering only; does not inspect OS local event log ACLs or centralised SIEM archive immutability.",
        passes_when: "Both listings completed in full, at least one in-scope active host exists, and every in-scope active host has an applied, non-exempt, enabled sensor update policy with uninstall_protection = ENABLED.",
        fails_when: "Any in-scope active host that was read definitely lacks an applied, enabled sensor update policy with uninstall_protection = ENABLED (including DISABLED, MAINTENANCE_MODE, NOT_SUPPORTED, disabled policy, unapplied policy, missing policy assignment, or policy not found in a complete policy listing).",
        insufficient_when: "Sensor update policies: READ or Hosts: READ is missing (HTTP 403), client credentials or bearer token failed authentication (HTTP 401), HTTP 429 exceeded the retry budget, pagination truncated before meta.pagination.total, zero in-scope active Falcon hosts were returned, or any host has an unknown or undecided policy/protection/applied/exempt state (such as UNKNOWN, IGNORE, missing enabled/uninstall_protection/applied, or exempt = true) with no definite failures.",
        ..RuleVersion::BASE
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
    /// Host runs an applied, non-exempt, enabled sensor update policy with
    /// `uninstall_protection = ENABLED`.
    Protected,
    /// Host has no `device_policies.sensor_update` or a blank/missing `policy_id`.
    PolicyMissing,
    /// Host's `device_policies.sensor_update.policy_id` was not present in the policy listing.
    PolicyNotFound,
    /// Assigned sensor update policy is disabled (`enabled == Some(false)`).
    PolicyDisabled,
    /// Assigned sensor update policy is not applied on the host (`applied == Some(false)`).
    PolicyNotApplied,
    /// Assigned policy or host-reported state explicitly disables uninstall protection
    /// (`DISABLED`, `MAINTENANCE_MODE`, or `NOT_SUPPORTED`).
    ProtectionDisabled,
    /// Assigned sensor update policy omits `enabled` (`enabled == None`).
    PolicyUnknown,
    /// Assigned policy or host-reported `uninstall_protection` is `UNKNOWN`, `IGNORE`, missing,
    /// or unrecognized.
    ProtectionUnknown,
    /// Host omits `device_policies.sensor_update.applied` (`applied == None`), which cannot
    /// confirm enforcement because Go `json:"applied,omitempty"` omits `false`.
    AppliedUnknown,
    /// Host reports `device_policies.sensor_update.exempt = true`.
    PolicyExempt,
}

impl HostStanding {
    fn is_failing(self) -> bool {
        matches!(
            self,
            Self::PolicyMissing
                | Self::PolicyNotFound
                | Self::PolicyDisabled
                | Self::PolicyNotApplied
                | Self::ProtectionDisabled
        )
    }

    fn is_undecided(self) -> bool {
        matches!(
            self,
            Self::PolicyUnknown
                | Self::ProtectionUnknown
                | Self::AppliedUnknown
                | Self::PolicyExempt
        )
    }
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_exempt: Option<bool>,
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
    #[serde(default)]
    pub undecided_hosts: u32,
    #[serde(default)]
    pub excluded_hosts: u32,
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
    pub undecided_hosts: u32,
    pub total_policies: u32,
}

impl JudgedInputs {
    /// Checks structural consistency and overflow safety using checked arithmetic.
    pub fn consistent(&self) -> bool {
        if !self.judged {
            return self.total_hosts == 0
                && self.protected_hosts == 0
                && self.unprotected_hosts == 0
                && self.undecided_hosts == 0
                && self.total_policies == 0;
        }
        self.protected_hosts
            .checked_add(self.unprotected_hosts)
            .and_then(|count| count.checked_add(self.undecided_hosts))
            == Some(self.total_hosts)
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
        } else if self.undecided_hosts > 0 {
            Some(ContractOutcome::InsufficientEvidence)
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum UninstallProtectionState {
    Enabled,
    Disabled,
    Unknown,
}

fn classify_uninstall_protection(value: Option<&str>) -> UninstallProtectionState {
    let Some(raw) = non_blank(value) else {
        return UninstallProtectionState::Unknown;
    };
    if raw.eq_ignore_ascii_case("ENABLED") {
        UninstallProtectionState::Enabled
    } else if raw.eq_ignore_ascii_case("DISABLED")
        || raw.eq_ignore_ascii_case("MAINTENANCE_MODE")
        || raw.eq_ignore_ascii_case("NOT_SUPPORTED")
    {
        UninstallProtectionState::Disabled
    } else {
        UninstallProtectionState::Unknown
    }
}

fn is_uninstall_protection_enabled(value: Option<&str>) -> bool {
    classify_uninstall_protection(value) == UninstallProtectionState::Enabled
}

fn is_excluded_non_computer_sensor(host: &Host) -> bool {
    let excluded_product_type = non_blank(host.product_type_desc.as_deref())
        .is_some_and(|raw| raw.eq_ignore_ascii_case("mobile") || raw.eq_ignore_ascii_case("pod"));
    let excluded_platform = non_blank(host.platform_name.as_deref()).is_some_and(|raw| {
        raw.eq_ignore_ascii_case("ios")
            || raw.eq_ignore_ascii_case("android")
            || raw.eq_ignore_ascii_case("ipados")
    });
    excluded_product_type || excluded_platform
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

fn evaluate_host(
    host: &Host,
    policies_by_id: &BTreeMap<&str, &SensorUpdatePolicy>,
    all_policies_read: bool,
) -> HostResult {
    let device_id = host.device_id.trim().to_owned();
    let hostname = non_blank(host.hostname.as_deref()).map(str::to_owned);
    let assigned = host.sensor_update_policy.as_ref();
    let policy_id = assigned.and_then(|p| non_blank(p.policy_id.as_deref()));
    let policy_applied = assigned.and_then(|p| p.applied);
    let policy_exempt = assigned.and_then(|p| p.exempt);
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
            policy_exempt,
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
        let (standing, reason) = if all_policies_read {
            (
                HostStanding::PolicyNotFound,
                format!(
                    "Assigned sensor update policy {pid} was not found in the tenant's sensor update policies."
                ),
            )
        } else if policy_applied == Some(false) {
            (
                HostStanding::PolicyNotApplied,
                format!(
                    "Assigned sensor update policy {pid} is not applied on the host (applied = false)."
                ),
            )
        } else if host_uninstall_protection.as_deref().is_some_and(|state| {
            classify_uninstall_protection(Some(state)) == UninstallProtectionState::Disabled
        }) {
            (
                HostStanding::ProtectionDisabled,
                "Host reports uninstall protection as off in device_policies.sensor_update."
                    .to_owned(),
            )
        } else {
            (
                HostStanding::PolicyUnknown,
                format!(
                    "Assigned sensor update policy {pid} is not among the policies read, and the policy listing did not complete."
                ),
            )
        };
        return HostResult {
            device_id,
            hostname,
            policy_id: Some(pid.to_owned()),
            policy_name: None,
            policy_applied,
            policy_exempt,
            policy_enabled: None,
            policy_build: None,
            uninstall_protection: None,
            host_uninstall_protection,
            standing,
            reason,
        };
    };

    let policy_name = non_blank(policy.name.as_deref()).map(str::to_owned);
    let policy_build = non_blank(policy.build.as_deref()).map(str::to_owned);
    let uninstall_protection = non_blank(policy.uninstall_protection.as_deref()).map(str::to_owned);
    let display = policy_display(policy);
    let policy_protection = classify_uninstall_protection(policy.uninstall_protection.as_deref());
    let host_protection = host_uninstall_protection
        .as_deref()
        .map(|state| classify_uninstall_protection(Some(state)));

    // Evaluate all definite failure conditions before any undecided condition so an unknown field
    // on the same host can never mask a definite protection failure.
    let (standing, reason) = if policy.enabled == Some(false) {
        (
            HostStanding::PolicyDisabled,
            format!(
                "Assigned sensor update policy {display} ({pid}) is disabled (enabled = false)."
            ),
        )
    } else if policy_protection == UninstallProtectionState::Disabled {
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
    } else if host_protection == Some(UninstallProtectionState::Disabled) {
        (
            HostStanding::ProtectionDisabled,
            format!(
                "Host reports device_policies.sensor_update.uninstall_protection = {} (expected ENABLED).",
                host_uninstall_protection.as_deref().unwrap_or("missing")
            ),
        )
    } else if policy_exempt == Some(true) {
        (
            HostStanding::PolicyExempt,
            format!(
                "Host reports device_policies.sensor_update.exempt = true for policy {display} ({pid}), so uninstall protection enforcement is undecided."
            ),
        )
    } else if policy.enabled.is_none() {
        (
            HostStanding::PolicyUnknown,
            format!(
                "Assigned sensor update policy {display} ({pid}) omits enabled, so policy enforcement is undecided."
            ),
        )
    } else if policy_protection == UninstallProtectionState::Unknown {
        (
            HostStanding::ProtectionUnknown,
            format!(
                "Assigned sensor update policy {display} ({pid}) reports uninstall_protection = {}, so uninstall protection is undecided.",
                uninstall_protection.as_deref().unwrap_or("missing")
            ),
        )
    } else if policy_applied.is_none() {
        (
            HostStanding::AppliedUnknown,
            format!(
                "Host omits device_policies.sensor_update.applied for policy {display} ({pid}), so enforcement cannot be confirmed."
            ),
        )
    } else if host_protection == Some(UninstallProtectionState::Unknown) {
        (
            HostStanding::ProtectionUnknown,
            format!(
                "Host reports device_policies.sensor_update.uninstall_protection = {}, so uninstall protection is undecided.",
                host_uninstall_protection.as_deref().unwrap_or("missing")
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
        policy_exempt,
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
        // A host that was read and fails is a failure whatever was not read.
        let (read, judged) = evaluate_read(inputs);
        if read.outcome == Outcome::Failed {
            return (
                Assessment {
                    coverage: coverage.state(),
                    coverage_reasons: coverage.reasons().to_vec(),
                    ..read
                },
                judged,
            );
        }
        return (
            Assessment {
                outcome: Outcome::InsufficientEvidence,
                coverage: coverage.state(),
                coverage_reasons: coverage.reasons().to_vec(),
                total_hosts: 0,
                protected_hosts: 0,
                unprotected_hosts: 0,
                undecided_hosts: 0,
                excluded_hosts: 0,
                total_policies: 0,
                policies: Vec::new(),
                hosts: Vec::new(),
            },
            JudgedInputs::default(),
        );
    }
    evaluate_read(inputs)
}

/// Judges the hosts that were read.
fn evaluate_read(inputs: &Inputs) -> (Assessment, JudgedInputs) {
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
    let mut undecided_hosts: u32 = 0;
    let mut excluded_hosts: u32 = 0;
    let mut overflowed = false;

    for host in deduped_hosts {
        if is_excluded_non_computer_sensor(host) {
            match excluded_hosts.checked_add(1) {
                Some(next) => excluded_hosts = next,
                None => overflowed = true,
            }
            continue;
        }
        let evaluated = evaluate_host(
            host,
            &policies_by_id,
            inputs.sensor_update_policies_error.is_none(),
        );
        let target = if evaluated.standing == HostStanding::Protected {
            &mut protected_hosts
        } else if evaluated.standing.is_failing() {
            &mut unprotected_hosts
        } else {
            &mut undecided_hosts
        };
        match target.checked_add(1) {
            Some(next) => *target = next,
            None => overflowed = true,
        }
        host_results.push(evaluated);
    }

    let total_hosts = (!overflowed)
        .then(|| {
            protected_hosts
                .checked_add(unprotected_hosts)
                .and_then(|count| count.checked_add(undecided_hosts))
        })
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
                undecided_hosts: 0,
                excluded_hosts: 0,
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
        undecided_hosts,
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
            undecided_hosts,
            excluded_hosts,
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
            "Device {}; hostname {}; sensor_update.policy_id {}; applied {}; exempt {}; policy enabled {}; build {}; uninstall_protection {}. {}",
            host.device_id,
            host.hostname.as_deref().unwrap_or("none"),
            host.policy_id.as_deref().unwrap_or("none"),
            opt_bool(host.policy_applied),
            opt_bool(host.policy_exempt),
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

    let incomplete = inputs.hosts_error.is_some() || inputs.sensor_update_policies_error.is_some();
    let undecided = incomplete && assessment.outcome != Outcome::Failed;
    let reading_errors = || {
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
    };
    let summary_detail = if undecided {
        reading_errors()
    } else if assessment.total_hosts == 0 {
        if assessment.excluded_hosts > 0 {
            format!(
                "CrowdStrike Falcon returned 0 in-scope computer hosts ({} non-computer Mobile/Pod sensors excluded; {} sensor update policies read), so sensor uninstall and maintenance protection cannot be judged.",
                assessment.excluded_hosts, assessment.total_policies
            )
        } else {
            format!(
                "CrowdStrike Falcon returned 0 active hosts ({} sensor update policies read), so sensor uninstall and maintenance protection cannot be judged.",
                assessment.total_policies
            )
        }
    } else {
        let excluded_note = if assessment.excluded_hosts > 0 {
            format!(
                " ({} non-computer Mobile/Pod sensors excluded)",
                assessment.excluded_hosts
            )
        } else {
            String::new()
        };
        format!(
            "{} of {} in-scope Falcon hosts enforce an applied, enabled sensor update policy with uninstall_protection = ENABLED; {} unprotected, {} undecided across {} sensor update policies{excluded_note}.",
            assessment.protected_hosts,
            assessment.total_hosts,
            assessment.unprotected_hosts,
            assessment.undecided_hosts,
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

    if incomplete && !undecided {
        facts.push(rule_support::incomplete_reading(
            reading_errors(),
            finished_at,
        ));
    }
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

    // Prioritize unprotected hosts first, then undecided hosts, then sensor update policies
    // (non-compliant first), then protected hosts so failures and policy metadata always survive
    // `portable::MAX_BYTES` trimming.
    let mut listed: Vec<ListedItem<'_>> =
        Vec::with_capacity(assessment.hosts.len() + assessment.policies.len());
    for host in &assessment.hosts {
        if host.standing.is_failing() {
            listed.push(ListedItem::Host(host));
        }
    }
    for host in &assessment.hosts {
        if host.standing.is_undecided() {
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

    let description = if undecided {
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

    let result = rule_support::fitting_result(workspace, listed.len(), keeping);
    rule_support::name_failures(
        workspace,
        result,
        assessment.undecided_hosts == 0,
        assessment
            .hosts
            .iter()
            .filter(|h| h.standing.is_failing())
            .map(|h| (("host", h.device_id.as_str()), h.hostname.as_deref())),
    )
}

#[cfg(test)]
mod tests {
    use std::time::Duration as StdDuration;

    use axum::http::StatusCode;
    use serde_json::{Value, json};

    use super::*;
    use crate::{
        connector_contract::health::HealthState,
        crowdstrike_falcon::{
            Config, Failure,
            client::{ClientSecret, Falcon, SENSOR_UPDATE_POLICIES_PAGE_LIMIT},
            deadline, observe_all,
            rules::{Receipt, RuleSettings},
            test_support::{
                ACCESS_TOKEN, CLIENT_ID, CLIENT_SECRET, FakeFalcon, HOSTS_FIRST_PAGE, Page,
                alerts_query_path, hosts_page, offset_page, secret_file,
                sensor_update_policies_path,
            },
        },
    };
    use crate::{connector_contract::portable, crowdstrike_falcon::test_support::CapturedLogs};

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

        // 3. HTTP 401 on sensor-update policies -> Authentication -> CredentialRefused + Revoked,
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
                vec![CoverageReason::CredentialRefused]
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
    async fn no_api_secrets_bearer_tokens_or_maintenance_tokens_leak_to_logs_receipts_or_checks() {
        const MAINT_TOKEN: &str = "falcon-maint-token-9d4e7f12";
        const UNINSTALL_TOKEN: &str = "falcon-uninstall-token-6a1b8c34";

        let (captured, _guard) = CapturedLogs::start();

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
        let logs = captured.text();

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
