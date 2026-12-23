//! SentinelOne agent protection check (`sentinelone.agent-protection-enabled@1`), implemented as
//! pure functions of what one run observed.
//!
//! A stored receipt holds every observed agent (never the API token) and replays offline to the
//! exact same outcome. Recorded checks carry compact judged inputs so portable connector-check
//! exports replay offline and reject tampering.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use open_compliance_connectors::device_roster;

use crate::{
    connector_contract::{
        CheckResult, Collection, CollectionRun, Coverage, CoverageReason, CoverageState,
        FailingResource, Observation, Outcome as ContractOutcome, Provider, RuleIdentity, Target,
        catalog::{CatalogRule, RuleVersion},
        format_when,
        portable::{self, Judge, Judged},
        rebuilt_coverage,
    },
    test_settings::{self, Kind, Parameter, RuleParameters, Settings},
};

/// The SentinelOne role the service user needs to list agents (`GET /web/api/v2.1/agents`).
pub(crate) const AGENTS_PERMISSION: &str = "Viewer";

/// Every read-only SentinelOne permission requested by `sentinelone.agent-protection-enabled`.
pub const PERMISSIONS: [&str; 1] = [AGENTS_PERMISSION];

pub const PROTECTION_RULE_VERSION: &str = "sentinelone.agent-protection-enabled@1";

pub const PROTECTION_RULE: RuleIdentity = RuleIdentity {
    id: "sentinelone.agent-protection-enabled",
    version: PROTECTION_RULE_VERSION,
    provider: Provider::Sentinelone,
    permissions: &PERMISSIONS,
    check_prefix: "sentinelone-agent-protection",
    record_addressed: true,
    title: "SentinelOne agents protect and are not disabled",
    statement: "Every installed SentinelOne agent the service user can read (outside the operator's excluded machine types) must run with its threat policy in Protect mode, must not be disabled, and must have been active within the operator's window.",
};

pub const RULES: [RuleIdentity; 1] = [PROTECTION_RULE];

pub const PROTECTION_CATALOG: CatalogRule = CatalogRule {
    rule: PROTECTION_RULE,
    resource_scope: "The installed agents of one SentinelOne Management Console that the service user's scope (account or site) can read, excluding decommissioned and uninstalled agents and the operator's excluded machine types.",
    how_to_fix: "For every endpoint the check lists: set the threat mitigation mode of its policy to Protect, enable the agent again when it is disabled, and confirm the endpoint reports in. Where a device's last contact is dated in the future, check the clock of the server that runs Open Compliance first, then the device's own clock, and let the device report again. When evidence is insufficient, give the service user the Viewer role on the account or site, set the Last active window in this test's Settings section, and run the check again.",
    versions: &[RuleVersion {
        version: PROTECTION_RULE_VERSION,
        checks: "Reads every agent from GET /web/api/v2.1/agents, page by page, and the operationalState, mitigationMode and lastActiveDate SentinelOne reports for each. Never calls passphrase, threat file, or other secret endpoints.",
        passes_when: "At least one agent is in scope, the agent listing completed, and every agent in scope was active within the operator's window, is not disabled, and runs in Protect mode.",
        fails_when: "Any agent in scope that was active within the operator's window is disabled or runs in Detect mode.",
        insufficient_when: "The API token file is unreadable, the token was refused (401), the service user lacks the Viewer role (403), requests were rate limited or a page failed, the Last active window is unset, no agent is in scope, or an agent in scope was not active within the window, has a last-active time in the future, or reports a state this check does not recognize.",
        ..RuleVersion::BASE
    }],
};

pub const CATALOG: [CatalogRule; 1] = [PROTECTION_CATALOG];

pub(crate) const SOURCE: &str = "SentinelOne Management API";
pub(crate) const COLLECTOR_VERSION: &str = "sentinelone-collector@1";

/// Parameter name reported in API assessments when unset.
pub const LAST_ACTIVE_WINDOW_PARAMETER: &str = "maxDaysSinceLastActive";

/// The machine types SentinelOne reports, as operators write them in `excluded_machine_types`.
const MACHINE_TYPES: [&str; 6] = [
    "desktop",
    "laptop",
    "server",
    "kubernetes-node",
    "storage",
    "unknown",
];

/// A machine type as this check compares it: lower case, spaces and underscores as hyphens.
fn machine_type_name(raw: &str) -> String {
    raw.trim().to_ascii_lowercase().replace([' ', '_'], "-")
}

fn valid_machine_type(name: &str) -> bool {
    MACHINE_TYPES.contains(&machine_type_name(name).as_str())
}

/// Machine types left out of scope (for example Kubernetes nodes run in Detect mode on purpose).
/// Starts unset; unset means no exclusions.
pub const EXCLUDED_MACHINE_TYPES: Parameter = Parameter {
    key: "excluded_machine_types",
    label: "Excluded machine types",
    description: "Machine types whose agents are left out of scope: desktop, laptop, server, kubernetes-node, storage, or unknown.",
    kind: Kind::Names,
    default: None,
    valid_name: valid_machine_type,
    name_hint: "desktop, laptop, server, kubernetes-node, storage, or unknown",
    ignore_case: true,
};

/// Most days since an agent was last active before its protection state is treated as undecided.
/// SentinelOne states no default window, so it starts unset.
pub const MAX_DAYS_SINCE_LAST_ACTIVE: Parameter = Parameter {
    key: "max_days_since_last_active",
    label: "Last active window",
    description: "The most whole days since a SentinelOne agent was last active before its protection state is treated as undecided.",
    kind: Kind::Days,
    default: None,
    valid_name: test_settings::any_name,
    name_hint: "",
    ignore_case: false,
};

pub const PROTECTION_PARAMETERS: RuleParameters = RuleParameters {
    rule_id: PROTECTION_RULE.id,
    parameters: &[EXCLUDED_MACHINE_TYPES, MAX_DAYS_SINCE_LAST_ACTIVE],
};

pub const PARAMETERS: [RuleParameters; 1] = [PROTECTION_PARAMETERS];

pub const PROTECTION_JUDGE: Judge = Judge {
    rule_id: PROTECTION_RULE.id,
    rule_version: PROTECTION_RULE.version,
    judge: judge_protection,
};

pub const JUDGES: [Judge; 1] = [PROTECTION_JUDGE];

/// Why the SentinelOne agent listing did not finish cleanly.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = SentineloneSourceError)]
pub enum SourceError {
    /// The local API token file on the server could not be read, is not a regular file, exceeds
    /// the bounded size limit, or holds no usable token. SentinelOne was not contacted.
    SecretUnreadable,
    /// SentinelOne rejected the API token (HTTP 401). Distinct from a missing role.
    Authentication,
    /// SentinelOne returned HTTP 403 because the service user lacks a role that can list agents.
    PermissionDenied,
    /// SentinelOne returned HTTP 429 and retries within the run deadline did not succeed.
    RateLimited,
    /// A later page failed or pagination stalled without new agent IDs.
    PaginationGap,
    /// The console was unreachable, timed out, returned HTTP 404 or 5xx, or attempted a redirect.
    Unavailable,
    /// SentinelOne returned malformed JSON, an unexpected field type, or an agent without `id`.
    InvalidResponse,
    /// Response body was larger than the deployment's connector response size limit.
    ResponseTooLarge,
}

pub(crate) fn coverage_reason(error: SourceError) -> CoverageReason {
    match error {
        SourceError::PermissionDenied => CoverageReason::MissingPermission,
        SourceError::RateLimited => CoverageReason::RateLimit,
        SourceError::PaginationGap => CoverageReason::PaginationGap,
        SourceError::Authentication => CoverageReason::CredentialRefused,
        SourceError::SecretUnreadable
        | SourceError::Unavailable
        | SourceError::InvalidResponse
        | SourceError::ResponseTooLarge => CoverageReason::SourceUnavailable,
    }
}

/// Normalized operator parameters for `sentinelone.agent-protection-enabled`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = SentineloneProtectionParameters)]
pub struct ProtectionParameters {
    pub excluded_machine_types: Vec<String>,
    #[schema(required = true)]
    pub max_days_since_last_active: Option<u32>,
}

impl ProtectionParameters {
    pub fn from_settings(settings: &Settings) -> Self {
        Self {
            excluded_machine_types: normalize_machine_types(
                settings
                    .names(EXCLUDED_MACHINE_TYPES.key)
                    .unwrap_or_default(),
            ),
            max_days_since_last_active: settings
                .days(MAX_DAYS_SINCE_LAST_ACTIVE.key)
                .map(u32::from),
        }
    }

    pub fn missing(&self) -> Vec<String> {
        if self.max_days_since_last_active.is_none() {
            vec![LAST_ACTIVE_WINDOW_PARAMETER.to_owned()]
        } else {
            Vec::new()
        }
    }

    pub fn missing_keys(&self) -> Vec<&'static str> {
        if self.max_days_since_last_active.is_none() {
            vec![MAX_DAYS_SINCE_LAST_ACTIVE.key]
        } else {
            Vec::new()
        }
    }

    pub fn decided(&self) -> bool {
        self.max_days_since_last_active.is_some()
    }
}

fn normalize_machine_types(values: Vec<String>) -> Vec<String> {
    values
        .into_iter()
        .map(|name| machine_type_name(&name))
        .filter(|name| MACHINE_TYPES.contains(&name.as_str()))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

/// One agent captured from `GET /web/api/v2.1/agents`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = SentineloneAgent)]
pub struct Agent {
    pub id: String,
    #[schema(required = true)]
    pub computer_name: Option<String>,
    #[schema(required = true)]
    pub serial_number: Option<String>,
    /// `windows`, `macos`, `linux` or `windows_legacy`, as SentinelOne reports it.
    #[schema(required = true)]
    pub os_type: Option<String>,
    #[schema(required = true)]
    pub os_name: Option<String>,
    /// `desktop`, `laptop`, `server`, `kubernetes node`, `storage` or `unknown`.
    #[schema(required = true)]
    pub machine_type: Option<String>,
    #[schema(required = true)]
    pub site_name: Option<String>,
    #[schema(required = true)]
    pub agent_version: Option<String>,
    /// Null when SentinelOne did not say whether the agent is decommissioned.
    #[schema(required = true)]
    pub decommissioned: Option<bool>,
    /// Null when SentinelOne did not say whether the agent is uninstalled.
    #[schema(required = true)]
    pub uninstalled: Option<bool>,
    /// `na` for an agent that is not disabled; `fully_disabled`, `partially_disabled` or
    /// `disabled_error` otherwise.
    #[schema(required = true)]
    pub operational_state: Option<String>,
    /// `protect` or `detect`: what the agent does with a malicious threat.
    #[schema(required = true)]
    pub mitigation_mode: Option<String>,
    #[schema(required = true)]
    pub last_active: Option<DateTime<Utc>>,
}

/// Everything one SentinelOne run observed, plus the operator parameters it ran with.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = SentineloneInputs)]
pub struct Inputs {
    pub scope_id: String,
    pub observed_at: DateTime<Utc>,
    pub parameters: ProtectionParameters,
    pub agents: Vec<Agent>,
    #[schema(required = true)]
    pub agents_error: Option<SourceError>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = SentineloneOutcome)]
pub enum Outcome {
    Passed,
    Failed,
    InsufficientEvidence,
}

impl Outcome {
    pub fn contract(self) -> ContractOutcome {
        match self {
            Self::Passed => ContractOutcome::Passed,
            Self::Failed => ContractOutcome::Failed,
            Self::InsufficientEvidence => ContractOutcome::InsufficientEvidence,
        }
    }

    pub fn from_contract(outcome: ContractOutcome) -> Self {
        match outcome {
            ContractOutcome::Passed => Self::Passed,
            ContractOutcome::Failed => Self::Failed,
            ContractOutcome::InsufficientEvidence | ContractOutcome::NotApplicable => {
                Self::InsufficientEvidence
            }
        }
    }

    pub fn as_str(self) -> &'static str {
        self.contract().as_str()
    }
}

/// What `sentinelone.agent-protection-enabled` established for one agent.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = SentineloneProtectionStanding)]
pub enum ProtectionStanding {
    /// In scope, active within the window, not disabled, Protect mode.
    Protected,
    /// In scope, active within the window, the agent is disabled.
    Disabled,
    /// In scope, active within the window, the agent only detects.
    DetectOnly,
    /// In scope, active within the window, SentinelOne reports no state this check recognizes.
    NotReported,
    /// In scope, never active or last active before the window.
    Stale,
    /// Required operator parameter `max_days_since_last_active` is unset.
    NotDecided,
    /// Decommissioned, uninstalled, or an excluded machine type.
    OutOfScope,
}

impl ProtectionStanding {
    fn failed(self) -> bool {
        matches!(self, Self::Disabled | Self::DetectOnly)
    }

    fn undecided(self) -> bool {
        matches!(self, Self::NotReported | Self::Stale | Self::NotDecided)
    }

    fn outcome(self) -> Option<Outcome> {
        match self {
            Self::Protected => Some(Outcome::Passed),
            Self::Disabled | Self::DetectOnly => Some(Outcome::Failed),
            Self::OutOfScope => None,
            Self::NotReported | Self::Stale | Self::NotDecided => {
                Some(Outcome::InsufficientEvidence)
            }
        }
    }
}

/// Per-agent receipt record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = SentineloneAgentResult)]
pub struct AgentResult {
    pub agent_id: String,
    #[schema(required = true)]
    pub computer_name: Option<String>,
    #[schema(required = true)]
    pub serial_number: Option<String>,
    #[schema(required = true)]
    pub os_name: Option<String>,
    #[schema(required = true)]
    pub machine_type: Option<String>,
    #[schema(required = true)]
    pub site_name: Option<String>,
    #[schema(required = true)]
    pub operational_state: Option<String>,
    #[schema(required = true)]
    pub mitigation_mode: Option<String>,
    #[schema(required = true)]
    pub last_active: Option<DateTime<Utc>>,
    pub standing: ProtectionStanding,
    #[schema(required = true)]
    pub outcome: Option<Outcome>,
    pub reason: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = SentineloneProtectionAssessment)]
pub struct ProtectionAssessment {
    pub outcome: Outcome,
    pub reason: String,
    pub coverage: CoverageState,
    pub coverage_reasons: Vec<CoverageReason>,
    pub missing_parameters: Vec<String>,
    pub in_scope: u32,
    pub protected: u32,
    pub not_protected: u32,
    pub undecided: u32,
    pub agents: Vec<AgentResult>,
}

/// The latest record of each agent ID, in ID order.
fn latest_agents_by_id(agents: &[Agent]) -> BTreeMap<&str, &Agent> {
    let mut latest = BTreeMap::new();
    for agent in agents {
        latest.insert(agent.id.as_str(), agent);
    }
    latest
}

/// What the agent's own report says of its protection, whatever the window.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Reported {
    Protected,
    Disabled,
    DetectOnly,
    Unknown,
}

/// `operationalState` is `na` for an agent that is not disabled; the other states name how it was
/// disabled, by a user or by SentinelOne itself after a persistent error. `mitigationMode` is `protect` or `detect`. Any other value is not decided here.
fn reported(agent: &Agent) -> Reported {
    let state = agent
        .operational_state
        .as_deref()
        .map(|state| state.trim().to_ascii_lowercase());
    let mode = agent
        .mitigation_mode
        .as_deref()
        .map(|mode| mode.trim().to_ascii_lowercase());
    match state.as_deref() {
        Some(
            "fully_disabled"
            | "partially_disabled"
            | "disabled_error"
            | "auto_fully_disabled"
            | "db_corruption",
        ) => {
            return Reported::Disabled;
        }
        Some("na") => {}
        _ => return Reported::Unknown,
    }
    match mode.as_deref() {
        Some("protect") => Reported::Protected,
        Some("detect") => Reported::DetectOnly,
        _ => Reported::Unknown,
    }
}

/// Scope of one agent before the window applies: `Err` holds its out-of-scope reason.
fn scope(agent: &Agent, excluded_machine_types: &[String]) -> Result<(), String> {
    if agent.decommissioned == Some(true) {
        return Err("Out of scope: the agent is decommissioned.".to_owned());
    }
    if agent.uninstalled == Some(true) {
        return Err("Out of scope: the agent is uninstalled.".to_owned());
    }
    if let Some(machine_type) = agent.machine_type.as_deref().map(machine_type_name)
        && excluded_machine_types.contains(&machine_type)
    {
        return Err(format!(
            "Out of scope: the {machine_type} machine type is excluded in this test's settings."
        ));
    }
    Ok(())
}

/// Evaluates one agent in exact standing precedence.
fn standing(
    agent: &Agent,
    inputs: &Inputs,
    excluded_machine_types: &[String],
) -> (ProtectionStanding, String) {
    if let Err(reason) = scope(agent, excluded_machine_types) {
        return (ProtectionStanding::OutOfScope, reason);
    }
    let Some(days) = inputs.parameters.max_days_since_last_active else {
        return (
            ProtectionStanding::NotDecided,
            format!("Undecided: operator parameter {LAST_ACTIVE_WINDOW_PARAMETER} is not set."),
        );
    };
    if agent
        .last_active
        .is_some_and(|contact| device_roster::is_future_contact(contact, inputs.observed_at))
    {
        return (
            ProtectionStanding::Stale,
            device_roster::FUTURE_CONTACT_REASON.to_owned(),
        );
    }
    let recent = agent
        .last_active
        .is_some_and(|active| inputs.observed_at - active <= Duration::days(i64::from(days)));
    if !recent {
        return (
            ProtectionStanding::Stale,
            "Undecided: the agent was not active within the operator's window.".to_owned(),
        );
    }
    match reported(agent) {
        Reported::Protected => (
            ProtectionStanding::Protected,
            "The agent is not disabled and runs in Protect mode.".to_owned(),
        ),
        Reported::Disabled => (
            ProtectionStanding::Disabled,
            "The agent is disabled on this endpoint.".to_owned(),
        ),
        Reported::DetectOnly => (
            ProtectionStanding::DetectOnly,
            "The agent runs in Detect mode: it reports threats and does not stop them.".to_owned(),
        ),
        Reported::Unknown => (
            ProtectionStanding::NotReported,
            "Undecided: SentinelOne reported no operational state or mitigation mode this check recognizes."
                .to_owned(),
        ),
    }
}

fn coverage(inputs: &Inputs) -> Coverage {
    let mut coverage = Coverage::complete();
    if let Some(error) = inputs.agents_error {
        coverage = coverage.and(!inputs.agents.is_empty(), coverage_reason(error));
    }
    coverage
}

fn checked_count<T>(items: &[T], predicate: impl Fn(&T) -> bool) -> Option<u32> {
    let mut count = 0u32;
    for item in items {
        if predicate(item) {
            count = count.checked_add(1)?;
        }
    }
    Some(count)
}

pub(crate) fn source_error_reason(error: SourceError) -> String {
    match error {
        SourceError::SecretUnreadable => {
            "The SentinelOne API token file could not be read on the server, is not a regular file, exceeds 64 KiB, or holds no usable token."
                .to_owned()
        }
        SourceError::Authentication => "SentinelOne rejected the API token (HTTP 401).".to_owned(),
        SourceError::PermissionDenied => format!(
            "SentinelOne denied the agent listing because the service user lacks the {AGENTS_PERMISSION} role."
        ),
        SourceError::RateLimited => {
            "SentinelOne rate limited API requests before the agent listing completed.".to_owned()
        }
        SourceError::PaginationGap => {
            "The SentinelOne agent listing stopped before all pages were read.".to_owned()
        }
        SourceError::Unavailable => {
            "SentinelOne was unavailable while listing agents.".to_owned()
        }
        SourceError::InvalidResponse => {
            "SentinelOne returned a malformed or invalid agent listing.".to_owned()
        }
        SourceError::ResponseTooLarge => format!(
            "SentinelOne returned an agent listing, but {}.",
            open_compliance_core::connector_response_limit::RESPONSE_TOO_LARGE_PHRASE
        ),
    }
}

pub(crate) fn primary_source_error(inputs: &Inputs) -> Option<SourceError> {
    inputs.agents_error
}

pub fn assess(inputs: &Inputs) -> ProtectionAssessment {
    let mut coverage = coverage(inputs);
    let excluded = normalize_machine_types(inputs.parameters.excluded_machine_types.clone());

    let mut agents: Vec<AgentResult> = latest_agents_by_id(&inputs.agents)
        .values()
        .map(|agent| {
            let (standing, reason) = standing(agent, inputs, &excluded);
            AgentResult {
                agent_id: agent.id.clone(),
                computer_name: agent.computer_name.clone(),
                serial_number: agent.serial_number.clone(),
                os_name: agent.os_name.clone().or_else(|| agent.os_type.clone()),
                machine_type: agent.machine_type.clone(),
                site_name: agent.site_name.clone(),
                operational_state: agent.operational_state.clone(),
                mitigation_mode: agent.mitigation_mode.clone(),
                last_active: agent.last_active,
                standing,
                outcome: standing.outcome(),
                reason,
            }
        })
        .collect();
    agents.sort_by(|a, b| (&a.computer_name, &a.agent_id).cmp(&(&b.computer_name, &b.agent_id)));

    let counts = (|| {
        let protected = checked_count(&agents, |a| a.standing == ProtectionStanding::Protected)?;
        let not_protected = checked_count(&agents, |a| a.standing.failed())?;
        let undecided = checked_count(&agents, |a| a.standing.undecided())?;
        let in_scope = protected
            .checked_add(not_protected)?
            .checked_add(undecided)?;
        Some((in_scope, protected, not_protected, undecided))
    })();
    let overflow = counts.is_none();
    let (in_scope, protected, not_protected, undecided) =
        counts.unwrap_or((u32::MAX, 0, 0, u32::MAX));

    let missing_parameters = inputs.parameters.missing();
    let (outcome, reason) = if overflow {
        (
            Outcome::InsufficientEvidence,
            "Agent counts exceeded supported bounds.".to_owned(),
        )
    } else if !missing_parameters.is_empty() {
        let observed = coverage.state() != CoverageState::Unknown;
        coverage = coverage.and(observed, CoverageReason::SettingNotSet);
        (
            Outcome::InsufficientEvidence,
            format!(
                "Required operator parameter not set: {}.",
                missing_parameters.join(", ")
            ),
        )
    } else if not_protected > 0 {
        (
            Outcome::Failed,
            format!(
                "{not_protected} of {in_scope} agents in scope are disabled or run in Detect mode."
            ),
        )
    } else if let Some(error) = primary_source_error(inputs) {
        (Outcome::InsufficientEvidence, source_error_reason(error))
    } else if coverage.state() != CoverageState::Complete {
        (
            Outcome::InsufficientEvidence,
            "SentinelOne agent coverage is incomplete.".to_owned(),
        )
    } else if in_scope == 0 {
        (
            Outcome::InsufficientEvidence,
            "No installed agents were found in scope.".to_owned(),
        )
    } else if undecided > 0 {
        (
            Outcome::InsufficientEvidence,
            format!(
                "{undecided} of {in_scope} agents in scope are undecided (not active within the window, a last-active time in the future, or no recognized state)."
            ),
        )
    } else {
        (
            Outcome::Passed,
            format!(
                "All {protected} agents in scope run in Protect mode, are not disabled, and were active within the window."
            ),
        )
    };

    ProtectionAssessment {
        outcome,
        reason,
        coverage: coverage.state(),
        coverage_reasons: coverage.reasons().to_vec(),
        missing_parameters,
        in_scope,
        protected,
        not_protected,
        undecided,
        agents,
    }
}

/// Whether the Viewer role was granted during the run.
pub(crate) fn agents_permission_granted(inputs: &Inputs) -> Option<bool> {
    match inputs.agents_error {
        None => Some(true),
        Some(SourceError::PermissionDenied) => Some(false),
        Some(_) => (!inputs.agents.is_empty()).then_some(true),
    }
}

fn agent_observation(agent: &AgentResult, observed_at: DateTime<Utc>) -> Observation {
    let detail = format!(
        "Serial {}; OS {}; machine type {}; site {}; operational state {}; mitigation mode {}; last active {}. {}",
        agent.serial_number.as_deref().unwrap_or("missing"),
        agent.os_name.as_deref().unwrap_or("unknown"),
        agent.machine_type.as_deref().unwrap_or("unknown"),
        agent.site_name.as_deref().unwrap_or("none"),
        agent.operational_state.as_deref().unwrap_or("not reported"),
        agent.mitigation_mode.as_deref().unwrap_or("not reported"),
        format_when(agent.last_active, "never"),
        agent.reason,
    );
    Observation {
        key: format!("agent-{}", agent.agent_id),
        label: format!(
            "Agent {}",
            agent
                .computer_name
                .as_deref()
                .or(agent.serial_number.as_deref())
                .unwrap_or(&agent.agent_id)
        ),
        detail,
        source: format!("{SOURCE}, agent {}", agent.agent_id),
        observed_at,
    }
}

fn sorted_unique(values: &[String], check: impl Fn(&str) -> bool) -> bool {
    values.iter().all(|v| check(v)) && values.windows(2).all(|pair| pair[0] < pair[1])
}

/// Compact summary of judged inputs for `sentinelone.agent-protection-enabled@1`, bounded
/// independently of the number of agents so portable check exports replay offline against
/// `excluded_machine_types`, `max_days_since_last_active`, and the run's finish time.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ProtectionJudged {
    excluded_machine_types: Vec<String>,
    /// Agents in scope with a last-active time that are not disabled and protect.
    protected: u32,
    oldest_protected_active_at: Option<DateTime<Utc>>,
    /// Agents in scope with a last-active time that are disabled or only detect.
    failing: u32,
    newest_failing_active_at: Option<DateTime<Utc>>,
    /// Agents that are undecided whatever the window: never active, a last-active
    /// time in the future, or no recognized state.
    undecided: u32,
}

impl ProtectionJudged {
    fn of(inputs: &Inputs) -> Option<Self> {
        let mut judged = Self {
            excluded_machine_types: normalize_machine_types(
                inputs.parameters.excluded_machine_types.clone(),
            ),
            ..Self::default()
        };
        for agent in latest_agents_by_id(&inputs.agents).values() {
            if scope(agent, &judged.excluded_machine_types).is_err() {
                continue;
            }
            let Some(active) = agent
                .last_active
                .filter(|active| !device_roster::is_future_contact(*active, inputs.observed_at))
            else {
                judged.undecided = judged.undecided.checked_add(1)?;
                continue;
            };
            match reported(agent) {
                Reported::Protected => {
                    judged.protected = judged.protected.checked_add(1)?;
                    judged.oldest_protected_active_at = Some(
                        judged
                            .oldest_protected_active_at
                            .map_or(active, |oldest| oldest.min(active)),
                    );
                }
                Reported::Disabled | Reported::DetectOnly => {
                    judged.failing = judged.failing.checked_add(1)?;
                    judged.newest_failing_active_at = Some(
                        judged
                            .newest_failing_active_at
                            .map_or(active, |newest| newest.max(active)),
                    );
                }
                Reported::Unknown => judged.undecided = judged.undecided.checked_add(1)?,
            }
        }
        Some(judged)
    }

    fn consistent(&self, expected_excluded: &[String]) -> bool {
        self.excluded_machine_types == expected_excluded
            && sorted_unique(&self.excluded_machine_types, valid_machine_type)
            && (self.protected > 0) == self.oldest_protected_active_at.is_some()
            && (self.failing > 0) == self.newest_failing_active_at.is_some()
            && self
                .protected
                .checked_add(self.failing)
                .and_then(|total| total.checked_add(self.undecided))
                .is_some()
    }

    fn outcome(
        &self,
        parameters: &ProtectionParameters,
        observed_at: DateTime<Utc>,
    ) -> Option<ContractOutcome> {
        let Some(days) = parameters.max_days_since_last_active else {
            return Some(ContractOutcome::InsufficientEvidence);
        };
        let window = Duration::try_days(i64::from(days))?;
        let has_in_scope = self.protected > 0 || self.failing > 0 || self.undecided > 0;
        let has_failed = self
            .newest_failing_active_at
            .is_some_and(|newest| observed_at - newest <= window);
        let has_undecided = self.undecided > 0
            || self
                .newest_failing_active_at
                .is_some_and(|newest| observed_at - newest > window)
            || self
                .oldest_protected_active_at
                .is_some_and(|oldest| observed_at - oldest > window);
        Some(if has_failed {
            ContractOutcome::Failed
        } else if has_undecided || !has_in_scope {
            ContractOutcome::InsufficientEvidence
        } else {
            ContractOutcome::Passed
        })
    }
}

fn judge_protection(judged: &Judged<'_>) -> Option<ContractOutcome> {
    if !judged.settings.conforms(PROTECTION_PARAMETERS.parameters) {
        return None;
    }
    let parameters = ProtectionParameters::from_settings(&judged.settings);
    let inputs = serde_json::from_value::<ProtectionJudged>(judged.judged.clone())
        .ok()
        .filter(|parsed| parsed.consistent(&parameters.excluded_machine_types))?;
    inputs.outcome(&parameters, judged.finished_at)
}

fn error_observations(
    inputs: &Inputs,
    missing_parameters: &[String],
    finished_at: DateTime<Utc>,
) -> Vec<Observation> {
    let mut facts = Vec::new();
    for name in missing_parameters {
        facts.push(Observation {
            key: format!("parameter-{name}"),
            label: "Parameter not set".to_owned(),
            detail: format!(
                "The operator parameter {name} is not set on this test's Settings page, so the check cannot decide."
            ),
            source: "Open Compliance test settings".to_owned(),
            observed_at: finished_at,
        });
    }
    if let Some(error) = inputs.agents_error {
        facts.push(Observation {
            key: "collection-error".to_owned(),
            label: if error == SourceError::PermissionDenied {
                "Permission not granted".to_owned()
            } else {
                "Collection incomplete".to_owned()
            },
            detail: source_error_reason(error),
            source: if error == SourceError::SecretUnreadable {
                "Open Compliance SentinelOne server configuration".to_owned()
            } else {
                format!("{SOURCE} (GET /web/api/v2.1/agents)")
            },
            observed_at: finished_at,
        });
    }
    facts
}

/// Builds the connector-contract [`CheckResult`] for `sentinelone.agent-protection-enabled`,
/// trimming per-agent observations only when needed so portable exports stay within
/// `portable::MAX_BYTES`.
pub fn protection_result(
    workspace: &str,
    inputs: &Inputs,
    assessment: &ProtectionAssessment,
    settings: &Settings,
    started_at: DateTime<Utc>,
) -> CheckResult {
    let finished_at = inputs.observed_at;
    let mut facts = vec![Observation {
        key: "agents".to_owned(),
        label: "Agents in scope".to_owned(),
        detail: format!(
            "{} of {} agents in scope are protected; {} disabled or detect only, {} undecided. {}",
            assessment.protected,
            assessment.in_scope,
            assessment.not_protected,
            assessment.undecided,
            assessment.reason,
        ),
        source: SOURCE.to_owned(),
        observed_at: finished_at,
    }];
    facts.extend(error_observations(
        inputs,
        &assessment.missing_parameters,
        finished_at,
    ));
    let judged = ProtectionJudged::of(inputs)
        .and_then(|value| serde_json::to_value(value).ok())
        .unwrap_or_default();
    let blocking_settings: Vec<&'static str> = if assessment
        .coverage_reasons
        .contains(&CoverageReason::SettingNotSet)
    {
        inputs.parameters.missing_keys()
    } else {
        Vec::new()
    };
    let mut listed: Vec<&AgentResult> = assessment
        .agents
        .iter()
        .filter(|agent| agent.outcome.is_some())
        .collect();
    listed.sort_by_key(|agent| {
        if agent.standing.failed() {
            0
        } else if agent.standing == ProtectionStanding::Protected {
            2
        } else {
            1
        }
    });
    let keeping = |kept: usize| {
        let mut observations = facts.clone();
        observations.extend(
            listed[..kept]
                .iter()
                .map(|agent| agent_observation(agent, finished_at)),
        );
        if kept < listed.len() {
            observations.push(Observation {
                key: "agents-not-listed".to_owned(),
                label: "Not listed".to_owned(),
                detail: format!(
                    "{} more agents in scope are counted above and not listed here; the run's receipt holds each of them.",
                    listed.len() - kept
                ),
                source: SOURCE.to_owned(),
                observed_at: finished_at,
            });
        }
        CheckResult::new(
            Collection {
                rule: PROTECTION_RULE,
                target: Target {
                    id: inputs.scope_id.clone(),
                    name: format!("SentinelOne {}", inputs.scope_id),
                },
                run: CollectionRun {
                    requested_scope: vec!["agents".to_owned()],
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
            format!(
                "Protection of {} agents in scope on SentinelOne {}.",
                assessment.in_scope, inputs.scope_id
            ),
        )
        .with_judged(judged.clone())
        .with_settings(settings.clone())
        .with_blocking_settings(blocking_settings.iter().copied())
    };
    let result = fit_check(workspace, listed.len(), keeping);
    if result.outcome() != ContractOutcome::Failed
        || assessment.coverage != CoverageState::Complete
        || assessment.undecided != 0
    {
        return result;
    }

    // The portable observations may be trimmed. Name every failure or none.
    let resources = assessment
        .agents
        .iter()
        .filter(|agent| agent.standing.failed())
        .map(|agent| {
            let id = agent.agent_id.as_str();
            (!id.is_empty()
                && id.len() <= 256
                && id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b)))
            .then(|| {
                FailingResource::named_or_id(
                    format!("agent/{id}"),
                    agent
                        .computer_name
                        .as_deref()
                        .or(agent.serial_number.as_deref()),
                    id,
                )
            })
        })
        .collect();
    portable::without_unfit_resources(workspace, result.with_failing_resources(resources))
}

fn fit_check(workspace: &str, count: usize, keeping: impl Fn(usize) -> CheckResult) -> CheckResult {
    let whole = keeping(count);
    if count == 0 || portable::fits(workspace, &whole) {
        return whole;
    }
    let (mut fitting, mut over) = (0, count);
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

/// The stored receipt of one SentinelOne run: all observed inputs (no token) and the protection
/// assessment. Replays offline to the exact same outcome.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = SentineloneReceipt)]
pub struct Receipt {
    pub rule_version: String,
    pub inputs: Inputs,
    pub assessment: ProtectionAssessment,
}

impl Receipt {
    pub fn new(inputs: Inputs) -> Self {
        let assessment = assess(&inputs);
        Self {
            rule_version: PROTECTION_RULE_VERSION.to_owned(),
            inputs,
            assessment,
        }
    }

    /// Replays the receipt offline from `self.inputs`. Returns `None` for any unrecognized rule
    /// version.
    pub fn replay(&self) -> Option<Outcome> {
        (self.rule_version == PROTECTION_RULE_VERSION).then(|| assess(&self.inputs).outcome)
    }

    pub fn overall_outcome(&self) -> Outcome {
        self.assessment.outcome
    }
}
