//! Auth0 tenant MFA check (`auth0.mfa-required@1`), implemented as pure functions of what one
//! run observed.
//!
//! A stored receipt holds the tenant's MFA policy and factor list (never the client secret or an
//! access token) and replays offline to the exact same outcome. Recorded checks carry compact
//! judged inputs so portable connector-check exports replay offline and reject tampering.

use std::collections::BTreeSet;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::{
    connector_contract::{
        CheckResult, Collection, CollectionRun, Coverage, CoverageReason, CoverageState,
        Observation, Outcome as ContractOutcome, Provider, RuleIdentity, Target,
        catalog::{CatalogRule, RuleVersion},
        portable::{Judge, Judged},
        rebuilt_coverage,
    },
    test_settings::{RuleParameters, Settings},
};

/// The Management API scope that reads the MFA policy (`GET /api/v2/guardian/policies`).
pub(crate) const POLICIES_PERMISSION: &str = "read:mfa_policies";
/// The Management API scope that reads the MFA factors (`GET /api/v2/guardian/factors`).
pub(crate) const FACTORS_PERMISSION: &str = "read:guardian_factors";

/// Every read-only Auth0 Management API scope requested by `auth0.mfa-required`.
pub const PERMISSIONS: [&str; 2] = [POLICIES_PERMISSION, FACTORS_PERMISSION];

pub const MFA_RULE_VERSION: &str = "auth0.mfa-required@1";

pub const MFA_RULE: RuleIdentity = RuleIdentity {
    id: "auth0.mfa-required",
    version: MFA_RULE_VERSION,
    provider: Provider::Auth0,
    permissions: &PERMISSIONS,
    check_prefix: "auth0-mfa-required",
    record_addressed: true,
    title: "Auth0 tenant always requires multi-factor authentication",
    statement: "The Auth0 tenant's multi-factor authentication policy must be Always, and at least one second factor other than email and recovery codes must be enabled.",
};

pub const RULES: [RuleIdentity; 1] = [MFA_RULE];

pub const MFA_CATALOG: CatalogRule = CatalogRule {
    rule: MFA_RULE,
    resource_scope: "The tenant-wide multi-factor authentication policy and factor list of one Auth0 tenant. It does not read Actions, so a tenant that enforces multi-factor authentication only from a post-login Action fails this check.",
    how_to_fix: "In the Auth0 dashboard open Security > Multi-factor Auth, enable at least one factor such as one-time password or WebAuthn, and set Require Multi-factor Auth to Always. When evidence is insufficient, authorize the machine-to-machine application for the Auth0 Management API with the read:mfa_policies and read:guardian_factors scopes and run the check again.",
    versions: &[RuleVersion {
        version: MFA_RULE_VERSION,
        checks: "Requests a short-lived Management API access token for the machine-to-machine application, then reads GET /api/v2/guardian/policies and GET /api/v2/guardian/factors. Never reads users, enrollments, signing keys, or any other endpoint.",
        passes_when: "Both reads completed, the policy is Always (all-applications), and at least one factor other than email and recovery codes is enabled.",
        fails_when: "The policy is Never or Adaptive (confidence-score), or the policy is Always and no factor other than email and recovery codes is enabled.",
        insufficient_when: "The client secret file is unreadable, the application was refused (401), it lacks a scope (403), requests were rate limited or failed, or the policy holds a value this check does not recognize.",
        ..RuleVersion::BASE
    }],
};

pub const CATALOG: [CatalogRule; 1] = [MFA_CATALOG];

pub(crate) const SOURCE: &str = "Auth0 Management API";
pub(crate) const COLLECTOR_VERSION: &str = "auth0-collector@1";

/// The check has no operator parameter; the empty set still resolves the run's settings.
pub const MFA_PARAMETERS: RuleParameters = RuleParameters {
    rule_id: MFA_RULE.id,
    parameters: &[],
};

pub const PARAMETERS: [RuleParameters; 0] = [];

pub const MFA_JUDGE: Judge = Judge {
    rule_id: MFA_RULE.id,
    rule_version: MFA_RULE.version,
    judge: judge_mfa,
};

pub const JUDGES: [Judge; 1] = [MFA_JUDGE];

/// The policy value Auth0 reports for Require Multi-factor Auth: Always.
const POLICY_ALWAYS: &str = "all-applications";
/// The policy value for Adaptive MFA: only sign-ins Auth0 rates as risky are challenged.
const POLICY_ADAPTIVE: &str = "confidence-score";

/// Factors that do not count as a second factor on their own: Auth0 offers email only as a
/// fallback, and a recovery code replaces a factor a person has already enrolled.
const FALLBACK_FACTORS: [&str; 2] = ["email", "recovery-code"];

/// Why an Auth0 read did not finish cleanly.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = Auth0SourceError)]
pub enum SourceError {
    /// The local client secret file on the server could not be read, is not a regular file,
    /// exceeds the bounded size limit, or holds no usable secret. Auth0 was not contacted.
    SecretUnreadable,
    /// Auth0 rejected the application's client ID or secret, or its access token (HTTP 401).
    Authentication,
    /// Auth0 returned HTTP 403: the application is not authorized for the Management API or
    /// lacks the scope the endpoint needs.
    PermissionDenied,
    /// Auth0 returned HTTP 429 and retries within the run deadline did not succeed.
    RateLimited,
    /// The tenant was unreachable, timed out, returned HTTP 404 or 5xx, or attempted a redirect.
    Unavailable,
    /// Auth0 returned malformed JSON or an unexpected field type.
    InvalidResponse,
    /// Response body was larger than the deployment's connector response size limit.
    ResponseTooLarge,
}

pub(crate) fn coverage_reason(error: SourceError) -> CoverageReason {
    match error {
        SourceError::PermissionDenied => CoverageReason::MissingPermission,
        SourceError::RateLimited => CoverageReason::RateLimit,
        SourceError::Authentication => CoverageReason::CredentialRefused,
        SourceError::SecretUnreadable
        | SourceError::Unavailable
        | SourceError::InvalidResponse
        | SourceError::ResponseTooLarge => CoverageReason::SourceUnavailable,
    }
}

/// `auth0.mfa-required` has no operator parameter.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = Auth0MfaParameters)]
pub struct MfaParameters {}

impl MfaParameters {
    pub fn from_settings(_settings: &Settings) -> Self {
        Self {}
    }

    pub fn decided(&self) -> bool {
        true
    }
}

/// One factor captured from `GET /api/v2/guardian/factors`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = Auth0Factor)]
pub struct Factor {
    /// `otp`, `push-notification`, `sms`, `email`, `duo`, `webauthn-roaming`,
    /// `webauthn-platform` or `recovery-code`, as Auth0 names it.
    pub name: String,
    pub enabled: bool,
}

/// Everything one Auth0 run observed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = Auth0Inputs)]
pub struct Inputs {
    pub scope_id: String,
    pub observed_at: DateTime<Utc>,
    pub parameters: MfaParameters,
    /// The policy values Auth0 returned; null when the read failed.
    #[schema(required = true)]
    pub policies: Option<Vec<String>>,
    #[schema(required = true)]
    pub policies_error: Option<SourceError>,
    /// The factors Auth0 returned; null when the read failed.
    #[schema(required = true)]
    pub factors: Option<Vec<Factor>>,
    #[schema(required = true)]
    pub factors_error: Option<SourceError>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = Auth0Outcome)]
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

/// When the tenant asks for a second factor.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = Auth0MfaPolicy)]
pub enum MfaPolicy {
    /// `all-applications`: every sign-in.
    Always,
    /// `confidence-score`: only sign-ins Auth0 rates as risky.
    Adaptive,
    /// No policy value: never, unless an Action asks for it.
    Never,
    /// A value this check does not recognize.
    Unrecognized,
    /// The policy could not be read.
    NotRead,
}

/// A policy list as this check compares it: trimmed, lower case, sorted, without repeats.
fn normalize_policies(values: &[String]) -> Vec<String> {
    values
        .iter()
        .map(|value| value.trim().to_ascii_lowercase())
        .filter(|value| !value.is_empty())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

fn classify(policies: Option<&[String]>) -> MfaPolicy {
    let Some(policies) = policies else {
        return MfaPolicy::NotRead;
    };
    let policies = normalize_policies(policies);
    if policies.is_empty() {
        MfaPolicy::Never
    } else if policies.iter().all(|policy| policy == POLICY_ALWAYS) {
        MfaPolicy::Always
    } else if policies.iter().all(|policy| policy == POLICY_ADAPTIVE) {
        MfaPolicy::Adaptive
    } else {
        MfaPolicy::Unrecognized
    }
}

fn counts_as_second_factor(name: &str) -> bool {
    let name = name.trim().to_ascii_lowercase();
    !name.is_empty() && !FALLBACK_FACTORS.contains(&name.as_str())
}

/// Enabled factors that count as a second factor; `None` when the factors were not read or the
/// count does not fit.
fn second_factors(factors: Option<&[Factor]>) -> Option<u32> {
    let names: BTreeSet<String> = factors?
        .iter()
        .filter(|factor| factor.enabled && counts_as_second_factor(&factor.name))
        .map(|factor| factor.name.trim().to_ascii_lowercase())
        .collect();
    u32::try_from(names.len()).ok()
}

/// One factor as the assessment lists it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = Auth0FactorResult)]
pub struct FactorResult {
    pub name: String,
    pub enabled: bool,
    /// False for email and recovery codes, which do not count as a second factor on their own.
    pub counts: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = Auth0MfaAssessment)]
pub struct MfaAssessment {
    pub outcome: Outcome,
    pub reason: String,
    pub coverage: CoverageState,
    pub coverage_reasons: Vec<CoverageReason>,
    pub missing_parameters: Vec<String>,
    pub policy: MfaPolicy,
    /// Enabled factors that count as a second factor.
    pub second_factors: u32,
    pub factors: Vec<FactorResult>,
}

fn coverage(inputs: &Inputs) -> Coverage {
    let observed = inputs.policies.is_some() || inputs.factors.is_some();
    let mut coverage = Coverage::complete();
    for error in [inputs.policies_error, inputs.factors_error]
        .into_iter()
        .flatten()
    {
        coverage = coverage.and(observed, coverage_reason(error));
    }
    if inputs.policies.is_none() && inputs.policies_error.is_none()
        || inputs.factors.is_none() && inputs.factors_error.is_none()
    {
        // A receipt that holds neither a value nor an error for a read is not complete.
        coverage = coverage.and(observed, CoverageReason::SourceUnavailable);
    }
    coverage
}

pub(crate) fn source_error_reason(error: SourceError) -> String {
    match error {
        SourceError::SecretUnreadable => {
            "The Auth0 client secret file could not be read on the server, is not a regular file, exceeds 64 KiB, or holds no usable secret."
                .to_owned()
        }
        SourceError::Authentication => {
            "Auth0 rejected the application's client ID or secret (HTTP 401).".to_owned()
        }
        SourceError::PermissionDenied => format!(
            "Auth0 denied a read because the application is not authorized for the Management API with the {POLICIES_PERMISSION} and {FACTORS_PERMISSION} scopes."
        ),
        SourceError::RateLimited => {
            "Auth0 rate limited Management API requests before the reads completed.".to_owned()
        }
        SourceError::Unavailable => {
            "The Auth0 tenant was unavailable while reading its MFA settings.".to_owned()
        }
        SourceError::InvalidResponse => {
            "Auth0 returned malformed or invalid MFA settings.".to_owned()
        }
        SourceError::ResponseTooLarge => format!(
            "Auth0 returned MFA settings, but {}.",
            open_compliance_core::connector_response_limit::RESPONSE_TOO_LARGE_PHRASE
        ),
    }
}

pub(crate) fn primary_source_error(inputs: &Inputs) -> Option<SourceError> {
    inputs.policies_error.or(inputs.factors_error)
}

/// The outcome both the assessment and the offline judge reach from the policy and the count of
/// second factors.
fn decide(policy: MfaPolicy, second_factors: Option<u32>) -> Outcome {
    match (policy, second_factors) {
        (MfaPolicy::Never | MfaPolicy::Adaptive, _) | (MfaPolicy::Always, Some(0)) => {
            Outcome::Failed
        }
        (MfaPolicy::Always, Some(_)) => Outcome::Passed,
        (MfaPolicy::Always, None) | (MfaPolicy::Unrecognized | MfaPolicy::NotRead, _) => {
            Outcome::InsufficientEvidence
        }
    }
}

pub fn assess(inputs: &Inputs) -> MfaAssessment {
    let coverage = coverage(inputs);
    let policy = classify(inputs.policies.as_deref());
    let counted = second_factors(inputs.factors.as_deref());
    let mut factors: Vec<FactorResult> = inputs
        .factors
        .as_deref()
        .unwrap_or_default()
        .iter()
        .map(|factor| FactorResult {
            name: factor.name.clone(),
            enabled: factor.enabled,
            counts: counts_as_second_factor(&factor.name),
        })
        .collect();
    factors.sort_by(|a, b| (!a.enabled, &a.name).cmp(&(!b.enabled, &b.name)));

    let mut outcome = decide(policy, counted);
    if outcome == Outcome::Passed && coverage.state() != CoverageState::Complete {
        outcome = Outcome::InsufficientEvidence;
    }
    let reason = match (policy, outcome) {
        (MfaPolicy::Never, _) => {
            "The tenant's MFA policy is Never: no sign-in is asked for a second factor by the tenant policy."
                .to_owned()
        }
        (MfaPolicy::Adaptive, _) => {
            "The tenant's MFA policy is Adaptive: only sign-ins Auth0 rates as risky are asked for a second factor."
                .to_owned()
        }
        (MfaPolicy::Always, Outcome::Failed) => {
            "The tenant's MFA policy is Always, but no factor other than email and recovery codes is enabled."
                .to_owned()
        }
        (MfaPolicy::Always, Outcome::Passed) => format!(
            "The tenant's MFA policy is Always and the number of second factors enabled is {}.",
            counted.unwrap_or_default()
        ),
        (MfaPolicy::Unrecognized, _) if primary_source_error(inputs).is_none() => {
            "The tenant's MFA policy holds a value this check does not recognize.".to_owned()
        }
        _ => primary_source_error(inputs).map_or_else(
            || "Auth0 MFA settings were not read completely.".to_owned(),
            source_error_reason,
        ),
    };

    MfaAssessment {
        outcome,
        reason,
        coverage: coverage.state(),
        coverage_reasons: coverage.reasons().to_vec(),
        missing_parameters: Vec::new(),
        policy,
        second_factors: counted.unwrap_or_default(),
        factors,
    }
}

/// Whether a scope was granted during the run, from the error of the read that needs it.
fn permission_granted(read: bool, error: Option<SourceError>) -> Option<bool> {
    match error {
        None => read.then_some(true),
        Some(SourceError::PermissionDenied) => Some(false),
        Some(_) => None,
    }
}

pub(crate) fn policies_permission_granted(inputs: &Inputs) -> Option<bool> {
    permission_granted(inputs.policies.is_some(), inputs.policies_error)
}

pub(crate) fn factors_permission_granted(inputs: &Inputs) -> Option<bool> {
    permission_granted(inputs.factors.is_some(), inputs.factors_error)
}

/// Compact judged inputs for `auth0.mfa-required@1`, so portable check exports replay offline.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct MfaJudged {
    /// The normalized policy values; null when the policy was not read.
    policies: Option<Vec<String>>,
    /// Enabled factors that count as a second factor; null when the factors were not read.
    second_factors: Option<u32>,
}

impl MfaJudged {
    fn of(inputs: &Inputs) -> Self {
        Self {
            policies: inputs.policies.as_deref().map(normalize_policies),
            second_factors: second_factors(inputs.factors.as_deref()),
        }
    }

    fn consistent(&self) -> bool {
        self.policies
            .as_ref()
            .is_none_or(|policies| &normalize_policies(policies) == policies)
    }
}

fn judge_mfa(judged: &Judged<'_>) -> Option<ContractOutcome> {
    if !judged.settings.conforms(MFA_PARAMETERS.parameters) {
        return None;
    }
    let inputs = serde_json::from_value::<MfaJudged>(judged.judged.clone())
        .ok()
        .filter(MfaJudged::consistent)?;
    Some(decide(classify(inputs.policies.as_deref()), inputs.second_factors).contract())
}

fn policy_text(policy: MfaPolicy) -> &'static str {
    match policy {
        MfaPolicy::Always => "Always",
        MfaPolicy::Adaptive => "Adaptive",
        MfaPolicy::Never => "Never",
        MfaPolicy::Unrecognized => "not recognized",
        MfaPolicy::NotRead => "not read",
    }
}

/// Builds the connector-contract [`CheckResult`] for `auth0.mfa-required`.
pub fn mfa_result(
    _workspace: &str,
    inputs: &Inputs,
    assessment: &MfaAssessment,
    settings: &Settings,
    started_at: DateTime<Utc>,
) -> CheckResult {
    let finished_at = inputs.observed_at;
    let mut observations = vec![Observation {
        key: "mfa-policy".to_owned(),
        label: "MFA policy".to_owned(),
        detail: format!(
            "Require Multi-factor Auth is {}. {}",
            policy_text(assessment.policy),
            assessment.reason
        ),
        source: format!("{SOURCE} (GET /api/v2/guardian/policies)"),
        observed_at: finished_at,
    }];
    for factor in &assessment.factors {
        observations.push(Observation {
            key: format!("factor-{}", factor.name),
            label: format!("Factor {}", factor.name),
            detail: format!(
                "{}{}",
                if factor.enabled {
                    "Enabled"
                } else {
                    "Not enabled"
                },
                if factor.counts {
                    "."
                } else {
                    "; does not count as a second factor on its own."
                }
            ),
            source: format!("{SOURCE} (GET /api/v2/guardian/factors)"),
            observed_at: finished_at,
        });
    }
    for (key, path, error) in [
        (
            "policies",
            "/api/v2/guardian/policies",
            inputs.policies_error,
        ),
        ("factors", "/api/v2/guardian/factors", inputs.factors_error),
    ] {
        let Some(error) = error else { continue };
        observations.push(Observation {
            key: format!("collection-error-{key}"),
            label: if error == SourceError::PermissionDenied {
                "Permission not granted".to_owned()
            } else {
                "Collection incomplete".to_owned()
            },
            detail: source_error_reason(error),
            source: if error == SourceError::SecretUnreadable {
                "Open Compliance Auth0 server configuration".to_owned()
            } else {
                format!("{SOURCE} (GET {path})")
            },
            observed_at: finished_at,
        });
    }
    let judged = serde_json::to_value(MfaJudged::of(inputs)).unwrap_or_default();
    CheckResult::new(
        Collection {
            rule: MFA_RULE,
            target: Target {
                id: inputs.scope_id.clone(),
                name: format!("Auth0 {}", inputs.scope_id),
            },
            run: CollectionRun {
                requested_scope: vec![
                    "guardian/policies".to_owned(),
                    "guardian/factors".to_owned(),
                ],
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
            "Multi-factor authentication policy of Auth0 tenant {}.",
            inputs.scope_id
        ),
    )
    .with_judged(judged)
    .with_settings(settings.clone())
}

/// The stored receipt of one Auth0 run: all observed inputs (no secret or token) and the MFA
/// assessment. Replays offline to the exact same outcome.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = Auth0Receipt)]
pub struct Receipt {
    pub rule_version: String,
    pub inputs: Inputs,
    pub assessment: MfaAssessment,
}

impl Receipt {
    pub fn new(inputs: Inputs) -> Self {
        let assessment = assess(&inputs);
        Self {
            rule_version: MFA_RULE_VERSION.to_owned(),
            inputs,
            assessment,
        }
    }

    /// Replays the receipt offline from `self.inputs`. Returns `None` for any unrecognized rule
    /// version.
    pub fn replay(&self) -> Option<Outcome> {
        (self.rule_version == MFA_RULE_VERSION).then(|| assess(&self.inputs).outcome)
    }

    pub fn overall_outcome(&self) -> Outcome {
        self.assessment.outcome
    }
}
