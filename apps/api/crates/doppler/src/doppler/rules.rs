//! Doppler workplace member MFA (`doppler.member-mfa@1`) and service account token hygiene
//! (`doppler.service-account-tokens@1`), as pure functions of what one run observed.
//!
//! A stored receipt holds every observed member and token record (never a token value) and replays
//! offline to the same outcome. Recorded checks carry compact judged inputs so portable exports
//! replay offline and reject tampering.
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::client::{Data, Member};
use crate::{
    connector_contract::{
        CheckResult, Collection, CollectionRun, Coverage, CoverageReason, CoverageState,
        FailingResource, Observation, Outcome as ContractOutcome, Provider, RuleIdentity, Target,
        catalog::{CatalogRule, RuleVersion},
        portable::{self, Judge, Judged},
        settle,
    },
    test_settings::{self, Fixed, Kind, Parameter, RuleParameters, Settings, Sourced},
};

/// The required credential: read-only and bound to one workplace.
pub const READ_PERMISSION: &str = "Doppler Audit token";
/// The optional credential for the token test: a service account whose role holds only
/// View Service Accounts and View Service Account API Tokens.
pub const SERVICE_ACCOUNT_PERMISSION: &str =
    "Service account token: View Service Accounts and their API tokens";

pub const MFA_RULE: RuleIdentity = RuleIdentity {
    id: "doppler.member-mfa",
    version: "doppler.member-mfa@1",
    provider: Provider::Doppler,
    permissions: &[READ_PERMISSION],
    check_prefix: "doppler-member-mfa",
    record_addressed: true,
    title: "Doppler member MFA",
    statement: "Every member of the Doppler workplace signs in with multi-factor authentication or single sign-on.",
};

pub const TOKENS_RULE: RuleIdentity = RuleIdentity {
    id: "doppler.service-account-tokens",
    version: "doppler.service-account-tokens@1",
    provider: Provider::Doppler,
    permissions: &[SERVICE_ACCOUNT_PERMISSION],
    check_prefix: "doppler-service-account-tokens",
    record_addressed: true,
    title: "Doppler service account tokens",
    statement: "Every live Doppler service account token has an expiry date and was used within the allowed idle period.",
};

pub const RULES: [RuleIdentity; 2] = [MFA_RULE, TOKENS_RULE];

pub const CATALOG: [CatalogRule; 2] = [
    CatalogRule {
        rule: MFA_RULE,
        resource_scope: "Every member of the Doppler workplace the Audit token belongs to, of any role.",
        how_to_fix: "Ask the listed members to turn on MFA in their Doppler account settings, or enforce SAML single sign-on for the workplace. For missing evidence, verify the workplace ID and Audit token and run the check again.",
        versions: &[RuleVersion {
            version: "doppler.member-mfa@1",
            checks: "Verifies GET /v3/workplace, then pages GET /v3/workplace/users?settings=true and reads mfa_enabled, saml_sso_enabled and thirdparty_sso_enabled for each member. Google or GitHub sign-in counts, because Doppler leaves the second factor to that provider.",
            passes_when: "Every page was read, at least one member exists and every member has MFA, SAML or third-party sign-in.",
            fails_when: "A member has MFA, SAML and third-party sign-in all reported off.",
            insufficient_when: "The workplace did not match, collection was incomplete, or a member's sign-in state is missing, with no confirmed failure.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: TOKENS_RULE,
        resource_scope: "API tokens of every Doppler service account, excluding tokens already past their expiry date.",
        how_to_fix: "Replace tokens without an expiry date with tokens that expire, and delete tokens nobody has used within the idle period. For missing evidence, add a service account token whose role holds only View Service Accounts and View Service Account API Tokens.",
        versions: &[RuleVersion {
            version: "doppler.service-account-tokens@1",
            checks: "Verifies the token's workplace with GET /v3/me, then pages GET /v3/workplace/service_accounts and each account's tokens, reading expires_at, last_seen_at and created_at.",
            passes_when: "Every page was read, at least one live token exists, every live token has an expiry date and was used (or, if never used, created) within the idle period.",
            fails_when: "A live token has no expiry date or has been idle longer than the idle period.",
            insufficient_when: "No service account token is set, the token belongs to another workplace, collection was incomplete, a timestamp is in the future, or the idle period is unset, with no confirmed failure. A complete read with no live token is not applicable.",
            ..RuleVersion::BASE
        }],
    },
];

/// The idle period setting of the token test.
const IDLE: &str = "max_idle_days";

/// CIS Controls v8 Safeguard 5.3: disable dormant accounts after 45 days of inactivity. A service
/// account token is the account's credential, so the same period applies.
const DEFAULT_IDLE_DAYS: u16 = 45;

pub const PARAMETERS: [RuleParameters; 2] = [
    RuleParameters {
        rule_id: MFA_RULE.id,
        parameters: &[],
    },
    RuleParameters {
        rule_id: TOKENS_RULE.id,
        parameters: &[Parameter {
            key: IDLE,
            label: "Longest idle period",
            description: "The most days a live service account token may go unused.",
            kind: Kind::Days,
            default: Some(Sourced {
                value: Fixed::Days(DEFAULT_IDLE_DAYS),
                source: "CIS Critical Security Controls",
                version: "v8 Safeguard 5.3",
            }),
            valid_name: test_settings::valid_positive_days,
            name_hint: "",
            ignore_case: false,
        }],
    },
];

pub const JUDGES: [Judge; 2] = [
    Judge {
        rule_id: MFA_RULE.id,
        rule_version: MFA_RULE.version,
        judge: judge_members,
    },
    Judge {
        rule_id: TOKENS_RULE.id,
        rule_version: TOKENS_RULE.version,
        judge: judge_tokens,
    },
];

pub async fn resolve(
    db: &mut sqlx::PgConnection,
    workspace: &str,
) -> Result<[Settings; 2], sqlx::Error> {
    Ok([
        test_settings::resolve(db, workspace, &PARAMETERS[0]).await?,
        test_settings::resolve(db, workspace, &PARAMETERS[1]).await?,
    ])
}

#[derive(Default, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = DopplerParameters)]
pub struct Parameters {
    #[schema(required = true)]
    pub max_idle_days: Option<u16>,
}

impl Parameters {
    pub fn from_settings(s: &[Settings; 2]) -> Self {
        Self {
            max_idle_days: s[1].days(IDLE),
        }
    }

    pub fn missing(&self, i: usize) -> Vec<String> {
        PARAMETERS[i]
            .parameters
            .iter()
            .filter(|p| p.key == IDLE && self.max_idle_days.is_none())
            .map(|p| p.key.to_owned())
            .collect()
    }
}

/// Why a read did not finish cleanly.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = DopplerSourceError)]
pub enum SourceError {
    /// The token file on the server could not be read or holds no token of the expected type.
    SecretUnreadable,
    /// Doppler rejected the token (HTTP 401).
    Authentication,
    /// Doppler denied a required read (HTTP 403).
    PermissionDenied,
    /// The token belongs to another workplace, or a record no longer exists.
    NotFound,
    /// Doppler returned HTTP 429 and retries within the run deadline did not succeed.
    RateLimited,
    /// A page repeated records or the listing did not end.
    PaginationGap,
    /// Doppler was unreachable, timed out, returned HTTP 5xx, or attempted a redirect.
    Unavailable,
    /// Doppler returned malformed JSON or a record with an unexpected field.
    InvalidResponse,
    /// A response body was larger than the deployment's connector response size limit.
    ResponseTooLarge,
}

pub(crate) fn coverage_reason(error: SourceError) -> CoverageReason {
    match error {
        SourceError::PermissionDenied => CoverageReason::MissingPermission,
        SourceError::RateLimited => CoverageReason::RateLimit,
        SourceError::PaginationGap => CoverageReason::PaginationGap,
        SourceError::Authentication => CoverageReason::CredentialRefused,
        SourceError::SecretUnreadable
        | SourceError::NotFound
        | SourceError::Unavailable
        | SourceError::InvalidResponse
        | SourceError::ResponseTooLarge => CoverageReason::SourceUnavailable,
    }
}

pub fn source_error_reason(error: SourceError) -> String {
    match error {
        SourceError::SecretUnreadable => {
            "The Doppler token is unreadable on the server or is not a token of the expected type."
        }
        SourceError::Authentication => "Doppler rejected the token.",
        SourceError::NotFound => {
            "The token belongs to another Doppler workplace. Check the workplace ID."
        }
        SourceError::PermissionDenied => "Doppler denied a required read.",
        SourceError::RateLimited => "Doppler rate limited the collection.",
        SourceError::PaginationGap => "A Doppler page was missing or repeated.",
        SourceError::InvalidResponse => "Doppler returned incomplete or invalid fields.",
        SourceError::ResponseTooLarge => "A Doppler response exceeded the size limit.",
        SourceError::Unavailable => "The Doppler API was unavailable.",
    }
    .to_owned()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = DopplerOutcome)]
pub enum Outcome {
    Passed,
    Failed,
    InsufficientEvidence,
    NotApplicable,
}

impl Outcome {
    pub fn contract(self) -> ContractOutcome {
        match self {
            Self::NotApplicable => ContractOutcome::NotApplicable,
            Self::Passed => ContractOutcome::Passed,
            Self::Failed => ContractOutcome::Failed,
            Self::InsufficientEvidence => ContractOutcome::InsufficientEvidence,
        }
    }

    fn of(outcome: ContractOutcome) -> Self {
        match outcome {
            ContractOutcome::Passed => Self::Passed,
            ContractOutcome::Failed => Self::Failed,
            ContractOutcome::NotApplicable => Self::NotApplicable,
            ContractOutcome::InsufficientEvidence => Self::InsufficientEvidence,
        }
    }

    pub fn as_str(self) -> &'static str {
        self.contract().as_str()
    }
}

/// Everything one run observed.
#[derive(Serialize, Deserialize)]
pub struct Inputs {
    /// The connected workplace ID.
    pub target: String,
    pub observed_at: DateTime<Utc>,
    pub parameters: Parameters,
    pub data: Data,
    /// Why the Audit token read stopped; it decides the member test.
    pub source_error: Option<SourceError>,
    /// Why the service account token read stopped; it decides the token test.
    pub tokens_error: Option<SourceError>,
}

pub fn primary_source_error(inputs: &Inputs) -> Option<SourceError> {
    inputs.source_error.or(inputs.tokens_error)
}

/// Whether each credential's reads succeeded: the Audit token, then the service account token.
pub fn permissions_granted(inputs: &Inputs) -> [Option<bool>; 2] {
    let granted = |error: Option<SourceError>, read: bool| match error {
        None if read => Some(true),
        None => None,
        Some(SourceError::PermissionDenied | SourceError::Authentication) => Some(false),
        Some(_) => None,
    };
    [
        granted(inputs.source_error, true),
        granted(inputs.tokens_error, inputs.data.service_accounts.is_some()),
    ]
}

/// What the member test established for one member.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = DopplerMemberStanding)]
pub enum Standing {
    /// Doppler's own MFA is on.
    TwoFactor,
    /// The member signs in through SAML, Google or GitHub, which holds the second factor.
    Sso,
    /// MFA, SAML and third-party sign-in are all off.
    NoTwoFactor,
    /// Doppler did not report every sign-in field.
    NotReported,
}

impl Standing {
    fn of(member: &Member) -> (Self, &'static str) {
        if member.mfa == Some(true) {
            (Self::TwoFactor, "Doppler MFA is on.")
        } else if member.saml_sso == Some(true) {
            (Self::Sso, "Signs in with SAML single sign-on.")
        } else if member.thirdparty_sso == Some(true) {
            (
                Self::Sso,
                "Signs in with Google or GitHub, which holds the second factor.",
            )
        } else if member.mfa.is_some()
            && member.saml_sso.is_some()
            && member.thirdparty_sso.is_some()
        {
            (Self::NoTwoFactor, "MFA and single sign-on are off.")
        } else {
            (
                Self::NotReported,
                "Doppler did not report the sign-in method.",
            )
        }
    }

    fn outcome(self) -> Outcome {
        match self {
            Self::TwoFactor | Self::Sso => Outcome::Passed,
            Self::NoTwoFactor => Outcome::Failed,
            Self::NotReported => Outcome::InsufficientEvidence,
        }
    }
}

/// Per-member result of the member test.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = DopplerMemberResult)]
pub struct MemberResult {
    pub member_id: String,
    pub email: String,
    #[schema(required = true)]
    pub name: Option<String>,
    /// The workplace role, such as `owner`, `admin` or `collaborator`.
    pub role: String,
    pub standing: Standing,
    pub outcome: Outcome,
    pub reason: String,
}

#[derive(Serialize, Deserialize, ToSchema)]
#[schema(as = DopplerAssessment)]
#[serde(rename_all = "camelCase")]
pub struct Assessment {
    pub rule_id: String,
    pub outcome: Outcome,
    pub coverage: CoverageState,
    pub coverage_reasons: Vec<CoverageReason>,
    pub missing_parameters: Vec<String>,
    /// What the run found, or why it could not read the source.
    pub reason: String,
    pub failing_resources: Vec<FailingResource>,
    /// Members (member test) or live tokens (token test) in scope.
    pub in_scope: u32,
    pub passing: u32,
    pub failing: u32,
    pub undecided: u32,
    /// Every member with their result; empty for the token test.
    pub members: Vec<MemberResult>,
}

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct MemberFacts {
    passing: u32,
    failing: u32,
    undecided: u32,
}

impl MemberFacts {
    fn outcome(&self) -> ContractOutcome {
        if self.failing > 0 {
            ContractOutcome::Failed
        } else if self.undecided > 0 || self.passing == 0 {
            ContractOutcome::InsufficientEvidence
        } else {
            ContractOutcome::Passed
        }
    }
}

fn judge_members(j: &Judged<'_>) -> Option<ContractOutcome> {
    if !j.settings.conforms(PARAMETERS[0].parameters) {
        return None;
    }
    let facts: MemberFacts = serde_json::from_value(j.judged.clone()).ok()?;
    facts
        .passing
        .checked_add(facts.failing)?
        .checked_add(facts.undecided)?;
    Some(facts.outcome())
}

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TokenFacts {
    /// Whether the service accounts were read at all.
    read: bool,
    live: u32,
    no_expiry: u32,
    /// The earliest last use (or creation, for a token never used) among live tokens.
    oldest_use: Option<DateTime<Utc>>,
    future: bool,
}

fn idle(last: DateTime<Utc>, now: DateTime<Utc>, days: u16) -> bool {
    now.signed_duration_since(last) > chrono::Duration::days(i64::from(days))
}

impl TokenFacts {
    fn outcome(&self, now: DateTime<Utc>, days: Option<u16>) -> ContractOutcome {
        if self.no_expiry > 0
            || self
                .oldest_use
                .zip(days)
                .is_some_and(|(t, d)| idle(t, now, d))
        {
            ContractOutcome::Failed
        } else if !self.read || self.future || (self.live > 0 && days.is_none()) {
            ContractOutcome::InsufficientEvidence
        } else if self.live == 0 {
            ContractOutcome::NotApplicable
        } else {
            ContractOutcome::Passed
        }
    }
}

fn judge_tokens(j: &Judged<'_>) -> Option<ContractOutcome> {
    let facts: TokenFacts = serde_json::from_value(j.judged.clone()).ok()?;
    if !j.settings.conforms(PARAMETERS[1].parameters)
        || facts.no_expiry > facts.live
        || facts.oldest_use.is_some() != (facts.live > 0)
        || (!facts.read && facts.live > 0)
        || (!facts.future && facts.oldest_use.is_some_and(|t| t > j.finished_at))
    {
        return None;
    }
    Some(facts.outcome(j.finished_at, j.settings.days(IDLE)))
}

struct Evaluation {
    judged: serde_json::Value,
    failures: Vec<FailingResource>,
    outcome: ContractOutcome,
    coverage: Coverage,
    summary: String,
    counts: (u32, u32, u32),
    members: Vec<MemberResult>,
}

fn count(n: usize) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

fn evaluate_members(inputs: &Inputs) -> Evaluation {
    let members: Vec<MemberResult> = inputs
        .data
        .members
        .iter()
        .map(|member| {
            let (standing, reason) = Standing::of(member);
            MemberResult {
                member_id: member.id.clone(),
                email: member.email.clone(),
                name: member.name.clone(),
                role: member.access.clone(),
                standing,
                outcome: standing.outcome(),
                reason: reason.to_owned(),
            }
        })
        .collect();
    let of = |outcome| count(members.iter().filter(|m| m.outcome == outcome).count());
    let facts = MemberFacts {
        passing: of(Outcome::Passed),
        failing: of(Outcome::Failed),
        undecided: of(Outcome::InsufficientEvidence),
    };
    let failures = members
        .iter()
        .filter(|m| m.outcome == Outcome::Failed)
        .map(|m| FailingResource::new(format!("user/{}", m.member_id), &m.email))
        .collect();
    let mut coverage = Coverage::complete();
    if let Some(error) = inputs.source_error {
        coverage = coverage.and(!members.is_empty(), coverage_reason(error));
    }
    let total = facts.passing + facts.failing + facts.undecided;
    Evaluation {
        outcome: facts.outcome(),
        summary: match inputs.source_error {
            Some(error) => source_error_reason(error),
            None => format!(
                "{} of {total} members sign in with MFA or single sign-on; {} do not, {} undecided.",
                facts.passing, facts.failing, facts.undecided
            ),
        },
        counts: (facts.passing, facts.failing, facts.undecided),
        judged: serde_json::json!(facts),
        failures,
        coverage,
        members,
    }
}

fn evaluate_tokens(inputs: &Inputs) -> Evaluation {
    // A token that was read and fails is a failure whatever was not read.
    if let (Some(_), Some(error)) = (&inputs.data.service_accounts, inputs.tokens_error) {
        let mut evaluation = evaluate_read_tokens(inputs, None);
        if evaluation.outcome == ContractOutcome::Failed {
            evaluation.coverage = evaluation.coverage.and(true, coverage_reason(error));
            evaluation.summary = format!(
                "{} {} Only what was read is counted.",
                source_error_reason(error),
                evaluation.summary
            );
            return evaluation;
        }
    }
    evaluate_read_tokens(inputs, inputs.tokens_error)
}

/// Judges the tokens in `inputs` as if `error` were all that went wrong with reading them.
fn evaluate_read_tokens(inputs: &Inputs, error: Option<SourceError>) -> Evaluation {
    let now = inputs.observed_at;
    let days = inputs.parameters.max_idle_days;
    let mut facts = TokenFacts::default();
    let mut failures = Vec::new();
    let mut passing = 0u32;
    let mut coverage = Coverage::complete();
    let summary;
    match (&inputs.data.service_accounts, error) {
        (_, Some(error)) => {
            coverage = coverage.and(false, coverage_reason(error));
            summary = source_error_reason(error);
        }
        (None, None) => {
            // The optional service account token is a credential, not a test setting: the gap is
            // fixed in the connection form, so it reads as a missing permission.
            coverage = coverage.and(false, CoverageReason::MissingPermission);
            summary = "No service account token is set, so service account tokens were not read."
                .to_owned();
        }
        (Some(accounts), None) => {
            facts.read = true;
            for account in accounts {
                for token in &account.tokens {
                    if token.expires_at.is_some_and(|expiry| expiry <= now) {
                        continue;
                    }
                    facts.live += 1;
                    let last = token.last_seen_at.unwrap_or(token.created_at);
                    facts.oldest_use = Some(facts.oldest_use.map_or(last, |old| old.min(last)));
                    facts.future |= token.created_at > now || last > now;
                    let no_expiry = token.expires_at.is_none();
                    facts.no_expiry += u32::from(no_expiry);
                    if no_expiry || days.is_some_and(|d| idle(last, now, d)) {
                        failures.push(FailingResource::new(
                            format!("service-account-token/{}/{}", account.slug, token.slug),
                            format!("{} / {}", account.name, token.name),
                        ));
                    } else if days.is_some() && token.created_at <= now && last <= now {
                        passing += 1;
                    }
                }
            }
            if facts.future {
                coverage = coverage.and(true, CoverageReason::NotStated);
            }
            summary = format!(
                "{} live service account tokens: {} without an expiry date, {} outside policy.",
                facts.live,
                facts.no_expiry,
                failures.len()
            );
        }
    }
    let failing = count(failures.len());
    let outcome = facts.outcome(now, days);
    Evaluation {
        counts: (
            passing,
            failing,
            facts.live.saturating_sub(passing + failing),
        ),
        outcome,
        judged: serde_json::json!(facts),
        failures,
        coverage,
        summary,
        members: Vec::new(),
    }
}

impl Inputs {
    fn evaluate(&self, i: usize) -> Evaluation {
        let mut e = if i == 0 {
            evaluate_members(self)
        } else {
            evaluate_tokens(self)
        };
        if !self.parameters.missing(i).is_empty() && e.outcome != ContractOutcome::Failed {
            e.coverage = e.coverage.and(true, CoverageReason::SettingNotSet);
        }
        e
    }

    pub fn assessment(&self, i: usize) -> Assessment {
        let e = self.evaluate(i);
        let (passing, failing, undecided) = e.counts;
        Assessment {
            rule_id: RULES[i].id.to_owned(),
            outcome: Outcome::of(settle(&e.coverage, e.outcome)),
            coverage: e.coverage.state(),
            coverage_reasons: e.coverage.reasons().to_vec(),
            missing_parameters: self.parameters.missing(i),
            reason: e.summary,
            failing_resources: e.failures,
            in_scope: passing.saturating_add(failing).saturating_add(undecided),
            passing,
            failing,
            undecided,
            members: e.members,
        }
    }

    pub fn result(
        &self,
        workspace: &str,
        i: usize,
        settings: Settings,
        started_at: DateTime<Utc>,
    ) -> CheckResult {
        let e = self.evaluate(i);
        let rule = RULES[i];
        let source = "Doppler API";
        // Keep the all-or-nothing resource list separate from the bounded observation list.
        let resources = (e.coverage.state() == CoverageState::Complete
            && self.parameters.missing(i).is_empty())
        .then(|| e.failures.clone());
        let scope: &[&str] = if i == 0 {
            &["workplace", "workplace_users"]
        } else {
            &["service_accounts", "service_account_tokens"]
        };
        let result = portable::fit_check(workspace, e.failures.len().min(100), |keep| {
            let mut facts = vec![Observation {
                key: "summary".into(),
                label: rule.title.into(),
                detail: e.summary.clone(),
                source: source.into(),
                observed_at: self.observed_at,
            }];
            for r in e.failures.iter().take(keep) {
                facts.push(Observation {
                    key: format!("failed-{}", r.id),
                    label: r.name.clone(),
                    detail: rule.statement.into(),
                    source: source.into(),
                    observed_at: self.observed_at,
                });
            }
            CheckResult::new(
                Collection {
                    rule,
                    target: Target {
                        id: self.target.clone(),
                        name: format!("Doppler {}", self.target),
                    },
                    run: CollectionRun {
                        requested_scope: scope.iter().map(|s| (*s).to_owned()).collect(),
                        window_from: None,
                        as_of: self.observed_at,
                        collector_version: "doppler-collector@1",
                        started_at,
                        finished_at: self.observed_at,
                    },
                    coverage: e.coverage.clone(),
                },
                e.outcome,
                facts,
                rule.title.into(),
            )
            .with_judged(e.judged.clone())
            .with_settings(settings.clone())
            .with_blocking_settings(self.parameters.missing(i))
        });
        portable::without_unfit_resources(workspace, result.with_failing_resources(resources))
    }
}

#[derive(Serialize, Deserialize)]
pub struct Receipt {
    versions: [String; 2],
    pub inputs: Inputs,
}

impl Receipt {
    pub fn new(inputs: Inputs) -> Self {
        Self {
            inputs,
            versions: RULES.map(|r| r.version.to_owned()),
        }
    }

    pub fn replay(&self) -> Option<[Assessment; 2]> {
        (self.versions == RULES.map(|r| r.version))
            .then(|| [self.inputs.assessment(0), self.inputs.assessment(1)])
    }

    pub fn overall_outcome(&self) -> Outcome {
        let Some(results) = self.replay() else {
            return Outcome::InsufficientEvidence;
        };
        if results.iter().any(|r| r.outcome == Outcome::Failed) {
            Outcome::Failed
        } else if results
            .iter()
            .all(|r| matches!(r.outcome, Outcome::Passed | Outcome::NotApplicable))
        {
            Outcome::Passed
        } else {
            Outcome::InsufficientEvidence
        }
    }
}
