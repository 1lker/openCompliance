//! Zendesk team member two-factor check (`zendesk.team-members-two-factor@1`), implemented as pure functions
//! of what one run observed.
//!
//! A stored receipt holds every observed admin and agent (never the API token) and replays offline to the
//! exact same outcome. Recorded checks carry compact judged inputs so portable connector-check
//! exports replay offline and reject tampering.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::{
    connector_contract::{
        CheckResult, Collection, CollectionRun, Coverage, CoverageReason, CoverageState,
        FailingResource, Observation, Outcome as ContractOutcome, Provider, RuleIdentity, Target,
        catalog::{CatalogRule, RuleVersion},
        portable::{self, Judge, Judged},
        rebuilt_coverage,
    },
    test_settings::{Kind, Parameter, RuleParameters, Settings},
};

/// The Zendesk role that can see each team member's two-factor state.
pub(crate) const READ_PERMISSION: &str = "Admin";

/// Every read-only Zendesk permission requested by `zendesk.team-members-two-factor`.
pub const PERMISSIONS: [&str; 1] = [READ_PERMISSION];

pub const CHECK_RULE_VERSION: &str = "zendesk.team-members-two-factor@1";

pub const CHECK_RULE: RuleIdentity = RuleIdentity {
    id: "zendesk.team-members-two-factor",
    version: CHECK_RULE_VERSION,
    provider: Provider::Zendesk,
    permissions: &PERMISSIONS,
    check_prefix: "zendesk-team-2fa",
    record_addressed: true,
    title: "Zendesk team member two-factor authentication",
    statement: "Every admin and agent of the Zendesk account who can sign in (outside the operator's excluded accounts) must have two-factor authentication turned on.",
};

pub const RULES: [RuleIdentity; 1] = [CHECK_RULE];

pub const CHECK_CATALOG: CatalogRule = CatalogRule {
    rule: CHECK_RULE,
    resource_scope: "Admins and agents of one Zendesk account who are not suspended or deleted, excluding the operator's excluded accounts. End users are left out.",
    how_to_fix: "Ask every team member the check lists to turn on two-factor authentication in their Zendesk profile, or require it for all team members in Admin Center under Account > Security > Team member authentication. Team members who sign in only through single sign-on have no Zendesk two-factor state; exclude them in this test's Settings section once your identity provider's own check covers them. When evidence is insufficient, use an OAuth client created by an admin or an existing admin API token and run the check again.",
    versions: &[RuleVersion {
        version: CHECK_RULE_VERSION,
        checks: "Reads every admin and agent from GET /api/v2/users (role[]=admin, role[]=agent), page by page, and the two_factor_auth_enabled value Zendesk reports for each. Reads no ticket, organization or end-user data.",
        passes_when: "At least one team member is in scope, the listing completed, and every team member in scope has two-factor authentication turned on.",
        fails_when: "Any team member in scope has two-factor authentication turned off.",
        insufficient_when: "The credential file is unreadable, authentication failed, the account behind the token may not list users (403), the account was not found, requests were rate limited or a page failed, no team member is in scope, or Zendesk reports no two-factor state for a team member in scope (it shows that state to admins only).",
    }],
};

pub const CATALOG: [CatalogRule; 1] = [CHECK_CATALOG];

pub(crate) const SOURCE: &str = "Zendesk Support API";
pub(crate) const COLLECTOR_VERSION: &str = "zendesk-collector@1";

/// An email address, as far as an exclusion needs: one `@` with text on both sides and no spaces.
fn valid_email(name: &str) -> bool {
    let name = name.trim();
    name.len() <= open_compliance_core::limits::EMAIL_MAX
        && !name.contains(char::is_whitespace)
        && name
            .split_once('@')
            .is_some_and(|(local, domain)| !local.is_empty() && domain.contains('.'))
}

/// Accounts left out of scope, such as team members who sign in only through single sign-on.
/// Starts unset; unset means no exclusions.
pub const EXCLUDED_MEMBERS: Parameter = Parameter {
    key: "excluded_members",
    label: "Excluded accounts",
    description: "Email addresses of Zendesk admins and agents left out of scope, such as team members who sign in only through single sign-on.",
    kind: Kind::Names,
    default: None,
    valid_name: valid_email,
    name_hint: "an email address",
    ignore_case: true,
};

pub const CHECK_PARAMETERS: RuleParameters = RuleParameters {
    rule_id: CHECK_RULE.id,
    parameters: &[EXCLUDED_MEMBERS],
};

pub const PARAMETERS: [RuleParameters; 1] = [CHECK_PARAMETERS];

pub const CHECK_JUDGE: Judge = Judge {
    rule_id: CHECK_RULE.id,
    rule_version: CHECK_RULE.version,
    judge: judge_check,
};

pub const JUDGES: [Judge; 1] = [CHECK_JUDGE];

/// Why the Zendesk listing of admins and agents did not finish cleanly.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = ZendeskSourceError)]
pub enum SourceError {
    /// The local credential file on the server could not be read, is not a regular file, exceeds
    /// the bounded size limit, or holds no usable token. Zendesk was not contacted.
    SecretUnreadable,
    /// Zendesk authentication failed. Check the OAuth client and users:read scope or the existing admin API token.
    Authentication,
    /// Zendesk returned HTTP 403: the account behind the token may not list users.
    PermissionDenied,
    /// Zendesk returned HTTP 404: no account has the configured subdomain.
    NotFound,
    /// Zendesk returned HTTP 429 and retries within the run deadline did not succeed.
    RateLimited,
    /// A later page failed or pagination stalled without new users.
    PaginationGap,
    /// Zendesk was unreachable, timed out, returned HTTP 5xx, or attempted a redirect.
    Unavailable,
    /// Zendesk returned malformed JSON, an unexpected field type, or a user without `id`.
    InvalidResponse,
    /// Response body was larger than the deployment's connector response size limit.
    ResponseTooLarge,
}

pub(crate) fn coverage_reason(error: SourceError) -> CoverageReason {
    match error {
        SourceError::PermissionDenied => CoverageReason::MissingPermission,
        SourceError::RateLimited => CoverageReason::RateLimit,
        SourceError::PaginationGap => CoverageReason::PaginationGap,
        SourceError::SecretUnreadable
        | SourceError::Authentication
        | SourceError::NotFound
        | SourceError::Unavailable
        | SourceError::InvalidResponse
        | SourceError::ResponseTooLarge => CoverageReason::SourceUnavailable,
    }
}

/// Normalized operator parameters for `zendesk.team-members-two-factor`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = ZendeskParameters)]
pub struct Parameters {
    pub excluded_members: Vec<String>,
}

impl Parameters {
    pub fn from_settings(settings: &Settings) -> Self {
        Self {
            excluded_members: normalize_emails(
                settings.names(EXCLUDED_MEMBERS.key).unwrap_or_default(),
            ),
        }
    }

    /// The rule has no required parameter.
    pub fn decided(&self) -> bool {
        true
    }
}

fn normalize_emails(values: Vec<String>) -> Vec<String> {
    values
        .into_iter()
        .map(|name| name.trim().to_ascii_lowercase())
        .filter(|name| valid_email(name))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

/// One admin or agent captured from the account's user listing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = ZendeskMember)]
pub struct Member {
    pub id: String,
    #[schema(required = true)]
    pub name: Option<String>,
    #[schema(required = true)]
    pub email: Option<String>,
    /// `admin` or `agent`.
    #[schema(required = true)]
    pub role: Option<String>,
    /// True when the user is suspended or deleted, and so cannot sign in.
    pub suspended: bool,
    /// Null when Zendesk reported no two-factor state for the user.
    #[schema(required = true)]
    pub two_factor: Option<bool>,
}

/// Everything one Zendesk run observed, plus the operator parameters it ran with.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = ZendeskInputs)]
pub struct Inputs {
    /// The account, as its host.
    pub target: String,
    pub observed_at: DateTime<Utc>,
    pub parameters: Parameters,
    pub members: Vec<Member>,
    #[schema(required = true)]
    pub source_error: Option<SourceError>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = ZendeskOutcome)]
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

    pub fn as_str(self) -> &'static str {
        self.contract().as_str()
    }
}

/// What `zendesk.team-members-two-factor` established for one team member.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = ZendeskMemberStanding)]
pub enum Standing {
    /// Two-factor authentication is turned on.
    TwoFactor,
    /// Two-factor authentication is turned off.
    NoTwoFactor,
    /// Zendesk reported no two-factor state for the user.
    NotReported,
    /// Suspended or deleted: the user cannot sign in.
    Suspended,
    /// The operator left the account out of scope.
    Excluded,
}

impl Standing {
    fn passed(self) -> bool {
        self == Self::TwoFactor
    }

    fn failed(self) -> bool {
        self == Self::NoTwoFactor
    }

    fn undecided(self) -> bool {
        self == Self::NotReported
    }

    fn outcome(self) -> Option<Outcome> {
        match self {
            Self::TwoFactor => Some(Outcome::Passed),
            Self::NoTwoFactor => Some(Outcome::Failed),
            Self::NotReported => Some(Outcome::InsufficientEvidence),
            Self::Suspended | Self::Excluded => None,
        }
    }
}

/// Per-member receipt record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = ZendeskMemberResult)]
pub struct MemberResult {
    pub member_id: String,
    #[schema(required = true)]
    pub name: Option<String>,
    #[schema(required = true)]
    pub email: Option<String>,
    #[schema(required = true)]
    pub role: Option<String>,
    pub standing: Standing,
    #[schema(required = true)]
    pub outcome: Option<Outcome>,
    pub reason: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = ZendeskAssessment)]
pub struct Assessment {
    pub outcome: Outcome,
    pub reason: String,
    pub coverage: CoverageState,
    pub coverage_reasons: Vec<CoverageReason>,
    /// Always empty: the rule has no required parameter.
    pub missing_parameters: Vec<String>,
    pub in_scope: u32,
    pub passing: u32,
    pub failing: u32,
    pub undecided: u32,
    pub members: Vec<MemberResult>,
}

/// The latest record of each member ID, in ID order.
fn latest_by_id(members: &[Member]) -> BTreeMap<&str, &Member> {
    let mut latest = BTreeMap::new();
    for member in members {
        latest.insert(member.id.as_str(), member);
    }
    latest
}

fn excluded(member: &Member, excluded_members: &[String]) -> bool {
    member.email.as_deref().is_some_and(|email| {
        let email = email.trim().to_ascii_lowercase();
        excluded_members.contains(&email)
    })
}

fn standing(member: &Member, excluded_members: &[String]) -> (Standing, &'static str) {
    if member.suspended {
        return (
            Standing::Suspended,
            "Out of scope: the user is suspended or deleted and cannot sign in.",
        );
    }
    if excluded(member, excluded_members) {
        return (
            Standing::Excluded,
            "Out of scope: the account is excluded in this test's settings.",
        );
    }
    match member.two_factor {
        Some(true) => (
            Standing::TwoFactor,
            "Two-factor authentication is turned on.",
        ),
        Some(false) => (
            Standing::NoTwoFactor,
            "Two-factor authentication is turned off.",
        ),
        None => (
            Standing::NotReported,
            "Undecided: Zendesk reported no two-factor state for this user.",
        ),
    }
}

fn coverage(inputs: &Inputs) -> Coverage {
    let mut coverage = Coverage::complete();
    if let Some(error) = inputs.source_error {
        coverage = coverage.and(!inputs.members.is_empty(), coverage_reason(error));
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
            "The Zendesk credential file must be a readable regular file of at most 64 KiB containing the selected secret."
                .to_owned()
        }
        SourceError::Authentication => {
            "Zendesk authentication failed. Check the OAuth client and users:read scope or the existing admin API token.".to_owned()
        }
        SourceError::PermissionDenied => {
            "The Zendesk account does not have permission to list users."
                .to_owned()
        }
        SourceError::NotFound => "Zendesk found no account with the configured subdomain.".to_owned(),
        SourceError::RateLimited => {
            "Zendesk rate limited API requests before the user listing completed.".to_owned()
        }
        SourceError::PaginationGap => {
            "The Zendesk user listing stopped before all pages were read.".to_owned()
        }
        SourceError::Unavailable => "Zendesk was unavailable while listing users.".to_owned(),
        SourceError::InvalidResponse => {
            "Zendesk returned a malformed or invalid user listing.".to_owned()
        }
        SourceError::ResponseTooLarge => format!(
            "Zendesk returned a user listing, but {}.",
            open_compliance_core::connector_response_limit::RESPONSE_TOO_LARGE_PHRASE
        ),
    }
}

pub(crate) fn primary_source_error(inputs: &Inputs) -> Option<SourceError> {
    inputs.source_error
}

pub fn assess(inputs: &Inputs) -> Assessment {
    let coverage = coverage(inputs);
    let excluded_members = normalize_emails(inputs.parameters.excluded_members.clone());

    let mut members: Vec<MemberResult> = latest_by_id(&inputs.members)
        .values()
        .map(|member| {
            let (standing, reason) = standing(member, &excluded_members);
            MemberResult {
                member_id: member.id.clone(),
                name: member.name.clone(),
                email: member.email.clone(),
                role: member.role.clone(),
                standing,
                outcome: standing.outcome(),
                reason: reason.to_owned(),
            }
        })
        .collect();
    members.sort_by(|a, b| (&a.email, &a.member_id).cmp(&(&b.email, &b.member_id)));

    let counts = (|| {
        let passing = checked_count(&members, |member| member.standing.passed())?;
        let failing = checked_count(&members, |member| member.standing.failed())?;
        let undecided = checked_count(&members, |member| member.standing.undecided())?;
        let in_scope = passing.checked_add(failing)?.checked_add(undecided)?;
        Some((in_scope, passing, failing, undecided))
    })();
    let overflow = counts.is_none();
    let (in_scope, passing, failing, undecided) = counts.unwrap_or((u32::MAX, 0, 0, u32::MAX));

    let (outcome, reason) = if overflow {
        (
            Outcome::InsufficientEvidence,
            "Member counts exceeded supported bounds.".to_owned(),
        )
    } else if failing > 0 {
        (
            Outcome::Failed,
            format!(
                "{failing} of {in_scope} team members in scope have two-factor authentication turned off."
            ),
        )
    } else if let Some(error) = primary_source_error(inputs) {
        (Outcome::InsufficientEvidence, source_error_reason(error))
    } else if coverage.state() != CoverageState::Complete {
        (
            Outcome::InsufficientEvidence,
            "Zendesk team member coverage is incomplete.".to_owned(),
        )
    } else if in_scope == 0 {
        (
            Outcome::InsufficientEvidence,
            "No admin or agent was found in scope.".to_owned(),
        )
    } else if undecided > 0 {
        (
            Outcome::InsufficientEvidence,
            format!(
                "Zendesk reported no two-factor state for {undecided} of {in_scope} team members in scope; it shows that state to admins only."
            ),
        )
    } else {
        (
            Outcome::Passed,
            format!(
                "All {passing} team members in scope have two-factor authentication turned on."
            ),
        )
    };

    Assessment {
        outcome,
        reason,
        coverage: coverage.state(),
        coverage_reasons: coverage.reasons().to_vec(),
        missing_parameters: Vec::new(),
        in_scope,
        passing,
        failing,
        undecided,
        members,
    }
}

/// Whether the token could list users during the run.
pub(crate) fn permission_granted(inputs: &Inputs) -> Option<bool> {
    match inputs.source_error {
        None => Some(true),
        Some(SourceError::PermissionDenied) => Some(false),
        Some(_) => (!inputs.members.is_empty()).then_some(true),
    }
}

fn member_observation(member: &MemberResult, observed_at: DateTime<Utc>) -> Observation {
    Observation {
        key: format!("member-{}", member.member_id),
        label: format!(
            "Team member {}",
            member
                .email
                .as_deref()
                .or(member.name.as_deref())
                .unwrap_or(&member.member_id)
        ),
        detail: format!(
            "Name {}; role {}. {}",
            member.name.as_deref().unwrap_or("unknown"),
            member.role.as_deref().unwrap_or("unknown"),
            member.reason,
        ),
        source: format!("{SOURCE}, member {}", member.member_id),
        observed_at,
    }
}

/// Compact summary of judged inputs for `zendesk.team-members-two-factor@1`, bounded independently of
/// organization size so portable check exports replay offline against `excluded_members`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CheckJudged {
    excluded_members: Vec<String>,
    passing: u32,
    failing: u32,
    undecided: u32,
}

impl CheckJudged {
    fn of(inputs: &Inputs, assessment: &Assessment) -> Self {
        Self {
            excluded_members: normalize_emails(inputs.parameters.excluded_members.clone()),
            passing: assessment.passing,
            failing: assessment.failing,
            undecided: assessment.undecided,
        }
    }

    fn consistent(&self, expected_excluded: &[String]) -> bool {
        self.excluded_members == expected_excluded
            && self.excluded_members.iter().all(|name| valid_email(name))
            && self
                .excluded_members
                .windows(2)
                .all(|pair| pair[0] < pair[1])
            && self
                .passing
                .checked_add(self.failing)
                .and_then(|total| total.checked_add(self.undecided))
                .is_some()
    }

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

fn judge_check(judged: &Judged<'_>) -> Option<ContractOutcome> {
    if !judged.settings.conforms(CHECK_PARAMETERS.parameters) {
        return None;
    }
    let parameters = Parameters::from_settings(&judged.settings);
    serde_json::from_value::<CheckJudged>(judged.judged.clone())
        .ok()
        .filter(|parsed| parsed.consistent(&parameters.excluded_members))
        .map(|parsed| parsed.outcome())
}

fn error_observations(inputs: &Inputs, finished_at: DateTime<Utc>) -> Vec<Observation> {
    let Some(error) = inputs.source_error else {
        return Vec::new();
    };
    vec![Observation {
        key: "collection-error".to_owned(),
        label: if error == SourceError::PermissionDenied {
            "Permission not granted".to_owned()
        } else {
            "Collection incomplete".to_owned()
        },
        detail: source_error_reason(error),
        source: if error == SourceError::SecretUnreadable {
            "Open Compliance Zendesk server configuration".to_owned()
        } else {
            format!("{SOURCE} (GET /api/v2/users)")
        },
        observed_at: finished_at,
    }]
}

/// Builds the connector-contract [`CheckResult`] for `zendesk.team-members-two-factor`, trimming
/// per-member observations only when needed so portable exports stay within
/// `portable::MAX_BYTES`.
pub fn check_result(
    workspace: &str,
    inputs: &Inputs,
    assessment: &Assessment,
    settings: &Settings,
    started_at: DateTime<Utc>,
) -> CheckResult {
    let finished_at = inputs.observed_at;
    let mut facts = vec![Observation {
        key: "members".to_owned(),
        label: "Team members in scope".to_owned(),
        detail: format!(
            "{} of {} team members in scope have two-factor authentication turned on; {} have it off, {} undecided. {}",
            assessment.passing,
            assessment.in_scope,
            assessment.failing,
            assessment.undecided,
            assessment.reason,
        ),
        source: SOURCE.to_owned(),
        observed_at: finished_at,
    }];
    facts.extend(error_observations(inputs, finished_at));
    let judged = serde_json::to_value(CheckJudged::of(inputs, assessment)).unwrap_or_default();
    let mut listed: Vec<&MemberResult> = assessment
        .members
        .iter()
        .filter(|member| member.outcome.is_some())
        .collect();
    listed.sort_by_key(|member| {
        if member.standing.failed() {
            0
        } else if member.standing.passed() {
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
                .map(|member| member_observation(member, finished_at)),
        );
        if kept < listed.len() {
            observations.push(Observation {
                key: "members-not-listed".to_owned(),
                label: "Not listed".to_owned(),
                detail: format!(
                    "{} more team members in scope are counted above and not listed here; the run's receipt holds each of them.",
                    listed.len() - kept
                ),
                source: SOURCE.to_owned(),
                observed_at: finished_at,
            });
        }
        CheckResult::new(
            Collection {
                rule: CHECK_RULE,
                target: Target {
                    id: inputs.target.clone(),
                    name: format!("Zendesk {}", inputs.target),
                },
                run: CollectionRun {
                    requested_scope: vec!["users?role[]=admin&role[]=agent".to_owned()],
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
                "Two-factor authentication of {} team members in scope of Zendesk {}.",
                assessment.in_scope, inputs.target
            ),
        )
        .with_judged(judged.clone())
        .with_settings(settings.clone())
    };
    let result = fit_check(workspace, listed.len(), keeping);
    if assessment.coverage != CoverageState::Complete || assessment.undecided != 0 {
        return result;
    }
    let resources = assessment
        .members
        .iter()
        .filter(|member| member.standing.failed())
        .map(|member| {
            let id = &member.member_id;
            if id.is_empty() || id.chars().any(char::is_whitespace) {
                return None;
            }
            let name = member.name.as_deref().unwrap_or(id);
            Some(FailingResource::new(format!("user/{id}"), name))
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

/// The stored receipt of one Zendesk run: all observed inputs (no token) and the assessment.
/// Replays offline to the exact same outcome.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = ZendeskReceipt)]
pub struct Receipt {
    pub rule_version: String,
    pub inputs: Inputs,
    pub assessment: Assessment,
}

impl Receipt {
    pub fn new(inputs: Inputs) -> Self {
        let assessment = assess(&inputs);
        Self {
            rule_version: CHECK_RULE_VERSION.to_owned(),
            inputs,
            assessment,
        }
    }

    /// Replays the receipt offline from `self.inputs`. Returns `None` for any unrecognized rule
    /// version.
    pub fn replay(&self) -> Option<Outcome> {
        (self.rule_version == CHECK_RULE_VERSION).then(|| assess(&self.inputs).outcome)
    }

    pub fn overall_outcome(&self) -> Outcome {
        self.assessment.outcome
    }
}
