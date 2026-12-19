//! Sentry member two-factor check (`sentry.members-two-factor@1`), implemented as pure functions
//! of what one run observed.
//!
//! A stored receipt holds every observed member (never the auth token) and replays offline to the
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
    test_settings::{
        self, Control, Kind, Parameter, ParameterInput, RuleParameterInput, RuleParameters,
        Settings,
    },
};

/// The Sentry scope the auth token needs to list members.
pub(crate) const READ_PERMISSION: &str = "member:read";

/// Every read-only Sentry permission requested by `sentry.members-two-factor`.
pub const PERMISSIONS: [&str; 1] = [READ_PERMISSION];

pub const CHECK_RULE_VERSION: &str = "sentry.members-two-factor@1";

pub const CHECK_RULE: RuleIdentity = RuleIdentity {
    id: "sentry.members-two-factor",
    version: CHECK_RULE_VERSION,
    provider: Provider::Sentry,
    permissions: &PERMISSIONS,
    check_prefix: "sentry-members-2fa",
    record_addressed: true,
    title: "Sentry member two-factor authentication",
    statement: "Every member of the Sentry organization (outside the operator's excluded accounts) must sign in with two-factor authentication, or through an SSO provider confirmed to enforce multi-factor authentication.",
};

pub const RULES: [RuleIdentity; 1] = [CHECK_RULE];

pub const CHECK_CATALOG: CatalogRule = CatalogRule {
    rule: CHECK_RULE,
    resource_scope: "Members of one Sentry organization who accepted their invitation, excluding the operator's excluded accounts. Pending invitations are left out.",
    how_to_fix: "Ask every member the check lists to turn on two-factor authentication in their Sentry account settings, or turn on \"Require Two-Factor Authentication\" in the organization's settings so Sentry enforces it. Where members sign in through SSO and your identity provider enforces multi-factor authentication, confirm it in this test's settings. When evidence is insufficient, give the auth token the member:read scope and run the check again.",
    versions: &[RuleVersion {
        version: CHECK_RULE_VERSION,
        checks: "Reads every member from GET /api/0/organizations/{organization}/members/, page by page, and for each the two-factor state of the account (user.has2fa) and whether it is linked to the organization's SSO provider (the sso:linked flag). Reads no project, event or issue data.",
        passes_when: "At least one member is in scope, the member listing completed, and every member in scope has two-factor authentication turned on, or is linked to the organization's SSO provider where this test's settings confirm that the provider enforces multi-factor authentication.",
        fails_when: "Any member in scope has two-factor authentication turned off and is not linked to the organization's SSO provider.",
        insufficient_when: "The auth token file is unreadable, the token was refused (401), the token lacks the member:read scope (403), the organization was not found, requests were rate limited or a page failed, no member is in scope, Sentry reports no two-factor state for a member in scope, or a member without two-factor authentication signs in through SSO and the settings do not confirm that the provider enforces multi-factor authentication.",
    }],
};

pub const CATALOG: [CatalogRule; 1] = [CHECK_CATALOG];

pub(crate) const SOURCE: &str = "Sentry Web API";
pub(crate) const COLLECTOR_VERSION: &str = "sentry-collector@1";

/// An email address, as far as an exclusion needs: one `@` with text on both sides and no spaces.
fn valid_email(name: &str) -> bool {
    let name = name.trim();
    name.len() <= open_compliance_core::limits::EMAIL_MAX
        && !name.contains(char::is_whitespace)
        && name
            .split_once('@')
            .is_some_and(|(local, domain)| !local.is_empty() && domain.contains('.'))
}

/// Accounts left out of scope, such as a shared mailbox that owns integrations. Starts unset;
/// unset means no exclusions.
pub const EXCLUDED_MEMBERS: Parameter = Parameter {
    key: "excluded_members",
    label: "Excluded accounts",
    description: "Email addresses of Sentry members left out of scope, such as a shared account that owns integrations.",
    kind: Kind::Names,
    default: None,
    valid_name: valid_email,
    name_hint: "an email address",
    ignore_case: true,
};

pub const SSO_ENFORCES_MFA: Parameter = Parameter {
    key: "sso_enforces_mfa",
    label: "SSO provider enforces multi-factor authentication",
    description: "Whether you confirm that the identity provider behind the organization's SSO enforces multi-factor authentication. Until confirmed, a member who signs in through SSO without Sentry two-factor authentication stays undecided.",
    kind: Kind::Label,
    default: None,
    valid_name: test_settings::valid_bool_label,
    name_hint: "true or false",
    ignore_case: true,
};

pub const CHECK_PARAMETERS: RuleParameters = RuleParameters {
    rule_id: CHECK_RULE.id,
    parameters: &[EXCLUDED_MEMBERS, SSO_ENFORCES_MFA],
};

pub const PARAMETER_INPUTS: &[RuleParameterInput] = &[RuleParameterInput {
    rule_id: CHECK_RULE.id,
    key: SSO_ENFORCES_MFA.key,
    input: ParameterInput {
        control: Control::Boolean,
        bounds: None,
        options: &[],
    },
}];

pub const PARAMETERS: [RuleParameters; 1] = [CHECK_PARAMETERS];

pub const CHECK_JUDGE: Judge = Judge {
    rule_id: CHECK_RULE.id,
    rule_version: CHECK_RULE.version,
    judge: judge_check,
};

pub const JUDGES: [Judge; 1] = [CHECK_JUDGE];

/// Why the Sentry member listing did not finish cleanly.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = SentrySourceError)]
pub enum SourceError {
    /// The local auth token file on the server could not be read, is not a regular file, exceeds
    /// the bounded size limit, or holds no usable token. Sentry was not contacted.
    SecretUnreadable,
    /// Sentry rejected the auth token (HTTP 401). Distinct from a missing scope.
    Authentication,
    /// Sentry returned HTTP 403 because the token lacks the `member:read` scope.
    PermissionDenied,
    /// Sentry returned HTTP 404: no organization has the configured slug, or the token cannot
    /// see it.
    NotFound,
    /// Sentry returned HTTP 429 and retries within the run deadline did not succeed.
    RateLimited,
    /// A later page failed or pagination stalled without new members.
    PaginationGap,
    /// Sentry was unreachable, timed out, returned HTTP 5xx, or attempted a redirect.
    Unavailable,
    /// Sentry returned malformed JSON, an unexpected field type, or a member without `id`.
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

/// Normalized operator parameters for `sentry.members-two-factor`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = SentryParameters)]
pub struct Parameters {
    pub excluded_members: Vec<String>,
    /// The operator confirmed that the identity provider behind Sentry SSO enforces MFA.
    pub sso_enforces_mfa: bool,
}

impl Parameters {
    pub fn from_settings(settings: &Settings) -> Self {
        Self {
            excluded_members: normalize_emails(
                settings.names(EXCLUDED_MEMBERS.key).unwrap_or_default(),
            ),
            sso_enforces_mfa: test_settings::parse_bool_setting(settings, SSO_ENFORCES_MFA.key)
                == Some(true),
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

/// One member captured from the organization's member listing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = SentryMember)]
pub struct Member {
    pub id: String,
    #[schema(required = true)]
    pub name: Option<String>,
    #[schema(required = true)]
    pub email: Option<String>,
    /// The organization role, such as `owner`, `manager`, `admin` or `member`.
    #[schema(required = true)]
    pub role: Option<String>,
    /// True while the invitation is not accepted: no Sentry account is linked yet.
    pub pending: bool,
    /// Null when Sentry reported no two-factor state for the account.
    #[schema(required = true)]
    pub two_factor: Option<bool>,
    /// Whether the account is linked to the organization's SSO provider.
    pub sso_linked: bool,
}

/// Everything one Sentry run observed, plus the operator parameters it ran with.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = SentryInputs)]
pub struct Inputs {
    /// The organization, as host and slug.
    pub target: String,
    pub observed_at: DateTime<Utc>,
    pub parameters: Parameters,
    pub members: Vec<Member>,
    #[schema(required = true)]
    pub source_error: Option<SourceError>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = SentryOutcome)]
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

/// What `sentry.members-two-factor` established for one member.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = SentryMemberStanding)]
pub enum Standing {
    /// Two-factor authentication is turned on.
    TwoFactor,
    /// No two-factor authentication on the Sentry account, which signs in through an SSO
    /// provider the operator confirmed enforces multi-factor authentication.
    Sso,
    /// Signs in through SSO, and the operator has not confirmed the provider enforces MFA.
    SsoUnconfirmed,
    /// Neither two-factor authentication nor SSO.
    NoTwoFactor,
    /// Sentry reported no two-factor state for the account.
    NotReported,
    /// The invitation is not accepted yet.
    Invited,
    /// The operator left the account out of scope.
    Excluded,
}

impl Standing {
    fn passed(self) -> bool {
        matches!(self, Self::TwoFactor | Self::Sso)
    }

    fn failed(self) -> bool {
        self == Self::NoTwoFactor
    }

    fn undecided(self) -> bool {
        matches!(self, Self::NotReported | Self::SsoUnconfirmed)
    }

    fn outcome(self) -> Option<Outcome> {
        match self {
            Self::TwoFactor | Self::Sso => Some(Outcome::Passed),
            Self::NoTwoFactor => Some(Outcome::Failed),
            Self::NotReported | Self::SsoUnconfirmed => Some(Outcome::InsufficientEvidence),
            Self::Invited | Self::Excluded => None,
        }
    }
}

/// Per-member receipt record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = SentryMemberResult)]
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
#[schema(as = SentryAssessment)]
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

fn standing(
    member: &Member,
    excluded_members: &[String],
    sso_enforces_mfa: bool,
) -> (Standing, &'static str) {
    if member.pending {
        return (
            Standing::Invited,
            "Out of scope: the invitation is not accepted yet.",
        );
    }
    if excluded(member, excluded_members) {
        return (
            Standing::Excluded,
            "Out of scope: the account is excluded in this test's settings.",
        );
    }
    match (member.two_factor, member.sso_linked) {
        (Some(true), _) => (
            Standing::TwoFactor,
            "Two-factor authentication is turned on.",
        ),
        (_, true) if sso_enforces_mfa => (
            Standing::Sso,
            "Signs in through SSO, and you confirmed that the identity provider enforces multi-factor authentication.",
        ),
        (_, true) => (
            Standing::SsoUnconfirmed,
            "Undecided: signs in through SSO, and this test's settings do not confirm that the identity provider enforces multi-factor authentication.",
        ),
        (Some(false), false) => (
            Standing::NoTwoFactor,
            "Two-factor authentication is turned off and the account is not linked to SSO.",
        ),
        (None, false) => (
            Standing::NotReported,
            "Undecided: Sentry reported no two-factor state for this account.",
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
            "The Sentry auth token file could not be read on the server, is not a regular file, exceeds 64 KiB, or holds no usable token."
                .to_owned()
        }
        SourceError::Authentication => "Sentry rejected the auth token (HTTP 401).".to_owned(),
        SourceError::PermissionDenied => format!(
            "Sentry denied the member listing because the auth token lacks the {READ_PERMISSION} scope."
        ),
        SourceError::NotFound => {
            "Sentry found no organization with the configured slug that the auth token can see."
                .to_owned()
        }
        SourceError::RateLimited => {
            "Sentry rate limited API requests before the member listing completed.".to_owned()
        }
        SourceError::PaginationGap => {
            "The Sentry member listing stopped before all pages were read.".to_owned()
        }
        SourceError::Unavailable => "Sentry was unavailable while listing members.".to_owned(),
        SourceError::InvalidResponse => {
            "Sentry returned a malformed or invalid member listing.".to_owned()
        }
        SourceError::ResponseTooLarge => format!(
            "Sentry returned a member listing, but {}.",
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
            let (standing, reason) = standing(
                member,
                &excluded_members,
                inputs.parameters.sso_enforces_mfa,
            );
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
                "{failing} of {in_scope} members in scope have neither two-factor authentication nor SSO."
            ),
        )
    } else if let Some(error) = primary_source_error(inputs) {
        (Outcome::InsufficientEvidence, source_error_reason(error))
    } else if coverage.state() != CoverageState::Complete {
        (
            Outcome::InsufficientEvidence,
            "Sentry member coverage is incomplete.".to_owned(),
        )
    } else if in_scope == 0 {
        (
            Outcome::InsufficientEvidence,
            "No member was found in scope.".to_owned(),
        )
    } else if undecided > 0 {
        (
            Outcome::InsufficientEvidence,
            format!(
                "{undecided} of {in_scope} members in scope are undecided: Sentry reported no two-factor state, or the member signs in through SSO and the settings do not confirm that the provider enforces multi-factor authentication."
            ),
        )
    } else {
        (
            Outcome::Passed,
            format!(
                "All {passing} members in scope sign in with two-factor authentication or through SSO."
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

/// Whether the `member:read` scope was granted during the run.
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
            "Member {}",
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

/// Compact summary of judged inputs for `sentry.members-two-factor@1`, bounded independently of
/// organization size so portable check exports replay offline against `excluded_members`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CheckJudged {
    excluded_members: Vec<String>,
    /// Members with two-factor authentication turned on.
    passing: u32,
    /// Members without it who sign in through SSO: they pass only where the recorded settings
    /// confirm that the provider enforces multi-factor authentication.
    sso_only: u32,
    failing: u32,
    /// Members for whom Sentry reported no two-factor state.
    undecided: u32,
}

impl CheckJudged {
    fn of(inputs: &Inputs, assessment: &Assessment) -> Self {
        Self {
            excluded_members: normalize_emails(inputs.parameters.excluded_members.clone()),
            passing: count(assessment, &[Standing::TwoFactor]),
            sso_only: count(assessment, &[Standing::Sso, Standing::SsoUnconfirmed]),
            failing: assessment.failing,
            undecided: count(assessment, &[Standing::NotReported]),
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
                .and_then(|total| total.checked_add(self.sso_only))
                .is_some()
    }

    fn outcome(&self, sso_enforces_mfa: bool) -> ContractOutcome {
        let (passing, undecided) = if sso_enforces_mfa {
            (self.passing.saturating_add(self.sso_only), self.undecided)
        } else {
            (self.passing, self.undecided.saturating_add(self.sso_only))
        };
        if self.failing > 0 {
            ContractOutcome::Failed
        } else if undecided > 0 || passing == 0 {
            ContractOutcome::InsufficientEvidence
        } else {
            ContractOutcome::Passed
        }
    }
}

fn count(assessment: &Assessment, standings: &[Standing]) -> u32 {
    let members = assessment
        .members
        .iter()
        .filter(|member| standings.contains(&member.standing))
        .count();
    u32::try_from(members).unwrap_or(u32::MAX)
}

fn judge_check(judged: &Judged<'_>) -> Option<ContractOutcome> {
    if !judged.settings.conforms(CHECK_PARAMETERS.parameters) {
        return None;
    }
    let parameters = Parameters::from_settings(&judged.settings);
    serde_json::from_value::<CheckJudged>(judged.judged.clone())
        .ok()
        .filter(|parsed| parsed.consistent(&parameters.excluded_members))
        .map(|parsed| parsed.outcome(parameters.sso_enforces_mfa))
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
            "Open Compliance Sentry server configuration".to_owned()
        } else {
            format!("{SOURCE} (GET /api/0/organizations/{{organization}}/members/)")
        },
        observed_at: finished_at,
    }]
}

fn failing_resources(assessment: &Assessment) -> Option<Vec<FailingResource>> {
    if assessment.outcome != Outcome::Failed
        || assessment.coverage != CoverageState::Complete
        || assessment.undecided != 0
    {
        return None;
    }

    assessment
        .members
        .iter()
        .filter(|member| member.standing.failed())
        .map(|member| {
            // Keep names and email addresses out of the exception record.
            let id = &member.member_id;
            if id.is_empty()
                || !id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            {
                return None;
            }
            Some(FailingResource::new(
                format!("member/{id}"),
                format!("Member {id}"),
            ))
        })
        .collect()
}

/// Builds the connector-contract [`CheckResult`] for `sentry.members-two-factor`, trimming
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
        label: "Members in scope".to_owned(),
        detail: format!(
            "{} of {} members in scope sign in with two-factor authentication or through SSO; {} do not, {} undecided. {}",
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
    let resources = failing_resources(assessment);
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
                    "{} more members in scope are counted above and not listed here; the run's receipt holds each of them.",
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
                    name: format!("Sentry {}", inputs.target),
                },
                run: CollectionRun {
                    requested_scope: vec!["members".to_owned()],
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
                "Two-factor authentication of {} members in scope of Sentry {}.",
                assessment.in_scope, inputs.target
            ),
        )
        .with_failing_resources(resources.clone())
        .with_judged(judged.clone())
        .with_settings(settings.clone())
    };
    fit_check(workspace, listed.len(), keeping)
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

/// The stored receipt of one Sentry run: all observed inputs (no token) and the assessment.
/// Replays offline to the exact same outcome.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = SentryReceipt)]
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
