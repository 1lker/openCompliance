//! Notion member email domain check (`notion.members-allowed-domains@1`), implemented as pure
//! functions of what one run observed.
//!
//! A stored receipt holds every observed user (never the integration token) and replays offline
//! to the exact same outcome. Recorded checks carry compact judged inputs so portable
//! connector-check exports replay offline and reject tampering.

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

/// The Notion capability the integration needs to list members with their email addresses.
pub(crate) const READ_PERMISSION: &str = "Read user information including email addresses";

/// Every read-only Notion permission requested by `notion.members-allowed-domains`.
pub const PERMISSIONS: [&str; 1] = [READ_PERMISSION];

pub const CHECK_RULE_VERSION: &str = "notion.members-allowed-domains@1";

pub const CHECK_RULE: RuleIdentity = RuleIdentity {
    id: "notion.members-allowed-domains",
    version: CHECK_RULE_VERSION,
    provider: Provider::Notion,
    permissions: &PERMISSIONS,
    check_prefix: "notion-member-domains",
    record_addressed: true,
    title: "Notion members on the company's email domains",
    statement: "Every member of the Notion workspace must have an email address on one of the domains the operator allows, so no personal or outside account is a member.",
};

pub const RULES: [RuleIdentity; 1] = [CHECK_RULE];

pub const CHECK_CATALOG: CatalogRule = CatalogRule {
    rule: CHECK_RULE,
    resource_scope: "People who are members of one Notion workspace. Bots (integrations) are left out, and Notion's API does not list guests.",
    how_to_fix: "Remove every member the check lists from the Notion workspace, or have them join with their company email address. Review guests in Notion's Settings > People, because Notion's API does not list them. When evidence is insufficient, set the Allowed email domains in this test's Settings section, give the integration the capability to read user information including email addresses, and run the check again.",
    versions: &[RuleVersion {
        version: CHECK_RULE_VERSION,
        checks: "Reads every user from GET /v1/users, page by page, and the email address Notion reports for each person. Reads no page, database or block.",
        passes_when: "The allowed email domains are set, at least one member is in scope, the user listing completed, and every member's email address is on an allowed domain.",
        fails_when: "Any member's email address is on a domain outside the allowed ones.",
        insufficient_when: "The integration token file is unreadable, the token was refused (401), the integration may not read user information (403), requests were rate limited or a page failed, the allowed email domains are unset, no member is in scope, or Notion reports no email address for a member (the integration may read user information without email addresses).",
        ..RuleVersion::BASE
    }],
};

pub const CATALOG: [CatalogRule; 1] = [CHECK_CATALOG];

pub(crate) const SOURCE: &str = "Notion API";
pub(crate) const COLLECTOR_VERSION: &str = "notion-collector@1";

/// Parameter name reported in API assessments when unset.
pub const ALLOWED_DOMAINS_PARAMETER: &str = "allowedEmailDomains";

/// A DNS domain name such as `northwind.example`: labels of letters, digits and hyphens.
fn valid_domain(name: &str) -> bool {
    let name = name.trim();
    (3..=253).contains(&name.len())
        && name.contains('.')
        && name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
                && !label.starts_with('-')
                && !label.ends_with('-')
        })
}

/// The email domains a member may have. The company's domains are its own to name, so it starts
/// unset and the check cannot decide until an operator sets it.
pub const ALLOWED_EMAIL_DOMAINS: Parameter = Parameter {
    key: "allowed_email_domains",
    label: "Allowed email domains",
    description: "The email domains a member of the Notion workspace may have, such as your company's domain.",
    kind: Kind::Names,
    default: None,
    valid_name: valid_domain,
    name_hint: "a domain such as example.com",
    ignore_case: true,
};

pub const CHECK_PARAMETERS: RuleParameters = RuleParameters {
    rule_id: CHECK_RULE.id,
    parameters: &[ALLOWED_EMAIL_DOMAINS],
};

pub const PARAMETERS: [RuleParameters; 1] = [CHECK_PARAMETERS];

pub const CHECK_JUDGE: Judge = Judge {
    rule_id: CHECK_RULE.id,
    rule_version: CHECK_RULE.version,
    judge: judge_check,
};

pub const JUDGES: [Judge; 1] = [CHECK_JUDGE];

/// Why the Notion user listing did not finish cleanly.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = NotionSourceError)]
pub enum SourceError {
    /// The local integration token file on the server could not be read, is not a regular file,
    /// exceeds the bounded size limit, or holds no usable token. Notion was not contacted.
    SecretUnreadable,
    /// Notion rejected the integration token (HTTP 401).
    Authentication,
    /// Notion returned HTTP 403 because the integration may not read user information.
    PermissionDenied,
    /// Notion returned HTTP 429 and retries within the run deadline did not succeed.
    RateLimited,
    /// A later page failed or pagination stalled without new users.
    PaginationGap,
    /// Notion was unreachable, timed out, returned HTTP 404 or 5xx, or attempted a redirect.
    Unavailable,
    /// Notion returned malformed JSON, an unexpected field type, or a user without `id`.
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

/// Normalized operator parameters for `notion.members-allowed-domains`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = NotionParameters)]
pub struct Parameters {
    /// Empty until an operator sets the allowed domains.
    pub allowed_email_domains: Vec<String>,
}

impl Parameters {
    pub fn from_settings(settings: &Settings) -> Self {
        Self {
            allowed_email_domains: normalize_domains(
                settings
                    .names(ALLOWED_EMAIL_DOMAINS.key)
                    .unwrap_or_default(),
            ),
        }
    }

    pub fn missing(&self) -> Vec<String> {
        if self.decided() {
            Vec::new()
        } else {
            vec![ALLOWED_DOMAINS_PARAMETER.to_owned()]
        }
    }

    pub fn missing_keys(&self) -> Vec<&'static str> {
        if self.decided() {
            Vec::new()
        } else {
            vec![ALLOWED_EMAIL_DOMAINS.key]
        }
    }

    pub fn decided(&self) -> bool {
        !self.allowed_email_domains.is_empty()
    }
}

fn normalize_domains(values: Vec<String>) -> Vec<String> {
    values
        .into_iter()
        .map(|name| name.trim().to_ascii_lowercase())
        .filter(|name| valid_domain(name))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

/// One user captured from the workspace's user listing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = NotionMember)]
pub struct Member {
    pub id: String,
    #[schema(required = true)]
    pub name: Option<String>,
    /// Null for a bot, and for a person when the integration may not read email addresses.
    #[schema(required = true)]
    pub email: Option<String>,
    /// True for an integration's bot user.
    pub bot: bool,
}

/// Everything one Notion run observed, plus the operator parameters it ran with.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = NotionInputs)]
pub struct Inputs {
    /// The Notion workspace, by the name the operator gave it.
    pub target: String,
    pub observed_at: DateTime<Utc>,
    pub parameters: Parameters,
    pub members: Vec<Member>,
    #[schema(required = true)]
    pub source_error: Option<SourceError>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = NotionOutcome)]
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

/// What `notion.members-allowed-domains` established for one user.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = NotionMemberStanding)]
pub enum Standing {
    /// The email address is on an allowed domain.
    AllowedDomain,
    /// The email address is on another domain.
    OtherDomain,
    /// Notion reported no email address for the person.
    NoEmail,
    /// The allowed email domains are unset.
    NotDecided,
    /// An integration's bot user.
    Bot,
}

impl Standing {
    fn passed(self) -> bool {
        self == Self::AllowedDomain
    }

    fn failed(self) -> bool {
        self == Self::OtherDomain
    }

    fn undecided(self) -> bool {
        matches!(self, Self::NoEmail | Self::NotDecided)
    }

    fn outcome(self) -> Option<Outcome> {
        match self {
            Self::AllowedDomain => Some(Outcome::Passed),
            Self::OtherDomain => Some(Outcome::Failed),
            Self::NoEmail | Self::NotDecided => Some(Outcome::InsufficientEvidence),
            Self::Bot => None,
        }
    }
}

/// Per-member receipt record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = NotionMemberResult)]
pub struct MemberResult {
    pub member_id: String,
    #[schema(required = true)]
    pub name: Option<String>,
    #[schema(required = true)]
    pub email: Option<String>,
    pub standing: Standing,
    #[schema(required = true)]
    pub outcome: Option<Outcome>,
    pub reason: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = NotionAssessment)]
pub struct Assessment {
    pub outcome: Outcome,
    pub reason: String,
    pub coverage: CoverageState,
    pub coverage_reasons: Vec<CoverageReason>,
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

/// The domain of an email address, lower-cased.
fn email_domain(email: &str) -> Option<String> {
    let (_, domain) = email.trim().rsplit_once('@')?;
    (!domain.is_empty()).then(|| domain.to_ascii_lowercase())
}

fn standing(member: &Member, allowed_domains: &[String]) -> (Standing, String) {
    if member.bot {
        return (
            Standing::Bot,
            "Out of scope: an integration's bot user.".to_owned(),
        );
    }
    if allowed_domains.is_empty() {
        return (
            Standing::NotDecided,
            format!("Undecided: operator parameter {ALLOWED_DOMAINS_PARAMETER} is not set."),
        );
    }
    match member.email.as_deref().and_then(email_domain) {
        Some(domain) if allowed_domains.contains(&domain) => (
            Standing::AllowedDomain,
            format!("The email address is on the allowed domain {domain}."),
        ),
        Some(domain) => (
            Standing::OtherDomain,
            format!("The email address is on {domain}, which is not an allowed domain."),
        ),
        None => (
            Standing::NoEmail,
            "Undecided: Notion reported no email address for this member.".to_owned(),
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
            "The Notion integration token file could not be read on the server, is not a regular file, exceeds 64 KiB, or holds no usable token."
                .to_owned()
        }
        SourceError::Authentication => {
            "Notion rejected the integration token (HTTP 401).".to_owned()
        }
        SourceError::PermissionDenied => {
            "Notion denied the user listing because the integration may not read user information."
                .to_owned()
        }
        SourceError::RateLimited => {
            "Notion rate limited API requests before the user listing completed.".to_owned()
        }
        SourceError::PaginationGap => {
            "The Notion user listing stopped before all pages were read.".to_owned()
        }
        SourceError::Unavailable => "Notion was unavailable while listing users.".to_owned(),
        SourceError::InvalidResponse => {
            "Notion returned a malformed or invalid user listing.".to_owned()
        }
        SourceError::ResponseTooLarge => format!(
            "Notion returned a user listing, but {}.",
            open_compliance_core::connector_response_limit::RESPONSE_TOO_LARGE_PHRASE
        ),
    }
}

pub(crate) fn primary_source_error(inputs: &Inputs) -> Option<SourceError> {
    inputs.source_error
}

pub fn assess(inputs: &Inputs) -> Assessment {
    let mut coverage = coverage(inputs);
    let allowed_domains = normalize_domains(inputs.parameters.allowed_email_domains.clone());

    let mut members: Vec<MemberResult> = latest_by_id(&inputs.members)
        .values()
        .map(|member| {
            let (standing, reason) = standing(member, &allowed_domains);
            MemberResult {
                member_id: member.id.clone(),
                name: member.name.clone(),
                email: member.email.clone(),
                standing,
                outcome: standing.outcome(),
                reason,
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

    let missing_parameters = inputs.parameters.missing();
    let (outcome, reason) = if overflow {
        (
            Outcome::InsufficientEvidence,
            "Member counts exceeded supported bounds.".to_owned(),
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
    } else if failing > 0 {
        (
            Outcome::Failed,
            format!(
                "{failing} of {in_scope} members have an email address outside the allowed domains."
            ),
        )
    } else if let Some(error) = primary_source_error(inputs) {
        (Outcome::InsufficientEvidence, source_error_reason(error))
    } else if coverage.state() != CoverageState::Complete {
        (
            Outcome::InsufficientEvidence,
            "Notion member coverage is incomplete.".to_owned(),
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
                "Notion reported no email address for {undecided} of {in_scope} members; the integration needs the capability to read user information including email addresses."
            ),
        )
    } else {
        (
            Outcome::Passed,
            format!("All {passing} members have an email address on an allowed domain."),
        )
    };

    Assessment {
        outcome,
        reason,
        coverage: coverage.state(),
        coverage_reasons: coverage.reasons().to_vec(),
        missing_parameters,
        in_scope,
        passing,
        failing,
        undecided,
        members,
    }
}

/// Whether the integration could list users during the run.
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
            "Name {}. {}",
            member.name.as_deref().unwrap_or("unknown"),
            member.reason,
        ),
        source: format!("{SOURCE}, member {}", member.member_id),
        observed_at,
    }
}

/// Compact summary of judged inputs for `notion.members-allowed-domains@1`, bounded independently
/// of workspace size so portable check exports replay offline against `allowed_email_domains`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CheckJudged {
    allowed_email_domains: Vec<String>,
    passing: u32,
    failing: u32,
    undecided: u32,
}

impl CheckJudged {
    fn of(inputs: &Inputs, assessment: &Assessment) -> Self {
        Self {
            allowed_email_domains: normalize_domains(
                inputs.parameters.allowed_email_domains.clone(),
            ),
            passing: assessment.passing,
            failing: assessment.failing,
            undecided: assessment.undecided,
        }
    }

    fn consistent(&self, expected_domains: &[String]) -> bool {
        self.allowed_email_domains == expected_domains
            && self
                .allowed_email_domains
                .iter()
                .all(|name| valid_domain(name))
            && self
                .allowed_email_domains
                .windows(2)
                .all(|pair| pair[0] < pair[1])
            && (!self.allowed_email_domains.is_empty() || (self.passing == 0 && self.failing == 0))
            && self
                .passing
                .checked_add(self.failing)
                .and_then(|total| total.checked_add(self.undecided))
                .is_some()
    }

    fn outcome(&self) -> ContractOutcome {
        if self.allowed_email_domains.is_empty() {
            ContractOutcome::InsufficientEvidence
        } else if self.failing > 0 {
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
        .filter(|parsed| parsed.consistent(&parameters.allowed_email_domains))
        .map(|parsed| parsed.outcome())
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
    if let Some(error) = inputs.source_error {
        facts.push(Observation {
            key: "collection-error".to_owned(),
            label: if error == SourceError::PermissionDenied {
                "Permission not granted".to_owned()
            } else {
                "Collection incomplete".to_owned()
            },
            detail: source_error_reason(error),
            source: if error == SourceError::SecretUnreadable {
                "Open Compliance Notion server configuration".to_owned()
            } else {
                format!("{SOURCE} (GET /v1/users)")
            },
            observed_at: finished_at,
        });
    }
    facts
}

/// Builds the connector-contract [`CheckResult`] for `notion.members-allowed-domains`, trimming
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
            "{} of {} members have an email address on an allowed domain; {} do not, {} undecided. {}",
            assessment.passing,
            assessment.in_scope,
            assessment.failing,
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
    let blocking_settings: Vec<&'static str> = if assessment
        .coverage_reasons
        .contains(&CoverageReason::SettingNotSet)
    {
        inputs.parameters.missing_keys()
    } else {
        Vec::new()
    };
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
                    name: format!("Notion {}", inputs.target),
                },
                run: CollectionRun {
                    requested_scope: vec!["users".to_owned()],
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
                "Email domains of {} members of the Notion workspace {}.",
                assessment.in_scope, inputs.target
            ),
        )
        .with_judged(judged.clone())
        .with_settings(settings.clone())
        .with_blocking_settings(blocking_settings.iter().copied())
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
            Some(FailingResource::new(format!("member/{id}"), name))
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

/// The stored receipt of one Notion run: all observed inputs (no token) and the assessment.
/// Replays offline to the exact same outcome.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = NotionReceipt)]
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
