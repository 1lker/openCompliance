//! Clerk member two-factor check (`clerk.admin-mfa@2`), implemented as pure functions
//! of what one run observed.
//!
//! A stored receipt holds every observed member (never the secret key) and replays offline to the
//! exact same outcome. Recorded checks carry compact judged inputs so portable connector-check
//! exports replay offline and reject tampering.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::{
    connector_contract::{
        CheckResult, Collection, CollectionRun, Coverage, CoverageReason, CoverageState,
        Observation, Outcome as ContractOutcome, Provider, RuleIdentity, Target,
        catalog::{CatalogRule, RuleVersion},
        portable::{self, Judge, Judged},
        rebuilt_coverage,
    },
    test_settings::{Kind, Parameter, RuleParameters, Settings},
};

/// Describes the credential, since Clerk instance keys do not have selectable read scopes.
pub(crate) const READ_PERMISSION: &str = "Clerk instance secret key";
pub const PERMISSIONS: [&str; 1] = [READ_PERMISSION];

pub const CHECK_RULE_VERSION: &str = "clerk.admin-mfa@2";

pub const CHECK_RULE: RuleIdentity = RuleIdentity {
    id: "clerk.admin-mfa",
    version: CHECK_RULE_VERSION,
    provider: Provider::Clerk,
    permissions: &PERMISSIONS,
    check_prefix: "clerk-admin-mfa",
    record_addressed: true,
    title: "Clerk organization administrator MFA",
    statement: "Every user with the org:admin role in the organizations that hold your own staff has two-factor authentication enabled.",
};

pub const RULES: [RuleIdentity; 1] = [CHECK_RULE];

pub const CHECK_CATALOG: CatalogRule = CatalogRule {
    rule: CHECK_RULE,
    resource_scope: "Distinct users with the built-in org:admin role in the Clerk organizations named in Staff organizations. Organizations of your customers, custom roles and Clerk Dashboard staff are out of scope.",
    how_to_fix: "Enable MFA methods in Clerk and ask the listed administrators to enroll a second factor, or remove unneeded administrator roles. For missing evidence, verify the instance ID, the key and the staff organizations and rerun the check.",
    versions: &[
        RuleVersion {
            version: CHECK_RULE_VERSION,
            checks: "Verify GET /instance, page through GET /organizations/{id}/memberships of each staff organization and read two_factor_enabled for each distinct org:admin with GET /users?user_id=...",
            passes_when: "Staff organizations are set, every page and administrator record was read, at least one administrator exists and every administrator has MFA enabled.",
            fails_when: "Clerk reports two_factor_enabled as false for an administrator of a staff organization.",
            insufficient_when: "Staff organizations are not set, no administrator was found, the instance did not match, collection was incomplete or a user's MFA state is missing, with no confirmed failure. Staff organizations set to None (the instance signs in only customers) is not applicable.",
            ..RuleVersion::BASE
        },
        RuleVersion {
            version: "clerk.admin-mfa@1",
            checks: "Verify GET /instance, page through GET /organization_memberships and read two_factor_enabled with GET /users/{user_id} for each distinct org:admin.",
            passes_when: "All pages and administrator records were read, at least one administrator exists and every administrator has MFA enabled.",
            fails_when: "Clerk reports two_factor_enabled as false for any organization administrator.",
            insufficient_when: "No administrator was found, the instance did not match, collection was incomplete or a user's MFA state is missing, with no confirmed failure.",
            ..RuleVersion::BASE
        },
    ],
};

pub const CATALOG: [CatalogRule; 1] = [CHECK_CATALOG];

pub(crate) const SOURCE: &str = "Clerk Backend API";
pub(crate) const COLLECTOR_VERSION: &str = "clerk-collector@1";

/// The setting that names the Clerk organizations holding the company's own staff. A Clerk
/// instance that signs in a product's customers holds their organizations too; their
/// administrators are not the company's people.
pub const STAFF_ORGANIZATIONS: &str = "staff_organizations";

pub const CHECK_PARAMETERS: RuleParameters = RuleParameters {
    rule_id: CHECK_RULE.id,
    parameters: &[Parameter {
        key: STAFF_ORGANIZATIONS,
        label: "Staff organizations",
        description: "Clerk organization IDs whose administrators are your own staff. Choose None when this Clerk instance signs in only your customers.",
        kind: Kind::Names,
        default: None,
        valid_name: valid_organization_id,
        name_hint: "Clerk organization ID, such as org_2abc",
        ignore_case: false,
    }],
};

fn valid_organization_id(name: &str) -> bool {
    super::client::valid_clerk_id(name, "org_")
}
pub const PARAMETERS: [RuleParameters; 1] = [CHECK_PARAMETERS];

pub const CHECK_JUDGE: Judge = Judge {
    rule_id: CHECK_RULE.id,
    rule_version: CHECK_RULE.version,
    judge: judge_check,
};

/// Results recorded under `@1` judged every `org:admin` of the instance and had no setting.
const CHECK_JUDGE_V1: Judge = Judge {
    rule_id: CHECK_RULE.id,
    rule_version: "clerk.admin-mfa@1",
    judge: judge_counts,
};

pub const JUDGES: [Judge; 2] = [CHECK_JUDGE, CHECK_JUDGE_V1];

/// Why the Clerk member listing did not finish cleanly.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = ClerkSourceError)]
pub enum SourceError {
    /// The local secret key file on the server could not be read, is not a regular file, exceeds
    /// the bounded size limit, or holds no usable token. Clerk was not contacted.
    SecretUnreadable,
    /// Clerk rejected the secret key (HTTP 401). Distinct from a missing scope.
    Authentication,
    /// Clerk denied a required read.
    PermissionDenied,
    /// The requested record no longer exists.
    NotFound,
    /// Clerk returned HTTP 429 and retries within the run deadline did not succeed.
    RateLimited,
    /// A later page failed or pagination stalled without new members.
    PaginationGap,
    /// Clerk was unreachable, timed out, returned HTTP 5xx, or attempted a redirect.
    Unavailable,
    /// Clerk returned malformed JSON, an unexpected field type, or a member without `id`.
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
        | SourceError::NotFound
        | SourceError::Unavailable
        | SourceError::InvalidResponse
        | SourceError::ResponseTooLarge => CoverageReason::SourceUnavailable,
    }
}

/// One distinct organization administrator.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = ClerkMember)]
pub struct Member {
    pub id: String,
    #[schema(required = true)]
    pub name: Option<String>,
    /// Null when Clerk reported no two-factor state for the account.
    #[schema(required = true)]
    pub two_factor: Option<bool>,
}

/// Everything one Clerk run observed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = ClerkInputs)]
pub struct Inputs {
    /// The expected instance ID.
    pub target: String,
    pub observed_at: DateTime<Utc>,
    /// The staff organizations the run read: `None` when the setting was not set, empty when it
    /// was set to None because the instance signs in only customers.
    #[serde(default)]
    #[schema(required = true)]
    pub staff_organizations: Option<Vec<String>>,
    /// The instance's environment, `production` or `development`, when Clerk reported it: Clerk
    /// gives an instance no name, so screens name it by its environment.
    #[serde(default)]
    #[schema(required = true)]
    pub environment: Option<String>,
    pub members: Vec<Member>,
    #[schema(required = true)]
    pub source_error: Option<SourceError>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = ClerkOutcome)]
pub enum Outcome {
    Passed,
    Failed,
    InsufficientEvidence,
    NotApplicable,
}

impl Outcome {
    pub fn contract(self) -> ContractOutcome {
        match self {
            Self::Passed => ContractOutcome::Passed,
            Self::Failed => ContractOutcome::Failed,
            Self::InsufficientEvidence => ContractOutcome::InsufficientEvidence,
            Self::NotApplicable => ContractOutcome::NotApplicable,
        }
    }

    pub fn as_str(self) -> &'static str {
        self.contract().as_str()
    }
}

/// What `clerk.admin-mfa` established for one member.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = ClerkMemberStanding)]
pub enum Standing {
    /// Two-factor authentication is turned on.
    TwoFactor,
    /// MFA is disabled.
    NoTwoFactor,
    /// Clerk reported no two-factor state for the account.
    NotReported,
}

impl Standing {
    fn passed(self) -> bool {
        matches!(self, Self::TwoFactor)
    }

    fn failed(self) -> bool {
        self == Self::NoTwoFactor
    }

    fn undecided(self) -> bool {
        matches!(self, Self::NotReported)
    }

    fn outcome(self) -> Option<Outcome> {
        match self {
            Self::TwoFactor => Some(Outcome::Passed),
            Self::NoTwoFactor => Some(Outcome::Failed),
            Self::NotReported => Some(Outcome::InsufficientEvidence),
        }
    }
}

/// Per-member receipt record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = ClerkMemberResult)]
pub struct MemberResult {
    pub member_id: String,
    #[schema(required = true)]
    pub name: Option<String>,
    #[schema(required = true)]
    pub role: Option<String>,
    pub standing: Standing,
    #[schema(required = true)]
    pub outcome: Option<Outcome>,
    pub reason: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = ClerkAssessment)]
pub struct Assessment {
    pub outcome: Outcome,
    pub reason: String,
    pub coverage: CoverageState,
    pub coverage_reasons: Vec<CoverageReason>,
    /// `staff_organizations` until the operator sets it.
    pub missing_parameters: Vec<String>,
    pub in_scope: u32,
    pub passing: u32,
    pub failing: u32,
    pub undecided: u32,
    pub members: Vec<MemberResult>,
}

fn coverage(inputs: &Inputs) -> Coverage {
    let mut coverage = Coverage::complete();
    if let Some(error) = inputs.source_error {
        coverage = coverage.and(!inputs.members.is_empty(), coverage_reason(error));
    }
    if inputs.staff_organizations.is_none() {
        coverage = coverage.and(true, CoverageReason::SettingNotSet);
    }
    coverage
}

/// The settings the run needed and did not have.
fn missing_parameters(inputs: &Inputs) -> Vec<String> {
    if inputs.staff_organizations.is_none() {
        vec![STAFF_ORGANIZATIONS.to_owned()]
    } else {
        Vec::new()
    }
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
            "The Clerk secret key file could not be read on the server, is not a regular file, exceeds 64 KiB, or holds no usable token."
                .to_owned()
        }
        SourceError::Authentication => "Clerk rejected the secret key (HTTP 401).".to_owned(),
        SourceError::PermissionDenied => "Clerk denied a required read.".to_owned(),
        SourceError::NotFound => "Clerk could not find a required record.".to_owned(),
        SourceError::RateLimited => {
            "Clerk rate limited API requests before the member listing completed.".to_owned()
        }
        SourceError::PaginationGap => {
            "The Clerk member listing stopped before all pages were read.".to_owned()
        }
        SourceError::Unavailable => "Clerk was unavailable while listing members.".to_owned(),
        SourceError::InvalidResponse => {
            "Clerk returned a malformed or invalid member listing.".to_owned()
        }
        SourceError::ResponseTooLarge => format!(
            "Clerk returned a member listing, but {}.",
            open_compliance_core::connector_response_limit::RESPONSE_TOO_LARGE_PHRASE
        ),
    }
}

pub(crate) fn primary_source_error(inputs: &Inputs) -> Option<SourceError> {
    inputs.source_error
}

pub fn assess(inputs: &Inputs) -> Assessment {
    let coverage = coverage(inputs);

    let members: Vec<MemberResult> = inputs
        .members
        .iter()
        .map(|member| {
            let (standing, reason) = match member.two_factor {
                Some(true) => (Standing::TwoFactor, "MFA is enabled."),
                Some(false) => (Standing::NoTwoFactor, "MFA is disabled."),
                None => (Standing::NotReported, "Clerk did not report MFA status."),
            };
            MemberResult {
                member_id: member.id.clone(),
                name: member.name.clone(),
                role: Some("org:admin".to_owned()),
                standing,
                outcome: standing.outcome(),
                reason: reason.to_owned(),
            }
        })
        .collect();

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
            format!("{failing} of {in_scope} administrators in scope have MFA disabled."),
        )
    } else if let Some(error) = primary_source_error(inputs) {
        (Outcome::InsufficientEvidence, source_error_reason(error))
    } else if inputs.staff_organizations.is_none() {
        (
            Outcome::InsufficientEvidence,
            "Staff organizations is not set: name the Clerk organizations that hold your own staff, or None when this instance signs in only customers.".to_owned(),
        )
    } else if inputs
        .staff_organizations
        .as_ref()
        .is_some_and(Vec::is_empty)
    {
        (
            Outcome::NotApplicable,
            "This Clerk instance signs in only customers: no organization holds your own staff."
                .to_owned(),
        )
    } else if coverage.state() != CoverageState::Complete {
        (
            Outcome::InsufficientEvidence,
            "Clerk member coverage is incomplete.".to_owned(),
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
                "{undecided} of {in_scope} administrators in scope are undecided: Clerk reported no two-factor state."
            ),
        )
    } else {
        (
            Outcome::Passed,
            format!("All {passing} administrators in scope have MFA enabled."),
        )
    };

    Assessment {
        outcome,
        reason,
        coverage: coverage.state(),
        coverage_reasons: coverage.reasons().to_vec(),
        missing_parameters: missing_parameters(inputs),
        in_scope,
        passing,
        failing,
        undecided,
        members,
    }
}

/// Whether the required reads succeeded.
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
            member.name.as_deref().unwrap_or(&member.member_id)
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

/// Compact counts used by offline exports, independent of the observation size limit.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CheckJudged {
    passing: u32,
    failing: u32,
    undecided: u32,
}

fn judge_check(judged: &Judged<'_>) -> Option<ContractOutcome> {
    if !judged.settings.conforms(CHECK_PARAMETERS.parameters) {
        return None;
    }
    match judged.settings.names(STAFF_ORGANIZATIONS) {
        None => return Some(ContractOutcome::InsufficientEvidence),
        Some(organizations) if organizations.is_empty() => {
            return Some(ContractOutcome::NotApplicable);
        }
        Some(_) => {}
    }
    judge_counts(judged)
}

fn judge_counts(judged: &Judged<'_>) -> Option<ContractOutcome> {
    let counts: CheckJudged = serde_json::from_value(judged.judged.clone()).ok()?;
    counts
        .passing
        .checked_add(counts.failing)?
        .checked_add(counts.undecided)?;
    Some(if counts.failing > 0 {
        ContractOutcome::Failed
    } else if counts.undecided > 0 || counts.passing == 0 {
        ContractOutcome::InsufficientEvidence
    } else {
        ContractOutcome::Passed
    })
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
            "Open Compliance Clerk server configuration".to_owned()
        } else {
            SOURCE.to_owned()
        },
        observed_at: finished_at,
    }]
}

/// Builds the connector-contract [`CheckResult`] for `clerk.admin-mfa`, trimming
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
            "{} of {} administrators in scope have MFA enabled; {} do not, {} undecided. {}",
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
    let judged = serde_json::to_value(CheckJudged {
        passing: assessment.passing,
        failing: assessment.failing,
        undecided: assessment.undecided,
    })
    .unwrap_or_default();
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
                    "{} more administrators in scope are counted above and not listed here; the run's receipt holds each of them.",
                    listed.len() - kept
                ),
                source: SOURCE.to_owned(),
                observed_at: finished_at,
            });
        }
        CheckResult::new(
            Collection {
                rule: CHECK_RULE,
                target: Target::named(
                    inputs.target.clone(),
                    inputs
                        .environment
                        .as_deref()
                        .map(|environment| format!("Clerk {environment} instance"))
                        .as_deref(),
                    format!("Clerk {}", inputs.target),
                ),
                run: CollectionRun {
                    requested_scope: inputs.staff_organizations.clone().unwrap_or_default(),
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
                "Two-factor authentication of {} administrators in scope of Clerk {}.",
                assessment.in_scope, inputs.target
            ),
        )
        .with_judged(judged.clone())
        .with_settings(settings.clone())
        .with_blocking_settings(assessment.missing_parameters.clone())
    };
    let resources = (assessment.coverage == CoverageState::Complete && assessment.undecided == 0)
        .then(|| {
            listed
                .iter()
                .filter(|m| m.standing.failed())
                .map(|m| {
                    crate::connector_contract::FailingResource::new(
                        format!("user/{}", m.member_id),
                        m.name.as_deref().unwrap_or(&m.member_id),
                    )
                })
                .collect()
        });
    let result = fit_check(workspace, listed.len(), keeping).with_failing_resources(resources);
    portable::without_unfit_resources(workspace, result)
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

/// The stored receipt of one Clerk run: all observed inputs (no token) and the assessment.
/// Replays offline to the exact same outcome.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = ClerkReceipt)]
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
