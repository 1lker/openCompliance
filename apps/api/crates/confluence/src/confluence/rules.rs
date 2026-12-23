//! Confluence anonymous access check (`confluence.no-anonymous-space-access@1`), implemented as
//! pure functions of what one run observed.
//!
//! A stored receipt holds every observed space (never the API token, and no page content) and
//! replays offline to the exact same outcome. Recorded checks carry compact judged inputs so
//! portable connector-check exports replay offline and reject tampering.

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

/// What the Atlassian account behind the API token needs: permission to view every space.
pub(crate) const READ_PERMISSION: &str = "View space";

/// Every read-only Confluence permission requested by `confluence.no-anonymous-space-access`.
pub const PERMISSIONS: [&str; 1] = [READ_PERMISSION];

pub const CHECK_RULE_VERSION: &str = "confluence.no-anonymous-space-access@1";

pub const CHECK_RULE: RuleIdentity = RuleIdentity {
    id: "confluence.no-anonymous-space-access",
    version: CHECK_RULE_VERSION,
    provider: Provider::Confluence,
    permissions: &PERMISSIONS,
    check_prefix: "confluence-anonymous-access",
    record_addressed: true,
    title: "No Confluence space open to anonymous visitors",
    statement: "No space of the Confluence site (outside the operator's excluded spaces) may grant a permission to anonymous visitors, who read it without signing in.",
};

pub const RULES: [RuleIdentity; 1] = [CHECK_RULE];

pub const CHECK_CATALOG: CatalogRule = CatalogRule {
    rule: CHECK_RULE,
    resource_scope: "Current spaces of one Confluence Cloud site that the Atlassian account can view, personal spaces included, excluding the operator's excluded spaces. Archived spaces are left out.",
    how_to_fix: "Open each space the check lists, go to Space settings > Permissions (or General > Space access), and remove anonymous access. A space that is public on purpose, such as product documentation, can be excluded by its key in this test's Settings section. When evidence is insufficient, give the Atlassian account permission to view every space and run the check again.",
    versions: &[RuleVersion {
        version: CHECK_RULE_VERSION,
        checks: "Reads every current space from GET /wiki/api/v2/spaces, page by page, and each space's permission assignments from GET /wiki/api/v2/spaces/{id}/permissions and, unless GET /wiki/api/v2/space-role-mode says the site has no space roles, its role assignments from GET /wiki/api/v2/spaces/{id}/role-assignments, looking for an assignment to anonymous visitors. Reads no page, attachment or comment.",
        passes_when: "At least one space is in scope, the space listing completed, the permission and role assignments of every space in scope were read, and none gives anonymous visitors access.",
        fails_when: "Any space in scope grants a permission or a role to anonymous visitors.",
        insufficient_when: "The API token file is unreadable, the email address and token were refused (401), the account may not use Confluence (403), the site was not found, requests were rate limited or a page failed, no space is in scope, or the permission or role assignments of a space in scope could not be read or named nobody.",
        ..RuleVersion::BASE
    }],
};

pub const CATALOG: [CatalogRule; 1] = [CHECK_CATALOG];

pub(crate) const SOURCE: &str = "Confluence Cloud REST API v2";
pub(crate) const COLLECTOR_VERSION: &str = "confluence-collector@1";

/// A Confluence space key: letters, digits and underscores, or `~` and an account ID for a
/// personal space.
fn valid_space_key(name: &str) -> bool {
    let name = name.trim();
    (1..=255).contains(&name.len())
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'~' | b'-' | b':'))
}

/// Spaces left out of scope because they are public on purpose, such as product documentation.
/// Starts unset; unset means no exclusions.
pub const EXCLUDED_SPACES: Parameter = Parameter {
    key: "excluded_spaces",
    label: "Excluded spaces",
    description: "Keys of Confluence spaces left out of scope because they are public on purpose, such as product documentation.",
    kind: Kind::Names,
    default: None,
    valid_name: valid_space_key,
    name_hint: "a space key such as DOCS",
    ignore_case: true,
};

pub const CHECK_PARAMETERS: RuleParameters = RuleParameters {
    rule_id: CHECK_RULE.id,
    parameters: &[EXCLUDED_SPACES],
};

pub const PARAMETERS: [RuleParameters; 1] = [CHECK_PARAMETERS];

pub const CHECK_JUDGE: Judge = Judge {
    rule_id: CHECK_RULE.id,
    rule_version: CHECK_RULE.version,
    judge: judge_check,
};

pub const JUDGES: [Judge; 1] = [CHECK_JUDGE];

/// Why the Confluence space listing did not finish cleanly.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = ConfluenceSourceError)]
pub enum SourceError {
    /// The local API token file on the server could not be read, is not a regular file, exceeds
    /// the bounded size limit, or holds no usable token. Confluence was not contacted.
    SecretUnreadable,
    /// Confluence rejected the email address and API token (HTTP 401).
    Authentication,
    /// Confluence returned HTTP 403: the account may not use Confluence on this site.
    PermissionDenied,
    /// Confluence returned HTTP 404: no site has the configured name.
    NotFound,
    /// Atlassian answered HTTP 503 with a `SUSPENDED_*` code: Confluence is deactivated on the
    /// site, for example after a period without use.
    Suspended,
    /// Confluence returned HTTP 429 and retries within the run deadline did not succeed.
    RateLimited,
    /// A later page failed, pagination stalled, or the run's time ended before every space's
    /// permission assignments were read.
    PaginationGap,
    /// Confluence was unreachable, timed out, returned HTTP 5xx, or attempted a redirect.
    Unavailable,
    /// Confluence returned malformed JSON, an unexpected field type, or a space without `id`.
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
        | SourceError::Suspended
        | SourceError::Unavailable
        | SourceError::InvalidResponse
        | SourceError::ResponseTooLarge => CoverageReason::SourceUnavailable,
    }
}

/// Normalized operator parameters for `confluence.no-anonymous-space-access`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = ConfluenceParameters)]
pub struct Parameters {
    pub excluded_spaces: Vec<String>,
}

impl Parameters {
    pub fn from_settings(settings: &Settings) -> Self {
        Self {
            excluded_spaces: normalize_keys(
                settings.names(EXCLUDED_SPACES.key).unwrap_or_default(),
            ),
        }
    }

    /// The rule has no required parameter.
    pub fn decided(&self) -> bool {
        true
    }
}

/// Space keys compare without case; they are kept in upper case.
fn normalize_keys(values: Vec<String>) -> Vec<String> {
    values
        .into_iter()
        .map(|name| name.trim().to_ascii_uppercase())
        .filter(|name| valid_space_key(name))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

/// One space captured from the site's space listing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = ConfluenceSpace)]
pub struct Space {
    pub id: String,
    #[schema(required = true)]
    pub key: Option<String>,
    #[schema(required = true)]
    pub name: Option<String>,
    /// The space type, such as `global`, `collaboration`, `knowledge_base` or `personal`.
    #[schema(required = true)]
    pub kind: Option<String>,
    /// Whether a permission assignment of the space belongs to anonymous visitors. Null when
    /// the space's permission assignments could not be read.
    #[schema(required = true)]
    pub anonymous_access: Option<bool>,
}

/// Everything one Confluence run observed, plus the operator parameters it ran with.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = ConfluenceInputs)]
pub struct Inputs {
    /// The site, as its host.
    pub target: String,
    pub observed_at: DateTime<Utc>,
    pub parameters: Parameters,
    pub spaces: Vec<Space>,
    #[schema(required = true)]
    pub source_error: Option<SourceError>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = ConfluenceOutcome)]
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

/// What `confluence.no-anonymous-space-access` established for one space.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = ConfluenceSpaceStanding)]
pub enum Standing {
    /// No permission is granted to anonymous visitors.
    Restricted,
    /// A permission is granted to anonymous visitors.
    Anonymous,
    /// The space's permission assignments could not be read.
    NotRead,
    /// The operator left the space out of scope.
    Excluded,
}

impl Standing {
    fn passed(self) -> bool {
        self == Self::Restricted
    }

    fn failed(self) -> bool {
        self == Self::Anonymous
    }

    fn undecided(self) -> bool {
        self == Self::NotRead
    }

    fn outcome(self) -> Option<Outcome> {
        match self {
            Self::Restricted => Some(Outcome::Passed),
            Self::Anonymous => Some(Outcome::Failed),
            Self::NotRead => Some(Outcome::InsufficientEvidence),
            Self::Excluded => None,
        }
    }
}

/// Per-space receipt record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = ConfluenceSpaceResult)]
pub struct SpaceResult {
    pub space_id: String,
    #[schema(required = true)]
    pub key: Option<String>,
    #[schema(required = true)]
    pub name: Option<String>,
    #[schema(required = true)]
    pub kind: Option<String>,
    pub standing: Standing,
    #[schema(required = true)]
    pub outcome: Option<Outcome>,
    pub reason: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = ConfluenceAssessment)]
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
    pub spaces: Vec<SpaceResult>,
}

/// The latest record of each space ID, in ID order.
fn latest_by_id(spaces: &[Space]) -> BTreeMap<&str, &Space> {
    let mut latest = BTreeMap::new();
    for space in spaces {
        latest.insert(space.id.as_str(), space);
    }
    latest
}

fn excluded(space: &Space, excluded_spaces: &[String]) -> bool {
    space.key.as_deref().is_some_and(|key| {
        let key = key.trim().to_ascii_uppercase();
        excluded_spaces.contains(&key)
    })
}

fn standing(space: &Space, excluded_spaces: &[String]) -> (Standing, &'static str) {
    if excluded(space, excluded_spaces) {
        return (
            Standing::Excluded,
            "Out of scope: the space is excluded in this test's settings.",
        );
    }
    match space.anonymous_access {
        Some(false) => (
            Standing::Restricted,
            "No permission is granted to anonymous visitors.",
        ),
        Some(true) => (
            Standing::Anonymous,
            "A permission is granted to anonymous visitors.",
        ),
        None => (
            Standing::NotRead,
            "Undecided: the space's permission or role assignments could not be read, or named nobody.",
        ),
    }
}

fn coverage(inputs: &Inputs) -> Coverage {
    let mut coverage = Coverage::complete();
    if let Some(error) = inputs.source_error {
        coverage = coverage.and(!inputs.spaces.is_empty(), coverage_reason(error));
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
            "The Atlassian API token file could not be read on the server, is not a regular file, exceeds 64 KiB, or holds no usable token."
                .to_owned()
        }
        SourceError::Authentication => {
            "Confluence rejected the email address and API token (HTTP 401).".to_owned()
        }
        SourceError::PermissionDenied => {
            "Confluence denied the space listing: the Atlassian account may not use Confluence on this site."
                .to_owned()
        }
        SourceError::NotFound => {
            "No Confluence Cloud site answers at this address. Set Site to the first part of the address Confluence opens at, such as example for example.atlassian.net; Atlassian Administration > Apps lists it."
                .to_owned()
        }
        SourceError::Suspended => {
            "Atlassian has deactivated Confluence on this site. Reactivate it in Atlassian Administration > Apps, then run again."
                .to_owned()
        }
        SourceError::RateLimited => {
            "Confluence rate limited API requests before every space was read.".to_owned()
        }
        SourceError::PaginationGap => {
            "The Confluence run stopped before every space and its permission assignments were read."
                .to_owned()
        }
        SourceError::Unavailable => "Confluence was unavailable while listing spaces.".to_owned(),
        SourceError::InvalidResponse => {
            "Confluence returned a malformed or invalid space listing.".to_owned()
        }
        SourceError::ResponseTooLarge => format!(
            "Confluence returned a listing, but {}.",
            open_compliance_core::connector_response_limit::RESPONSE_TOO_LARGE_PHRASE
        ),
    }
}

pub(crate) fn primary_source_error(inputs: &Inputs) -> Option<SourceError> {
    inputs.source_error
}

pub fn assess(inputs: &Inputs) -> Assessment {
    let coverage = coverage(inputs);
    let excluded_spaces = normalize_keys(inputs.parameters.excluded_spaces.clone());

    let mut spaces: Vec<SpaceResult> = latest_by_id(&inputs.spaces)
        .values()
        .map(|space| {
            let (standing, reason) = standing(space, &excluded_spaces);
            SpaceResult {
                space_id: space.id.clone(),
                key: space.key.clone(),
                name: space.name.clone(),
                kind: space.kind.clone(),
                standing,
                outcome: standing.outcome(),
                reason: reason.to_owned(),
            }
        })
        .collect();
    spaces.sort_by(|a, b| (&a.key, &a.space_id).cmp(&(&b.key, &b.space_id)));

    let counts = (|| {
        let passing = checked_count(&spaces, |space| space.standing.passed())?;
        let failing = checked_count(&spaces, |space| space.standing.failed())?;
        let undecided = checked_count(&spaces, |space| space.standing.undecided())?;
        let in_scope = passing.checked_add(failing)?.checked_add(undecided)?;
        Some((in_scope, passing, failing, undecided))
    })();
    let overflow = counts.is_none();
    let (in_scope, passing, failing, undecided) = counts.unwrap_or((u32::MAX, 0, 0, u32::MAX));

    let (outcome, reason) = if overflow {
        (
            Outcome::InsufficientEvidence,
            "Space counts exceeded supported bounds.".to_owned(),
        )
    } else if failing > 0 {
        (
            Outcome::Failed,
            format!("{failing} of {in_scope} spaces in scope are open to anonymous visitors."),
        )
    } else if let Some(error) = primary_source_error(inputs) {
        (Outcome::InsufficientEvidence, source_error_reason(error))
    } else if coverage.state() != CoverageState::Complete {
        (
            Outcome::InsufficientEvidence,
            "Confluence space coverage is incomplete.".to_owned(),
        )
    } else if in_scope == 0 {
        (
            Outcome::InsufficientEvidence,
            "No space was found in scope.".to_owned(),
        )
    } else if undecided > 0 {
        (
            Outcome::InsufficientEvidence,
            format!(
                "The permission or role assignments of {undecided} of {in_scope} spaces in scope could not be read, or named nobody. Check that the Atlassian account can view every space. A site without space roles can also answer this way."
            ),
        )
    } else {
        (
            Outcome::Passed,
            format!("None of the {passing} spaces in scope is open to anonymous visitors."),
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
        spaces,
    }
}

/// Whether the account could list spaces during the run.
pub(crate) fn permission_granted(inputs: &Inputs) -> Option<bool> {
    match inputs.source_error {
        None => Some(true),
        Some(SourceError::PermissionDenied) => Some(false),
        Some(_) => (!inputs.spaces.is_empty()).then_some(true),
    }
}

fn space_observation(space: &SpaceResult, observed_at: DateTime<Utc>) -> Observation {
    Observation {
        key: format!("space-{}", space.space_id),
        label: format!(
            "Space {}",
            space
                .key
                .as_deref()
                .or(space.name.as_deref())
                .unwrap_or(&space.space_id)
        ),
        detail: format!(
            "Name {}; type {}. {}",
            space.name.as_deref().unwrap_or("unknown"),
            space.kind.as_deref().unwrap_or("unknown"),
            space.reason,
        ),
        source: format!("{SOURCE}, space {}", space.space_id),
        observed_at,
    }
}

/// Compact summary of judged inputs for `confluence.no-anonymous-space-access@1`, bounded independently of
/// site size so portable check exports replay offline against `excluded_spaces`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CheckJudged {
    excluded_spaces: Vec<String>,
    passing: u32,
    failing: u32,
    undecided: u32,
}

impl CheckJudged {
    fn of(inputs: &Inputs, assessment: &Assessment) -> Self {
        Self {
            excluded_spaces: normalize_keys(inputs.parameters.excluded_spaces.clone()),
            passing: assessment.passing,
            failing: assessment.failing,
            undecided: assessment.undecided,
        }
    }

    fn consistent(&self, expected_excluded: &[String]) -> bool {
        self.excluded_spaces == expected_excluded
            && self.excluded_spaces.iter().all(|key| valid_space_key(key))
            && self
                .excluded_spaces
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
        .filter(|parsed| parsed.consistent(&parameters.excluded_spaces))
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
            "Open Compliance Confluence server configuration".to_owned()
        } else {
            format!("{SOURCE} (GET /wiki/api/v2/spaces)")
        },
        observed_at: finished_at,
    }]
}

/// Builds the connector-contract [`CheckResult`] for `confluence.no-anonymous-space-access`, trimming
/// per-space observations only when needed so portable exports stay within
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
        key: "spaces".to_owned(),
        label: "Spaces in scope".to_owned(),
        detail: format!(
            "{} of {} spaces in scope grant nothing to anonymous visitors; {} are open to them, {} undecided. {}",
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
    let mut listed: Vec<&SpaceResult> = assessment
        .spaces
        .iter()
        .filter(|space| space.outcome.is_some())
        .collect();
    listed.sort_by_key(|space| {
        if space.standing.failed() {
            0
        } else if space.standing.passed() {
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
                .map(|space| space_observation(space, finished_at)),
        );
        if kept < listed.len() {
            observations.push(Observation {
                key: "spaces-not-listed".to_owned(),
                label: "Not listed".to_owned(),
                detail: format!(
                    "{} more spaces in scope are counted above and not listed here; the run's receipt holds each of them.",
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
                    name: format!("Confluence {}", inputs.target),
                },
                run: CollectionRun {
                    requested_scope: vec!["spaces?status=current".to_owned()],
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
                "Anonymous access to {} spaces in scope of Confluence {}.",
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
        .spaces
        .iter()
        .filter(|space| space.standing.failed())
        .map(|space| {
            let id = &space.space_id;
            if id.is_empty() || id.chars().any(char::is_whitespace) {
                return None;
            }
            let name = space.key.as_deref().or(space.name.as_deref()).unwrap_or(id);
            Some(FailingResource::new(format!("space/{id}"), name))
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

/// The stored receipt of one Confluence run: all observed inputs (no token) and the assessment.
/// Replays offline to the exact same outcome.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = ConfluenceReceipt)]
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
