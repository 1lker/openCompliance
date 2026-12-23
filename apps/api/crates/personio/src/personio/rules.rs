//! Personio people roster check (`personio.roster-complete@1`), implemented as pure functions of
//! what one run observed.
//!
//! A stored receipt holds every observed person's ID, work email, status, employment dates and
//! supervisor ID (never a name, the
//! client secret or an access token) and replays offline to the exact same outcome. Recorded
//! checks carry compact judged inputs so portable connector-check exports replay offline and
//! reject tampering.

use std::collections::BTreeMap;

use chrono::{DateTime, NaiveDate, Utc};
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
    hr_roster,
    test_settings::{RuleParameters, Settings},
};

/// The scope the API credential needs to list people (`GET /v2/persons`).
pub(crate) const PERSONS_PERMISSION: &str = "personio:persons:read";

/// Every read-only Personio scope requested by `personio.roster-complete`.
pub const PERMISSIONS: [&str; 1] = [PERSONS_PERMISSION];

pub const ROSTER_RULE_VERSION: &str = "personio.roster-complete@1";

pub const ROSTER_RULE: RuleIdentity = RuleIdentity {
    id: "personio.roster-complete",
    version: ROSTER_RULE_VERSION,
    provider: Provider::Personio,
    permissions: &PERMISSIONS,
    check_prefix: "personio-roster-complete",
    record_addressed: true,
    title: "Personio people roster is complete",
    statement: "Every active person in Personio has a work email recorded, every person has a status Personio recognizes, and the people listing and each person's latest employment were read in full.",
};

pub const RULES: [RuleIdentity; 1] = [ROSTER_RULE];

pub const ROSTER_CATALOG: CatalogRule = CatalogRule {
    rule: ROSTER_RULE,
    resource_scope: "The people of one Personio account. People whose status is inactive are counted and left out of scope.",
    how_to_fix: "For every person the check lists: open the person in Personio and record their work email, or correct their employment so Personio reports a status. When evidence is insufficient, give the API credential read access to Persons (personio:persons:read) and run the check again.",
    versions: &[RuleVersion {
        version: ROSTER_RULE_VERSION,
        checks: "Requests a short-lived access token for the API credential, reads every person from GET /v2/persons, page by page, keeping only each person's ID, email and status, then reads each person's latest employment from GET /v2/persons/{id}/employments for its status, start date, end date and supervisor, and publishes the people roster for the leaver and account-linking tests of other connectors. Never reads names, salaries, absences, documents, custom attributes, or any other endpoint.",
        passes_when: "The people listing and every person's latest employment were read in full, at least one person is active, every active person has an email recorded, and no person has an unspecified or unrecognized status.",
        fails_when: "Any active person has no email recorded.",
        insufficient_when: "The client secret file is unreadable, the API credential was refused (401), the credential lacks the personio:persons:read scope (403), requests were rate limited or failed, the listing stopped before its last page, an employment could not be read, no person is active, or a person has an unspecified or unrecognized status.",
        ..RuleVersion::BASE
    }],
};

pub const CATALOG: [CatalogRule; 1] = [ROSTER_CATALOG];

pub(crate) const SOURCE: &str = "Personio API";
pub(crate) const COLLECTOR_VERSION: &str = "personio-collector@1";

/// The check has no operator parameter.
pub const ROSTER_PARAMETERS: RuleParameters = RuleParameters {
    rule_id: ROSTER_RULE.id,
    parameters: &[],
};

pub const PARAMETERS: [RuleParameters; 0] = [];

pub const ROSTER_JUDGE: Judge = Judge {
    rule_id: ROSTER_RULE.id,
    rule_version: ROSTER_RULE.version,
    judge: judge_roster,
};

pub const JUDGES: [Judge; 1] = [ROSTER_JUDGE];

/// Why the Personio people listing did not finish cleanly.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = PersonioSourceError)]
pub enum SourceError {
    /// The local client secret file on the server could not be read, is not a regular file,
    /// exceeds the bounded size limit, or holds no usable secret. Personio was not contacted.
    SecretUnreadable,
    /// Personio rejected the API credential or its access token. Distinct from a missing scope.
    Authentication,
    /// Personio returned HTTP 403 because the API credential lacks the scope that lists people.
    PermissionDenied,
    /// Personio returned HTTP 429 and retries within the run deadline did not succeed.
    RateLimited,
    /// A later page failed, a cursor repeated, or the listing exceeded the page ceiling.
    PaginationGap,
    /// The API was unreachable, timed out, returned HTTP 404 or 5xx, or attempted a redirect.
    Unavailable,
    /// Personio returned malformed JSON, an unexpected field type, or a person without an ID.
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

/// The check has no operator parameter; the empty object keeps the stored shape of a run the
/// same as every other connector's.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = PersonioRosterParameters)]
pub struct RosterParameters {}

impl RosterParameters {
    pub fn from_settings(_settings: &Settings) -> Self {
        Self {}
    }

    /// The check has no required parameter.
    pub fn missing(&self) -> Vec<String> {
        Vec::new()
    }

    pub fn missing_keys(&self) -> Vec<&'static str> {
        Vec::new()
    }

    pub fn decided(&self) -> bool {
        true
    }
}

/// One person captured from `GET /v2/persons` (the ID, email and status only) with the status,
/// dates and supervisor of their latest employment.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = PersonioPerson)]
pub struct Person {
    pub id: String,
    /// Null when Personio holds no email for the person.
    #[schema(required = true)]
    pub email: Option<String>,
    /// The status as Personio reports it (`ACTIVE`, `INACTIVE`, `UNSPECIFIED`, or a value this
    /// check does not know), upper case. Null when Personio sent none.
    #[schema(required = true)]
    pub status: Option<String>,
    /// The status of the person's latest employment (`ACTIVE`, `INACTIVE`, `ONBOARDING`, `LEAVE`),
    /// upper case. Absent when the person has no employment or it was not read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub employment_status: Option<String>,
    /// The start of the person's latest employment.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_date: Option<NaiveDate>,
    /// The end of the person's latest employment, when one is recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end_date: Option<NaiveDate>,
    /// Personio's ID of the person's supervisor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manager_id: Option<String>,
}

/// Everything one Personio run observed, plus the operator parameters it ran with.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = PersonioInputs)]
pub struct Inputs {
    pub scope_id: String,
    pub observed_at: DateTime<Utc>,
    pub parameters: RosterParameters,
    pub people: Vec<Person>,
    #[schema(required = true)]
    pub people_error: Option<SourceError>,
    /// Why the employments of the listed people were not all read. Absent when they were.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub employments_error: Option<SourceError>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = PersonioOutcome)]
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

/// What `personio.roster-complete` established for one person.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = PersonioRosterStanding)]
pub enum RosterStanding {
    /// Active, with an email recorded.
    Complete,
    /// Active, with no email recorded.
    MissingEmail,
    /// Personio reported no status, `UNSPECIFIED`, or a status this check does not know.
    StatusUnknown,
    /// Inactive.
    OutOfScope,
}

impl RosterStanding {
    fn failed(self) -> bool {
        self == Self::MissingEmail
    }

    fn undecided(self) -> bool {
        self == Self::StatusUnknown
    }

    fn outcome(self) -> Option<Outcome> {
        match self {
            Self::Complete => Some(Outcome::Passed),
            Self::MissingEmail => Some(Outcome::Failed),
            Self::StatusUnknown => Some(Outcome::InsufficientEvidence),
            Self::OutOfScope => None,
        }
    }
}

/// Per-person receipt record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = PersonioPersonResult)]
pub struct PersonResult {
    pub person_id: String,
    #[schema(required = true)]
    pub email: Option<String>,
    #[schema(required = true)]
    pub status: Option<String>,
    pub standing: RosterStanding,
    #[schema(required = true)]
    pub outcome: Option<Outcome>,
    pub reason: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = PersonioRosterAssessment)]
pub struct RosterAssessment {
    pub outcome: Outcome,
    pub reason: String,
    pub coverage: CoverageState,
    pub coverage_reasons: Vec<CoverageReason>,
    pub missing_parameters: Vec<String>,
    /// Active people and people whose status is unknown.
    pub in_scope: u32,
    pub complete: u32,
    pub missing_email: u32,
    pub undecided: u32,
    pub inactive: u32,
    pub people: Vec<PersonResult>,
}

/// The latest record of each person ID, in ID order.
fn latest_people_by_id(people: &[Person]) -> BTreeMap<&str, &Person> {
    let mut latest = BTreeMap::new();
    for person in people {
        latest.insert(person.id.as_str(), person);
    }
    latest
}

fn has_email(person: &Person) -> bool {
    person
        .email
        .as_deref()
        .is_some_and(|email| !email.trim().is_empty())
}

/// Evaluates one person in exact standing precedence. Only the exact `ACTIVE` and `INACTIVE`
/// values decide; anything else stays undecided, so an unknown status never passes.
fn standing(person: &Person) -> (RosterStanding, String) {
    match person.status.as_deref() {
        Some("INACTIVE") => (
            RosterStanding::OutOfScope,
            "Out of scope: the person is inactive in Personio.".to_owned(),
        ),
        Some("ACTIVE") if has_email(person) => (
            RosterStanding::Complete,
            "Active, with an email recorded.".to_owned(),
        ),
        Some("ACTIVE") => (
            RosterStanding::MissingEmail,
            "Active, with no email recorded.".to_owned(),
        ),
        Some(other) => (
            RosterStanding::StatusUnknown,
            format!(
                "Undecided: Personio reports the status {other}, which this check does not decide on."
            ),
        ),
        None => (
            RosterStanding::StatusUnknown,
            "Undecided: Personio reported no status for the person.".to_owned(),
        ),
    }
}

fn coverage(inputs: &Inputs) -> Coverage {
    let mut coverage = Coverage::complete();
    if let Some(error) = inputs.people_error {
        coverage = coverage.and(!inputs.people.is_empty(), coverage_reason(error));
    }
    if let Some(error) = inputs.employments_error {
        coverage = coverage.and(true, coverage_reason(error));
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
            "The Personio client secret file could not be read on the server, is not a regular file, exceeds 64 KiB, or holds no usable secret."
                .to_owned()
        }
        SourceError::Authentication => {
            "Personio rejected the API credential's client ID or secret.".to_owned()
        }
        SourceError::PermissionDenied => format!(
            "Personio denied the people listing because the API credential lacks the {PERSONS_PERMISSION} scope."
        ),
        SourceError::RateLimited => {
            "Personio rate limited API requests before the people listing completed.".to_owned()
        }
        SourceError::PaginationGap => {
            "The Personio people listing stopped before all people were read.".to_owned()
        }
        SourceError::Unavailable => "Personio was unavailable while listing people.".to_owned(),
        SourceError::InvalidResponse => {
            "Personio returned a malformed or invalid people listing.".to_owned()
        }
        SourceError::ResponseTooLarge => format!(
            "Personio returned a people listing, but {}.",
            open_compliance_core::connector_response_limit::RESPONSE_TOO_LARGE_PHRASE
        ),
    }
}

pub(crate) fn primary_source_error(inputs: &Inputs) -> Option<SourceError> {
    inputs.people_error.or(inputs.employments_error)
}

/// The reason a run gives when the people were listed and their employments were not all read.
fn employments_error_reason(error: SourceError) -> String {
    let why = match error {
        SourceError::PermissionDenied => "the API credential may not read employments",
        SourceError::RateLimited => "Personio rate limited the requests",
        SourceError::InvalidResponse => "Personio returned an employment this check cannot read",
        SourceError::ResponseTooLarge => "an employment listing was too large",
        _ => "Personio stopped answering before the last person",
    };
    format!(
        "The people were listed, but their employments were not all read ({why}), so start and end dates are not known and no people roster was published."
    )
}

/// The status the shared roster records for one person, from the person's own status and the
/// status of their latest employment. Only the exact values Personio documents are mapped, and
/// a person Personio calls inactive is always a leaver:
///
/// - person `INACTIVE`: leaver, whatever the employment says;
/// - person `ACTIVE`: active, also on leave or with a next employment still in onboarding; but
///   "other" when the latest employment is `INACTIVE`, because the two disagree;
/// - no usable person status: the employment decides (`ACTIVE` and `LEAVE` active, `ONBOARDING`
///   not started, `INACTIVE` leaver); anything else is "other".
fn roster_status(person: &Person) -> (hr_roster::Status, String) {
    let own = person.status.as_deref();
    let employment = person.employment_status.as_deref();
    let status = match (own, employment) {
        (Some("INACTIVE"), _) => hr_roster::Status::Leaver,
        (Some("ACTIVE"), Some("INACTIVE")) => hr_roster::Status::Other,
        (Some("ACTIVE"), None | Some("ACTIVE" | "LEAVE" | "ONBOARDING")) => {
            hr_roster::Status::Active
        }
        (Some("ACTIVE"), Some(_)) => hr_roster::Status::Other,
        (_, Some("ACTIVE" | "LEAVE")) => hr_roster::Status::Active,
        (_, Some("ONBOARDING")) => hr_roster::Status::NotStarted,
        (_, Some("INACTIVE")) => hr_roster::Status::Leaver,
        _ => hr_roster::Status::Other,
    };
    let source_status = match (own, employment) {
        (Some(own), Some(employment)) if own != employment => {
            format!("{own} (employment {employment})")
        }
        (Some(raw), _) | (None, Some(raw)) => raw.to_owned(),
        (None, None) => String::new(),
    };
    (status, source_status)
}

/// Projects `inputs` into the shared people roster the leaver and account-linking tests of
/// other connectors read. Complete only when the people listing and every person's employments
/// were read without error and at least one person came back; otherwise it holds no people.
pub fn roster(inputs: &Inputs) -> hr_roster::Roster {
    let complete = inputs.people_error.is_none()
        && inputs.employments_error.is_none()
        && !inputs.people.is_empty();
    let people = if complete {
        latest_people_by_id(&inputs.people)
            .values()
            .map(|person| {
                let (status, source_status) = roster_status(person);
                // A rehired person can carry the end of an earlier employment; it is not theirs now.
                let end_date = match (status, person.start_date, person.end_date) {
                    (
                        hr_roster::Status::Active | hr_roster::Status::NotStarted,
                        Some(start),
                        Some(end),
                    ) if end < start => None,
                    (_, _, end) => end,
                };
                hr_roster::Person {
                    id: person.id.clone(),
                    status,
                    source_status,
                    start_date: person.start_date,
                    end_date,
                    work_email: person.email.clone(),
                    manager_id: person.manager_id.clone(),
                    department: None,
                    title: None,
                    sources: Vec::new(),
                    country: None,
                    candidate_id: None,
                    screening: None,
                }
            })
            .collect()
    } else {
        Vec::new()
    };
    hr_roster::Roster {
        as_of: inputs.observed_at,
        complete,
        people,
        sources: Vec::new(),
        conflicts: Vec::new(),
    }
}

pub fn assess(inputs: &Inputs) -> RosterAssessment {
    let coverage = coverage(inputs);

    let mut people: Vec<PersonResult> = latest_people_by_id(&inputs.people)
        .values()
        .map(|person| {
            let (standing, reason) = standing(person);
            PersonResult {
                person_id: person.id.clone(),
                email: person.email.clone(),
                status: person.status.clone(),
                standing,
                outcome: standing.outcome(),
                reason,
            }
        })
        .collect();
    people.sort_by(|a, b| (&a.email, &a.person_id).cmp(&(&b.email, &b.person_id)));

    let counts = (|| {
        let complete = checked_count(&people, |p| p.standing == RosterStanding::Complete)?;
        let missing_email = checked_count(&people, |p| p.standing.failed())?;
        let undecided = checked_count(&people, |p| p.standing.undecided())?;
        let inactive = checked_count(&people, |p| p.standing == RosterStanding::OutOfScope)?;
        let in_scope = complete
            .checked_add(missing_email)?
            .checked_add(undecided)?;
        in_scope.checked_add(inactive)?;
        Some((in_scope, complete, missing_email, undecided, inactive))
    })();
    let overflow = counts.is_none();
    let (in_scope, complete, missing_email, undecided, inactive) =
        counts.unwrap_or((u32::MAX, 0, 0, u32::MAX, 0));

    let (outcome, reason) = if overflow {
        (
            Outcome::InsufficientEvidence,
            "People counts exceeded supported bounds.".to_owned(),
        )
    } else if missing_email > 0 {
        (
            Outcome::Failed,
            format!(
                "{missing_email} of {in_scope} people in scope are active with no email recorded."
            ),
        )
    } else if let Some(error) = inputs.people_error {
        (Outcome::InsufficientEvidence, source_error_reason(error))
    } else if let Some(error) = inputs.employments_error {
        (
            Outcome::InsufficientEvidence,
            employments_error_reason(error),
        )
    } else if coverage.state() != CoverageState::Complete {
        (
            Outcome::InsufficientEvidence,
            "Personio people coverage is incomplete.".to_owned(),
        )
    } else if undecided > 0 {
        (
            Outcome::InsufficientEvidence,
            format!(
                "{undecided} of {in_scope} people in scope have no status this check can decide on."
            ),
        )
    } else if complete == 0 {
        (
            Outcome::InsufficientEvidence,
            "No active person was found in Personio.".to_owned(),
        )
    } else {
        (
            Outcome::Passed,
            format!("All {complete} active people have an email recorded."),
        )
    };

    RosterAssessment {
        outcome,
        reason,
        coverage: coverage.state(),
        coverage_reasons: coverage.reasons().to_vec(),
        missing_parameters: inputs.parameters.missing(),
        in_scope,
        complete,
        missing_email,
        undecided,
        inactive,
        people,
    }
}

/// Whether the personio:persons:read scope was granted during the run.
pub(crate) fn persons_permission_granted(inputs: &Inputs) -> Option<bool> {
    match inputs.people_error {
        None if inputs.employments_error == Some(SourceError::PermissionDenied) => Some(false),
        None => Some(true),
        Some(SourceError::PermissionDenied) => Some(false),
        Some(_) => (!inputs.people.is_empty()).then_some(true),
    }
}

fn person_observation(person: &PersonResult, observed_at: DateTime<Utc>) -> Observation {
    Observation {
        key: format!("person-{}", person.person_id),
        label: format!(
            "Person {}",
            person.email.as_deref().unwrap_or(&person.person_id)
        ),
        detail: format!(
            "Status {}. {}",
            person.status.as_deref().unwrap_or("not reported"),
            person.reason,
        ),
        source: format!("{SOURCE}, person {}", person.person_id),
        observed_at,
    }
}

/// Compact summary of judged inputs for `personio.roster-complete@1`, bounded independently of
/// the number of people so portable check exports replay offline.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RosterJudged {
    /// Active people with an email recorded.
    complete: u32,
    /// Active people with no email recorded.
    failing: u32,
    /// People whose status this check cannot decide on.
    undecided: u32,
}

impl RosterJudged {
    fn of(inputs: &Inputs) -> Option<Self> {
        let mut judged = Self::default();
        for person in latest_people_by_id(&inputs.people).values() {
            match standing(person).0 {
                RosterStanding::Complete => judged.complete = judged.complete.checked_add(1)?,
                RosterStanding::MissingEmail => judged.failing = judged.failing.checked_add(1)?,
                RosterStanding::StatusUnknown => {
                    judged.undecided = judged.undecided.checked_add(1)?;
                }
                RosterStanding::OutOfScope => {}
            }
        }
        Some(judged)
    }

    fn consistent(&self) -> bool {
        self.complete
            .checked_add(self.failing)
            .and_then(|total| total.checked_add(self.undecided))
            .is_some()
    }

    fn outcome(&self) -> ContractOutcome {
        if self.failing > 0 {
            ContractOutcome::Failed
        } else if self.undecided > 0 || self.complete == 0 {
            ContractOutcome::InsufficientEvidence
        } else {
            ContractOutcome::Passed
        }
    }
}

fn judge_roster(judged: &Judged<'_>) -> Option<ContractOutcome> {
    if !judged.settings.conforms(ROSTER_PARAMETERS.parameters) {
        return None;
    }
    let inputs = serde_json::from_value::<RosterJudged>(judged.judged.clone())
        .ok()
        .filter(RosterJudged::consistent)?;
    Some(inputs.outcome())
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
    if let Some(error) = inputs.employments_error {
        facts.push(Observation {
            key: "employments-error".to_owned(),
            label: if error == SourceError::PermissionDenied {
                "Permission not granted".to_owned()
            } else {
                "Collection incomplete".to_owned()
            },
            detail: employments_error_reason(error),
            source: format!("{SOURCE} (GET /v2/persons/{{id}}/employments)"),
            observed_at: finished_at,
        });
    }
    if let Some(error) = inputs.people_error {
        facts.push(Observation {
            key: "collection-error".to_owned(),
            label: if error == SourceError::PermissionDenied {
                "Permission not granted".to_owned()
            } else {
                "Collection incomplete".to_owned()
            },
            detail: source_error_reason(error),
            source: if error == SourceError::SecretUnreadable {
                "Open Compliance Personio server configuration".to_owned()
            } else {
                format!("{SOURCE} (GET /v2/persons)")
            },
            observed_at: finished_at,
        });
    }
    facts
}

/// Builds the connector-contract [`CheckResult`] for `personio.roster-complete`,
/// trimming per-person observations only when needed so portable exports stay within
/// `portable::MAX_BYTES`.
pub fn roster_result(
    workspace: &str,
    inputs: &Inputs,
    assessment: &RosterAssessment,
    settings: &Settings,
    started_at: DateTime<Utc>,
) -> CheckResult {
    let finished_at = inputs.observed_at;
    let mut facts = vec![Observation {
        key: "people".to_owned(),
        label: "People in scope".to_owned(),
        detail: format!(
            "{} of {} people in scope are active with an email recorded; {} have none, {} undecided; {} inactive people are out of scope. {}",
            assessment.complete,
            assessment.in_scope,
            assessment.missing_email,
            assessment.undecided,
            assessment.inactive,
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
    let judged = RosterJudged::of(inputs)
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
    let mut listed: Vec<&PersonResult> = assessment
        .people
        .iter()
        .filter(|person| person.outcome.is_some())
        .collect();
    listed.sort_by_key(|person| {
        if person.standing.failed() {
            0
        } else if person.standing == RosterStanding::Complete {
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
                .map(|person| person_observation(person, finished_at)),
        );
        if kept < listed.len() {
            observations.push(Observation {
                key: "people-not-listed".to_owned(),
                label: "Not listed".to_owned(),
                detail: format!(
                    "{} more people in scope are counted above and not listed here; the run's receipt holds each of them.",
                    listed.len() - kept
                ),
                source: SOURCE.to_owned(),
                observed_at: finished_at,
            });
        }
        CheckResult::new(
            Collection {
                rule: ROSTER_RULE,
                target: Target {
                    id: inputs.scope_id.clone(),
                    name: format!("Personio {}", inputs.scope_id),
                },
                run: CollectionRun {
                    requested_scope: vec!["people".to_owned()],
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
                "Roster of {} people in scope in Personio.",
                assessment.in_scope
            ),
        )
        .with_judged(judged.clone())
        .with_settings(settings.clone())
        .with_blocking_settings(blocking_settings.iter().copied())
    };
    let result = fit_check(workspace, listed.len(), keeping);
    // A known missing email can fail the rule even when another person is undecided.
    if assessment.coverage != CoverageState::Complete
        || assessment.undecided != 0
        || assessment.missing_email as usize > crate::connector_contract::FAILING_RESOURCES_MAX
    {
        return result;
    }
    let mut resources = Vec::new();
    for person in listed.iter().filter(|person| person.standing.failed()) {
        let id = &person.person_id;
        if id.chars().any(char::is_control) {
            return result;
        }
        resources.push(crate::connector_contract::FailingResource::new(
            format!("employee/{id}"),
            id,
        ));
    }
    portable::without_unfit_resources(workspace, result.with_failing_resources(Some(resources)))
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

/// The stored receipt of one Personio run: all observed inputs (no token) and the roster
/// assessment. Replays offline to the exact same outcome.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = PersonioReceipt)]
pub struct Receipt {
    pub rule_version: String,
    pub inputs: Inputs,
    pub assessment: RosterAssessment,
}

impl Receipt {
    pub fn new(inputs: Inputs) -> Self {
        let assessment = assess(&inputs);
        Self {
            rule_version: ROSTER_RULE_VERSION.to_owned(),
            inputs,
            assessment,
        }
    }

    /// Replays the receipt offline from `self.inputs`. Returns `None` for any unrecognized rule
    /// version.
    pub fn replay(&self) -> Option<Outcome> {
        (self.rule_version == ROSTER_RULE_VERSION).then(|| assess(&self.inputs).outcome)
    }

    pub fn overall_outcome(&self) -> Outcome {
        self.assessment.outcome
    }
}
