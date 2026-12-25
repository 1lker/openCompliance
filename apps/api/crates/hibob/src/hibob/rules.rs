//! HiBob people roster check (`hibob.roster-complete@1`), implemented as pure functions of
//! what one run observed.
//!
//! A stored receipt holds every observed person's ID, work email, lifecycle status, start date
//! and termination date (never a name or the service user's token) and replays offline to the
//! exact same outcome. Recorded checks carry compact judged inputs so portable connector-check
//! exports replay offline and reject tampering.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::client::PEOPLE_PATH;
use crate::{
    connector_contract::{
        CheckResult, Collection, CollectionRun, Coverage, CoverageReason, CoverageState,
        Observation, Outcome as ContractOutcome, Provider, RuleIdentity, Target,
        catalog::{CatalogRule, RuleVersion},
        checked_count,
        portable::{self, Judge, Judged},
        rebuilt_coverage,
    },
    hr_roster,
    test_settings::{
        self, Control, Kind, Parameter, ParameterInput, RuleParameterInput, RuleParameters,
        Settings,
    },
};

/// A field of a person this connector reads besides the person's ID. HiBob grants each one
/// separately and leaves a field the service user may not see out of its answer without an error.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = HibobField)]
pub enum Field {
    Email,
    LifecycleStatus,
    StartDate,
    TerminationDate,
}

impl Field {
    pub const ALL: [Self; 4] = [
        Self::Email,
        Self::LifecycleStatus,
        Self::StartDate,
        Self::TerminationDate,
    ];

    /// The field's ID in the HiBob API, which is also the permission it needs.
    pub const fn id(self) -> &'static str {
        match self {
            Self::Email => "root.email",
            Self::LifecycleStatus => "internal.lifecycleStatus",
            Self::StartDate => "work.startDate",
            Self::TerminationDate => "internal.terminationDate",
        }
    }

    /// The field as a sentence names it.
    const fn name(self) -> &'static str {
        match self {
            Self::Email => "work email",
            Self::LifecycleStatus => "lifecycle status",
            Self::StartDate => "start date",
            Self::TerminationDate => "termination date",
        }
    }
}

/// Every field `hibob.roster-complete` needs the service user to view.
pub const PERMISSIONS: [&str; 4] = [
    Field::Email.id(),
    Field::LifecycleStatus.id(),
    Field::StartDate.id(),
    Field::TerminationDate.id(),
];

pub const ROSTER_RULE_VERSION: &str = "hibob.roster-complete@1";

pub const ROSTER_RULE: RuleIdentity = RuleIdentity {
    id: "hibob.roster-complete",
    version: ROSTER_RULE_VERSION,
    provider: Provider::Hibob,
    permissions: &PERMISSIONS,
    check_prefix: "hibob-roster-complete",
    record_addressed: true,
    title: "HiBob people roster is complete",
    statement: "Every active person in HiBob has a work email recorded, every person has a lifecycle status this check recognizes, and every person was read, people who left included.",
};

pub const RULES: [RuleIdentity; 1] = [ROSTER_RULE];

pub const ROSTER_CATALOG: CatalogRule = CatalogRule {
    rule: ROSTER_RULE,
    resource_scope: "The people of one HiBob company. People who left or have not started are counted and left out of scope.",
    how_to_fix: "For every person the check lists: open the person in HiBob and record their work email, or correct their lifecycle status. When evidence is insufficient, open the service user's permission group in HiBob: allow it to view Email, Lifecycle status, Start date and Termination date, and under Access data for remove the condition Lifecycle status equals Employed, so people who left are read too. Then run the check again.",
    versions: &[RuleVersion {
        version: ROSTER_RULE_VERSION,
        checks: "Reads the ID of every person from POST /v1/people/search, people who left included, then the work email, lifecycle status, start date and termination date of each of them, and publishes the people roster for the leaver and account-linking tests of other connectors. The search only reads. Never asks for names, pay, health, time off, documents, or any other field.",
        passes_when: "Every person was read with the four fields, at least one person is active, every active person has a work email recorded, no person has an unrecognized lifecycle status, and everyone an earlier run read still comes back, and at least one person who left was read or you confirmed that nobody has left yet.",
        fails_when: "Any active person has no work email recorded.",
        insufficient_when: "The token file is unreadable, HiBob refused the service user (401 or 403), requests were rate limited or failed, a listed person could not be read, HiBob showed no people or left out one of the four fields, no person is active, a person has an unrecognized lifecycle status, someone an earlier run read no longer comes back, or no person who left was read and you did not confirm that nobody has left yet.",
        ..RuleVersion::BASE
    }],
};

pub const CATALOG: [CatalogRule; 1] = [ROSTER_CATALOG];

pub(crate) const SOURCE: &str = "HiBob API";
pub(crate) const COLLECTOR_VERSION: &str = "hibob-collector@1";

pub const NO_ONE_LEFT: Parameter = Parameter {
    key: "no_one_left",
    label: "Nobody has left yet",
    description: "Whether you confirm that nobody in HiBob has left the company yet. HiBob hides people who left from a new service user, so until one is read or this is confirmed, the check cannot tell a company without leavers from missing access. Confirm it only after removing the condition Lifecycle status equals Employed in HiBob, which hides people on leave too. The confirmation does not count while someone an earlier run read no longer comes back.",
    kind: Kind::Label,
    default: None,
    valid_name: test_settings::valid_bool_label,
    name_hint: "true or false",
    ignore_case: true,
};

pub const ROSTER_PARAMETERS: RuleParameters = RuleParameters {
    rule_id: ROSTER_RULE.id,
    parameters: &[NO_ONE_LEFT],
};

pub const PARAMETER_INPUTS: &[RuleParameterInput] = &[RuleParameterInput {
    rule_id: ROSTER_RULE.id,
    key: NO_ONE_LEFT.key,
    input: ParameterInput {
        control: Control::Boolean,
        bounds: None,
        options: &[],
    },
}];

pub const PARAMETERS: [RuleParameters; 1] = [ROSTER_PARAMETERS];

pub const ROSTER_JUDGE: Judge = Judge {
    rule_id: ROSTER_RULE.id,
    rule_version: ROSTER_RULE.version,
    judge: judge_roster,
};

pub const JUDGES: [Judge; 1] = [ROSTER_JUDGE];

/// Why the HiBob people listing did not finish cleanly.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = HibobSourceError)]
pub enum SourceError {
    /// The local token file on the server could not be read, is not a regular file, exceeds the
    /// bounded size limit, or holds no usable token. HiBob was not contacted.
    SecretUnreadable,
    /// HiBob rejected the service user's ID or token (HTTP 401).
    Authentication,
    /// HiBob returned HTTP 403: the service user may not search people.
    PermissionDenied,
    /// HiBob returned HTTP 400: it does not take one of the fields the search names.
    RequestRejected,
    /// HiBob returned HTTP 429 and retries within the run deadline did not succeed.
    RateLimited,
    /// A later request failed, a listed person did not come back, or there were more people than
    /// one run reads.
    IncompleteListing,
    /// The API was unreachable, timed out, returned an unexpected status, or attempted a redirect.
    Unavailable,
    /// HiBob returned malformed JSON, an unexpected field type, a person without an ID, or a
    /// person nobody asked for.
    InvalidResponse,
    /// Response body was larger than the deployment's connector response size limit.
    ResponseTooLarge,
}

pub(crate) fn coverage_reason(error: SourceError) -> CoverageReason {
    match error {
        SourceError::PermissionDenied | SourceError::RequestRejected => {
            CoverageReason::MissingPermission
        }
        SourceError::RateLimited => CoverageReason::RateLimit,
        SourceError::IncompleteListing => CoverageReason::PaginationGap,
        SourceError::Authentication => CoverageReason::CredentialRefused,
        SourceError::SecretUnreadable
        | SourceError::Unavailable
        | SourceError::InvalidResponse
        | SourceError::ResponseTooLarge => CoverageReason::SourceUnavailable,
    }
}

/// What the operator set for the check.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = HibobRosterParameters)]
pub struct RosterParameters {
    /// Whether an operator confirmed that no one has left the company yet.
    pub no_one_left: bool,
}

impl RosterParameters {
    pub fn from_settings(settings: &Settings) -> Self {
        Self {
            no_one_left: test_settings::parse_bool_setting(settings, NO_ONE_LEFT.key) == Some(true),
        }
    }
}

/// One person captured from the people search: the ID and the four fields the roster needs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = HibobPerson)]
pub struct Person {
    pub id: String,
    /// Null when HiBob holds no work email for the person, or hid it.
    #[schema(required = true)]
    pub email: Option<String>,
    /// The lifecycle status as HiBob reports it (`hired`, `employed`, `terminated`, a kind of
    /// leave, or a value this check does not know). Null when HiBob holds none, or hid it.
    #[schema(required = true)]
    pub lifecycle_status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_date: Option<NaiveDate>,
    /// The termination date, when one is recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end_date: Option<NaiveDate>,
    /// The fields HiBob left out of its answer, because the service user may not view them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hidden: Vec<Field>,
}

/// Where a person stands in their time at the company, read from the lifecycle status.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Lifecycle {
    /// Has an accepted offer and has not started.
    Hired,
    /// Employed, also while on any kind of leave.
    Active,
    Terminated,
    /// No status, or one this check does not know.
    Unknown,
}

impl Person {
    /// HiBob writes the status in lower case for programs and as words on screen; letters alone
    /// make the two the same. Only the values HiBob documents decide.
    fn lifecycle(&self) -> Lifecycle {
        let letters: String = self
            .lifecycle_status
            .as_deref()
            .unwrap_or_default()
            .chars()
            .filter(char::is_ascii_alphabetic)
            .map(|letter| letter.to_ascii_lowercase())
            .collect();
        match letters.as_str() {
            "hired" => Lifecycle::Hired,
            "employed" | "leave" | "parentalleave" | "gardenleave" => Lifecycle::Active,
            "terminated" => Lifecycle::Terminated,
            _ => Lifecycle::Unknown,
        }
    }

    pub(crate) fn has_left(&self) -> bool {
        self.lifecycle() == Lifecycle::Terminated
    }

    /// Whether HiBob states a status other than having left. A status it hides says nothing.
    pub(crate) fn works_here(&self) -> bool {
        self.lifecycle_status.is_some() && !self.has_left()
    }

    /// Whether the roster needs this field of this person: everyone's lifecycle status, the
    /// email and start date of active people, and the termination date of people who left.
    fn needs(&self, field: Field) -> bool {
        match field {
            Field::LifecycleStatus => true,
            Field::Email | Field::StartDate => self.lifecycle() == Lifecycle::Active,
            Field::TerminationDate => self.lifecycle() == Lifecycle::Terminated,
        }
    }

    fn hides(&self, field: Field) -> bool {
        self.hidden.contains(&field)
    }
}

/// Everything one HiBob run observed, plus the operator parameters it ran with.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = HibobInputs)]
pub struct Inputs {
    pub scope_id: String,
    pub observed_at: DateTime<Utc>,
    pub parameters: RosterParameters,
    pub people: Vec<Person>,
    #[schema(required = true)]
    pub people_error: Option<SourceError>,
    /// The people an earlier run read who no longer come back, as they were last read
    /// ([`no_longer_shown`]).
    pub no_longer_shown: Vec<Person>,
}

/// The people in `expected` that `people` lacks. HiBob drops a person its permission group hides
/// without an error, so each of them may have left. Someone leaves the list only when they are
/// read again or their details are erased here ([`super::store::erase_person`]).
pub(crate) fn no_longer_shown(expected: &[Person], people: &[Person]) -> Vec<Person> {
    let shown = latest_people_by_id(people);
    latest_people_by_id(expected)
        .into_iter()
        .filter(|(id, _)| !shown.contains_key(id))
        .map(|(_, person)| person.clone())
        .collect()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = HibobOutcome)]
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

/// What `hibob.roster-complete` established for one person.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = HibobRosterStanding)]
pub enum RosterStanding {
    /// Active, with a work email recorded.
    Complete,
    /// Active, with no work email recorded.
    MissingEmail,
    /// Active, and HiBob did not show the work email.
    EmailHidden,
    /// HiBob showed no lifecycle status, or one this check does not know.
    StatusUnknown,
    /// Has not started yet.
    NotStarted,
    /// Left the company.
    Left,
}

impl RosterStanding {
    fn failed(self) -> bool {
        self == Self::MissingEmail
    }

    fn undecided(self) -> bool {
        matches!(self, Self::StatusUnknown | Self::EmailHidden)
    }

    fn outcome(self) -> Option<Outcome> {
        match self {
            Self::Complete => Some(Outcome::Passed),
            Self::MissingEmail => Some(Outcome::Failed),
            Self::StatusUnknown | Self::EmailHidden => Some(Outcome::InsufficientEvidence),
            Self::NotStarted | Self::Left => None,
        }
    }
}

/// Per-person receipt record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = HibobPersonResult)]
pub struct PersonResult {
    pub person_id: String,
    #[schema(required = true)]
    pub email: Option<String>,
    #[schema(required = true)]
    pub lifecycle_status: Option<String>,
    pub standing: RosterStanding,
    #[schema(required = true)]
    pub outcome: Option<Outcome>,
    pub reason: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = HibobRosterAssessment)]
pub struct RosterAssessment {
    pub outcome: Outcome,
    pub reason: String,
    pub coverage: CoverageState,
    pub coverage_reasons: Vec<CoverageReason>,
    /// The fields HiBob left out for people the roster needs them for.
    pub hidden_fields: Vec<Field>,
    /// Whether every person was read and none of them had left, and no confirmation that this is
    /// right counts. No people roster was published then.
    pub leavers_unconfirmed: bool,
    /// How many people an earlier run read no longer come back and may have left. The check does not
    /// pass then. While nobody who left is read, no people roster is published either. Otherwise the
    /// roster lists them with an unknown status.
    pub no_longer_shown: u32,
    /// Active people and people whose status is unknown.
    pub in_scope: u32,
    pub complete: u32,
    pub missing_email: u32,
    pub undecided: u32,
    /// People who have not started yet.
    pub not_started: u32,
    /// People who left.
    pub left: u32,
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

/// Evaluates one person. Only the lifecycle statuses HiBob documents decide; anything else stays
/// undecided, so an unknown status never passes.
fn standing(person: &Person) -> (RosterStanding, String) {
    match person.lifecycle() {
        Lifecycle::Terminated => (
            RosterStanding::Left,
            "Out of scope: the person left.".to_owned(),
        ),
        Lifecycle::Hired => (
            RosterStanding::NotStarted,
            "Out of scope: the person has not started yet.".to_owned(),
        ),
        Lifecycle::Active if has_email(person) => (
            RosterStanding::Complete,
            "Active, with a work email recorded.".to_owned(),
        ),
        Lifecycle::Active if person.hides(Field::Email) => (
            RosterStanding::EmailHidden,
            "Undecided: the service user may not view the person's work email.".to_owned(),
        ),
        Lifecycle::Active => (
            RosterStanding::MissingEmail,
            "Active, with no work email recorded.".to_owned(),
        ),
        Lifecycle::Unknown => (
            RosterStanding::StatusUnknown,
            match person.lifecycle_status.as_deref() {
                Some(other) => format!(
                    "Undecided: HiBob reports the lifecycle status {other}, which this check does not decide on."
                ),
                None if person.hides(Field::LifecycleStatus) => {
                    "Undecided: the service user may not view the person's lifecycle status."
                        .to_owned()
                }
                None => "Undecided: HiBob holds no lifecycle status for the person.".to_owned(),
            },
        ),
    }
}

/// The fields HiBob left out for at least one person the roster needs them for.
fn hidden_fields(inputs: &Inputs) -> Vec<Field> {
    Field::ALL
        .into_iter()
        .filter(|field| {
            inputs
                .people
                .iter()
                .any(|person| person.needs(*field) && person.hides(*field))
        })
        .collect()
}

/// Whether HiBob answered with no people at all. Every company has at least the person who set it
/// up, so the service user may not see anyone.
fn shows_nobody(inputs: &Inputs) -> bool {
    inputs.people_error.is_none() && inputs.people.is_empty()
}

fn coverage(inputs: &Inputs) -> Coverage {
    let mut coverage = Coverage::complete();
    if let Some(error) = inputs.people_error {
        coverage = coverage.and(!inputs.people.is_empty(), coverage_reason(error));
    }
    if shows_nobody(inputs) {
        coverage = coverage.and(false, CoverageReason::MissingPermission);
    }
    if !hidden_fields(inputs).is_empty() || may_have_left(inputs) > 0 {
        coverage = coverage.and(true, CoverageReason::MissingPermission);
    }
    coverage
}

fn source_error_reason(error: SourceError) -> String {
    match error {
        SourceError::SecretUnreadable => {
            "The HiBob token file could not be read on the server, is not a regular file, exceeds 64 KiB, or holds no usable token."
                .to_owned()
        }
        SourceError::Authentication => "HiBob rejected the service user's ID or token.".to_owned(),
        SourceError::PermissionDenied => {
            "HiBob does not let the service user search people. Add the service user to a permission group that may view people's data."
                .to_owned()
        }
        SourceError::RequestRejected => {
            "HiBob did not accept the search for people. One of the fields it names may not exist in your HiBob, or the service user may not use it: allow its permission group to view Email, Lifecycle status, Start date and Termination date."
                .to_owned()
        }
        SourceError::RateLimited => {
            "HiBob rate limited the requests before every person was read.".to_owned()
        }
        SourceError::IncompleteListing => {
            "HiBob stopped answering before every listed person was read.".to_owned()
        }
        SourceError::Unavailable => "HiBob was unavailable while listing people.".to_owned(),
        SourceError::InvalidResponse => {
            "HiBob returned a malformed or invalid people listing.".to_owned()
        }
        SourceError::ResponseTooLarge => format!(
            "HiBob returned a people listing, but {}.",
            open_compliance_core::connector_response_limit::RESPONSE_TOO_LARGE_PHRASE
        ),
    }
}

/// The reason a run gives when HiBob left out fields the roster needs.
fn hidden_fields_reason(fields: &[Field]) -> String {
    let names: Vec<&str> = fields.iter().map(|field| field.name()).collect();
    format!(
        "HiBob did not show the service user these fields: {}. Allow its permission group to view them. No people roster was published.",
        names.join(", ")
    )
}

/// The reason a run gives when HiBob showed no people at all.
const NOBODY_REASON: &str = "HiBob showed the service user no people. Add it to a permission group, and choose under Access data for whose data it may see. No people roster was published.";

/// The reason a run gives when it read nobody who left.
const NO_LEAVERS_REASON: &str = "HiBob showed no one who left. It hides people who left from a new service user: in the service user's permission group, open Access data for and remove the condition Lifecycle status equals Employed, which hides people on leave too. If nobody has left yet, confirm it in this test's settings after that. No people roster was published.";

/// The reason a run gives when people an earlier run read no longer come back.
fn no_longer_shown_reason(count: usize) -> String {
    let people = people_count(count);
    format!(
        "HiBob no longer shows {people} an earlier run read, and showed no one who left, so they may have left. In the service user's permission group, open Access data for and remove the condition Lifecycle status equals Employed, which hides people on leave too. If a record was deleted in HiBob, erase that person's details here from a data subject request. No people roster was published."
    )
}

/// The reason a run gives when people an earlier run read no longer come back while others who left
/// are shown.
fn still_missing_reason(inputs: &Inputs) -> String {
    let (taken, on_roster) = missing_undecided(inputs);
    let mut reason = Vec::new();
    if !on_roster.is_empty() {
        reason.push(format!(
            "HiBob no longer shows {} an earlier run read, so they may have left. The people roster lists them with an unknown status. In the service user's permission group, check under Access data for that it may see everyone. If a record was deleted in HiBob, erase that person's details here from a data subject request.",
            people_count(on_roster.len())
        ));
    }
    if !taken.is_empty() {
        let named: Vec<&str> = taken
            .iter()
            .take(REASON_NAMES)
            .map(|person| person.email.as_deref().unwrap_or(&person.id))
            .collect();
        let more = match taken.len() - named.len() {
            0 => String::new(),
            more => format!(" and {more} more"),
        };
        reason.push(format!(
            "HiBob no longer shows {} an earlier run read whose work email somebody else has now, so they may have left: {}{more}. Make sure that they left and that their accounts are closed or handed over, or that the record was a duplicate. Then erase the HR roster hibob here from a data subject request.",
            people_count(taken.len()),
            named.join(", "),
        ));
    }
    reason.join(" ")
}

/// How many people a reason names by email; the recorded check lists more of them.
const REASON_NAMES: usize = 3;

/// Why the run cannot rely on having seen everyone who left.
fn leavers_reason(inputs: &Inputs) -> String {
    match inputs.no_longer_shown.len() {
        0 => NO_LEAVERS_REASON.to_owned(),
        count => no_longer_shown_reason(count),
    }
}

/// Whether the run cannot tell a company nobody has left from a service user that may not see
/// the people who did. A hidden lifecycle status is a gap of its own, reported as one.
fn leavers_unconfirmed(inputs: &Inputs) -> bool {
    (!inputs.parameters.no_one_left || !inputs.no_longer_shown.is_empty())
        && inputs.people_error.is_none()
        && !inputs.people.is_empty()
        && !inputs.people.iter().any(|person| {
            person.lifecycle() == Lifecycle::Terminated || person.hides(Field::LifecycleStatus)
        })
}

/// Why the connection itself is not healthy after a run: what HiBob refused, did not finish, or
/// left out. `None` when every person was read with every field.
pub(crate) fn connection_gap(inputs: &Inputs) -> Option<(CoverageReason, String)> {
    if let Some(error) = inputs.people_error {
        return Some((coverage_reason(error), source_error_reason(error)));
    }
    if shows_nobody(inputs) {
        return Some((CoverageReason::MissingPermission, NOBODY_REASON.to_owned()));
    }
    let hidden = hidden_fields(inputs);
    (!hidden.is_empty()).then(|| {
        (
            CoverageReason::MissingPermission,
            hidden_fields_reason(&hidden),
        )
    })
}

fn work_email(person: &Person) -> Option<String> {
    person
        .email
        .as_deref()
        .map(|email| email.trim().to_ascii_lowercase())
        .filter(|email| !email.is_empty())
}

/// The people no longer shown, parted by whether somebody who is shown has their work email now. Such
/// an address is that person's, as after a duplicate record was deleted.
fn missing_by_address(inputs: &Inputs) -> (Vec<&Person>, Vec<&Person>) {
    let taken: BTreeSet<String> = inputs.people.iter().filter_map(work_email).collect();
    inputs
        .no_longer_shown
        .iter()
        .partition(|person| work_email(person).is_some_and(|email| taken.contains(&email)))
}

/// The people no longer shown whose account can still be theirs.
fn missing_with_account(inputs: &Inputs) -> Vec<&Person> {
    missing_by_address(inputs).1
}

/// Whether HiBob showed anybody who left, which proves that its default condition is gone.
fn shows_leavers(inputs: &Inputs) -> bool {
    inputs
        .people
        .iter()
        .any(|person| person.lifecycle() == Lifecycle::Terminated)
}

/// The people no longer shown who may have left without HiBob saying so, parted as
/// [`missing_by_address`] does: an address can be given to somebody else after its owner left. While
/// nobody who left is read, that is each of them. A leaver who is shown proves that the default
/// condition is gone; then someone last read as having left is settled, because only their record is
/// gone.
fn missing_undecided(inputs: &Inputs) -> (Vec<&Person>, Vec<&Person>) {
    let shows_leavers = shows_leavers(inputs);
    let (mut taken, mut others) = missing_by_address(inputs);
    for people in [&mut taken, &mut others] {
        people.retain(|person| !shows_leavers || person.lifecycle() != Lifecycle::Terminated);
    }
    (taken, others)
}

/// How many people no longer shown may have left without HiBob saying so.
fn may_have_left(inputs: &Inputs) -> usize {
    let (taken, others) = missing_undecided(inputs);
    taken.len() + others.len()
}

/// The people who left and for whom HiBob holds no termination date. A date it hides is a gap of its own.
fn left_without_date(inputs: &Inputs) -> Vec<&Person> {
    latest_people_by_id(&inputs.people)
        .into_values()
        .filter(|person| {
            person.has_left() && person.end_date.is_none() && !person.hides(Field::TerminationDate)
        })
        .collect()
}

/// `1 person` or `<count> people`.
fn people_count(count: usize) -> String {
    if count == 1 {
        "1 person".to_owned()
    } else {
        format!("{count} people")
    }
}

fn roster_person(
    person: &Person,
    status: hr_roster::Status,
    source_status: String,
) -> hr_roster::Person {
    // A rehired person can carry the end of an earlier employment; it is not theirs now.
    let end_date = match (status, person.start_date, person.end_date) {
        (hr_roster::Status::Active | hr_roster::Status::NotStarted, Some(start), Some(end))
            if end < start =>
        {
            None
        }
        (_, _, end) => end,
    };
    hr_roster::Person {
        id: person.id.clone(),
        status,
        source_status,
        start_date: person.start_date,
        end_date,
        work_email: person.email.clone(),
        manager_id: None,
        department: None,
        title: None,
        sources: Vec::new(),
        country: None,
        candidate_id: None,
        screening: None,
    }
}

/// Projects `inputs` into the shared people roster the leaver and account-linking tests of
/// other connectors read. Complete only when every person was read with every field the roster
/// needs and people who left are visible; otherwise it holds no people, because a roster without
/// its leavers would let an account of someone who left pass. For the same reason a person HiBob
/// no longer shows stays on it: as a leaver when last read as one, and otherwise with a status
/// nobody can map, so that those tests cannot pass over their account.
pub fn roster(inputs: &Inputs) -> hr_roster::Roster {
    let complete = connection_gap(inputs).is_none() && !leavers_unconfirmed(inputs);
    let people = if complete {
        let shown = latest_people_by_id(&inputs.people);
        let shown = shown.values().map(|person| {
            let status = match person.lifecycle() {
                Lifecycle::Hired => hr_roster::Status::NotStarted,
                Lifecycle::Active => hr_roster::Status::Active,
                Lifecycle::Terminated => hr_roster::Status::Leaver,
                Lifecycle::Unknown => hr_roster::Status::Other,
            };
            let source_status = person.lifecycle_status.clone().unwrap_or_default();
            roster_person(person, status, source_status)
        });
        let missing = missing_with_account(inputs).into_iter().map(|person| {
            let status = match person.lifecycle() {
                Lifecycle::Terminated => hr_roster::Status::Leaver,
                Lifecycle::Hired | Lifecycle::Active | Lifecycle::Unknown => {
                    hr_roster::Status::Other
                }
            };
            let source_status = format!(
                "no longer shown, last {}",
                person.lifecycle_status.as_deref().unwrap_or("not reported")
            );
            roster_person(person, status, source_status)
        });
        shown.chain(missing).collect()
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
    let hidden_fields = hidden_fields(inputs);
    let leavers_unconfirmed = leavers_unconfirmed(inputs);
    let may_have_left = may_have_left(inputs);

    let mut people: Vec<PersonResult> = latest_people_by_id(&inputs.people)
        .values()
        .map(|person| {
            let (standing, reason) = standing(person);
            PersonResult {
                person_id: person.id.clone(),
                email: person.email.clone(),
                lifecycle_status: person.lifecycle_status.clone(),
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
        let not_started = checked_count(&people, |p| p.standing == RosterStanding::NotStarted)?;
        let left = checked_count(&people, |p| p.standing == RosterStanding::Left)?;
        let in_scope = complete
            .checked_add(missing_email)?
            .checked_add(undecided)?;
        in_scope.checked_add(not_started)?.checked_add(left)?;
        Some((
            in_scope,
            complete,
            missing_email,
            undecided,
            not_started,
            left,
        ))
    })();
    let overflow = counts.is_none();
    let (in_scope, complete, missing_email, undecided, not_started, left) =
        counts.unwrap_or((u32::MAX, 0, 0, u32::MAX, 0, 0));

    let (outcome, reason) = if overflow {
        (
            Outcome::InsufficientEvidence,
            "People counts exceeded supported bounds.".to_owned(),
        )
    } else if missing_email > 0 {
        (
            Outcome::Failed,
            format!(
                "{missing_email} of {in_scope} people in scope are active with no work email recorded."
            ),
        )
    } else if let Some(error) = inputs.people_error {
        (Outcome::InsufficientEvidence, source_error_reason(error))
    } else if shows_nobody(inputs) {
        (Outcome::InsufficientEvidence, NOBODY_REASON.to_owned())
    } else if !hidden_fields.is_empty() {
        (
            Outcome::InsufficientEvidence,
            hidden_fields_reason(&hidden_fields),
        )
    } else if undecided > 0 {
        (
            Outcome::InsufficientEvidence,
            format!(
                "{undecided} of {in_scope} people in scope have no lifecycle status this check can decide on."
            ),
        )
    } else if complete == 0 {
        (
            Outcome::InsufficientEvidence,
            "No active person was found in HiBob.".to_owned(),
        )
    } else if leavers_unconfirmed {
        (Outcome::InsufficientEvidence, leavers_reason(inputs))
    } else if may_have_left > 0 {
        (Outcome::InsufficientEvidence, still_missing_reason(inputs))
    } else {
        (
            Outcome::Passed,
            format!("All {complete} active people have a work email recorded."),
        )
    };

    RosterAssessment {
        outcome,
        reason,
        coverage: coverage.state(),
        coverage_reasons: coverage.reasons().to_vec(),
        hidden_fields,
        leavers_unconfirmed,
        no_longer_shown: u32::try_from(may_have_left).unwrap_or(u32::MAX),
        in_scope,
        complete,
        missing_email,
        undecided,
        not_started,
        left,
        people,
    }
}

/// Whether the service user could view `field` during the run. `None` when nobody it is needed
/// for was read, so nothing says either way.
pub(crate) fn field_granted(inputs: &Inputs, field: Field) -> Option<bool> {
    if inputs.people_error == Some(SourceError::PermissionDenied) || shows_nobody(inputs) {
        return Some(false);
    }
    let mut needed = inputs
        .people
        .iter()
        .filter(|person| person.needs(field))
        .peekable();
    needed.peek()?;
    Some(needed.all(|person| !person.hides(field)))
}

fn person_observation(person: &PersonResult, observed_at: DateTime<Utc>) -> Observation {
    Observation {
        key: format!("person-{}", person.person_id),
        label: format!(
            "Person {}",
            person.email.as_deref().unwrap_or(&person.person_id)
        ),
        detail: format!(
            "Lifecycle status {}. {}",
            person.lifecycle_status.as_deref().unwrap_or("not reported"),
            person.reason,
        ),
        source: format!("{SOURCE}, person {}", person.person_id),
        observed_at,
    }
}

/// Compact summary of judged inputs for `hibob.roster-complete@1`, bounded independently of
/// the number of people so portable check exports replay offline.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RosterJudged {
    /// Active people with a work email recorded.
    complete: u32,
    /// Active people with no work email recorded.
    failing: u32,
    /// People whose lifecycle status or work email this check cannot decide on.
    undecided: u32,
    /// People who left.
    left: u32,
    /// People an earlier run read who no longer come back and may have left.
    no_longer_shown: u32,
}

impl RosterJudged {
    fn of(inputs: &Inputs) -> Option<Self> {
        let mut judged = Self {
            no_longer_shown: u32::try_from(may_have_left(inputs)).ok()?,
            ..Self::default()
        };
        for person in latest_people_by_id(&inputs.people).values() {
            let count = match standing(person).0 {
                RosterStanding::Complete => &mut judged.complete,
                RosterStanding::MissingEmail => &mut judged.failing,
                RosterStanding::StatusUnknown | RosterStanding::EmailHidden => {
                    &mut judged.undecided
                }
                RosterStanding::Left => &mut judged.left,
                RosterStanding::NotStarted => continue,
            };
            *count = count.checked_add(1)?;
        }
        Some(judged)
    }

    fn consistent(&self) -> bool {
        self.complete
            .checked_add(self.failing)
            .and_then(|total| total.checked_add(self.undecided))
            .and_then(|total| total.checked_add(self.left))
            .is_some()
    }

    fn outcome(&self, no_one_left: bool) -> ContractOutcome {
        if self.failing > 0 {
            ContractOutcome::Failed
        } else if self.undecided > 0
            || self.complete == 0
            || self.no_longer_shown > 0
            || (self.left == 0 && !no_one_left)
        {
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
    let parameters = RosterParameters::from_settings(&judged.settings);
    serde_json::from_value::<RosterJudged>(judged.judged.clone())
        .ok()
        .filter(RosterJudged::consistent)
        .map(|inputs| inputs.outcome(parameters.no_one_left))
}

/// How many people a recorded check names for one finding; the receipt holds all of them.
const PEOPLE_LISTED: usize = 20;

/// One observation for each of the first of `people`, and how many there are when some are left out.
fn people_observations(
    people: &[&Person],
    key: &str,
    detail: &str,
    finished_at: DateTime<Utc>,
) -> Vec<Observation> {
    let fact = |key: String, label: String, detail: String| Observation {
        key,
        label,
        detail,
        source: format!("{SOURCE} (POST {PEOPLE_PATH})"),
        observed_at: finished_at,
    };
    let mut facts: Vec<Observation> = people
        .iter()
        .take(PEOPLE_LISTED)
        .map(|person| {
            fact(
                format!("{key}-{}", person.id),
                format!("Person {}", person.email.as_deref().unwrap_or(&person.id)),
                format!("{detail} HiBob ID {}.", person.id),
            )
        })
        .collect();
    if people.len() > PEOPLE_LISTED {
        facts.push(fact(
            format!("{key}-not-listed"),
            "Not listed".to_owned(),
            format!(
                "The same goes for {} in all. {} of them are not listed here; the run's receipt holds each of them.",
                people_count(people.len()),
                people.len() - PEOPLE_LISTED
            ),
        ));
    }
    facts
}

fn error_observations(inputs: &Inputs, finished_at: DateTime<Utc>) -> Vec<Observation> {
    let mut facts = Vec::new();
    let hidden = hidden_fields(inputs);
    if shows_nobody(inputs) {
        facts.push(Observation {
            key: "nobody-shown".to_owned(),
            label: "Permission not granted".to_owned(),
            detail: NOBODY_REASON.to_owned(),
            source: format!("{SOURCE} (POST {PEOPLE_PATH})"),
            observed_at: finished_at,
        });
    }
    if !hidden.is_empty() {
        facts.push(Observation {
            key: "hidden-fields".to_owned(),
            label: "Permission not granted".to_owned(),
            detail: hidden_fields_reason(&hidden),
            source: format!("{SOURCE} (POST {PEOPLE_PATH})"),
            observed_at: finished_at,
        });
    }
    if leavers_unconfirmed(inputs) {
        facts.push(Observation {
            key: "leavers-not-shown".to_owned(),
            label: "Nobody who left was read".to_owned(),
            detail: leavers_reason(inputs),
            source: format!("{SOURCE} (POST {PEOPLE_PATH})"),
            observed_at: finished_at,
        });
    }
    let (_, others) = missing_undecided(inputs);
    facts.extend(people_observations(
        &others,
        "no-longer-shown",
        "HiBob no longer shows this person, whom an earlier run read.",
        finished_at,
    ));
    facts.extend(people_observations(
        &missing_by_address(inputs).0,
        "address-taken",
        "HiBob no longer shows this person, whom an earlier run read. Somebody it shows has their work email now, so the people roster leaves them out.",
        finished_at,
    ));
    facts.extend(people_observations(
        &left_without_date(inputs),
        "no-termination-date",
        "HiBob records that this person left, without a termination date.",
        finished_at,
    ));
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
                "Open Compliance HiBob server configuration".to_owned()
            } else {
                format!("{SOURCE} (POST {PEOPLE_PATH})")
            },
            observed_at: finished_at,
        });
    }
    facts
}

/// Builds the connector-contract [`CheckResult`] for `hibob.roster-complete`,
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
            "{} of {} people in scope are active with a work email recorded; {} have none, {} undecided. Out of scope: {} who left and {} who have not started. {}",
            assessment.complete,
            assessment.in_scope,
            assessment.missing_email,
            assessment.undecided,
            assessment.left,
            assessment.not_started,
            assessment.reason,
        ),
        source: SOURCE.to_owned(),
        observed_at: finished_at,
    }];
    facts.extend(error_observations(inputs, finished_at));
    let judged = RosterJudged::of(inputs)
        .and_then(|value| serde_json::to_value(value).ok())
        .unwrap_or_default();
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
                    name: format!("HiBob {}", inputs.scope_id),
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
                "Roster of {} people in scope in HiBob.",
                assessment.in_scope
            ),
        )
        .with_judged(judged.clone())
        .with_settings(settings.clone())
    };
    let result = portable::fit_check(workspace, listed.len(), keeping);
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

/// The stored receipt of one HiBob run: all observed inputs (no token) and the roster
/// assessment. Replays offline to the exact same outcome.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = HibobReceipt)]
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
