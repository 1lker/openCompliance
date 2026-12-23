//! The Deel people roster completeness rule (`deel.roster-complete@1`) and common
//! `hr_roster::Roster` projection as pure functions of what one run read.
//!
//! Every run keeps its full [`Receipt`] (holding no API token and no personal PII) so both
//! [`Receipt::replay`] and `connector_contract::portable::verify` replay offline with no network
//! or database access.

use std::collections::BTreeMap;

use chrono::{DateTime, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::Failure;
use crate::{
    connector_contract::{
        CheckResult, Collection, CollectionRun, Coverage, CoverageReason, CoverageState,
        Observation, Outcome as ContractOutcome, Provider, RuleIdentity, Target,
        catalog::{CatalogRule, RuleVersion},
        health::{HealthChange, HealthState},
        portable, rebuilt_coverage,
    },
    hr_roster::{Person, Roster, Status},
};

/// Scopes required by `GET /rest/people` (`get-people.md`).
pub(crate) const PEOPLE_READ_SCOPE: &str = "people:read";
pub(crate) const WORKER_READ_SCOPE: &str = "worker:read";
/// Every scope the connector uses today.
pub const SCOPES: [&str; 2] = [PEOPLE_READ_SCOPE, WORKER_READ_SCOPE];

pub const TARGET_ID: &str = "deel";
pub const TARGET_NAME: &str = "Deel";

pub const RULE_ID: &str = "deel.roster-complete";
pub const RULE_VERSION: &str = "deel.roster-complete@1";
pub(crate) const SOURCE: &str = "Deel API";
pub const COLLECTOR_VERSION: &str = "deel-collector@1";

pub const RULE: RuleIdentity = RuleIdentity {
    id: RULE_ID,
    version: RULE_VERSION,
    provider: Provider::Deel,
    permissions: &SCOPES,
    check_prefix: "deel-roster-complete",
    record_addressed: true,
    title: "Deel people roster is complete and current",
    statement: "Every active person in Deel has a status, start date, and work email recorded, and the people listing was read in full.",
};

pub const CATALOG: CatalogRule = CatalogRule {
    rule: RULE,
    resource_scope: "The people of one Deel organization.",
    how_to_fix: "Record a valid status, start date, and work email in Deel for each listed person. When evidence is insufficient, use an Organization API token with the Read-only preset (people:read and worker:read), keep Hide personally identifiable information turned off so work emails remain visible, verify the organization has at least one visible person, and run the check again.",
    versions: &[RuleVersion {
        version: RULE_VERSION,
        checks: "Checks that every person in Deel has a recognized status, and every active person has a start date and work email. Lists every person across active, onboarding, offboarding, and inactive statuses from GET /rest/people using offset pagination, confirms no required fields were redacted or truncated, and publishes the people roster for downstream offboarding and account-linking tests.",
        passes_when: "The people listing was read in full with at least one person, every person has a recognized status, and every active person has a start date and work email recorded.",
        fails_when: "The people listing was read in full and at least one person has a missing or unrecognized status, or an active person is missing a start date or work email.",
        insufficient_when: "The Deel API token is unreadable or refused, lacks people:read or worker:read, has redacted or hidden required fields across the listing, hit rate limits or a pagination gap, returned an invalid or truncated listing, or returned zero people.",
        ..RuleVersion::BASE
    }],
};

/// Why the Deel people listing did not finish cleanly.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = DeelSourceError)]
pub enum SourceError {
    /// Deel refused the Organization API token (`401`).
    Authentication,
    /// The token lacks `people:read` or `worker:read` (`403`).
    ScopeDenied,
    /// Deel returned redaction sentinels or omitted required keys across the entire listing.
    FieldsRedacted,
    /// HTTP 429 persisted beyond the retry budget or run deadline.
    RateLimited,
    /// A later page failed, exceeded the page ceiling, or ended below `max(page.total_rows)`.
    PaginationGap,
    /// Network error, timeout, redirect, 404, or 5xx from Deel.
    Unavailable,
    /// Unreadable JSON body, malformed date, missing person `id`, repeated offset, or invalid
    /// pagination metadata.
    InvalidResponse,
    /// A Deel response exceeded the deployment's configured response size limit.
    ResponseTooLarge,
}

/// Maps a Deel API error to a contract [`CoverageReason`]. Refused tokens (`Authentication`) map
/// to `CredentialRefused`, never `MissingPermission`.
pub(crate) fn coverage_reason(error: SourceError) -> CoverageReason {
    match error {
        SourceError::ScopeDenied | SourceError::FieldsRedacted => CoverageReason::MissingPermission,
        SourceError::RateLimited => CoverageReason::RateLimit,
        SourceError::PaginationGap => CoverageReason::PaginationGap,
        SourceError::Authentication => CoverageReason::CredentialRefused,
        SourceError::Unavailable | SourceError::InvalidResponse | SourceError::ResponseTooLarge => {
            CoverageReason::SourceUnavailable
        }
    }
}

/// Derives connection health from one Deel run. Refused or unreadable tokens record
/// `HealthState::Revoked` with `reason: None` on any page; other errors record `Degraded`.
pub fn run_health(inputs: &Inputs, failure: Option<Failure>) -> HealthChange {
    if failure.is_some() {
        return HealthChange {
            state: HealthState::Revoked,
            reason: None,
        };
    }
    match inputs.people_error {
        Some(SourceError::Authentication) => HealthChange {
            state: HealthState::Revoked,
            reason: None,
        },
        Some(error) => HealthChange {
            state: HealthState::Degraded,
            reason: Some(coverage_reason(error)),
        },
        None => HealthChange {
            state: HealthState::Verified,
            reason: None,
        },
    }
}

/// One person as read from Deel, holding only roster fields (zero personal PII).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = DeelPerson)]
pub struct DeelPerson {
    pub id: String,
    #[schema(required = true)]
    pub hiring_status: Option<String>,
    #[schema(required = true)]
    pub person_status: Option<String>,
    #[schema(required = true)]
    pub start_date: Option<NaiveDate>,
    #[schema(required = true)]
    pub end_date: Option<NaiveDate>,
    #[schema(required = true)]
    pub work_email: Option<String>,
    #[schema(required = true)]
    pub manager_id: Option<String>,
    #[schema(required = true)]
    pub department: Option<String>,
    #[schema(required = true)]
    pub job_title: Option<String>,
}

/// Everything one run read from Deel. Stored in `deel_runs.receipt` for offline replay.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = DeelInputs)]
pub struct Inputs {
    pub observed_at: DateTime<Utc>,
    pub people: Vec<DeelPerson>,
    #[schema(required = true)]
    pub people_error: Option<SourceError>,
    /// Scopes Deel refused the token for (such as `"people:read"`, `"worker:read"`).
    pub missing_scopes: Vec<String>,
    /// Logical field groups redacted by sentinels or omitted across every person in the listing.
    #[serde(default)]
    pub redacted_fields: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = DeelOutcome)]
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

/// A required roster field missing or unrecognized on a Deel person record.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = DeelMissingField)]
pub enum MissingField {
    Status,
    StartDate,
    WorkEmail,
}

impl MissingField {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Status => "status",
            Self::StartDate => "start_date",
            Self::WorkEmail => "work_email",
        }
    }
}

/// Evaluation of one deduplicated Deel person.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = DeelPersonResult)]
pub struct PersonResult {
    pub id: String,
    pub status: Status,
    pub source_status: String,
    #[schema(required = true)]
    pub start_date: Option<NaiveDate>,
    #[schema(required = true)]
    pub end_date: Option<NaiveDate>,
    #[schema(required = true)]
    pub work_email: Option<String>,
    pub missing_fields: Vec<MissingField>,
}

/// Assessment stored in the receipt and returned on the connection view.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = DeelAssessment)]
pub struct Assessment {
    pub outcome: Outcome,
    pub coverage: CoverageState,
    pub coverage_reasons: Vec<CoverageReason>,
    pub roster_complete: bool,
    pub total_people: u32,
    pub active: u32,
    pub leavers: u32,
    pub not_started: u32,
    pub other: u32,
    pub people_with_missing_fields: u32,
    pub leavers_without_end_date: u32,
    pub people: Vec<PersonResult>,
}

fn trimmed(value: &Option<String>) -> Option<String> {
    value
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

/// Maps Deel's primary `hiring_status` (falling back to `person_status` only when `hiring_status`
/// is absent or empty) to the shared [`Status`] and exact raw `source_status`.
pub(crate) fn map_status(
    hiring_status: Option<&str>,
    person_status: Option<&str>,
) -> (Status, String) {
    if let Some(raw) = hiring_status.map(str::trim).filter(|s| !s.is_empty()) {
        let lower = raw.to_ascii_lowercase();
        let status = match lower.as_str() {
            "active" | "onboarded" | "offboarding" => Status::Active,
            "pending_invite"
            | "draft"
            | "invited"
            | "onboarding"
            | "onboarding_at_risk"
            | "onboarding_overdue"
            | "in_review"
            | "quote_requires_changes" => Status::NotStarted,
            "inactive" | "terminated" => Status::Leaver,
            _ => Status::Other,
        };
        return (status, raw.to_owned());
    }

    if let Some(raw) = person_status.map(str::trim).filter(|s| !s.is_empty()) {
        let lower = raw.to_ascii_lowercase();
        let status = match lower.as_str() {
            "active" => Status::Active,
            "not_started" => Status::NotStarted,
            "inactive" => Status::Leaver,
            _ => Status::Other,
        };
        return (status, raw.to_owned());
    }

    (Status::Other, String::new())
}

/// Rehire guard: for an active or not-started person, ignore a stale `end_date` earlier than
/// `start_date` so rehired people never pollute `hr_roster::Roster::joiners_and_leavers`.
pub(crate) fn effective_end_date(
    status: Status,
    start_date: Option<NaiveDate>,
    end_date: Option<NaiveDate>,
) -> Option<NaiveDate> {
    match (status, start_date, end_date) {
        (Status::Active | Status::NotStarted, Some(start), Some(end)) if end < start => None,
        (_, _, end) => end,
    }
}

/// One record per ID, last occurrence winning (so a person served twice across offset pages counts
/// once). Returned deterministically ordered by ID.
pub(crate) fn latest_by_id<T>(items: &[T], id: impl Fn(&T) -> &str) -> Vec<&T> {
    let mut latest = BTreeMap::new();
    for item in items {
        latest.insert(id(item), item);
    }
    latest.into_values().collect()
}

fn checked_inc(counter: &mut u32) {
    *counter = counter.checked_add(1).unwrap_or(u32::MAX);
}

/// Projects `inputs` into the shared [`Roster`] consumed by downstream people tests.
/// Complete ONLY when the people listing finished without error AND returned at least one person;
/// incomplete or empty listings record `complete = false` with an empty `people` list.
pub fn roster(inputs: &Inputs) -> Roster {
    if inputs.people_error.is_some() {
        return Roster {
            as_of: inputs.observed_at,
            complete: false,
            people: Vec::new(),
            sources: Vec::new(),
            conflicts: Vec::new(),
        };
    }
    let deduplicated = latest_by_id(&inputs.people, |person| &person.id);
    if deduplicated.is_empty() {
        return Roster {
            as_of: inputs.observed_at,
            complete: false,
            people: Vec::new(),
            sources: Vec::new(),
            conflicts: Vec::new(),
        };
    }
    let mut people: Vec<Person> = deduplicated
        .into_iter()
        .map(|person| {
            let (status, source_status) = map_status(
                person.hiring_status.as_deref(),
                person.person_status.as_deref(),
            );
            let end_date = effective_end_date(status, person.start_date, person.end_date);
            Person {
                id: person.id.clone(),
                status,
                source_status,
                start_date: person.start_date,
                end_date,
                work_email: trimmed(&person.work_email),
                manager_id: trimmed(&person.manager_id),
                department: trimmed(&person.department),
                title: trimmed(&person.job_title),
                sources: Vec::new(),
                country: None,
                candidate_id: None,
                screening: None,
            }
        })
        .collect();
    people.sort_by(|a, b| (&a.work_email, &a.id).cmp(&(&b.work_email, &b.id)));
    Roster {
        as_of: inputs.observed_at,
        complete: true,
        people,
        sources: Vec::new(),
        conflicts: Vec::new(),
    }
}

/// Evaluates `deel.roster-complete@1` purely from `inputs`.
pub fn assess(inputs: &Inputs) -> Assessment {
    if let Some(error) = inputs.people_error {
        let coverage = Coverage::interrupted(!inputs.people.is_empty(), coverage_reason(error));
        return Assessment {
            outcome: Outcome::InsufficientEvidence,
            coverage: coverage.state(),
            coverage_reasons: coverage.reasons().to_vec(),
            roster_complete: false,
            total_people: 0,
            active: 0,
            leavers: 0,
            not_started: 0,
            other: 0,
            people_with_missing_fields: 0,
            leavers_without_end_date: 0,
            people: Vec::new(),
        };
    }

    let deduplicated = latest_by_id(&inputs.people, |person| &person.id);
    if deduplicated.is_empty() {
        let coverage = Coverage::complete();
        return Assessment {
            outcome: Outcome::InsufficientEvidence,
            coverage: coverage.state(),
            coverage_reasons: coverage.reasons().to_vec(),
            roster_complete: false,
            total_people: 0,
            active: 0,
            leavers: 0,
            not_started: 0,
            other: 0,
            people_with_missing_fields: 0,
            leavers_without_end_date: 0,
            people: Vec::new(),
        };
    }

    let mut active = 0u32;
    let mut leavers = 0u32;
    let mut not_started = 0u32;
    let mut other = 0u32;
    let mut people_with_missing_fields = 0u32;
    let mut leavers_without_end_date = 0u32;
    let mut people = Vec::with_capacity(deduplicated.len());

    for person in deduplicated {
        let (status, source_status) = map_status(
            person.hiring_status.as_deref(),
            person.person_status.as_deref(),
        );
        let start_date = person.start_date;
        let end_date = effective_end_date(status, start_date, person.end_date);
        let work_email = trimmed(&person.work_email);
        let mut missing_fields = Vec::new();
        match status {
            Status::Active => {
                checked_inc(&mut active);
                if start_date.is_none() {
                    missing_fields.push(MissingField::StartDate);
                }
                if work_email.is_none() {
                    missing_fields.push(MissingField::WorkEmail);
                }
            }
            Status::Leaver => {
                checked_inc(&mut leavers);
                if end_date.is_none() {
                    checked_inc(&mut leavers_without_end_date);
                }
            }
            Status::NotStarted => {
                checked_inc(&mut not_started);
            }
            Status::Other => {
                checked_inc(&mut other);
                missing_fields.push(MissingField::Status);
            }
        }
        if !missing_fields.is_empty() {
            checked_inc(&mut people_with_missing_fields);
        }
        people.push(PersonResult {
            id: person.id.clone(),
            status,
            source_status,
            start_date,
            end_date,
            work_email,
            missing_fields,
        });
    }

    people.sort_by(|a, b| {
        (a.missing_fields.is_empty(), &a.work_email, &a.id).cmp(&(
            b.missing_fields.is_empty(),
            &b.work_email,
            &b.id,
        ))
    });

    let total_people = u32::try_from(people.len()).unwrap_or(u32::MAX);
    let outcome = if people_with_missing_fields > 0 {
        Outcome::Failed
    } else {
        Outcome::Passed
    };
    let coverage = Coverage::complete();

    Assessment {
        outcome,
        coverage: coverage.state(),
        coverage_reasons: coverage.reasons().to_vec(),
        roster_complete: true,
        total_people,
        active,
        leavers,
        not_started,
        other,
        people_with_missing_fields,
        leavers_without_end_date,
        people,
    }
}

/// Whether the run's people listing was allowed under `people:read` and `worker:read`.
pub fn granted(inputs: &Inputs) -> [(&'static str, Option<bool>); 2] {
    let state = match inputs.people_error {
        None | Some(SourceError::FieldsRedacted) => Some(true),
        Some(SourceError::ScopeDenied) => Some(false),
        Some(_) => (!inputs.people.is_empty()).then_some(true),
    };
    [(PEOPLE_READ_SCOPE, state), (WORKER_READ_SCOPE, state)]
}

fn day(value: NaiveDate) -> String {
    value.format("%-d %b %Y").to_string()
}

fn error_detail(error: SourceError) -> &'static str {
    match error {
        SourceError::Authentication => {
            "Deel refused the Organization API token, so people could not be read."
        }
        SourceError::ScopeDenied => {
            "Deel refused GET /rest/people: grant an Organization token with people:read and worker:read (Read-only preset)."
        }
        SourceError::FieldsRedacted => {
            "Deel redacted or omitted required roster fields across the people listing, so the roster is incomplete."
        }
        SourceError::RateLimited => {
            "Deel returned HTTP 429 beyond the retry budget, so people could not be read in full."
        }
        SourceError::PaginationGap => {
            "The Deel people listing stopped before its final page, exceeded the page limit, or returned fewer distinct people than page.total_rows."
        }
        SourceError::Unavailable => {
            "Deel could not be reached or returned an error status, so people could not be read."
        }
        SourceError::InvalidResponse => {
            "Deel returned an unreadable or invalid people listing response."
        }
        SourceError::ResponseTooLarge => {
            open_compliance_core::connector_response_limit::RESPONSE_TOO_LARGE_REASON
        }
    }
}

fn person_observation(person: &PersonResult, observed_at: DateTime<Utc>) -> Observation {
    let identity = person
        .work_email
        .as_deref()
        .unwrap_or("Person with no work email");
    let start = person
        .start_date
        .map(day)
        .unwrap_or_else(|| "none".to_owned());
    let end = person
        .end_date
        .map(day)
        .unwrap_or_else(|| "none".to_owned());
    let email = person.work_email.as_deref().unwrap_or("none");

    let (label, detail) = if !person.missing_fields.is_empty() {
        let missing = person
            .missing_fields
            .iter()
            .map(|field| field.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        let status_note = if person.status == Status::Other {
            if person.source_status.is_empty() {
                " Status is missing.".to_owned()
            } else {
                format!(
                    " Status '{}' is not a recognized Deel hiring or person status.",
                    person.source_status
                )
            }
        } else {
            String::new()
        };
        (
            format!("Missing required fields: {missing}"),
            format!(
                "{identity} (status: {}; start date: {start}; end date: {end}; work email: {email}) is missing required fields: {missing}.{status_note}",
                if person.source_status.is_empty() {
                    "missing"
                } else {
                    person.source_status.as_str()
                }
            ),
        )
    } else if person.status == Status::Leaver {
        let end_note = match person.end_date {
            Some(date) => format!("end date {}", day(date)),
            None => "no end date recorded".to_owned(),
        };
        (
            "Leaver".to_owned(),
            format!(
                "{identity} is recorded as {} ({end_note}; start date: {start}; work email: {email}).",
                person.source_status
            ),
        )
    } else if person.status == Status::NotStarted {
        (
            "Not started".to_owned(),
            format!(
                "{identity} is recorded as {} (start date: {start}; work email: {email}).",
                person.source_status
            ),
        )
    } else {
        (
            "Complete".to_owned(),
            format!(
                "{identity} is {} (start date: {start}; end date: {end}; work email: {email}).",
                person.source_status
            ),
        )
    };

    Observation {
        key: format!("person-{}", person.id),
        label,
        detail,
        source: format!("{SOURCE}, person {}", person.id),
        observed_at,
    }
}

/// Builds the portable [`CheckResult`] for one Deel run, binary-searching listed people
/// observations so the exported check always fits within `portable::MAX_BYTES` (64 KiB).
pub fn result(
    workspace: &str,
    inputs: &Inputs,
    assessment: &Assessment,
    started_at: DateTime<Utc>,
) -> CheckResult {
    let finished_at = inputs.observed_at;

    let summary_detail = if let Some(error) = inputs.people_error {
        error_detail(error).to_owned()
    } else if !assessment.roster_complete {
        "Deel returned 0 people. An empty people listing cannot confirm that the people roster is complete and current."
            .to_owned()
    } else {
        let mut detail = format!(
            "Deel returned {} people ({} active, {} leavers, {} not started, {} other). People with missing required fields: {}.",
            assessment.total_people,
            assessment.active,
            assessment.leavers,
            assessment.not_started,
            assessment.other,
            assessment.people_with_missing_fields,
        );
        if assessment.leavers_without_end_date > 0 {
            detail.push_str(&format!(
                " Leavers with no end date recorded: {}.",
                assessment.leavers_without_end_date
            ));
        }
        detail
    };

    let mut facts = vec![Observation {
        key: "summary".to_owned(),
        label: "Deel people roster".to_owned(),
        detail: summary_detail,
        source: SOURCE.to_owned(),
        observed_at: finished_at,
    }];

    if let Some(error) = inputs.people_error {
        facts.push(Observation {
            key: "evidence-gap-people".to_owned(),
            label: "Evidence gap".to_owned(),
            detail: error_detail(error).to_owned(),
            source: SOURCE.to_owned(),
            observed_at: finished_at,
        });
    }

    for scope in &inputs.missing_scopes {
        facts.push(Observation {
            key: format!("scope-{scope}"),
            label: "Scope not granted".to_owned(),
            detail: format!("Deel refused the people listing that requires the {scope} scope."),
            source: SOURCE.to_owned(),
            observed_at: finished_at,
        });
    }

    if !inputs.redacted_fields.is_empty() {
        facts.push(Observation {
            key: "redacted-fields".to_owned(),
            label: "Redacted or hidden fields".to_owned(),
            detail: format!(
                "Deel redacted or omitted required roster fields across the people listing: {}. Check the token scopes and keep Hide personally identifiable information turned off.",
                inputs.redacted_fields.join(", ")
            ),
            source: SOURCE.to_owned(),
            observed_at: finished_at,
        });
    }

    let mut listed: Vec<&PersonResult> = assessment.people.iter().collect();
    listed.sort_by(|a, b| {
        let rank = |person: &PersonResult| -> u8 {
            if !person.missing_fields.is_empty() {
                0
            } else if person.status == Status::Leaver {
                1
            } else {
                2
            }
        };
        (rank(a), &a.work_email, &a.id).cmp(&(rank(b), &b.work_email, &b.id))
    });

    let description = if inputs.people_error.is_some() {
        "Deel people roster completeness could not be judged because the people listing was not read in full."
            .to_owned()
    } else if !assessment.roster_complete {
        "Deel people roster completeness could not be judged because Deel returned zero people."
            .to_owned()
    } else {
        format!(
            "Deel people roster completeness across {} people.",
            assessment.total_people
        )
    };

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
                    "{} more people are counted above and not listed here; the run's receipt holds each of them.",
                    listed.len() - kept
                ),
                source: SOURCE.to_owned(),
                observed_at: finished_at,
            });
        }
        CheckResult::new(
            Collection {
                rule: RULE,
                target: Target {
                    id: TARGET_ID.to_owned(),
                    name: TARGET_NAME.to_owned(),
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
            description.clone(),
        )
    };

    let finish = |result| {
        let failures = listed
            .iter()
            .filter(|p| !p.missing_fields.is_empty())
            .map(|p| (p.id.as_str(), p.work_email.as_deref()));
        crate::with_failures(workspace, result, "person", failures)
    };
    let whole = keeping(listed.len());
    if listed.is_empty() || portable::fits(workspace, &whole) {
        return finish(whole);
    }
    let (mut fitting, mut over) = (0, listed.len());
    while over - fitting > 1 {
        let middle = fitting + (over - fitting) / 2;
        if portable::fits(workspace, &keeping(middle)) {
            fitting = middle;
        } else {
            over = middle;
        }
    }
    finish(keeping(fitting))
}

/// Stored record of one Deel run: rule version, full inputs (no API token, no personal PII), and
/// full assessment. Replays offline without network or database access.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = DeelReceipt)]
pub struct Receipt {
    pub rule_version: String,
    pub inputs: Inputs,
    pub assessment: Assessment,
}

impl Receipt {
    pub fn new(inputs: Inputs) -> Self {
        let assessment = assess(&inputs);
        Self {
            rule_version: RULE_VERSION.to_owned(),
            inputs,
            assessment,
        }
    }

    /// Replays the stored receipt offline; returns `None` if `rule_version` is unknown.
    pub fn replay(&self) -> Option<Outcome> {
        (self.rule_version == RULE_VERSION).then(|| assess(&self.inputs).outcome)
    }
}
