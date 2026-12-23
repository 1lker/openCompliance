//! The BambooHR people roster completeness rule (`bamboohr.roster-complete@1`) and common
//! `hr_roster::Roster` projection as pure functions of what one run read.
//!
//! Every run keeps its full [`Receipt`] (holding no secrets and no personal PII) so both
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

/// OAuth scope required to read `GET /api/v1/employees`.
pub(crate) const EMPLOYEE_SCOPE: &str = "employee";
/// Every scope the connector uses today.
pub const SCOPES: [&str; 1] = [EMPLOYEE_SCOPE];

pub const RULE_ID: &str = "bamboohr.roster-complete";
pub const RULE_VERSION: &str = "bamboohr.roster-complete@1";
pub(crate) const SOURCE: &str = "BambooHR API";
pub const COLLECTOR_VERSION: &str = "bamboohr-collector@1";

pub const RULE: RuleIdentity = RuleIdentity {
    id: RULE_ID,
    version: RULE_VERSION,
    provider: Provider::Bamboohr,
    permissions: &SCOPES,
    check_prefix: "bamboohr-roster-complete",
    record_addressed: true,
    title: "BambooHR people roster is complete and current",
    statement: "Every active person in BambooHR has a status, start date, and work email recorded, and the employee listing was read in full.",
};

pub const CATALOG: CatalogRule = CatalogRule {
    rule: RULE,
    resource_scope: "The employees of one BambooHR company.",
    how_to_fix: "Record a valid status, hire date, and work email in BambooHR for each listed person. When evidence is insufficient, grant the credential read access to the employee scope and every required employee field (status, hire date, termination date, work email, department, job title, and manager) using a dedicated view-only BambooHR user, verify the company has at least one visible employee, and run the check again.",
    versions: &[RuleVersion {
        version: RULE_VERSION,
        checks: "Checks that every employee in BambooHR has a recognized status, and every active employee has a start date and work email. Lists every active and inactive employee from GET /api/v1/employees using cursor pagination, confirms no required fields were restricted or truncated, and publishes the people roster for downstream offboarding and account-linking tests.",
        passes_when: "The employee listing was read in full with at least one employee, every person has a recognized status, and every active person has a hire date and work email recorded.",
        fails_when: "The employee listing was read in full and at least one person has a missing or unrecognized status, or an active person is missing a hire date or work email.",
        insufficient_when: "The BambooHR credential is unreadable or refused, lacks the employee scope, has restricted required employee fields, hit rate limits or a pagination gap, returned an invalid or truncated listing, or returned zero employees.",
        ..RuleVersion::BASE
    }],
};

/// Why the BambooHR employee listing did not finish cleanly.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = BamboohrSourceError)]
pub enum SourceError {
    /// BambooHR refused the API key or OAuth access token (`401`).
    Authentication,
    /// The credential lacks the `employee` scope or BambooHR access level (`403`).
    ScopeDenied,
    /// BambooHR hid one or more required employee fields in `_restrictedFields`.
    FieldsRedacted,
    /// HTTP 429 persisted beyond the retry budget or run deadline.
    RateLimited,
    /// A later page failed, exceeded the page ceiling, or ended below `max(meta.total)`.
    PaginationGap,
    /// Network error, timeout, redirect, 404, or 5xx from BambooHR.
    Unavailable,
    /// Unreadable JSON body, malformed date, missing `employeeId`, repeated cursor, or missing
    /// pagination metadata.
    InvalidResponse,
    /// A BambooHR response exceeded the deployment's configured response size limit.
    ResponseTooLarge,
}

/// Maps a BambooHR API error to a contract [`CoverageReason`]. Refused credentials
/// (`Authentication`) map to `CredentialRefused`, never `MissingPermission`.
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

/// Derives connection health from one BambooHR run. Refused or unreadable credentials record
/// `HealthState::Revoked` with `reason: None` on any page; other errors record `Degraded`.
pub fn run_health(inputs: &Inputs, failure: Option<Failure>) -> HealthChange {
    if failure.is_some() {
        return HealthChange {
            state: HealthState::Revoked,
            reason: None,
        };
    }
    match inputs.employees_error {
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

/// One employee as read from BambooHR, holding only roster fields (zero personal PII).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = BamboohrEmployee)]
pub struct Employee {
    pub id: String,
    #[schema(required = true)]
    pub status: Option<String>,
    #[schema(required = true)]
    pub hire_date: Option<NaiveDate>,
    #[schema(required = true)]
    pub termination_date: Option<NaiveDate>,
    #[schema(required = true)]
    pub work_email: Option<String>,
    #[schema(required = true)]
    pub department: Option<String>,
    #[schema(required = true)]
    pub job_title: Option<String>,
    #[schema(required = true)]
    pub manager_id: Option<String>,
}

/// Everything one run read from BambooHR. Stored in `bamboohr_runs.receipt` for offline replay.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = BamboohrInputs)]
pub struct Inputs {
    pub observed_at: DateTime<Utc>,
    pub employees: Vec<Employee>,
    #[schema(required = true)]
    pub employees_error: Option<SourceError>,
    /// Scopes BambooHR refused the credential for (such as `"employee"`).
    pub missing_scopes: Vec<String>,
    /// Watched employee field names reported in `_restrictedFields`.
    #[serde(default)]
    pub restricted_fields: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = BamboohrOutcome)]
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

/// A required roster field missing or unrecognized on a BambooHR person record.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = BamboohrMissingField)]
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

/// Evaluation of one deduplicated BambooHR employee.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = BamboohrPersonResult)]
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
#[schema(as = BamboohrAssessment)]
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

/// Maps BambooHR's employee `status` string to the shared [`Status`].
fn map_status(raw: Option<&str>) -> (Status, String) {
    let source = raw.map(str::trim).unwrap_or("");
    let status = if source.eq_ignore_ascii_case("active") {
        Status::Active
    } else if source.eq_ignore_ascii_case("inactive") {
        Status::Leaver
    } else {
        Status::Other
    };
    (status, source.to_owned())
}

/// Rehire guard: for an active employee, ignore a stale `terminationDate` earlier than `hireDate`
/// so rehired active employees never appear as leavers in `hr_roster::Roster::joiners_and_leavers`.
fn effective_end_date(
    status: Status,
    hire_date: Option<NaiveDate>,
    termination_date: Option<NaiveDate>,
) -> Option<NaiveDate> {
    match (status, hire_date, termination_date) {
        (Status::Active, Some(hire), Some(term)) if term < hire => None,
        (_, _, term) => term,
    }
}

/// One record per ID, last occurrence winning (so a person served twice across cursor pages counts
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
/// Complete ONLY when the employee listing finished without error AND returned at least one
/// employee; incomplete or empty listings record `complete = false` with an empty `people` list.
pub fn roster(inputs: &Inputs) -> Roster {
    if inputs.employees_error.is_some() {
        return Roster {
            as_of: inputs.observed_at,
            complete: false,
            people: Vec::new(),
            sources: Vec::new(),
            conflicts: Vec::new(),
        };
    }
    let deduplicated = latest_by_id(&inputs.employees, |employee| &employee.id);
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
        .map(|employee| {
            let (status, source_status) = map_status(employee.status.as_deref());
            let end_date =
                effective_end_date(status, employee.hire_date, employee.termination_date);
            Person {
                id: employee.id.clone(),
                status,
                source_status,
                start_date: employee.hire_date,
                end_date,
                work_email: trimmed(&employee.work_email),
                manager_id: trimmed(&employee.manager_id),
                department: trimmed(&employee.department),
                title: trimmed(&employee.job_title),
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

/// Evaluates `bamboohr.roster-complete@1` purely from `inputs`.
pub fn assess(inputs: &Inputs) -> Assessment {
    if let Some(error) = inputs.employees_error {
        let coverage = Coverage::interrupted(!inputs.employees.is_empty(), coverage_reason(error));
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

    let deduplicated = latest_by_id(&inputs.employees, |employee| &employee.id);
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

    for employee in deduplicated {
        let (status, source_status) = map_status(employee.status.as_deref());
        let start_date = employee.hire_date;
        let end_date = effective_end_date(status, start_date, employee.termination_date);
        let work_email = trimmed(&employee.work_email);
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
            id: employee.id.clone(),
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

/// Whether the run's employee listing was allowed under the `employee` scope.
pub fn granted(inputs: &Inputs) -> [(&'static str, Option<bool>); 1] {
    let state = match inputs.employees_error {
        None | Some(SourceError::FieldsRedacted) => Some(true),
        Some(SourceError::ScopeDenied) => Some(false),
        Some(_) => (!inputs.employees.is_empty()).then_some(true),
    };
    [(EMPLOYEE_SCOPE, state)]
}

fn day(value: NaiveDate) -> String {
    value.format("%-d %b %Y").to_string()
}

fn error_detail(error: SourceError) -> &'static str {
    match error {
        SourceError::Authentication => {
            "BambooHR refused the API key or OAuth access token, so employees could not be read."
        }
        SourceError::ScopeDenied => {
            "BambooHR refused GET /api/v1/employees: grant the employee scope and a view-only user access level."
        }
        SourceError::FieldsRedacted => {
            "BambooHR restricted one or more required employee fields in _restrictedFields, so the roster is incomplete."
        }
        SourceError::RateLimited => {
            "BambooHR returned HTTP 429 beyond the retry budget, so employees could not be read in full."
        }
        SourceError::PaginationGap => {
            "The BambooHR employee listing stopped before its final page, exceeded the page limit, or returned fewer employees than meta.total."
        }
        SourceError::Unavailable => {
            "BambooHR could not be reached or returned an error status, so employees could not be read."
        }
        SourceError::InvalidResponse => {
            "BambooHR returned an unreadable or invalid employee listing response."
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
        .unwrap_or("Employee with no work email");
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
                    " Status '{}' is not recognized as Active or Inactive.",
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
            Some(date) => format!("termination date {}", day(date)),
            None => "no termination date recorded".to_owned(),
        };
        (
            "Leaver".to_owned(),
            format!(
                "{identity} is recorded as Inactive ({end_note}; start date: {start}; work email: {email})."
            ),
        )
    } else {
        (
            "Complete".to_owned(),
            format!(
                "{identity} is Active (start date: {start}; end date: {end}; work email: {email})."
            ),
        )
    };

    Observation {
        key: format!("person-{}", person.id),
        label,
        detail,
        source: format!("{SOURCE}, employee {}", person.id),
        observed_at,
    }
}

/// Builds the portable [`CheckResult`] for one BambooHR run, binary-searching listed people
/// observations so the exported check always fits within `portable::MAX_BYTES` (64 KiB).
pub fn result(
    workspace: &str,
    target_id: &str,
    target_name: &str,
    inputs: &Inputs,
    assessment: &Assessment,
    started_at: DateTime<Utc>,
) -> CheckResult {
    let finished_at = inputs.observed_at;

    let summary_detail = if let Some(error) = inputs.employees_error {
        error_detail(error).to_owned()
    } else if !assessment.roster_complete {
        "BambooHR returned 0 employees. An empty employee listing cannot confirm that the people roster is complete and current."
            .to_owned()
    } else {
        let mut detail = format!(
            "BambooHR returned {} people ({} active, {} leavers, {} not started, {} other). People with missing required fields: {}.",
            assessment.total_people,
            assessment.active,
            assessment.leavers,
            assessment.not_started,
            assessment.other,
            assessment.people_with_missing_fields,
        );
        if assessment.leavers_without_end_date > 0 {
            detail.push_str(&format!(
                " Leavers with no termination date recorded: {}.",
                assessment.leavers_without_end_date
            ));
        }
        detail
    };

    let mut facts = vec![Observation {
        key: "summary".to_owned(),
        label: "BambooHR people roster".to_owned(),
        detail: summary_detail,
        source: SOURCE.to_owned(),
        observed_at: finished_at,
    }];

    if let Some(error) = inputs.employees_error {
        facts.push(Observation {
            key: "evidence-gap-employees".to_owned(),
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
            detail: format!(
                "BambooHR refused the employee listing that requires the {scope} scope."
            ),
            source: SOURCE.to_owned(),
            observed_at: finished_at,
        });
    }

    if !inputs.restricted_fields.is_empty() {
        facts.push(Observation {
            key: "restricted-fields".to_owned(),
            label: "Restricted employee fields".to_owned(),
            detail: format!(
                "BambooHR restricted required employee fields in _restrictedFields: {}. Grant the BambooHR user view access to these fields.",
                inputs.restricted_fields.join(", ")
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

    let description = if inputs.employees_error.is_some() {
        "BambooHR people roster completeness could not be judged because the employee listing was not read in full."
            .to_owned()
    } else if !assessment.roster_complete {
        "BambooHR people roster completeness could not be judged because BambooHR returned zero employees."
            .to_owned()
    } else {
        format!(
            "BambooHR people roster completeness across {} employees.",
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
                    id: target_id.to_owned(),
                    name: target_name.to_owned(),
                },
                run: CollectionRun {
                    requested_scope: vec!["employees".to_owned()],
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
        crate::with_failures(workspace, result, "employee", failures)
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

/// Stored record of one BambooHR run: rule version, full inputs (no secrets, no personal PII),
/// and full assessment. Replays offline without network or database access.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = BamboohrReceipt)]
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
