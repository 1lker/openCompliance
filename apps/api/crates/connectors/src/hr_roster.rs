//! The people roster of an HR system, in one shape for every HR connector and every test that
//! joins people with identity providers, devices, training or background checks.
//!
//! A roster read in part is never a roster: [`Roster::complete`] is false whenever a listing
//! stopped early or a field could not be read, and a test that reads such a roster records
//! insufficient evidence instead of deciding on the people it happened to see.
//!
//! Each HR connector records the roster of every run with [`record`], and a test of another
//! connector reads it with [`latest`], so it never reads an HR system directly and any later HR
//! connector serves it. When an operator chose an identity provider as the source of people,
//! [`latest`] reads that directory instead ([`crate::people_source`]).

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{LazyLock, RwLock},
};

use chrono::{DateTime, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, types::Json};
use utoipa::ToSchema;

use crate::{
    connector_contract::{Observation, Provider},
    people_list, people_source,
};

/// Where a person stands in the HR system, as each system's own status maps to it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = HrPersonStatus)]
pub enum Status {
    /// Employed and working.
    Active,
    /// Hired or accepted, not yet started.
    NotStarted,
    /// Employment ended.
    Leaver,
    /// A status the connector does not map; the person counts as neither active nor a leaver.
    Other,
}

/// Optional pre-employment screening summary populated directly from HRIS fields (no report file,
/// no report URL, no report content, and no personal PII).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = HrPersonScreening)]
pub struct PersonScreening {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub record_id: Option<String>,
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outcome_category: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completed_on: Option<NaiveDate>,
}

/// One HR source's contribution to a person on a multi-HR composed roster.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = HrPersonSource)]
pub struct PersonSource {
    pub provider: Provider,
    pub person_id: String,
    pub status: Status,
    pub source_status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_date: Option<NaiveDate>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end_date: Option<NaiveDate>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub department: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub country: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub candidate_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub screening: Option<PersonScreening>,
}

impl PersonSource {
    /// Captures one HR system's raw contribution for `person`.
    pub fn from_person(provider: Provider, person: &Person) -> Self {
        Self {
            provider,
            person_id: person.id.clone(),
            status: person.status,
            source_status: person.source_status.clone(),
            start_date: person.start_date,
            end_date: person.end_date,
            department: person.department.clone(),
            title: person.title.clone(),
            country: person.country.clone(),
            candidate_id: person.candidate_id.clone(),
            screening: person.screening.clone(),
        }
    }
}

/// Non-identity person attribute on which contributing HR systems disagree in a composed
/// multi-HR roster.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum FieldConflictKind {
    Title,
    Department,
    Country,
    CandidateId,
    Screening,
}

impl FieldConflictKind {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Title => "title",
            Self::Department => "department",
            Self::Country => "country",
            Self::CandidateId => "candidate_id",
            Self::Screening => "screening",
        }
    }
}

/// One non-identity field on which multiple contributing HR providers disagree for a composed
/// person.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PersonFieldConflict {
    pub field: FieldConflictKind,
    /// Contributing HR providers that disagree on `field`, in canonical `provider.as_str()` order.
    pub providers: Vec<Provider>,
}

fn normalized_screening_key(
    screening: &PersonScreening,
) -> (String, Option<String>, Option<NaiveDate>) {
    (
        screening.status.trim().to_ascii_lowercase(),
        screening
            .outcome_category
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_ascii_lowercase),
        screening.completed_on,
    )
}

/// One contributing HR system in a multi-HR composed roster.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = HrRosterSourceSummary)]
pub struct SourceSummary {
    pub provider: Provider,
    pub as_of: DateTime<Utc>,
    pub complete: bool,
    pub people_count: usize,
    /// Whether the list was read in full but too long ago for a test to rely on
    /// ([`latest_for_checks`]). Only the inputs of a test carry it, never an API answer.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    #[schema(ignore)]
    pub outdated: bool,
}

/// Why one person's records across connected HR systems conflict and cannot be guessed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = HrPersonConflictKind)]
pub enum ConflictKind {
    /// Two or more sources disagree on status in a way not resolved by active-overrides-leaver
    /// (for example `active` vs `not_started`, or `leaver` vs `not_started`).
    ConflictingStatus,
    /// At least one contributing source reports an unmapped status (`Status::Other`).
    UnmappedStatus,
    /// Multiple active, not-started, or leaver sources disagree on `start_date`.
    ConflictingStartDate,
    /// Multiple leaver sources disagree on `end_date` (or one records an end date and another none).
    ConflictingEndDate,
    /// At least one source has duplicate records sharing this work email across a multi-source match.
    DuplicateWorkEmail,
    /// The person's account in the identity provider that is the source of people is suspended or
    /// deleted, and no operator has said whether they left.
    UnconfirmedLeaver,
    /// The account's address in the identity provider that is the source of people was that of
    /// someone who left, and no operator has said whether it is the same person or someone new.
    UnconfirmedHolder,
}

/// One person whose records conflict across connected HR systems and must be reported, not guessed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = HrPersonConflict)]
pub struct PersonConflict {
    pub work_email: String,
    pub kind: ConflictKind,
    pub records: Vec<PersonSource>,
}

fn status_label(status: Status) -> &'static str {
    match status {
        Status::Active => "active",
        Status::NotStarted => "not started",
        Status::Leaver => "leaver",
        Status::Other => "unmapped",
    }
}

impl PersonConflict {
    /// Plain-English explanation naming `work_email`, each contributing HR source with its status
    /// and dates, and why the records conflict.
    pub fn detail(&self) -> String {
        if self.kind == ConflictKind::UnconfirmedLeaver {
            let record = self.records.first();
            return format!(
                "{} has an account in {} that is no longer active ({}), and nobody has confirmed whether they left. Confirm it under People, Source, so this person can be judged.",
                self.work_email,
                record.map_or("the source of people", |rec| source_name(rec.provider)),
                record.map_or("unknown", |rec| rec.source_status.as_str()),
            );
        }
        if self.kind == ConflictKind::UnconfirmedHolder {
            return format!(
                "{} has an account in {} with the address of someone who left, and nobody has said whether it is the same person or someone new. Answer it under People, Source, so this person can be judged.",
                self.work_email,
                self.records
                    .first()
                    .map_or("the source of people", |rec| source_name(rec.provider)),
            );
        }
        let reason = match self.kind {
            ConflictKind::ConflictingStatus => {
                "has conflicting employment statuses across connected HR sources"
            }
            ConflictKind::UnmappedStatus => {
                "has an unmapped employment status in a connected HR source"
            }
            ConflictKind::ConflictingStartDate => {
                "has conflicting start dates across connected HR sources"
            }
            ConflictKind::ConflictingEndDate => {
                "has conflicting end dates across connected HR sources"
            }
            ConflictKind::DuplicateWorkEmail => {
                "has duplicate records for this work email across connected HR sources"
            }
            ConflictKind::UnconfirmedLeaver => "has an account that is no longer active",
            ConflictKind::UnconfirmedHolder => "has the address of someone who left",
        };
        let records: Vec<String> = self
            .records
            .iter()
            .map(|rec| {
                let mut parts = vec![
                    format!("person {}", rec.person_id),
                    format!(
                        "status {} ({})",
                        status_label(rec.status),
                        rec.source_status
                    ),
                ];
                if let Some(start) = rec.start_date {
                    parts.push(format!("start {start}"));
                }
                if let Some(end) = rec.end_date {
                    parts.push(format!("end {end}"));
                }
                format!("{} ({})", source_name(rec.provider), parts.join(", "))
            })
            .collect();
        format!(
            "{} {reason}: {}. Resolve the conflicting HR records so this person can be judged.",
            self.work_email,
            records.join("; "),
        )
    }
}

/// One person of the roster. No personal email, address, birth date or pay is read.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = HrPerson)]
pub struct Person {
    /// The HR system's own ID of the person (namespaced as `"{provider}:{id}"` on a composed
    /// multi-HR roster).
    pub id: String,
    pub status: Status,
    /// The status exactly as the HR system named it.
    pub source_status: String,
    #[schema(required = true)]
    pub start_date: Option<NaiveDate>,
    #[schema(required = true)]
    pub end_date: Option<NaiveDate>,
    #[schema(required = true)]
    pub work_email: Option<String>,
    /// The HR system's ID of the person's manager.
    #[schema(required = true)]
    pub manager_id: Option<String>,
    #[schema(required = true)]
    pub department: Option<String>,
    #[schema(required = true)]
    pub title: Option<String>,
    /// Contributing HR sources on a multi-HR composed roster. Empty (and omitted on serialize)
    /// on single-source rosters so single-source JSON stays byte-identical.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sources: Vec<PersonSource>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub country: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub candidate_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub screening: Option<PersonScreening>,
}

/// The field a people test joins another source's records to the roster by. The research names
/// it `matchKey` and states no default, so a join with no key chosen stays undecided.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = HrMatchKey)]
pub enum MatchKey {
    /// The person's work email, compared without regard to case.
    WorkEmail,
    /// The HR system's own ID of the person.
    PersonId,
}

fn normalize_email(value: Option<&str>) -> Option<String> {
    value
        .map(str::trim)
        .filter(|email| !email.is_empty())
        .map(str::to_ascii_lowercase)
}

impl Person {
    /// The value a join compares for this person, or `None` when the person has none.
    pub fn key(&self, key: MatchKey) -> Option<String> {
        match key {
            MatchKey::WorkEmail => normalize_email(self.work_email.as_deref()),
            MatchKey::PersonId => Some(self.id.clone()),
        }
    }

    /// Plain-English HR source label for this person (for example `"BambooHR"` or
    /// `"BambooHR and Deel"`), falling back to `fallback` on single-source rosters.
    pub fn source_label(&self, fallback: Provider) -> String {
        if self.sources.is_empty() {
            return source_name(fallback).to_owned();
        }
        let mut providers = Vec::with_capacity(self.sources.len());
        for source in &self.sources {
            if !providers.contains(&source.provider) {
                providers.push(source.provider);
            }
        }
        format_provider_names(&providers)
    }

    /// Namespaced external reference for this person: returns `self.id` directly when already
    /// namespaced on a multi-source roster, otherwise `"{fallback}:{self.id}"`.
    pub fn source_external_ref(&self, fallback: Provider) -> String {
        if !self.sources.is_empty()
            && self.sources.iter().any(|source| {
                self.id
                    .strip_prefix(source.provider.as_str())
                    .is_some_and(|rest| rest.starts_with(':'))
            })
        {
            self.id.clone()
        } else {
            format!("{}:{}", fallback.as_str(), self.id)
        }
    }

    /// Reports whether multiple contributing HR providers on a composed multi-HR roster disagree
    /// on `kind`.
    ///
    /// Returns `None` on single-source rosters (`self.sources.len() <= 1`) or when all
    /// contributing sources that populate `kind` agree on its normalized value.
    pub fn field_conflict(&self, kind: FieldConflictKind) -> Option<PersonFieldConflict> {
        if self.sources.len() <= 1 {
            return None;
        }
        let mut providers: BTreeMap<&'static str, Provider> = BTreeMap::new();
        match kind {
            FieldConflictKind::Title
            | FieldConflictKind::Department
            | FieldConflictKind::Country
            | FieldConflictKind::CandidateId => {
                let mut distinct: BTreeSet<String> = BTreeSet::new();
                for source in &self.sources {
                    if self.status == Status::Active && source.status != Status::Active {
                        continue;
                    }
                    let raw = match kind {
                        FieldConflictKind::Title => source.title.as_deref(),
                        FieldConflictKind::Department => source.department.as_deref(),
                        FieldConflictKind::Country => source.country.as_deref(),
                        FieldConflictKind::CandidateId => source.candidate_id.as_deref(),
                        FieldConflictKind::Screening => unreachable!(),
                    };
                    let Some(trimmed) = raw.map(str::trim).filter(|value| !value.is_empty()) else {
                        continue;
                    };
                    let normalized = if kind == FieldConflictKind::CandidateId {
                        trimmed.to_owned()
                    } else {
                        trimmed.to_ascii_lowercase()
                    };
                    distinct.insert(normalized);
                    providers.insert(source.provider.as_str(), source.provider);
                }
                (distinct.len() > 1).then(|| PersonFieldConflict {
                    field: kind,
                    providers: providers.into_values().collect(),
                })
            }
            FieldConflictKind::Screening => {
                let mut distinct = BTreeSet::new();
                for source in &self.sources {
                    let Some(screening) = source.screening.as_ref() else {
                        continue;
                    };
                    distinct.insert(normalized_screening_key(screening));
                    providers.insert(source.provider.as_str(), source.provider);
                }
                (distinct.len() > 1).then(|| PersonFieldConflict {
                    field: kind,
                    providers: providers.into_values().collect(),
                })
            }
        }
    }
}

/// Every person of one HR system (or composed across active HR systems) as read by the latest run(s).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = HrRoster)]
pub struct Roster {
    pub as_of: DateTime<Utc>,
    /// Whether every person and every field the roster holds was read in full.
    pub complete: bool,
    pub people: Vec<Person>,
    /// Contributing HR systems on a multi-HR composed roster. Empty (and omitted on serialize)
    /// on single-source rosters so single-source JSON stays byte-identical.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sources: Vec<SourceSummary>,
    /// People whose records conflict across connected HR systems and must be reported, not guessed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub conflicts: Vec<PersonConflict>,
}

/// The people who joined or left in a period, with the dates the HR system holds.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = HrJoinersAndLeavers)]
pub struct JoinersAndLeavers {
    /// People whose start date falls in the period, earliest first.
    pub joiners: Vec<Person>,
    /// People whose end date falls in the period, earliest first.
    pub leavers: Vec<Person>,
}

impl Roster {
    /// All contributing HR providers in canonical `provider.as_str()` order, falling back to
    /// `[fallback]` for single-source rosters.
    pub fn providers(&self, fallback: Provider) -> Vec<Provider> {
        if self.sources.is_empty() {
            vec![fallback]
        } else {
            self.sources.iter().map(|source| source.provider).collect()
        }
    }

    /// Plain-English label naming every contributing HR provider (for example `"BambooHR"` or
    /// `"BambooHR and Deel"`).
    pub fn source_label(&self, fallback: Provider) -> String {
        format_provider_names(&self.providers(fallback))
    }

    /// Contributing HR providers whose latest roster was incomplete, in canonical order.
    pub fn incomplete_providers(&self, fallback: Provider) -> Vec<Provider> {
        if !self.sources.is_empty() {
            self.sources
                .iter()
                .filter(|source| !source.complete)
                .map(|source| source.provider)
                .collect()
        } else if !self.complete {
            vec![fallback]
        } else {
            Vec::new()
        }
    }

    /// Why this roster decides nothing, as the end of "Read from BambooHR on 3 Dec 2026, ...". A
    /// roster of two or more sources names those at fault.
    pub fn shortfall(&self, fallback: Provider) -> String {
        let (why, at_fault) = if self.outdated() {
            ("too long ago to judge by", "too old")
        } else {
            ("not in full", "incomplete")
        };
        if self.sources.len() < 2 {
            return why.to_owned();
        }
        let names = format_provider_names(&self.incomplete_providers(fallback));
        format!("{why} ({at_fault}: {names})")
    }

    /// Whether every source that keeps the roster from deciding was read in full, only too long
    /// ago.
    fn outdated(&self) -> bool {
        let mut missing = self.sources.iter().filter(|source| !source.complete);
        !self.complete
            && self.sources.iter().any(|source| !source.complete)
            && missing.all(|source| source.outdated)
    }

    /// The joiners and leavers from `from` to `to`, both days included. `None` when the roster
    /// was not read in full: a partial list would leave people out of the auditor's sample.
    pub fn joiners_and_leavers(&self, from: NaiveDate, to: NaiveDate) -> Option<JoinersAndLeavers> {
        if !self.complete {
            return None;
        }
        let within = |day: Option<NaiveDate>| day.is_some_and(|day| from <= day && day <= to);
        let mut joiners: Vec<Person> = self
            .people
            .iter()
            .filter(|person| within(person.start_date))
            .cloned()
            .collect();
        let mut leavers: Vec<Person> = self
            .people
            .iter()
            .filter(|person| within(person.end_date))
            .cloned()
            .collect();
        joiners.sort_by(|a, b| (a.start_date, &a.id).cmp(&(b.start_date, &b.id)));
        leavers.sort_by(|a, b| (a.end_date, &a.id).cmp(&(b.end_date, &b.id)));
        Some(JoinersAndLeavers { joiners, leavers })
    }

    /// The person whose `key` matches `value`. `None` when the roster was not read in full,
    /// when nobody matches or when more than one person does: a partial roster or an ambiguous
    /// match decides nothing.
    pub fn find(&self, key: MatchKey, value: &str) -> Option<&Person> {
        if !self.complete {
            return None;
        }
        let value = match key {
            MatchKey::WorkEmail => value.trim().to_ascii_lowercase(),
            MatchKey::PersonId => value.to_owned(),
        };
        let mut matches = self
            .people
            .iter()
            .filter(|person| person.key(key).as_deref() == Some(value.as_str()));
        let first = matches.next()?;
        matches.next().is_none().then_some(first)
    }
}

/// Human-readable display name for an HR roster provider.
pub fn source_name(provider: Provider) -> &'static str {
    match provider {
        Provider::Rippling => "Rippling",
        Provider::Bamboohr => "BambooHR",
        Provider::Deel => "Deel",
        Provider::Personio => "Personio",
        Provider::Hibob => "HiBob",
        Provider::GoogleWorkspace => "Google Workspace",
        Provider::Okta => "Okta",
        Provider::Entra => "Microsoft Entra ID",
        people_list::PROVIDER => people_list::SOURCE_NAME,
        other => other.as_str(),
    }
}

/// Formats one or more HR provider display names in plain English (for example,
/// `"BambooHR and Deel"` or `"BambooHR, Deel, and Rippling"`).
pub fn format_provider_names(providers: &[Provider]) -> String {
    match providers {
        [] => String::new(),
        [only] => source_name(*only).to_owned(),
        [first, second] => format!("{} and {}", source_name(*first), source_name(*second)),
        [head @ .., last] => format!(
            "{}, and {}",
            head.iter()
                .map(|provider| source_name(*provider))
                .collect::<Vec<_>>()
                .join(", "),
            source_name(*last),
        ),
    }
}

/// Shared fail-closed explanation retained for legacy replay of pre-IAN-593 receipts that
/// recorded `hr_roster_conflicts`.
pub fn multiple_sources_detail(providers: &[Provider]) -> String {
    let names = format_provider_names(providers);
    if providers.len() <= 2 {
        format!(
            "Two HR sources have people rosters for this workspace ({names}). Disconnect the HR source that is no longer used and run this check again."
        )
    } else {
        format!(
            "{} HR sources have people rosters for this workspace ({names}). Disconnect the HR sources that are no longer used and run this check again.",
            providers.len(),
        )
    }
}

/// Shared conflict observations emitted by roster-reading checks whenever a composed multi-HR
/// roster contains conflicting records across connected HR systems.
pub fn conflict_observations(
    conflicts: &[PersonConflict],
    observed_at: DateTime<Utc>,
) -> Vec<Observation> {
    conflicts
        .iter()
        .enumerate()
        .map(|(index, conflict)| Observation {
            key: format!("hr-roster-conflict-{index}"),
            label: "Conflicting HR record".to_owned(),
            detail: conflict.detail(),
            source: "Open Compliance people roster".to_owned(),
            observed_at,
        })
        .collect()
}

/// Shared explanation for an incomplete single-source or multi-source HR roster. Single-source
/// rosters keep the exact existing wording; multi-source rosters name every incomplete HR source
/// and its `as_of` timestamp.
pub fn incomplete_roster_detail(recorded: &Recorded) -> String {
    if recorded.roster.outdated() {
        let outdated: Vec<&SourceSummary> = recorded
            .roster
            .sources
            .iter()
            .filter(|source| source.outdated)
            .collect();
        let read: Vec<String> = outdated
            .iter()
            .map(|source| {
                format!(
                    "{} (last read in full on {})",
                    source_name(source.provider),
                    source.as_of.format("%-d %b %Y, %H:%M UTC"),
                )
            })
            .collect();
        let providers: Vec<Provider> = outdated.iter().map(|source| source.provider).collect();
        return format!(
            "The people list is more than {} days old, so people who joined or left since are missing from it: {}. Run {} again, and run this check again.",
            crate::roster_age::MAX_AGE_DAYS,
            read.join(", "),
            format_provider_names(&providers),
        );
    }
    if recorded.roster.sources.len() >= 2 {
        let incomplete: Vec<&SourceSummary> = recorded
            .roster
            .sources
            .iter()
            .filter(|source| !source.complete)
            .collect();
        if !incomplete.is_empty() {
            let details: Vec<String> = incomplete
                .iter()
                .map(|source| {
                    format!(
                        "{} (as of {})",
                        source_name(source.provider),
                        source.as_of.format("%-d %b %Y, %H:%M UTC"),
                    )
                })
                .collect();
            let incomplete_providers: Vec<Provider> =
                incomplete.iter().map(|source| source.provider).collect();
            let names = format_provider_names(&incomplete_providers);
            return format!(
                "The combined people roster from {} was not read in full because the latest roster is incomplete for: {}. Run {} again once every connected HR system can read its whole roster, and run this check again.",
                recorded.source_label(),
                details.join(", "),
                names,
            );
        }
    }
    let source = recorded.source_label();
    if people_source::is_provider(recorded.provider) {
        return format!(
            "{source} is the source of people, and its accounts could not all be read. Open People, Source, to see why, read it again, and run this check again."
        );
    }
    format!(
        "The latest people roster, read from {source} on {}, was not read in full, so it lists nobody. Run {source} again once it can read the whole roster, and run this check again.",
        recorded.roster.as_of.format("%-d %b %Y, %H:%M UTC"),
    )
}

/// A roster recorded by one HR connector or composed across multiple active HR connectors.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Recorded {
    pub provider: Provider,
    pub roster: Roster,
}

impl Recorded {
    /// All contributing HR providers in canonical `provider.as_str()` order.
    pub fn providers(&self) -> Vec<Provider> {
        self.roster.providers(self.provider)
    }

    /// Contributing HR providers whose latest roster was incomplete, in canonical order.
    pub fn incomplete_providers(&self) -> Vec<Provider> {
        self.roster.incomplete_providers(self.provider)
    }

    /// Plain-English label naming every contributing HR provider (for example `"BambooHR"`,
    /// `"BambooHR and Deel"`, or `"BambooHR, Deel, and Rippling"`).
    pub fn source_label(&self) -> String {
        self.roster.source_label(self.provider)
    }

    /// Canonical comma-separated provider slugs (for example `"bamboohr"` or `"bamboohr,deel"`).
    pub fn source_slugs(&self) -> String {
        self.providers()
            .into_iter()
            .map(Provider::as_str)
            .collect::<Vec<_>>()
            .join(",")
    }
}

/// Result of reading the workspace's active (non-disconnected) HR people rosters.
///
/// [`latest`] composes two or more active HR sources into [`Latest::One`] with per-person source
/// provenance and cross-source conflicts. [`Latest::Multiple`] is retained only for legacy replay
/// compatibility with pre-IAN-593 receipts; [`latest`] never returns it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Latest {
    /// No active HR provider has recorded a roster for the workspace.
    None,
    /// One single-source roster or one composed multi-HR roster for the workspace.
    One(Recorded),
    /// Legacy pre-IAN-593 variant retained only for offline replay of historical receipts.
    Multiple(Vec<Provider>),
}

impl Latest {
    /// Returns the single or composed recorded roster when present.
    pub fn single(&self) -> Option<&Recorded> {
        match self {
            Self::One(recorded) => Some(recorded),
            Self::None | Self::Multiple(_) => None,
        }
    }

    /// Returns the conflicting active HR providers when legacy [`Latest::Multiple`] occurred.
    pub fn conflicting_providers(&self) -> &[Provider] {
        match self {
            Self::Multiple(providers) => providers.as_slice(),
            Self::None | Self::One(_) => &[],
        }
    }

    /// Splits into `(recorded_roster, legacy_conflicting_providers)`.
    pub fn into_parts(self) -> (Option<Recorded>, Vec<Provider>) {
        match self {
            Self::None => (None, Vec::new()),
            Self::One(recorded) => (Some(recorded), Vec::new()),
            Self::Multiple(providers) => (None, providers),
        }
    }
}

/// Borrowed view of [`Latest`] for pure check evaluators that also accept `Option<&Recorded>` in
/// unit tests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LatestRef<'a> {
    None,
    One(&'a Recorded),
    Multiple(&'a [Provider]),
}

impl<'a> LatestRef<'a> {
    pub fn single(self) -> Option<&'a Recorded> {
        match self {
            Self::One(recorded) => Some(recorded),
            Self::None | Self::Multiple(_) => None,
        }
    }

    pub fn conflicting_providers(self) -> &'a [Provider] {
        match self {
            Self::Multiple(providers) => providers,
            Self::None | Self::One(_) => &[],
        }
    }
}

impl<'a> From<&'a Latest> for LatestRef<'a> {
    fn from(latest: &'a Latest) -> Self {
        match latest {
            Latest::None => Self::None,
            Latest::One(recorded) => Self::One(recorded),
            Latest::Multiple(providers) => Self::Multiple(providers.as_slice()),
        }
    }
}

impl<'a> From<Option<&'a Recorded>> for LatestRef<'a> {
    fn from(recorded: Option<&'a Recorded>) -> Self {
        match recorded {
            Some(recorded) => Self::One(recorded),
            None => Self::None,
        }
    }
}

impl<'a> From<&'a Recorded> for LatestRef<'a> {
    fn from(recorded: &'a Recorded) -> Self {
        Self::One(recorded)
    }
}

type SourceEntry = (Provider, DateTime<Utc>, Person);

fn backfill_opt(
    entries: &[&SourceEntry],
    get: impl Fn(&Person) -> Option<&String>,
) -> Option<String> {
    entries
        .iter()
        .find_map(|(_, _, person)| {
            get(person)
                .filter(|value| !value.trim().is_empty())
                .cloned()
        })
        .or_else(|| {
            entries
                .iter()
                .find_map(|(_, _, person)| get(person).cloned())
        })
}

fn merge_text_attr(
    entries: &[&SourceEntry],
    get: impl Fn(&Person) -> Option<&String>,
    case_insensitive: bool,
) -> Option<String> {
    let mut distinct: BTreeSet<String> = BTreeSet::new();
    let mut freshest: Option<String> = None;
    for (_, _, person) in entries {
        if let Some(raw) = get(person) {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                let normalized = if case_insensitive {
                    trimmed.to_ascii_lowercase()
                } else {
                    trimmed.to_owned()
                };
                distinct.insert(normalized);
                if freshest.is_none() {
                    freshest = Some(raw.clone());
                }
            }
        }
    }
    if distinct.len() > 1 { None } else { freshest }
}

fn merge_screening(primary: &[&SourceEntry], fallback: &[&SourceEntry]) -> Option<PersonScreening> {
    let mut distinct = BTreeSet::new();
    let mut freshest: Option<PersonScreening> = None;
    for (_, _, person) in primary.iter().chain(fallback.iter()) {
        if let Some(screening) = &person.screening {
            distinct.insert(normalized_screening_key(screening));
            if freshest.is_none() {
                freshest = Some(screening.clone());
            }
        }
    }
    if distinct.len() > 1 { None } else { freshest }
}

fn sort_freshest_first(entries: &mut [&SourceEntry]) {
    entries.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.as_str().cmp(b.0.as_str())));
}

/// Composes zero, one, or multiple active HR rosters into a single [`Latest`] view.
///
/// - 0 rows -> [`Latest::None`].
/// - 1 row -> single-source [`Latest::One`] preserving un-namespaced person IDs and empty
///   `sources`/`conflicts` for byte-identical single-source serialization parity.
/// - Duplicate providers -> collapsed into one incomplete entry (`min(as_of)`, `complete = false`,
///   `people = []`) so duplicate `SourceSummary` entries are never emitted.
/// - 2+ rows -> sorted by `provider.as_str() ASC`, oldest `as_of` governs freshness, fails closed
///   (`complete = false`, `people = []`) if any active HR source is incomplete, merges overlapping
///   people by normalized `work_email` (active overrides leaver; agreeing dates and attributes
///   backfill with freshest-source precedence; disagreeing attributes clear to `None` while
///   preserving per-source values in `sources` for [`Person::field_conflict`]; identity/status/date
///   disagreements and unmapped statuses are omitted from `people` and reported in `conflicts`).
pub fn compose(rows: Vec<(Provider, bool, Roster)>) -> Latest {
    let mut by_provider: BTreeMap<&'static str, Vec<(Provider, bool, Roster)>> = BTreeMap::new();
    for row in rows {
        by_provider.entry(row.0.as_str()).or_default().push(row);
    }
    let mut rows: Vec<(Provider, bool, Roster)> = by_provider
        .into_values()
        .map(|mut group| {
            if group.len() == 1 {
                group.pop().unwrap()
            } else {
                let provider = group[0].0;
                let min_as_of = group
                    .iter()
                    .map(|(_, _, roster)| roster.as_of)
                    .min()
                    .unwrap();
                (
                    provider,
                    false,
                    Roster {
                        as_of: min_as_of,
                        complete: false,
                        people: Vec::new(),
                        sources: Vec::new(),
                        conflicts: Vec::new(),
                    },
                )
            }
        })
        .collect();
    if rows.is_empty() {
        return Latest::None;
    }
    if rows.len() == 1 {
        let (provider, col_complete, mut roster) = rows.pop().unwrap();
        if !(col_complete && roster.complete) {
            roster.complete = false;
            roster.people.clear();
        }
        return Latest::One(Recorded { provider, roster });
    }

    let primary = rows[0].0;
    let as_of = rows
        .iter()
        .map(|(_, _, roster)| roster.as_of)
        .min()
        .unwrap();
    let sources: Vec<SourceSummary> = rows
        .iter()
        .map(|(provider, col_complete, roster)| {
            let complete = *col_complete && roster.complete;
            SourceSummary {
                provider: *provider,
                as_of: roster.as_of,
                complete,
                people_count: if complete { roster.people.len() } else { 0 },
                outdated: false,
            }
        })
        .collect();
    if sources.iter().any(|source| !source.complete) {
        return Latest::One(Recorded {
            provider: primary,
            roster: Roster {
                as_of,
                complete: false,
                people: Vec::new(),
                sources,
                conflicts: Vec::new(),
            },
        });
    }

    let mut people: Vec<Person> = Vec::new();
    let mut conflicts: Vec<PersonConflict> = Vec::new();
    let mut by_email: BTreeMap<String, Vec<SourceEntry>> = BTreeMap::new();

    for (provider, _, roster) in rows {
        let source_as_of = roster.as_of;
        for person in roster.people {
            match normalize_email(person.work_email.as_deref()) {
                None => {
                    let contribution = PersonSource::from_person(provider, &person);
                    people.push(Person {
                        id: format!("{}:{}", provider.as_str(), person.id),
                        sources: vec![contribution],
                        ..person
                    });
                }
                Some(email) => {
                    by_email
                        .entry(email)
                        .or_default()
                        .push((provider, source_as_of, person));
                }
            }
        }
    }

    for (work_email, mut entries) in by_email {
        entries.sort_by(|a, b| {
            a.0.as_str()
                .cmp(b.0.as_str())
                .then_with(|| a.2.id.cmp(&b.2.id))
        });
        let distinct_providers: BTreeSet<&'static str> = entries
            .iter()
            .map(|(provider, _, _)| provider.as_str())
            .collect();

        if distinct_providers.len() == 1 {
            for (provider, _, person) in entries {
                let contribution = PersonSource::from_person(provider, &person);
                people.push(Person {
                    id: format!("{}:{}", provider.as_str(), person.id),
                    sources: vec![contribution],
                    ..person
                });
            }
            continue;
        }

        let all_sources: Vec<PersonSource> = entries
            .iter()
            .map(|(provider, _, person)| PersonSource::from_person(*provider, person))
            .collect();

        let mut counts_by_provider: BTreeMap<&'static str, usize> = BTreeMap::new();
        for (provider, _, _) in &entries {
            *counts_by_provider.entry(provider.as_str()).or_default() += 1;
        }
        if counts_by_provider.values().any(|&count| count > 1) {
            conflicts.push(PersonConflict {
                work_email,
                kind: ConflictKind::DuplicateWorkEmail,
                records: all_sources,
            });
            continue;
        }

        let has_other = entries.iter().any(|(_, _, p)| p.status == Status::Other);
        if has_other {
            conflicts.push(PersonConflict {
                work_email,
                kind: ConflictKind::UnmappedStatus,
                records: all_sources,
            });
            continue;
        }

        let has_active = entries.iter().any(|(_, _, p)| p.status == Status::Active);
        let has_not_started = entries
            .iter()
            .any(|(_, _, p)| p.status == Status::NotStarted);
        let has_leaver = entries.iter().any(|(_, _, p)| p.status == Status::Leaver);

        if has_not_started && (has_active || has_leaver) {
            conflicts.push(PersonConflict {
                work_email,
                kind: ConflictKind::ConflictingStatus,
                records: all_sources,
            });
            continue;
        }

        if has_active {
            let mut active_entries: Vec<&SourceEntry> = entries
                .iter()
                .filter(|(_, _, p)| p.status == Status::Active)
                .collect();
            let distinct_active_starts: BTreeSet<NaiveDate> = active_entries
                .iter()
                .filter_map(|(_, _, p)| p.start_date)
                .collect();
            if distinct_active_starts.len() > 1 {
                conflicts.push(PersonConflict {
                    work_email,
                    kind: ConflictKind::ConflictingStartDate,
                    records: all_sources,
                });
                continue;
            }
            sort_freshest_first(&mut active_entries);
            let mut leaver_entries: Vec<&SourceEntry> = entries
                .iter()
                .filter(|(_, _, p)| p.status == Status::Leaver)
                .collect();
            sort_freshest_first(&mut leaver_entries);
            let (primary_provider, _, primary_person) = active_entries[0];
            people.push(Person {
                id: format!("{}:{}", primary_provider.as_str(), primary_person.id),
                status: Status::Active,
                source_status: primary_person.source_status.clone(),
                start_date: distinct_active_starts.into_iter().next(),
                end_date: None,
                work_email: primary_person.work_email.clone(),
                manager_id: backfill_opt(&active_entries, |p| p.manager_id.as_ref()),
                department: merge_text_attr(&active_entries, |p| p.department.as_ref(), true),
                title: merge_text_attr(&active_entries, |p| p.title.as_ref(), true),
                sources: all_sources,
                country: merge_text_attr(&active_entries, |p| p.country.as_ref(), true),
                candidate_id: merge_text_attr(&active_entries, |p| p.candidate_id.as_ref(), false),
                screening: merge_screening(&active_entries, &leaver_entries),
            });
            continue;
        }

        if has_not_started {
            let distinct_starts: BTreeSet<NaiveDate> = entries
                .iter()
                .filter_map(|(_, _, p)| p.start_date)
                .collect();
            if distinct_starts.len() > 1 {
                conflicts.push(PersonConflict {
                    work_email,
                    kind: ConflictKind::ConflictingStartDate,
                    records: all_sources,
                });
                continue;
            }
            let distinct_ends: BTreeSet<NaiveDate> =
                entries.iter().filter_map(|(_, _, p)| p.end_date).collect();
            if distinct_ends.len() > 1 {
                conflicts.push(PersonConflict {
                    work_email,
                    kind: ConflictKind::ConflictingEndDate,
                    records: all_sources,
                });
                continue;
            }
            let mut refs: Vec<&SourceEntry> = entries.iter().collect();
            sort_freshest_first(&mut refs);
            let (primary_provider, _, primary_person) = refs[0];
            people.push(Person {
                id: format!("{}:{}", primary_provider.as_str(), primary_person.id),
                status: Status::NotStarted,
                source_status: primary_person.source_status.clone(),
                start_date: distinct_starts.into_iter().next(),
                end_date: distinct_ends.into_iter().next(),
                work_email: primary_person.work_email.clone(),
                manager_id: backfill_opt(&refs, |p| p.manager_id.as_ref()),
                department: merge_text_attr(&refs, |p| p.department.as_ref(), true),
                title: merge_text_attr(&refs, |p| p.title.as_ref(), true),
                sources: all_sources,
                country: merge_text_attr(&refs, |p| p.country.as_ref(), true),
                candidate_id: merge_text_attr(&refs, |p| p.candidate_id.as_ref(), false),
                screening: merge_screening(&refs, &[]),
            });
            continue;
        }

        // All contributing entries are `Status::Leaver`.
        let first_end = entries[0].2.end_date;
        if entries.iter().any(|(_, _, p)| p.end_date != first_end) {
            conflicts.push(PersonConflict {
                work_email,
                kind: ConflictKind::ConflictingEndDate,
                records: all_sources,
            });
            continue;
        }
        let distinct_starts: BTreeSet<NaiveDate> = entries
            .iter()
            .filter_map(|(_, _, p)| p.start_date)
            .collect();
        if distinct_starts.len() > 1 {
            conflicts.push(PersonConflict {
                work_email,
                kind: ConflictKind::ConflictingStartDate,
                records: all_sources,
            });
            continue;
        }
        let mut refs: Vec<&SourceEntry> = entries.iter().collect();
        sort_freshest_first(&mut refs);
        let (primary_provider, _, primary_person) = refs[0];
        people.push(Person {
            id: format!("{}:{}", primary_provider.as_str(), primary_person.id),
            status: Status::Leaver,
            source_status: primary_person.source_status.clone(),
            start_date: distinct_starts.into_iter().next(),
            end_date: first_end,
            work_email: primary_person.work_email.clone(),
            manager_id: backfill_opt(&refs, |p| p.manager_id.as_ref()),
            department: merge_text_attr(&refs, |p| p.department.as_ref(), true),
            title: merge_text_attr(&refs, |p| p.title.as_ref(), true),
            sources: all_sources,
            country: merge_text_attr(&refs, |p| p.country.as_ref(), true),
            candidate_id: merge_text_attr(&refs, |p| p.candidate_id.as_ref(), false),
            screening: merge_screening(&refs, &[]),
        });
    }

    people.sort_by(|a, b| a.id.cmp(&b.id));
    conflicts.sort_by(|a, b| a.work_email.cmp(&b.work_email));

    Latest::One(Recorded {
        provider: primary,
        roster: Roster {
            as_of,
            complete: true,
            people,
            sources,
            conflicts,
        },
    })
}

/// Whether `provider` records an HR people roster in `hr_rosters`.
pub fn is_provider(provider: Provider) -> bool {
    matches!(
        provider,
        Provider::Rippling
            | Provider::Bamboohr
            | Provider::Deel
            | Provider::Personio
            | Provider::Hibob
    )
}

static CONFIGURED_PROVIDERS: LazyLock<RwLock<BTreeMap<String, BTreeMap<&'static str, Provider>>>> =
    LazyLock::new(|| RwLock::new(BTreeMap::new()));

/// Registers the deployment's configured HR providers at server startup so [`latest`] fails closed
/// when a configured HR source has not yet recorded its first roster or `connector_inventory` row.
///
/// Startup-only: tests must use [`scope_configured_for_workspace`] so parallel tests never collide.
pub fn set_configured_providers(entries: impl IntoIterator<Item = (String, Provider)>) {
    let mut next: BTreeMap<String, BTreeMap<&'static str, Provider>> = BTreeMap::new();
    for (workspace, provider) in entries {
        if is_provider(provider) {
            next.entry(workspace)
                .or_default()
                .insert(provider.as_str(), provider);
        }
    }
    let mut guard = CONFIGURED_PROVIDERS
        .write()
        .unwrap_or_else(|err| err.into_inner());
    *guard = next;
}

/// Adds one configured HR provider to the startup registration, for an HR connector that lives
/// outside the crate that calls [`set_configured_providers`]. Call it after that function, which
/// replaces the whole registration.
pub fn add_configured_provider(workspace: String, provider: Provider) {
    if !is_provider(provider) {
        return;
    }
    let mut guard = CONFIGURED_PROVIDERS
        .write()
        .unwrap_or_else(|err| err.into_inner());
    guard
        .entry(workspace)
        .or_default()
        .insert(provider.as_str(), provider);
}

/// Configured HR providers registered for `workspace`, in canonical `provider.as_str()` order.
pub fn configured_providers_for(workspace: &str) -> Vec<Provider> {
    let guard = CONFIGURED_PROVIDERS
        .read()
        .unwrap_or_else(|err| err.into_inner());
    guard
        .get(workspace)
        .map(|providers| providers.values().copied().collect())
        .unwrap_or_default()
}

/// Scoped test registration of configured HR providers for one workspace; removes only that
/// workspace on [`Drop`] so parallel tests do not collide.
#[must_use = "the registration is removed when this guard is dropped"]
pub struct ConfiguredWorkspaceGuard {
    workspace: String,
}

impl Drop for ConfiguredWorkspaceGuard {
    fn drop(&mut self) {
        let mut guard = CONFIGURED_PROVIDERS
            .write()
            .unwrap_or_else(|err| err.into_inner());
        guard.remove(&self.workspace);
    }
}

/// Registers `providers` as configured HR providers for `workspace` until the returned guard is
/// dropped (filtering to [`is_provider`]).
pub fn scope_configured_for_workspace(
    workspace: impl Into<String>,
    providers: impl IntoIterator<Item = Provider>,
) -> ConfiguredWorkspaceGuard {
    let workspace = workspace.into();
    let mut set: BTreeMap<&'static str, Provider> = BTreeMap::new();
    for provider in providers {
        if is_provider(provider) {
            set.insert(provider.as_str(), provider);
        }
    }
    let mut guard = CONFIGURED_PROVIDERS
        .write()
        .unwrap_or_else(|err| err.into_inner());
    if set.is_empty() {
        guard.remove(&workspace);
    } else {
        guard.insert(workspace.clone(), set);
    }
    ConfiguredWorkspaceGuard { workspace }
}

/// Acquires a transaction-scoped exclusive advisory lock for `(workspace, provider)` so
/// disconnect and run persistence serialize even before any `connector_inventory` row exists.
pub async fn lock(
    connection: &mut PgConnection,
    workspace: &str,
    provider: Provider,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "SELECT pg_advisory_xact_lock(hashtextextended(
             jsonb_build_array('hr-roster'::text, $1::text, $2::text)::text, 0
         ))",
    )
    .bind(workspace)
    .bind(provider.as_str())
    .execute(connection)
    .await?;
    Ok(())
}

/// Acquires [`lock`] for `(workspace, provider)` first, then checks that `provider` is still
/// connected and unchanged since `fence` (holding any `connector_inventory` row `FOR SHARE`).
///
/// Every HR connector run's commit transaction calls this before `lock_claim` so first-ever
/// disconnect and run commit serialize, disconnect plus reconnect invalidates pre-disconnect runs,
/// and all transactions obey the canonical global lock order.
pub async fn lock_connected_since(
    connection: &mut PgConnection,
    workspace: &str,
    provider: Provider,
    fence: Option<DateTime<Utc>>,
) -> Result<bool, sqlx::Error> {
    lock(&mut *connection, workspace, provider).await?;
    crate::connector_inventory::connected_since(connection, workspace, provider, fence).await
}

/// Records `roster` as the latest one `provider` read for `workspace`, in the caller's
/// transaction, stamping the active `connector_inventory.connection_generation` (default `0`).
/// It replaces an earlier one (including across a disconnect/reconnect generation advance), also
/// when it was read in part, since the HR system's people are then not known; within the same
/// connection generation it never replaces a roster read later.
pub async fn record(
    connection: &mut PgConnection,
    workspace: &str,
    provider: Provider,
    roster: &Roster,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO hr_rosters
             (workspace_id, provider, as_of, complete, roster, connection_generation)
         VALUES (
             $1, $2, $3, $4, $5,
             COALESCE(
                 (SELECT connection_generation
                  FROM connector_inventory
                  WHERE workspace_id = $1 AND provider = $2),
                 0::bigint
             )
         )
         ON CONFLICT (workspace_id, provider) DO UPDATE
         SET as_of = EXCLUDED.as_of,
             complete = EXCLUDED.complete,
             roster = EXCLUDED.roster,
             connection_generation = EXCLUDED.connection_generation
         WHERE hr_rosters.connection_generation < EXCLUDED.connection_generation
            OR (hr_rosters.connection_generation = EXCLUDED.connection_generation
                AND hr_rosters.as_of <= EXCLUDED.as_of)",
    )
    .bind(workspace)
    .bind(provider.as_str())
    .bind(roster.as_of)
    .bind(roster.complete)
    .bind(Json(roster))
    .execute(connection)
    .await?;
    Ok(())
}

/// When a run begins, for [`record_unless_erased`]: the earlier of this server's clock and the
/// database's, whose clock dates an erasure. Read before the HR system is.
pub async fn run_start(connection: &mut PgConnection) -> Result<DateTime<Utc>, sqlx::Error> {
    let database: DateTime<Utc> = sqlx::query_scalar("SELECT statement_timestamp()")
        .fetch_one(connection)
        .await?;
    Ok(database.min(Utc::now()))
}

/// [`record`] for a run that began reading the HR system at `started_at`. False when the
/// workspace's roster of `provider` was erased since: the run would bring the erased people back,
/// so the caller must roll back everything the run wrote, its receipt included.
///
/// The tombstone an erasure leaves is looked up after the write, never before it: an erasure
/// holds the roster's row until it commits, so the write waits for it and the next statement sees
/// its tombstone.
pub async fn record_unless_erased(
    connection: &mut PgConnection,
    workspace: &str,
    provider: Provider,
    roster: &Roster,
    started_at: DateTime<Utc>,
) -> Result<bool, sqlx::Error> {
    record(&mut *connection, workspace, provider, roster).await?;
    sqlx::query_scalar(
        "SELECT NOT EXISTS (
             SELECT FROM evidence_retention_tombstones
             WHERE workspace_id = $1 AND evidence_class = 'people_records'
               AND record_id = 'hr_roster:' || $2 AND deleted_at >= $3
         )",
    )
    .bind(workspace)
    .bind(provider.as_str())
    .bind(started_at)
    .fetch_one(connection)
    .await
}

/// Reads the active HR people roster state for `workspace` in one MVCC snapshot query, accounting
/// for `configured` HR providers that have not yet recorded their first roster or
/// `connector_inventory` row.
pub async fn latest_with_configured(
    connection: &mut PgConnection,
    workspace: &str,
    configured: &[Provider],
) -> Result<Latest, sqlx::Error> {
    Ok(read_active(connection, workspace, configured).await?.0)
}

/// [`latest`], with every HR provider it counts as active read in the same snapshot: connected or
/// configured, whether or not it has recorded a roster yet, in canonical `provider.as_str()` order.
/// A disconnected provider is not active, so the list is empty once the last one is disconnected.
pub async fn latest_with_active_providers(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<(Latest, Vec<Provider>), sqlx::Error> {
    let configured = configured_providers_for(workspace);
    read_active(connection, workspace, &configured).await
}

async fn read_active(
    connection: &mut PgConnection,
    workspace: &str,
    configured: &[Provider],
) -> Result<(Latest, Vec<Provider>), sqlx::Error> {
    // One source of truth: while an identity provider is the source, no HR roster is read.
    if let Some(source) = people_source::chosen(&mut *connection, workspace).await? {
        let provider = source.provider();
        let accounts = people_source::accounts(connection, workspace, provider).await?;
        let roster = people_source::roster(&source, &accounts);
        return Ok((Latest::One(Recorded { provider, roster }), vec![provider]));
    }
    read_hr(connection, workspace, configured).await
}

/// The connected or configured HR systems of `workspace`, also while an identity provider is the
/// source of people and their rosters are not read.
pub async fn connected_hr_systems(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<Vec<Provider>, sqlx::Error> {
    let configured = configured_providers_for(workspace);
    Ok(read_hr(connection, workspace, &configured).await?.1)
}

async fn read_hr(
    connection: &mut PgConnection,
    workspace: &str,
    configured: &[Provider],
) -> Result<(Latest, Vec<Provider>), sqlx::Error> {
    let configured_slugs: Vec<String> = configured
        .iter()
        .copied()
        .filter(|provider| is_provider(*provider))
        .map(|provider| provider.as_str().to_owned())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let rows = sqlx::query_as::<_, (String, DateTime<Utc>, bool, Option<Json<Roster>>)>(
        "WITH eligible_rosters AS (
             SELECT r.provider, r.as_of, r.complete, r.roster
             FROM hr_rosters r
             LEFT JOIN connector_inventory ci
               ON ci.workspace_id = r.workspace_id
              AND ci.provider = r.provider
             WHERE r.workspace_id = $1
               AND r.provider IN ('rippling', 'bamboohr', 'deel', 'personio', 'hibob')
               AND ci.disconnected_at IS NULL
               AND r.connection_generation = COALESCE(ci.connection_generation, 0)
               AND NOT connector_source_gone(
                   r.workspace_id, r.provider, r.as_of, statement_timestamp()
               )
         ),
         active_uncollected AS (
             SELECT ci.provider, ci.updated_at AS as_of
             FROM connector_inventory ci
             WHERE ci.workspace_id = $1
               AND ci.provider IN ('rippling', 'bamboohr', 'deel', 'personio', 'hibob')
               AND connector_stopped_at($1, ci.provider) IS NULL
               AND NOT EXISTS (SELECT 1 FROM eligible_rosters er WHERE er.provider = ci.provider)
             UNION
             SELECT cfg.provider, statement_timestamp() AS as_of
             FROM unnest($2::text[]) AS cfg(provider)
             WHERE cfg.provider IN ('rippling', 'bamboohr', 'deel', 'personio', 'hibob')
               AND NOT EXISTS (SELECT 1 FROM eligible_rosters er WHERE er.provider = cfg.provider)
               AND NOT EXISTS (
                   SELECT 1 FROM connector_inventory ci
                   WHERE ci.workspace_id = $1 AND ci.provider = cfg.provider
               )
             UNION
             SELECT own.provider, statement_timestamp() AS as_of
             FROM connector_settings own
             WHERE own.workspace_id = $1 AND own.sealed_value IS NOT NULL
               AND own.provider IN ('rippling', 'bamboohr', 'deel', 'personio', 'hibob')
               AND connector_stopped_at($1, own.provider) IS NULL
               AND NOT EXISTS (SELECT 1 FROM eligible_rosters er WHERE er.provider = own.provider)
               AND NOT EXISTS (
                   SELECT 1 FROM connector_inventory ci
                   WHERE ci.workspace_id = $1 AND ci.provider = own.provider
               )
         )
         SELECT er.provider, er.as_of, er.complete, er.roster
         FROM eligible_rosters er
         UNION ALL
         SELECT au.provider, au.as_of, false AS complete, NULL::jsonb AS roster
         FROM active_uncollected au
         ORDER BY provider ASC",
    )
    .bind(workspace)
    .bind(&configured_slugs)
    .fetch_all(connection)
    .await?;

    let mut active = Vec::with_capacity(rows.len());
    let mut parsed = Vec::with_capacity(rows.len());
    let mut collected = false;
    for (provider, as_of, col_complete, roster) in rows {
        let provider = Provider::parse(&provider)
            .ok_or_else(|| sqlx::Error::Decode("unknown HR roster provider".into()))?;
        active.push(provider);
        // `hr_rosters.roster` is never null, so only an active provider with no roster has none.
        let roster = match roster {
            Some(Json(roster)) => {
                collected = true;
                roster
            }
            None => Roster {
                as_of,
                complete: false,
                people: Vec::new(),
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        };
        parsed.push((provider, col_complete, roster));
    }

    // A provider with no roster yet only makes the roster another provider recorded incomplete.
    if !collected {
        return Ok((Latest::None, active));
    }
    Ok((compose(parsed), active))
}

/// The people of `workspace`: those of the identity provider an operator chose as the source
/// ([`people_source`]), else the active HR people roster state, skipping any HR provider that is
/// disconnected, turned off or without the settings it needs, and what was read before it was
/// connected again. Returns [`Latest::None`] before any active HR connector has recorded a current-generation roster, and [`Latest::One`]
/// containing either the single active HR source's roster or a composed multi-HR roster (failing
/// closed whenever any active connected or configured HR provider has an incomplete roster or has
/// not yet recorded its first roster).
pub async fn latest(connection: &mut PgConnection, workspace: &str) -> Result<Latest, sqlx::Error> {
    let configured = configured_providers_for(workspace);
    latest_with_configured(connection, workspace, &configured).await
}

/// [`latest`] as a test reads it at `now`: a list last read in full more than
/// [`crate::roster_age::MAX_AGE_DAYS`] days ago decides nothing, and a person whose status the HR
/// system gives in a way nobody can map is a conflict, not someone who is left out in silence.
pub async fn latest_for_checks(
    connection: &mut PgConnection,
    workspace: &str,
    now: DateTime<Utc>,
) -> Result<Latest, sqlx::Error> {
    Ok(without_outdated(
        latest_for_checks_of_any_age(connection, workspace).await?,
        now,
    ))
}

/// [`latest_for_checks`] for a test that has its own setting for how old the list may be. A
/// workspace without a source of people is judged by its own list while a member's confirmation of
/// it is in force ([`people_list`]).
pub async fn latest_for_checks_of_any_age(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<Latest, sqlx::Error> {
    let latest = match latest_with_active_providers(&mut *connection, workspace).await? {
        // A connected HR system that has not delivered its list yet is a source all the same.
        (Latest::None, active) if active.is_empty() => {
            people_list::confirmed_roster(connection, workspace)
                .await?
                .map_or(Latest::None, Latest::One)
        }
        (known, _) => known,
    };
    Ok(with_unmapped_people_as_conflicts(latest))
}

fn without_outdated(latest: Latest, now: DateTime<Utc>) -> Latest {
    let Latest::One(mut recorded) = latest else {
        return latest;
    };
    let roster = &mut recorded.roster;
    if !roster.complete || !crate::roster_age::outdated(roster.as_of, now) {
        return Latest::One(recorded);
    }
    if roster.sources.is_empty() {
        roster.sources.push(SourceSummary {
            provider: recorded.provider,
            as_of: roster.as_of,
            complete: true,
            people_count: roster.people.len(),
            outdated: false,
        });
    }
    for source in &mut roster.sources {
        if crate::roster_age::outdated(source.as_of, now) {
            source.outdated = true;
            source.complete = false;
            source.people_count = 0;
        }
    }
    roster.complete = false;
    roster.people.clear();
    roster.conflicts.clear();
    Latest::One(recorded)
}

/// A conflict needs a work email to name; this stands in for a person who has none.
const NO_WORK_EMAIL: &str = "A person without a work email";

fn with_unmapped_people_as_conflicts(latest: Latest) -> Latest {
    let Latest::One(mut recorded) = latest else {
        return latest;
    };
    let provider = recorded.provider;
    let (unmapped, people): (Vec<Person>, Vec<Person>) =
        std::mem::take(&mut recorded.roster.people)
            .into_iter()
            .partition(|person| person.status == Status::Other);
    recorded.roster.people = people;
    recorded
        .roster
        .conflicts
        .extend(unmapped.into_iter().map(|person| {
            PersonConflict {
                work_email: normalize_email(person.work_email.as_deref())
                    .unwrap_or_else(|| NO_WORK_EMAIL.to_owned()),
                kind: ConflictKind::UnmappedStatus,
                records: if person.sources.is_empty() {
                    vec![PersonSource::from_person(provider, &person)]
                } else {
                    person.sources
                },
            }
        }));
    Latest::One(recorded)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn person(id: &str, start: Option<&str>, end: Option<&str>, email: Option<&str>) -> Person {
        Person {
            id: id.to_owned(),
            status: if end.is_some() {
                Status::Leaver
            } else {
                Status::Active
            },
            source_status: "ACTIVE".to_owned(),
            start_date: start.map(|day| day.parse().unwrap()),
            end_date: end.map(|day| day.parse().unwrap()),
            work_email: email.map(str::to_owned),
            manager_id: None,
            department: None,
            title: None,
            sources: Vec::new(),
            country: None,
            candidate_id: None,
            screening: None,
        }
    }

    fn roster(complete: bool) -> Roster {
        Roster {
            as_of: Utc::now(),
            complete,
            people: vec![
                person(
                    "w2",
                    Some("2026-03-02"),
                    None,
                    Some("Ana@Northwind.example"),
                ),
                person(
                    "w1",
                    Some("2026-01-05"),
                    None,
                    Some("ben@northwind.example"),
                ),
                person(
                    "w3",
                    Some("2024-06-01"),
                    Some("2026-02-27"),
                    Some("cleo@northwind.example"),
                ),
                person("w4", Some("2025-12-31"), None, None),
            ],
            sources: Vec::new(),
            conflicts: Vec::new(),
        }
    }

    #[test]
    fn a_join_by_work_email_ignores_case_and_refuses_an_ambiguous_match() {
        let mut roster = roster(true);
        assert_eq!(
            roster
                .find(MatchKey::WorkEmail, "ana@northwind.example")
                .map(|p| p.id.as_str()),
            Some("w2")
        );
        assert_eq!(
            roster.find(MatchKey::WorkEmail, "nobody@northwind.example"),
            None
        );
        roster
            .people
            .push(person("w5", None, None, Some("ana@northwind.example")));
        assert_eq!(
            roster.find(MatchKey::WorkEmail, "ana@northwind.example"),
            None
        );
    }

    #[test]
    fn scope_configured_for_workspace_isolates_workspaces_filters_non_hr_and_cleans_up_on_drop() {
        let ws_a = "hr-roster-scope-test-a";
        let ws_b = "hr-roster-scope-test-b";

        assert!(configured_providers_for(ws_a).is_empty());
        assert!(configured_providers_for(ws_b).is_empty());

        let guard_b = scope_configured_for_workspace(ws_b, [Provider::Deel]);
        {
            let _guard_a = scope_configured_for_workspace(
                ws_a,
                [
                    Provider::Rippling,
                    Provider::Github,
                    Provider::Bamboohr,
                    Provider::Deel,
                    Provider::Bamboohr,
                ],
            );
            assert_eq!(
                configured_providers_for(ws_a),
                vec![Provider::Bamboohr, Provider::Deel, Provider::Rippling]
            );
            assert_eq!(configured_providers_for(ws_b), vec![Provider::Deel]);
        }
        assert!(configured_providers_for(ws_a).is_empty());
        assert_eq!(configured_providers_for(ws_b), vec![Provider::Deel]);
        drop(guard_b);
        assert!(configured_providers_for(ws_b).is_empty());
    }
}
