//! The people roster of an HR system, in one shape for every HR connector and every test that
//! joins people with identity providers, devices, training or background checks.
//!
//! A roster read in part is never a roster: [`Roster::complete`] is false whenever a listing
//! stopped early or a field could not be read, and a test that reads such a roster records
//! insufficient evidence instead of deciding on the people it happened to see.
//!
//! Each HR connector records the roster of every run with [`record`], and a test of another
//! connector reads it with [`latest`], so it never reads an HR system directly and any later HR
//! connector serves it.

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{LazyLock, RwLock},
};

use chrono::{DateTime, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, types::Json};
use utoipa::ToSchema;

use crate::connector_contract::{Observation, Provider};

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
        Provider::Rippling | Provider::Bamboohr | Provider::Deel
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
               AND r.provider IN ('rippling', 'bamboohr', 'deel')
               AND ci.disconnected_at IS NULL
               AND r.connection_generation = COALESCE(ci.connection_generation, 0)
         ),
         active_uncollected AS (
             SELECT ci.provider, ci.updated_at AS as_of
             FROM connector_inventory ci
             WHERE ci.workspace_id = $1
               AND ci.provider IN ('rippling', 'bamboohr', 'deel')
               AND ci.disconnected_at IS NULL
               AND NOT EXISTS (SELECT 1 FROM eligible_rosters er WHERE er.provider = ci.provider)
             UNION
             SELECT cfg.provider, statement_timestamp() AS as_of
             FROM unnest($2::text[]) AS cfg(provider)
             WHERE cfg.provider IN ('rippling', 'bamboohr', 'deel')
               AND NOT EXISTS (SELECT 1 FROM eligible_rosters er WHERE er.provider = cfg.provider)
               AND NOT EXISTS (
                   SELECT 1 FROM connector_inventory ci
                   WHERE ci.workspace_id = $1 AND ci.provider = cfg.provider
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

/// The active HR people roster state for `workspace`, skipping any HR provider disconnected or
/// fenced by an older `connection_generation` in `connector_inventory`. Returns [`Latest::None`]
/// before any active HR connector has recorded a current-generation roster, and [`Latest::One`]
/// containing either the single active HR source's roster or a composed multi-HR roster (failing
/// closed whenever any active connected or configured HR provider has an incomplete roster or has
/// not yet recorded its first roster).
pub async fn latest(connection: &mut PgConnection, workspace: &str) -> Result<Latest, sqlx::Error> {
    let configured = configured_providers_for(workspace);
    latest_with_configured(connection, workspace, &configured).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(value: &str) -> DateTime<Utc> {
        DateTime::parse_from_rfc3339(value)
            .unwrap()
            .with_timezone(&Utc)
    }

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

    fn person_with_status(
        id: &str,
        status: Status,
        source_status: &str,
        start: Option<&str>,
        end: Option<&str>,
        email: Option<&str>,
    ) -> Person {
        Person {
            id: id.to_owned(),
            status,
            source_status: source_status.to_owned(),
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

    fn day(value: &str) -> NaiveDate {
        value.parse().unwrap()
    }

    #[test]
    fn joiners_and_leavers_are_the_people_whose_dates_fall_in_the_period() {
        let listed = roster(true)
            .joiners_and_leavers(day("2026-01-01"), day("2026-03-31"))
            .unwrap();
        let ids = |people: &[Person]| people.iter().map(|p| p.id.clone()).collect::<Vec<_>>();
        assert_eq!(ids(&listed.joiners), ["w1", "w2"]);
        assert_eq!(ids(&listed.leavers), ["w3"]);
    }

    #[test]
    fn a_roster_not_read_in_full_lists_no_joiners_or_leavers() {
        assert_eq!(
            roster(false).joiners_and_leavers(day("2026-01-01"), day("2026-03-31")),
            None
        );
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
    fn a_roster_not_read_in_full_matches_nobody() {
        assert_eq!(
            roster(false).find(MatchKey::WorkEmail, "ana@northwind.example"),
            None
        );
        assert_eq!(roster(false).find(MatchKey::PersonId, "w2"), None);
    }

    #[test]
    fn both_days_of_the_period_count_and_one_person_can_join_and_leave_in_it() {
        let mut roster = roster(true);
        roster.people.push(person(
            "w6",
            Some("2026-01-01"),
            Some("2026-03-31"),
            Some("fen@northwind.example"),
        ));
        let listed = roster
            .joiners_and_leavers(day("2026-01-01"), day("2026-03-31"))
            .unwrap();
        let ids = |people: &[Person]| people.iter().map(|p| p.id.clone()).collect::<Vec<_>>();
        assert_eq!(ids(&listed.joiners), ["w6", "w1", "w2"]);
        assert_eq!(ids(&listed.leavers), ["w3", "w6"]);
        let one_day = roster
            .joiners_and_leavers(day("2026-03-02"), day("2026-03-02"))
            .unwrap();
        assert_eq!(ids(&one_day.joiners), ["w2"]);
    }

    #[test]
    fn source_names_and_multiple_sources_detail_format_cleanly() {
        assert_eq!(source_name(Provider::Rippling), "Rippling");
        assert_eq!(source_name(Provider::Bamboohr), "BambooHR");
        assert_eq!(source_name(Provider::Deel), "Deel");
        assert_eq!(
            format_provider_names(&[Provider::Bamboohr, Provider::Deel]),
            "BambooHR and Deel"
        );
        assert_eq!(
            format_provider_names(&[Provider::Bamboohr, Provider::Deel, Provider::Rippling]),
            "BambooHR, Deel, and Rippling"
        );
        assert_eq!(
            multiple_sources_detail(&[Provider::Bamboohr, Provider::Deel]),
            "Two HR sources have people rosters for this workspace (BambooHR and Deel). Disconnect the HR source that is no longer used and run this check again."
        );
        assert_eq!(
            multiple_sources_detail(&[Provider::Bamboohr, Provider::Deel, Provider::Rippling]),
            "3 HR sources have people rosters for this workspace (BambooHR, Deel, and Rippling). Disconnect the HR sources that are no longer used and run this check again."
        );
        let conflict = Latest::Multiple(vec![Provider::Bamboohr, Provider::Deel]);
        assert!(conflict.single().is_none());
        assert_eq!(
            conflict.conflicting_providers(),
            &[Provider::Bamboohr, Provider::Deel]
        );
        assert_eq!(
            conflict.into_parts(),
            (None, vec![Provider::Bamboohr, Provider::Deel])
        );
    }

    #[test]
    fn single_source_compose_preserves_legacy_json_parity_and_helpers() {
        let single_roster = Roster {
            as_of: at("2026-12-06T10:00:00Z"),
            complete: true,
            people: vec![person(
                "w-1",
                Some("2025-01-10"),
                None,
                Some("ana@northwind.example"),
            )],
            sources: Vec::new(),
            conflicts: Vec::new(),
        };
        let composed = compose(vec![(Provider::Bamboohr, true, single_roster.clone())]);
        let recorded = composed.single().expect("single source recorded");
        assert_eq!(recorded.provider, Provider::Bamboohr);
        assert_eq!(recorded.providers(), vec![Provider::Bamboohr]);
        assert_eq!(recorded.source_label(), "BambooHR");
        assert_eq!(recorded.source_slugs(), "bamboohr");
        assert!(recorded.incomplete_providers().is_empty());
        assert_eq!(recorded.roster.people[0].id, "w-1");
        assert_eq!(
            recorded.roster.people[0].source_label(recorded.provider),
            "BambooHR"
        );
        assert_eq!(
            recorded.roster.people[0].source_external_ref(recorded.provider),
            "bamboohr:w-1"
        );

        let serialized = serde_json::to_value(&recorded.roster).unwrap();
        let roster_obj = serialized.as_object().unwrap();
        assert!(!roster_obj.contains_key("sources"));
        assert!(!roster_obj.contains_key("conflicts"));
        let person_obj = serialized["people"][0].as_object().unwrap();
        for omitted in ["sources", "country", "candidateId", "screening"] {
            assert!(!person_obj.contains_key(omitted), "unexpected {omitted}");
        }

        // Legacy JSON without any new fields deserializes cleanly.
        let deserialized: Roster = serde_json::from_value(serialized).unwrap();
        assert_eq!(deserialized, single_roster);

        // Single incomplete row clears people.
        let incomplete = compose(vec![(Provider::Rippling, false, single_roster)]);
        let inc = incomplete.single().unwrap();
        assert!(!inc.roster.complete);
        assert!(inc.roster.people.is_empty());
        assert_eq!(inc.incomplete_providers(), vec![Provider::Rippling]);
        assert!(incomplete_roster_detail(inc).contains("Rippling"));
        assert!(incomplete_roster_detail(inc).contains("was not read in full"));
    }

    #[test]
    fn compose_merges_two_and_three_sources_with_active_overriding_leaver_and_backfill() {
        let older = at("2026-12-05T08:00:00Z");
        let newer = at("2026-12-06T12:00:00Z");
        let newest = at("2026-12-06T15:00:00Z");

        // Contractor converted to FTE: Leaver in Deel (with screening), Active in BambooHR (no screening).
        let mut deel_contractor = person_with_status(
            "d-conv",
            Status::Leaver,
            "TERMINATED",
            Some("2024-01-01"),
            Some("2025-12-31"),
            Some("Converted@Northwind.example"),
        );
        deel_contractor.department = Some("Contractors".to_owned());
        deel_contractor.screening = Some(PersonScreening {
            record_id: Some("scr-1".to_owned()),
            status: "completed".to_owned(),
            outcome_category: Some("clear".to_owned()),
            completed_on: Some(day("2023-12-20")),
        });
        let mut bhr_fte = person_with_status(
            "b-conv",
            Status::Active,
            "Active",
            Some("2026-01-01"),
            None,
            Some("converted@northwind.example"),
        );
        bhr_fte.department = Some("Engineering".to_owned());
        bhr_fte.title = Some("Staff Engineer".to_owned());

        // Agreeing dual-active person: fresher BambooHR lacks start_date and title, older Deel provides them.
        let mut bhr_dual_active = person_with_status(
            "b-dual",
            Status::Active,
            "Active",
            None,
            None,
            Some("dual@northwind.example"),
        );
        bhr_dual_active.department = Some("Product".to_owned());
        let mut deel_dual_active = person_with_status(
            "d-dual",
            Status::Active,
            "ACTIVE",
            Some("2025-05-01"),
            None,
            Some("dual@northwind.example"),
        );
        deel_dual_active.title = Some("PM".to_owned());
        deel_dual_active.country = Some("GB".to_owned());

        // Agreeing dual-leaver: same end_date, one provides start_date.
        let bhr_leaver = person_with_status(
            "b-left",
            Status::Leaver,
            "Inactive",
            None,
            Some("2026-11-01"),
            Some("shared-leaver@northwind.example"),
        );
        let deel_leaver = person_with_status(
            "d-left",
            Status::Leaver,
            "OFFBOARDED",
            Some("2023-03-01"),
            Some("2026-11-01"),
            Some("shared-leaver@northwind.example"),
        );

        // Agreeing dual-not-started: one provides start_date.
        let bhr_upcoming = person_with_status(
            "b-next",
            Status::NotStarted,
            "Onboarding",
            Some("2027-01-15"),
            None,
            Some("next@northwind.example"),
        );
        let deel_upcoming = person_with_status(
            "d-next",
            Status::NotStarted,
            "PENDING",
            None,
            None,
            Some("next@northwind.example"),
        );

        // Disjoint people + person without work email + single-provider duplicate email.
        let bhr_only = person_with_status(
            "b-only",
            Status::Active,
            "Active",
            Some("2025-02-01"),
            None,
            Some("bhr-only@northwind.example"),
        );
        let deel_no_email =
            person_with_status("d-noemail", Status::Leaver, "TERMINATED", None, None, None);
        let deel_dup_1 = person_with_status(
            "d-dup-1",
            Status::Active,
            "ACTIVE",
            None,
            None,
            Some("same-provider-dup@northwind.example"),
        );
        let deel_dup_2 = person_with_status(
            "d-dup-2",
            Status::Leaver,
            "TERMINATED",
            None,
            Some("2026-10-01"),
            Some("same-provider-dup@northwind.example"),
        );

        let composed = compose(vec![
            (
                Provider::Deel,
                true,
                Roster {
                    as_of: older,
                    complete: true,
                    people: vec![
                        deel_contractor,
                        deel_dual_active,
                        deel_leaver,
                        deel_upcoming,
                        deel_no_email,
                        deel_dup_1,
                        deel_dup_2,
                    ],
                    sources: Vec::new(),
                    conflicts: Vec::new(),
                },
            ),
            (
                Provider::Bamboohr,
                true,
                Roster {
                    as_of: newer,
                    complete: true,
                    people: vec![bhr_fte, bhr_dual_active, bhr_leaver, bhr_upcoming, bhr_only],
                    sources: Vec::new(),
                    conflicts: Vec::new(),
                },
            ),
        ]);

        let recorded = composed.single().expect("composed roster");
        assert_eq!(recorded.provider, Provider::Bamboohr);
        assert_eq!(
            recorded.providers(),
            vec![Provider::Bamboohr, Provider::Deel]
        );
        assert_eq!(recorded.source_label(), "BambooHR and Deel");
        assert_eq!(recorded.source_slugs(), "bamboohr,deel");
        assert_eq!(
            recorded.roster.as_of, older,
            "oldest as_of governs freshness"
        );
        assert!(recorded.roster.complete);
        assert!(recorded.roster.conflicts.is_empty());

        // Active overrides leaver: active org fields kept, screening backfilled from Deel.
        let converted = recorded
            .roster
            .find(MatchKey::WorkEmail, "converted@northwind.example")
            .unwrap();
        assert_eq!(converted.id, "bamboohr:b-conv");
        assert_eq!(converted.status, Status::Active);
        assert_eq!(converted.start_date, Some(day("2026-01-01")));
        assert_eq!(converted.end_date, None);
        assert_eq!(converted.department.as_deref(), Some("Engineering"));
        assert_eq!(converted.title.as_deref(), Some("Staff Engineer"));
        assert_eq!(
            converted
                .screening
                .as_ref()
                .and_then(|s| s.record_id.as_deref()),
            Some("scr-1")
        );
        assert_eq!(
            converted.source_label(recorded.provider),
            "BambooHR and Deel"
        );
        assert_eq!(
            converted.source_external_ref(recorded.provider),
            "bamboohr:b-conv"
        );
        assert_eq!(converted.sources.len(), 2);

        // Dual active: freshest primary ID (BambooHR), backfills start_date, title, country from Deel.
        let dual = recorded
            .roster
            .find(MatchKey::WorkEmail, "dual@northwind.example")
            .unwrap();
        assert_eq!(dual.id, "bamboohr:b-dual");
        assert_eq!(dual.start_date, Some(day("2025-05-01")));
        assert_eq!(dual.department.as_deref(), Some("Product"));
        assert_eq!(dual.title.as_deref(), Some("PM"));
        assert_eq!(dual.country.as_deref(), Some("GB"));

        // Dual leaver: end_date preserved, start_date backfilled.
        let shared_leaver = recorded
            .roster
            .find(MatchKey::WorkEmail, "shared-leaver@northwind.example")
            .unwrap();
        assert_eq!(shared_leaver.id, "bamboohr:b-left");
        assert_eq!(shared_leaver.status, Status::Leaver);
        assert_eq!(shared_leaver.start_date, Some(day("2023-03-01")));
        assert_eq!(shared_leaver.end_date, Some(day("2026-11-01")));

        // Dual not-started: start_date backfilled.
        let upcoming = recorded
            .roster
            .find(MatchKey::WorkEmail, "next@northwind.example")
            .unwrap();
        assert_eq!(upcoming.status, Status::NotStarted);
        assert_eq!(upcoming.start_date, Some(day("2027-01-15")));

        // Single-provider duplicate remains unmerged so find() flags ambiguity.
        assert!(
            recorded
                .roster
                .find(MatchKey::WorkEmail, "same-provider-dup@northwind.example")
                .is_none()
        );
        assert_eq!(
            recorded
                .roster
                .people
                .iter()
                .filter(|p| p.work_email.as_deref() == Some("same-provider-dup@northwind.example"))
                .count(),
            2
        );

        // No-email person preserved with namespaced ID.
        let no_email = recorded
            .roster
            .people
            .iter()
            .find(|p| p.id == "deel:d-noemail")
            .unwrap();
        assert_eq!(no_email.source_label(recorded.provider), "Deel");

        // Three-source merge formats "BambooHR, Deel, and Rippling" and tracks all 3 sources.
        let three = compose(vec![
            (
                Provider::Rippling,
                true,
                Roster {
                    as_of: newest,
                    complete: true,
                    people: vec![person(
                        "r-1",
                        Some("2025-01-01"),
                        None,
                        Some("r@northwind.example"),
                    )],
                    sources: Vec::new(),
                    conflicts: Vec::new(),
                },
            ),
            (
                Provider::Bamboohr,
                true,
                Roster {
                    as_of: newer,
                    complete: true,
                    people: vec![person(
                        "b-1",
                        Some("2025-01-01"),
                        None,
                        Some("b@northwind.example"),
                    )],
                    sources: Vec::new(),
                    conflicts: Vec::new(),
                },
            ),
            (
                Provider::Deel,
                true,
                Roster {
                    as_of: older,
                    complete: true,
                    people: vec![person(
                        "d-1",
                        Some("2025-01-01"),
                        None,
                        Some("d@northwind.example"),
                    )],
                    sources: Vec::new(),
                    conflicts: Vec::new(),
                },
            ),
        ]);
        let three_rec = three.single().unwrap();
        assert_eq!(three_rec.source_label(), "BambooHR, Deel, and Rippling");
        assert_eq!(three_rec.source_slugs(), "bamboohr,deel,rippling");
        assert_eq!(three_rec.roster.as_of, older);
        assert_eq!(three_rec.roster.people.len(), 3);
    }

    #[test]
    fn compose_reports_all_five_conflict_kinds_without_guessing() {
        let t1 = at("2026-12-06T09:00:00Z");
        let t2 = at("2026-12-06T10:00:00Z");

        let bhr_people = vec![
            // 1. ConflictingStatus: Active vs NotStarted
            person_with_status(
                "b-1",
                Status::Active,
                "Active",
                Some("2026-01-01"),
                None,
                Some("c-status-an@northwind.example"),
            ),
            // 2. ConflictingStatus: Leaver vs NotStarted
            person_with_status(
                "b-2",
                Status::Leaver,
                "Inactive",
                Some("2025-01-01"),
                Some("2026-06-01"),
                Some("c-status-ln@northwind.example"),
            ),
            // 3. UnmappedStatus: Other vs Active
            person_with_status(
                "b-3",
                Status::Other,
                "LOA",
                Some("2025-01-01"),
                None,
                Some("c-unmapped@northwind.example"),
            ),
            // 4. ConflictingStartDate (Active vs Active)
            person_with_status(
                "b-4",
                Status::Active,
                "Active",
                Some("2025-01-01"),
                None,
                Some("c-start-active@northwind.example"),
            ),
            // 5. ConflictingStartDate (NotStarted vs NotStarted)
            person_with_status(
                "b-5",
                Status::NotStarted,
                "Onboarding",
                Some("2027-01-01"),
                None,
                Some("c-start-ns@northwind.example"),
            ),
            // 6. ConflictingStartDate (Leaver vs Leaver with identical end_date)
            person_with_status(
                "b-6",
                Status::Leaver,
                "Inactive",
                Some("2024-01-01"),
                Some("2026-05-01"),
                Some("c-start-leaver@northwind.example"),
            ),
            // 7. ConflictingEndDate (distinct Some dates)
            person_with_status(
                "b-7",
                Status::Leaver,
                "Inactive",
                Some("2024-01-01"),
                Some("2026-05-01"),
                Some("c-end-diff@northwind.example"),
            ),
            // 8. ConflictingEndDate (Some vs None)
            person_with_status(
                "b-8",
                Status::Leaver,
                "Inactive",
                Some("2024-01-01"),
                Some("2026-05-01"),
                Some("c-end-none@northwind.example"),
            ),
            // 9. DuplicateWorkEmail across multi-source match
            person_with_status(
                "b-9a",
                Status::Active,
                "Active",
                None,
                None,
                Some("c-dup@northwind.example"),
            ),
            person_with_status(
                "b-9b",
                Status::Active,
                "Active",
                None,
                None,
                Some("c-dup@northwind.example"),
            ),
        ];
        let deel_people = vec![
            person_with_status(
                "d-1",
                Status::NotStarted,
                "PENDING",
                Some("2027-01-01"),
                None,
                Some("c-status-an@northwind.example"),
            ),
            person_with_status(
                "d-2",
                Status::NotStarted,
                "PENDING",
                Some("2027-01-01"),
                None,
                Some("c-status-ln@northwind.example"),
            ),
            person_with_status(
                "d-3",
                Status::Active,
                "ACTIVE",
                Some("2025-01-01"),
                None,
                Some("c-unmapped@northwind.example"),
            ),
            person_with_status(
                "d-4",
                Status::Active,
                "ACTIVE",
                Some("2025-02-01"),
                None,
                Some("c-start-active@northwind.example"),
            ),
            person_with_status(
                "d-5",
                Status::NotStarted,
                "PENDING",
                Some("2027-02-01"),
                None,
                Some("c-start-ns@northwind.example"),
            ),
            person_with_status(
                "d-6",
                Status::Leaver,
                "TERMINATED",
                Some("2024-06-01"),
                Some("2026-05-01"),
                Some("c-start-leaver@northwind.example"),
            ),
            person_with_status(
                "d-7",
                Status::Leaver,
                "TERMINATED",
                Some("2024-01-01"),
                Some("2026-05-02"),
                Some("c-end-diff@northwind.example"),
            ),
            person_with_status(
                "d-8",
                Status::Leaver,
                "TERMINATED",
                Some("2024-01-01"),
                None,
                Some("c-end-none@northwind.example"),
            ),
            person_with_status(
                "d-9",
                Status::Active,
                "ACTIVE",
                None,
                None,
                Some("c-dup@northwind.example"),
            ),
        ];

        let composed = compose(vec![
            (
                Provider::Bamboohr,
                true,
                Roster {
                    as_of: t1,
                    complete: true,
                    people: bhr_people,
                    sources: Vec::new(),
                    conflicts: Vec::new(),
                },
            ),
            (
                Provider::Deel,
                true,
                Roster {
                    as_of: t2,
                    complete: true,
                    people: deel_people,
                    sources: Vec::new(),
                    conflicts: Vec::new(),
                },
            ),
        ]);
        let recorded = composed.single().unwrap();
        assert!(recorded.roster.complete);
        assert!(
            recorded.roster.people.is_empty(),
            "conflicting people must never be guessed into people"
        );
        let kinds: BTreeMap<&str, ConflictKind> = recorded
            .roster
            .conflicts
            .iter()
            .map(|c| (c.work_email.as_str(), c.kind))
            .collect();
        assert_eq!(kinds.len(), 9);
        assert_eq!(
            kinds["c-status-an@northwind.example"],
            ConflictKind::ConflictingStatus
        );
        assert_eq!(
            kinds["c-status-ln@northwind.example"],
            ConflictKind::ConflictingStatus
        );
        assert_eq!(
            kinds["c-unmapped@northwind.example"],
            ConflictKind::UnmappedStatus
        );
        assert_eq!(
            kinds["c-start-active@northwind.example"],
            ConflictKind::ConflictingStartDate
        );
        assert_eq!(
            kinds["c-start-ns@northwind.example"],
            ConflictKind::ConflictingStartDate
        );
        assert_eq!(
            kinds["c-start-leaver@northwind.example"],
            ConflictKind::ConflictingStartDate
        );
        assert_eq!(
            kinds["c-end-diff@northwind.example"],
            ConflictKind::ConflictingEndDate
        );
        assert_eq!(
            kinds["c-end-none@northwind.example"],
            ConflictKind::ConflictingEndDate
        );
        assert_eq!(
            kinds["c-dup@northwind.example"],
            ConflictKind::DuplicateWorkEmail
        );

        let obs = conflict_observations(&recorded.roster.conflicts, t2);
        assert_eq!(obs.len(), 9);
        assert_eq!(obs[0].key, "hr-roster-conflict-0");
        assert_eq!(obs[0].label, "Conflicting HR record");
        assert_eq!(obs[0].source, "Open Compliance people roster");
        assert!(obs[0].detail.contains("BambooHR"));
        assert!(obs[0].detail.contains("Deel"));
    }

    #[test]
    fn compose_fails_closed_when_any_active_source_is_incomplete() {
        let t_complete = at("2026-12-06T12:00:00Z");
        let t_incomplete = at("2026-12-06T08:00:00Z");
        let composed = compose(vec![
            (
                Provider::Bamboohr,
                true,
                Roster {
                    as_of: t_complete,
                    complete: true,
                    people: vec![person(
                        "b-1",
                        Some("2025-01-01"),
                        None,
                        Some("ana@northwind.example"),
                    )],
                    sources: Vec::new(),
                    conflicts: Vec::new(),
                },
            ),
            (
                Provider::Deel,
                false,
                Roster {
                    as_of: t_incomplete,
                    complete: false,
                    people: Vec::new(),
                    sources: Vec::new(),
                    conflicts: Vec::new(),
                },
            ),
        ]);
        let recorded = composed.single().unwrap();
        assert!(!recorded.roster.complete);
        assert!(recorded.roster.people.is_empty());
        assert_eq!(recorded.roster.as_of, t_incomplete);
        assert_eq!(recorded.incomplete_providers(), vec![Provider::Deel]);
        let detail = incomplete_roster_detail(recorded);
        assert!(detail.contains("BambooHR and Deel"), "{detail}");
        assert!(
            detail.contains("Deel (as of 6 Dec 2026, 08:00 UTC)"),
            "{detail}"
        );
    }

    #[test]
    fn compose_collapses_duplicate_providers_and_fails_closed_without_duplicate_summaries() {
        let t1 = at("2026-12-06T08:00:00Z");
        let t2 = at("2026-12-06T10:00:00Z");
        let t3 = at("2026-12-06T12:00:00Z");

        let make_roster = |as_of, id, email| Roster {
            as_of,
            complete: true,
            people: vec![person(id, Some("2025-01-01"), None, Some(email))],
            sources: Vec::new(),
            conflicts: Vec::new(),
        };

        // Duplicate Deel alone fails closed with a single provider (never "Deel and Deel" / "deel,deel").
        let dup_only = compose(vec![
            (
                Provider::Deel,
                true,
                make_roster(t2, "d-1", "a@northwind.example"),
            ),
            (
                Provider::Deel,
                true,
                make_roster(t1, "d-2", "b@northwind.example"),
            ),
        ]);
        let dup_rec = dup_only.single().unwrap();
        assert!(!dup_rec.roster.complete);
        assert!(dup_rec.roster.people.is_empty());
        assert_eq!(dup_rec.roster.as_of, t1);
        assert_eq!(dup_rec.providers(), vec![Provider::Deel]);
        assert_eq!(dup_rec.source_label(), "Deel");
        assert_eq!(dup_rec.source_slugs(), "deel");
        assert_eq!(dup_rec.incomplete_providers(), vec![Provider::Deel]);

        // Duplicate Deel alongside BambooHR emits one SourceSummary for Deel and fails closed.
        let dup_with_bhr = compose(vec![
            (
                Provider::Bamboohr,
                true,
                make_roster(t3, "b-1", "a@northwind.example"),
            ),
            (
                Provider::Deel,
                true,
                make_roster(t2, "d-1", "a@northwind.example"),
            ),
            (
                Provider::Deel,
                true,
                make_roster(t1, "d-2", "b@northwind.example"),
            ),
        ]);
        let rec = dup_with_bhr.single().unwrap();
        assert!(!rec.roster.complete);
        assert!(rec.roster.people.is_empty());
        assert_eq!(rec.roster.as_of, t1);
        assert_eq!(rec.roster.sources.len(), 2);
        assert_eq!(rec.providers(), vec![Provider::Bamboohr, Provider::Deel]);
        assert_eq!(rec.source_label(), "BambooHR and Deel");
        assert_eq!(rec.source_slugs(), "bamboohr,deel");
        assert_eq!(rec.incomplete_providers(), vec![Provider::Deel]);
        let deel_summary = rec
            .roster
            .sources
            .iter()
            .find(|s| s.provider == Provider::Deel)
            .unwrap();
        assert!(!deel_summary.complete);
        assert_eq!(deel_summary.as_of, t1);
        assert_eq!(deel_summary.people_count, 0);
    }

    #[test]
    fn compose_clears_disagreeing_attributes_and_field_conflict_reports_them_order_independently() {
        let older = at("2026-12-05T08:00:00Z");
        let newer = at("2026-12-06T12:00:00Z");

        // Run in both sync orders (BambooHR fresher vs Deel fresher) to verify sync-order independence.
        for (bhr_time, deel_time) in [(newer, older), (older, newer)] {
            let mut bhr_dual = person_with_status(
                "b-1",
                Status::Active,
                "Active",
                Some("2026-01-10"),
                None,
                Some("disagree@northwind.example"),
            );
            bhr_dual.title = Some("Contractor".to_owned());
            bhr_dual.department = Some("Sales".to_owned());
            bhr_dual.country = Some("US".to_owned());
            bhr_dual.candidate_id = Some("cand-bhr".to_owned());
            bhr_dual.screening = Some(PersonScreening {
                record_id: Some("scr-bhr".to_owned()),
                status: "completed".to_owned(),
                outcome_category: Some("clear".to_owned()),
                completed_on: Some(day("2026-01-05")),
            });

            let mut deel_dual = person_with_status(
                "d-1",
                Status::Active,
                "ACTIVE",
                Some("2026-01-10"),
                None,
                Some("disagree@northwind.example"),
            );
            deel_dual.title = Some("Staff Engineer".to_owned());
            deel_dual.department = Some("Engineering".to_owned());
            deel_dual.country = Some("DE".to_owned());
            deel_dual.candidate_id = Some("cand-deel".to_owned());
            deel_dual.screening = Some(PersonScreening {
                record_id: Some("scr-deel".to_owned()),
                status: "completed".to_owned(),
                outcome_category: Some("adverse".to_owned()),
                completed_on: Some(day("2026-01-05")),
            });

            // Agreeing dual-active person (case/whitespace differences normalize cleanly).
            let mut bhr_agree = person_with_status(
                "b-2",
                Status::Active,
                "Active",
                Some("2026-01-10"),
                None,
                Some("agree@northwind.example"),
            );
            bhr_agree.title = Some("Staff Engineer".to_owned());
            bhr_agree.department = Some("Engineering".to_owned());
            bhr_agree.country = Some("gb".to_owned());
            bhr_agree.candidate_id = Some("cand-42".to_owned());
            bhr_agree.screening = Some(PersonScreening {
                record_id: Some("scr-a".to_owned()),
                status: "COMPLETED".to_owned(),
                outcome_category: Some("Clear".to_owned()),
                completed_on: Some(day("2026-01-02")),
            });

            let mut deel_agree = person_with_status(
                "d-2",
                Status::Active,
                "ACTIVE",
                Some("2026-01-10"),
                None,
                Some("agree@northwind.example"),
            );
            deel_agree.title = Some(" staff engineer ".to_owned());
            deel_agree.department = Some("ENGINEERING".to_owned());
            deel_agree.country = Some("GB".to_owned());
            deel_agree.candidate_id = Some(" cand-42 ".to_owned());
            deel_agree.screening = Some(PersonScreening {
                record_id: Some("scr-b".to_owned()),
                status: " completed ".to_owned(),
                outcome_category: Some(" clear ".to_owned()),
                completed_on: Some(day("2026-01-02")),
            });

            // Contractor converted to FTE: Active in BambooHR (clear screening) vs Leaver in Deel
            // (rejected screening & old department). Active department wins, screening conflicts!
            let mut bhr_conv = person_with_status(
                "b-3",
                Status::Active,
                "Active",
                Some("2026-02-01"),
                None,
                Some("conv@northwind.example"),
            );
            bhr_conv.department = Some("Engineering".to_owned());
            bhr_conv.screening = Some(PersonScreening {
                record_id: Some("scr-c1".to_owned()),
                status: "completed".to_owned(),
                outcome_category: Some("clear".to_owned()),
                completed_on: Some(day("2026-01-20")),
            });

            let mut deel_conv = person_with_status(
                "d-3",
                Status::Leaver,
                "TERMINATED",
                Some("2024-01-01"),
                Some("2025-12-31"),
                Some("conv@northwind.example"),
            );
            deel_conv.department = Some("Contractors".to_owned());
            deel_conv.screening = Some(PersonScreening {
                record_id: Some("scr-c2".to_owned()),
                status: "completed".to_owned(),
                outcome_category: Some("rejected".to_owned()),
                completed_on: Some(day("2023-12-20")),
            });

            let composed = compose(vec![
                (
                    Provider::Bamboohr,
                    true,
                    Roster {
                        as_of: bhr_time,
                        complete: true,
                        people: vec![bhr_dual, bhr_agree, bhr_conv],
                        sources: Vec::new(),
                        conflicts: Vec::new(),
                    },
                ),
                (
                    Provider::Deel,
                    true,
                    Roster {
                        as_of: deel_time,
                        complete: true,
                        people: vec![deel_dual, deel_agree, deel_conv],
                        sources: Vec::new(),
                        conflicts: Vec::new(),
                    },
                ),
            ]);
            let recorded = composed.single().unwrap();

            let disagree = recorded
                .roster
                .find(MatchKey::WorkEmail, "disagree@northwind.example")
                .unwrap();
            assert_eq!(disagree.title, None);
            assert_eq!(disagree.department, None);
            assert_eq!(disagree.country, None);
            assert_eq!(disagree.candidate_id, None);
            assert_eq!(disagree.screening, None);
            for kind in [
                FieldConflictKind::Title,
                FieldConflictKind::Department,
                FieldConflictKind::Country,
                FieldConflictKind::CandidateId,
                FieldConflictKind::Screening,
            ] {
                assert_eq!(
                    disagree.field_conflict(kind),
                    Some(PersonFieldConflict {
                        field: kind,
                        providers: vec![Provider::Bamboohr, Provider::Deel],
                    }),
                    "expected conflict on {kind:?}"
                );
            }

            let agree = recorded
                .roster
                .find(MatchKey::WorkEmail, "agree@northwind.example")
                .unwrap();
            assert!(agree.title.is_some());
            assert!(agree.department.is_some());
            assert!(agree.country.is_some());
            assert!(agree.candidate_id.is_some());
            assert!(agree.screening.is_some());
            for kind in [
                FieldConflictKind::Title,
                FieldConflictKind::Department,
                FieldConflictKind::Country,
                FieldConflictKind::CandidateId,
                FieldConflictKind::Screening,
            ] {
                assert_eq!(agree.field_conflict(kind), None);
            }

            let conv = recorded
                .roster
                .find(MatchKey::WorkEmail, "conv@northwind.example")
                .unwrap();
            assert_eq!(conv.department.as_deref(), Some("Engineering"));
            assert_eq!(conv.field_conflict(FieldConflictKind::Department), None);
            assert_eq!(conv.screening, None);
            assert_eq!(
                conv.field_conflict(FieldConflictKind::Screening),
                Some(PersonFieldConflict {
                    field: FieldConflictKind::Screening,
                    providers: vec![Provider::Bamboohr, Provider::Deel],
                })
            );
        }

        // Legacy PersonSource JSON without the 5 new optional fields deserializes cleanly.
        let legacy: PersonSource = serde_json::from_value(serde_json::json!({
            "provider": "deel",
            "personId": "d-legacy",
            "status": "active",
            "sourceStatus": "ACTIVE",
            "startDate": "2026-01-01"
        }))
        .unwrap();
        assert_eq!(legacy.department, None);
        assert_eq!(legacy.title, None);
        assert_eq!(legacy.country, None);
        assert_eq!(legacy.candidate_id, None);
        assert_eq!(legacy.screening, None);
    }

    #[test]
    fn compose_reports_conflicting_end_date_for_not_started_entries_and_backfills_when_one_is_none()
    {
        let t1 = at("2026-12-06T09:00:00Z");
        let t2 = at("2026-12-06T10:00:00Z");

        let composed = compose(vec![
            (
                Provider::Bamboohr,
                true,
                Roster {
                    as_of: t1,
                    complete: true,
                    people: vec![
                        person_with_status(
                            "b-diff",
                            Status::NotStarted,
                            "Onboarding",
                            Some("2027-01-10"),
                            Some("2027-06-30"),
                            Some("ns-diff@northwind.example"),
                        ),
                        person_with_status(
                            "b-fill",
                            Status::NotStarted,
                            "Onboarding",
                            Some("2027-01-10"),
                            Some("2027-06-30"),
                            Some("ns-fill@northwind.example"),
                        ),
                    ],
                    sources: Vec::new(),
                    conflicts: Vec::new(),
                },
            ),
            (
                Provider::Deel,
                true,
                Roster {
                    as_of: t2,
                    complete: true,
                    people: vec![
                        person_with_status(
                            "d-diff",
                            Status::NotStarted,
                            "PENDING",
                            Some("2027-01-10"),
                            Some("2027-07-15"),
                            Some("ns-diff@northwind.example"),
                        ),
                        person_with_status(
                            "d-fill",
                            Status::NotStarted,
                            "PENDING",
                            Some("2027-01-10"),
                            None,
                            Some("ns-fill@northwind.example"),
                        ),
                    ],
                    sources: Vec::new(),
                    conflicts: Vec::new(),
                },
            ),
        ]);

        let recorded = composed.single().unwrap();
        assert_eq!(recorded.roster.conflicts.len(), 1);
        assert_eq!(
            recorded.roster.conflicts[0].work_email,
            "ns-diff@northwind.example"
        );
        assert_eq!(
            recorded.roster.conflicts[0].kind,
            ConflictKind::ConflictingEndDate
        );
        assert!(
            recorded
                .roster
                .find(MatchKey::WorkEmail, "ns-diff@northwind.example")
                .is_none()
        );
        let filled = recorded
            .roster
            .find(MatchKey::WorkEmail, "ns-fill@northwind.example")
            .unwrap();
        assert_eq!(filled.end_date, Some(day("2027-06-30")));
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
