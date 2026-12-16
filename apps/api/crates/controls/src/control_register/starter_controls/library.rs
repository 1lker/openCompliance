//! The starter control library: controls written in the project's own words and mapped by
//! requirement code to the shipped framework packs.

use std::{
    collections::{HashMap, HashSet},
    io,
    sync::OnceLock,
};

use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::{
    AppError, ErrorCode,
    control_register::{
        TEXT_MAX, TITLE_MAX,
        evidence_schedule::{EvidenceCadence, EvidenceInterval, EvidenceSchedule},
        text,
    },
    framework_packs::{catalogue, format::ValidPack},
};

/// The library file shipped with this build.
pub const SHIPPED: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../starter-controls/library.json"
));
const FORMAT_VERSION: u32 = 1;
const ENTRY_ID_MAX: usize = 64;

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceType {
    /// A shipped automated rule checks the control.
    AutomatedRule,
    /// Someone records evidence on a schedule.
    RecurringManualEvidence,
    /// An approved policy document.
    Policy,
    /// A record kept as the work happens.
    Record,
}

impl EvidenceType {
    /// The evidence type a control adopted from an entry of this type gets. Migration 0074
    /// maps the words of earlier adoptions with the same table.
    pub(crate) const fn cadence(self) -> EvidenceCadence {
        match self {
            Self::AutomatedRule => EvidenceCadence::ContinuousAutomated,
            Self::RecurringManualEvidence => EvidenceCadence::PeriodicManual,
            Self::Policy => EvidenceCadence::Policy,
            Self::Record => EvidenceCadence::EventDriven,
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ReviewInterval {
    Monthly,
    Quarterly,
    HalfYearly,
    Yearly,
}

impl ReviewInterval {
    pub fn months(self) -> u32 {
        match self {
            Self::Monthly => 1,
            Self::Quarterly => 3,
            Self::HalfYearly => 6,
            Self::Yearly => 12,
        }
    }

    const fn evidence_interval(self) -> EvidenceInterval {
        match self {
            Self::Monthly => EvidenceInterval::Monthly,
            Self::Quarterly => EvidenceInterval::Quarterly,
            Self::HalfYearly => EvidenceInterval::HalfYearly,
            Self::Yearly => EvidenceInterval::Yearly,
        }
    }
}

/// Requirement codes of one framework pack edition.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EntryMapping {
    pub framework: String,
    pub edition: String,
    pub requirements: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LibraryEntry {
    /// Stable across library versions.
    pub id: String,
    pub title: String,
    pub objective: String,
    pub scope: String,
    pub evidence_type: EvidenceType,
    pub review_interval: ReviewInterval,
    /// Identifier of the shipped automated rule that checks this control.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub automated_rule: Option<String>,
    /// Shipped connector tests, with their versions, that give evidence for this control
    /// alongside the evidence its type names.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub connector_tests: Vec<String>,
    pub mappings: Vec<EntryMapping>,
}

impl LibraryEntry {
    /// The automated rule and the connector tests the entry names.
    pub fn named_rules(&self) -> impl Iterator<Item = &str> {
        self.automated_rule
            .as_deref()
            .into_iter()
            .chain(self.connector_tests.iter().map(String::as_str))
    }

    /// Requirement codes this entry maps to in one pack edition.
    pub fn codes(&self, framework: &str, edition: &str) -> &[String] {
        self.mappings
            .iter()
            .find(|mapping| mapping.framework == framework && mapping.edition == edition)
            .map_or(&[], |mapping| mapping.requirements.as_slice())
    }

    /// How a control adopted from this entry is evidenced: the entry's type and automated
    /// test, and for recurring evidence one collection per review interval.
    pub(crate) fn evidence(&self) -> EvidenceSchedule {
        let cadence = self.evidence_type.cadence();
        let interval = (cadence == EvidenceCadence::PeriodicManual)
            .then(|| self.review_interval.evidence_interval());
        EvidenceSchedule::new(cadence, interval, self.automated_rule.as_deref())
    }
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Library {
    pub(crate) format_version: u32,
    pub version: i32,
    pub(crate) name: String,
    pub(crate) note: String,
    pub entries: Vec<LibraryEntry>,
}

impl Library {
    pub fn entry(&self, id: &str) -> Option<&LibraryEntry> {
        self.entries.iter().find(|entry| entry.id == id)
    }
}

/// The library shipped with this build, parsed and validated once.
fn loaded() -> &'static Result<Library, Vec<String>> {
    static LIBRARY: OnceLock<Result<Library, Vec<String>>> = OnceLock::new();
    LIBRARY.get_or_init(|| parse(SHIPPED))
}

/// Validates the shipped library before the server starts, so an invalid library stops
/// startup instead of serving an empty or partial set.
pub fn require_valid() -> io::Result<&'static Library> {
    startup_check(loaded())
}

fn startup_check(loaded: &Result<Library, Vec<String>>) -> io::Result<&Library> {
    match loaded {
        Ok(library) => Ok(library),
        Err(problems) => Err(io::Error::other(format!(
            "The shipped starter control library failed validation: {}",
            problems.join("; ")
        ))),
    }
}

/// The shipped library. The server refuses to start when it is invalid, so this only fails in
/// a process that skipped the startup check.
pub fn shipped() -> Result<&'static Library, AppError> {
    loaded().as_ref().map_err(|_| {
        tracing::error!("Shipped starter control library failed validation");
        AppError::internal(ErrorCode::AccessUnavailable)
    })
}

pub(crate) fn parse(content: &str) -> Result<Library, Vec<String>> {
    validate(deserialize(content)?, catalogue::all())
}

/// The library as written in the file, before any check of what it says.
pub(crate) fn deserialize(content: &str) -> Result<Library, Vec<String>> {
    serde_json::from_str(content).map_err(|error| vec![format!("malformed: {error}")])
}

/// Checks the library against the packs it maps to: every code must name a requirement users
/// can map controls to (not a section) in a shipped pack, and an entry names an automated
/// rule exactly when its evidence type is the automated rule. Whether a named rule exists is
/// the test catalog's check, which reports it with the rule and the codes.
pub fn validate(mut library: Library, packs: &[ValidPack]) -> Result<Library, Vec<String>> {
    let mut problems = Vec::new();
    if library.format_version != FORMAT_VERSION {
        problems.push("unsupported format version".to_owned());
    }
    if library.version < 1 {
        problems.push("library version must be positive".to_owned());
    }
    let mappable: HashMap<(&str, &str), HashSet<&str>> = packs
        .iter()
        .map(|pack| {
            (
                (pack.file.framework.as_str(), pack.file.edition.as_str()),
                pack.mappable(),
            )
        })
        .collect();
    let mut ids = HashSet::new();
    for entry in &mut library.entries {
        let id = entry.id.clone();
        if !entry_id_shape(&id) || !ids.insert(id.clone()) {
            problems.push(format!("{id}: invalid or duplicate id"));
        }
        for (value, maximum) in [
            (&mut entry.title, TITLE_MAX),
            (&mut entry.objective, TEXT_MAX),
            (&mut entry.scope, TEXT_MAX),
        ] {
            match text(value, maximum) {
                Ok(normalized) => *value = normalized,
                Err(_) => problems.push(format!("{id}: invalid text")),
            }
        }
        let mut connector_tests = HashSet::new();
        if entry.connector_tests.iter().any(|rule| {
            !connector_tests.insert(rule.as_str()) || entry.automated_rule.as_deref() == Some(rule)
        }) {
            problems.push(format!("{id}: repeated connector test"));
        }
        match (&entry.automated_rule, entry.evidence_type) {
            (Some(_), EvidenceType::AutomatedRule) => {}
            (None, evidence) if evidence != EvidenceType::AutomatedRule => {}
            _ => problems.push(format!(
                "{id}: automated rule does not match the evidence type"
            )),
        }
        if entry.mappings.is_empty() {
            problems.push(format!("{id}: no mappings"));
        }
        let mut packs_seen = HashSet::new();
        for mapping in &entry.mappings {
            if !packs_seen.insert((mapping.framework.as_str(), mapping.edition.as_str()))
                || mapping.requirements.is_empty()
            {
                problems.push(format!("{id}: repeated or empty mapping"));
            }
            let Some(codes) = mappable.get(&(mapping.framework.as_str(), mapping.edition.as_str()))
            else {
                problems.push(format!(
                    "{id}: unknown pack {}/{}",
                    mapping.framework, mapping.edition
                ));
                continue;
            };
            let mut seen = HashSet::new();
            for code in &mapping.requirements {
                if !codes.contains(code.as_str()) || !seen.insert(code) {
                    problems.push(format!(
                        "{id}: {code} is not a mappable requirement of {}/{}",
                        mapping.framework, mapping.edition
                    ));
                }
            }
        }
    }
    if problems.is_empty() {
        Ok(library)
    } else {
        Err(problems)
    }
}

fn entry_id_shape(value: &str) -> bool {
    value.len() <= ENTRY_ID_MAX
        && value.split('-').all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
        })
}

#[cfg(test)]
mod tests {}
