//! The starter control library: controls written in the project's own words and mapped by
//! requirement code to the shipped framework packs.

use std::{
    collections::{HashMap, HashSet},
    sync::OnceLock,
};

use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use open_compliance_api::google_workspace;

use crate::{
    control_register::text,
    framework_packs::{catalogue, format::ValidPack},
    github_approval,
};

const SHIPPED: &str = include_str!("../../../starter-controls/library.json");
const FORMAT_VERSION: u32 = 1;
const ENTRY_ID_MAX: usize = 64;
const TITLE_MAX: usize = 160;
const TEXT_MAX: usize = 2000;

/// Automated rules the product ships, by the identifier their check results carry.
fn shipped_rules() -> [&'static str; 2] {
    [
        github_approval::RULE_VERSION,
        google_workspace::RULE_VERSION,
    ]
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum EvidenceType {
    /// A shipped automated rule checks the control.
    AutomatedRule,
    /// Someone records evidence on a schedule.
    RecurringManualEvidence,
    /// An approved policy document.
    Policy,
    /// A record kept as the work happens.
    Record,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ReviewInterval {
    Monthly,
    Quarterly,
    HalfYearly,
    Yearly,
}

impl ReviewInterval {
    pub(crate) fn months(self) -> u32 {
        match self {
            Self::Monthly => 1,
            Self::Quarterly => 3,
            Self::HalfYearly => 6,
            Self::Yearly => 12,
        }
    }
}

/// Requirement codes of one framework pack edition.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct EntryMapping {
    pub(crate) framework: String,
    pub(crate) edition: String,
    pub(crate) requirements: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct LibraryEntry {
    /// Stable across library versions.
    pub(crate) id: String,
    pub(crate) title: String,
    pub(crate) objective: String,
    pub(crate) scope: String,
    pub(crate) evidence_type: EvidenceType,
    pub(crate) review_interval: ReviewInterval,
    /// Identifier of the shipped automated rule that checks this control.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) automated_rule: Option<String>,
    pub(crate) mappings: Vec<EntryMapping>,
}

impl LibraryEntry {
    /// Requirement codes this entry maps to in one pack edition.
    pub(crate) fn codes(&self, framework: &str, edition: &str) -> &[String] {
        self.mappings
            .iter()
            .find(|mapping| mapping.framework == framework && mapping.edition == edition)
            .map_or(&[], |mapping| mapping.requirements.as_slice())
    }
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Library {
    pub(crate) format_version: u32,
    pub(crate) version: i32,
    pub(crate) name: String,
    pub(crate) note: String,
    pub(crate) entries: Vec<LibraryEntry>,
}

impl Library {
    pub(crate) fn entry(&self, id: &str) -> Option<&LibraryEntry> {
        self.entries.iter().find(|entry| entry.id == id)
    }
}

/// The library shipped with this build, validated once. A shipped library that fails
/// validation is a build defect caught by the unit tests, and is served without entries.
pub(crate) fn shipped() -> &'static Library {
    static LIBRARY: OnceLock<Library> = OnceLock::new();
    LIBRARY.get_or_init(|| match parse(SHIPPED) {
        Ok(library) => library,
        Err(problems) => {
            tracing::error!(
                ?problems,
                "Shipped starter control library failed validation"
            );
            Library {
                format_version: FORMAT_VERSION,
                version: 1,
                name: String::new(),
                note: String::new(),
                entries: Vec::new(),
            }
        }
    })
}

pub(crate) fn parse(content: &str) -> Result<Library, Vec<String>> {
    let library: Library =
        serde_json::from_str(content).map_err(|error| vec![format!("malformed: {error}")])?;
    validate(library, catalogue::all())
}

/// Checks the library against the packs it maps to: every code must name a requirement users
/// can map controls to (not a section) in a shipped pack.
pub(crate) fn validate(mut library: Library, packs: &[ValidPack]) -> Result<Library, Vec<String>> {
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
            let sections: HashSet<&str> = pack
                .file
                .requirements
                .iter()
                .filter_map(|requirement| requirement.parent.as_deref())
                .collect();
            (
                (pack.file.framework.as_str(), pack.file.edition.as_str()),
                pack.file
                    .requirements
                    .iter()
                    .map(|requirement| requirement.identifier.as_str())
                    .filter(|identifier| !sections.contains(identifier))
                    .collect(),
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
        match (&entry.automated_rule, entry.evidence_type) {
            (Some(rule), EvidenceType::AutomatedRule)
                if shipped_rules().contains(&rule.as_str()) => {}
            (None, evidence) if evidence != EvidenceType::AutomatedRule => {}
            _ => problems.push(format!(
                "{id}: automated rule does not match a shipped rule"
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
mod tests {
    use super::*;

    /// Mappable requirements of a pack and how many of them the library covers.
    fn coverage(library: &Library, pack: &ValidPack, prefix: &str) -> (usize, usize) {
        let sections: HashSet<&str> = pack
            .file
            .requirements
            .iter()
            .filter_map(|requirement| requirement.parent.as_deref())
            .collect();
        let mappable: HashSet<&str> = pack
            .file
            .requirements
            .iter()
            .map(|requirement| requirement.identifier.as_str())
            .filter(|identifier| !sections.contains(identifier) && identifier.starts_with(prefix))
            .collect();
        let covered: HashSet<&str> = library
            .entries
            .iter()
            .flat_map(|entry| entry.codes(&pack.file.framework, &pack.file.edition))
            .map(String::as_str)
            .filter(|code| mappable.contains(code))
            .collect();
        (covered.len(), mappable.len())
    }

    #[test]
    fn shipped_library_maps_only_to_shipped_requirements() {
        let library = parse(SHIPPED).unwrap();
        assert_eq!(&library, shipped());
        assert!(library.entries.len() >= 60);
        let mut report = Vec::new();
        for pack in catalogue::all() {
            let (covered, total) = coverage(&library, pack, "");
            assert!(covered > 0, "{}", pack.file.framework);
            report.push(format!("{}: {covered} of {total}", pack.file.framework));
        }
        let iso = catalogue::find("iso-iec-27001", "2022").unwrap();
        let (annex, annex_total) = coverage(&library, iso, "A.");
        report.push(format!("ISO Annex A: {annex} of {annex_total}"));
        println!("starter library coverage: {}", report.join("; "));
    }

    #[test]
    fn a_code_missing_from_its_pack_or_a_section_fails_validation() {
        let library = parse(SHIPPED).unwrap();
        for code in ["CC99.9", "CC6", "A.5"] {
            let mut broken = library.clone();
            broken.entries[0].mappings[0].requirements.push(code.into());
            assert!(validate(broken, catalogue::all()).is_err(), "{code}");
        }
        let mut unknown_pack = library.clone();
        unknown_pack.entries[0].mappings[0].edition = "1999".into();
        assert!(validate(unknown_pack, catalogue::all()).is_err());
    }

    #[test]
    fn automated_entries_name_the_shipped_rules() {
        let library = shipped();
        let named: HashSet<&str> = library
            .entries
            .iter()
            .filter_map(|entry| entry.automated_rule.as_deref())
            .collect();
        assert_eq!(named, HashSet::from(shipped_rules()));
        let mut broken = library.clone();
        let entry = broken
            .entries
            .iter_mut()
            .find(|entry| entry.automated_rule.is_some())
            .unwrap();
        entry.automated_rule = Some("github.change-approval@0".into());
        assert!(validate(broken, catalogue::all()).is_err());
    }
}
