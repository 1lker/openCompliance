//! The requirements each shipped test supports directly, written per framework pack from the
//! connector research. Only these count as a requirement having an automated test: a test never
//! supports a requirement because a control it checks maps to that requirement.

use std::{
    collections::{HashMap, HashSet},
    sync::OnceLock,
};

use axum::http::StatusCode;
use serde::Deserialize;

use crate::{
    ApiFailure, api_error,
    control_register::starter_controls::library::EntryMapping,
    framework_packs::{catalogue, format::ValidPack},
};

use super::{CatalogRule, find};

/// The mapping file shipped with this build.
pub const SHIPPED_FILE: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../test-catalog/requirements.json"
));
const FORMAT_VERSION: u32 = 1;

/// Where the research names a test's requirements: the research file and the test in it.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Source {
    pub file: String,
    pub test: String,
}

/// The requirements one shipped test supports, per pack edition.
#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RuleMapping {
    /// The rule identifier without its version: every version supports the same requirements.
    pub rule: String,
    pub source: Source,
    pub mappings: Vec<EntryMapping>,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MappingFile {
    format_version: u32,
    version: i32,
    note: String,
    pub rules: Vec<RuleMapping>,
}

/// A requirement of a shipped pack a test supports, with the names the screens show.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Supported {
    pub framework: &'static str,
    /// The shipped framework's display name, such as ISO/IEC 27001.
    pub framework_name: &'static str,
    pub edition: &'static str,
    pub identifier: &'static str,
    pub title: &'static str,
}

/// Every shipped test's direct requirements, checked against the shipped packs and indexed by
/// rule.
#[derive(Clone, Debug, Default)]
pub struct DirectMappings {
    by_rule: HashMap<String, Vec<Supported>>,
}

impl DirectMappings {
    /// The requirements the rule supports directly, in the file's order. A rule the file does not
    /// list supports none.
    pub fn of(&self, rule_id: &str) -> &[Supported] {
        self.by_rule.get(rule_id).map_or(&[], Vec::as_slice)
    }

    /// Whether the rule supports the requirement of the pack edition directly.
    pub fn supports(
        &self,
        rule_id: &str,
        framework: &str,
        edition: &str,
        identifier: &str,
    ) -> bool {
        self.of(rule_id).iter().any(|supported| {
            supported.framework == framework
                && supported.edition == edition
                && supported.identifier == identifier
        })
    }
}

/// Reads the mapping file as written, before any check of what it says.
pub fn deserialize(content: &str) -> Result<MappingFile, Vec<String>> {
    serde_json::from_str(content)
        .map_err(|error| vec![format!("test requirement mappings are malformed: {error}")])
}

/// Checks every mapping against the catalog and the packs and indexes it: each rule is a catalog
/// rule listed once with its research source, and each code is a requirement users can map
/// controls to (not a section) of a shipped pack, listed once.
pub fn resolve(
    file: &MappingFile,
    rules: &[CatalogRule],
    packs: &'static [ValidPack],
) -> Result<DirectMappings, Vec<String>> {
    let mut problems = Vec::new();
    if file.format_version != FORMAT_VERSION {
        problems.push("test requirement mappings: unsupported format version".to_owned());
    }
    if file.version < 1 {
        problems.push("test requirement mappings: version must be positive".to_owned());
    }
    let mut by_rule = HashMap::new();
    for entry in &file.rules {
        let rule = entry.rule.as_str();
        if find(rules, rule).is_none() {
            problems.push(format!(
                "{rule} has test requirement mappings but the test catalog does not describe it"
            ));
        }
        if entry.source.file.trim().is_empty() || entry.source.test.trim().is_empty() {
            problems.push(format!("{rule}: the research source is missing"));
        }
        let mut supported = Vec::new();
        let mut packs_seen = HashSet::new();
        for mapping in &entry.mappings {
            let (framework, edition) = (mapping.framework.as_str(), mapping.edition.as_str());
            if !packs_seen.insert((framework, edition)) || mapping.requirements.is_empty() {
                problems.push(format!(
                    "{rule}: repeated or empty mapping for {framework}/{edition}"
                ));
            }
            let Some(pack) = packs
                .iter()
                .find(|pack| pack.file.framework == framework && pack.file.edition == edition)
            else {
                problems.push(format!(
                    "{rule} is mapped to {framework}/{edition}, which is not a shipped pack"
                ));
                continue;
            };
            let mappable = pack.mappable();
            for code in &mapping.requirements {
                let requirement = pack
                    .file
                    .requirements
                    .iter()
                    .find(|requirement| requirement.identifier == *code)
                    .filter(|requirement| mappable.contains(requirement.identifier.as_str()));
                match requirement {
                    Some(requirement) => {
                        let item = Supported {
                            framework: pack.file.framework.as_str(),
                            framework_name: pack.file.name.as_str(),
                            edition: pack.file.edition.as_str(),
                            identifier: requirement.identifier.as_str(),
                            title: requirement.title.as_str(),
                        };
                        if supported.contains(&item) {
                            problems.push(format!(
                                "{rule}: {framework}/{edition} {code} is listed twice"
                            ));
                        } else {
                            supported.push(item);
                        }
                    }
                    None => problems.push(format!(
                        "{rule} is mapped to {framework}/{edition} {code}, which is not a mappable requirement of that pack"
                    )),
                }
            }
        }
        if by_rule.insert(entry.rule.clone(), supported).is_some() {
            problems.push(format!("{rule} has test requirement mappings twice"));
        }
    }
    if problems.is_empty() {
        Ok(DirectMappings { by_rule })
    } else {
        Err(problems)
    }
}

/// Reads and checks a mapping file against the catalog and the shipped packs.
pub fn parse(content: &str, rules: &[CatalogRule]) -> Result<DirectMappings, Vec<String>> {
    resolve(&deserialize(content)?, rules, catalogue::all())
}

fn loaded() -> &'static Result<DirectMappings, Vec<String>> {
    static DIRECT: OnceLock<Result<DirectMappings, Vec<String>>> = OnceLock::new();
    DIRECT.get_or_init(|| parse(SHIPPED_FILE, super::SHIPPED))
}

/// The shipped direct mappings, or why they are invalid. The API refuses to start when they are
/// invalid ([`super::ensure_shipped_valid`]).
pub fn shipped_result() -> Result<&'static DirectMappings, &'static [String]> {
    loaded().as_ref().map_err(Vec::as_slice)
}

/// The shipped direct mappings. The server refuses to start when they are invalid, so this only
/// fails in a process that skipped the startup check.
pub fn shipped() -> Result<&'static DirectMappings, ApiFailure> {
    loaded().as_ref().map_err(|_| {
        tracing::error!("Shipped test requirement mappings failed validation");
        api_error(StatusCode::INTERNAL_SERVER_ERROR, "access_unavailable")
    })
}
