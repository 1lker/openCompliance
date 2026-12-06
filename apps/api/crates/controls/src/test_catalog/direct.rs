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

/// The shipped direct mappings. The server refuses to start when they are invalid, so this only
/// fails in a process that skipped the startup check.
pub fn shipped() -> Result<&'static DirectMappings, ApiFailure> {
    loaded().as_ref().map_err(|_| {
        tracing::error!("Shipped test requirement mappings failed validation");
        api_error(StatusCode::INTERNAL_SERVER_ERROR, "access_unavailable")
    })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use serde_json::Value;

    use super::*;
    use crate::{
        control_register::starter_controls::library,
        test_catalog::{LibraryRule, SHIPPED},
    };

    fn mappings() -> &'static DirectMappings {
        loaded().as_ref().unwrap()
    }

    fn file_with(edit: impl FnOnce(&mut Value)) -> String {
        let mut file: Value = serde_json::from_str(SHIPPED_FILE).unwrap();
        edit(&mut file);
        file.to_string()
    }

    fn refused(content: &str) -> String {
        parse(content, SHIPPED).unwrap_err().join("; ")
    }

    /// The codes a rule's starter entries map to: what the rule used to support by inheritance.
    fn inherited(rule: &CatalogRule) -> BTreeSet<(String, String)> {
        let library = library::require_valid().unwrap();
        rule.starter_entries(library)
            .flat_map(|entry| &entry.mappings)
            .flat_map(|mapping| {
                mapping
                    .requirements
                    .iter()
                    .map(|code| (mapping.framework.clone(), code.clone()))
            })
            .collect()
    }

    fn direct_codes(rule: &str) -> BTreeSet<(String, String)> {
        mappings()
            .of(rule)
            .iter()
            .map(|supported| {
                (
                    supported.framework.to_owned(),
                    supported.identifier.to_owned(),
                )
            })
            .collect()
    }

    #[test]
    fn every_shipped_test_has_its_research_mapping_and_it_matches_the_packs() {
        let direct = mappings();
        let file = deserialize(SHIPPED_FILE).unwrap();
        for rule in SHIPPED {
            let entry = file
                .rules
                .iter()
                .find(|entry| entry.rule == rule.rule.id)
                .unwrap_or_else(|| panic!("{} has no research mapping", rule.rule.id));
            assert!(!entry.source.test.is_empty() && entry.source.file.starts_with("tests-"));
            let written: Vec<(&str, &str)> = entry
                .mappings
                .iter()
                .flat_map(|mapping| {
                    mapping
                        .requirements
                        .iter()
                        .map(|code| (mapping.framework.as_str(), code.as_str()))
                })
                .collect();
            let listed: Vec<(&str, &str)> = direct
                .of(rule.rule.id)
                .iter()
                .map(|supported| (supported.framework, supported.identifier))
                .collect();
            assert_eq!(listed, written, "{}", rule.rule.id);
            assert!(direct.of(rule.rule.id).iter().all(
                |supported| !supported.title.is_empty() && !supported.framework_name.is_empty()
            ));
        }
        assert_eq!(file.rules.len(), SHIPPED.len());
    }

    #[test]
    fn a_test_does_not_support_what_its_starter_controls_map_to() {
        // The starter entries that name the code scanning test map ISO/IEC 27001 A.8.8; its
        // research does not name A.8.8, so the test does not support it.
        let rule = SHIPPED
            .iter()
            .find(|rule| rule.rule.id == "github.code-scanning-enabled")
            .unwrap();
        let a_8_8 = ("iso-iec-27001".to_owned(), "A.8.8".to_owned());
        assert!(inherited(rule).contains(&a_8_8));
        assert!(!direct_codes(rule.rule.id).contains(&a_8_8));
        assert!(
            direct_codes(rule.rule.id).contains(&("iso-iec-27001".to_owned(), "A.8.25".to_owned()))
        );

        // The email domain tests support exactly what their research names, whatever the
        // configuration management control they evidence maps to.
        let spf = direct_codes("email-domain-spf-record-published");
        assert_eq!(
            spf,
            [
                ("aicpa-soc2-security", "CC6.7"),
                ("aicpa-soc2-security", "CC5.2"),
                ("aicpa-soc2-security", "CC6.8"),
                ("aicpa-soc2-security", "CC7.1"),
                ("iso-iec-27001", "A.5.14"),
                ("iso-iec-27001", "A.5.37"),
                ("iso-iec-27001", "A.8.9"),
                ("iso-iec-27001", "A.8.19"),
            ]
            .into_iter()
            .map(|(framework, code)| (framework.to_owned(), code.to_owned()))
            .collect()
        );
    }

    #[test]
    fn an_unknown_pack_requirement_section_or_rule_stops_the_start() {
        assert!(parse(SHIPPED_FILE, SHIPPED).is_ok());
        let unknown_code = refused(&file_with(|file| {
            file["rules"][0]["mappings"][0]["requirements"]
                .as_array_mut()
                .unwrap()
                .push("CC99.9".into());
        }));
        assert!(unknown_code.contains("CC99.9"), "{unknown_code}");
        // A section groups requirements: a test cannot support one.
        assert!(
            refused(&file_with(|file| {
                file["rules"][0]["mappings"][0]["requirements"][0] = "CC6".into();
            }))
            .contains("CC6")
        );
        let unknown_pack = refused(&file_with(|file| {
            file["rules"][0]["mappings"][0]["edition"] = "1999".into();
        }));
        assert!(unknown_pack.contains("/1999"), "{unknown_pack}");
        let unknown_rule = refused(&file_with(|file| {
            file["rules"][0]["rule"] = "planned.rule".into();
        }));
        assert!(unknown_rule.contains("planned.rule"), "{unknown_rule}");
        let twice = refused(&file_with(|file| {
            let first = file["rules"][0].clone();
            file["rules"].as_array_mut().unwrap().push(first);
        }));
        assert!(twice.contains("twice"), "{twice}");
        let repeated = refused(&file_with(|file| {
            let code = file["rules"][0]["mappings"][0]["requirements"][0].clone();
            file["rules"][0]["mappings"][0]["requirements"]
                .as_array_mut()
                .unwrap()
                .push(code);
        }));
        assert!(repeated.contains("twice"), "{repeated}");
        assert!(
            refused(&file_with(|file| {
                file["rules"][0]["source"]["test"] = "".into();
            }))
            .contains("source")
        );
        assert!(parse("{}", SHIPPED).is_err());
        assert!(
            crate::test_catalog::ensure_direct_valid(
                SHIPPED,
                &file_with(|file| {
                    file["rules"][0]["mappings"][0]["edition"] = "1999".into();
                })
            )
            .is_err()
        );
        assert!(crate::test_catalog::ensure_direct_valid(SHIPPED, SHIPPED_FILE).is_ok());
    }

    #[test]
    fn a_rule_the_file_does_not_list_supports_nothing() {
        let direct = mappings();
        assert!(direct.of("planned.rule").is_empty());
        assert!(direct.supports(
            "email-domain-spf-record-published",
            "aicpa-soc2-security",
            "2017",
            "CC6.7"
        ));
        assert!(!direct.supports(
            "email-domain-spf-record-published",
            "aicpa-soc2-security",
            "2017",
            "CC6.1"
        ));
    }
}
