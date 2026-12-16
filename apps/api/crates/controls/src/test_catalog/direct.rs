//! The requirements each shipped test supports directly, reviewed per framework pack from the
//! connector research: a requirement is listed only where a pass or fail of the test is itself
//! evidence of what the requirement asks, and each test carries a note saying what its check
//! evidences. Only these count as a requirement having an automated test: a test never supports
//! a requirement because a control it checks maps to that requirement.

use std::{
    collections::{HashMap, HashSet},
    sync::OnceLock,
};

use serde::Deserialize;

use crate::{
    AppError, ErrorCode,
    control_register::starter_controls::library::EntryMapping,
    framework_packs::{catalogue, format::ValidPack},
};

use super::{CatalogRule, find};

/// The mapping file shipped with this build.
pub(crate) const SHIPPED_FILE: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../test-catalog/requirements.json"
));
const FORMAT_VERSION: u32 = 1;

/// Where the research names a test's requirements: the research file and the test in it.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Source {
    file: String,
    test: String,
}

/// The requirements one shipped test supports, per pack edition.
#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RuleMapping {
    /// The rule identifier without its version: every version, older results included,
    /// supports the same requirements.
    rule: String,
    source: Source,
    /// One sentence saying what the test's check evidences, the reason each listed requirement
    /// is kept.
    review: String,
    /// May be empty: a test whose check evidences no requirement of a shipped pack supports none.
    mappings: Vec<EntryMapping>,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct MappingFile {
    format_version: u32,
    version: i32,
    note: String,
    rules: Vec<RuleMapping>,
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
    /// The requirements the rule supports directly, in shipped pack order and, within a pack, in
    /// the pack's own order. A rule the file does not list supports none.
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
fn deserialize(content: &str) -> Result<MappingFile, Vec<String>> {
    serde_json::from_str(content)
        .map_err(|error| vec![format!("test requirement mappings are malformed: {error}")])
}

/// Checks every mapping against the catalog and the packs and indexes it: each rule is a catalog
/// rule listed once with its research source and review note, and each code is a requirement
/// users can map controls to (not a section) of a shipped pack, listed once. Each rule's
/// requirements are put in pack order, whatever order the file lists them in.
fn resolve(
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
        if entry.review.trim().is_empty() {
            problems.push(format!(
                "{rule}: the review note saying what the check evidences is missing"
            ));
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
            let Some((pack_position, pack)) = packs
                .iter()
                .enumerate()
                .find(|(_, pack)| pack.file.framework == framework && pack.file.edition == edition)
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
                    .enumerate()
                    .find(|(_, requirement)| requirement.identifier == *code)
                    .filter(|(_, requirement)| mappable.contains(requirement.identifier.as_str()));
                match requirement {
                    Some((position, requirement)) => {
                        let item = Supported {
                            framework: pack.file.framework.as_str(),
                            framework_name: pack.file.name.as_str(),
                            edition: pack.file.edition.as_str(),
                            identifier: requirement.identifier.as_str(),
                            title: requirement.title.as_str(),
                        };
                        if supported.iter().any(|(_, listed)| *listed == item) {
                            problems.push(format!(
                                "{rule}: {framework}/{edition} {code} is listed twice"
                            ));
                        } else {
                            supported.push(((pack_position, position), item));
                        }
                    }
                    None => problems.push(format!(
                        "{rule} is mapped to {framework}/{edition} {code}, which is not a mappable requirement of that pack"
                    )),
                }
            }
        }
        supported.sort_by_key(|(order, _)| *order);
        let supported = supported.into_iter().map(|(_, item)| item).collect();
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
pub(crate) fn parse(content: &str, rules: &[CatalogRule]) -> Result<DirectMappings, Vec<String>> {
    resolve(&deserialize(content)?, rules, catalogue::all())
}

/// What the router's tests need to build mappings of their own.
#[cfg(any(test, feature = "test-support"))]
pub mod test_support {
    use super::{CatalogRule, DirectMappings};

    /// The mapping file shipped with this build.
    pub const SHIPPED_FILE: &str = super::SHIPPED_FILE;

    /// Reads and checks a mapping file against `rules` and the shipped packs.
    pub fn parse(content: &str, rules: &[CatalogRule]) -> Result<DirectMappings, Vec<String>> {
        super::parse(content, rules)
    }
}

fn loaded() -> &'static Result<DirectMappings, Vec<String>> {
    static DIRECT: OnceLock<Result<DirectMappings, Vec<String>>> = OnceLock::new();
    DIRECT.get_or_init(|| parse(SHIPPED_FILE, super::SHIPPED))
}

/// The shipped direct mappings. The server refuses to start when they are invalid, so this only
/// fails in a process that skipped the startup check.
pub fn shipped() -> Result<&'static DirectMappings, AppError> {
    loaded().as_ref().map_err(|_| {
        tracing::error!("Shipped test requirement mappings failed validation");
        AppError::internal(ErrorCode::AccessUnavailable)
    })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;
    use crate::{
        control_register::starter_controls::library,
        test_catalog::{LibraryRule, SHIPPED},
    };

    fn mappings() -> &'static DirectMappings {
        loaded().as_ref().unwrap()
    }

    fn shipped_file() -> &'static MappingFile {
        static FILE: OnceLock<MappingFile> = OnceLock::new();
        FILE.get_or_init(|| deserialize(SHIPPED_FILE).unwrap())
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

    fn listed(direct: &DirectMappings, rule: &str) -> Vec<(String, String)> {
        direct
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

    fn direct_codes(rule: &str) -> BTreeSet<(String, String)> {
        listed(mappings(), rule).into_iter().collect()
    }

    fn codes(pairs: &[(&str, &str)]) -> BTreeSet<(String, String)> {
        pairs
            .iter()
            .map(|(framework, code)| ((*framework).to_owned(), (*code).to_owned()))
            .collect()
    }

    #[test]
    fn a_secret_left_open_in_a_repository_supports_the_guide_measure_against_credentials_in_code() {
        // The guide's 3.2.1.7 keeps credentials out of source code and its repositories. Secret
        // scanning being on and every alert it raises being closed in time both read that.
        let guide = ("tr-big-rehberi".to_owned(), "3.2.1.7".to_owned());
        for rule in [
            "github.secret-scanning-enabled",
            "github.secret-alerts-resolved",
        ] {
            assert!(direct_codes(rule).contains(&guide), "{rule}");
        }
    }

    #[test]
    fn aws_and_google_cloud_entries_stay_sorted_within_their_connector_blocks() {
        let file = shipped_file();
        for prefix in ["aws-", "google-cloud."] {
            let positions: Vec<(usize, &str)> = file
                .rules
                .iter()
                .enumerate()
                .filter(|(_, entry)| entry.rule.starts_with(prefix))
                .map(|(index, entry)| (index, entry.rule.as_str()))
                .collect();
            assert!(!positions.is_empty(), "{prefix}");
            let first = positions.first().unwrap().0;
            let last = positions.last().unwrap().0;
            assert_eq!(
                last - first + 1,
                positions.len(),
                "{prefix} block must stay contiguous"
            );
            let names: Vec<&str> = positions.iter().map(|(_, name)| *name).collect();
            let mut sorted = names.clone();
            sorted.sort_unstable();
            assert_eq!(names, sorted, "{prefix} block must stay alphabetical");
        }
    }

    #[test]
    fn entra_risk_detections_and_intune_tamper_protection_carry_only_direct_mappings() {
        // Entra ID Protection risk-detection triage directly evidences Essential Eight ISM-1228
        // only; it does not directly map SOC 2 CC7.3 (inherited through starter controls) because
        // confirmedCompromised detections pass without verifying remediation action.
        assert_eq!(
            direct_codes("microsoft-entra-id-risk-detections-triaged"),
            codes(&[("au-essential-eight", "ISM-1228")])
        );
        let risk_detections = SHIPPED
            .iter()
            .find(|rule| rule.rule.id == "microsoft-entra-id-risk-detections-triaged")
            .expect("microsoft-entra-id-risk-detections-triaged missing from SHIPPED");
        let cc7_3 = ("aicpa-soc2-security".to_owned(), "CC7.3".to_owned());
        assert!(
            inherited(risk_detections).contains(&cc7_3),
            "expected starter controls to inherit SOC 2 CC7.3"
        );
        assert!(
            !direct_codes(risk_detections.rule.id).contains(&cc7_3),
            "microsoft-entra-id-risk-detections-triaged must not directly map SOC 2 CC7.3"
        );

        // Intune Defender Tamper Protection locks local Defender Antivirus settings only and
        // verifies no Windows Event Log protection, SIEM/archive immutability, or vulnerability
        // monitoring, so it carries no direct framework mappings (retaining starter-control links
        // in library.json).
        assert!(
            mappings()
                .of("microsoft-intune.defender-tamper-protection")
                .is_empty()
        );
        let tamper = SHIPPED
            .iter()
            .find(|rule| rule.rule.id == "microsoft-intune.defender-tamper-protection")
            .expect("microsoft-intune.defender-tamper-protection missing from SHIPPED");
        for omitted in [
            ("au-essential-eight", "ISM-1815"),
            ("iso-iec-27001", "A.8.15"),
        ] {
            let pair = (omitted.0.to_owned(), omitted.1.to_owned());
            assert!(
                inherited(tamper).contains(&pair),
                "expected logging-and-monitoring starter control to inherit {pair:?}"
            );
        }
    }

    #[test]
    fn jira_and_linear_access_request_and_change_rules_map_strictly_separate_requirements() {
        let access_expected = codes(&[
            ("aicpa-soc2-security", "CC6.2"),
            ("iso-iec-27001", "A.5.18"),
            ("eu-nis2", "CIR-11.2.2"),
            ("eu-dora", "RTS-1774-ART-21"),
            ("eu-dora", "RTS-1774-ART-33"),
        ]);
        let change_expected = codes(&[
            ("aicpa-soc2-security", "CC8.1"),
            ("iso-iec-27001", "A.5.3"),
            ("iso-iec-27001", "A.8.32"),
            ("eu-nis2", "CIR-1.2.5"),
            ("eu-nis2", "CIR-6.4.1"),
            ("eu-dora", "RTS-1774-ART-17"),
            ("eu-dora", "RTS-1774-ART-38"),
        ]);

        for rule_id in [
            "jira.access-request-approvals",
            "linear.access-request-approvals",
        ] {
            let rule = SHIPPED
                .iter()
                .find(|entry| entry.rule.id == rule_id)
                .unwrap_or_else(|| panic!("{rule_id} missing from SHIPPED"));
            let mapped = direct_codes(rule.rule.id);
            assert_eq!(mapped, access_expected, "{rule_id}");
            for change_code in &change_expected {
                assert!(
                    !mapped.contains(change_code),
                    "{rule_id} must not map change requirement {change_code:?}"
                );
            }
            for excluded in [
                ("aicpa-soc2-security", "CC6.3"),
                ("iso-iec-27001", "A.5.16"),
                ("eu-gdpr", "ART-32"),
                ("uk-gdpr", "ART-32"),
            ] {
                let pair = (excluded.0.to_owned(), excluded.1.to_owned());
                assert!(
                    !mapped.contains(&pair),
                    "{rule_id} must not map excluded requirement {pair:?}"
                );
            }
        }

        for rule_id in [
            "jira.change-and-access-approvals",
            "linear.change-and-access-approvals",
        ] {
            let mapped = direct_codes(rule_id);
            assert_eq!(mapped, change_expected, "{rule_id}");
            for access_code in &access_expected {
                assert!(
                    !mapped.contains(access_code),
                    "{rule_id} must not map access requirement {access_code:?}"
                );
            }
        }
    }
}
