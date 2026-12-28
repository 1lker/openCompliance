//! Which framework requirements each test supports, from the same list the server uses.

use std::collections::HashMap;

use serde_json::Value;

/// The reviewed list of the requirements each test supports.
const REQUIREMENTS: &str = include_str!("../../../api/test-catalog/requirements.json");

/// The short name of each framework, those shown first at the top. They are proper names, the
/// same in every language.
pub const FRAMEWORKS: [(&str, &str); 22] = [
    ("aicpa-soc2-security", "SOC 2"),
    ("aicpa-soc2-availability", "SOC 2"),
    ("aicpa-soc2-confidentiality", "SOC 2"),
    ("iso-iec-27001", "ISO 27001"),
    ("eu-gdpr", "GDPR"),
    ("uk-gdpr", "UK GDPR"),
    ("tr-kvkk", "KVKK"),
    ("tr-big-rehberi", "BİG Rehberi"),
    ("pci-dss", "PCI DSS"),
    ("hipaa-security-rule", "HIPAA"),
    ("eu-nis2", "NIS2"),
    ("eu-dora", "DORA"),
    ("nist-csf", "NIST CSF"),
    ("nist-sp-800-53", "NIST SP 800-53"),
    ("nist-sp-800-171", "NIST SP 800-171"),
    ("cmmc", "CMMC"),
    ("fedramp", "FedRAMP"),
    ("nydfs-500", "NYDFS 500"),
    ("ftc-safeguards", "FTC Safeguards"),
    ("uk-cyber-essentials", "Cyber Essentials"),
    ("au-essential-eight", "Essential Eight"),
    ("iso-iec-27701", "ISO 27701"),
];

/// The frameworks of Open Compliance no test of code supports yet.
pub const UNTESTED_FRAMEWORKS: [&str; 12] = [
    "21-cfr-part-11",
    "aicpa-soc2-privacy",
    "aicpa-soc2-processing-integrity",
    "ca-pipeda",
    "ccpa-cpra",
    "eu-ai-act",
    "eu-cra",
    "ferpa",
    "fr-hds",
    "iso-22301",
    "iso-iec-42001",
    "nist-ai-rmf",
];

/// The requirements of one framework.
#[derive(Clone, Debug)]
pub struct Requirement {
    pub framework: String,
    pub edition: String,
    pub ids: Vec<String>,
}

impl Requirement {
    pub fn name(&self) -> &str {
        FRAMEWORKS
            .iter()
            .find(|(key, _)| *key == self.framework)
            .map_or(&self.framework, |(_, name)| name)
    }

    fn order(&self) -> usize {
        FRAMEWORKS
            .iter()
            .position(|(key, _)| *key == self.framework)
            .unwrap_or(FRAMEWORKS.len())
    }
}

/// The requirements of each of `rules`, limited to the chosen `frameworks` when any is chosen.
pub fn of(rules: &[&'static str], frameworks: &[&str]) -> HashMap<&'static str, Vec<Requirement>> {
    let list: Value = serde_json::from_str(REQUIREMENTS).expect("the reviewed list is JSON");
    let texts = |value: &Value| -> Vec<String> {
        value
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect()
    };
    rules
        .iter()
        .map(|rule| {
            let entry = list["rules"]
                .as_array()
                .into_iter()
                .flatten()
                .find(|entry| entry["rule"] == **rule)
                .expect("each test is in the reviewed list");
            let mut found: Vec<Requirement> = entry["mappings"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|mapping| Requirement {
                    framework: mapping["framework"].as_str().unwrap_or_default().to_owned(),
                    edition: mapping["edition"].as_str().unwrap_or_default().to_owned(),
                    ids: texts(&mapping["requirements"]),
                })
                .filter(|requirement| {
                    frameworks.is_empty() || frameworks.contains(&requirement.framework.as_str())
                })
                .collect();
            found.sort_by_key(Requirement::order);
            (*rule, found)
        })
        .collect()
}

/// Whether any of `rules` supports a requirement of the framework.
pub fn supported(rules: &[&'static str], framework: &str) -> bool {
    of(rules, &[framework])
        .values()
        .any(|found| !found.is_empty())
}
