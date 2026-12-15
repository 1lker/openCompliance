//! BSI C5 from the BSI's machine-readable archive (`C5_machine_readable.zip`): one YAML file per
//! domain, each a list of criteria with their basic and additional criteria, a file of General
//! Conditions and a version and licence file.

use super::archive::Archive;
use super::yaml::{self, Node};
use super::{pack, requirement};
use crate::framework_packs::format::{PackFile, RequirementEntry};

/// Domains in catalogue order, with their English and German names. A domain file the list does
/// not name is read after these, under its own code.
const DOMAINS: [(&str, &str, &str); 17] = [
    (
        "OIS",
        "Organisation of information security",
        "Organisation der Informationssicherheit",
    ),
    (
        "SP",
        "Security policies and instructions",
        "Sicherheitsrichtlinien und Arbeitsanweisungen",
    ),
    ("HR", "Personnel", "Personal"),
    ("AM", "Asset management", "Asset Management"),
    ("PS", "Physical security", "Physische Sicherheit"),
    ("OPS", "Operations", "Regelbetrieb"),
    (
        "IAM",
        "Identity and access management",
        "Identitäts- und Berechtigungsmanagement",
    ),
    (
        "CRY",
        "Cryptography and key management",
        "Kryptographie und Schlüsselmanagement",
    ),
    ("COS", "Communication security", "Kommunikationssicherheit"),
    (
        "PI",
        "Portability and interoperability",
        "Portabilität und Interoperabilität",
    ),
    (
        "DEV",
        "Procurement, development and modification of information systems",
        "Beschaffung, Entwicklung und Änderung von Informationssystemen",
    ),
    (
        "SSO",
        "Control and monitoring of service providers and suppliers",
        "Steuerung und Überwachung von Dienstleistern und Lieferanten",
    ),
    (
        "SIM",
        "Security incident management",
        "Umgang mit Sicherheitsvorfällen",
    ),
    (
        "BCM",
        "Business continuity management",
        "Kontinuität des Geschäftsbetriebs und Notfallmanagement",
    ),
    ("COM", "Compliance", "Compliance"),
    (
        "INQ",
        "Dealing with investigation requests from government agencies",
        "Umgang mit Ermittlungsanfragen staatlicher Stellen",
    ),
    ("PSS", "Product safety and security", "Produktsicherheit"),
];

const LICENCE_FILES: [(&str, Language); 2] = [
    ("version_and_license.yml", Language::English),
    ("version_und_lizenz.yml", Language::German),
];

#[derive(Clone, Copy, PartialEq)]
enum Language {
    English,
    German,
}

fn base_name(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

/// The domain code a file name stands for: two to four capital letters, `GC` left out.
fn domain_code(path: &str) -> Option<&str> {
    let code = base_name(path)
        .strip_suffix(".yml")
        .or_else(|| base_name(path).strip_suffix(".yaml"))?;
    (code != "GC" && (2..=4).contains(&code.len()) && code.bytes().all(|b| b.is_ascii_uppercase()))
        .then_some(code)
}

/// The catalogue year from a path such as `C5_2026_Machine-Readable_en/…`.
fn catalogue_year(path: &str) -> Option<&str> {
    let start = path.find("C5_")? + 3;
    let year = path.get(start..start + 4)?;
    year.bytes().all(|b| b.is_ascii_digit()).then_some(year)
}

/// Text of a list of sub-criteria, each as `<criterion> <identifier>: <text>`, such as
/// `PS-08 01B: …`. A sub-criterion's identifier counts within its own criterion.
fn sub_criteria(criterion: &str, node: Option<&Node>, label: &str) -> Vec<String> {
    node.map(Node::items)
        .unwrap_or_default()
        .iter()
        .filter_map(|item| {
            let identifier = item.get("identifier")?.text()?.trim();
            let text = item.get("criterion")?.text()?.trim();
            (!text.is_empty()).then(|| format!("{criterion} {identifier}{label}: {text}"))
        })
        .collect()
}

pub(super) fn read(bytes: Vec<u8>) -> Result<PackFile, &'static str> {
    const ARCHIVE: &str = "C5_machine_readable.zip";
    let mut archive = Archive::open(bytes).ok_or(ARCHIVE)?;
    let names = archive.names();
    let (licence_path, language) = names
        .iter()
        .find_map(|name| {
            let base = base_name(name).to_ascii_lowercase();
            LICENCE_FILES
                .iter()
                .find(|(file, _)| *file == base)
                .map(|(_, language)| (name.clone(), *language))
        })
        .ok_or("version_and_license.yml")?;
    let licence = archive
        .text(&licence_path)
        .and_then(|text| yaml::load(&text))
        .ok_or("version_and_license.yml")?;
    let version = licence
        .get("version")
        .and_then(Node::text)
        .map(str::trim)
        .filter(|version| {
            !version.is_empty()
                && version.len() <= 12
                && version.bytes().all(|b| b.is_ascii_digit() || b == b'.')
        })
        .ok_or("version_and_license.yml")?
        .to_owned();
    let source = licence
        .find(|key| key.contains("source") || key.contains("quelle"))
        .map(Node::flat_text)
        .unwrap_or_default();
    let licence_text = licence
        .find(|key| key.contains("licen") || key.contains("lizenz"))
        .map(Node::flat_text)
        .filter(|text| !text.trim().is_empty())
        .ok_or("version_and_license.yml")?;
    let year = catalogue_year(&licence_path).unwrap_or("2026").to_owned();

    let mut domains: Vec<(usize, String, String)> = names
        .iter()
        .filter_map(|name| {
            let code = domain_code(name)?;
            let order = DOMAINS
                .iter()
                .position(|(known, ..)| *known == code)
                .unwrap_or(DOMAINS.len());
            Some((order, code.to_owned(), name.clone()))
        })
        .collect();
    domains.sort();
    if domains.is_empty() {
        return Err(ARCHIVE);
    }

    let mut requirements: Vec<RequirementEntry> = Vec::new();
    for (order, code, path) in domains {
        let file = archive
            .text(&path)
            .and_then(|text| yaml::load(&text))
            .ok_or("domain file")?;
        let heading = DOMAINS
            .get(order)
            .map_or(code.as_str(), |(_, english, german)| {
                if language == Language::German {
                    german
                } else {
                    english
                }
            });
        requirements.push(requirement(code.clone(), heading, None, "", true));
        for criterion in file.items() {
            let identifier = criterion
                .get("identifier")
                .and_then(Node::text)
                .map(str::trim)
                .filter(|identifier| !identifier.is_empty())
                .ok_or("domain file")?;
            let name = criterion
                .get("name")
                .and_then(Node::text)
                .ok_or("domain file")?;
            let (additional, replaces) = match language {
                Language::English => (" (additional)", " (additional, sharpens a basic criterion)"),
                Language::German => (
                    " (zusätzlich)",
                    " (zusätzlich, verschärft ein Basiskriterium)",
                ),
            };
            let full = format!("{code}-{identifier}");
            let mut parts = sub_criteria(&full, criterion.get("basic"), "");
            parts.extend(sub_criteria(
                &full,
                criterion.get("additional_sharpen"),
                replaces,
            ));
            parts.extend(sub_criteria(
                &full,
                criterion.get("additional_complement"),
                additional,
            ));
            requirements.push(requirement(
                full,
                name,
                Some(code.clone()),
                &parts.join(" "),
                false,
            ));
        }
    }

    let (name_note, source_note, own_note) = match language {
        Language::English => (
            "BSI C5",
            format!(
                "Read from the BSI's machine-readable C5:{year} archive, version {version}, as the operator supplied it. Each criterion's description holds its basic criteria, then its additional criteria; text past 2,000 characters is cut and marked. The General Conditions and the supplementary information are not read. Domain headings are added by this project. Consult the official catalogue for the full wording."
            ),
            "Read from the operator's own copy of the unmodified file in this workspace; Open Compliance ships no C5 content, and the BSI does not endorse this tool.",
        ),
        Language::German => (
            "BSI C5",
            format!(
                "Gelesen aus dem maschinenlesbaren C5:{year}-Archiv des BSI, Version {version}, wie es der Betreiber bereitgestellt hat. Die Beschreibung eines Kriteriums enthält seine Basiskriterien, dann seine Zusatzkriterien; Text über 2.000 Zeichen wird gekürzt und markiert. Die Umfeldparameter und die ergänzenden Informationen werden nicht gelesen. Die Überschriften der Bereiche ergänzt dieses Projekt. Maßgeblich ist der offizielle Katalog."
            ),
            "Gelesen aus der eigenen, unveränderten Kopie des Betreibers in diesem Arbeitsbereich; Open Compliance liefert keine C5-Inhalte aus, und das BSI unterstützt dieses Werkzeug nicht.",
        ),
    };
    let language_key = if language == Language::German {
        "de"
    } else {
        "en"
    };
    Ok(pack(
        "bsi-c5",
        name_note,
        format!("{year}-{language_key}-{version}"),
        format!("C5:{year} ({language_key}), version {version}"),
        source_note,
        format!("{source} {licence_text} {own_note}"),
        requirements,
    ))
}

#[cfg(test)]
mod tests {
    use super::super::fixtures::{c5_archive as archive, zip};
    use super::super::{Publisher, parse};
    use crate::framework_packs::format::ProblemCode;

    #[test]
    fn reads_domains_criteria_and_the_publisher_notice() {
        let pack = parse(Publisher::BsiC5, archive()).unwrap();
        let file = &pack.file;
        assert_eq!(
            (file.framework.as_str(), file.name.as_str()),
            ("bsi-c5", "BSI C5")
        );
        assert_eq!(file.edition, "2026-en-1.0.2");
        assert_eq!(
            file.source_edition.as_deref(),
            Some("C5:2026 (en), version 1.0.2")
        );
        let rows: Vec<(&str, &str, Option<&str>)> = file
            .requirements
            .iter()
            .map(|r| (r.identifier.as_str(), r.title.as_str(), r.parent.as_deref()))
            .collect();
        assert_eq!(
            rows,
            [
                ("OIS", "Organisation of information security", None),
                ("OIS-01", "Example management criterion", Some("OIS")),
                ("OIS-02", "Second example criterion", Some("OIS")),
                ("SP", "Security policies and instructions", None),
                ("SP-01", "Example policy criterion", Some("SP")),
            ]
        );
        assert_eq!(
            file.requirements[1].description.as_deref(),
            Some(
                "OIS-01 01B: The provider runs an example process. OIS-01 01AS (additional, sharpens a basic criterion): The process runs every week."
            )
        );
        assert_eq!(
            file.requirements[2].description.as_deref(),
            Some(
                "OIS-02 01B: The provider keeps an example record. OIS-02 01AC (additional): The record is reviewed for: 1. its owner 2. its date"
            )
        );
        assert!(file.licence_note.starts_with(
            "Example Publisher Example Street 1 Example Licence 4.0 https://example.test/licence"
        ));
        assert!(file.licence_note.contains("ships no C5 content"));
        assert!(file.source_note.contains("version 1.0.2"));
        assert_eq!(pack.requirement_count(), 3);
    }

    #[test]
    fn an_archive_without_its_parts_is_refused_with_the_part_named() {
        let problem = |bytes: Vec<u8>| {
            let problems = parse(Publisher::BsiC5, bytes).unwrap_err();
            assert_eq!(problems.len(), 1);
            assert_eq!(problems[0].code, ProblemCode::UnreadablePublisherFile);
            problems[0].field.clone().unwrap()
        };
        assert_eq!(problem(b"plain text".to_vec()), "C5_machine_readable.zip");
        assert_eq!(
            problem(zip(&[("OIS.yml", "[]")])),
            "version_and_license.yml"
        );
        assert_eq!(
            problem(zip(&[(
                "version_and_license.yml",
                "version: '1'\nlicense: x\n"
            )])),
            "C5_machine_readable.zip"
        );
        assert_eq!(
            problem(zip(&[
                ("version_and_license.yml", "version: '1'\nlicense: x\n"),
                ("OIS.yml", "- name: no identifier\n"),
            ])),
            "domain file"
        );
    }
}
